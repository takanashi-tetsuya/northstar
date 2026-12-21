//! The room context as the composition root builds it: the MUC and MIX services over their
//! PostgreSQL repositories, the live occupant tables and the locked-room expiry worker's state.

use crate::node::*;
use anyhow::Result;
use northstar_abuse_policy::content_identity::{
    MixMessageContentKeyring, MixRetractionContentKeyring,
};
use northstar_runtime::durable_outbox::DurableOutboxDatabaseAdmission;

/// The room context's services and live tables, built once at startup.
pub(in crate::node) struct RoomModule {
    pub(in crate::node) sm_teardown_muc_service: northstar_room_application::sm_teardown_muc::SmTeardownMucService<
        northstar_workflows::sm_teardown_muc_repository::PostgresSmTeardownMucRepository,
    >,
    pub(in crate::node) cluster_muc_occupancy_maintenance_service: northstar_room_application::muc_service::ClusterMucOccupancyMaintenanceService<
        northstar_room_postgres::room::PostgresClusterMucOccupancyMaintenanceRepository,
    >,
    /// PostgreSQL-authoritative MUC application service. Redis capabilities
    /// deliberately do not cross this boundary.
    pub(in crate::node) muc_service: northstar_room_application::muc_service::MucService<northstar_workflows::room_effects::PostgresMucRepository>,
    pub(in crate::node) mix_service: northstar_room_application::mix_service::MixService<northstar_workflows::room_effects::PostgresMixRepository>,
    pub(in crate::node) muc_occupants: LocalMucOccupantTable,
    /// Per-route groupchat cursors (0250): the local fan-out, the cluster
    /// listener and the groupchat repair worker share them.
    pub(in crate::node) groupchat_cursors: Arc<northstar_room_core::occupancy::MucGroupchatCursors>,
    pub(in crate::node) private_outbox:
        Arc<northstar_cluster::muc_private_outbox::PrivateOutboxState>,
    /// Exactly one process-local suspension/resume FIFO per durable SM
    /// session.  Every room occupancy for the same client points at this Arc,
    /// preserving cross-room arrival order and enforcing one shared budget.
    pub(in crate::node) suspended_muc_sessions: Arc<DashMap<uuid::Uuid, Arc<SuspendedMucEndpoint>>>,
    /// XEP-0403 IQ relay correlations. Keys are server-generated opaque IQ
    /// ids, never client-controlled ids; entries are bounded and short-lived.
    pub(in crate::node) pending_mix_iq: Arc<northstar_room_core::mix_iq_relay::MixIqRelayIndex>,
    pub(in crate::node) locked_muc_expiry_service: northstar_room_application::locked_muc_expiry::LockedMucExpiryService<
        northstar_room_postgres::locked_muc_expiry_repository::PostgresLockedMucExpiryRepository,
    >,
    pub(in crate::node) locked_muc_expiry_context: std::sync::OnceLock<Arc<crate::node::adapters::locked_muc_expiry::LockedMucExpiryContext>>,
}

/// What the room context's services are built from.
pub(in crate::node) struct RoomModuleParts<'a> {
    pub(in crate::node) config: &'a Config,
    pub(in crate::node) pool: &'a PgPool,
    pub(in crate::node) mix_message_content_identity: MixMessageContentKeyring,
    pub(in crate::node) mix_retraction_content_identity: MixRetractionContentKeyring,
    pub(in crate::node) durable_outbox_database_admission: &'a DurableOutboxDatabaseAdmission,
    pub(in crate::node) sm_authority_schema: String,
}

impl RoomModule {
    pub(in crate::node) fn sm_teardown_muc_service(
        &self,
    ) -> &northstar_room_application::sm_teardown_muc::SmTeardownMucService<
        northstar_workflows::sm_teardown_muc_repository::PostgresSmTeardownMucRepository,
    > {
        &self.sm_teardown_muc_service
    }

    pub(crate) fn mix_service(
        &self,
    ) -> &northstar_room_application::mix_service::MixService<
        northstar_workflows::room_effects::PostgresMixRepository,
    > {
        &self.mix_service
    }

    pub(crate) fn muc_service(
        &self,
    ) -> &northstar_room_application::muc_service::MucService<
        northstar_workflows::room_effects::PostgresMucRepository,
    > {
        &self.muc_service
    }

    pub(crate) fn cluster_muc_occupancy_maintenance_service(
        &self,
    ) -> &northstar_room_application::muc_service::ClusterMucOccupancyMaintenanceService<
        northstar_room_postgres::room::PostgresClusterMucOccupancyMaintenanceRepository,
    > {
        &self.cluster_muc_occupancy_maintenance_service
    }

    /// Builds the services and empty live tables over the primary pool.
    pub(in crate::node) fn new(parts: RoomModuleParts<'_>) -> Result<Self> {
        let RoomModuleParts {
            config,
            pool,
            mix_message_content_identity,
            mix_retraction_content_identity,
            durable_outbox_database_admission,
            sm_authority_schema,
        } = parts;
        let muc_time_sources = northstar_room_core::MucTimeSources::default();
        Ok(Self {
            sm_teardown_muc_service: northstar_room_application::sm_teardown_muc::SmTeardownMucService::new(
                northstar_workflows::sm_teardown_muc_repository::PostgresSmTeardownMucRepository::new_with_time_sources(
                    pool.clone(),
                    muc_time_sources.clone(),
                ),
            ),
            cluster_muc_occupancy_maintenance_service: northstar_room_application::muc_service::ClusterMucOccupancyMaintenanceService::new(
                northstar_room_postgres::room::PostgresClusterMucOccupancyMaintenanceRepository::new(
                    pool.clone(),
                ),
            ),
            muc_service: northstar_room_application::muc_service::MucService::new_with_time_sources(
                northstar_workflows::room_effects::PostgresMucRepository::new(pool.clone()),
                config.domain.clone(),
                muc_time_sources.clone(),
            ),
            // The MIX wake broker validates the same schema identity that the
            // dedicated PostgreSQL listener attests.  It never trusts a
            // notification as delivery authority; schema matching only prevents
            // a shared database's unrelated schema from creating local scan load.
            mix_service:
                northstar_room_application::mix_service::MixService::new_with_outbox_database_admission(
                    northstar_workflows::room_effects::PostgresMixRepository::new(pool.clone()),
                    config.domain.clone(),
                    mix_message_content_identity,
                    mix_retraction_content_identity,
                    durable_outbox_database_admission.clone(),
                    sm_authority_schema,
                )?
                .with_item_clock(northstar_room_core::mix::SystemMixClock),
            muc_occupants: LocalMucOccupantTable::default(),
            groupchat_cursors: Arc::default(),
            private_outbox: Arc::default(),
            suspended_muc_sessions: Arc::new(DashMap::new()),
            pending_mix_iq: Arc::new(northstar_room_core::mix_iq_relay::MixIqRelayIndex::new()),
            locked_muc_expiry_service:
                northstar_room_application::locked_muc_expiry::LockedMucExpiryService::new(
                    northstar_room_postgres::locked_muc_expiry_repository::PostgresLockedMucExpiryRepository::new_with_time_sources(
                        pool.clone(),
                        muc_time_sources,
                    ),
                ),
            locked_muc_expiry_context: std::sync::OnceLock::new(),
        })
    }
}
