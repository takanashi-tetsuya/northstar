//! The composition of C2S session finalization: the node services the
//! stream-owned orchestrator drives, bound to their root implementations.

use crate::node::adapters::muc_delivery::MucDeliveryContext;
use crate::node::ServerNode;
use crate::node::{
    adapters::session_cleanup_bookkeeping::SessionCleanupBookkeeping,
    adapters::session_cleanup_mix::SessionCleanupMix,
    adapters::session_cleanup_muc_departure::SessionCleanupPgMucDeparture,
    adapters::session_cleanup_rooms::SessionCleanupRooms,
    adapters::session_cleanup_sm::SessionCleanupSm,
    adapters::session_cleanup_sm_revoker::SessionCleanupSmRevoker,
    adapters::session_cleanup_unavailable::AppSessionCleanupUnavailable,
};
use anyhow::Result;
use northstar_cluster::{ClusterMucDeparture, ClusterSessionRouteRelease};
use northstar_room_application::muc_service::{
    ClusterMucTransitionOutcome, CommittedRoomRetirement, MucRoomIncarnation,
};
use northstar_room_core::occupancy::MucOccupantRoute;
use northstar_runtime::workers::WorkerRegistry;
use northstar_session_application::sm::SmSessionSnapshot;
use northstar_session_application::sm_capacity::SmCapacityLease;
use northstar_session_application::sm_teardown_presence::{
    TerminalPresenceAudience, TerminalPresenceRequest,
};
use northstar_session_application::SessionCleanupAccount;
use northstar_stream::local_routes::muc::{MucOccupant, SuspendedMucEndpoint};
use northstar_stream::session_cleanup::local::SessionCleanupLocal;
use northstar_stream::session_cleanup::service::{
    SessionCleanupPorts, SessionCleanupService, TerminalPresenceCleanup,
};
use std::sync::Arc;
use uuid::Uuid;

/// The root services a session finalization drives.
pub struct SessionCleanupAdapters {
    sm: SessionCleanupSm,
    sm_revoker: SessionCleanupSmRevoker,
    rooms: SessionCleanupRooms,
    muc_delivery: MucDeliveryContext,
    muc_departure: ClusterMucDeparture,
    pg_muc_departure: Option<SessionCleanupPgMucDeparture>,
    unavailable: AppSessionCleanupUnavailable,
    mix: SessionCleanupMix,
    route_release: ClusterSessionRouteRelease,
    bookkeeping: SessionCleanupBookkeeping,
    stream_credentials: northstar_auth_postgres::issuance::StreamCredentialAuthority,
}

impl ServerNode {
    pub(crate) fn compose_session_cleanup(&self) -> SessionCleanupService<SessionCleanupAdapters> {
        let sm = self.session_cleanup_sm();
        let sm_revoker = self.session_cleanup_sm_revoker();
        let local = self.session_cleanup_local();
        let rooms = self.session_cleanup_rooms();
        let muc_delivery = self.muc_delivery_context();
        let muc_departure = self.session_cleanup_muc_departure();
        let pg_muc_departure = self.session_cleanup_pg_muc_departure();
        let unavailable = self.session_cleanup_unavailable();
        let mix = self.session_cleanup_mix();
        let route_release = self.session_cleanup_route_release();
        let bookkeeping = self.session_cleanup_bookkeeping();
        SessionCleanupService::new(
            local,
            SessionCleanupAdapters {
                sm,
                sm_revoker,
                rooms,
                muc_delivery,
                muc_departure,
                pg_muc_departure,
                unavailable,
                mix,
                route_release,
                bookkeeping,
                stream_credentials: self.auth.stream_credentials.clone(),
            },
        )
    }

    pub(crate) fn session_cleanup_local(&self) -> SessionCleanupLocal {
        SessionCleanupLocal::new(
            Arc::clone(self.session.live().sessions()),
            Arc::clone(&self.room.muc_occupants),
            Arc::clone(&self.room.suspended_muc_sessions),
            Arc::clone(self.session.live().caps_effect_dispatcher()),
            Arc::clone(self.session.live().caps_by_jid()),
            Arc::clone(self.session.live().pending_caps()),
            Arc::clone(&self.metrics.active_sessions),
        )
    }
}

impl SessionCleanupPorts for SessionCleanupAdapters {
    async fn snapshot_suspended_muc_for_disconnect(
        &self,
        connection_id: Uuid,
        endpoints: &[Arc<SuspendedMucEndpoint>],
        snapshot: &mut SmSessionSnapshot,
    ) -> Result<()> {
        self.sm
            .snapshot_suspended_muc_for_disconnect(connection_id, endpoints, snapshot)
            .await
    }

    async fn seal_suspended_muc_endpoints(
        &self,
        connection_id: Uuid,
        endpoints: &[Arc<SuspendedMucEndpoint>],
    ) {
        self.sm
            .seal_suspended_muc_endpoints(connection_id, endpoints)
            .await;
    }

    fn mark_memory_invariant_failure(&self) {
        self.sm.mark_memory_invariant_failure();
    }

    async fn suspend_exact_session(
        &self,
        session_id: Uuid,
        connection_id: Uuid,
        account: &SessionCleanupAccount,
        snapshot: &SmSessionSnapshot,
        ttl_seconds: u64,
    ) -> Result<bool> {
        self.sm
            .suspend_exact_session(session_id, connection_id, account, snapshot, ttl_seconds)
            .await
    }

    async fn mark_suspended_muc_durable(
        &self,
        connection_id: Uuid,
        endpoints: Vec<Arc<SuspendedMucEndpoint>>,
    ) -> bool {
        self.sm
            .mark_suspended_muc_durable(connection_id, endpoints)
            .await
    }

    fn queue_promotion(
        &self,
        connection_id: Uuid,
        session_id: Uuid,
        endpoints: Vec<Arc<SuspendedMucEndpoint>>,
        capacity: SmCapacityLease,
    ) -> bool {
        self.sm
            .queue_promotion(connection_id, session_id, endpoints, capacity)
    }

    fn queue_suspension(
        &self,
        account: SessionCleanupAccount,
        connection_id: Uuid,
        session_id: Uuid,
        snapshot: SmSessionSnapshot,
        ttl_seconds: u64,
        endpoints: Vec<Arc<SuspendedMucEndpoint>>,
        capacity: SmCapacityLease,
    ) -> bool {
        self.sm.queue_suspension(
            account,
            connection_id,
            session_id,
            snapshot,
            ttl_seconds,
            endpoints,
            capacity,
        )
    }

    async fn revoke_session(&self, session_id: Uuid) -> Result<()> {
        self.sm.revoke_session(session_id).await
    }

    async fn revoke_session_with_teardown(&self, session_id: Uuid) -> Result<()> {
        self.sm_revoker.revoke_with_teardown(session_id).await
    }

    async fn release_live_session(&self, connection_id: Uuid) -> Result<bool> {
        self.sm.release_live_session(connection_id).await
    }

    async fn revoke_stream_credential(&self, connection_id: Uuid) -> Result<bool> {
        self.stream_credentials.revoke(connection_id).await
    }

    async fn release_exact_local_session_route(
        &self,
        full_jid: &str,
        connection_id: Uuid,
    ) -> Result<()> {
        self.route_release
            .release_exact_local_session_route(full_jid, connection_id)
            .await
    }

    async fn disconnect_mix_presence(
        &self,
        user_id: Uuid,
        actor_bare: &str,
        actor_full: &str,
    ) -> Result<()> {
        northstar_mix_xmpp::presence::disconnect_mix_presence(
            &self.mix, user_id, actor_bare, actor_full,
        )
        .await
    }

    fn pg_muc_authoritative(&self) -> bool {
        self.pg_muc_departure.is_some()
    }

    async fn leave_pg_muc_exact(
        &self,
        room_jid: &str,
        departed: &MucOccupant,
    ) -> Result<Option<ClusterMucTransitionOutcome>> {
        match &self.pg_muc_departure {
            Some(departure) => departure.leave_exact(room_jid, departed).await,
            None => Ok(None),
        }
    }

    async fn publish_local_muc_departure(
        &self,
        departed: &MucOccupant,
        was_last: bool,
    ) -> Result<()> {
        self.muc_departure
            .publish_local_departure(departed, was_last)
            .await
    }

    async fn deliver_to_muc_occupant(&self, occupant: &MucOccupant, stanza: String) -> bool {
        self.muc_delivery
            .deliver_to_muc_occupant(occupant, stanza)
            .await
    }

    async fn departed_room(
        &self,
        room_jid: &str,
        route: &MucOccupantRoute,
    ) -> Result<Option<MucRoomIncarnation>> {
        self.rooms.departed_room(room_jid, route).await
    }

    async fn delete_temporary_room(
        &self,
        room: MucRoomIncarnation,
    ) -> Result<Option<CommittedRoomRetirement>> {
        self.rooms.delete_temporary_room(room).await
    }

    async fn clear_active_privacy_session(&self, user_id: Uuid, connection_id: Uuid) -> Result<()> {
        self.bookkeeping
            .clear_active_privacy_session(user_id, connection_id)
            .await
    }

    fn finalization_started(&self) {
        self.bookkeeping.finalization_started();
    }

    fn finalization_failed(&self, failures: usize) {
        self.bookkeeping.finalization_failed(failures);
    }

    fn worker_registry(&self) -> &WorkerRegistry {
        self.bookkeeping.worker_registry()
    }
}

impl TerminalPresenceCleanup for SessionCleanupAdapters {
    async fn capture_terminal_presence(
        &self,
        request: TerminalPresenceRequest<'_>,
    ) -> Result<Option<TerminalPresenceAudience>> {
        self.unavailable.capture(request).await
    }

    async fn publish_terminal_presence(&self, audience: TerminalPresenceAudience) -> Result<()> {
        self.unavailable.publish(audience).await
    }
}
