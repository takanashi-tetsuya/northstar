//! Cluster bus, authority, revocation and standalone MUC and session-authority workers.

use crate::node::{adapters::cluster_adapters::PostgresClusterAdapters, ServerNode};
use northstar_cluster::{
    failure_supervisor_context::ClusterFailureSupervisorContext,
    maintenance_context::ClusterMaintenanceContext,
    standalone_muc_maintenance::StandaloneMucMaintenanceContext,
};
use northstar_runtime::workers::{WorkerCriticality, WorkerMode};
use northstar_session_application::session_authority_sweep::SessionAuthoritySweepService;
use northstar_stream::local_routes::session::AccountRevocationRoutes;
use northstar_workflows::session_authority_sweep_repository::PostgresSessionAuthoritySweepRepository;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

pub(super) fn start(state: &Arc<ServerNode>, cancel: &CancellationToken) {
    let worker_registry = state.runtime.workers();
    if state.cluster.is_enabled() {
        let pubsub_transport = Arc::new(state.cluster.pubsub_listener_transport());
        let listener_admission = Arc::new(state.cluster.listener_admission());
        let listener_runtime = Arc::new(cluster_listener_runtime(state));
        let pubsub_cancel = cancel.clone();
        worker_registry.supervise(
            "redis-pubsub",
            WorkerCriticality::Restartable,
            WorkerMode::Continuous,
            Some(std::time::Duration::from_secs(45)),
            cancel.clone(),
            move |heartbeat| {
                northstar_cluster::run_pubsub_listener(
                    Arc::clone(&pubsub_transport),
                    Arc::clone(&listener_admission),
                    Arc::clone(&listener_runtime),
                    pubsub_cancel.clone(),
                    heartbeat,
                )
            },
        );

        let revocation_context = Arc::new(account_revocation_worker_context(state));
        let revocation_cancel = cancel.clone();
        worker_registry.supervise(
            "account-revocations",
            WorkerCriticality::Critical,
            WorkerMode::Continuous,
            Some(std::time::Duration::from_secs(10)),
            cancel.clone(),
            move |heartbeat| {
                northstar_cluster::run_account_revocations(
                    Arc::clone(&revocation_context),
                    revocation_cancel.clone(),
                    heartbeat,
                )
            },
        );

        let maintenance_context = Arc::new(cluster_maintenance_context(state));
        let maintenance_cancel = cancel.clone();
        worker_registry.supervise(
            "cluster-maintenance",
            WorkerCriticality::Restartable,
            WorkerMode::Continuous,
            Some(std::time::Duration::from_secs(90)),
            cancel.clone(),
            move |heartbeat| {
                let maintenance_context = Arc::clone(&maintenance_context);
                let maintenance_cancel = maintenance_cancel.clone();
                async move {
                    northstar_cluster::run_maintenance(
                        maintenance_context,
                        maintenance_cancel,
                        heartbeat,
                    )
                    .await
                }
            },
        );

        let groupchat_repair = Arc::new(
            northstar_cluster::muc_groupchat_repair::ClusterGroupchatRepairContext::<
                PostgresClusterAdapters,
                _,
            > {
                endpoints: state.cluster_muc_delivery_endpoints(),
                delivery: state.muc_delivery_context(),
                repository: northstar_workflows::room_effects::PostgresMucRepository::new(
                    state.pool.clone(),
                ),
            },
        );
        let groupchat_repair_cancel = cancel.clone();
        worker_registry.supervise(
            "muc-groupchat-repair",
            WorkerCriticality::Restartable,
            WorkerMode::Continuous,
            Some(std::time::Duration::from_secs(30)),
            cancel.clone(),
            move |heartbeat| {
                northstar_cluster::muc_groupchat_repair::run(
                    Arc::clone(&groupchat_repair),
                    groupchat_repair_cancel.clone(),
                    heartbeat,
                )
            },
        );

        let private_outbox = Arc::new(
            northstar_cluster::muc_private_outbox::ClusterPrivateOutboxContext::<
                PostgresClusterAdapters,
                _,
            > {
                cluster: state.cluster.clone(),
                endpoints: state.cluster_muc_delivery_endpoints(),
                delivery: state.muc_delivery_context(),
                repository: northstar_workflows::room_effects::PostgresMucRepository::new(
                    state.pool.clone(),
                ),
            },
        );
        let private_outbox_cancel = cancel.clone();
        worker_registry.supervise(
            "muc-private-outbox",
            WorkerCriticality::Restartable,
            WorkerMode::Continuous,
            Some(std::time::Duration::from_secs(30)),
            cancel.clone(),
            move |heartbeat| {
                northstar_cluster::muc_private_outbox::run(
                    Arc::clone(&private_outbox),
                    private_outbox_cancel.clone(),
                    heartbeat,
                )
            },
        );

        let presence_liveness = Arc::new(
            northstar_cluster::presence_liveness::ClusterPresenceLivenessContext {
                sessions: Arc::clone(state.session.live().sessions()),
                repository:
                    northstar_session_postgres::session_liveness_repository::PostgresSessionLivenessRepository::new(
                        state.pool.clone(),
                    ),
            },
        );
        let presence_liveness_cancel = cancel.clone();
        worker_registry.supervise(
            "presence-liveness",
            WorkerCriticality::Restartable,
            WorkerMode::Continuous,
            Some(std::time::Duration::from_secs(180)),
            cancel.clone(),
            move |heartbeat| {
                northstar_cluster::presence_liveness::run(
                    Arc::clone(&presence_liveness),
                    presence_liveness_cancel.clone(),
                    heartbeat,
                )
            },
        );

        let roster_reconcile = Arc::new(
            northstar_cluster::roster_reconcile::ClusterRosterReconcileContext {
                sessions: Arc::clone(state.session.live().sessions()),
                replay: state.session.replay_service.clone(),
                repository:
                    northstar_roster_postgres::reconcile::PostgresRosterReconcileRepository::new(
                        state.pool.clone(),
                    ),
                metrics: Arc::clone(&state.metrics),
                permits: Arc::new(tokio::sync::Semaphore::new(
                    northstar_cluster::roster_reconcile::MAX_CONCURRENT_SUBSCRIPTION_REPLAYS,
                )),
            },
        );
        let roster_reconcile_cancel = cancel.clone();
        worker_registry.supervise(
            "roster-reconcile",
            WorkerCriticality::Restartable,
            WorkerMode::Continuous,
            Some(std::time::Duration::from_secs(120)),
            cancel.clone(),
            move |heartbeat| {
                northstar_cluster::roster_reconcile::run(
                    Arc::clone(&roster_reconcile),
                    roster_reconcile_cancel.clone(),
                    heartbeat,
                )
            },
        );

        let state_policy = Arc::new(cluster_failure_supervisor_context(state));
        let policy_cancel = cancel.clone();
        worker_registry.supervise(
            "cluster-failure-policy",
            WorkerCriticality::Critical,
            WorkerMode::Continuous,
            Some(std::time::Duration::from_secs(15)),
            cancel.clone(),
            move |heartbeat| {
                northstar_cluster::run_failure_supervisor(
                    Arc::clone(&state_policy),
                    policy_cancel.clone(),
                    heartbeat,
                )
            },
        );
    } else {
        let authority_context = Arc::new(
            northstar_cluster::session_authority::StandaloneSessionAuthorityContext {
                locals: state.cluster_maintenance_locals(),
                sweep: session_authority_sweep(state),
            },
        );
        let authority_cancel = cancel.clone();
        worker_registry.supervise(
            "standalone-session-authority",
            WorkerCriticality::Restartable,
            WorkerMode::Continuous,
            Some(std::time::Duration::from_secs(45)),
            cancel.clone(),
            move |heartbeat| {
                northstar_cluster::session_authority::run(
                    Arc::clone(&authority_context),
                    authority_cancel.clone(),
                    heartbeat,
                )
            },
        );
        let maintenance_context = Arc::new(standalone_muc_maintenance_context(state));
        let maintenance_cancel = cancel.clone();
        worker_registry.supervise(
            "standalone-muc-occupancy",
            WorkerCriticality::Restartable,
            WorkerMode::Continuous,
            Some(std::time::Duration::from_secs(45)),
            cancel.clone(),
            move |heartbeat| {
                let maintenance_context = Arc::clone(&maintenance_context);
                let maintenance_cancel = maintenance_cancel.clone();
                async move {
                    northstar_cluster::standalone_muc_maintenance::run(
                        maintenance_context,
                        maintenance_cancel,
                        heartbeat,
                    )
                    .await
                }
            },
        );
    }
}

fn account_revocation_worker_context(
    state: &ServerNode,
) -> northstar_cluster::AccountRevocationWorkerContext<
    northstar_auth_postgres::account_revocation_repository::PostgresAccountRevocationRepository,
> {
    northstar_cluster::AccountRevocationWorkerContext::new(
        state.auth.account_revocation_consumer_service.clone(),
        AccountRevocationRoutes::new(Arc::clone(state.session.live().sessions())),
        state.cluster.account_revocation_authority(),
    )
}

fn cluster_listener_runtime(
    state: &ServerNode,
) -> northstar_cluster::ClusterListenerRuntime<PostgresClusterAdapters> {
    northstar_cluster::ClusterListenerRuntime {
        message_policy: Arc::new(state.cluster_listener_message_policy()),
        dispatch: state.cluster_listener_dispatch(),
        muc_endpoints: state.cluster_muc_delivery_endpoints(),
        muc_delivery: state.muc_delivery_context(),
        mix_caps: state.cluster_listener_mix_caps(),
        blocking: state.cluster_listener_blocking(),
        replay: state.session.replay_service().clone(),
        sm_muc_teardown: state.cluster_listener_sm_muc_teardown(),
        presence_sender: Arc::new(state.cluster.node_delivery()),
        security: Arc::new(state.cluster.listener_security()),
    }
}

fn standalone_muc_maintenance_context(
    state: &ServerNode,
) -> StandaloneMucMaintenanceContext<
    northstar_room_postgres::room::PostgresClusterMucOccupancyMaintenanceRepository,
> {
    StandaloneMucMaintenanceContext::new(
        state.cluster.muc_cluster_node_id().to_owned(),
        northstar_xmpp_types::jid::prepare_domainpart(&format!(
            "conference.{}",
            state.config.domain
        ))
        .expect("configured XMPP domain must form a valid MUC domain"),
        state.cluster_maintenance_locals(),
        state
            .room
            .cluster_muc_occupancy_maintenance_service()
            .clone(),
    )
}

fn session_authority_sweep(
    state: &ServerNode,
) -> SessionAuthoritySweepService<PostgresSessionAuthoritySweepRepository> {
    SessionAuthoritySweepService::new(PostgresSessionAuthoritySweepRepository::new(
        state.pool.clone(),
    ))
}

fn cluster_maintenance_context(
    state: &ServerNode,
) -> ClusterMaintenanceContext<PostgresClusterAdapters> {
    let (control, redis) = state.cluster_maintenance_handles();
    let replay_wake = state.cluster_recovery_replay_wake();
    ClusterMaintenanceContext {
        control,
        session_routes:
            northstar_session_application::session_route_maintenance::SessionRouteRenewalService::new(redis.clone()),
        redis,
        locals: state.cluster_maintenance_locals(),
        direct_spool_wake: state.direct_spool_wake_consumer(replay_wake.clone()),
        replay_wake,
        session_authority: session_authority_sweep(state),
        cluster_authority: state.session.cluster_authority_service().clone(),
        muc_occupancy: state.room.cluster_muc_occupancy_maintenance_service().clone(),
    }
}

fn cluster_failure_supervisor_context(
    state: &ServerNode,
) -> ClusterFailureSupervisorContext<PostgresClusterAdapters> {
    ClusterFailureSupervisorContext {
        authority: state.cluster.failure_supervisor_authority(),
        authority_service: northstar_session_application::cluster_authority::ClusterAuthorityService::new(
            northstar_session_postgres::cluster_authority_repository::PostgresClusterAuthorityRepository::new(
                state.pool.clone(),
            ),
        ),
        replay_maintenance:
            northstar_session_application::cluster_replay_maintenance::ClusterReplayMaintenanceService::new(
                northstar_session_postgres::cluster_replay_maintenance_repository::PostgresClusterReplayMaintenanceRepository::new(
                    state.pool.clone(),
                ),
            ),
        route_maintenance: northstar_session_application::cluster_session_route_maintenance::ClusterSessionRouteMaintenanceService::new(
            northstar_session_postgres::cluster_session_route_maintenance_repository::PostgresClusterSessionRouteMaintenanceRepository::new(
                state.pool.clone(),
            ),
        ),
    }
}
