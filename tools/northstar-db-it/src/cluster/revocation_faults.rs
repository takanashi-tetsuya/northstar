//! ARCH-CLU: the account revocation worker of each process instance, run
//! under the critical-worker supervisor as the node registers it, against the
//! committed per-instance queue.

use super::fixture::*;
use dashmap::DashMap;
use northstar_auth_application::account_revocation_consumer::AccountRevocationConsumerService;
use northstar_auth_postgres::account_revocation_repository::PostgresAccountRevocationRepository;
use northstar_cluster::test_support::{ClusterHealthFixture, ClusterHealthState};
use northstar_cluster::AccountRevocationWorkerContext;
use northstar_runtime::workers::{WorkerCriticality, WorkerMode, WorkerRegistry};
use northstar_security::cluster_bus::ClusterFailurePolicy::FailClosed;
use northstar_security::cluster_keys::ClusterReadinessAuthority;
use northstar_stream::local_routes::session::{
    test_online_session, AccountRevocationRoutes, OnlineSession,
};
use northstar_stream::transport::TerminationReason;
use sqlx::PgPool;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

type Sessions = Arc<DashMap<String, OnlineSession>>;

fn sessions(routes: &[(&str, Uuid, i64)]) -> Sessions {
    let sessions = Arc::new(DashMap::new());
    for (full_jid, user_id, generation) in routes {
        let (session, receiver) =
            test_online_session(*user_id, *generation, Uuid::new_v4(), "fixture", 4);
        // The fixture holds no socket; the queue stays open for the test.
        std::mem::forget(receiver);
        sessions.insert((*full_jid).to_owned(), session);
    }
    sessions
}

fn routable(sessions: &Sessions, full_jid: &str) -> bool {
    sessions
        .get(full_jid)
        .expect("fixture route")
        .routable
        .load(Ordering::Acquire)
}

fn terminated_for(sessions: &Sessions, full_jid: &str) -> Option<TerminationReason> {
    let session = sessions.get(full_jid).expect("fixture route");
    session
        .disconnect
        .is_cancelled()
        .then(|| session.termination.reason())
}

/// Register the worker exactly as src/node/workers/cluster.rs does: critical,
/// continuous, a ten-second heartbeat limit. Its notification handle is never
/// signalled, so only the one-second poll can find committed revocations.
fn supervise(
    registry: &Arc<WorkerRegistry>,
    name: &'static str,
    pool: &PgPool,
    health: &ClusterHealthFixture,
    authority: &ClusterReadinessAuthority,
    sessions: &Sessions,
    cancel: &CancellationToken,
) {
    let context = Arc::new(AccountRevocationWorkerContext::new(
        AccountRevocationConsumerService::new(PostgresAccountRevocationRepository::new(
            pool.clone(),
        )),
        AccountRevocationRoutes::new(Arc::clone(sessions)),
        health.revocation_authority(authority, Arc::new(tokio::sync::Notify::new())),
    ));
    let worker_cancel = cancel.clone();
    registry.supervise(
        name,
        WorkerCriticality::Critical,
        WorkerMode::Continuous,
        Some(Duration::from_secs(10)),
        cancel.clone(),
        move |heartbeat| {
            northstar_cluster::run_account_revocations(
                Arc::clone(&context),
                worker_cancel.clone(),
                heartbeat,
            )
        },
    );
}

async fn until(what: &str, limit: Duration, mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(limit, async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what} did not happen within {limit:?}"));
}

async fn queued(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM account_revocation_outbox WHERE user_id=$1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn both_nodes_revoke_a_password_change_by_polling_without_notifications() {
    let schema = Schema::create("cluster_revoke_poll").await;
    let pool = schema.pool.clone();
    let nodes = [
        claim_node(&pool, "node-a").await,
        claim_node(&pool, "node-b").await,
    ];
    let alice = user(&pool, "alice").await;
    let bob = user(&pool, "bob").await;
    let generation = alice.auth_generation;
    let registry = WorkerRegistry::new();
    let cancel = CancellationToken::new();
    let mut node_sessions = Vec::new();
    let mut healths = Vec::new();
    for (node, name) in nodes
        .iter()
        .zip(["revocations-node-a", "revocations-node-b"])
    {
        let routes = sessions(&[
            ("alice@local.test/Phone", alice.id, generation),
            ("bob@local.test/Phone", bob.id, bob.auth_generation),
        ]);
        let health = ClusterHealthFixture::healthy(FailClosed);
        supervise(&registry, name, &pool, &health, node, &routes, &cancel);
        node_sessions.push(routes);
        healths.push(health);
    }

    // The account change and one queue row per process instance commit in
    // one transaction; the worker learns of it only through its poll.
    northstar_auth_postgres::users::change_password(
        &pool,
        alice.id,
        "Replacement password for test!97",
        4096,
        false,
    )
    .await
    .unwrap();
    for routes in &node_sessions {
        until("alice's old route revoked", Duration::from_secs(10), || {
            !routable(routes, "alice@local.test/Phone")
        })
        .await;
        assert_eq!(
            terminated_for(routes, "alice@local.test/Phone"),
            Some(TerminationReason::CredentialRevoked)
        );
        assert!(routable(routes, "bob@local.test/Phone"));
    }
    // Each instance acknowledged its exact revision after revoking.
    tokio::time::timeout(Duration::from_secs(10), async {
        while queued(&pool, alice.id).await != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("both instances acknowledged their revisions");
    for health in &healths {
        assert_eq!(health.state(), ClusterHealthState::Healthy);
    }
    assert!(registry.critical_failure().is_none());
    assert!(registry.readiness_error().is_none());
    cancel.cancel();
    let _ = registry
        .shutdown_and_join(&cancel, Duration::from_secs(5))
        .await;
    schema.drop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn unreadable_revocation_queue_fences_routes_then_stops_the_critical_worker() {
    let schema = Schema::create("cluster_revoke_timeout").await;
    let pool = schema.pool.clone();
    let node = claim_node(&pool, "node-a").await;
    let alice = user(&pool, "alice").await;
    let bob = user(&pool, "bob").await;
    let routes = sessions(&[
        ("alice@local.test/Phone", alice.id, alice.auth_generation),
        ("bob@local.test/Phone", bob.id, bob.auth_generation),
    ]);
    let health = ClusterHealthFixture::healthy(FailClosed);

    // Every read of the queue waits behind this lock.
    let mut blocker = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE account_revocation_outbox IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    let registry = WorkerRegistry::new();
    let cancel = CancellationToken::new();
    let started = Instant::now();
    supervise(
        &registry,
        "revocations-node-a",
        &pool,
        &health,
        &node,
        &routes,
        &cancel,
    );
    crate::support::blocked_backend(&pool, blocker_pid).await;

    // The read exceeds its two-second budget: every local route is fenced
    // and the cluster requires shutdown, before any heartbeat limit.
    until("local routes fenced", Duration::from_secs(8), || {
        !routable(&routes, "alice@local.test/Phone") && !routable(&routes, "bob@local.test/Phone")
    })
    .await;
    let fenced_after = started.elapsed();
    assert!(
        fenced_after >= Duration::from_secs(2),
        "fenced after {fenced_after:?}"
    );
    assert_eq!(
        terminated_for(&routes, "bob@local.test/Phone"),
        Some(TerminationReason::Shutdown)
    );
    assert_eq!(health.state(), ClusterHealthState::ShutdownRequired);
    assert!(health.readiness_error().is_some());

    // Three consecutive failures stop the critical worker and cancel the
    // service, within the ten-second heartbeat limit.
    tokio::time::timeout(Duration::from_secs(15), cancel.cancelled())
        .await
        .expect("the critical worker cancelled the service");
    let failure = registry
        .critical_failure()
        .expect("critical failure recorded");
    assert!(failure.contains("revocations-node-a"), "{failure}");
    assert!(failure.contains("time budget"), "{failure}");
    blocker.rollback().await.unwrap();
    let _ = registry
        .shutdown_and_join(&cancel, Duration::from_secs(5))
        .await;
    schema.drop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn blocked_revocation_ack_revokes_first_then_fences_every_route() {
    let schema = Schema::create("cluster_revoke_ack").await;
    let pool = schema.pool.clone();
    let node = claim_node(&pool, "node-a").await;
    let alice = user(&pool, "alice").await;
    let bob = user(&pool, "bob").await;
    let routes = sessions(&[
        ("alice@local.test/Phone", alice.id, alice.auth_generation),
        ("bob@local.test/Phone", bob.id, bob.auth_generation),
    ]);
    let health = ClusterHealthFixture::healthy(FailClosed);

    // The revocation commits, and its queue row is held, so the worker can
    // read it but its exact-revision ACK waits.
    northstar_auth_postgres::users::change_password(
        &pool,
        alice.id,
        "Replacement password for test!97",
        4096,
        false,
    )
    .await
    .unwrap();
    let mut blocker = pool.begin().await.unwrap();
    let held: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM (SELECT 1 FROM account_revocation_outbox
          WHERE user_id=$1 FOR UPDATE) AS held",
    )
    .bind(alice.id)
    .fetch_one(&mut *blocker)
    .await
    .unwrap();
    assert_eq!(held, 1);
    let blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    let registry = WorkerRegistry::new();
    let cancel = CancellationToken::new();
    supervise(
        &registry,
        "revocations-node-a",
        &pool,
        &health,
        &node,
        &routes,
        &cancel,
    );
    crate::support::blocked_backend(&pool, blocker_pid).await;

    // The route is revoked before the ACK is attempted.
    assert_eq!(
        terminated_for(&routes, "alice@local.test/Phone"),
        Some(TerminationReason::CredentialRevoked)
    );
    until("every local route fenced", Duration::from_secs(8), || {
        !routable(&routes, "bob@local.test/Phone")
    })
    .await;
    assert_eq!(
        terminated_for(&routes, "bob@local.test/Phone"),
        Some(TerminationReason::Shutdown)
    );
    assert_eq!(health.state(), ClusterHealthState::ShutdownRequired);
    // The revision is not acknowledged while the row is held.
    assert_eq!(queued(&pool, alice.id).await, 1);
    cancel.cancel();
    let _ = registry
        .shutdown_and_join(&cancel, Duration::from_secs(5))
        .await;
    // The abandoned ACK statement still waits in its backend and deletes the
    // exact revision once the lock is free. That is safe only because the
    // route was revoked before the ACK was sent.
    blocker.rollback().await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while queued(&pool, alice.id).await != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the abandoned ACK completed");
    schema.drop().await;
}
