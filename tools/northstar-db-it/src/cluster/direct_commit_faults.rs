//! ARCH-CLU-DEGRADE: the direct-commit transition gate and PostgreSQL fence,
//! the outcome of a COMMIT or rollback cut short, degraded admission, the
//! recovery barrier and the durable wake another node claims.

use super::commit_cut_proxy::{CommitCut, CommitCutProxy};
use super::fixture::*;
use northstar_cluster::test_support::{
    ClusterHealthFixture, ClusterHealthState, ClusterRecoveryAttempt,
};
use northstar_message_application::direct_commit::ExecutionOutcome;
use northstar_message_application::direct_spool_wake::DirectSpoolWakeService;
use northstar_message_application::messaging::MessageService;
use northstar_message_core::{DirectPostCommitMode, DirectSpoolEligibility, MessageCommit};
use northstar_message_postgres::direct_spool_wake::PostgresDirectSpoolWakeRepository;
use northstar_security::cluster_bus::ClusterFailurePolicy::{DurableDirectOnly, FailClosed};
use northstar_security::cluster_keys::ClusterReadinessAuthority;
use northstar_session_postgres::cluster_keys::recovery_replay_cutoff_after_direct_commits;
use northstar_time::{DateTime, Utc};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// Hold node-b's wake row of `recipient`. A direct commit records a wake for
/// every live node after its fence, so it waits here between the fence and
/// COMMIT.
async fn hold_wake_row(pool: &PgPool, recipient: Uuid) -> (Transaction<'static, Postgres>, i32) {
    sqlx::query("SELECT northstar_record_direct_spool_wake($1,$2)")
        .bind(DOMAIN)
        .bind(recipient)
        .execute(pool)
        .await
        .unwrap();
    let mut blocker = pool.begin().await.unwrap();
    let held: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM (SELECT 1 FROM direct_spool_wake_outbox
          WHERE xmpp_domain=$1 AND node_id='node-b' AND recipient_id=$2 FOR UPDATE) AS held",
    )
    .bind(DOMAIN)
    .bind(recipient)
    .fetch_one(&mut *blocker)
    .await
    .unwrap();
    assert_eq!(held, 1);
    let pid = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    (blocker, pid)
}

type CommitResult =
    Result<northstar_message_core::DirectPersonalMessageAdmission, Option<ExecutionOutcome>>;

fn spawn_commit(
    pool: &PgPool,
    health: &ClusterHealthFixture,
    authority: &ClusterReadinessAuthority,
    message: &DirectMessage,
    eligibility: DirectSpoolEligibility,
) -> (
    tokio::task::JoinHandle<CommitResult>,
    std::sync::Arc<CommitWitness>,
) {
    let repository = repository(pool, health.admission(authority.clone()));
    let witness = std::sync::Arc::new(CommitWitness::default());
    let message = message.clone();
    let task_witness = std::sync::Arc::clone(&witness);
    let task =
        tokio::spawn(async move { message.commit(repository, eligibility, &task_witness).await });
    (task, witness)
}

fn spawn_barrier(
    pool: &PgPool,
    authority: &ClusterReadinessAuthority,
) -> tokio::task::JoinHandle<anyhow::Result<DateTime<Utc>>> {
    let pool = pool.clone();
    let authority = authority.clone();
    tokio::spawn(
        async move { recovery_replay_cutoff_after_direct_commits(&pool, &authority).await },
    )
}

/// What the C2S and S2S workflows do after a COMMIT of unknown outcome:
/// release the message's own initial live reservation, if it was stored.
async fn rearm_unconfirmed(
    pool: &PgPool,
    health: &ClusterHealthFixture,
    authority: &ClusterReadinessAuthority,
    message: &DirectMessage,
) {
    let service = MessageService::new(repository(pool, health.admission(authority.clone())), false);
    let mut claim = Some(message.delivery_id);
    service
        .rearm_unrouted_live_direct(message.recipient, message.delivery_id, &mut claim)
        .await;
}

async fn database_now(pool: &PgPool) -> DateTime<Utc> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn health_transition_and_recovery_barrier_wait_for_a_fenced_direct_commit() {
    let schema = Schema::create("cluster_gate").await;
    let pool = schema.pool.clone();
    let node_a = claim_node(&pool, "node-a").await;
    let _node_b = claim_node(&pool, "node-b").await;
    let alice = user(&pool, "alice").await;
    let bob = user(&pool, "bob").await;
    let health = ClusterHealthFixture::healthy(DurableDirectOnly);

    // A Live commit stops between its fence and COMMIT.
    let (blocker, blocker_pid) = hold_wake_row(&pool, bob.id).await;
    let first = DirectMessage::new(&alice, &bob, "gate-first");
    let (commit, witness) = spawn_commit(
        &pool,
        &health,
        &node_a,
        &first,
        DirectSpoolEligibility::Eligible,
    );
    let direct_pid = crate::support::blocked_backend(&pool, blocker_pid).await;

    // Redis fails meanwhile: the transition is pending, new work is frozen,
    // and readiness reports it, but the published state waits for COMMIT.
    health.redis_command_failed(&anyhow::anyhow!("injected Redis command failure"));
    assert!(health.transition_pending());
    assert_eq!(health.published_state(), ClusterHealthState::Healthy);
    assert!(health.readiness_error().is_some());
    let frozen = health.admission(node_a.clone());
    assert!(frozen
        .begin_direct_commit_turn(DirectSpoolEligibility::Eligible)
        .is_err());
    assert!(frozen
        .check_direct_eligibility(DirectSpoolEligibility::Eligible)
        .is_err());

    // The recovery barrier queues behind the commit's shared fence rows.
    let barrier = spawn_barrier(&pool, &node_a);
    let barrier_pid = crate::support::blocked_backend(&pool, direct_pid).await;
    assert_ne!(barrier_pid, blocker_pid);
    let released_at = database_now(&pool).await;
    blocker.commit().await.unwrap();

    let admitted = commit.await.unwrap().expect("the fenced commit completes");
    assert_eq!(
        admitted.commit,
        MessageCommit::Stored {
            archive_written: true,
            post_commit: northstar_message_core::MessagePostCommit::RouteLocalDelivery {
                recipient_id: bob.id,
                delivery_id: first.delivery_id,
            },
        }
    );
    // Admitted live, but the transition published before routing: the
    // committed row may only be spooled.
    assert_eq!(witness.admitted_mode(), Some(DirectPostCommitMode::Live));
    assert_eq!(witness.knowledge(), CommitKnowledge::ReceiptKnown);
    assert_eq!(admitted.mode, DirectPostCommitMode::SpoolOnly);
    assert!(!health.transition_pending());
    assert_eq!(
        health.published_state(),
        ClusterHealthState::DurableDirectOnly
    );
    assert_eq!(projections(&pool, &first).await, (1, 1, 2));
    let cutoff = barrier.await.unwrap().unwrap();
    assert!(
        cutoff > released_at,
        "the barrier's cutoff precedes the commit it waited for"
    );

    // durable_direct_only: an eligible message is spooled without a live
    // reservation; a live-only one is refused before any write.
    let spooled = DirectMessage::new(&alice, &bob, "gate-spooled");
    let witness = CommitWitness::default();
    let degraded = repository(&pool, health.admission(node_a.clone()));
    let admitted = spooled
        .commit(degraded.clone(), DirectSpoolEligibility::Eligible, &witness)
        .await
        .unwrap();
    assert_eq!(admitted.mode, DirectPostCommitMode::SpoolOnly);
    assert_eq!(admitted.live_claim_id, None);
    assert_eq!(
        witness.admitted_mode(),
        Some(DirectPostCommitMode::SpoolOnly)
    );
    assert_eq!(projections(&pool, &spooled).await, (1, 1, 2));
    let live_only = DirectMessage::new(&alice, &bob, "gate-live-only");
    let witness = CommitWitness::default();
    assert!(matches!(
        live_only
            .commit(degraded.clone(), DirectSpoolEligibility::LiveOnly, &witness)
            .await,
        Err(Some(ExecutionOutcome::PreCommitFailure))
    ));
    assert_eq!(witness.knowledge(), CommitKnowledge::NoCommitRequested);
    assert_eq!(projections(&pool, &live_only).await.0, 0);
    assert_eq!(projections(&pool, &live_only).await.1, 0);

    // Recovery waits for an active turn, then restores live admission.
    let (turn, _) = health
        .admission(node_a.clone())
        .begin_direct_commit_turn(DirectSpoolEligibility::Eligible)
        .unwrap();
    assert_eq!(
        health.recover().unwrap(),
        ClusterRecoveryAttempt::DeferredForDirectCommits
    );
    assert!(health.readiness_error().is_some());
    drop(turn);
    assert_eq!(health.published_state(), ClusterHealthState::Reconciling);
    assert_eq!(health.recover().unwrap(), ClusterRecoveryAttempt::Complete);
    assert_eq!(health.state(), ClusterHealthState::Healthy);
    let live = DirectMessage::new(&alice, &bob, "gate-live");
    let witness = CommitWitness::default();
    let admitted = live
        .commit(
            repository(&pool, health.admission(node_a.clone())),
            DirectSpoolEligibility::LiveOnly,
            &witness,
        )
        .await
        .unwrap();
    assert_eq!(admitted.mode, DirectPostCommitMode::Live);
    assert_eq!(admitted.live_claim_id, Some(live.delivery_id));
    schema.drop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn cancelled_or_terminated_fenced_transaction_rolls_back_and_releases_its_fence() {
    let schema = Schema::create("cluster_cancel").await;
    let pool = schema.pool.clone();
    let node_a = claim_node(&pool, "node-a").await;
    let _node_b = claim_node(&pool, "node-b").await;
    let alice = user(&pool, "alice").await;
    let bob = user(&pool, "bob").await;
    let health = ClusterHealthFixture::healthy(FailClosed);

    for signal in ["pg_cancel_backend", "pg_terminate_backend"] {
        let (blocker, blocker_pid) = hold_wake_row(&pool, bob.id).await;
        let message = DirectMessage::new(&alice, &bob, signal);
        let commit_pool = schema.pool_via(signal, None).await;
        let (commit, witness) = spawn_commit(
            &commit_pool,
            &health,
            &node_a,
            &message,
            DirectSpoolEligibility::Eligible,
        );
        let direct_pid = crate::support::blocked_backend(&pool, blocker_pid).await;
        assert_eq!(direct_pid, backend_of(&pool, signal).await);
        health.redis_command_failed(&anyhow::anyhow!("injected Redis command failure"));
        assert!(health.transition_pending());
        let barrier = spawn_barrier(&pool, &node_a);
        crate::support::blocked_backend(&pool, direct_pid).await;

        let signalled: bool =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {signal}($1)")))
                .bind(direct_pid)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(signalled);

        // The statement failed before COMMIT: the outcome is known, the
        // transaction rolled back and its shared fence rows are free while
        // the wake row is still held.
        assert!(matches!(
            commit.await.unwrap(),
            Err(Some(ExecutionOutcome::PreCommitFailure))
        ));
        assert_eq!(witness.knowledge(), CommitKnowledge::NoCommitRequested);
        barrier
            .await
            .unwrap()
            .expect("the barrier passes the aborted fence");
        assert_eq!(projections(&pool, &message).await.0, 0);
        assert_eq!(projections(&pool, &message).await.1, 0);
        assert!(!health.transition_pending());
        assert_eq!(health.published_state(), ClusterHealthState::FailClosed);
        // fail_closed refuses new direct work, spoolable or not.
        let refused = CommitWitness::default();
        assert!(matches!(
            DirectMessage::new(&alice, &bob, &format!("{signal}-refused"))
                .commit(
                    repository(&pool, health.admission(node_a.clone())),
                    DirectSpoolEligibility::Eligible,
                    &refused
                )
                .await,
            Err(Some(ExecutionOutcome::PreCommitFailure))
        ));
        blocker.rollback().await.unwrap();
        commit_pool.close().await;
        assert_eq!(health.recover().unwrap(), ClusterRecoveryAttempt::Complete);

        // Nothing was stored, so the same message is admitted afresh.
        let witness = CommitWitness::default();
        let admitted = message
            .commit(
                repository(&pool, health.admission(node_a.clone())),
                DirectSpoolEligibility::Eligible,
                &witness,
            )
            .await
            .unwrap();
        assert!(
            matches!(admitted.commit, MessageCommit::Stored { .. }),
            "{signal}"
        );
    }
    schema.drop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn connection_lost_before_commit_reached_postgres_is_unknown_and_rolled_back() {
    let schema = Schema::create("cluster_cut_before").await;
    let pool = schema.pool.clone();
    let node_a = claim_node(&pool, "node-a").await;
    let _node_b = claim_node(&pool, "node-b").await;
    let alice = user(&pool, "alice").await;
    let bob = user(&pool, "bob").await;
    let health = ClusterHealthFixture::healthy(FailClosed);
    let proxy = CommitCutProxy::start(Schema::upstream()).await;
    let commit_pool = schema
        .pool_via("commit-cut-before", Some(proxy.address()))
        .await;

    let message = DirectMessage::new(&alice, &bob, "cut-before");
    let cut = proxy.arm(CommitCut::BeforeServer);
    let witness = CommitWitness::default();
    let result = message
        .commit(
            repository(&commit_pool, health.admission(node_a.clone())),
            DirectSpoolEligibility::Eligible,
            &witness,
        )
        .await;
    cut.await.expect("the proxy cut a COMMIT");
    // The caller entered COMMIT and never learned its result.
    assert!(matches!(result, Err(Some(ExecutionOutcome::Unknown))));
    assert_eq!(witness.knowledge(), CommitKnowledge::CommitCallEntered);
    assert!(witness.stored());

    // PostgreSQL never received COMMIT: once the backend has gone, nothing
    // of the message exists and its fence is free.
    backend_gone(&pool, "commit-cut-before").await;
    assert_eq!(projections(&pool, &message).await, (0, 0, 0));
    // Releasing the reservation an unknown COMMIT may have stored finds no
    // row and records no wake.
    rearm_unconfirmed(&pool, &health, &node_a, &message).await;
    assert_eq!(projections(&pool, &message).await, (0, 0, 0));
    recovery_replay_cutoff_after_direct_commits(&pool, &node_a)
        .await
        .unwrap();
    // The dropped turn left the health gate idle.
    assert!(!health.transition_pending());
    assert_eq!(health.state(), ClusterHealthState::Healthy);

    // A retry of the same message is admitted afresh.
    let witness = CommitWitness::default();
    let admitted = message
        .commit(
            repository(&pool, health.admission(node_a.clone())),
            DirectSpoolEligibility::Eligible,
            &witness,
        )
        .await
        .unwrap();
    assert!(matches!(admitted.commit, MessageCommit::Stored { .. }));
    commit_pool.close().await;
    schema.drop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn reply_lost_after_commit_is_unknown_but_durable_and_another_node_claims_its_wake() {
    let schema = Schema::create("cluster_cut_after").await;
    let pool = schema.pool.clone();
    let node_a = claim_node(&pool, "node-a").await;
    let node_b = claim_node(&pool, "node-b").await;
    let alice = user(&pool, "alice").await;
    let bob = user(&pool, "bob").await;
    let health = ClusterHealthFixture::healthy(FailClosed);
    let proxy = CommitCutProxy::start(Schema::upstream()).await;
    let commit_pool = schema
        .pool_via("commit-cut-after", Some(proxy.address()))
        .await;

    let message = DirectMessage::new(&alice, &bob, "cut-after");
    let cut = proxy.arm(CommitCut::AfterServer);
    let witness = CommitWitness::default();
    let result = message
        .commit(
            repository(&commit_pool, health.admission(node_a.clone())),
            DirectSpoolEligibility::Eligible,
            &witness,
        )
        .await;
    cut.await.expect("the proxy cut a COMMIT reply");
    // The caller sees exactly what it saw when COMMIT never arrived.
    assert!(matches!(result, Err(Some(ExecutionOutcome::Unknown))));
    assert_eq!(witness.knowledge(), CommitKnowledge::CommitCallEntered);
    assert!(!health.transition_pending());

    // PostgreSQL committed: the spool row, the admission and one wake for
    // each live node exist.
    assert_eq!(projections(&pool, &message).await, (1, 1, 2));
    // The row also keeps the initial live reservation that nothing will
    // route. Replay skips a claimed row for its 60 seconds, after which a
    // node that already found the queue non-empty waits 300 seconds.
    let reserved: (Option<Uuid>, bool) = sqlx::query_as(
        "SELECT delivery_claim_id,delivery_claim_expires_at>clock_timestamp()+interval '30 seconds'
           FROM offline_messages WHERE id=$1",
    )
    .bind(message.delivery_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(reserved, (Some(message.delivery_id), true));
    let revisions_before: Vec<Uuid> = sqlx::query_scalar(
        "SELECT revision FROM direct_spool_wake_outbox WHERE recipient_id=$1 ORDER BY node_id",
    )
    .bind(bob.id)
    .fetch_all(&pool)
    .await
    .unwrap();
    // The workflows release exactly that claim and refresh every node's
    // wake, so the row is deliverable now.
    rearm_unconfirmed(&pool, &health, &node_a, &message).await;
    let released: Option<Uuid> =
        sqlx::query_scalar("SELECT delivery_claim_id FROM offline_messages WHERE id=$1")
            .bind(message.delivery_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(released, None);
    let revisions_after: Vec<(Uuid, bool)> = sqlx::query_as(
        "SELECT revision,next_attempt_at<=clock_timestamp() FROM direct_spool_wake_outbox
          WHERE recipient_id=$1 ORDER BY node_id",
    )
    .bind(bob.id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(revisions_after.len(), 2);
    for ((after, due), before) in revisions_after.iter().zip(&revisions_before) {
        assert_ne!(after, before);
        assert!(due);
    }
    // A retry is recognized as the same message.
    let retry = CommitWitness::default();
    let admitted = message
        .commit(
            repository(&pool, health.admission(node_a.clone())),
            DirectSpoolEligibility::Eligible,
            &retry,
        )
        .await
        .unwrap();
    assert_eq!(admitted.commit, MessageCommit::Replay);
    assert_eq!(projections(&pool, &message).await.0, 1);

    // Node B finds its wake by polling PostgreSQL, with no notification, and
    // cannot acknowledge it while the recipient's spool still holds the row.
    let wakes = DirectSpoolWakeService::new(PostgresDirectSpoolWakeRepository::new(pool.clone()));
    let claimed = wakes.claim(&node_b, 8).await.unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].recipient_id, bob.id);
    assert!(!wakes
        .acknowledge_if_empty(&node_b, &claimed[0])
        .await
        .unwrap());
    sqlx::query("DELETE FROM offline_messages WHERE id=$1")
        .bind(message.delivery_id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(wakes
        .acknowledge_if_empty(&node_b, &claimed[0])
        .await
        .unwrap());
    // Node A's revision is its own.
    let remaining: Vec<String> =
        sqlx::query_scalar("SELECT node_id FROM direct_spool_wake_outbox WHERE recipient_id=$1")
            .bind(bob.id)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(remaining, ["node-a"]);
    commit_pool.close().await;
    schema.drop().await;
}
