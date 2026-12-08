use northstar_auth_application::account::DeletionClaim;
use northstar_auth_postgres::account_deletion::*;
use northstar_federation_core::S2sOutboxPolicy;
use northstar_workflows::account_lifecycle::{AccountDeletionFederation, LeasedDeletion};
use tokio::sync::mpsc;
use uuid::Uuid;

mod capabilities;
mod federation;

/// The deletion federation of the `example.test` test server and the
/// receiver of its outbox wake.
fn deletion_federation(policy: S2sOutboxPolicy) -> (AccountDeletionFederation, mpsc::Receiver<()>) {
    let (wake, woken) = mpsc::channel(1);
    let federation = AccountDeletionFederation::new(
        policy,
        ["conference", "upload", "pubsub"].map(|service| format!("{service}.example.test")),
        wake,
    )
    .unwrap();
    (federation, woken)
}

fn outbox_policy() -> S2sOutboxPolicy {
    S2sOutboxPolicy::new(300, 1_000_000, 1 << 40, 100)
}

async fn delete_leased(pool: &sqlx::PgPool, job: &AccountDeletionJob) -> LeasedDeletion {
    delete_leased_federated(pool, job, &deletion_federation(outbox_policy()).0).await
}

async fn delete_leased_federated(
    pool: &sqlx::PgPool,
    job: &AccountDeletionJob,
    federation: &AccountDeletionFederation,
) -> LeasedDeletion {
    northstar_workflows::account_lifecycle::delete_user_with_roster_audited(
        &northstar_workflows::roster::WorkflowRosterEffects,
        pool,
        job.user_id,
        job.claim_token(),
        "example.test",
        serde_json::json!({"source":"test"}),
        federation,
    )
    .await
    .unwrap()
}

async fn user_exists(pool: &sqlx::PgPool, user_id: Uuid) -> bool {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id=$1)")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

fn claimed(claim: DeletionClaim) -> AccountDeletionJob {
    match claim {
        DeletionClaim::Claimed(job) => job,
        other => panic!("expected a claimed deletion lease, got {other:?}"),
    }
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn deletion_recovery_is_delayed_single_owner_and_cascading() {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(8)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    let username = format!("delete-recovery-{}", Uuid::new_v4());
    let user = northstar_auth_postgres::users::create_user(
        &pool,
        &username,
        "recovery-passphrase",
        false,
        true,
        4096,
        false,
    )
    .await
    .unwrap();
    // A personal-message identity is intentionally retained when its MAM
    // projection expires, but must not outlive the account that owns its
    // actor scope.  Exercise the audited XEP-0077 path rather than the
    // test-only direct DELETE path in users.rs.
    let account_jid = format!("{username}@example.test");
    let archive_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO message_archive
         (id,owner_id,peer_jid,peer_full_jid,stanza,encrypted)
         VALUES($1,$2,'peer@example.test','peer@example.test',
                '<message xmlns=\"jabber:client\"/>',FALSE)",
    )
    .bind(archive_id)
    .bind(user.id)
    .execute(&pool)
    .await
    .unwrap();
    let admission_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO personal_message_admissions
         (id,identity_kind,actor_scope_raw,actor_scope,target_scope,identity_value,
          identity_digest,payload_key_id,payload_mac,sender_archive_id)
         VALUES($1,'local-origin',$2,$2,'peer@example.test','delete-recovery',$3,
                'AAAAAAAAAAAAAAAA',$4,$5)",
    )
    .bind(admission_id)
    .bind(&account_jid)
    .bind(vec![0x61_u8; 32])
    .bind(vec![0x62_u8; 32])
    .bind(archive_id)
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        northstar_workflows::account_lifecycle::begin_account_deletion_quiesce(&pool, user.id)
            .await
            .unwrap()
    );
    assert!(claim_account_deletion_jobs(&pool, 8, 60)
        .await
        .unwrap()
        .is_empty());

    sqlx::query(
        "UPDATE account_deletion_requests SET recovery_after=clock_timestamp()-INTERVAL '1 second' WHERE user_id=$1",
    )
    .bind(user.id)
    .execute(&pool)
    .await
    .unwrap();
    let left = claim_account_deletion_jobs(&pool, 8, 60);
    let right = claim_account_deletion_jobs(&pool, 8, 60);
    let (left, right) = tokio::join!(left, right);
    let mut jobs = left.unwrap();
    jobs.extend(right.unwrap());
    assert_eq!(jobs.len(), 1);
    let job = jobs.pop().unwrap();
    assert_eq!(job.user_id, user.id);
    assert_eq!(job.username, username);

    let wrong = AccountDeletionJob::from_lease(
        job.user_id,
        job.username.clone(),
        Uuid::new_v4(),
        job.attempts(),
    );
    assert!(
        !release_account_deletion_job(&pool, &wrong, "injected-failure")
            .await
            .unwrap()
    );
    assert!(
        release_account_deletion_job(&pool, &job, "injected-failure")
            .await
            .unwrap()
    );

    // The released request is claimable again; the final transaction
    // requires the new lease, and the released one no longer authorizes it.
    assert!(matches!(
        delete_leased(&pool, &job).await,
        LeasedDeletion::LeaseLost
    ));
    assert!(user_exists(&pool, user.id).await);
    let job = claimed(
        claim_account_deletion_job(&pool, user.id, 60)
            .await
            .unwrap(),
    );
    assert!(matches!(
        delete_leased(&pool, &job).await,
        LeasedDeletion::Deleted(_)
    ));
    let remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM account_deletion_requests WHERE user_id=$1")
            .bind(user.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(remaining, 0);
    let retained_admissions: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM personal_message_admissions WHERE id=$1")
            .bind(admission_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(retained_admissions, 0);
}

/// C9-07: the client path and the recovery worker share one lease. An expired
/// lease is never revived, and the final transaction deletes nothing unless
/// it holds the current lease.
#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn deletion_finalization_requires_a_current_lease() {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(8)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    let username = format!("delete-lease-{}", Uuid::new_v4());
    let user = northstar_auth_postgres::users::create_user(
        &pool,
        &username,
        "lease-passphrase",
        false,
        true,
        4096,
        false,
    )
    .await
    .unwrap();
    assert!(matches!(
        claim_account_deletion_job(&pool, user.id, 60)
            .await
            .unwrap(),
        DeletionClaim::Missing
    ));
    assert!(
        northstar_workflows::account_lifecycle::begin_account_deletion_quiesce(&pool, user.id)
            .await
            .unwrap()
    );

    // The client path leases its own request; a second finalizer observes it
    // held, and the delayed recovery worker does not see it at all. The lease
    // nonce is the claimant's lifecycle draw (C9-17).
    let (recording, lifecycle) = crate::support::entropy::Recording::lifecycle();
    let client = claimed(
        claim_account_deletion_job_with(&pool, &lifecycle, user.id, 60)
            .await
            .unwrap(),
    );
    assert_eq!(client.claim_token(), recording.replay().deletion_claim());
    assert_eq!(client.username, username);
    assert!(matches!(
        claim_account_deletion_job(&pool, user.id, 60)
            .await
            .unwrap(),
        DeletionClaim::Held
    ));
    assert!(renew_account_deletion_job(&pool, &client, 60)
        .await
        .unwrap());

    // The client pauses past its lease: renewal does not revive it, and the
    // recovery worker takes the request over.
    sqlx::query(
        "UPDATE account_deletion_requests
            SET claim_until=clock_timestamp()-INTERVAL '1 second',
                recovery_after=clock_timestamp()-INTERVAL '1 second'
          WHERE user_id=$1",
    )
    .bind(user.id)
    .execute(&pool)
    .await
    .unwrap();
    assert!(!renew_account_deletion_job(&pool, &client, 60)
        .await
        .unwrap());
    let mut jobs = claim_account_deletion_jobs(&pool, 8, 60).await.unwrap();
    jobs.retain(|job| job.user_id == user.id);
    let worker = jobs.pop().expect("the worker claims the expired lease");
    assert_ne!(worker.claim_token(), client.claim_token());
    assert!(matches!(
        claim_account_deletion_job(&pool, user.id, 60)
            .await
            .unwrap(),
        DeletionClaim::Held
    ));

    // The stale client's final transaction rolls back without deleting, and
    // the worker's lease survives it.
    assert!(matches!(
        delete_leased(&pool, &client).await,
        LeasedDeletion::LeaseLost
    ));
    assert!(user_exists(&pool, user.id).await);
    let current: Option<Uuid> =
        sqlx::query_scalar("SELECT claim_token FROM account_deletion_requests WHERE user_id=$1")
            .bind(user.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(current, Some(worker.claim_token()));
    assert!(
        !release_account_deletion_job(&pool, &client, "stale-client")
            .await
            .unwrap()
    );

    // The current lease deletes the account and its request; every later
    // finalizer observes it missing.
    assert!(matches!(
        delete_leased(&pool, &worker).await,
        LeasedDeletion::Deleted(_)
    ));
    assert!(!user_exists(&pool, user.id).await);
    let finalized: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_log
          WHERE action='user.account.remove.finalize' AND target=$1",
    )
    .bind(user.id.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(finalized, 1);
    assert!(matches!(
        claim_account_deletion_job(&pool, user.id, 60)
            .await
            .unwrap(),
        DeletionClaim::Missing
    ));
    assert!(!renew_account_deletion_job(&pool, &worker, 60)
        .await
        .unwrap());
    assert!(matches!(
        delete_leased(&pool, &worker).await,
        LeasedDeletion::Missing
    ));
}
