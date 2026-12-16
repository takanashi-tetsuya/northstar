//! Migration 0213 moves every runtime write and row lock on
//! `api_idempotency_records` and `api_idempotency_capacity` behind capability
//! functions. Runtime keeps only SELECT on both tables, so these tests call
//! the routines directly with the arguments a compromised runtime could
//! choose, and pin the invariants the routines now own: admission counts and
//! inserts under the same non-waiting capacity lock, the lease token fences
//! every later write, a completion has one winner, and neither admission nor
//! cleanup waits on a record another transaction holds.

use sqlx::{PgConnection, Row};
use uuid::Uuid;

const KEY_ID: &str = "0123456789abcdef";

fn digest() -> Vec<u8> {
    let mut bytes = Uuid::new_v4().as_bytes().to_vec();
    bytes.extend_from_slice(Uuid::new_v4().as_bytes());
    bytes
}

struct Admission {
    outcome: String,
    record: Option<Uuid>,
    token: Option<Uuid>,
    retry_after: Option<i64>,
}

async fn admit_with(
    connection: &mut PgConnection,
    scope: &[u8],
    principal: &[u8],
    key_id: &str,
    lease_seconds: i64,
) -> Option<Admission> {
    sqlx::query(
        "SELECT outcome,record_id,lease_token,retry_after
           FROM northstar_api_idempotency_admit($1,NULL,$2,NULL,$3,$4,NULL,'anonymous',
                                                'POST','/api/v1/test',$5,$6,3600)",
    )
    .bind(scope)
    .bind(principal)
    .bind(digest())
    .bind(key_id)
    .bind(Uuid::new_v4())
    .bind(lease_seconds)
    .fetch_optional(&mut *connection)
    .await
    .unwrap()
    .map(|row| Admission {
        outcome: row.get("outcome"),
        record: row.get("record_id"),
        token: row.get("lease_token"),
        retry_after: row.get("retry_after"),
    })
}

async fn admit(connection: &mut PgConnection, scope: &[u8], principal: &[u8]) -> Admission {
    admit_with(connection, scope, principal, KEY_ID, 60)
        .await
        .expect("valid admission returns a row")
}

async fn complete(
    connection: &mut PgConnection,
    record: Uuid,
    token: Uuid,
    ttl: i64,
) -> Option<bool> {
    sqlx::query_scalar(
        "SELECT northstar_api_idempotency_complete($1,$2,200::int2,$3,$4,'\\x00'::bytea,$5,NULL)",
    )
    .bind(record)
    .bind(token)
    .bind(KEY_ID)
    .bind(vec![0_u8; 12])
    .bind(ttl)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

async fn fenced(
    connection: &mut PgConnection,
    sql: &'static str,
    record: Uuid,
    token: Uuid,
) -> Option<bool> {
    sqlx::query_scalar(sql)
        .bind(record)
        .bind(token)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn wait_for_ungranted(connection: &mut PgConnection, locktype: &str) -> bool {
    for _ in 0..100 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_locks
                            WHERE locktype=$1 AND NOT granted)",
        )
        .bind(locktype)
        .fetch_one(&mut *connection)
        .await
        .unwrap();
        if waiting {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    false
}

async fn record_exists(connection: &mut PgConnection, record: Uuid) -> bool {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM api_idempotency_records WHERE id=$1)")
        .bind(record)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn idempotency_capabilities_reject_bad_input_and_fence_writes_on_the_lease_token() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let principal = digest();

    // Invalid input: no row and nothing written.
    assert!(admit_with(tx, &digest()[..31], &principal, KEY_ID, 60)
        .await
        .is_none());
    assert!(admit_with(tx, &digest(), &principal, "short", 60)
        .await
        .is_none());
    assert!(admit_with(tx, &digest(), &principal, KEY_ID, 4)
        .await
        .is_none());
    assert!(admit_with(tx, &digest(), &principal, KEY_ID, 301)
        .await
        .is_none());

    let admission = admit(tx, &digest(), &principal).await;
    assert_eq!(admission.outcome, "acquired");
    let record = admission.record.unwrap();
    let token = admission.token.unwrap();
    let stranger = Uuid::new_v4();

    for sql in [
        "SELECT northstar_api_idempotency_lease_renew($1,$2,60)",
        "SELECT northstar_api_idempotency_reservation_resume($1,$2,60)",
        "SELECT northstar_api_idempotency_guard_mark($1,$2)",
        "SELECT northstar_api_idempotency_lease_abandon($1,$2)",
    ] {
        assert_eq!(
            fenced(tx, sql, record, stranger).await,
            Some(false),
            "{sql}"
        );
    }
    assert_eq!(
        fenced(
            tx,
            "SELECT northstar_api_idempotency_lease_renew($1,$2,301)",
            record,
            token
        )
        .await,
        None
    );
    assert_eq!(
        fenced(
            tx,
            "SELECT northstar_api_idempotency_guard_mark($1,$2)",
            record,
            token
        )
        .await,
        Some(true)
    );
    assert_eq!(
        fenced(
            tx,
            "SELECT northstar_api_idempotency_reservation_resume($1,$2,60)",
            record,
            token
        )
        .await,
        Some(true)
    );

    // An anonymous record takes the actor it created once.
    let actor = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(actor)
        .bind(format!("idem-{}", &actor.simple().to_string()[..12]))
        .execute(&mut *tx)
        .await
        .unwrap();
    let bind_actor = "SELECT northstar_api_idempotency_actor_bind($1,$2,$3)";
    for expected in [Some(true), Some(false)] {
        let bound: Option<bool> = sqlx::query_scalar(bind_actor)
            .bind(record)
            .bind(token)
            .bind(actor)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(bound, expected);
    }

    assert_eq!(complete(tx, record, token, 59).await, None);
    assert_eq!(complete(tx, record, stranger, 3600).await, Some(false));
    assert_eq!(complete(tx, record, token, 3600).await, Some(true));
    assert_eq!(complete(tx, record, token, 3600).await, Some(false));
    assert_eq!(
        fenced(
            tx,
            "SELECT northstar_api_idempotency_lease_abandon($1,$2)",
            record,
            token
        )
        .await,
        Some(false)
    );
    assert!(record_exists(tx, record).await);

    // Re-keying a replay needs the hashes it was read with.
    let rekeyed: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_api_idempotency_replay_rekey($1,$2,$3,$4,$5,$6,$7,$8,'\\x01'::bytea)",
    )
    .bind(record)
    .bind(digest())
    .bind(digest())
    .bind(digest())
    .bind(digest())
    .bind(digest())
    .bind(KEY_ID)
    .bind(vec![1_u8; 12])
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(rekeyed, Some(false));

    let purge_invalid: Option<i64> =
        sqlx::query_scalar("SELECT northstar_api_idempotency_purge_expired(0)")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(purge_invalid, None);
    transaction.rollback().await.unwrap();
}

/// The global count is read under the capacity row lock the admission holds
/// until commit: a second admission neither waits nor counts around the
/// first, and sees the first record once it commits.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn admission_counts_and_inserts_under_the_capacity_lock_it_holds_until_commit() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut setup = pool.acquire().await.unwrap();
    let live: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM api_idempotency_records")
        .fetch_one(&mut *setup)
        .await
        .unwrap();
    sqlx::query("UPDATE api_idempotency_capacity SET active_records=99999 WHERE singleton")
        .execute(&mut *setup)
        .await
        .unwrap();

    let mut first = pool.begin().await.unwrap();
    let admitted = admit(&mut first, &digest(), &digest()).await;
    assert_eq!(admitted.outcome, "acquired");

    let mut second = pool.begin().await.unwrap();
    let started = std::time::Instant::now();
    let busy = admit(&mut second, &digest(), &digest()).await;
    assert_eq!(busy.outcome, "busy");
    assert_eq!(busy.retry_after, Some(1));
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    second.rollback().await.unwrap();

    first.commit().await.unwrap();
    let mut third = pool.begin().await.unwrap();
    let limited = admit(&mut third, &digest(), &digest()).await;
    assert_eq!(limited.outcome, "capacity_limited");
    assert_eq!(limited.retry_after, Some(60));
    third.rollback().await.unwrap();

    sqlx::query("DELETE FROM api_idempotency_records WHERE id=$1")
        .bind(admitted.record.unwrap())
        .execute(&mut *setup)
        .await
        .unwrap();
    sqlx::query("UPDATE api_idempotency_capacity SET active_records=$1 WHERE singleton")
        .bind(live)
        .execute(&mut *setup)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn idempotency_completion_waits_for_a_racing_completion_and_has_one_winner() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut setup = pool.begin().await.unwrap();
    let admission = admit(&mut setup, &digest(), &digest()).await;
    setup.commit().await.unwrap();
    let record = admission.record.unwrap();
    let token = admission.token.unwrap();

    let mut first = pool.begin().await.unwrap();
    assert_eq!(complete(&mut first, record, token, 3600).await, Some(true));
    let second_pool = pool.clone();
    let second = tokio::spawn(async move {
        let mut second = second_pool.begin().await.unwrap();
        let outcome = complete(&mut second, record, token, 3600).await;
        second.commit().await.unwrap();
        outcome
    });
    let mut probe = pool.acquire().await.unwrap();
    assert!(
        wait_for_ungranted(&mut probe, "transactionid").await,
        "the second completion never waited for the first"
    );
    first.commit().await.unwrap();
    assert_eq!(second.await.unwrap(), Some(false));
}

/// Admission and cleanup take records FOR UPDATE SKIP LOCKED: a record held
/// by another transaction answers in progress, or stays for a later cleanup,
/// and neither waits. An expired lease is taken over once, with a fresh
/// token.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn admission_and_cleanup_skip_records_another_transaction_holds() {
    let pool = crate::support::operation_mutation_pool().await;
    let scope = digest();
    let principal = digest();
    let mut setup = pool.begin().await.unwrap();
    let admission = admit(&mut setup, &scope, &principal).await;
    setup.commit().await.unwrap();
    let record = admission.record.unwrap();
    let old_token = admission.token.unwrap();
    let mut owner = pool.acquire().await.unwrap();
    sqlx::query(
        "UPDATE api_idempotency_records
            SET lease_expires_at=clock_timestamp()-INTERVAL '1 second' WHERE id=$1",
    )
    .bind(record)
    .execute(&mut *owner)
    .await
    .unwrap();

    // A record another transaction holds answers in progress at once.
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM api_idempotency_records WHERE id=$1 FOR UPDATE")
        .bind(record)
        .execute(&mut *holder)
        .await
        .unwrap();
    let mut blocked = pool.begin().await.unwrap();
    let started = std::time::Instant::now();
    let in_progress = admit(&mut blocked, &scope, &principal).await;
    assert_eq!(in_progress.outcome, "in_progress");
    assert_eq!(in_progress.retry_after, Some(1));
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    blocked.rollback().await.unwrap();
    holder.rollback().await.unwrap();

    let mut first = pool.begin().await.unwrap();
    let existing = admit(&mut first, &scope, &principal).await;
    assert_eq!(existing.outcome, "existing");
    assert_eq!(existing.record, Some(record));

    let recover = "SELECT northstar_api_idempotency_lease_recover($1,60,$2,$3,$4,$5)";
    let recovered: Option<Uuid> = sqlx::query_scalar(recover)
        .bind(record)
        .bind(&scope)
        .bind(&principal)
        .bind(digest())
        .bind(KEY_ID)
        .fetch_one(&mut *first)
        .await
        .unwrap();
    let recovered = recovered.expect("an expired lease is recovered");
    assert_ne!(recovered, old_token);
    let again: Option<Uuid> = sqlx::query_scalar(recover)
        .bind(record)
        .bind(&scope)
        .bind(&principal)
        .bind(digest())
        .bind(KEY_ID)
        .fetch_one(&mut *first)
        .await
        .unwrap();
    assert_eq!(again, None, "a live lease is not taken over");
    first.commit().await.unwrap();

    // A record held by another transaction survives cleanup without a wait.
    sqlx::query(
        "UPDATE api_idempotency_records
            SET expires_at=created_at+INTERVAL '1 microsecond' WHERE id=$1",
    )
    .bind(record)
    .execute(&mut *owner)
    .await
    .unwrap();
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM api_idempotency_records WHERE id=$1 FOR UPDATE")
        .bind(record)
        .execute(&mut *holder)
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let purged: Option<i64> =
        sqlx::query_scalar("SELECT northstar_api_idempotency_purge_expired(10000)")
            .fetch_one(&mut *owner)
            .await
            .unwrap();
    assert!(purged.is_some());
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    assert!(record_exists(&mut owner, record).await);
    holder.rollback().await.unwrap();
    let purged: Option<i64> =
        sqlx::query_scalar("SELECT northstar_api_idempotency_purge_expired(10000)")
            .fetch_one(&mut *owner)
            .await
            .unwrap();
    assert!(purged.unwrap() >= 1);
    assert!(!record_exists(&mut owner, record).await);
}
