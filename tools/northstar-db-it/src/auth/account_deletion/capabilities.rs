//! The migration 0176 account deletion lease capabilities hold their
//! invariants against any caller, not only the Rust adapter: runtime has no
//! other way to write or lock `account_deletion_requests`, so each test calls
//! the routines directly with the arguments a compromised runtime could
//! choose.

use sqlx::{PgPool, Row};
use uuid::Uuid;

async fn lease_pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    pool
}

/// An account with a committed deletion request, written as the schema owner
/// in place of the quiesce capability.
async fn pending_deletion(pool: &PgPool, prefix: &str) -> Uuid {
    let user_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users(id,username,password_hash,is_disabled)
         VALUES($1,$2,'test-only',TRUE)",
    )
    .bind(user_id)
    .bind(format!("{prefix}-{}", &user_id.simple().to_string()[..10]))
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO account_deletion_requests(user_id) VALUES($1)")
        .bind(user_id)
        .execute(pool)
        .await
        .unwrap();
    user_id
}

/// `(claimed, attempts)` of one claim, or `None` when nothing was returned.
async fn claim(
    pool: &PgPool,
    user_id: Uuid,
    token: Uuid,
    lease_seconds: i32,
) -> Option<(bool, Option<i32>)> {
    sqlx::query("SELECT claimed,attempts FROM northstar_account_deletion_claim($1,$2,$3)")
        .bind(user_id)
        .bind(token)
        .bind(lease_seconds)
        .fetch_optional(pool)
        .await
        .unwrap()
        .map(|row| (row.get("claimed"), row.get("attempts")))
}

async fn renew(pool: &PgPool, user_id: Uuid, token: Uuid, lease_seconds: i32) -> bool {
    sqlx::query_scalar("SELECT northstar_account_deletion_renew($1,$2,$3)")
        .bind(user_id)
        .bind(token)
        .bind(lease_seconds)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn release(pool: &PgPool, user_id: Uuid, token: Uuid, error_code: &str) -> bool {
    sqlx::query_scalar("SELECT northstar_account_deletion_release($1,$2,$3)")
        .bind(user_id)
        .bind(token)
        .bind(error_code)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn hold(pool: &PgPool, user_id: Uuid, token: Uuid) -> bool {
    sqlx::query_scalar("SELECT northstar_account_deletion_hold($1,$2)")
        .bind(user_id)
        .bind(token)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn claim_due(pool: &PgPool, limit: i32, token: Uuid, lease_seconds: i32) -> Vec<Uuid> {
    sqlx::query_scalar(
        "SELECT user_id FROM northstar_account_deletion_claim_due($1,$2,$3) ORDER BY user_id",
    )
    .bind(limit)
    .bind(token)
    .bind(lease_seconds)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// `(attempts, seconds until claim_until, seconds until recovery_after)`.
async fn request_state(pool: &PgPool, user_id: Uuid) -> (i32, Option<f64>, f64) {
    let row = sqlx::query(
        "SELECT attempts,
                EXTRACT(EPOCH FROM claim_until-clock_timestamp())::float8 AS lease_left,
                EXTRACT(EPOCH FROM recovery_after-clock_timestamp())::float8 AS due_in
           FROM account_deletion_requests WHERE user_id=$1",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .unwrap();
    (
        row.get("attempts"),
        row.get("lease_left"),
        row.get("due_in"),
    )
}

/// Remove the accounts, and with them their requests: later tests in the
/// schema claim every due request and count accounts per capacity shard.
async fn forget(pool: &PgPool, ids: &[Uuid]) {
    sqlx::query("DELETE FROM users WHERE id=ANY($1)")
        .bind(ids)
        .execute(pool)
        .await
        .unwrap();
}

async fn expire_lease(pool: &PgPool, user_id: Uuid) {
    sqlx::query(
        "UPDATE account_deletion_requests
            SET claim_until=clock_timestamp()-INTERVAL '1 second'
          WHERE user_id=$1",
    )
    .bind(user_id)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn deletion_leases_count_attempts_and_never_take_over_a_held_lease() {
    let pool = lease_pool().await;
    let user_id = pending_deletion(&pool, "lease-claim").await;
    let first = Uuid::new_v4();
    let second = Uuid::new_v4();

    // Out-of-bounds leases and unknown requests change nothing.
    assert_eq!(claim(&pool, user_id, first, 29).await, None);
    assert_eq!(claim(&pool, user_id, first, 3601).await, None);
    assert_eq!(claim(&pool, Uuid::new_v4(), first, 60).await, None);
    assert_eq!(request_state(&pool, user_id).await.0, 0);

    // A claim leases the request and counts the attempt; a second finalizer
    // sees it held and cannot renew it.
    assert_eq!(
        claim(&pool, user_id, first, 60).await,
        Some((true, Some(1)))
    );
    let (_, lease_left, _) = request_state(&pool, user_id).await;
    assert!(lease_left.is_some_and(|left| left > 50.0 && left <= 60.0));
    assert_eq!(
        claim(&pool, user_id, second, 3600).await,
        Some((false, None))
    );
    assert!(!renew(&pool, user_id, second, 60).await);
    assert!(!hold(&pool, user_id, second).await);
    assert_eq!(request_state(&pool, user_id).await.0, 1);

    // The holder renews within bounds only.
    assert!(!renew(&pool, user_id, first, 29).await);
    assert!(!renew(&pool, user_id, first, 3601).await);
    assert!(renew(&pool, user_id, first, 3600).await);
    let (_, lease_left, _) = request_state(&pool, user_id).await;
    assert!(lease_left.is_some_and(|left| left > 3500.0 && left <= 3600.0));
    assert!(hold(&pool, user_id, first).await);

    // An expired lease is never revived; a fresh claim takes it over.
    expire_lease(&pool, user_id).await;
    assert!(!renew(&pool, user_id, first, 60).await);
    assert!(!hold(&pool, user_id, first).await);
    assert_eq!(
        claim(&pool, user_id, second, 60).await,
        Some((true, Some(2)))
    );
    assert!(!hold(&pool, user_id, first).await);
    assert!(hold(&pool, user_id, second).await);
    assert!(!release(&pool, user_id, first, "stale-owner").await);
    forget(&pool, &[user_id]).await;
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn deletion_release_derives_a_bounded_retry_delay_from_the_attempts() {
    let pool = lease_pool().await;
    let user_id = pending_deletion(&pool, "lease-release").await;
    let token = Uuid::new_v4();
    assert_eq!(
        claim(&pool, user_id, token, 60).await,
        Some((true, Some(1)))
    );

    // Malformed error codes release nothing.
    assert!(!release(&pool, user_id, token, "").await);
    assert!(!release(&pool, user_id, token, &"x".repeat(129)).await);
    assert!(!release(&pool, user_id, token, "bad\ncode").await);
    assert!(request_state(&pool, user_id).await.1.is_some());

    // The first failure is due again after two seconds.
    assert!(release(&pool, user_id, token, "injected-failure").await);
    let (attempts, lease_left, due_in) = request_state(&pool, user_id).await;
    assert_eq!((attempts, lease_left), (1, None));
    assert!(due_in > 0.0 && due_in <= 2.0);
    assert!(!release(&pool, user_id, token, "injected-failure").await);

    // However many attempts failed, the delay stays at most 1024 seconds.
    sqlx::query("UPDATE account_deletion_requests SET attempts=40 WHERE user_id=$1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();
    let token = Uuid::new_v4();
    assert_eq!(
        claim(&pool, user_id, token, 60).await,
        Some((true, Some(41)))
    );
    assert!(release(&pool, user_id, token, "injected-failure").await);
    let (_, _, due_in) = request_state(&pool, user_id).await;
    assert!(due_in > 1000.0 && due_in <= 1024.0);
    let stored: Option<String> = sqlx::query_scalar(
        "SELECT last_error_code FROM account_deletion_requests WHERE user_id=$1",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored.as_deref(), Some("injected-failure"));
    forget(&pool, &[user_id]).await;
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn due_deletion_claims_take_only_due_unleased_requests_in_bounded_batches() {
    let pool = lease_pool().await;
    let due = pending_deletion(&pool, "lease-due").await;
    let waiting = pending_deletion(&pool, "lease-waiting").await;
    sqlx::query(
        "UPDATE account_deletion_requests
            SET recovery_after=clock_timestamp()-INTERVAL '1 second'
          WHERE user_id=$1",
    )
    .bind(due)
    .execute(&pool)
    .await
    .unwrap();
    let token = Uuid::new_v4();

    assert!(claim_due(&pool, 0, token, 60).await.is_empty());
    assert!(claim_due(&pool, 129, token, 60).await.is_empty());
    assert!(claim_due(&pool, 1, token, 29).await.is_empty());
    assert_eq!(request_state(&pool, due).await.0, 0);

    // Other tests may leave due requests in a shared database; only this
    // test's due request can be among the claimed ones.
    let mut claimed = Vec::new();
    for _ in 0..64 {
        let batch = claim_due(&pool, 128, token, 60).await;
        if batch.is_empty() {
            break;
        }
        claimed.extend(batch);
    }
    assert!(claimed.contains(&due));
    assert!(!claimed.contains(&waiting));
    assert_eq!(request_state(&pool, due).await.0, 1);
    assert!(hold(&pool, due, token).await);

    // A leased request is not claimed again until its lease expires.
    assert!(!claim_due(&pool, 128, Uuid::new_v4(), 60)
        .await
        .contains(&due));
    expire_lease(&pool, due).await;
    let again = Uuid::new_v4();
    assert!(claim_due(&pool, 128, again, 60).await.contains(&due));
    assert!(hold(&pool, due, again).await);
    assert_eq!(request_state(&pool, due).await.0, 2);
    forget(&pool, &[due, waiting]).await;
}
