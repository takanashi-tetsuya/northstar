//! The migration 0181 offline replay lease capabilities hold their
//! invariants against any caller, not only the Rust adapter: runtime has no
//! other way to read or write `offline_replay_leases`, so each test calls the
//! routines directly with the arguments a compromised runtime could choose.

use northstar_time::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

type AcquireRow = (Option<DateTime<Utc>>, Option<DateTime<Utc>>, Option<i64>);

async fn account(pool: &PgPool, username: &str) -> Uuid {
    let user_id = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(user_id)
        .bind(username)
        .execute(pool)
        .await
        .unwrap();
    user_id
}

async fn acquire(
    pool: &PgPool,
    user: Option<Uuid>,
    resource: Option<&str>,
    owner: Option<Uuid>,
    lease_seconds: Option<i64>,
) -> Vec<AcquireRow> {
    sqlx::query_as(
        "SELECT acquired_at,busy_until,retry_after_ms
           FROM northstar_offline_replay_lease_acquire($1,$2,$3,$4)",
    )
    .bind(user)
    .bind(resource)
    .bind(owner)
    .bind(lease_seconds)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn renew(
    pool: &PgPool,
    user: Uuid,
    resource: &str,
    owner: Option<Uuid>,
    lease_seconds: i64,
) -> Option<bool> {
    sqlx::query_scalar("SELECT northstar_offline_replay_lease_renew($1,$2,$3,$4)")
        .bind(user)
        .bind(resource)
        .bind(owner)
        .bind(lease_seconds)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn release(pool: &PgPool, user: Uuid, resource: &str, owner: Option<Uuid>) -> Option<bool> {
    sqlx::query_scalar("SELECT northstar_offline_replay_lease_release($1,$2,$3)")
        .bind(user)
        .bind(resource)
        .bind(owner)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The lease's remaining and total lifetimes in seconds, read as the owner.
async fn lifetime(pool: &PgPool, user: Uuid, resource: &str) -> Option<(Uuid, f64)> {
    sqlx::query_as(
        "SELECT owner_token,EXTRACT(EPOCH FROM expires_at-renewed_at)::float8
           FROM offline_replay_leases WHERE recipient_id=$1 AND resource=$2",
    )
    .bind(user)
    .bind(resource)
    .fetch_optional(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn a_lease_is_taken_over_only_after_expiry_and_kept_by_its_exact_owner() {
    let pool = crate::support::operation_mutation_pool().await;
    let user = account(&pool, "replay-lease-capability").await;
    let first = Uuid::new_v4();
    let second = Uuid::new_v4();

    let acquired = acquire(&pool, Some(user), Some("phone"), Some(first), Some(75)).await;
    assert_eq!(acquired.len(), 1);
    let (Some(acquired_at), None, None) = acquired[0] else {
        panic!("a free resource lease was not acquired: {acquired:?}");
    };
    assert_eq!(lifetime(&pool, user, "phone").await, Some((first, 75.0)));
    let observed: DateTime<Utc> = sqlx::query_scalar(
        "SELECT acquired_at FROM offline_replay_leases WHERE recipient_id=$1 AND resource='phone'",
    )
    .bind(user)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(observed, acquired_at, "the returned time is the stored one");

    // A live lease reports its own expiry and the database-measured wait.
    let busy = acquire(&pool, Some(user), Some("phone"), Some(second), Some(300)).await;
    assert_eq!(busy.len(), 1);
    let (None, Some(busy_until), Some(retry_after_ms)) = busy[0] else {
        panic!("a live lease was taken over: {busy:?}");
    };
    assert!((1..=75_000).contains(&retry_after_ms), "{retry_after_ms}");
    assert!(busy_until > acquired_at);
    assert_eq!(lifetime(&pool, user, "phone").await, Some((first, 75.0)));

    // Another resource of the same account is independent.
    let tablet = acquire(&pool, Some(user), Some("tablet"), Some(second), Some(75)).await;
    assert!(matches!(tablet[..], [(Some(_), None, None)]));

    // Only the exact owner renews or releases.
    assert_eq!(
        renew(&pool, user, "phone", Some(second), 300).await,
        Some(false)
    );
    assert_eq!(
        release(&pool, user, "phone", Some(second)).await,
        Some(false)
    );
    assert_eq!(
        renew(&pool, user, "phone", Some(first), 300).await,
        Some(true)
    );
    assert_eq!(lifetime(&pool, user, "phone").await, Some((first, 300.0)));

    // An expired owner can neither renew nor release its replacement.
    sqlx::query(
        "UPDATE offline_replay_leases
            SET acquired_at=clock_timestamp()-INTERVAL '400 seconds',
                renewed_at=clock_timestamp()-INTERVAL '400 seconds',
                expires_at=clock_timestamp()-INTERVAL '1 second'
          WHERE recipient_id=$1 AND resource='phone'",
    )
    .bind(user)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        renew(&pool, user, "phone", Some(first), 75).await,
        Some(false)
    );
    let third = Uuid::new_v4();
    let replaced = acquire(&pool, Some(user), Some("phone"), Some(third), Some(75)).await;
    assert!(matches!(replaced[..], [(Some(_), None, None)]));
    assert_eq!(
        release(&pool, user, "phone", Some(first)).await,
        Some(false)
    );
    assert_eq!(lifetime(&pool, user, "phone").await, Some((third, 75.0)));
    assert_eq!(release(&pool, user, "phone", Some(third)).await, Some(true));
    assert_eq!(lifetime(&pool, user, "phone").await, None);
    assert_eq!(
        release(&pool, user, "tablet", Some(second)).await,
        Some(true)
    );
}

#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn the_lease_capabilities_refuse_malformed_requests() {
    let pool = crate::support::operation_mutation_pool().await;
    let user = account(&pool, "replay-lease-bounds").await;
    let owner = Uuid::new_v4();
    let longest = "r".repeat(1023);
    let too_long = "r".repeat(1024);

    for (resource, lease_seconds) in [
        (Some("phone"), Some(74)),
        (Some("phone"), Some(301)),
        (Some("phone"), None),
        (Some(""), Some(75)),
        (Some(too_long.as_str()), Some(75)),
        (None, Some(75)),
    ] {
        assert!(
            acquire(&pool, Some(user), resource, Some(owner), lease_seconds)
                .await
                .is_empty(),
            "accepted {:?} for {lease_seconds:?} seconds",
            resource.map(str::len)
        );
    }
    assert!(acquire(&pool, None, Some("phone"), Some(owner), Some(75))
        .await
        .is_empty());
    assert!(acquire(&pool, Some(user), Some("phone"), None, Some(75))
        .await
        .is_empty());
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM offline_replay_leases WHERE recipient_id=$1")
            .bind(user)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 0, "a refused request wrote a lease");

    let accepted = acquire(&pool, Some(user), Some(&longest), Some(owner), Some(300)).await;
    assert!(matches!(accepted[..], [(Some(_), None, None)]));
    assert_eq!(renew(&pool, user, &longest, Some(owner), 74).await, None);
    assert_eq!(renew(&pool, user, &longest, Some(owner), 301).await, None);
    assert_eq!(renew(&pool, user, &longest, None, 75).await, None);
    assert_eq!(release(&pool, user, &longest, None).await, None);
    assert_eq!(lifetime(&pool, user, &longest).await, Some((owner, 300.0)));
    assert_eq!(
        release(&pool, user, &longest, Some(owner)).await,
        Some(true)
    );
}
