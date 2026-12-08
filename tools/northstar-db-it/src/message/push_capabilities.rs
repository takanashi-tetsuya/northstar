//! The migration 0179 push capabilities hold their invariants against any
//! caller, not only the Rust adapter: runtime has no other way to write or
//! lock `push_subscriptions`, `push_delivery_attempts` or
//! `push_enable_rate_limits`, so each test calls the routines directly with
//! the arguments a compromised runtime could choose.

use sqlx::{PgPool, Row};
use uuid::Uuid;

const SERVICE: &str = "push.example.test";

async fn push_pool() -> PgPool {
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

/// An enabled account and its authorization generation, written as the
/// schema owner.
async fn account(pool: &PgPool, prefix: &str) -> (Uuid, i64) {
    let user_id = Uuid::new_v4();
    let generation = sqlx::query_scalar(
        "INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')
         RETURNING auth_generation",
    )
    .bind(user_id)
    .bind(format!("{prefix}-{}", &user_id.simple().to_string()[..10]))
    .fetch_one(pool)
    .await
    .unwrap();
    (user_id, generation)
}

async fn enable(
    pool: &PgPool,
    user_id: Uuid,
    generation: i64,
    service: &str,
    node: &str,
    options: Option<&str>,
) -> Option<String> {
    sqlx::query_scalar("SELECT northstar_push_enable($1,$2,$3,$4,$5)")
        .bind(user_id)
        .bind(generation)
        .bind(service)
        .bind(node)
        .bind(options)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn disable_owned(
    pool: &PgPool,
    user_id: Uuid,
    generation: i64,
    service: &str,
    node: Option<&str>,
) -> Option<i64> {
    sqlx::query_scalar("SELECT northstar_push_disable_owned($1,$2,$3,$4)")
        .bind(user_id)
        .bind(generation)
        .bind(service)
        .bind(node)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn disable_for_account(
    pool: &PgPool,
    user_id: Uuid,
    service: &str,
    node: Option<&str>,
) -> Option<i64> {
    sqlx::query_scalar("SELECT northstar_push_disable_for_account($1,$2,$3)")
        .bind(user_id)
        .bind(service)
        .bind(node)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn expire(pool: &PgPool, limit: i32) -> i64 {
    sqlx::query_scalar("SELECT northstar_push_expire_attempts($1)")
        .bind(limit)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// One returned claim row: the correlation, if any, and the counts.
struct Claimed {
    request: Option<Uuid>,
    node: Option<String>,
    options: Option<String>,
    pending_messages: i64,
    pending_subscriptions: i64,
}

async fn claim(pool: &PgPool, user_id: Uuid) -> Vec<Claimed> {
    sqlx::query(
        "SELECT pending_messages,pending_subscriptions,delivery_request,
                delivery_node,delivery_options
           FROM northstar_push_claim($1)",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
    .unwrap()
    .into_iter()
    .map(|row| Claimed {
        request: row.get("delivery_request"),
        node: row.get("delivery_node"),
        options: row.get("delivery_options"),
        pending_messages: row.get("pending_messages"),
        pending_subscriptions: row.get("pending_subscriptions"),
    })
    .collect()
}

/// The correlations a claim issued, in registration order.
async fn claimed_requests(pool: &PgPool, user_id: Uuid) -> Vec<Uuid> {
    claim(pool, user_id)
        .await
        .into_iter()
        .map(|claimed| claimed.request.expect("every registration is due"))
        .collect()
}

async fn complete(pool: &PgPool, request: Uuid, sender: &str, success: bool) -> Option<String> {
    sqlx::query_scalar("SELECT northstar_push_complete($1,$2,$3)")
        .bind(request)
        .bind(sender)
        .bind(success)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn mark_unroutable(pool: &PgPool, request: Uuid) -> bool {
    sqlx::query_scalar("SELECT northstar_push_mark_unroutable($1)")
        .bind(request)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn registrations(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM push_subscriptions WHERE user_id=$1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn correlation_exists(pool: &PgPool, request: Uuid) -> bool {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM push_delivery_attempts WHERE request_id=$1)")
        .bind(request)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn expire_correlation(pool: &PgPool, request: Uuid) {
    sqlx::query(
        "UPDATE push_delivery_attempts
            SET expires_at=clock_timestamp()-INTERVAL '1 second'
          WHERE request_id=$1",
    )
    .bind(request)
    .execute(pool)
    .await
    .unwrap();
}

/// Remove the accounts, and with them every push row.
async fn forget(pool: &PgPool, ids: &[Uuid]) {
    sqlx::query("DELETE FROM users WHERE id=ANY($1)")
        .bind(ids)
        .execute(pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn registrations_require_the_current_generation_and_stay_within_quota_and_rate() {
    let pool = push_pool().await;
    let (user_id, generation) = account(&pool, "push-quota").await;

    // A full or empty service JID, an oversized node or options and a
    // negative generation change nothing.
    for (service, node, options) in [
        ("push.example.test/resource", "node", None),
        ("", "node", None),
        (SERVICE, &"n".repeat(1025)[..], None),
        (SERVICE, "node", Some(&"x".repeat(1_048_577)[..])),
    ] {
        assert_eq!(
            enable(&pool, user_id, generation, service, node, options).await,
            None
        );
    }
    assert_eq!(
        enable(&pool, user_id, -1, SERVICE, "node", None).await,
        None
    );

    // A stale generation is refused before the attempt is counted.
    assert_eq!(
        enable(&pool, user_id, generation + 1, SERVICE, "node-0", None)
            .await
            .as_deref(),
        Some("account-unavailable")
    );
    let counted: Option<i32> =
        sqlx::query_scalar("SELECT attempts FROM push_enable_rate_limits WHERE user_id=$1")
            .bind(user_id)
            .fetch_optional(&pool)
            .await
            .unwrap();
    assert_eq!(counted, None);

    // Sixteen registrations fit; a seventeenth is refused but still counted,
    // and updating an existing registration takes no new slot.
    for index in 0..16 {
        assert_eq!(
            enable(
                &pool,
                user_id,
                generation,
                SERVICE,
                &format!("node-{index}"),
                None
            )
            .await
            .as_deref(),
            Some("enabled")
        );
    }
    assert_eq!(
        enable(&pool, user_id, generation, SERVICE, "node-16", None)
            .await
            .as_deref(),
        Some("quota-exceeded")
    );
    assert_eq!(registrations(&pool, user_id).await, 16);

    // Thirty attempts a minute are admitted; the next is refused and counted.
    for _ in 17..30 {
        assert_eq!(
            enable(&pool, user_id, generation, SERVICE, "node-0", None)
                .await
                .as_deref(),
            Some("enabled")
        );
    }
    assert_eq!(
        enable(&pool, user_id, generation, SERVICE, "node-0", None)
            .await
            .as_deref(),
        Some("rate-limited")
    );
    let counted: i32 =
        sqlx::query_scalar("SELECT attempts FROM push_enable_rate_limits WHERE user_id=$1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(counted, 31);

    // A disabled account enables nothing.
    sqlx::query("UPDATE users SET is_disabled=TRUE WHERE id=$1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        enable(&pool, user_id, generation, SERVICE, "node-0", None)
            .await
            .as_deref(),
        Some("account-unavailable")
    );
    forget(&pool, &[user_id]).await;
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_claim_coalesces_each_registration_under_correlations_postgres_issues() {
    let pool = push_pool().await;
    let (user_id, generation) = account(&pool, "push-claim").await;
    let (idle, _) = account(&pool, "push-idle").await;
    for (node, options) in [
        ("node-a", Some("<x xmlns='jabber:x:data'/>")),
        ("node-b", None),
    ] {
        assert_eq!(
            enable(&pool, user_id, generation, SERVICE, node, options)
                .await
                .as_deref(),
            Some("enabled")
        );
    }

    // Every due registration gets its own correlation, in registration
    // order, with the account's counts.
    let first = claim(&pool, user_id).await;
    assert_eq!(first.len(), 2);
    assert_eq!(first[0].node.as_deref(), Some("node-a"));
    assert_eq!(
        first[0].options.as_deref(),
        Some("<x xmlns='jabber:x:data'/>")
    );
    assert_eq!(first[1].node.as_deref(), Some("node-b"));
    assert_eq!(first[1].options, None);
    assert!(first
        .iter()
        .all(|claimed| claimed.pending_messages == 0 && claimed.pending_subscriptions == 0));
    let requests: Vec<Uuid> = first
        .iter()
        .map(|claimed| claimed.request.unwrap())
        .collect();
    assert_ne!(requests[0], requests[1]);

    // Each registration waits 15 seconds and each correlation lives 300.
    let timed: bool = sqlx::query_scalar(
        "SELECT bool_and(
                  attempt.expires_at=attempt.created_at+INTERVAL '300 seconds'
              AND registration.next_notification_at=attempt.created_at+INTERVAL '15 seconds')
           FROM push_delivery_attempts AS attempt
           JOIN push_subscriptions AS registration USING (user_id,service_jid,node)
          WHERE attempt.user_id=$1",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(timed);

    // A burst inside the window claims nothing but still reports the counts,
    // as does an account without registrations.
    for account_id in [user_id, idle] {
        let coalesced = claim(&pool, account_id).await;
        assert_eq!(coalesced.len(), 1);
        assert_eq!(coalesced[0].request, None);
        assert_eq!(coalesced[0].pending_messages, 0);
    }

    // The sweep takes bounded batches and removes only expired correlations.
    assert_eq!(expire(&pool, 0).await, 0);
    assert_eq!(expire(&pool, 1025).await, 0);
    expire_correlation(&pool, requests[0]).await;
    while expire(&pool, 1024).await > 0 {}
    assert!(!correlation_exists(&pool, requests[0]).await);
    assert!(correlation_exists(&pool, requests[1]).await);
    forget(&pool, &[user_id, idle]).await;
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn only_the_registered_service_settles_each_correlation_once() {
    let pool = push_pool().await;
    let (user_id, generation) = account(&pool, "push-settle").await;
    for node in ["node-a", "node-b", "node-c"] {
        assert_eq!(
            enable(&pool, user_id, generation, SERVICE, node, None)
                .await
                .as_deref(),
            Some("enabled")
        );
    }
    let requests = claimed_requests(&pool, user_id).await;
    assert_eq!(requests.len(), 3);

    // Another sender changes nothing; the registered service completes the
    // correlation once.
    assert_eq!(
        complete(&pool, requests[0], SERVICE, true).await.as_deref(),
        Some("completed")
    );
    assert_eq!(
        complete(&pool, requests[0], SERVICE, true).await.as_deref(),
        Some("unknown")
    );
    assert_eq!(
        complete(&pool, requests[1], "other.example.test", true)
            .await
            .as_deref(),
        Some("sender-mismatch")
    );
    assert!(correlation_exists(&pool, requests[1]).await);
    assert_eq!(complete(&pool, requests[1], "", true).await, None);
    let succeeded: bool = sqlx::query_scalar(
        "SELECT consecutive_failures=0 AND last_success_at IS NOT NULL
           FROM push_subscriptions WHERE user_id=$1 AND node='node-a'",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(succeeded);

    // An expired correlation settles as unknown and is removed.
    expire_correlation(&pool, requests[1]).await;
    assert_eq!(
        complete(&pool, requests[1], SERVICE, true).await.as_deref(),
        Some("unknown")
    );
    assert!(!correlation_exists(&pool, requests[1]).await);

    // An unroutable hand-off defers the registration 30 seconds, once.
    assert!(mark_unroutable(&pool, requests[2]).await);
    assert!(!mark_unroutable(&pool, requests[2]).await);
    assert!(!correlation_exists(&pool, requests[2]).await);
    let deferred: bool = sqlx::query_scalar(
        "SELECT next_notification_at-now() > INTERVAL '29 seconds'
           FROM push_subscriptions WHERE user_id=$1 AND node='node-c'",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(deferred);

    // A permanent error removes the registration and its correlations only.
    sqlx::query("UPDATE push_subscriptions SET next_notification_at='-infinity' WHERE user_id=$1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();
    let renewed = claimed_requests(&pool, user_id).await;
    assert_eq!(renewed.len(), 3);
    assert_eq!(
        complete(&pool, renewed[1], SERVICE, false).await.as_deref(),
        Some("subscription-disabled")
    );
    assert!(!correlation_exists(&pool, renewed[1]).await);
    assert!(correlation_exists(&pool, renewed[0]).await);
    assert_eq!(registrations(&pool, user_id).await, 2);
    forget(&pool, &[user_id]).await;
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn disables_hold_the_owner_generation_and_remove_only_the_named_registrations() {
    let pool = push_pool().await;
    let (user_id, generation) = account(&pool, "push-disable").await;
    let (other, other_generation) = account(&pool, "push-other").await;
    for (account_id, account_generation, service, node) in [
        (user_id, generation, SERVICE, "node-a"),
        (user_id, generation, SERVICE, "node-b"),
        (user_id, generation, "other.push.example.test", "node-a"),
        (other, other_generation, SERVICE, "node-a"),
    ] {
        assert_eq!(
            enable(&pool, account_id, account_generation, service, node, None)
                .await
                .as_deref(),
            Some("enabled")
        );
    }
    let requests = claimed_requests(&pool, user_id).await;
    assert_eq!(requests.len(), 3);

    // A stale generation or a malformed service removes nothing.
    assert_eq!(
        disable_owned(&pool, user_id, generation + 1, SERVICE, None).await,
        None
    );
    assert_eq!(
        disable_owned(&pool, user_id, generation, "", None).await,
        None
    );
    assert_eq!(disable_for_account(&pool, user_id, "", None).await, None);
    assert_eq!(registrations(&pool, user_id).await, 3);

    // A named node removes one registration, no node every registration with
    // the service, and their correlations go with them.
    assert_eq!(
        disable_owned(&pool, user_id, generation, SERVICE, Some("node-a")).await,
        Some(1)
    );
    assert_eq!(
        disable_owned(&pool, user_id, generation, SERVICE, None).await,
        Some(1)
    );
    let remaining: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM push_delivery_attempts WHERE user_id=$1 AND service_jid=$2",
    )
    .bind(user_id)
    .bind(SERVICE)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(remaining, 0);

    // A service's own report needs no generation and removes only its own.
    assert_eq!(
        disable_for_account(&pool, user_id, "other.push.example.test", Some("node-a")).await,
        Some(1)
    );
    assert_eq!(
        disable_for_account(&pool, Uuid::new_v4(), SERVICE, None).await,
        Some(0)
    );
    assert_eq!(registrations(&pool, user_id).await, 0);
    assert_eq!(registrations(&pool, other).await, 1);
    forget(&pool, &[user_id, other]).await;
}
