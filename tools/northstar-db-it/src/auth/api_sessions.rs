//! The migration 0174 API session capabilities hold their invariants against
//! any caller, not only the Rust adapter: runtime has no other way to write
//! or lock `api_sessions`, so each test calls the routines directly with the
//! arguments a compromised runtime could choose.

use northstar_time::{DateTime, Duration, Utc};
use sqlx::PgPool;
use uuid::Uuid;

const WAIT: std::time::Duration = std::time::Duration::from_secs(5);

async fn session_pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(8)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    pool
}

/// An enabled account at generation 0 whose username starts with `prefix`.
async fn session_account(pool: &PgPool, prefix: &str) -> Uuid {
    let user_id = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(user_id)
        .bind(format!("{prefix}-{}", &user_id.simple().to_string()[..10]))
        .execute(pool)
        .await
        .unwrap();
    user_id
}

/// A fresh 32-byte bearer digest.
fn digest() -> Vec<u8> {
    [Uuid::new_v4().into_bytes(), Uuid::new_v4().into_bytes()].concat()
}

/// A fresh 64-character bearer, the shape every issued bearer has.
fn bearer() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

/// The digest `api_sessions` stores for `bearer`, written as lowercase hex:
/// a well-formed 64-character string that runtime can compute from the
/// table without knowing the bearer.
fn digest_as_bearer(bearer: &str) -> String {
    northstar_auth_core::token_hash(bearer)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

async fn create(
    pool: &PgPool,
    user_id: Uuid,
    generation: i64,
    token_hash: &[u8],
    ttl_hours: i32,
    request_id: Option<Uuid>,
) -> Option<DateTime<Utc>> {
    // Migration 0239: the test login also holds the auth partition and issues
    // the grant the capability consumes.
    sqlx::query_scalar(
        "SELECT northstar_api_session_create($1,$2,$3,$4,$5,$6,
                northstar_auth_grant_issue('api_session',$2,$3,$4))",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(generation)
    .bind(token_hash)
    .bind(ttl_hours)
    .bind(request_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn hold(pool: &PgPool, user_id: Uuid, presented_bearer: &str, exclusive: bool) -> bool {
    sqlx::query_scalar("SELECT northstar_api_session_hold($1,$2,$3)")
        .bind(user_id)
        .bind(presented_bearer)
        .bind(exclusive)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn logout(pool: &PgPool, token_hash: &[u8], request_id: Option<Uuid>) -> bool {
    sqlx::query_scalar("SELECT northstar_api_session_logout($1,$2)")
        .bind(token_hash)
        .bind(request_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn session_count(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM api_sessions WHERE user_id=$1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn session_exists(pool: &PgPool, token_hash: &[u8]) -> bool {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM api_sessions WHERE token_hash=$1)")
        .bind(token_hash)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn audits(pool: &PgPool, user_id: Uuid, action: &str) -> Vec<Option<Uuid>> {
    sqlx::query_scalar(
        "SELECT request_id FROM audit_log
          WHERE actor_id=$1 AND action=$2 ORDER BY id",
    )
    .bind(user_id)
    .bind(action)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// A session row that has already expired, written as the schema owner.
async fn expired_session(pool: &PgPool, user_id: Uuid) -> Vec<u8> {
    expired_session_with(pool, user_id, digest()).await
}

/// An expired session of `user_id` for a known bearer.
async fn expired_bearer_session(pool: &PgPool, user_id: Uuid) -> String {
    let presented = bearer();
    expired_session_with(pool, user_id, northstar_auth_core::token_hash(&presented)).await;
    presented
}

async fn expired_session_with(pool: &PgPool, user_id: Uuid, token_hash: Vec<u8>) -> Vec<u8> {
    sqlx::query(
        "INSERT INTO api_sessions(id,user_id,token_hash,expires_at,created_at)
         VALUES($1,$2,$3,clock_timestamp()-INTERVAL '1 second',
                clock_timestamp()-INTERVAL '1 hour')",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(&token_hash)
    .execute(pool)
    .await
    .unwrap();
    token_hash
}

/// Wait until another backend is blocked on a lock while running a
/// statement that contains `statement`, or the task finished first.
async fn wait_for_lock(pool: &PgPool, statement: &str, task: &tokio::task::JoinHandle<impl Sized>) {
    let waited = tokio::time::timeout(WAIT, async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS(
                     SELECT 1 FROM pg_stat_activity
                      WHERE wait_event_type='Lock'
                        AND query LIKE '%' || $1 || '%'
                        AND query NOT LIKE '%pg_stat_activity%'
                        AND pid<>pg_backend_pid())",
            )
            .bind(statement)
            .fetch_one(pool)
            .await
            .unwrap();
            if waiting || task.is_finished() {
                return waiting;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or(false);
    assert!(waited, "no backend waited on a lock in {statement}");
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn api_session_creation_refuses_stale_disabled_and_malformed_requests() {
    let pool = session_pool().await;
    let user_id = session_account(&pool, "api-cap").await;

    // Each refusal writes neither a session nor an audit row.
    assert_eq!(create(&pool, user_id, 1, &digest(), 1, None).await, None);
    assert_eq!(
        create(&pool, Uuid::new_v4(), 0, &digest(), 1, None).await,
        None
    );
    assert_eq!(create(&pool, user_id, 0, &[0x11; 31], 1, None).await, None);
    assert_eq!(create(&pool, user_id, 0, &[0x11; 33], 1, None).await, None);
    assert_eq!(create(&pool, user_id, 0, &digest(), 0, None).await, None);
    assert_eq!(create(&pool, user_id, 0, &digest(), 8761, None).await, None);
    sqlx::query("UPDATE users SET is_disabled=TRUE WHERE id=$1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(create(&pool, user_id, 0, &digest(), 1, None).await, None);
    sqlx::query("UPDATE users SET is_disabled=FALSE WHERE id=$1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(session_count(&pool, user_id).await, 0);
    assert!(audits(&pool, user_id, "user.session.login")
        .await
        .is_empty());

    // The database clock sets the lifetime, and every creation is audited,
    // with or without an HTTP request id.
    let before = Utc::now();
    let expires_at = create(&pool, user_id, 0, &digest(), 1, None)
        .await
        .expect("a valid request creates a session");
    assert!(expires_at > before + Duration::minutes(59));
    assert!(expires_at < Utc::now() + Duration::minutes(61));
    let request_id = Uuid::new_v4();
    assert!(create(&pool, user_id, 0, &digest(), 8760, Some(request_id))
        .await
        .is_some());
    assert_eq!(session_count(&pool, user_id).await, 2);
    assert_eq!(
        audits(&pool, user_id, "user.session.login").await,
        [None, Some(request_id)]
    );
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn raw_api_session_creation_keeps_the_newest_bounded_set() {
    let pool = session_pool().await;
    let user_id = session_account(&pool, "api-bound").await;
    let other_user = session_account(&pool, "api-bound").await;
    let other_hash = digest();
    assert!(create(&pool, other_user, 0, &other_hash, 1, None)
        .await
        .is_some());
    let expired = expired_session(&pool, user_id).await;

    let mut hashes = Vec::new();
    for _ in 0..40 {
        let token_hash = digest();
        assert!(create(&pool, user_id, 0, &token_hash, 1, None)
            .await
            .is_some());
        hashes.push(token_hash);
    }
    assert!(!session_exists(&pool, &expired).await);
    assert_eq!(session_count(&pool, user_id).await, 32);
    for (index, token_hash) in hashes.iter().enumerate() {
        assert_eq!(session_exists(&pool, token_hash).await, index >= 8);
    }
    assert_eq!(audits(&pool, user_id, "user.session.login").await.len(), 40);
    // Another account's sessions are never pruned.
    assert!(session_exists(&pool, &other_hash).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn api_session_holds_fence_logout_and_revocation() {
    let pool = session_pool().await;
    let user_id = session_account(&pool, "api-hold").await;
    let other_user = session_account(&pool, "api-hold").await;
    let token = bearer();
    let token_hash = northstar_auth_core::token_hash(&token);
    assert!(create(&pool, user_id, 0, &token_hash, 1, None)
        .await
        .is_some());
    let expired = expired_bearer_session(&pool, user_id).await;

    // A hold names one live bearer of one account. Since migration 0238 it
    // takes the bearer itself: a forged bearer, the stored digest presented
    // in its place, another account's bearer and an expired bearer are all
    // refused.
    assert!(hold(&pool, user_id, &token, false).await);
    assert!(hold(&pool, user_id, &token, true).await);
    assert!(!hold(&pool, other_user, &token, false).await);
    assert!(!hold(&pool, user_id, &bearer(), true).await);
    assert!(!hold(&pool, user_id, &digest_as_bearer(&token), false).await);
    assert!(!hold(&pool, user_id, &token[..63], false).await);
    assert!(!hold(&pool, user_id, &format!("{}-", &token[..63]), false).await);
    assert!(!hold(&pool, user_id, &expired, false).await);

    // A logout without an audit request id is refused and keeps the bearer.
    assert!(!logout(&pool, &token_hash, None).await);
    assert!(session_exists(&pool, &token_hash).await);

    // An exclusive hold makes a concurrent logout wait until commit.
    let mut holder = pool.begin().await.unwrap();
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT northstar_lock_auth_generation($1,0)")
            .bind(user_id)
            .fetch_one(&mut *holder)
            .await
            .unwrap()
    );
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT northstar_api_session_hold($1,$2,TRUE)")
            .bind(user_id)
            .bind(&token)
            .fetch_one(&mut *holder)
            .await
            .unwrap()
    );
    let request_id = Uuid::new_v4();
    let waiter = {
        let pool = pool.clone();
        let token_hash = token_hash.clone();
        tokio::spawn(async move { logout(&pool, &token_hash, Some(request_id)).await })
    };
    wait_for_lock(&pool, "northstar_api_session_logout", &waiter).await;
    holder.commit().await.unwrap();
    assert!(waiter.await.unwrap());
    assert!(!session_exists(&pool, &token_hash).await);
    assert_eq!(
        audits(&pool, user_id, "user.session.logout").await,
        [Some(request_id)]
    );
    // A repeated logout is an unaudited no-op.
    assert!(!logout(&pool, &token_hash, Some(Uuid::new_v4())).await);
    assert_eq!(audits(&pool, user_id, "user.session.logout").await.len(), 1);

    // A shared hold makes account revocation wait, then revocation ends every
    // session of that account only.
    let live = bearer();
    assert!(create(
        &pool,
        user_id,
        0,
        &northstar_auth_core::token_hash(&live),
        1,
        None
    )
    .await
    .is_some());
    assert!(create(&pool, user_id, 0, &digest(), 1, None)
        .await
        .is_some());
    let other_live = digest();
    assert!(create(&pool, other_user, 0, &other_live, 1, None)
        .await
        .is_some());
    let mut holder = pool.begin().await.unwrap();
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT northstar_api_session_hold($1,$2,FALSE)")
            .bind(user_id)
            .bind(&live)
            .fetch_one(&mut *holder)
            .await
            .unwrap()
    );
    let waiter = {
        let pool = pool.clone();
        tokio::spawn(async move {
            sqlx::query_scalar::<_, i64>("SELECT northstar_api_session_revoke_account($1)")
                .bind(user_id)
                .fetch_one(&pool)
                .await
                .unwrap()
        })
    };
    wait_for_lock(&pool, "northstar_api_session_revoke_account", &waiter).await;
    holder.commit().await.unwrap();
    assert_eq!(waiter.await.unwrap(), 2);
    assert_eq!(session_count(&pool, user_id).await, 0);
    assert!(session_exists(&pool, &other_live).await);
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn api_session_cleanup_removes_only_expired_sessions() {
    let pool = session_pool().await;
    let user_id = session_account(&pool, "api-clean").await;
    let live = digest();
    assert!(create(&pool, user_id, 0, &live, 1, None).await.is_some());
    let expired = expired_session(&pool, user_id).await;

    let deleted: i64 = sqlx::query_scalar("SELECT northstar_api_session_cleanup()")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(deleted >= 1);
    assert!(!session_exists(&pool, &expired).await);
    assert!(session_exists(&pool, &live).await);
    let expired_left: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM api_sessions WHERE expires_at <= clock_timestamp()",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(expired_left, 0);
}
