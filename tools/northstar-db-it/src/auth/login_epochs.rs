//! The migration 0175 login epoch capabilities hold their invariants against
//! any caller, not only the Rust adapter: runtime has no other way to write
//! the epoch tables, so each test calls the routines directly with the
//! arguments a compromised runtime could choose.

use sqlx::PgPool;
use uuid::Uuid;

async fn epoch_pool() -> PgPool {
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

/// An enabled account at generation 0 whose username starts with `prefix`.
async fn epoch_account(pool: &PgPool, prefix: &str) -> Uuid {
    let user_id = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(user_id)
        .bind(format!("{prefix}-{}", &user_id.simple().to_string()[..10]))
        .execute(pool)
        .await
        .unwrap();
    user_id
}

/// One staging request: the connection and operation fence it stores.
struct Stage {
    connection_id: Uuid,
    operation_id: Uuid,
}

impl Stage {
    fn new() -> Self {
        Self {
            connection_id: Uuid::new_v4(),
            operation_id: Uuid::new_v4(),
        }
    }
}

async fn stage(
    pool: &PgPool,
    user_id: Uuid,
    device_id: Uuid,
    generation: i64,
    fence: &Stage,
    ttl_seconds: i32,
) -> Option<i64> {
    sqlx::query_scalar("SELECT northstar_login_epoch_stage($1,$2,$3,$4,$5,$6)")
        .bind(user_id)
        .bind(device_id)
        .bind(generation)
        .bind(fence.connection_id)
        .bind(fence.operation_id)
        .bind(ttl_seconds)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn publish(
    pool: &PgPool,
    fence: &Stage,
    user_id: Uuid,
    device_id: Uuid,
    generation: i64,
    allow_binding_claim: bool,
) -> Option<i64> {
    sqlx::query_scalar("SELECT northstar_login_epoch_publish($1,$2,$3,$4,$5,$6)")
        .bind(fence.operation_id)
        .bind(fence.connection_id)
        .bind(user_id)
        .bind(device_id)
        .bind(generation)
        .bind(allow_binding_claim)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn cleanup(pool: &PgPool, batch_limit: i32) -> i64 {
    sqlx::query_scalar("SELECT northstar_login_epoch_stage_cleanup($1)")
        .bind(batch_limit)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn durable_epoch(pool: &PgPool, user_id: Uuid, device_id: Uuid) -> Option<i64> {
    sqlx::query_scalar(
        "SELECT epoch FROM user_agent_login_epochs WHERE user_id=$1 AND device_id=$2",
    )
    .bind(user_id)
    .bind(device_id)
    .fetch_optional(pool)
    .await
    .unwrap()
}

async fn stage_count(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM user_agent_login_epoch_stages WHERE user_id=$1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// A binding claim for the staged connection, written as the schema owner.
async fn binding_claim(pool: &PgPool, user_id: Uuid, fence: &Stage) {
    sqlx::query(
        "INSERT INTO deployment_session_binding_claims(
             connection_id,user_id,full_jid,replaced_connection_id,expires_at
         ) VALUES($1,$2,$3,$4,clock_timestamp()+INTERVAL '5 minutes')",
    )
    .bind(fence.connection_id)
    .bind(user_id)
    .bind(format!(
        "claim@example.test/{}",
        fence.connection_id.simple()
    ))
    .bind(Uuid::new_v4())
    .execute(pool)
    .await
    .unwrap();
}

/// A live lease for the staged connection, written as the schema owner.
async fn live_lease(pool: &PgPool, user_id: Uuid, fence: &Stage) {
    sqlx::query(
        "INSERT INTO deployment_session_leases(
             lease_id,connection_id,user_id,full_jid,lease_until
         ) VALUES($1,$1,$2,$3,clock_timestamp()+INTERVAL '5 minutes')",
    )
    .bind(fence.connection_id)
    .bind(user_id)
    .bind(format!(
        "lease@example.test/{}",
        fence.connection_id.simple()
    ))
    .execute(pool)
    .await
    .unwrap();
}

async fn set_disabled(pool: &PgPool, user_id: Uuid, disabled: bool) {
    sqlx::query("UPDATE users SET is_disabled=$2 WHERE id=$1")
        .bind(user_id)
        .bind(disabled)
        .execute(pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn login_epoch_staging_refuses_stale_disabled_and_unbounded_requests() {
    let pool = epoch_pool().await;
    let user_id = epoch_account(&pool, "epoch-stage").await;
    let device_id = Uuid::new_v4();

    // Each refusal neither stages nor advances the device's allocation.
    assert_eq!(
        stage(&pool, user_id, device_id, 1, &Stage::new(), 120).await,
        None
    );
    assert_eq!(
        stage(&pool, Uuid::new_v4(), device_id, 0, &Stage::new(), 120).await,
        None
    );
    assert_eq!(
        stage(&pool, user_id, device_id, 0, &Stage::new(), 0).await,
        None
    );
    assert_eq!(
        stage(&pool, user_id, device_id, 0, &Stage::new(), 3601).await,
        None
    );
    set_disabled(&pool, user_id, true).await;
    assert_eq!(
        stage(&pool, user_id, device_id, 0, &Stage::new(), 120).await,
        None
    );
    set_disabled(&pool, user_id, false).await;
    assert_eq!(stage_count(&pool, user_id).await, 0);

    // Allocation advances per device from the durable epoch, and the stage
    // lifetime comes from the database clock.
    assert_eq!(
        stage(&pool, user_id, device_id, 0, &Stage::new(), 120).await,
        Some(1)
    );
    assert_eq!(
        stage(&pool, user_id, device_id, 0, &Stage::new(), 3600).await,
        Some(2)
    );
    assert_eq!(
        stage(&pool, user_id, Uuid::new_v4(), 0, &Stage::new(), 1).await,
        Some(1)
    );
    assert_eq!(stage_count(&pool, user_id).await, 3);
    let lifetimes_bounded: bool = sqlx::query_scalar(
        "SELECT bool_and(expires_at>created_at AND expires_at<=created_at+INTERVAL '3600 seconds')
           FROM user_agent_login_epoch_stages WHERE user_id=$1",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(lifetimes_bounded);

    // An operation fence is staged once.
    let fence = Stage::new();
    assert_eq!(
        stage(&pool, user_id, device_id, 0, &fence, 120).await,
        Some(3)
    );
    let replayed = sqlx::query_scalar::<_, Option<i64>>(
        "SELECT northstar_login_epoch_stage($1,$2,0,$3,$4,120)",
    )
    .bind(user_id)
    .bind(device_id)
    .bind(fence.connection_id)
    .bind(fence.operation_id)
    .fetch_one(&pool)
    .await;
    assert!(
        replayed.is_err(),
        "a replayed operation fence was staged twice"
    );
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn login_epoch_publication_requires_a_live_route_and_only_advances() {
    let pool = epoch_pool().await;
    let user_id = epoch_account(&pool, "epoch-publish").await;
    let device_id = Uuid::new_v4();
    let older = Stage::new();
    let newer = Stage::new();
    assert_eq!(
        stage(&pool, user_id, device_id, 0, &older, 120).await,
        Some(1)
    );
    assert_eq!(
        stage(&pool, user_id, device_id, 0, &newer, 120).await,
        Some(2)
    );

    // Without a live lease nothing publishes, and a binding claim counts only
    // when the caller allows it.
    assert_eq!(
        publish(&pool, &newer, user_id, device_id, 0, true).await,
        None
    );
    binding_claim(&pool, user_id, &newer).await;
    assert_eq!(
        publish(&pool, &newer, user_id, device_id, 0, false).await,
        None
    );

    // The fence must match the stored stage exactly.
    let crossed = Stage {
        connection_id: newer.connection_id,
        operation_id: older.operation_id,
    };
    assert_eq!(
        publish(&pool, &crossed, user_id, device_id, 0, true).await,
        None
    );
    assert_eq!(
        publish(&pool, &newer, user_id, Uuid::new_v4(), 0, true).await,
        None
    );
    assert_eq!(
        publish(&pool, &newer, user_id, device_id, 1, true).await,
        None
    );
    set_disabled(&pool, user_id, true).await;
    assert_eq!(
        publish(&pool, &newer, user_id, device_id, 0, true).await,
        None
    );
    set_disabled(&pool, user_id, false).await;
    assert_eq!(durable_epoch(&pool, user_id, device_id).await, None);

    // The newer stage publishes once and is consumed.
    assert_eq!(
        publish(&pool, &newer, user_id, device_id, 0, true).await,
        Some(2)
    );
    assert_eq!(durable_epoch(&pool, user_id, device_id).await, Some(2));
    assert_eq!(
        publish(&pool, &newer, user_id, device_id, 0, true).await,
        None
    );

    // The older stage lost to the newer login: it cannot lower the durable
    // epoch even with a live lease, and stays until it expires.
    live_lease(&pool, user_id, &older).await;
    assert_eq!(
        publish(&pool, &older, user_id, device_id, 0, false).await,
        None
    );
    assert_eq!(durable_epoch(&pool, user_id, device_id).await, Some(2));
    assert_eq!(stage_count(&pool, user_id).await, 1);

    // The next allocation continues above both.
    let next = Stage::new();
    assert_eq!(
        stage(&pool, user_id, device_id, 0, &next, 120).await,
        Some(3)
    );
    live_lease(&pool, user_id, &next).await;
    assert_eq!(
        publish(&pool, &next, user_id, device_id, 0, false).await,
        Some(3)
    );
    assert_eq!(durable_epoch(&pool, user_id, device_id).await, Some(3));
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn login_epoch_stage_cleanup_removes_only_expired_stages() {
    let pool = epoch_pool().await;
    let user_id = epoch_account(&pool, "epoch-cleanup").await;
    let device_id = Uuid::new_v4();
    let expired = Stage::new();
    let live = Stage::new();
    assert_eq!(
        stage(&pool, user_id, device_id, 0, &expired, 120).await,
        Some(1)
    );
    assert_eq!(
        stage(&pool, user_id, device_id, 0, &live, 120).await,
        Some(2)
    );
    sqlx::query(
        "UPDATE user_agent_login_epoch_stages
            SET expires_at=clock_timestamp()-INTERVAL '1 second'
          WHERE operation_id=$1",
    )
    .bind(expired.operation_id)
    .execute(&pool)
    .await
    .unwrap();

    // An expired stage no longer publishes.
    binding_claim(&pool, user_id, &expired).await;
    assert_eq!(
        publish(&pool, &expired, user_id, device_id, 0, true).await,
        None
    );

    assert_eq!(cleanup(&pool, 0).await, 0);
    assert_eq!(cleanup(&pool, 10_001).await, 0);
    assert_eq!(stage_count(&pool, user_id).await, 2);
    // Other tests may leave expired stages in a shared database; the live
    // stage of this account always survives.
    assert!(cleanup(&pool, 10_000).await >= 1);
    let remaining: Vec<Uuid> = sqlx::query_scalar(
        "SELECT operation_id FROM user_agent_login_epoch_stages WHERE user_id=$1",
    )
    .bind(user_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(remaining, [live.operation_id]);
}
