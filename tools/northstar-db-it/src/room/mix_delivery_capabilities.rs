//! Migration 0196 moves every runtime write and lock on MIX delivery
//! recipients and BOSH delivery fences behind capability functions. These
//! checks pin the invariants that the functions now own, because the runtime
//! role can no longer write either table directly.

use super::mix_delivery_route_wake::insert_delivery;
use sqlx::PgPool;
use uuid::Uuid;

async fn isolated_pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    crate::support::mix_hosted_elsewhere(&pool).await;
    pool
}

fn sqlstate(error: sqlx::Error) -> String {
    error
        .as_database_error()
        .and_then(|error| error.code().map(|code| code.into_owned()))
        .unwrap_or_default()
}

async fn insert_recipient(
    pool: &PgPool,
    event_id: Uuid,
    recipient: &str,
    sequence: i64,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT northstar_mix_delivery_recipients_insert(
             $1,ARRAY[$2]::uuid[],ARRAY[$3]::uuid[],ARRAY[$4]::text[],
             ARRAY[$5]::int8[],ARRAY[NULL]::uuid[],NULL)",
    )
    .bind(event_id)
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4())
    .bind(recipient)
    .bind(sequence)
    .fetch_one(pool)
    .await
}

async fn lease(pool: &PgPool, delivery_id: Uuid) -> Uuid {
    let token = Uuid::new_v4();
    sqlx::query(
        "UPDATE mix_delivery_recipients
            SET lease_token=$2,lease_until=clock_timestamp()+interval '60 seconds'
          WHERE delivery_id=$1",
    )
    .bind(delivery_id)
    .bind(token)
    .execute(pool)
    .await
    .unwrap();
    token
}

async fn boolean(pool: &PgPool, sql: &'static str, binds: (Uuid, Uuid, Option<i64>)) -> bool {
    let mut query = sqlx::query_scalar::<_, bool>(sql)
        .bind(binds.0)
        .bind(binds.1);
    if let Some(value) = binds.2 {
        query = query.bind(value);
    }
    query.fetch_one(pool).await.unwrap()
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_delivery_capabilities_refuse_out_of_order_and_foreign_writes() {
    let pool = isolated_pool().await;
    let recipient = format!("cap-{}@example.test", Uuid::new_v4().simple());
    let (event_id, delivery_id) = insert_delivery(&pool, &recipient, 1).await;

    // A recipient row must take the newest sequence from its authority row:
    // a sequence the authority has not issued yet is refused, and reusing
    // the issued one still hits the per-recipient ordering key.
    let ahead = insert_recipient(&pool, event_id, &recipient, 2).await;
    assert_eq!(sqlstate(ahead.unwrap_err()), "23514");
    let reused = insert_recipient(&pool, event_id, &recipient, 1).await;
    assert_eq!(sqlstate(reused.unwrap_err()), "23505");
    let unknown = format!("unknown-{}@example.test", Uuid::new_v4().simple());
    let orphan = insert_recipient(&pool, event_id, &unknown, 1).await;
    assert_eq!(sqlstate(orphan.unwrap_err()), "23514");

    // Rotation refuses a no-op token and needs the exact current lease.
    let token = lease(&pool, delivery_id).await;
    let same = sqlx::query_scalar::<_, bool>("SELECT northstar_mix_delivery_rotate($1,$2,$2,30)")
        .bind(delivery_id)
        .bind(token)
        .fetch_one(&pool)
        .await;
    assert_eq!(sqlstate(same.unwrap_err()), "22023");
    let rotate = "SELECT northstar_mix_delivery_rotate($1,$2,gen_random_uuid(),$3)";
    assert!(!boolean(&pool, rotate, (delivery_id, Uuid::new_v4(), Some(30))).await);
    let rotated = Uuid::new_v4();
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT northstar_mix_delivery_rotate($1,$2,$3,30)")
            .bind(delivery_id)
            .bind(token)
            .bind(rotated)
            .fetch_one(&pool)
            .await
            .unwrap()
    );

    // Retry counts only advance from the stored attempt count.
    let retry = "SELECT northstar_mix_delivery_retry($1,$2,$3::int4,0,5,'transient')";
    assert!(!boolean(&pool, retry, (delivery_id, rotated, Some(2))).await);
    assert!(boolean(&pool, retry, (delivery_id, rotated, Some(1))).await);

    // A BOSH fence needs the live lease and keeps its first response binding.
    let token = lease(&pool, delivery_id).await;
    let session = Uuid::new_v4();
    let create = "SELECT northstar_mix_bosh_fence_create($1,$2,$3,60)";
    let create_with = |lease_token| {
        sqlx::query_scalar::<_, bool>(create)
            .bind(delivery_id)
            .bind(lease_token)
            .bind(session)
            .fetch_one(&pool)
    };
    assert!(!create_with(Uuid::new_v4()).await.unwrap());
    assert!(create_with(token).await.unwrap());
    let bind = "SELECT northstar_mix_bosh_fence_bind($1,$2,$3,60)";
    assert!(boolean(&pool, bind, (delivery_id, token, Some(7))).await);
    assert!(!boolean(&pool, bind, (delivery_id, token, Some(8))).await);
    assert!(boolean(&pool, bind, (delivery_id, token, Some(7))).await);
    let expired: bool = sqlx::query_scalar("SELECT northstar_mix_bosh_fence_remove_expired($1)")
        .bind(delivery_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!expired, "a live fence must not be removed as expired");
    let release = "SELECT northstar_mix_bosh_fence_release($1,$2,$3)";
    let release_with = |owner| {
        sqlx::query_scalar::<_, bool>(release)
            .bind(delivery_id)
            .bind(owner)
            .bind(token)
            .fetch_one(&pool)
    };
    assert!(!release_with(Uuid::new_v4()).await.unwrap());
    assert!(release_with(session).await.unwrap());

    // Deferral stays bounded, and removal needs the exact lease.
    let defer = sqlx::query_scalar::<_, bool>("SELECT northstar_mix_delivery_defer($1,$2,0,31)")
        .bind(delivery_id)
        .bind(token)
        .fetch_one(&pool)
        .await;
    assert_eq!(sqlstate(defer.unwrap_err()), "22023");
    let removed: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT event_id,recipient_jid FROM northstar_mix_delivery_remove($1,$2)")
            .bind(delivery_id)
            .bind(Uuid::new_v4())
            .fetch_all(&pool)
            .await
            .unwrap();
    assert!(removed.is_empty());
    let removed: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT event_id,recipient_jid FROM northstar_mix_delivery_remove($1,$2)")
            .bind(delivery_id)
            .bind(token)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(removed, vec![(event_id, recipient)]);
    pool.close().await;
}
