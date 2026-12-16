//! Migration 0222 moves every runtime write and row lock on
//! `abuse_message_admissions` and `abuse_message_admission_capacity` behind
//! capability functions. Runtime keeps only SELECT on the tables, so these
//! tests call the routines directly with the arguments a compromised runtime
//! could choose, and pin the invariants the routines now own: the admission
//! key lock, the lease and payload fences, the per-account and per-shard
//! limits and the serialization of the per-account count.

use sqlx::{PgConnection, Postgres, Transaction};
use std::time::Duration;
use uuid::Uuid;

const ACCOUNT_ADMISSION_LIMIT: i64 = 4_096;
const SHARD_ADMISSION_LIMIT: i32 = 32_768;

fn admission_key() -> Vec<u8> {
    let mut key = Vec::with_capacity(32);
    key.extend_from_slice(Uuid::new_v4().as_bytes());
    key.extend_from_slice(Uuid::new_v4().as_bytes());
    key
}

fn payload() -> Vec<u8> {
    admission_key()
}

fn shard(key: &[u8]) -> i16 {
    i16::from(key[8] % 64)
}

async fn create_user(connection: &mut PgConnection, label: &str) -> Uuid {
    let user = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(user)
        .bind(format!("{label}-{}", user.simple()))
        .execute(&mut *connection)
        .await
        .unwrap();
    user
}

async fn begin_lock(connection: &mut PgConnection, keys: &[Vec<u8>]) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT northstar_abuse_message_admissions_begin_lock($1::bytea[]) IS NOT NULL",
    )
    .bind(keys)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

async fn reserve(
    connection: &mut PgConnection,
    key: &[u8],
    actor: Uuid,
    payload_mac: &[u8],
    lease: Uuid,
) -> Option<bool> {
    sqlx::query_scalar(
        "SELECT northstar_abuse_message_admission_reserve(
             $1, 'db-it-key', $2, $3, NULL, $4, clock_timestamp())",
    )
    .bind(key)
    .bind(actor)
    .bind(payload_mac)
    .bind(lease)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

async fn accept(
    connection: &mut PgConnection,
    key: &[u8],
    payload_mac: &[u8],
    lease: Uuid,
) -> Option<bool> {
    sqlx::query_scalar("SELECT northstar_abuse_message_admission_accept($1,$2,$3)")
        .bind(key)
        .bind(payload_mac)
        .bind(lease)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn reclaim(
    connection: &mut PgConnection,
    key: &[u8],
    actor: Uuid,
    payload_mac: &[u8],
    lease: Uuid,
) -> Option<bool> {
    sqlx::query_scalar(
        "SELECT northstar_abuse_message_admission_reclaim($1,$2,$3,$4,clock_timestamp())",
    )
    .bind(key)
    .bind(actor)
    .bind(payload_mac)
    .bind(lease)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

async fn capacity(connection: &mut PgConnection, shard: i16) -> i32 {
    sqlx::query_scalar("SELECT active_records FROM abuse_message_admission_capacity WHERE shard=$1")
        .bind(shard)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

/// Fills an account with live admissions, counted in their shard as the
/// capability would have counted them.
async fn fill_account(connection: &mut PgConnection, actor: Uuid, rows: i64) {
    sqlx::query(
        "WITH filler AS (
             SELECT decode(md5($1::text || position::text) || md5(position::text || $1::text),
                           'hex') AS admission_key
               FROM generate_series(1, $2) position
         ), inserted AS (
             INSERT INTO abuse_message_admissions
                 (admission_key, key_id, actor_id, capacity_shard, payload_mac,
                  state, lease_token, lease_expires_at, expires_at)
             SELECT filler.admission_key, 'db-it-filler', $1,
                    (get_byte(filler.admission_key, 8) % 64)::smallint,
                    filler.admission_key, 'pending', gen_random_uuid(),
                    clock_timestamp() + INTERVAL '1 minute',
                    clock_timestamp() + INTERVAL '30 minutes'
               FROM filler
             RETURNING capacity_shard
         )
         UPDATE abuse_message_admission_capacity capacity
            SET active_records = capacity.active_records + counted.rows
           FROM (SELECT capacity_shard, count(*)::integer AS rows
                   FROM inserted GROUP BY capacity_shard) counted
          WHERE capacity.shard = counted.capacity_shard",
    )
    .bind(actor)
    .bind(rows)
    .execute(&mut *connection)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn abuse_admissions_are_reserved_reclaimed_and_accepted_only_under_their_key_lock() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let actor = create_user(tx, "admission-capability").await;
    let key = admission_key();
    let mac = payload();
    let lease = Uuid::new_v4();

    // Invalid input is NULL, before any lock or row is looked at.
    assert_eq!(reserve(tx, &key[..31], actor, &mac, lease).await, None);
    assert_eq!(reserve(tx, &key, actor, &mac[..8], lease).await, None);
    assert_eq!(accept(tx, &key, &mac[..8], lease).await, None);
    assert_eq!(reclaim(tx, &key[..1], actor, &mac, lease).await, None);
    let future: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_abuse_message_admission_reserve(
             $1,'db-it-key',$2,$3,NULL,$4,clock_timestamp() + INTERVAL '1 minute')",
    )
    .bind(&key)
    .bind(actor)
    .bind(&mac)
    .bind(lease)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(future, None);
    for invalid in [Vec::<Vec<u8>>::new(), vec![vec![0_u8; 31]]] {
        assert!(!begin_lock(tx, &invalid).await);
    }
    assert!(!begin_lock(tx, &vec![admission_key(); 17]).await);

    // Without the key's advisory lock every write is refused.
    assert_eq!(reserve(tx, &key, actor, &mac, lease).await, Some(false));
    assert_eq!(accept(tx, &key, &mac, lease).await, Some(false));
    assert_eq!(reclaim(tx, &key, actor, &mac, lease).await, Some(false));

    // Under the lock a new key reserves once, with the runtime's lifetimes,
    // and moves its shard counter by one.
    assert!(begin_lock(tx, std::slice::from_ref(&key)).await);
    let before = capacity(tx, shard(&key)).await;
    assert_eq!(reserve(tx, &key, actor, &mac, lease).await, Some(true));
    assert_eq!(capacity(tx, shard(&key)).await, before + 1);
    let (state, lease_seconds, expiry_minutes, stored_shard): (String, f64, f64, i16) =
        sqlx::query_as(
            "SELECT state,
                    extract(epoch FROM lease_expires_at - created_at)::float8,
                    extract(epoch FROM expires_at - created_at)::float8 / 60,
                    capacity_shard
               FROM abuse_message_admissions WHERE admission_key=$1",
        )
        .bind(&key)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(state, "pending");
    assert!((lease_seconds - 60.0).abs() < 5.0, "{lease_seconds}");
    assert!((expiry_minutes - 30.0).abs() < 1.0, "{expiry_minutes}");
    assert_eq!(stored_shard, shard(&key));
    assert_eq!(reserve(tx, &key, actor, &mac, lease).await, Some(false));
    assert_eq!(capacity(tx, shard(&key)).await, before + 1);

    // Reclaim needs an expired lease of the same account and payload.
    let next_lease = Uuid::new_v4();
    assert_eq!(
        reclaim(tx, &key, actor, &mac, next_lease).await,
        Some(false)
    );
    sqlx::query(
        "UPDATE abuse_message_admissions
            SET lease_expires_at = created_at
          WHERE admission_key=$1",
    )
    .bind(&key)
    .execute(&mut *tx)
    .await
    .unwrap();
    assert_eq!(
        reclaim(tx, &key, Uuid::new_v4(), &mac, next_lease).await,
        Some(false)
    );
    assert_eq!(
        reclaim(tx, &key, actor, &payload(), next_lease).await,
        Some(false)
    );
    assert_eq!(reclaim(tx, &key, actor, &mac, next_lease).await, Some(true));

    // Accept needs the current lease token and the same payload.
    assert_eq!(accept(tx, &key, &mac, lease).await, Some(false));
    assert_eq!(accept(tx, &key, &payload(), next_lease).await, Some(false));
    assert_eq!(accept(tx, &key, &mac, next_lease).await, Some(true));
    let (state, accepted_hours): (String, f64) = sqlx::query_as(
        "SELECT state, extract(epoch FROM expires_at - accepted_at)::float8 / 3600
           FROM abuse_message_admissions WHERE admission_key=$1",
    )
    .bind(&key)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(state, "accepted");
    assert!((accepted_hours - 6.0).abs() < 0.01, "{accepted_hours}");
    assert_eq!(accept(tx, &key, &mac, next_lease).await, Some(false));
    assert_eq!(reclaim(tx, &key, actor, &mac, lease).await, Some(false));

    // The finalize lock takes the same advisory lock, so a fresh transaction
    // holding only it can still accept nothing that is not pending.
    let locked: Option<bool> =
        sqlx::query_scalar("SELECT northstar_abuse_message_admission_lock($1)")
            .bind(&key)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(locked, Some(true));
    let locked: Option<bool> =
        sqlx::query_scalar("SELECT northstar_abuse_message_admission_lock($1)")
            .bind(&key[..4])
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(locked, None);
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn abuse_admission_account_and_shard_limits_are_enforced_by_the_capability() {
    let pool = crate::support::operation_mutation_pool().await;

    // Per-account limit: 4,095 live admissions leave room for one more.
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let actor = create_user(tx, "admission-account-limit").await;
    fill_account(tx, actor, ACCOUNT_ADMISSION_LIMIT - 1).await;
    let last = admission_key();
    assert!(begin_lock(tx, std::slice::from_ref(&last)).await);
    assert_eq!(
        reserve(tx, &last, actor, &payload(), Uuid::new_v4()).await,
        Some(true)
    );
    let over = admission_key();
    assert!(begin_lock(tx, std::slice::from_ref(&over)).await);
    let before = capacity(tx, shard(&over)).await;
    assert_eq!(
        reserve(tx, &over, actor, &payload(), Uuid::new_v4()).await,
        Some(false)
    );
    assert_eq!(capacity(tx, shard(&over)).await, before);
    // Expired admissions do not count against the account.
    sqlx::query(
        "UPDATE abuse_message_admissions SET expires_at = clock_timestamp() - INTERVAL '1 second',
                lease_expires_at = created_at
          WHERE actor_id=$1 AND key_id='db-it-filler'
            AND admission_key = (SELECT admission_key FROM abuse_message_admissions
                                  WHERE actor_id=$1 AND key_id='db-it-filler' LIMIT 1)",
    )
    .bind(actor)
    .execute(&mut *tx)
    .await
    .unwrap();
    assert_eq!(
        reserve(tx, &over, actor, &payload(), Uuid::new_v4()).await,
        Some(true)
    );
    transaction.rollback().await.unwrap();

    // Per-shard limit: a full shard refuses without inserting a row.
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let actor = create_user(tx, "admission-shard-limit").await;
    let key = admission_key();
    assert!(begin_lock(tx, std::slice::from_ref(&key)).await);
    sqlx::query("UPDATE abuse_message_admission_capacity SET active_records=$2 WHERE shard=$1")
        .bind(shard(&key))
        .bind(SHARD_ADMISSION_LIMIT)
        .execute(&mut *tx)
        .await
        .unwrap();
    assert_eq!(
        reserve(tx, &key, actor, &payload(), Uuid::new_v4()).await,
        Some(false)
    );
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM abuse_message_admissions WHERE admission_key=$1")
            .bind(&key)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(stored, 0);
    assert_eq!(capacity(tx, shard(&key)).await, SHARD_ADMISSION_LIMIT);
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn abuse_admission_expiry_drops_rows_and_releases_their_shard_slots() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let actor = create_user(tx, "admission-expiry").await;
    let first = admission_key();
    let second = admission_key();
    let mac = payload();
    assert!(begin_lock(tx, &[first.clone(), second.clone()]).await);
    assert_eq!(
        reserve(tx, &first, actor, &mac, Uuid::new_v4()).await,
        Some(true)
    );
    assert_eq!(
        reserve(tx, &second, actor, &mac, Uuid::new_v4()).await,
        Some(true)
    );
    sqlx::query(
        "UPDATE abuse_message_admissions
            SET expires_at = clock_timestamp() - INTERVAL '1 second',
                lease_expires_at = created_at
          WHERE admission_key = ANY($1)",
    )
    .bind(vec![first.clone(), second.clone()])
    .execute(&mut *tx)
    .await
    .unwrap();

    // Begin drops an expired candidate row and its slot goes back.
    let first_shard = capacity(tx, shard(&first)).await;
    assert!(begin_lock(tx, std::slice::from_ref(&first)).await);
    assert_eq!(capacity(tx, shard(&first)).await, first_shard - 1);
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM abuse_message_admissions WHERE admission_key=$1")
            .bind(&first)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(remaining, 0);

    // The periodic cleanup is bounded and releases slots the same way.
    for invalid in [0_i64, 10_001] {
        let deleted: Option<i64> =
            sqlx::query_scalar("SELECT northstar_abuse_message_admissions_delete_expired($1)")
                .bind(invalid)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        assert_eq!(deleted, None);
    }
    let second_shard = capacity(tx, shard(&second)).await;
    let deleted: Option<i64> =
        sqlx::query_scalar("SELECT northstar_abuse_message_admissions_delete_expired(10000)")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert!(deleted.unwrap() >= 1);
    assert_eq!(capacity(tx, shard(&second)).await, second_shard - 1);
    transaction.rollback().await.unwrap();
}

async fn finished_within<T>(handle: &tokio::task::JoinHandle<T>, wait: Duration) -> bool {
    tokio::time::sleep(wait).await;
    handle.is_finished()
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn abuse_admission_key_lock_waits_for_the_holder_and_then_sees_its_row() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut setup = pool.acquire().await.unwrap();
    let actor = create_user(&mut setup, "admission-key-wait").await;
    drop(setup);
    let key = admission_key();
    let mac = payload();
    let lease = Uuid::new_v4();

    let mut holder = pool.begin().await.unwrap();
    assert!(begin_lock(&mut holder, std::slice::from_ref(&key)).await);
    assert_eq!(
        reserve(&mut holder, &key, actor, &mac, lease).await,
        Some(true)
    );

    // A second request for the same key queues behind the holder (two-phase
    // idempotency: it must observe the holder's outcome, not race it).
    let contender_pool = pool.clone();
    let contender_key = key.clone();
    let contender = tokio::spawn(async move {
        let mut contender: Transaction<'static, Postgres> = contender_pool.begin().await.unwrap();
        assert!(begin_lock(&mut contender, std::slice::from_ref(&contender_key)).await);
        let rows: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM abuse_message_admissions WHERE admission_key=$1",
        )
        .bind(&contender_key)
        .fetch_one(&mut *contender)
        .await
        .unwrap();
        let reserved = reserve(
            &mut contender,
            &contender_key,
            actor,
            &payload(),
            Uuid::new_v4(),
        )
        .await;
        contender.rollback().await.unwrap();
        (rows, reserved)
    });
    assert!(
        !finished_within(&contender, Duration::from_millis(500)).await,
        "begin must wait for the admission key lock"
    );
    holder.commit().await.unwrap();
    let (rows, reserved) = tokio::time::timeout(Duration::from_secs(10), contender)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rows, 1);
    assert_eq!(reserved, Some(false));

    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(actor)
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn abuse_admission_account_count_is_serialized_across_concurrent_reservations() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut setup = pool.begin().await.unwrap();
    let actor = create_user(&mut setup, "admission-account-race").await;
    fill_account(&mut setup, actor, ACCOUNT_ADMISSION_LIMIT - 1).await;
    setup.commit().await.unwrap();

    // The holder takes the last slot for the account but has not committed.
    let mut holder = pool.begin().await.unwrap();
    let first = admission_key();
    assert!(begin_lock(&mut holder, std::slice::from_ref(&first)).await);
    assert_eq!(
        reserve(&mut holder, &first, actor, &payload(), Uuid::new_v4()).await,
        Some(true)
    );

    // A different key for the same account must wait on the per-account
    // lock: counting under snapshot visibility alone would see 4,095 rows
    // and admit past the limit.
    let contender_pool = pool.clone();
    let contender = tokio::spawn(async move {
        let mut contender: Transaction<'static, Postgres> = contender_pool.begin().await.unwrap();
        let second = admission_key();
        assert!(begin_lock(&mut contender, std::slice::from_ref(&second)).await);
        let reserved = reserve(&mut contender, &second, actor, &payload(), Uuid::new_v4()).await;
        contender.rollback().await.unwrap();
        reserved
    });
    assert!(
        !finished_within(&contender, Duration::from_millis(500)).await,
        "reserve must wait for the per-account lock"
    );
    holder.commit().await.unwrap();
    let reserved = tokio::time::timeout(Duration::from_secs(10), contender)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reserved, Some(false));

    // Concurrent reservations for one account never exceed the limit.
    sqlx::query("DELETE FROM abuse_message_admissions WHERE admission_key=$1")
        .bind(&first)
        .execute(&pool)
        .await
        .unwrap();
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let task_pool = pool.clone();
        tasks.push(tokio::spawn(async move {
            let mut transaction = task_pool.begin().await.unwrap();
            let key = admission_key();
            assert!(begin_lock(&mut transaction, std::slice::from_ref(&key)).await);
            let reserved = reserve(&mut transaction, &key, actor, &payload(), Uuid::new_v4()).await;
            transaction.commit().await.unwrap();
            reserved
        }));
    }
    let mut admitted = 0;
    for task in tasks {
        if task.await.unwrap() == Some(true) {
            admitted += 1;
        }
    }
    assert_eq!(admitted, 1);
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM abuse_message_admissions
          WHERE actor_id=$1 AND expires_at > clock_timestamp()",
    )
    .bind(actor)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(live, ACCOUNT_ADMISSION_LIMIT);

    // Deleting the account releases every slot through the delete trigger.
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(actor)
        .execute(&pool)
        .await
        .unwrap();
}
