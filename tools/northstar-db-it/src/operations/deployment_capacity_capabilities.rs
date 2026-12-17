//! Migration 0232 moves every runtime write and row lock on the deployment
//! capacity ledgers behind one reconcile capability. Runtime keeps only
//! SELECT, so these tests call the routine directly with the arguments a
//! compromised runtime could choose, and pin the rules it now owns: the epoch
//! transition, the usage and per-account checks, rollback of every write on a
//! refusal, exact deltas for the protected SM projection, and that every count
//! runs under the same table lock that blocks runtime creates.

use sqlx::{PgPool, Postgres, Transaction};
use std::time::Duration;
use uuid::Uuid;

type Change = (
    String,
    Option<Uuid>,
    Option<Uuid>,
    Option<i16>,
    Option<String>,
);

#[derive(Clone, Copy)]
struct Limits {
    accounts: i64,
    rooms: i64,
    rooms_per_owner: i64,
    live: i64,
    per_account: i64,
    resumable: i64,
}

const WIDE: Limits = Limits {
    accounts: 64,
    rooms: 64,
    rooms_per_owner: 2,
    live: 64,
    per_account: 2,
    resumable: 64,
};

const RECONCILE: &str = "SELECT change_kind,change_entity,change_owner,change_shard,change_detail
       FROM northstar_deployment_capacity_reconcile($1,$2,$3,$4,$5,$6,$7)";

async fn reconcile_in(
    tx: &mut Transaction<'_, Postgres>,
    epoch: Option<i64>,
    limits: Limits,
) -> Vec<Change> {
    sqlx::query_as(RECONCILE)
        .bind(epoch)
        .bind(limits.accounts)
        .bind(limits.rooms)
        .bind(limits.rooms_per_owner)
        .bind(limits.live)
        .bind(limits.per_account)
        .bind(limits.resumable)
        .fetch_all(&mut **tx)
        .await
        .unwrap()
}

async fn reconcile(pool: &PgPool, epoch: Option<i64>, limits: Limits) -> Vec<Change> {
    let mut tx = pool.begin().await.unwrap();
    let changes = reconcile_in(&mut tx, epoch, limits).await;
    tx.commit().await.unwrap();
    changes
}

fn outcome(changes: &[Change]) -> (&str, Option<&str>) {
    let last = changes.last().expect("reconcile returned no outcome");
    (last.0.as_str(), last.4.as_deref())
}

fn refused(changes: &[Change], reason: &str) {
    assert_eq!(
        changes.len(),
        1,
        "a refusal reports nothing else: {changes:?}"
    );
    let (kind, detail) = outcome(changes);
    assert_eq!(kind, "refused");
    let detail = detail.unwrap_or_default();
    assert!(detail.contains(reason), "{detail}");
}

async fn epoch(pool: &PgPool) -> (i64, i64) {
    sqlx::query_as(
        "SELECT configuration_epoch,account_limit FROM deployment_capacity_limits WHERE singleton",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn ledgers_match(pool: &PgPool) -> bool {
    sqlx::query_scalar(
        "SELECT NOT EXISTS(
             SELECT 1 FROM deployment_capacity_shards s
              WHERE s.used <> (SELECT COUNT(*) FROM deployment_capacity_allocations a
                                WHERE a.resource_kind=s.resource_kind AND a.shard=s.shard))
         AND NOT EXISTS(SELECT 1 FROM users u WHERE NOT EXISTS(
             SELECT 1 FROM deployment_capacity_allocations a
              WHERE a.resource_kind='account' AND a.entity_id=u.id))",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn user(pool: &PgPool) -> (Uuid, String) {
    let id = Uuid::new_v4();
    let username = format!("capacity-cap-{}", &id.simple().to_string()[..12]);
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(id)
        .bind(&username)
        .execute(pool)
        .await
        .unwrap();
    (id, username)
}

async fn reserve_in(
    tx: &mut Transaction<'_, Postgres>,
    user: &(Uuid, String),
    resource: &str,
) -> (Uuid, String) {
    let connection = Uuid::new_v4();
    let outcome: String =
        sqlx::query_scalar("SELECT northstar_session_reserve_live($1,$2,$3,120,FALSE)")
            .bind(connection)
            .bind(user.0)
            .bind(format!("{}@capacity.test/{resource}", user.1))
            .fetch_one(&mut **tx)
            .await
            .unwrap();
    (connection, outcome)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn capacity_reconcile_owns_the_epoch_rules_usage_checks_and_repair() {
    let pool = crate::support::operation_mutation_pool().await;

    // Invalid input is the empty set, before any lock or write.
    assert!(reconcile(&pool, None, WIDE).await.is_empty());
    assert!(reconcile(&pool, Some(0), WIDE).await.is_empty());
    assert!(reconcile(
        &pool,
        Some(1),
        Limits {
            accounts: 0,
            ..WIDE
        }
    )
    .await
    .is_empty());

    // Bootstrap adopts epoch 1 only.
    refused(
        &reconcile(&pool, Some(2), WIDE).await,
        "bootstrap authority at epoch 1",
    );
    assert_eq!(epoch(&pool).await.0, 0);
    assert_eq!(
        outcome(&reconcile(&pool, Some(1), WIDE).await).0,
        "reconciled"
    );
    assert_eq!(epoch(&pool).await, (1, 64));
    let configured_at: String = sqlx::query_scalar(
        "SELECT configured_at::text FROM deployment_capacity_limits WHERE singleton",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    // A healthy peer with the same epoch and values writes nothing.
    assert_eq!(
        reconcile(&pool, Some(1), WIDE).await,
        vec![("consistent".to_owned(), None, None, None, None)]
    );
    let unchanged: String = sqlx::query_scalar(
        "SELECT configured_at::text FROM deployment_capacity_limits WHERE singleton",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(unchanged, configured_at);

    // The epoch never repeats with other values, skips or moves backwards.
    refused(
        &reconcile(
            &pool,
            Some(1),
            Limits {
                accounts: 65,
                ..WIDE
            },
        )
        .await,
        "values differ at PostgreSQL authority epoch 1",
    );
    refused(
        &reconcile(&pool, Some(3), WIDE).await,
        "advance by exactly one",
    );
    assert_eq!(
        outcome(&reconcile(&pool, Some(2), WIDE).await).0,
        "reconciled"
    );
    refused(
        &reconcile(&pool, Some(1), WIDE).await,
        "older than PostgreSQL authority epoch 2",
    );

    // Limits never drop below authoritative usage, and a refusal undoes the
    // expired-lease cleanup it ran first.
    let first = user(&pool).await;
    let second = user(&pool).await;
    let third = user(&pool).await;
    let mut tx = pool.begin().await.unwrap();
    let (kept, reserved) = reserve_in(&mut tx, &first, "one").await;
    assert_eq!(reserved, "reserved");
    let (doomed, reserved) = reserve_in(&mut tx, &first, "two").await;
    assert_eq!(reserved, "reserved");
    tx.commit().await.unwrap();
    sqlx::query(
        "UPDATE deployment_session_leases
            SET lease_until=clock_timestamp()-INTERVAL '1 minute' WHERE connection_id=$1",
    )
    .bind(doomed)
    .execute(&pool)
    .await
    .unwrap();
    refused(
        &reconcile(
            &pool,
            Some(3),
            Limits {
                accounts: 2,
                ..WIDE
            },
        )
        .await,
        "below authoritative usage (accounts 3/2",
    );
    let leases: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM deployment_session_leases")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(leases, 2, "the refused call kept its lease cleanup");
    assert_eq!(epoch(&pool).await, (2, 64));

    // Per-account maxima are checked too, after the doomed lease is gone.
    let mut tx = pool.begin().await.unwrap();
    let (_, reserved) = reserve_in(&mut tx, &second, "one").await;
    assert_eq!(reserved, "reserved");
    let (_, reserved) = reserve_in(&mut tx, &second, "two").await;
    assert_eq!(reserved, "reserved");
    tx.commit().await.unwrap();
    refused(
        &reconcile(
            &pool,
            Some(3),
            Limits {
                per_account: 1,
                ..WIDE
            },
        )
        .await,
        "per-account capacity is below authoritative usage (rooms 0/2, live sessions 2/1",
    );

    // A divergent ledger is repaired at the committed epoch, and the call
    // reports the exact live-session allocation and lease it removed.
    sqlx::query(
        "WITH removed AS (
             DELETE FROM deployment_capacity_allocations
              WHERE resource_kind='account' AND entity_id=$1 RETURNING shard)
         UPDATE deployment_capacity_shards SET used=used-1
          WHERE resource_kind='account' AND shard=(SELECT shard FROM removed)",
    )
    .bind(third.0)
    .execute(&pool)
    .await
    .unwrap();
    assert!(!ledgers_match(&pool).await);
    let changes = reconcile(&pool, Some(2), WIDE).await;
    assert_eq!(outcome(&changes).0, "reconciled");
    let doomed_lease: Uuid = doomed;
    assert!(changes
        .iter()
        .any(|change| change.0 == "removed" && change.1 == Some(doomed_lease)));
    assert!(changes.iter().any(|change| change.0 == "deleted"
        && change.1 == Some(doomed_lease)
        && change.2 == Some(first.0)));
    assert!(!changes.iter().any(|change| change.1 == Some(kept)));
    assert!(ledgers_match(&pool).await);
    assert_eq!(epoch(&pool).await, (2, 64));
    let live_counter: i64 = sqlx::query_scalar(
        "SELECT used FROM deployment_account_capacity
          WHERE resource_kind='live_session' AND owner_id=$1",
    )
    .bind(first.0)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(live_counter, 1);
    pool.close().await;
}

/// Under repository conformance every connection runs as an isolated NOLOGIN
/// role, which cannot read the wait event of a session that logged in as
/// another role, so ask the lock manager instead of pg_stat_activity.
async fn waiting_on_a_lock(pool: &PgPool, pid: i32) -> bool {
    for _ in 0..100 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT pg_catalog.cardinality(pg_catalog.pg_blocking_pids($1)) > 0",
        )
        .bind(pid)
        .fetch_one(pool)
        .await
        .unwrap();
        if waiting {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn capacity_reconcile_counts_under_the_same_table_lock_as_runtime_creates() {
    let pool = crate::support::operation_mutation_pool().await;
    assert_eq!(
        outcome(&reconcile(&pool, Some(1), WIDE).await).0,
        "reconciled"
    );
    let owner = user(&pool).await;
    let mut tx = pool.begin().await.unwrap();
    assert_eq!(reserve_in(&mut tx, &owner, "one").await.1, "reserved");
    tx.commit().await.unwrap();

    // A runtime create holds its row locks; the reconcile waits for it and
    // then counts the committed lease, so the one-session limit is refused.
    let mut create = pool.begin().await.unwrap();
    assert_eq!(reserve_in(&mut create, &owner, "two").await.1, "reserved");
    let waiter_pool = pool.clone();
    let (pid_sender, pid_receiver) = tokio::sync::oneshot::channel();
    let waiter = tokio::spawn(async move {
        let mut tx = waiter_pool.begin().await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        pid_sender.send(pid).unwrap();
        let changes = reconcile_in(&mut tx, Some(2), Limits { live: 1, ..WIDE }).await;
        tx.rollback().await.unwrap();
        changes
    });
    let pid = pid_receiver.await.unwrap();
    assert!(
        waiting_on_a_lock(&pool, pid).await,
        "reconcile did not wait on the create"
    );
    create.commit().await.unwrap();
    refused(
        &waiter.await.unwrap(),
        "below authoritative usage (accounts 1/64, rooms 0/64, live sessions 2/1",
    );

    // While a reconcile holds the table lock, a runtime create waits for it.
    let mut held = pool.begin().await.unwrap();
    assert_eq!(
        outcome(&reconcile_in(&mut held, Some(1), WIDE).await).0,
        "consistent"
    );
    let creator_pool = pool.clone();
    let creator_owner = owner.clone();
    let (pid_sender, pid_receiver) = tokio::sync::oneshot::channel();
    let creator = tokio::spawn(async move {
        let mut tx = creator_pool.begin().await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        pid_sender.send(pid).unwrap();
        let reserved = reserve_in(&mut tx, &creator_owner, "three").await.1;
        tx.rollback().await.unwrap();
        reserved
    });
    let pid = pid_receiver.await.unwrap();
    assert!(
        waiting_on_a_lock(&pool, pid).await,
        "create did not wait on the reconcile"
    );
    held.rollback().await.unwrap();
    // The owner already has two sessions against a per-account limit of two.
    assert_eq!(creator.await.unwrap(), "capacity_exhausted");
    pool.close().await;
}
