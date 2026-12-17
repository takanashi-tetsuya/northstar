//! Migration 0224 moves the runtime `audit_log` append behind
//! `northstar_audit_log_append`. Runtime keeps only SELECT on the table, so
//! these tests call the routine directly with the arguments a compromised
//! runtime could choose, and pin what the routine now owns: the action and
//! details shape, the database-chosen id and creation time, and the same
//! ROW EXCLUSIVE lock the direct INSERT took against the SHARE barrier the
//! first audit export page takes (migration 0201).

use sqlx::{PgConnection, Postgres, Transaction};
use std::time::Duration;
use uuid::Uuid;

async fn append(
    connection: &mut PgConnection,
    actor: Option<Uuid>,
    action: Option<&str>,
    target: Option<&str>,
    details: Option<serde_json::Value>,
    request_id: Option<Uuid>,
) -> Option<bool> {
    sqlx::query_scalar("SELECT northstar_audit_log_append($1,$2,$3,$4,$5,NULL)")
        .bind(actor)
        .bind(action)
        .bind(target)
        .bind(details)
        .bind(request_id)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn rows_for(connection: &mut PgConnection, target: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE target=$1")
        .bind(target)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn create_admin(connection: &mut PgConnection) -> Uuid {
    let admin = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users(id,username,password_hash,is_admin) VALUES($1,$2,'test-only',TRUE)",
    )
    .bind(admin)
    .bind(format!("audit-{}", admin.simple()))
    .execute(&mut *connection)
    .await
    .unwrap();
    admin
}

async fn delete_user(connection: &mut PgConnection, user: Uuid) {
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(user)
        .execute(&mut *connection)
        .await
        .unwrap();
}

async fn finished_within<T>(handle: &tokio::task::JoinHandle<T>, wait: Duration) -> bool {
    tokio::time::sleep(wait).await;
    handle.is_finished()
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn audit_log_append_writes_one_row_and_returns_null_for_invalid_input() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let target = format!("audit-walk-{}", Uuid::new_v4().simple());
    let actor = Uuid::new_v4();
    let request_id = Uuid::new_v4();
    let object = serde_json::json!({"step": 1});

    for (action, details) in [
        (None, Some(object.clone())),
        (Some("audit"), Some(object.clone())),
        (Some("Audit.Walk"), Some(object.clone())),
        (Some("audit.walk."), Some(object.clone())),
        (Some("audit..walk"), Some(object.clone())),
        (Some("audit.walk-step"), Some(object.clone())),
        (Some("audit.walk"), None),
        (Some("audit.walk"), Some(serde_json::json!(["step"]))),
        (Some("audit.walk"), Some(serde_json::json!("step"))),
    ] {
        assert_eq!(
            append(
                &mut transaction,
                Some(actor),
                action,
                Some(&target),
                details,
                Some(request_id)
            )
            .await,
            None,
            "{action:?} must be refused as invalid input"
        );
    }
    let too_long = format!("audit.{}", "a".repeat(123));
    assert_eq!(too_long.len(), 129);
    assert_eq!(
        append(
            &mut transaction,
            None,
            Some(&too_long),
            Some(&target),
            Some(object.clone()),
            None
        )
        .await,
        None
    );
    assert_eq!(rows_for(&mut transaction, &target).await, 0);

    let longest = format!("audit.{}", "a".repeat(122));
    assert_eq!(
        append(
            &mut transaction,
            None,
            Some(&longest),
            Some(&target),
            Some(serde_json::json!({})),
            None
        )
        .await,
        Some(true)
    );
    assert_eq!(
        append(
            &mut transaction,
            Some(actor),
            Some("audit.walk_step.done"),
            Some(&target),
            Some(object.clone()),
            Some(request_id)
        )
        .await,
        Some(true)
    );
    let row: (Option<Uuid>, serde_json::Value, Option<Uuid>, bool, bool) = sqlx::query_as(
        "SELECT actor_id, details, request_id, ip_address IS NULL,
                created_at = transaction_timestamp()
           FROM audit_log WHERE target=$1 AND action='audit.walk_step.done'",
    )
    .bind(&target)
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    assert_eq!(row, (Some(actor), object, Some(request_id), true, true));
    assert_eq!(rows_for(&mut transaction, &target).await, 2);
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn audit_log_append_and_the_export_barrier_wait_for_each_other() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut setup = pool.acquire().await.unwrap();
    let admin = create_admin(&mut setup).await;
    drop(setup);
    let target = format!("audit-barrier-{}", Uuid::new_v4().simple());

    // The export barrier holds SHARE: an append queues behind it, and the
    // export's snapshot never sees the row.
    let mut export: Transaction<'static, Postgres> = pool.begin().await.unwrap();
    let locked: Option<bool> =
        sqlx::query_scalar("SELECT northstar_audit_log_lock_table_share($1)")
            .bind(admin)
            .fetch_one(&mut *export)
            .await
            .unwrap();
    assert_eq!(locked, Some(true));
    let append_pool = pool.clone();
    let append_target = target.clone();
    let appender = tokio::spawn(async move {
        let mut transaction = append_pool.begin().await.unwrap();
        let appended = append(
            &mut transaction,
            None,
            Some("audit.barrier"),
            Some(&append_target),
            Some(serde_json::json!({"side": "append"})),
            None,
        )
        .await;
        transaction.commit().await.unwrap();
        appended
    });
    assert!(
        !finished_within(&appender, Duration::from_millis(500)).await,
        "an append must wait for the export barrier"
    );
    assert_eq!(rows_for(&mut export, &target).await, 0);
    export.commit().await.unwrap();
    let appended = tokio::time::timeout(Duration::from_secs(10), appender)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(appended, Some(true));

    // An open append holds ROW EXCLUSIVE: the export barrier queues behind
    // it and then sees the committed row.
    let mut appending = pool.begin().await.unwrap();
    assert_eq!(
        append(
            &mut appending,
            None,
            Some("audit.barrier"),
            Some(&target),
            Some(serde_json::json!({"side": "append-first"})),
            None
        )
        .await,
        Some(true)
    );
    let export_pool = pool.clone();
    let export_target = target.clone();
    let exporter = tokio::spawn(async move {
        let mut export = export_pool.begin().await.unwrap();
        let locked: Option<bool> =
            sqlx::query_scalar("SELECT northstar_audit_log_lock_table_share($1)")
                .bind(admin)
                .fetch_one(&mut *export)
                .await
                .unwrap();
        let seen = rows_for(&mut export, &export_target).await;
        export.commit().await.unwrap();
        (locked, seen)
    });
    assert!(
        !finished_within(&exporter, Duration::from_millis(500)).await,
        "the export barrier must wait for an open append"
    );
    appending.commit().await.unwrap();
    let (locked, seen) = tokio::time::timeout(Duration::from_secs(10), exporter)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((locked, seen), (Some(true), 2));

    let mut cleanup = pool.acquire().await.unwrap();
    delete_user(&mut cleanup, admin).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn audit_log_concurrent_appends_each_write_exactly_one_row() {
    let pool = crate::support::operation_mutation_pool().await;
    let target = format!("audit-concurrent-{}", Uuid::new_v4().simple());
    let mut attempts = Vec::new();
    for attempt in 0..8 {
        let pool = pool.clone();
        let target = target.clone();
        attempts.push(tokio::spawn(async move {
            let mut transaction = pool.begin().await.unwrap();
            let appended = append(
                &mut transaction,
                None,
                Some("audit.concurrent"),
                Some(&target),
                Some(serde_json::json!({"attempt": attempt})),
                None,
            )
            .await;
            transaction.commit().await.unwrap();
            appended
        }));
    }
    for attempt in attempts {
        assert_eq!(attempt.await.unwrap(), Some(true));
    }
    let mut connection = pool.acquire().await.unwrap();
    let (rows, ids, attempts): (i64, i64, i64) = sqlx::query_as(
        "SELECT count(*), count(DISTINCT id), count(DISTINCT details->>'attempt')
           FROM audit_log WHERE target=$1",
    )
    .bind(&target)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!((rows, ids, attempts), (8, 8, 8));
}
