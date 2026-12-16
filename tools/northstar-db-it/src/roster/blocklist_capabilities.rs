//! Migration 0217 moves every runtime write and row lock on `blocked_jids`,
//! `blocklist_revisions` and `blocklist_change_log` behind capability
//! functions. Runtime keeps only SELECT on the tables, so these tests call the
//! routines directly with the arguments a compromised runtime could choose,
//! and pin the invariants the routines now own: a change advances the
//! revision once and journals exactly the changed patterns, and the
//! 1,024-pattern quota is counted under the same two locks the runtime takes
//! (the owner's users row FOR UPDATE, then the block policy advisory lock).

use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

async fn account(connection: &mut PgConnection, prefix: &str, disabled: bool) -> Uuid {
    let id = Uuid::new_v4();
    let username = format!("{prefix}-{}", &id.simple().to_string()[..12]);
    sqlx::query(
        "INSERT INTO users(id,username,password_hash,is_disabled) VALUES($1,$2,'test-only',$3)",
    )
    .bind(id)
    .bind(&username)
    .bind(disabled)
    .execute(&mut *connection)
    .await
    .unwrap();
    id
}

/// The revision and the changed patterns, or `None` when the call refused.
async fn call(
    connection: &mut PgConnection,
    statement: &'static str,
    owner: Uuid,
    patterns: Option<&[String]>,
) -> Option<(i64, Vec<String>)> {
    let mut query = sqlx::query(statement).bind(owner);
    if let Some(patterns) = patterns {
        query = query.bind(patterns);
    }
    query
        .fetch_optional(&mut *connection)
        .await
        .unwrap()
        .map(|row| (row.get("revision"), row.get("changed")))
}

async fn block(
    connection: &mut PgConnection,
    owner: Uuid,
    patterns: &[String],
) -> Option<(i64, Vec<String>)> {
    call(
        connection,
        "SELECT revision, changed FROM northstar_blocklist_block($1,$2)",
        owner,
        Some(patterns),
    )
    .await
}

async fn unblock(
    connection: &mut PgConnection,
    owner: Uuid,
    patterns: &[String],
) -> Option<(i64, Vec<String>)> {
    call(
        connection,
        "SELECT revision, changed FROM northstar_blocklist_unblock($1,$2)",
        owner,
        Some(patterns),
    )
    .await
}

async fn unblock_all(connection: &mut PgConnection, owner: Uuid) -> Option<(i64, Vec<String>)> {
    call(
        connection,
        "SELECT revision, changed FROM northstar_blocklist_unblock_all($1)",
        owner,
        None,
    )
    .await
}

fn patterns(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

fn numbered(prefix: &str, count: usize) -> Vec<String> {
    (0..count)
        .map(|index| format!("{prefix}{index}@quota.test"))
        .collect()
}

async fn stored(connection: &mut PgConnection, owner: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM blocked_jids WHERE owner_id=$1")
        .bind(owner)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn journal(connection: &mut PgConnection, owner: Uuid) -> Vec<(i64, String, Vec<String>)> {
    sqlx::query(
        "SELECT revision, action, patterns FROM blocklist_change_log
          WHERE owner_id=$1 ORDER BY revision",
    )
    .bind(owner)
    .fetch_all(&mut *connection)
    .await
    .unwrap()
    .iter()
    .map(|row| (row.get("revision"), row.get("action"), row.get("patterns")))
    .collect()
}

fn sqlstate(error: &sqlx::Error) -> Option<String> {
    error
        .as_database_error()
        .and_then(|database| database.code())
        .map(|code| code.into_owned())
}

async fn delete_account(pool: &PgPool, owner: Uuid) {
    let mut cleanup = pool.acquire().await.unwrap();
    for statement in [
        "DELETE FROM blocked_jids WHERE owner_id=$1",
        "DELETE FROM blocklist_change_log WHERE owner_id=$1",
        "DELETE FROM blocklist_revisions WHERE owner_id=$1",
        "DELETE FROM users WHERE id=$1",
    ] {
        sqlx::query(statement)
            .bind(owner)
            .execute(&mut *cleanup)
            .await
            .unwrap();
    }
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn blocklist_capabilities_journal_every_change_and_hold_the_quota() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let owner = account(tx, "blocklist-cap-owner", false).await;
    let disabled = account(tx, "blocklist-cap-disabled", true).await;

    // A block journals exactly the new patterns, sorted and deduplicated.
    assert_eq!(
        block(tx, owner, &patterns(&["b@x.test", "a@x.test", "a@x.test"])).await,
        Some((1, patterns(&["a@x.test", "b@x.test"])))
    );
    // A block that changes nothing keeps the revision and journals nothing.
    assert_eq!(
        block(tx, owner, &patterns(&["a@x.test"])).await,
        Some((1, Vec::new()))
    );
    // Invalid input and a disabled or missing owner change nothing.
    assert_eq!(block(tx, owner, &[]).await, None);
    assert_eq!(block(tx, owner, &patterns(&[""])).await, None);
    assert_eq!(block(tx, owner, &["x".repeat(3072)]).await, None);
    assert_eq!(block(tx, disabled, &patterns(&["a@x.test"])).await, None);
    assert_eq!(
        block(tx, Uuid::new_v4(), &patterns(&["a@x.test"])).await,
        None
    );
    assert_eq!(unblock_all(tx, disabled).await, None);

    // 1,024 patterns per account: a block that would pass it changes
    // nothing, one that reaches it is stored whole.
    assert_eq!(block(tx, owner, &numbered("q", 1023)).await, None);
    assert_eq!(stored(tx, owner).await, 2);
    let (revision, changed) = block(tx, owner, &numbered("q", 1022)).await.unwrap();
    assert_eq!((revision, changed.len()), (2, 1022));
    assert_eq!(stored(tx, owner).await, 1024);
    // A full list still accepts a block of stored patterns.
    assert_eq!(
        block(tx, owner, &patterns(&["a@x.test"])).await,
        Some((2, Vec::new()))
    );
    assert_eq!(block(tx, owner, &patterns(&["new@x.test"])).await, None);

    let locked: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM northstar_blocked_jids_lock($1)")
        .bind(vec![owner, disabled])
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(locked, 1024);

    assert_eq!(
        unblock(tx, owner, &patterns(&["a@x.test", "absent@x.test"])).await,
        Some((3, patterns(&["a@x.test"])))
    );
    assert_eq!(
        unblock(tx, owner, &patterns(&["a@x.test"])).await,
        Some((3, Vec::new()))
    );
    let (revision, changed) = unblock_all(tx, owner).await.unwrap();
    assert_eq!((revision, changed.len()), (4, 1023));
    assert_eq!(unblock_all(tx, owner).await, Some((4, Vec::new())));

    let entries = journal(tx, owner).await;
    assert_eq!(
        entries
            .iter()
            .map(|(revision, action, patterns)| (*revision, action.as_str(), patterns.len()))
            .collect::<Vec<_>>(),
        [
            (1, "block", 2),
            (2, "block", 1022),
            (3, "unblock", 1),
            (4, "unblock-all", 1023)
        ]
    );
    let head: i64 =
        sqlx::query_scalar("SELECT revision FROM blocklist_revisions WHERE owner_id=$1")
            .bind(owner)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(head, 4);
    transaction.rollback().await.unwrap();
}

/// The quota is counted under the owner's users row lock, so a block that
/// skipped the runtime's locks waits for a concurrent one and then counts it.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn blocklist_blocks_serialize_on_the_owner_row_for_the_quota() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut setup = pool.acquire().await.unwrap();
    let owner = account(&mut setup, "blocklist-race", false).await;
    assert!(block(&mut setup, owner, &numbered("q", 1023))
        .await
        .is_some());
    drop(setup);

    let mut first = pool.begin().await.unwrap();
    assert!(block(&mut first, owner, &patterns(&["first@x.test"]))
        .await
        .is_some());

    let mut waiting = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '300ms'")
        .execute(&mut *waiting)
        .await
        .unwrap();
    let error = sqlx::query("SELECT revision FROM northstar_blocklist_block($1,$2)")
        .bind(owner)
        .bind(patterns(&["second@x.test"]))
        .fetch_optional(&mut *waiting)
        .await
        .expect_err("a concurrent block must wait for the owner's row lock");
    assert_eq!(sqlstate(&error).as_deref(), Some("55P03"), "{error}");
    waiting.rollback().await.unwrap();

    // Without a timeout the second block waits, and once the first commits
    // it counts 1,024 patterns and refuses.
    let second_pool = pool.clone();
    let second = tokio::spawn(async move {
        let mut second = second_pool.begin().await.unwrap();
        let result = block(&mut second, owner, &patterns(&["second@x.test"])).await;
        second.commit().await.unwrap();
        result
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!second.is_finished());
    first.commit().await.unwrap();
    assert_eq!(second.await.unwrap(), None);
    let mut check = pool.acquire().await.unwrap();
    assert_eq!(stored(&mut check, owner).await, 1024);
    assert_eq!(journal(&mut check, owner).await.len(), 2);
    drop(check);
    delete_account(&pool, owner).await;
}

/// A runtime path that holds only the block policy advisory lock (as the
/// privacy and blocking decisions do) still excludes a capability change.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn blocklist_changes_wait_for_the_block_policy_lock() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut setup = pool.acquire().await.unwrap();
    let owner = account(&mut setup, "blocklist-policy", false).await;
    drop(setup);

    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))")
        .bind(owner)
        .execute(&mut *holder)
        .await
        .unwrap();
    for statement in [
        "SELECT revision FROM northstar_blocklist_block($1,ARRAY['a@x.test'])",
        "SELECT revision FROM northstar_blocklist_unblock($1,ARRAY['a@x.test'])",
        "SELECT revision FROM northstar_blocklist_unblock_all($1)",
    ] {
        let mut waiting = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL lock_timeout = '300ms'")
            .execute(&mut *waiting)
            .await
            .unwrap();
        let error = sqlx::query(statement)
            .bind(owner)
            .fetch_optional(&mut *waiting)
            .await
            .expect_err("a blocklist change must wait for the block policy lock");
        assert_eq!(
            sqlstate(&error).as_deref(),
            Some("55P03"),
            "{statement}: {error}"
        );
        waiting.rollback().await.unwrap();
    }
    holder.rollback().await.unwrap();
    delete_account(&pool, owner).await;
}
