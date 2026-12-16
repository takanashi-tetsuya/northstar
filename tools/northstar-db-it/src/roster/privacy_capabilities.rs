//! Migration 0219 moves every runtime write and row lock on `privacy_lists`,
//! `privacy_list_items`, `privacy_default_lists` and `privacy_active_sessions`
//! behind capability functions. Runtime keeps only SELECT on the tables, so
//! these tests call the routines directly with the arguments a compromised
//! runtime could choose, and pin the invariants the routines now own: the
//! 64-list quota is counted under the owner's users row FOR UPDATE, the lock
//! the runtime list commands take; a list that is still selected is kept;
//! and an expired active selection is never renewed.

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

async fn account(connection: &mut PgConnection, prefix: &str) -> Uuid {
    let id = Uuid::new_v4();
    let username = format!("{prefix}-{}", &id.simple().to_string()[..12]);
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(id)
        .bind(&username)
        .execute(&mut *connection)
        .await
        .unwrap();
    id
}

const REPLACE_SQL: &str = "SELECT northstar_privacy_list_replace($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)";

/// One item per order, alternating deny-by-JID and a fall-through allow.
async fn replace(
    connection: &mut PgConnection,
    owner: Uuid,
    name: &str,
    orders: &[i64],
) -> Result<Option<bool>, sqlx::Error> {
    let actions = orders
        .iter()
        .map(|order| if order % 2 == 0 { "deny" } else { "allow" })
        .collect::<Vec<_>>();
    let match_types = orders
        .iter()
        .map(|order| (order % 2 == 0).then_some("jid"))
        .collect::<Vec<_>>();
    let match_values = orders
        .iter()
        .map(|order| (order % 2 == 0).then(|| format!("peer{order}@privacy.test")))
        .collect::<Vec<_>>();
    let flags = vec![false; orders.len()];
    sqlx::query_scalar(REPLACE_SQL)
        .bind(owner)
        .bind(name)
        .bind(orders)
        .bind(&actions)
        .bind(&match_types)
        .bind(&match_values)
        .bind(&flags)
        .bind(&flags)
        .bind(&flags)
        .bind(&flags)
        .fetch_one(&mut *connection)
        .await
}

async fn scalar(
    connection: &mut PgConnection,
    statement: &'static str,
    owner: Uuid,
) -> Option<bool> {
    sqlx::query_scalar(statement)
        .bind(owner)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn named(
    connection: &mut PgConnection,
    statement: &'static str,
    owner: Uuid,
    name: &str,
) -> Option<bool> {
    sqlx::query_scalar(statement)
        .bind(owner)
        .bind(name)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn select_active(
    connection: &mut PgConnection,
    owner: Uuid,
    connection_id: Uuid,
    name: &str,
) -> Option<bool> {
    sqlx::query_scalar("SELECT northstar_privacy_active_session_select($1,$2,$3)")
        .bind(owner)
        .bind(connection_id)
        .bind(name)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn lists(connection: &mut PgConnection, owner: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM privacy_lists WHERE owner_id=$1")
        .bind(owner)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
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
        "DELETE FROM privacy_active_sessions WHERE owner_id=$1",
        "DELETE FROM privacy_default_lists WHERE owner_id=$1",
        "DELETE FROM privacy_lists WHERE owner_id=$1",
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
async fn privacy_capabilities_hold_the_list_quota_and_keep_selected_lists() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let owner = account(tx, "privacy-cap-owner").await;
    let connection_id = Uuid::new_v4();

    // A replacement stores the items exactly; invalid input stores nothing.
    assert_eq!(
        replace(tx, owner, "main", &[2, 1]).await.unwrap(),
        Some(true)
    );
    let items: Vec<(i64, String, Option<String>)> = sqlx::query_as(
        "SELECT item_order, action, match_value FROM northstar_privacy_list_items_lock($1,'main')",
    )
    .bind(owner)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert_eq!(
        items,
        [
            (1, "allow".to_owned(), None),
            (2, "deny".to_owned(), Some("peer2@privacy.test".to_owned()))
        ]
    );
    assert_eq!(replace(tx, owner, "dup", &[1, 1]).await.unwrap(), None);
    assert_eq!(replace(tx, owner, "empty", &[]).await.unwrap(), None);
    assert_eq!(replace(tx, owner, "", &[1]).await.unwrap(), None);
    assert_eq!(
        replace(tx, owner, &"n".repeat(129), &[1]).await.unwrap(),
        None
    );
    assert_eq!(replace(tx, owner, "range", &[-1]).await.unwrap(), None);
    let many = (0..257).collect::<Vec<i64>>();
    assert_eq!(replace(tx, owner, "many", &many).await.unwrap(), None);
    assert_eq!(
        replace(tx, Uuid::new_v4(), "main", &[1]).await.unwrap(),
        Some(false)
    );
    assert_eq!(lists(tx, owner).await, 1);

    // 64 lists per account: the 65th is refused, an existing one still
    // accepts a replacement.
    for index in 1..64 {
        assert_eq!(
            replace(tx, owner, &format!("l{index}"), &[1])
                .await
                .unwrap(),
            Some(true)
        );
    }
    assert_eq!(lists(tx, owner).await, 64);
    assert_eq!(replace(tx, owner, "l64", &[1]).await.unwrap(), Some(false));
    assert_eq!(replace(tx, owner, "main", &[3]).await.unwrap(), Some(true));
    assert_eq!(lists(tx, owner).await, 64);

    // A list that is the default or a live selection is kept.
    let select_default = "SELECT northstar_privacy_default_select($1,$2)";
    let remove = "SELECT northstar_privacy_list_remove($1,$2)";
    assert_eq!(named(tx, select_default, owner, "main").await, Some(true));
    assert_eq!(
        named(tx, select_default, owner, "absent").await,
        Some(false)
    );
    assert_eq!(
        select_active(tx, owner, connection_id, "l1").await,
        Some(true)
    );
    assert_eq!(
        select_active(tx, owner, connection_id, "absent").await,
        Some(false)
    );
    assert_eq!(named(tx, remove, owner, "main").await, Some(false));
    assert_eq!(named(tx, remove, owner, "l1").await, Some(false));
    assert_eq!(named(tx, remove, owner, "l2").await, Some(true));
    assert_eq!(named(tx, remove, owner, "l2").await, Some(false));

    // The locked reads return what is selected.
    let default_list: Option<String> =
        sqlx::query_scalar("SELECT northstar_privacy_default_list_lock($1)")
            .bind(owner)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(default_list.as_deref(), Some("main"));
    let active: Option<String> = sqlx::query_scalar(
        "SELECT list_name FROM northstar_privacy_active_session_lock($1,$2,clock_timestamp(),'l1')",
    )
    .bind(owner)
    .bind(connection_id)
    .fetch_optional(&mut *tx)
    .await
    .unwrap();
    assert_eq!(active.as_deref(), Some("l1"));
    assert_eq!(
        named(tx, "SELECT northstar_privacy_list_lock($1,$2)", owner, "l2").await,
        Some(false)
    );

    // Once nothing selects them the lists can go.
    assert_eq!(
        scalar(tx, "SELECT northstar_privacy_default_clear($1)", owner).await,
        Some(true)
    );
    let cleared: Option<bool> =
        sqlx::query_scalar("SELECT northstar_privacy_active_session_clear($1,$2)")
            .bind(owner)
            .bind(connection_id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(cleared, Some(true));
    assert_eq!(named(tx, remove, owner, "main").await, Some(true));
    assert_eq!(named(tx, remove, owner, "l1").await, Some(true));
    transaction.rollback().await.unwrap();
}

/// The list quota is counted under the owner's users row lock, so a
/// replacement that skipped the runtime's lock waits for a concurrent one and
/// then counts its list.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn privacy_list_replacements_serialize_on_the_owner_row_for_the_quota() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut setup = pool.acquire().await.unwrap();
    let owner = account(&mut setup, "privacy-race").await;
    for index in 0..63 {
        assert_eq!(
            replace(&mut setup, owner, &format!("l{index}"), &[1])
                .await
                .unwrap(),
            Some(true)
        );
    }
    drop(setup);

    let mut first = pool.begin().await.unwrap();
    assert_eq!(
        replace(&mut first, owner, "first", &[1]).await.unwrap(),
        Some(true)
    );

    let mut waiting = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '300ms'")
        .execute(&mut *waiting)
        .await
        .unwrap();
    let error = replace(&mut waiting, owner, "second", &[1])
        .await
        .expect_err("a concurrent replacement must wait for the owner's row lock");
    assert_eq!(sqlstate(&error).as_deref(), Some("55P03"), "{error}");
    waiting.rollback().await.unwrap();

    // Without a timeout the second replacement waits, and once the first
    // commits it counts 64 lists and refuses.
    let second_pool = pool.clone();
    let second = tokio::spawn(async move {
        let mut second = second_pool.begin().await.unwrap();
        let result = replace(&mut second, owner, "second", &[1]).await.unwrap();
        second.commit().await.unwrap();
        result
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!second.is_finished());
    first.commit().await.unwrap();
    assert_eq!(second.await.unwrap(), Some(false));
    let mut check = pool.acquire().await.unwrap();
    assert_eq!(lists(&mut check, owner).await, 64);
    drop(check);
    delete_account(&pool, owner).await;
}

/// Selections wait for a list removal that holds the owner FOR UPDATE, list
/// changes wait for a session finalization that holds it FOR SHARE, and an
/// expired selection is reaped but never renewed.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn privacy_selections_wait_for_the_owner_lock_and_are_not_renewed_after_expiry() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut setup = pool.acquire().await.unwrap();
    let owner = account(&mut setup, "privacy-lease").await;
    assert_eq!(
        replace(&mut setup, owner, "main", &[1]).await.unwrap(),
        Some(true)
    );
    drop(setup);
    let connection_id = Uuid::new_v4();

    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM northstar_lock_user_rows_update(ARRAY[$1::uuid])")
        .bind(owner)
        .fetch_all(&mut *holder)
        .await
        .unwrap();
    let mut waiting = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '300ms'")
        .execute(&mut *waiting)
        .await
        .unwrap();
    let error = sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_privacy_active_session_select($1,$2,'main')",
    )
    .bind(owner)
    .bind(connection_id)
    .fetch_one(&mut *waiting)
    .await
    .expect_err("a selection must wait for a list command's owner lock");
    assert_eq!(sqlstate(&error).as_deref(), Some("55P03"), "{error}");
    waiting.rollback().await.unwrap();
    holder.rollback().await.unwrap();

    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM northstar_lock_user_rows_share(ARRAY[$1::uuid])")
        .bind(owner)
        .fetch_all(&mut *holder)
        .await
        .unwrap();
    for statement in [
        "SELECT northstar_privacy_list_remove($1,'main')",
        "SELECT northstar_privacy_default_select($1,'main')",
        "SELECT northstar_privacy_default_clear($1)",
    ] {
        let mut waiting = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL lock_timeout = '300ms'")
            .execute(&mut *waiting)
            .await
            .unwrap();
        let error = sqlx::query_scalar::<_, Option<bool>>(statement)
            .bind(owner)
            .fetch_one(&mut *waiting)
            .await
            .expect_err("a list command must wait for a session's owner lock");
        assert_eq!(
            sqlstate(&error).as_deref(),
            Some("55P03"),
            "{statement}: {error}"
        );
        waiting.rollback().await.unwrap();
    }
    holder.rollback().await.unwrap();

    let mut connection = pool.acquire().await.unwrap();
    assert_eq!(
        select_active(&mut connection, owner, connection_id, "main").await,
        Some(true)
    );
    let renewed: Option<i64> =
        sqlx::query_scalar("SELECT northstar_privacy_active_sessions_renew($1)")
            .bind(vec![connection_id])
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert_eq!(renewed, Some(1));
    sqlx::query(
        "UPDATE privacy_active_sessions SET expires_at=clock_timestamp()-INTERVAL '1 second'
          WHERE owner_id=$1 AND connection_id=$2",
    )
    .bind(owner)
    .bind(connection_id)
    .execute(&mut *connection)
    .await
    .unwrap();
    let renewed: Option<i64> =
        sqlx::query_scalar("SELECT northstar_privacy_active_sessions_renew($1)")
            .bind(vec![connection_id])
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert_eq!(renewed, Some(0));
    let live: bool = sqlx::query_scalar(
        "SELECT expires_at>clock_timestamp() FROM privacy_active_sessions
          WHERE owner_id=$1 AND connection_id=$2",
    )
    .bind(owner)
    .bind(connection_id)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert!(!live, "an expired selection must not be renewed");
    // An expired selection no longer keeps its list.
    let removable: Option<bool> =
        sqlx::query_scalar("SELECT northstar_privacy_list_remove($1,'main')")
            .bind(owner)
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert_eq!(removable, Some(true));
    let reaped: Option<i64> =
        sqlx::query_scalar("SELECT northstar_privacy_active_sessions_reap($1)")
            .bind(0_i64)
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert_eq!(reaped, None);
    drop(connection);
    delete_account(&pool, owner).await;
}
