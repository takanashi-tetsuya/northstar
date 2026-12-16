//! Migration 0221 moves every runtime write and row lock on `vcards` and
//! `private_xml` behind capability functions. Runtime keeps only SELECT on
//! the tables, so these tests call the routines directly with the arguments a
//! compromised runtime could choose, and pin the invariants the routines now
//! own: the private XML budget is summed under the owner's users row FOR
//! UPDATE, the lock the runtime takes for it, and capped at 8 MiB; a batch is
//! written whole or not at all; and a vCard is stored only for an enabled
//! account with a well-formed avatar hash.

use sqlx::{PgConnection, PgPool};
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

async fn store(
    connection: &mut PgConnection,
    owner: Uuid,
    entries: &[(&str, &str, &str)],
    max_bytes: i64,
) -> Result<Option<bool>, sqlx::Error> {
    let names = entries.iter().map(|entry| entry.0).collect::<Vec<_>>();
    let namespaces = entries.iter().map(|entry| entry.1).collect::<Vec<_>>();
    let payloads = entries.iter().map(|entry| entry.2).collect::<Vec<_>>();
    sqlx::query_scalar("SELECT northstar_private_xml_store($1,$2,$3,$4,$5)")
        .bind(owner)
        .bind(&names)
        .bind(&namespaces)
        .bind(&payloads)
        .bind(max_bytes)
        .fetch_one(&mut *connection)
        .await
}

async fn stored_bytes(connection: &mut PgConnection, owner: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT COALESCE(SUM(octet_length(xml_data)),0)::BIGINT FROM private_xml WHERE user_id=$1",
    )
    .bind(owner)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

async fn store_vcard(
    connection: &mut PgConnection,
    owner: Uuid,
    payload: Option<&str>,
    avatar_hash: Option<&str>,
) -> Result<Option<bool>, sqlx::Error> {
    sqlx::query_scalar("SELECT northstar_vcard_store($1,$2,$3)")
        .bind(owner)
        .bind(payload)
        .bind(avatar_hash)
        .fetch_one(&mut *connection)
        .await
}

fn sqlstate(error: &sqlx::Error) -> Option<String> {
    error
        .as_database_error()
        .and_then(|database| database.code())
        .map(|code| code.into_owned())
}

async fn lock_timeout(transaction: &mut PgConnection) {
    sqlx::query("SET LOCAL lock_timeout = '300ms'")
        .execute(&mut *transaction)
        .await
        .unwrap();
}

async fn delete_account(pool: &PgPool, owner: Uuid) {
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(owner)
        .execute(pool)
        .await
        .unwrap();
}

const HASH: &str = "0123456789abcdef0123456789abcdef01234567";
const VCARD: &str = "<vCard xmlns='vcard-temp'><FN>Profile</FN></vCard>";

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn profile_storage_capabilities_check_the_batch_the_budget_and_the_owner() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let owner = account(tx, "profile-cap-owner", false).await;
    let disabled = account(tx, "profile-cap-disabled", true).await;
    let first = "<a xmlns='x:a'>1</a>";
    let second = "<b xmlns='x:a'>22</b>";
    let budget = i64::try_from(first.len() + second.len()).unwrap();

    // A batch is stored whole; an invalid batch stores nothing.
    assert_eq!(
        store(
            tx,
            owner,
            &[("a", "x:a", first), ("b", "x:a", second)],
            budget
        )
        .await
        .unwrap(),
        Some(true)
    );
    assert_eq!(stored_bytes(tx, owner).await, budget);
    for invalid in [
        vec![("a", "x:a", first), ("a", "x:a", first)],
        vec![],
        vec![("", "x:a", first)],
        vec![("a", "", first)],
        vec![("a", "jabber:iq:private", first)],
    ] {
        assert_eq!(
            store(tx, owner, &invalid, budget).await.unwrap(),
            None,
            "{invalid:?}"
        );
    }
    let long_name = "n".repeat(256);
    assert_eq!(
        store(tx, owner, &[(&long_name, "x:a", first)], budget)
            .await
            .unwrap(),
        None
    );
    let long_namespace = "n".repeat(1025);
    assert_eq!(
        store(tx, owner, &[("a", &long_namespace, first)], budget)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        store(tx, owner, &[("a", "x:a", first)], 8 * 1024 * 1024 + 1)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        store(tx, owner, &[("a", "x:a", first)], -1).await.unwrap(),
        None
    );

    // The budget counts what stays: a replacement of the same size fits, a
    // new element does not, and a batch that does not fit writes nothing.
    assert_eq!(
        store(tx, owner, &[("a", "x:a", "<a xmlns='x:a'>3</a>")], budget)
            .await
            .unwrap(),
        Some(true)
    );
    assert_eq!(
        store(
            tx,
            owner,
            &[("a", "x:a", first), ("c", "x:a", "<c xmlns='x:a'/>")],
            budget
        )
        .await
        .unwrap(),
        Some(false)
    );
    let replaced: String = sqlx::query_scalar(
        "SELECT xml_data FROM private_xml WHERE user_id=$1 AND element_name='a' AND element_ns='x:a'",
    )
    .bind(owner)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(replaced, "<a xmlns='x:a'>3</a>");
    assert_eq!(
        store(tx, Uuid::new_v4(), &[("a", "x:a", first)], budget)
            .await
            .unwrap(),
        Some(false)
    );
    assert_eq!(
        store(tx, disabled, &[("a", "x:a", first)], budget)
            .await
            .unwrap(),
        Some(false)
    );

    // vCards: an enabled owner and a NULL or lowercase 40-digit hash.
    assert_eq!(
        store_vcard(tx, owner, Some(VCARD), Some(HASH))
            .await
            .unwrap(),
        Some(true)
    );
    assert_eq!(
        store_vcard(tx, owner, Some(VCARD), Some(&HASH.to_uppercase()))
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        store_vcard(tx, owner, Some(VCARD), Some("abc"))
            .await
            .unwrap(),
        None
    );
    assert_eq!(store_vcard(tx, owner, None, None).await.unwrap(), None);
    assert_eq!(
        store_vcard(tx, disabled, Some(VCARD), None).await.unwrap(),
        Some(false)
    );
    assert_eq!(
        store_vcard(tx, Uuid::new_v4(), Some(VCARD), None)
            .await
            .unwrap(),
        Some(false)
    );
    let locked: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT payload,avatar_hash FROM northstar_vcard_lock($1)")
            .bind(owner)
            .fetch_all(&mut *tx)
            .await
            .unwrap();
    assert_eq!(locked, [(VCARD.to_owned(), Some(HASH.to_owned()))]);
    assert_eq!(
        store_vcard(tx, owner, Some("<vCard xmlns='vcard-temp'/>"), None)
            .await
            .unwrap(),
        Some(true)
    );
    let locked: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT payload,avatar_hash FROM northstar_vcard_lock($1)")
            .bind(owner)
            .fetch_all(&mut *tx)
            .await
            .unwrap();
    assert_eq!(locked, [("<vCard xmlns='vcard-temp'/>".to_owned(), None)]);
    let none: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM northstar_vcard_lock($1)")
        .bind(disabled)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(none, 0);
    transaction.rollback().await.unwrap();
}

/// The private XML budget is summed under the owner's users row lock, so a
/// store that skipped the runtime's lock waits for a concurrent one and then
/// counts its bytes.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn private_xml_stores_serialize_on_the_owner_row_for_the_budget() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut setup = pool.acquire().await.unwrap();
    let owner = account(&mut setup, "private-race", false).await;
    drop(setup);
    let first_payload = "<first xmlns='x:race'>1111</first>";
    let second_payload = "<second xmlns='x:race'>2222</second>";
    // Room for either element, not both.
    let budget = i64::try_from(second_payload.len()).unwrap();

    let mut first = pool.begin().await.unwrap();
    assert_eq!(
        store(
            &mut first,
            owner,
            &[("first", "x:race", first_payload)],
            budget
        )
        .await
        .unwrap(),
        Some(true)
    );

    let mut waiting = pool.begin().await.unwrap();
    lock_timeout(&mut waiting).await;
    let error = store(
        &mut waiting,
        owner,
        &[("second", "x:race", second_payload)],
        budget,
    )
    .await
    .expect_err("a concurrent store must wait for the owner's row lock");
    assert_eq!(sqlstate(&error).as_deref(), Some("55P03"), "{error}");
    waiting.rollback().await.unwrap();

    // Without a timeout the second store waits, and once the first commits
    // it counts the first element and refuses.
    let second_pool = pool.clone();
    let second = tokio::spawn(async move {
        let mut second = second_pool.begin().await.unwrap();
        let result = store(
            &mut second,
            owner,
            &[("second", "x:race", second_payload)],
            budget,
        )
        .await
        .unwrap();
        second.commit().await.unwrap();
        result
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!second.is_finished());
    first.commit().await.unwrap();
    assert_eq!(second.await.unwrap(), Some(false));
    let mut check = pool.acquire().await.unwrap();
    assert_eq!(
        stored_bytes(&mut check, owner).await,
        i64::try_from(first_payload.len()).unwrap()
    );
    drop(check);
    delete_account(&pool, owner).await;
}

/// A vCard store waits for an account disable that holds the owner FOR
/// UPDATE and then refuses, and a store waits for a locked vCard read.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn vcard_stores_wait_for_the_owner_and_the_locked_vcard() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut setup = pool.acquire().await.unwrap();
    let owner = account(&mut setup, "vcard-lock", false).await;
    assert_eq!(
        store_vcard(&mut setup, owner, Some(VCARD), None)
            .await
            .unwrap(),
        Some(true)
    );
    drop(setup);

    // A locked read holds the vCard row until its transaction ends.
    let mut reader = pool.begin().await.unwrap();
    let locked: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM northstar_vcard_lock($1)")
        .bind(owner)
        .fetch_one(&mut *reader)
        .await
        .unwrap();
    assert_eq!(locked, 1);
    let mut waiting = pool.begin().await.unwrap();
    lock_timeout(&mut waiting).await;
    let error = store_vcard(&mut waiting, owner, Some(VCARD), Some(HASH))
        .await
        .expect_err("a vCard store must wait for a locked vCard read");
    assert_eq!(sqlstate(&error).as_deref(), Some("55P03"), "{error}");
    waiting.rollback().await.unwrap();
    reader.rollback().await.unwrap();

    // An account disable holds the owner FOR UPDATE; the store waits for it
    // and then sees the disabled account.
    let mut disabling = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM northstar_lock_user_rows_update(ARRAY[$1::uuid])")
        .bind(owner)
        .fetch_all(&mut *disabling)
        .await
        .unwrap();
    sqlx::query("UPDATE users SET is_disabled=TRUE WHERE id=$1")
        .bind(owner)
        .execute(&mut *disabling)
        .await
        .unwrap();
    let store_pool = pool.clone();
    let pending = tokio::spawn(async move {
        let mut connection = store_pool.acquire().await.unwrap();
        store_vcard(&mut connection, owner, Some(VCARD), Some(HASH))
            .await
            .unwrap()
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!pending.is_finished());
    disabling.commit().await.unwrap();
    assert_eq!(pending.await.unwrap(), Some(false));
    let mut check = pool.acquire().await.unwrap();
    let hash: Option<String> =
        sqlx::query_scalar("SELECT avatar_hash FROM vcards WHERE user_id=$1")
            .bind(owner)
            .fetch_one(&mut *check)
            .await
            .unwrap();
    assert_eq!(hash, None);
    drop(check);
    delete_account(&pool, owner).await;
}
