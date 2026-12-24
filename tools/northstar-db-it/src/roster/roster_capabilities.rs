//! Migration 0212 moves every runtime write and row lock on `roster_items`,
//! `roster_change_log`, `pending_presence_subscriptions` and
//! `federated_presence_pending` behind capability functions. Runtime keeps
//! only SELECT on the tables, so these tests call the routines directly with
//! the arguments a compromised runtime could choose, and pin the invariants
//! the routines now own: the roster version and journal move with every
//! change, the roster limit and the federated caps are counted under the
//! owner's users row lock, and a removal is journalled once.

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

/// The journal version the capability returned, or `None` when it refused.
async fn set_client(
    connection: &mut PgConnection,
    owner: Uuid,
    contact: &str,
    groups: &str,
    limit: i64,
) -> Option<i64> {
    sqlx::query_scalar(
        "SELECT version FROM northstar_roster_item_set_client($1,$2,'Name',$3::jsonb,$4)",
    )
    .bind(owner)
    .bind(contact)
    .bind(groups)
    .bind(limit)
    .fetch_optional(&mut *connection)
    .await
    .unwrap()
}

async fn remove(
    connection: &mut PgConnection,
    owner: Uuid,
    contact: &str,
    record_absent: bool,
) -> Option<(i64, bool)> {
    sqlx::query("SELECT version, removed FROM northstar_roster_item_remove($1,$2,$3)")
        .bind(owner)
        .bind(contact)
        .bind(record_absent)
        .fetch_optional(&mut *connection)
        .await
        .unwrap()
        .map(|row| (row.get("version"), row.get("removed")))
}

async fn roster_version(connection: &mut PgConnection, owner: Uuid) -> i64 {
    sqlx::query_scalar("SELECT roster_version FROM users WHERE id=$1")
        .bind(owner)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn items(connection: &mut PgConnection, owner: Uuid) -> Vec<String> {
    sqlx::query_scalar("SELECT contact_jid FROM roster_items WHERE owner_id=$1 ORDER BY 1")
        .bind(owner)
        .fetch_all(&mut *connection)
        .await
        .unwrap()
}

async fn journal(connection: &mut PgConnection, owner: Uuid) -> Vec<(i64, String, bool)> {
    sqlx::query(
        "SELECT version, contact_jid, removed FROM roster_change_log WHERE owner_id=$1 ORDER BY version",
    )
    .bind(owner)
    .fetch_all(&mut *connection)
    .await
    .unwrap()
    .iter()
    .map(|row| (row.get("version"), row.get("contact_jid"), row.get("removed")))
    .collect()
}

async fn admit(connection: &mut PgConnection, recipient: Uuid, from: &str) -> Option<i64> {
    sqlx::query_scalar(
        "SELECT created_at_micros FROM northstar_federated_presence_admit($1,$2,'<presence/>')",
    )
    .bind(recipient)
    .bind(from)
    .fetch_optional(&mut *connection)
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
        "DELETE FROM roster_change_log WHERE owner_id=$1",
        "DELETE FROM roster_items WHERE owner_id=$1",
        "DELETE FROM federated_presence_pending WHERE recipient_id=$1",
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
async fn roster_capabilities_bump_the_version_and_journal_every_change() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let owner = account(tx, "roster-cap-owner", false).await;
    let start = roster_version(tx, owner).await;

    let first = set_client(tx, owner, "a@remote.test", "[]", 2).await;
    assert_eq!(first, Some(start + 1));
    assert_eq!(
        set_client(tx, owner, "b@remote.test", "[]", 2).await,
        Some(start + 2)
    );
    // A third contact is over the limit: nothing is written or bumped.
    assert_eq!(set_client(tx, owner, "c@remote.test", "[]", 2).await, None);
    // Updating an existing item is not an addition.
    assert_eq!(
        set_client(tx, owner, "b@remote.test", "[\"G\"]", 2).await,
        Some(start + 3)
    );
    assert_eq!(roster_version(tx, owner).await, start + 3);
    // Invalid input changes nothing.
    assert_eq!(set_client(tx, owner, "x@remote.test", "{}", 5).await, None);
    assert_eq!(set_client(tx, owner, "x@remote.test", "[]", 0).await, None);
    assert_eq!(set_client(tx, owner, "", "[]", 5).await, None);
    assert_eq!(
        set_client(tx, Uuid::new_v4(), "x@remote.test", "[]", 5).await,
        None
    );
    assert_eq!(roster_version(tx, owner).await, start + 3);

    let subscription = sqlx::query(
        "SELECT version, subscription, approved FROM northstar_roster_item_set_subscription($1,'a@remote.test','from',NULL,TRUE,2)",
    )
    .bind(owner)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(subscription.get::<i64, _>("version"), start + 4);
    assert_eq!(subscription.get::<String, _>("subscription"), "from");
    assert!(subscription.get::<bool, _>("approved"));
    // A NULL approval keeps the stored one.
    let kept: bool = sqlx::query_scalar(
        "SELECT approved FROM northstar_roster_item_set_subscription($1,'a@remote.test','both',NULL,NULL,2)",
    )
    .bind(owner)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(kept);
    // A channel is added outside the client limit.
    let mix: String = sqlx::query_scalar(
        "SELECT subscription FROM northstar_roster_item_set_mix($1,'channel@mix.test','Channel',FALSE)",
    )
    .bind(owner)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(mix, "none");
    assert_eq!(
        items(tx, owner).await,
        ["a@remote.test", "b@remote.test", "channel@mix.test"]
    );

    assert_eq!(
        remove(tx, owner, "b@remote.test", false).await,
        Some((start + 7, true))
    );
    assert_eq!(remove(tx, owner, "b@remote.test", false).await, None);
    assert_eq!(
        remove(tx, owner, "gone@mix.test", true).await,
        Some((start + 8, true))
    );
    assert_eq!(roster_version(tx, owner).await, start + 8);
    let entries = journal(tx, owner).await;
    assert_eq!(entries.len(), 8);
    assert!(entries
        .iter()
        .zip(start + 1..)
        .all(|((version, _, _), expected)| *version == expected));
    assert_eq!(
        entries.last(),
        Some(&(start + 8, "gone@mix.test".to_owned(), true))
    );
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn the_roster_log_of_one_account_stays_below_its_size_limit() {
    const LIMIT: i64 = 8 * 1024 * 1024;
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let owner = account(&mut transaction, "roster-log-owner", false).await;
    let other = account(&mut transaction, "roster-log-other", false).await;
    let start = roster_version(&mut transaction, owner).await;
    let untouched = set_client(&mut transaction, other, "a@remote.test", "[]", 5).await;

    // The largest groups that a client may send: 128 names of 1,024 bytes.
    let groups = serde_json::to_string(
        &(0..128)
            .map(|number| format!("{number:0>1024}"))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let mut newest = start;
    for _ in 0..80 {
        newest = set_client(&mut transaction, owner, "a@remote.test", &groups, 5)
            .await
            .expect("the change is returned after the log was trimmed");
    }
    assert_eq!(newest, start + 80);

    let bytes: i64 =
        sqlx::query_scalar("SELECT SUM(entry_bytes) FROM roster_change_log WHERE owner_id=$1")
            .bind(owner)
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert!(bytes < LIMIT, "{bytes}");
    // Another version of this size would not have fitted.
    assert!(bytes + 2 * groups.len() as i64 > LIMIT, "{bytes}");
    let versions = journal(&mut transaction, owner)
        .await
        .into_iter()
        .map(|(version, _, _)| version)
        .collect::<Vec<_>>();
    let oldest = versions[0];
    assert!(oldest > start + 1);
    assert_eq!(versions, (oldest..=newest).collect::<Vec<_>>());
    assert_eq!(
        journal(&mut transaction, other).await,
        [(untouched.unwrap(), "a@remote.test".to_owned(), false)]
    );

    // A client that knows an older version gets the full roster.
    for (known, delta) in [
        (oldest - 1, true),
        (newest - 1, true),
        (oldest - 2, false),
        (start, false),
    ] {
        let changes = northstar_roster_postgres::roster::roster_changes_since_in_transaction(
            &mut transaction,
            owner,
            known,
            newest,
        )
        .await
        .unwrap();
        assert_eq!(changes.is_some(), delta, "{known}");
    }

    // One version that is larger than the whole limit still is recorded.
    let huge = serde_json::to_string(&["x".repeat(9 * 1024 * 1024)]).unwrap();
    let last = set_client(&mut transaction, owner, "a@remote.test", &huge, 5).await;
    assert_eq!(last, Some(newest + 1));
    assert_eq!(
        journal(&mut transaction, owner).await,
        [(newest + 1, "a@remote.test".to_owned(), false)]
    );
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn presence_requests_require_enabled_accounts_and_federated_caps_hold() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let recipient = account(tx, "presence-cap-recipient", false).await;
    let requester = account(tx, "presence-cap-requester", false).await;
    let disabled = account(tx, "presence-cap-disabled", true).await;

    let request = |requester: Uuid, recipient: Uuid| {
        sqlx::query_scalar::<_, i64>(
            "SELECT created_at_micros FROM northstar_pending_presence_request($1,$2,'<presence/>')",
        )
        .bind(requester)
        .bind(recipient)
    };
    assert!(request(requester, recipient)
        .fetch_optional(&mut *tx)
        .await
        .unwrap()
        .is_some());
    assert!(request(requester, recipient)
        .fetch_optional(&mut *tx)
        .await
        .unwrap()
        .is_none());
    for (from, to) in [
        (requester, requester),
        (requester, disabled),
        (disabled, recipient),
    ] {
        assert!(request(from, to)
            .fetch_optional(&mut *tx)
            .await
            .unwrap()
            .is_none());
    }
    let deleted: Option<bool> =
        sqlx::query_scalar("SELECT northstar_pending_presence_delete($1,$2)")
            .bind(requester)
            .bind(recipient)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(deleted, Some(true));

    // 50 pending requests per remote domain.
    for index in 0..50 {
        assert!(admit(tx, recipient, &format!("u{index}@d0.test"))
            .await
            .is_some());
    }
    assert!(admit(tx, recipient, "u50@d0.test").await.is_none());
    assert!(admit(tx, recipient, "u0@d0.test").await.is_none());
    assert!(admit(tx, disabled, "u0@d0.test").await.is_none());
    // 500 per recipient: a full recipient evicts the oldest request of the
    // heaviest domain for a lighter one.
    for domain in 1..10 {
        for index in 0..50 {
            assert!(admit(tx, recipient, &format!("u{index}@d{domain}.test"))
                .await
                .is_some());
        }
    }
    assert!(admit(tx, recipient, "new@fresh.test").await.is_some());
    let (total, fresh, evicted): (i64, i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COUNT(*) FILTER (WHERE from_jid='new@fresh.test'),
                50 - COUNT(*) FILTER (WHERE from_jid LIKE '%@d0.test')
           FROM federated_presence_pending WHERE recipient_id=$1",
    )
    .bind(recipient)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!((total, fresh, evicted), (500, 1, 1));
    transaction.rollback().await.unwrap();
}

/// The roster limit is counted under the owner's users row lock, so an
/// addition that skipped the runtime's lock waits for a concurrent one and
/// then sees it in the count.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn roster_additions_serialize_on_the_owner_row_for_the_limit() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut setup = pool.acquire().await.unwrap();
    let owner = account(&mut setup, "roster-race", false).await;
    assert!(set_client(&mut setup, owner, "a@remote.test", "[]", 2)
        .await
        .is_some());
    drop(setup);

    let mut first = pool.begin().await.unwrap();
    assert!(set_client(&mut first, owner, "b@remote.test", "[]", 2)
        .await
        .is_some());

    let mut waiting = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '300ms'")
        .execute(&mut *waiting)
        .await
        .unwrap();
    let error = sqlx::query_scalar::<_, i64>(
        "SELECT version FROM northstar_roster_item_set_client($1,'c@remote.test',NULL,'[]'::jsonb,2)",
    )
    .bind(owner)
    .fetch_optional(&mut *waiting)
    .await
    .expect_err("a concurrent addition must wait for the owner's row lock");
    assert_eq!(sqlstate(&error).as_deref(), Some("55P03"), "{error}");
    waiting.rollback().await.unwrap();

    // Without a timeout the second addition waits, and once the first
    // commits it counts two items and refuses the third.
    let second_pool = pool.clone();
    let second = tokio::spawn(async move {
        let mut second = second_pool.begin().await.unwrap();
        let version = set_client(&mut second, owner, "c@remote.test", "[]", 2).await;
        second.commit().await.unwrap();
        version
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!second.is_finished());
    first.commit().await.unwrap();
    assert_eq!(second.await.unwrap(), None);
    let mut check = pool.acquire().await.unwrap();
    assert_eq!(
        items(&mut check, owner).await,
        ["a@remote.test", "b@remote.test"]
    );
    drop(check);
    delete_account(&pool, owner).await;
}

/// The federated caps are counted under the recipient's users row lock.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn federated_admissions_wait_for_a_concurrent_admission_to_the_recipient() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut setup = pool.acquire().await.unwrap();
    let recipient = account(&mut setup, "federated-race", false).await;
    drop(setup);

    let mut first = pool.begin().await.unwrap();
    assert!(admit(&mut first, recipient, "a@remote.test")
        .await
        .is_some());
    let mut second = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '300ms'")
        .execute(&mut *second)
        .await
        .unwrap();
    let error = sqlx::query_scalar::<_, i64>(
        "SELECT created_at_micros FROM northstar_federated_presence_admit($1,'b@remote.test','<presence/>')",
    )
    .bind(recipient)
    .fetch_optional(&mut *second)
    .await
    .expect_err("a concurrent admission must wait for the recipient's row lock");
    assert_eq!(sqlstate(&error).as_deref(), Some("55P03"), "{error}");
    second.rollback().await.unwrap();
    first.rollback().await.unwrap();
    delete_account(&pool, recipient).await;
}
