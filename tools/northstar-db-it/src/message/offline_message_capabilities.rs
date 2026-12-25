//! Migration 0197 moves every runtime write and lock on `offline_messages`
//! behind capability functions. Runtime keeps only SELECT on the table, so
//! these tests call the routines directly with the arguments a compromised
//! runtime could choose, and pin the invariants the routines now own. Each
//! test runs in one transaction it rolls back. Migration 0201 makes the
//! clear command and the SHARE barriers act only for an enabled
//! administrator, and clamps the retention cutoffs to the database clock.

use sqlx::{Connection, PgConnection};
use uuid::Uuid;

async fn account(connection: &mut PgConnection, prefix: &str) -> Uuid {
    let user = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(user)
        .bind(format!("{prefix}-{}", &user.simple().to_string()[..10]))
        .execute(&mut *connection)
        .await
        .unwrap();
    // Migration 0236: the REST capabilities also need one of the account's
    // own live API sessions; every fixture account gets one.
    crate::support::issue_fixture_session(&mut *connection, user).await;
    user
}

async fn store(connection: &mut PgConnection, user: Uuid) -> Uuid {
    let message = Uuid::new_v4();
    let stored: bool = sqlx::query_scalar(
        "SELECT northstar_offline_message_store($1,$2,'peer@remote.test','<message/>',NULL,FALSE,FALSE)",
    )
    .bind(message)
    .bind(user)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert!(stored);
    message
}

async fn present(connection: &mut PgConnection, message: Uuid) -> bool {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM offline_messages WHERE id=$1)")
        .bind(message)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn decide(connection: &mut PgConnection, sql: &'static str, binds: &[Option<Uuid>]) -> bool {
    let mut query = sqlx::query_scalar::<_, bool>(sql);
    for bind in binds {
        query = query.bind(*bind);
    }
    query.fetch_one(&mut *connection).await.unwrap()
}

/// Runs `sql` inside a savepoint and returns the SQLSTATE it raised.
async fn refusal(connection: &mut PgConnection, sql: &'static str) -> String {
    let mut savepoint = connection.begin().await.unwrap();
    let error = sqlx::query(sql)
        .execute(&mut *savepoint)
        .await
        .expect_err("the capability must refuse");
    savepoint.rollback().await.unwrap();
    error
        .as_database_error()
        .and_then(|error| error.code().map(|code| code.into_owned()))
        .unwrap_or_default()
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn offline_message_claims_move_only_under_their_exact_owner() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let owner = account(tx, "offline-cap-owner").await;
    let stranger = account(tx, "offline-cap-stranger").await;
    let message = store(tx, owner).await;

    // A live reservation takes an unclaimed row once, and only for its owner.
    let reserve = "SELECT northstar_offline_message_reserve_live($1,$2)";
    assert!(!decide(tx, reserve, &[Some(stranger), Some(message)]).await);
    assert!(decide(tx, reserve, &[Some(owner), Some(message)]).await);
    assert!(!decide(tx, reserve, &[Some(owner), Some(message)]).await);

    // A release or acknowledgement under a foreign claim changes nothing.
    let foreign = Some(Uuid::new_v4());
    let release = "SELECT northstar_offline_message_release($1,$2,$3)";
    let acknowledge = "SELECT northstar_offline_message_acknowledge($1,$2,$3)";
    assert!(!decide(tx, release, &[Some(owner), Some(message), foreign]).await);
    assert!(!decide(tx, acknowledge, &[Some(owner), Some(message), foreign]).await);
    assert!(!decide(tx, acknowledge, &[Some(owner), Some(message), None]).await);
    assert!(present(tx, message).await);

    // A live claim keeps the copy from retraction.
    let retract = "SELECT northstar_offline_message_retract($1,$2)";
    assert!(!decide(tx, retract, &[Some(owner), Some(message)]).await);
    assert!(present(tx, message).await);

    // The exact claim releases, and an unclaimed row is acknowledged only
    // without a claim.
    assert!(decide(tx, release, &[Some(owner), Some(message), Some(message)]).await);
    assert!(
        !decide(
            tx,
            acknowledge,
            &[Some(owner), Some(message), Some(message)]
        )
        .await
    );
    assert!(!decide(tx, acknowledge, &[Some(stranger), Some(message), None]).await);
    assert!(decide(tx, acknowledge, &[Some(owner), Some(message), None]).await);
    assert!(!present(tx, message).await);

    // A claimed page is removed only under its own claim.
    let claimed = store(tx, owner).await;
    let claim = Uuid::new_v4();
    let set: bool = sqlx::query_scalar("SELECT northstar_offline_message_set_claim($1,$2,$3,60)")
        .bind(owner)
        .bind(claimed)
        .bind(claim)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert!(set);
    let remove = "SELECT northstar_offline_message_remove_claimed($1,$2,ARRAY[$3]::uuid[])";
    for (recipient, owner_claim, expected) in [
        (stranger, claim, 0_i64),
        (owner, Uuid::new_v4(), 0),
        (owner, claim, 1),
    ] {
        let removed: i64 = sqlx::query_scalar(remove)
            .bind(recipient)
            .bind(owner_claim)
            .bind(claimed)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(removed, expected);
    }
    assert!(!present(tx, claimed).await);

    // An unclaimed copy with no transport or hold is retracted.
    let unclaimed = store(tx, owner).await;
    assert!(!decide(tx, retract, &[Some(stranger), Some(unclaimed)]).await);
    assert!(decide(tx, retract, &[Some(owner), Some(unclaimed)]).await);
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn offline_message_capabilities_refuse_malformed_requests() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    for sql in [
        "SELECT northstar_offline_message_store(NULL,gen_random_uuid(),'a@b.test','<message/>',NULL,FALSE,FALSE)",
        "SELECT northstar_offline_message_store(gen_random_uuid(),gen_random_uuid(),NULL,'<message/>',NULL,FALSE,FALSE)",
        "SELECT northstar_offline_message_reserve_live(NULL,gen_random_uuid())",
        "SELECT northstar_offline_message_release(gen_random_uuid(),NULL,NULL)",
        "SELECT northstar_offline_message_acknowledge(NULL,gen_random_uuid(),NULL)",
        "SELECT northstar_offline_message_complete(gen_random_uuid(),NULL)",
        "SELECT northstar_offline_message_retract(NULL,gen_random_uuid())",
        "SELECT northstar_offline_message_set_claim(gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),0)",
        "SELECT northstar_offline_message_set_claim(gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),301)",
        "SELECT northstar_offline_message_set_claim(gen_random_uuid(),gen_random_uuid(),NULL,60)",
        "SELECT northstar_offline_message_remove_claimed(gen_random_uuid(),NULL,ARRAY[]::uuid[])",
        "SELECT * FROM northstar_offline_message_claim_page(gen_random_uuid(),gen_random_uuid(),0,60,clock_timestamp(),NULL)",
        "SELECT * FROM northstar_offline_message_claim_page(gen_random_uuid(),gen_random_uuid(),257,60,clock_timestamp(),NULL)",
        "SELECT * FROM northstar_offline_message_claim_page(gen_random_uuid(),gen_random_uuid(),10,301,clock_timestamp(),NULL)",
        "SELECT northstar_offline_message_renew_claims(gen_random_uuid(),gen_random_uuid(),ARRAY[]::uuid[],0)",
        "SELECT * FROM northstar_offline_message_lock(NULL,gen_random_uuid())",
        "SELECT * FROM northstar_offline_message_lock_claimed(gen_random_uuid(),gen_random_uuid(),NULL)",
        "SELECT * FROM northstar_offline_message_lock_record(NULL)",
        "SELECT northstar_offline_message_expire_recipient(gen_random_uuid(),30,0)",
        "SELECT northstar_offline_message_expire_recipient(gen_random_uuid(),30,10001)",
        "SELECT northstar_offline_messages_expire_before(clock_timestamp(),0)",
        "SELECT northstar_offline_messages_expire_before(NULL,10)",
        "SELECT northstar_offline_messages_expire_by_policy(clock_timestamp(),-1,10)",
        "SELECT northstar_offline_messages_expire_by_policy(clock_timestamp(),30,10001)",
        "SELECT northstar_offline_message_expire_recipient(gen_random_uuid(),-1,10)",
        "SELECT northstar_offline_message_expire_recipient(gen_random_uuid(),NULL,10)",
    ] {
        assert_eq!(refusal(tx, sql).await, "22023", "{sql}");
    }
    transaction.rollback().await.unwrap();
}

async fn administrator(connection: &mut PgConnection, prefix: &str, disabled: bool) -> Uuid {
    let user = account(connection, prefix).await;
    sqlx::query("UPDATE users SET is_admin=TRUE,is_disabled=$2 WHERE id=$1")
        .bind(user)
        .bind(disabled)
        .execute(&mut *connection)
        .await
        .unwrap();
    user
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn offline_clear_and_share_barriers_act_only_for_an_enabled_administrator() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let user = account(tx, "offline-clear-user").await;
    let disabled = administrator(tx, "offline-clear-disabled", true).await;
    let admin = administrator(tx, "offline-clear-admin", false).await;
    let message = store(tx, user).await;
    let clear = "SELECT authorized,removed FROM northstar_offline_messages_clear($1,
         repeat(replace($1::text,'-',''),2))";
    let barriers = [
        "SELECT northstar_personal_archive_lock_table_share($1)",
        "SELECT northstar_offline_messages_lock_table_share($1)",
        "SELECT northstar_audit_log_lock_table_share($1)",
    ];
    for actor in [None, Some(Uuid::new_v4()), Some(user), Some(disabled)] {
        let (authorized, removed): (Option<bool>, Option<i64>) = sqlx::query_as(clear)
            .bind(actor)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        let expected = actor.map(|_| false);
        assert_eq!(authorized, expected, "{actor:?}");
        assert_eq!(removed, actor.map(|_| 0), "{actor:?}");
        assert!(present(tx, message).await);
        for barrier in barriers {
            let locked: Option<bool> = sqlx::query_scalar(barrier)
                .bind(actor)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
            assert_eq!(locked, expected, "{barrier} {actor:?}");
        }
    }
    let share_locks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_locks WHERE pid=pg_backend_pid() AND locktype='relation' AND mode='ShareLock'
            AND relation IN ('message_archive'::regclass,'offline_messages'::regclass,'audit_log'::regclass)",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(share_locks, 0);
    for barrier in barriers {
        assert!(decide(tx, barrier, &[Some(admin)]).await, "{barrier}");
    }
    let (authorized, removed): (Option<bool>, Option<i64>) = sqlx::query_as(clear)
        .bind(admin)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(authorized, Some(true));
    assert!(removed.unwrap() >= 1);
    assert!(!present(tx, message).await);
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn offline_retention_never_deletes_rows_from_the_last_day() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let user = account(tx, "offline-clamp-user").await;
    let message = store(tx, user).await;
    // A caller-chosen cutoff or policy clock in the future is clamped to the
    // database clock, so a recent row survives either sweep.
    for sql in [
        "SELECT northstar_offline_messages_expire_before('infinity',10000)",
        "SELECT northstar_offline_messages_expire_by_policy('infinity',1,10000)",
        "SELECT northstar_offline_messages_expire_by_policy(clock_timestamp()+interval '400 days',1,10000)",
    ] {
        sqlx::query(sql).execute(&mut *tx).await.unwrap();
        assert!(present(tx, message).await, "{sql}");
    }
    transaction.rollback().await.unwrap();
}

/// Strangers of other servers have a quarter of the offline queue. Contacts,
/// the accounts of this server and the server itself have all of it.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn offline_queue_keeps_room_for_contacts() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let owner = account(tx, "offline-share-owner").await;
    let hosted: String = sqlx::query_scalar("SELECT northstar_hosted_domain()")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    for (contact, subscription) in [
        ("friend@remote.test", "both"),
        ("follower@remote.test", "from"),
        ("listed@remote.test", "none"),
    ] {
        sqlx::query("INSERT INTO roster_items(owner_id,contact_jid,subscription) VALUES($1,$2,$3)")
            .bind(owner)
            .bind(contact)
            .bind(subscription)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    async fn admits(tx: &mut PgConnection, owner: Uuid, sender: &str, bytes: i64) -> Option<bool> {
        sqlx::query_scalar("SELECT northstar_offline_queue_admits($1,$2,$3,16,4000)")
            .bind(owner)
            .bind(sender)
            .bind(bytes)
            .fetch_one(&mut *tx)
            .await
            .unwrap()
    }
    async fn queue(tx: &mut PgConnection, owner: Uuid, sender: &str, bytes: usize) {
        let stored: bool = sqlx::query_scalar(
            "SELECT northstar_offline_message_store($1,$2,$3,$4,NULL,FALSE,FALSE)",
        )
        .bind(Uuid::new_v4())
        .bind(owner)
        .bind(sender)
        .bind("x".repeat(bytes))
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert!(stored);
    }
    let known = [
        "friend@remote.test/phone".to_owned(),
        "follower@remote.test".to_owned(),
        format!("colleague@{hosted}/desk"),
        hosted.clone(),
        // A gateway of the operator.
        format!("somebody@gateway.{hosted}"),
    ];
    let strangers = [
        "mallory@remote.test/x",
        "listed@remote.test",
        // Newer than the characters that the database knows.
        "news.\u{2EBF0}.test",
    ];

    // The first message of a stranger may be larger than the part.
    assert_eq!(admits(tx, owner, strangers[0], 2_000).await, Some(true));
    assert_eq!(admits(tx, owner, strangers[0], 4_001).await, Some(false));
    queue(tx, owner, strangers[0], 10).await;
    assert_eq!(admits(tx, owner, strangers[1], 2_000).await, Some(false));
    assert_eq!(admits(tx, owner, strangers[1], 990).await, Some(true));
    // Rooms of this server have a part of their own.
    let room = format!("lounge@conference.{hosted}");
    assert_eq!(admits(tx, owner, &room, 2_000).await, Some(true));
    // What others have queued does not count against strangers.
    for sender in &known {
        queue(tx, owner, sender, 10).await;
    }
    for sender in strangers {
        assert_eq!(admits(tx, owner, sender, 10).await, Some(true), "{sender}");
        queue(tx, owner, sender, 10).await;
    }
    for sender in strangers {
        assert_eq!(admits(tx, owner, sender, 10).await, Some(false), "{sender}");
    }
    for _ in 0..4 {
        assert_eq!(admits(tx, owner, &room, 10).await, Some(true));
        queue(tx, owner, &room, 10).await;
    }
    assert_eq!(admits(tx, owner, &room, 10).await, Some(false));
    for sender in &known {
        assert_eq!(
            admits(tx, owner, sender, 2_000).await,
            Some(true),
            "{sender}"
        );
    }
    for _ in 0..3 {
        queue(tx, owner, &known[0], 10).await;
    }
    for sender in &known {
        assert_eq!(admits(tx, owner, sender, 10).await, Some(false), "{sender}");
    }
    assert_eq!(admits(tx, owner, "", 10).await, None);
    transaction.rollback().await.unwrap();
}
