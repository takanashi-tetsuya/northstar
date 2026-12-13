//! Migration 0197 moves every runtime write and lock on `offline_messages`
//! behind capability functions. Runtime keeps only SELECT on the table, so
//! these tests call the routines directly with the arguments a compromised
//! runtime could choose, and pin the invariants the routines now own. Each
//! test runs in one transaction it rolls back.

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
    ] {
        assert_eq!(refusal(tx, sql).await, "22023", "{sql}");
    }
    transaction.rollback().await.unwrap();
}
