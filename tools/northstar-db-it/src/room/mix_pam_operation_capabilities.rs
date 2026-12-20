//! Migration 0234 moves every runtime write and row lock on the MIX-PAM
//! operation journal (`mix_pam_operations`) behind capability functions.
//! Runtime keeps only SELECT on the journal, so these tests call the routines
//! directly with the arguments a compromised runtime could choose, and pin
//! the invariants the routines now own. Single-transaction tests roll back.

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

const MESSAGES: &str = "urn:xmpp:mix:nodes:messages";

async fn isolated_pool() -> PgPool {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::mix_hosted_elsewhere(&pool).await;
    pool
}

/// A local account, inserted by the fixture owner.
async fn account(connection: &mut PgConnection) -> (Uuid, String) {
    let id = Uuid::new_v4();
    let username = format!("pop{}", &id.simple().to_string()[..12]);
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'x')")
        .bind(id)
        .bind(&username)
        .execute(&mut *connection)
        .await
        .unwrap();
    (id, username)
}

/// A journal row for `request`, inserted by the fixture owner as the 0128
/// operation capability records it, with its deadline `deadline_seconds`
/// from now (negative: already passed, so the row is backdated to keep the
/// deadline after its creation).
async fn operation(
    connection: &mut PgConnection,
    user: Uuid,
    request: &str,
    requester: &str,
    deadline_seconds: i32,
) -> Uuid {
    let operation = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO mix_pam_operations(
             operation_id,user_id,channel_jid,remote_domain,operation,remote_request_id,
             client_request_id,requester_full_jid,request_digest,request_outbox_id,
             created_at,deadline_at,expires_at)
         VALUES($1,$2,'room@remote.example.test','remote.example.test','join',$3,$3,$4,
                decode(repeat('00',32),'hex'),gen_random_uuid(),
                clock_timestamp()+make_interval(secs=>LEAST($5,0))-interval '1 minute',
                clock_timestamp()+make_interval(secs=>$5),clock_timestamp()+interval '1 day')",
    )
    .bind(operation)
    .bind(user)
    .bind(request)
    .bind(requester)
    .bind(f64::from(deadline_seconds))
    .execute(&mut *connection)
    .await
    .unwrap();
    operation
}

async fn finish(connection: &mut PgConnection, operation: Uuid) -> Option<bool> {
    sqlx::query_scalar(
        "SELECT northstar_mix_pam_operation_finish($1,decode(repeat('ab',32),'hex'),'<iq type=\"result\"/>')",
    )
    .bind(operation)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

async fn claim(connection: &mut PgConnection) -> Vec<(Uuid, i32, Uuid)> {
    sqlx::query_as(
        "SELECT operation_id,delivery_attempt_count,lease_token
           FROM northstar_mix_pam_results_claim(64)",
    )
    .fetch_all(&mut *connection)
    .await
    .unwrap()
}

async fn state(connection: &mut PgConnection, operation: Uuid) -> (String, i32, Option<Uuid>) {
    sqlx::query_as(
        "SELECT state,delivery_attempt_count,lease_token
           FROM mix_pam_operations WHERE operation_id=$1",
    )
    .bind(operation)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_pam_operation_capabilities_refuse_malformed_input() {
    let pool = isolated_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let (user, username) = account(&mut transaction).await;
    let requester = format!("{username}@example.test/phone");
    let operation = operation(&mut transaction, user, "m1", &requester, 3600).await;
    let token = Uuid::new_v4();

    for (name, sql) in [
        ("replay without account", "SELECT count(*) FROM northstar_mix_pam_operation_replay_lock(NULL,'a@b/c','x')"),
        ("replay empty client id", "SELECT count(*) FROM northstar_mix_pam_operation_replay_lock(gen_random_uuid(),'a@b/c','')"),
        ("lock empty request id", "SELECT count(*) FROM northstar_mix_pam_operation_lock('')"),
        ("lock long request id", "SELECT count(*) FROM northstar_mix_pam_operation_lock(repeat('r',129))"),
        ("expired zero limit", "SELECT count(*) FROM northstar_mix_pam_operations_lock_expired(0)"),
        ("expired large limit", "SELECT count(*) FROM northstar_mix_pam_operations_lock_expired(257)"),
        ("claim zero limit", "SELECT count(*) FROM northstar_mix_pam_results_claim(0)"),
        ("claim large limit", "SELECT count(*) FROM northstar_mix_pam_results_claim(65)"),
    ] {
        let rows: i64 = sqlx::query_scalar(sql)
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
        assert_eq!(rows, 0, "{name}");
    }
    for (name, sql) in [
        (
            "finish short digest",
            "SELECT northstar_mix_pam_operation_finish($1,'\\x00'::bytea,'<iq/>')",
        ),
        (
            "finish empty response",
            "SELECT northstar_mix_pam_operation_finish($1,decode(repeat('ab',32),'hex'),'')",
        ),
        (
            "reconcile empty response",
            "SELECT northstar_mix_pam_operation_mark_reconciliation($1,'')",
        ),
        (
            "renew without token",
            "SELECT northstar_mix_pam_result_renew($1,NULL)",
        ),
        (
            "acknowledge without token",
            "SELECT northstar_mix_pam_result_acknowledge($1,NULL)",
        ),
        (
            "defer zero seconds",
            "SELECT northstar_mix_pam_result_defer($1,gen_random_uuid(),0)",
        ),
        (
            "defer long delay",
            "SELECT northstar_mix_pam_result_defer($1,gen_random_uuid(),301)",
        ),
        (
            "retry without error",
            "SELECT northstar_mix_pam_result_retry($1,gen_random_uuid(),NULL)",
        ),
    ] {
        let result: Option<bool> = sqlx::query_scalar(sql)
            .bind(operation)
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
        assert_eq!(result, None, "{name}");
    }
    // A foreign lease token is a refused precondition, not invalid input.
    for sql in [
        "SELECT northstar_mix_pam_result_renew($1,$2)",
        "SELECT northstar_mix_pam_result_acknowledge($1,$2)",
        "SELECT northstar_mix_pam_result_retry($1,$2,'e')",
    ] {
        let result: Option<bool> = sqlx::query_scalar(sql)
            .bind(operation)
            .bind(token)
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
        assert_eq!(result, Some(false), "{sql}");
    }
    assert_eq!(state(&mut transaction, operation).await.0, "pending");
    transaction.rollback().await.unwrap();
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_pam_operation_finishes_only_after_its_membership_resolves() {
    let pool = isolated_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let (user, username) = account(&mut transaction).await;
    let requester = format!("{username}@example.test/phone");
    let credential = crate::support::stream_credential_in(&mut transaction, user, &requester).await;
    let joined: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_mix_pam_membership_begin_join($1,$2,'room@remote.example.test','nick','f1','f1',$3,$4,$5)",
    )
    .bind(user)
    .bind(&username)
    .bind(&requester)
    .bind(vec![MESSAGES])
    .bind(credential)
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    assert_eq!(joined, Some(true));
    let operation = operation(&mut transaction, user, "f1", &requester, 3600).await;

    let locked: (Uuid, String) =
        sqlx::query_as("SELECT operation_id,state FROM northstar_mix_pam_operation_lock('f1')")
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert_eq!(locked, (operation, "pending".to_owned()));
    // The membership is still pending under this request id.
    assert_eq!(finish(&mut transaction, operation).await, Some(false));
    assert_eq!(state(&mut transaction, operation).await.0, "pending");

    let completed: Option<bool> =
        sqlx::query_scalar("SELECT northstar_mix_pam_membership_complete('f1','pid-1',NULL,$1)")
            .bind(vec![MESSAGES])
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert_eq!(completed, Some(true));
    assert_eq!(finish(&mut transaction, operation).await, Some(true));
    assert_eq!(state(&mut transaction, operation).await.0, "terminal");
    // A terminal operation cannot be finished again with another response.
    assert_eq!(finish(&mut transaction, operation).await, Some(false));
    let replay: (Vec<u8>, Option<String>) = sqlx::query_as(
        "SELECT request_digest,response_xml FROM northstar_mix_pam_operation_replay_lock($1,$2,'f1')",
    )
    .bind(user)
    .bind(&requester)
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    assert_eq!(replay.1.as_deref(), Some("<iq type=\"result\"/>"));
    transaction.rollback().await.unwrap();
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_pam_operation_enters_reconciliation_only_after_its_deadline() {
    let pool = isolated_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let (user, username) = account(&mut transaction).await;
    let requester = format!("{username}@example.test/phone");
    let live = operation(&mut transaction, user, "d1", &requester, 3600).await;
    let expired = operation(&mut transaction, user, "d2", &requester, -60).await;
    let mark = "SELECT northstar_mix_pam_operation_mark_reconciliation($1,'<iq type=\"error\"/>')";

    let marked: Option<bool> = sqlx::query_scalar(mark)
        .bind(live)
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(
        marked,
        Some(false),
        "an operation before its deadline was reconciled"
    );
    let locked: Vec<Uuid> = sqlx::query_scalar(
        "SELECT operation_id FROM northstar_mix_pam_operations_lock_expired(256)",
    )
    .fetch_all(&mut *transaction)
    .await
    .unwrap();
    assert!(locked.contains(&expired));
    assert!(!locked.contains(&live));
    let marked: Option<bool> = sqlx::query_scalar(mark)
        .bind(expired)
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(marked, Some(true));
    assert_eq!(state(&mut transaction, expired).await.0, "reconciliation");
    let again: Option<bool> = sqlx::query_scalar(mark)
        .bind(expired)
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(again, Some(false));
    transaction.rollback().await.unwrap();
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_pam_result_delivery_counts_from_the_stored_attempts() {
    let pool = isolated_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let (user, username) = account(&mut transaction).await;
    let requester = format!("{username}@example.test/phone");
    let operation = operation(&mut transaction, user, "r1", &requester, 3600).await;
    assert_eq!(finish(&mut transaction, operation).await, Some(true));

    let claimed = claim(&mut transaction).await;
    let (_, attempts, token) = *claimed
        .iter()
        .find(|row| row.0 == operation)
        .expect("the finished result was not claimed");
    assert_eq!(attempts, 0);
    let lease_seconds: f64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM lease_until-clock_timestamp())::float8
           FROM mix_pam_operations WHERE operation_id=$1",
    )
    .bind(operation)
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    assert!((80.0..=90.0).contains(&lease_seconds), "{lease_seconds}");
    let renewed: Option<bool> = sqlx::query_scalar("SELECT northstar_mix_pam_result_renew($1,$2)")
        .bind(operation)
        .bind(token)
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(renewed, Some(true));
    let deferred: Option<bool> =
        sqlx::query_scalar("SELECT northstar_mix_pam_result_defer($1,$2,30)")
            .bind(operation)
            .bind(token)
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert_eq!(deferred, Some(true));
    assert_eq!(
        state(&mut transaction, operation).await,
        ("terminal".to_owned(), 0, None)
    );
    // A deferred result is not due yet.
    assert!(claim(&mut transaction)
        .await
        .iter()
        .all(|row| row.0 != operation));

    // Make the result due again with nineteen recorded failures. The fixture
    // owner may still update the journal directly.
    sqlx::query(
        "UPDATE mix_pam_operations
            SET next_delivery_at=clock_timestamp()-interval '1 second',delivery_attempt_count=19
          WHERE operation_id=$1",
    )
    .bind(operation)
    .execute(&mut *transaction)
    .await
    .unwrap();
    let (_, attempts, token) = *claim(&mut transaction)
        .await
        .iter()
        .find(|row| row.0 == operation)
        .expect("the due result was not claimed");
    assert_eq!(attempts, 19);
    let retried: Option<bool> =
        sqlx::query_scalar("SELECT northstar_mix_pam_result_retry($1,$2,repeat('e',5000))")
            .bind(operation)
            .bind(token)
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert_eq!(retried, Some(true));
    let row: (i32, bool, i32) = sqlx::query_as(
        "SELECT delivery_attempt_count,dead_lettered_at IS NOT NULL,char_length(last_error)
           FROM mix_pam_operations WHERE operation_id=$1",
    )
    .bind(operation)
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    assert_eq!(
        row,
        (20, true, 2048),
        "the twentieth failure did not dead-letter the result"
    );
    // A dead-lettered result is never acknowledged.
    let acknowledged: Option<bool> =
        sqlx::query_scalar("SELECT northstar_mix_pam_result_acknowledge($1,$2)")
            .bind(operation)
            .bind(token)
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert_eq!(acknowledged, Some(false));
    transaction.rollback().await.unwrap();
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_pam_concurrent_claims_lease_each_result_once() {
    let pool = isolated_pool().await;
    let mut setup = pool.begin().await.unwrap();
    let (user, username) = account(&mut setup).await;
    let requester = format!("{username}@example.test/phone");
    let operation = operation(&mut setup, user, "c1", &requester, 3600).await;
    assert_eq!(finish(&mut setup, operation).await, Some(true));
    setup.commit().await.unwrap();

    let result: anyhow::Result<()> = async {
        let mut holder = pool.begin().await?;
        anyhow::ensure!(claim(&mut holder)
            .await
            .iter()
            .any(|row| row.0 == operation));
        // The second worker skips the locked row instead of waiting on it.
        let mut racer = pool.acquire().await?;
        let raced =
            tokio::time::timeout(std::time::Duration::from_secs(5), claim(&mut racer)).await?;
        anyhow::ensure!(
            raced.iter().all(|row| row.0 != operation),
            "a second worker leased a result another worker holds"
        );
        holder.commit().await?;
        // The committed lease is live, so the result stays leased once.
        let after = claim(&mut racer).await;
        anyhow::ensure!(after.iter().all(|row| row.0 != operation));
        Ok(())
    }
    .await;

    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
    result.unwrap();
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn mix_pam_finish_waits_for_the_operation_row_lock() {
    let pool = isolated_pool().await;
    let mut setup = pool.begin().await.unwrap();
    let (user, username) = account(&mut setup).await;
    let requester = format!("{username}@example.test/phone");
    let operation = operation(&mut setup, user, "w1", &requester, 3600).await;
    setup.commit().await.unwrap();

    let result: anyhow::Result<()> = async {
        // The holder locks the journal row the way a completion does.
        let mut holder = pool.begin().await?;
        let locked: Option<Uuid> =
            sqlx::query_scalar("SELECT operation_id FROM northstar_mix_pam_operation_lock('w1')")
                .fetch_optional(&mut *holder)
                .await?;
        anyhow::ensure!(locked == Some(operation));
        let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *holder)
            .await?;
        let racer_pool = pool.clone();
        let racer = tokio::spawn(async move {
            let mut connection = racer_pool.acquire().await.unwrap();
            finish(&mut connection, operation).await
        });
        let waiting = crate::support::blocked_backend(&pool, holder_pid).await;
        let row_lock: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND locktype IN ('transactionid','tuple') AND NOT granted)",
        )
        .bind(waiting)
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(row_lock, "finish did not wait on the journal row lock");
        // The holder finishes the operation first; the waiting finish then
        // sees a terminal row and leaves its response alone.
        anyhow::ensure!(finish(&mut holder, operation).await == Some(true));
        holder.commit().await?;
        let raced = tokio::time::timeout(std::time::Duration::from_secs(5), racer).await??;
        anyhow::ensure!(
            raced == Some(false),
            "the waiting finish overwrote a terminal operation: {raced:?}"
        );
        Ok(())
    }
    .await;

    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
    result.unwrap();
    pool.close().await;
}
