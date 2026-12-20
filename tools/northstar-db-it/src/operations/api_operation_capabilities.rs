//! Migration 0216 moves every runtime write and row lock on
//! `api_operation_journal`, `api_operation_kinds` and `api_operation_targets`
//! behind capability functions. Runtime keeps only SELECT on the three tables,
//! so these tests call the routines directly with the arguments a compromised
//! runtime could choose, and pin the invariants the routines now own: a claim
//! has one winner and never waits on an operation another transaction holds,
//! the lease token fences every later write, reconciliation waits on the
//! operation lock and resolves it once, and revocation skips held operations.

use serde_json::json;
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

async fn admin(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users(id,username,password_hash,is_admin)
         VALUES($1,$2,'test-only',TRUE)",
    )
    .bind(id)
    .bind(format!("operation-cap-{}", &id.simple().to_string()[..12]))
    .execute(pool)
    .await
    .unwrap();
    // Migration 0237: reconciliation requires the administrator's own live
    // bearer.
    crate::support::issue_fixture_session(pool, id).await;
    id
}

/// Seeds a started idempotency reservation (owner SQL, as admission would
/// leave it) and enqueues an `admin.broadcast` operation through the
/// capability. Returns the operation id.
pub(super) async fn enqueue(pool: &PgPool, actor: Uuid) -> Uuid {
    let idempotency = Uuid::new_v4();
    let request = Uuid::new_v4();
    let token = Uuid::new_v4();
    let digest: Vec<u8> = idempotency
        .as_bytes()
        .iter()
        .copied()
        .cycle()
        .take(32)
        .collect();
    sqlx::query(
        "INSERT INTO api_idempotency_records
         (id,scope_hash,principal_hash,scope_key_id,request_actor_id,ownership_actor_id,
          principal_kind,method,route,request_fingerprint,request_id,state,
          lease_token,lease_expires_at,expires_at)
         VALUES($1,$2,$3,'0011223344556677',$4,$4,'admin','POST',
                '/api/v1/admin/broadcast',$5,$6,'started',$7,
                clock_timestamp()+INTERVAL '5 minutes',
                clock_timestamp()+INTERVAL '1 hour')",
    )
    .bind(idempotency)
    .bind(&digest)
    .bind(vec![8_u8; 32])
    .bind(actor)
    .bind(vec![9_u8; 32])
    .bind(request)
    .bind(token)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query_scalar(
        "SELECT id FROM northstar_api_operation_enqueue(
             $1,$2,$3,'reauthorize_until_effect','admin.broadcast',NULL,
             1::int2,$4,3,3600,$5,$6)",
    )
    .bind(idempotency)
    .bind(request)
    .bind(actor)
    .bind(json!({"message":"maintenance"}))
    .bind(token)
    .bind(crate::support::fixture_bearer(actor))
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn claim(connection: &mut PgConnection, worker: Uuid) -> Option<(Uuid, Uuid)> {
    sqlx::query("SELECT id,lease_token FROM northstar_api_operation_claim($1,30)")
        .bind(worker)
        .fetch_optional(&mut *connection)
        .await
        .unwrap()
        .map(|row| (row.get("id"), row.get("lease_token")))
}

async fn status(pool: &PgPool, operation: Uuid) -> String {
    sqlx::query_scalar("SELECT status FROM api_operation_journal WHERE id=$1")
        .bind(operation)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn wait_for_ungranted(pool: &PgPool) -> bool {
    for _ in 0..100 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_locks
                            WHERE locktype='transactionid' AND NOT granted)",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if waiting {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    false
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn operation_capabilities_reject_bad_input_and_fence_writes_on_the_lease_token() {
    let pool = crate::support::operation_mutation_pool().await;
    let actor = admin(&pool).await;

    // Invalid enqueue input returns an empty set and writes nothing.
    let empty: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM northstar_api_operation_enqueue(
             $1,$1,$1,'reauthorize_until_effect','admin.broadcast',NULL,
             1::int2,'{}'::jsonb,0,3600,$1,$2)",
    )
    .bind(Uuid::new_v4())
    .bind(crate::support::fixture_bearer(actor))
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(empty.is_empty());
    // A valid shape without a matching started reservation enqueues nothing.
    let empty: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM northstar_api_operation_enqueue(
             $1,$2,$3,'reauthorize_until_effect','admin.broadcast',NULL,
             1::int2,'{}'::jsonb,3,3600,$4,$5)",
    )
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4())
    .bind(actor)
    .bind(Uuid::new_v4())
    .bind(crate::support::fixture_bearer(actor))
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(empty.is_empty());

    let operation = enqueue(&pool, actor).await;
    let mut connection = pool.acquire().await.unwrap();
    // Lease windows outside 5..300 seconds claim nothing.
    for seconds in [4_i64, 301] {
        let none: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM northstar_api_operation_claim($1,$2)")
                .bind(Uuid::new_v4())
                .bind(seconds)
                .fetch_optional(&mut *connection)
                .await
                .unwrap();
        assert!(none.is_none());
    }
    let worker = Uuid::new_v4();
    let (claimed, token) = claim(&mut connection, worker).await.expect("due operation");
    assert_eq!(claimed, operation);

    // A wrong token or worker answers FALSE or an empty set and changes nothing.
    let wrong = Uuid::new_v4();
    for (sql, worker, token) in [
        (
            "SELECT northstar_api_operation_lease_renew($1,$2,$3,30)",
            worker,
            wrong,
        ),
        (
            "SELECT northstar_api_operation_lease_renew($1,$2,$3,30)",
            wrong,
            token,
        ),
        (
            "SELECT northstar_api_operation_point_of_no_return_mark($1,$2,$3)",
            worker,
            wrong,
        ),
        (
            "SELECT northstar_api_operation_retry_schedule($1,$2,$3,'busy',clock_timestamp()+INTERVAL '1 minute')",
            worker,
            wrong,
        ),
    ] {
        let changed: Option<bool> = sqlx::query_scalar(sql)
            .bind(operation)
            .bind(worker)
            .bind(token)
            .fetch_one(&mut *connection)
            .await
            .unwrap();
        assert_eq!(changed, Some(false), "{sql}");
    }
    let succeeded: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM northstar_api_operation_succeed($1,$2,$3,'{}')")
            .bind(operation)
            .bind(worker)
            .bind(wrong)
            .fetch_all(&mut *connection)
            .await
            .unwrap();
    assert!(succeeded.is_empty());
    // A bad error code is invalid input, not a failure.
    let failed: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM northstar_api_operation_fail($1,$2,$3,'Not A Code',NULL)",
    )
    .bind(operation)
    .bind(worker)
    .bind(token)
    .fetch_all(&mut *connection)
    .await
    .unwrap();
    assert!(failed.is_empty());
    assert_eq!(status(&pool, operation).await, "running");

    // The right token renews, crosses the point of no return and succeeds once.
    let renewed: Option<bool> =
        sqlx::query_scalar("SELECT northstar_api_operation_lease_renew($1,$2,$3,30)")
            .bind(operation)
            .bind(worker)
            .bind(token)
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert_eq!(renewed, Some(true));
    let marked: Option<bool> =
        sqlx::query_scalar("SELECT northstar_api_operation_point_of_no_return_mark($1,$2,$3)")
            .bind(operation)
            .bind(worker)
            .bind(token)
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert_eq!(marked, Some(true));
    for expected in [1_usize, 0] {
        let succeeded: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM northstar_api_operation_succeed($1,$2,$3,'{\"ok\":true}')",
        )
        .bind(operation)
        .bind(worker)
        .bind(token)
        .fetch_all(&mut *connection)
        .await
        .unwrap();
        assert_eq!(succeeded.len(), expected);
    }
    assert_eq!(status(&pool, operation).await, "succeeded");
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn operation_claim_has_one_winner_and_skips_a_held_operation_without_waiting() {
    let pool = crate::support::operation_mutation_pool().await;
    let actor = admin(&pool).await;
    let operation = enqueue(&pool, actor).await;

    // Another transaction holds the operation row: a claim neither waits nor
    // takes it.
    let mut holder = pool.begin().await.unwrap();
    let held: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM northstar_api_operation_lock($1)")
        .bind(operation)
        .fetch_all(&mut *holder)
        .await
        .unwrap();
    assert_eq!(held, vec![operation]);
    let mut other = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '2s'")
        .execute(&mut *other)
        .await
        .unwrap();
    assert!(claim(&mut other, Uuid::new_v4()).await.is_none());
    other.rollback().await.unwrap();
    holder.rollback().await.unwrap();

    // Two concurrent claims: exactly one wins the single due operation.
    let mut first = pool.begin().await.unwrap();
    let mut second = pool.begin().await.unwrap();
    let (a, b) = tokio::join!(
        claim(&mut first, Uuid::new_v4()),
        claim(&mut second, Uuid::new_v4())
    );
    assert_eq!(
        [a, b]
            .iter()
            .flatten()
            .map(|(id, _)| *id)
            .collect::<Vec<_>>(),
        vec![operation]
    );
    first.commit().await.unwrap();
    second.commit().await.unwrap();
    let attempts: i32 =
        sqlx::query_scalar("SELECT attempts FROM api_operation_journal WHERE id=$1")
            .bind(operation)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(attempts, 1);
    // The live lease keeps it from a third claim.
    let mut third = pool.acquire().await.unwrap();
    assert!(claim(&mut third, Uuid::new_v4()).await.is_none());
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn operation_reconciliation_waits_on_the_operation_lock_and_has_one_winner() {
    let pool = crate::support::operation_mutation_pool().await;
    let actor = admin(&pool).await;
    let reconciler = admin(&pool).await;
    let operation = enqueue(&pool, actor).await;
    let worker = Uuid::new_v4();
    let mut connection = pool.acquire().await.unwrap();
    let (_, token) = claim(&mut connection, worker).await.expect("due operation");
    let marked: Option<bool> =
        sqlx::query_scalar("SELECT northstar_api_operation_point_of_no_return_mark($1,$2,$3)")
            .bind(operation)
            .bind(worker)
            .bind(token)
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert_eq!(marked, Some(true));
    // The worker is lost after its point of no return: maintenance records the
    // outcome as indeterminate.
    sqlx::query(
        "UPDATE api_operation_journal
            SET lease_expires_at=clock_timestamp()-INTERVAL '1 second'
          WHERE id=$1",
    )
    .bind(operation)
    .execute(&pool)
    .await
    .unwrap();
    let expired: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id,status FROM northstar_api_operations_expire_exhausted(10)")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(expired, vec![(operation, "indeterminate".to_owned())]);

    // Invalid reconciliation input answers NULL.
    for (succeeded, error_code) in [(true, Some("x")), (false, None), (false, Some("Bad Code"))] {
        let outcome: Option<String> =
            sqlx::query_scalar("SELECT northstar_api_operation_reconcile($1,$2,0,$3,NULL,$4,repeat(replace($2::text,'-',''),2))")
                .bind(operation)
                .bind(reconciler)
                .bind(succeeded)
                .bind(error_code)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(outcome, None);
    }
    // A non-admin reconciler is not found.
    let outcome: Option<String> =
        sqlx::query_scalar("SELECT northstar_api_operation_reconcile($1,$2,0,TRUE,NULL,NULL,repeat(replace($2::text,'-',''),2))")
            .bind(operation)
            .bind(Uuid::new_v4())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(outcome.as_deref(), Some("not_found"));

    // A racing reconciliation waits on the operation lock and then loses.
    let mut holder = pool.begin().await.unwrap();
    let held: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM northstar_api_operation_lock($1)")
        .bind(operation)
        .fetch_all(&mut *holder)
        .await
        .unwrap();
    assert_eq!(held, vec![operation]);
    let racing_pool = pool.clone();
    let racing = tokio::spawn(async move {
        sqlx::query_scalar::<_, Option<String>>(
            "SELECT northstar_api_operation_reconcile($1,$2,0,TRUE,NULL,NULL,repeat(replace($2::text,'-',''),2))",
        )
        .bind(operation)
        .bind(reconciler)
        .fetch_one(&racing_pool)
        .await
        .unwrap()
    });
    assert!(
        wait_for_ungranted(&pool).await,
        "reconciliation did not wait"
    );
    let won: Option<String> = sqlx::query_scalar(
        "SELECT northstar_api_operation_reconcile($1,$2,0,FALSE,NULL,'operator_failed',repeat(replace($2::text,'-',''),2))",
    )
    .bind(operation)
    .bind(reconciler)
    .fetch_one(&mut *holder)
    .await
    .unwrap();
    assert_eq!(won.as_deref(), Some("failed"));
    holder.commit().await.unwrap();
    assert_eq!(racing.await.unwrap().as_deref(), Some("not_indeterminate"));
    assert_eq!(status(&pool, operation).await, "failed");
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn revocation_skips_an_operation_another_transaction_holds() {
    let pool = crate::support::operation_mutation_pool().await;
    let actor = admin(&pool).await;
    let operation = enqueue(&pool, actor).await;
    sqlx::query("UPDATE users SET is_admin=FALSE WHERE id=$1")
        .bind(actor)
        .execute(&pool)
        .await
        .unwrap();

    let mut holder = pool.begin().await.unwrap();
    let held: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM northstar_api_operation_lock($1)")
        .bind(operation)
        .fetch_all(&mut *holder)
        .await
        .unwrap();
    assert_eq!(held, vec![operation]);
    let mut other = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '2s'")
        .execute(&mut *other)
        .await
        .unwrap();
    let rejected: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM northstar_api_operations_reject_revoked(10)")
            .fetch_all(&mut *other)
            .await
            .unwrap();
    assert!(rejected.is_empty());
    other.rollback().await.unwrap();
    holder.rollback().await.unwrap();

    // Out of range limits are invalid input.
    for limit in [0_i64, 1001] {
        let none: Vec<Uuid> =
            sqlx::query_scalar("SELECT id FROM northstar_api_operations_reject_revoked($1)")
                .bind(limit)
                .fetch_all(&pool)
                .await
                .unwrap();
        assert!(none.is_empty());
    }
    let rejected: Vec<(Uuid, String, Option<String>)> = sqlx::query_as(
        "SELECT id,status,error_code FROM northstar_api_operations_reject_revoked(10)",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0].0, operation);
    assert_eq!(rejected[0].1, "failed");
    // A second pass finds nothing left to revoke.
    let again: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM northstar_api_operations_reject_revoked(10)")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert!(again.is_empty());
}
