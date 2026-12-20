//! Migration 0241 binds the API operation journal's actor to the
//! administrator's API session bearer. The worker capabilities (claim, point
//! of no return, authorization revocation, `northstar_muc_destroy_intent_record`)
//! read the actor and its generation from the journal row, so the row is only
//! as trustworthy as its enqueue: `northstar_api_operation_enqueue` now proves
//! the actor with the bearer and records the generation it reads, and both
//! cancels prove the canceling administrator the same way. Runtime can read
//! every administrator's id, generation and session digest, so these tests
//! call the routines directly with the arguments a compromised runtime could
//! choose.

use serde_json::json;
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

use crate::support::{fixture_bearer, issue_fixture_session};

async fn account(pool: &PgPool, prefix: &str, admin: bool, disabled: bool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users(id,username,password_hash,is_admin,is_disabled)
         VALUES($1,$2,'test-only',$3,$4)",
    )
    .bind(id)
    .bind(format!("{prefix}-{}", &id.simple().to_string()[..12]))
    .bind(admin)
    .bind(disabled)
    .execute(pool)
    .await
    .unwrap();
    id
}

/// A started administrator reservation owned by `actor`, as admission
/// leaves it (owner SQL). Returns (idempotency id, request id, lease token).
async fn reservation(pool: &PgPool, actor: Uuid) -> (Uuid, Uuid, Uuid) {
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
    (idempotency, request, token)
}

/// Enqueue an `admin.broadcast` for `actor` through the capability with
/// `bearer`. Returns the row's (id, actor_subject_id, actor_auth_generation),
/// or `None` when the capability wrote nothing.
async fn enqueue(
    connection: &mut PgConnection,
    (idempotency, request, token): (Uuid, Uuid, Uuid),
    actor: Uuid,
    bearer: &str,
) -> Option<(Uuid, Uuid, i64)> {
    sqlx::query(
        "SELECT id,actor_subject_id,actor_auth_generation
           FROM northstar_api_operation_enqueue(
             $1,$2,$3,'reauthorize_until_effect','admin.broadcast',NULL,
             1::int2,$4,3,3600,$5,$6)",
    )
    .bind(idempotency)
    .bind(request)
    .bind(actor)
    .bind(json!({"message":"binding"}))
    .bind(token)
    .bind(bearer)
    .fetch_optional(&mut *connection)
    .await
    .unwrap()
    .map(|row| {
        (
            row.get("id"),
            row.get("actor_subject_id"),
            row.get("actor_auth_generation"),
        )
    })
}

async fn cancel_pending(
    connection: &mut PgConnection,
    operation: Uuid,
    actor: Uuid,
    bearer: &str,
) -> Option<Uuid> {
    sqlx::query_scalar(
        "SELECT cancel_requested_by FROM northstar_api_operation_cancel_pending($1,$2,$3)",
    )
    .bind(operation)
    .bind(actor)
    .bind(bearer)
    .fetch_optional(&mut *connection)
    .await
    .unwrap()
}

async fn cancel_request(
    connection: &mut PgConnection,
    operation: Uuid,
    actor: Uuid,
    bearer: &str,
) -> Option<bool> {
    sqlx::query_scalar("SELECT northstar_api_operation_cancel_request($1,$2,$3)")
        .bind(operation)
        .bind(actor)
        .bind(bearer)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn operation_state(pool: &PgPool, operation: Uuid) -> (String, Option<Uuid>) {
    let row =
        sqlx::query("SELECT status,cancel_requested_by FROM api_operation_journal WHERE id=$1")
            .bind(operation)
            .fetch_one(pool)
            .await
            .unwrap();
    (row.get("status"), row.get("cancel_requested_by"))
}

async fn stored_digest_hex(pool: &PgPool, user: Uuid) -> String {
    sqlx::query_scalar("SELECT encode(token_hash,'hex') FROM api_sessions WHERE user_id=$1 LIMIT 1")
        .bind(user)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn wait_for_ungranted(connection: &mut PgConnection) -> bool {
    for _ in 0..100 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_locks
                            WHERE locktype='transactionid' AND NOT granted)",
        )
        .fetch_one(&mut *connection)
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
async fn journal_enqueue_and_cancel_refuse_a_forged_foreign_or_expired_bearer() {
    let pool = crate::support::operation_mutation_pool().await;
    let admin = account(&pool, "journal-admin", true, false).await;
    let other_admin = account(&pool, "journal-other", true, false).await;
    let member = account(&pool, "journal-member", false, false).await;
    let disabled = account(&pool, "journal-disabled", true, true).await;
    let expired = account(&pool, "journal-expired", true, false).await;
    for user in [admin, other_admin, member, disabled, expired] {
        issue_fixture_session(&pool, user).await;
    }
    sqlx::query(
        "UPDATE api_sessions SET expires_at=clock_timestamp()-INTERVAL '1 second' WHERE user_id=$1",
    )
    .bind(expired)
    .execute(&pool)
    .await
    .unwrap();
    // The generation on the row is the database's: move it away from the
    // value a caller used to pass.
    sqlx::query("UPDATE users SET auth_generation=7 WHERE id=$1")
        .bind(admin)
        .execute(&pool)
        .await
        .unwrap();
    let mut connection = pool.acquire().await.unwrap();

    // Enqueue in the administrator's name without its own live bearer.
    let admin_reservation = reservation(&pool, admin).await;
    let stored_digest = stored_digest_hex(&pool, admin).await;
    let other_bearer = fixture_bearer(other_admin);
    let member_bearer = fixture_bearer(member);
    for (label, bearer) in [
        ("forged", "Z".repeat(64)),
        ("stored digest", stored_digest.clone()),
        ("truncated", fixture_bearer(admin)[..63].to_owned()),
        ("another administrator", other_bearer.clone()),
        ("a member", member_bearer.clone()),
    ] {
        assert!(
            enqueue(&mut connection, admin_reservation, admin, &bearer)
                .await
                .is_none(),
            "{label} bearer enqueued in the administrator's name"
        );
    }
    // A member, a disabled administrator and an expired session cannot
    // enqueue even with their own bearer and reservation.
    for (actor, label) in [
        (member, "member"),
        (disabled, "disabled administrator"),
        (expired, "expired session"),
    ] {
        let own = reservation(&pool, actor).await;
        assert!(
            enqueue(&mut connection, own, actor, &fixture_bearer(actor))
                .await
                .is_none(),
            "{label} enqueued an operation"
        );
    }
    // Another administrator's own bearer cannot use this administrator's
    // reservation either.
    assert!(enqueue(
        &mut connection,
        admin_reservation,
        other_admin,
        &other_bearer
    )
    .await
    .is_none());
    let journal: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM api_operation_journal WHERE actor_subject_id = ANY($1)",
    )
    .bind(vec![admin, other_admin, member, disabled, expired])
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(journal, 0);

    // The administrator's own bearer enqueues once, with the database's actor
    // and generation; replaying the reservation writes no second row.
    let (operation, subject, generation) = enqueue(
        &mut connection,
        admin_reservation,
        admin,
        &fixture_bearer(admin),
    )
    .await
    .expect("the administrator's own bearer enqueues");
    assert_eq!(subject, admin);
    assert_eq!(generation, 7);
    let mut replay = pool.begin().await.unwrap();
    let replayed = sqlx::query(
        "SELECT id FROM northstar_api_operation_enqueue(
             $1,$2,$3,'reauthorize_until_effect','admin.broadcast',NULL,
             1::int2,'{}'::jsonb,3,3600,$4,$5)",
    )
    .bind(admin_reservation.0)
    .bind(admin_reservation.1)
    .bind(admin)
    .bind(admin_reservation.2)
    .bind(fixture_bearer(admin))
    .fetch_optional(&mut *replay)
    .await;
    assert!(
        replayed.is_err(),
        "a replayed reservation enqueued a second operation"
    );
    replay.rollback().await.unwrap();

    // Cancel a pending operation without the administrator's own bearer.
    for (actor, bearer, label) in [
        (admin, "Z".repeat(64), "forged"),
        (admin, stored_digest.clone(), "stored digest"),
        (admin, other_bearer.clone(), "another administrator's"),
        (member, member_bearer.clone(), "a member's"),
        (
            disabled,
            fixture_bearer(disabled),
            "a disabled administrator's",
        ),
        (expired, fixture_bearer(expired), "an expired"),
    ] {
        assert!(
            cancel_pending(&mut connection, operation, actor, &bearer)
                .await
                .is_none(),
            "{label} bearer canceled a pending operation"
        );
    }
    assert_eq!(
        operation_state(&pool, operation).await,
        ("pending".to_owned(), None)
    );

    // A running operation: a cancel request needs the bearer too.
    sqlx::query(
        "UPDATE api_operation_journal
            SET status='running',worker_id=$2,lease_token=$3,attempts=1,
                lease_expires_at=clock_timestamp()+INTERVAL '1 minute'
          WHERE id=$1",
    )
    .bind(operation)
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();
    for (actor, bearer) in [
        (admin, "Z".repeat(64)),
        (admin, stored_digest.clone()),
        (member, member_bearer.clone()),
    ] {
        assert_eq!(
            cancel_request(&mut connection, operation, actor, &bearer).await,
            Some(false)
        );
    }
    assert_eq!(
        operation_state(&pool, operation).await,
        ("running".to_owned(), None)
    );
    assert_eq!(
        cancel_request(&mut connection, operation, other_admin, &other_bearer).await,
        Some(true)
    );
    assert_eq!(
        operation_state(&pool, operation).await,
        ("running".to_owned(), Some(other_admin))
    );

    // A second, pending operation is canceled by its proven canceler.
    let second_reservation = reservation(&pool, admin).await;
    let (second, _, _) = enqueue(
        &mut connection,
        second_reservation,
        admin,
        &fixture_bearer(admin),
    )
    .await
    .unwrap();
    assert_eq!(
        cancel_pending(&mut connection, second, admin, &fixture_bearer(admin)).await,
        Some(admin)
    );
    assert_eq!(
        operation_state(&pool, second).await,
        ("canceled".to_owned(), Some(admin))
    );
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn concurrent_logout_waits_for_or_refuses_a_journal_enqueue() {
    let pool = crate::support::operation_mutation_pool().await;
    let admin = account(&pool, "journal-race", true, false).await;
    let bearer = issue_fixture_session(&pool, admin).await;
    let digest = northstar_auth_core::api_session::BearerDigest::of(&bearer)
        .as_bytes()
        .to_vec();
    let mut probe = pool.acquire().await.unwrap();

    // 1. The enqueue first: the logout waits until it commits.
    let first_reservation = reservation(&pool, admin).await;
    let mut first = pool.begin().await.unwrap();
    assert!(enqueue(&mut first, first_reservation, admin, &bearer)
        .await
        .is_some());
    let logout_pool = pool.clone();
    let logout_digest = digest.clone();
    let logout = tokio::spawn(async move {
        let mut tx = logout_pool.begin().await.unwrap();
        let ended: bool = sqlx::query_scalar("SELECT northstar_api_session_logout($1,$2)")
            .bind(logout_digest)
            .bind(Uuid::new_v4())
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        ended
    });
    assert!(
        wait_for_ungranted(&mut probe).await,
        "the logout never waited for the enqueue"
    );
    first.commit().await.unwrap();
    assert!(logout.await.unwrap());

    // After the logout the same bearer enqueues nothing.
    let after = reservation(&pool, admin).await;
    assert!(enqueue(&mut probe, after, admin, &bearer).await.is_none());

    // 2. A logout in progress: the enqueue waits, then refuses.
    issue_fixture_session(&mut *probe, admin).await;
    let mut revoking = pool.begin().await.unwrap();
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT northstar_api_session_logout($1,$2)")
            .bind(&digest)
            .bind(Uuid::new_v4())
            .fetch_one(&mut *revoking)
            .await
            .unwrap()
    );
    let waiting_pool = pool.clone();
    let waiting_bearer = bearer.clone();
    let waiting_reservation = reservation(&pool, admin).await;
    let waiting = tokio::spawn(async move {
        let mut tx = waiting_pool.begin().await.unwrap();
        let enqueued = enqueue(&mut tx, waiting_reservation, admin, &waiting_bearer)
            .await
            .is_some();
        tx.rollback().await.unwrap();
        enqueued
    });
    assert!(
        wait_for_ungranted(&mut probe).await,
        "the enqueue never waited for the logout"
    );
    revoking.commit().await.unwrap();
    assert!(!waiting.await.unwrap());
}
