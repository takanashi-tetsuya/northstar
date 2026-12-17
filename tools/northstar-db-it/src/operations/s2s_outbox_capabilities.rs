//! Migration 0226 moves every runtime write and row lock on the S2S and
//! component outbox and on its enqueue generation row behind capability
//! functions. Runtime keeps only SELECT on both tables, so these tests call
//! the routines directly with the arguments a compromised runtime could
//! choose, and pin the invariants the routines now own: admission counts the
//! usage under the outbox advisory lock and the generation row, advances the
//! generation once per admitted row and derives the admission key itself; a
//! claim keeps the per-domain FIFO, skips locked rows and draws its lease
//! token; every later write matches that token; and expiry leaves a row with
//! a live lease to its owner.

use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

const STANZA: &str = "<message from='a@local.example' to='b@remote.example'/>";

fn domain(label: &str) -> String {
    format!("{label}-{}.example", Uuid::new_v4().simple())
}

async fn enqueue(
    connection: &mut PgConnection,
    id: Uuid,
    target: &str,
    max_rows: i64,
    max_per_domain: i64,
) -> Result<Option<(Option<bool>, Option<String>)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT admitted, exceeded
         FROM northstar_s2s_outbox_enqueue($1, $2, NULL, $3, 300, $4, 1073741824, $5, 1073741824)",
    )
    .bind(id)
    .bind(target)
    .bind(STANZA)
    .bind(max_rows)
    .bind(max_per_domain)
    .fetch_optional(&mut *connection)
    .await
}

async fn claim(connection: &mut PgConnection, target: &str, limit: i32) -> Vec<(Uuid, Uuid)> {
    sqlx::query_as(
        "SELECT id, lock_token FROM northstar_s2s_outbox_claim($1, 120, $2, '{}'::TEXT[])",
    )
    .bind(limit)
    .bind(vec![target.to_owned()])
    .fetch_all(&mut *connection)
    .await
    .unwrap()
}

async fn generation(connection: &mut PgConnection) -> i64 {
    sqlx::query_scalar("SELECT generation FROM s2s_outbox_enqueue_generation WHERE singleton")
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn stored(connection: &mut PgConnection, id: Uuid) -> bool {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM s2s_outbox WHERE id=$1)")
        .bind(id)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn remove(pool: &PgPool, target: &str) {
    sqlx::query("DELETE FROM s2s_outbox WHERE target_domain=$1")
        .bind(target)
        .execute(pool)
        .await
        .unwrap();
}

fn sqlstate(error: &sqlx::Error) -> Option<String> {
    error
        .as_database_error()
        .and_then(|database| database.code())
        .map(|code| code.into_owned())
}

/// Invalid input is refused before anything is written, admission advances
/// the generation exactly once and derives the admission key from the row
/// id, and every lease write matches the database's token.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn s2s_outbox_capabilities_check_admission_generation_and_tokens() {
    let pool = crate::support::operation_mutation_pool().await;
    let target = domain("caps");
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;

    let before = generation(tx).await;
    for (id, target, stanza, ttl) in [
        (Some(Uuid::new_v4()), "bad domain.example", STANZA, 300_i64),
        (Some(Uuid::new_v4()), "user@remote.example", STANZA, 300),
        (Some(Uuid::new_v4()), target.as_str(), "", 300),
        (Some(Uuid::new_v4()), target.as_str(), STANZA, 0),
        (None, target.as_str(), STANZA, 300),
    ] {
        let refused: Option<(Option<bool>, Option<String>)> = sqlx::query_as(
            "SELECT admitted, exceeded
             FROM northstar_s2s_outbox_enqueue($1, $2, NULL, $3, $4, 10, 1073741824, 10, 1073741824)",
        )
        .bind(id)
        .bind(target)
        .bind(stanza)
        .bind(ttl)
        .fetch_optional(&mut *tx)
        .await
        .unwrap();
        assert_eq!(refused, None, "{target} {stanza:?} {ttl}");
    }
    assert_eq!(generation(tx).await, before);

    let first = Uuid::new_v4();
    assert_eq!(
        enqueue(tx, first, &target, i64::MAX, 2).await.unwrap(),
        Some((Some(true), None))
    );
    assert_eq!(generation(tx).await, before + 1);
    let key: Vec<u8> = sqlx::query_scalar("SELECT dedupe_hash FROM s2s_outbox WHERE id=$1")
        .bind(first)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(key, Sha256::digest(first.as_bytes()).to_vec());
    // A repeated id is refused without an error and without a generation step.
    assert_eq!(
        enqueue(tx, first, &target, i64::MAX, 2).await.unwrap(),
        Some((Some(false), None))
    );
    let second = Uuid::new_v4();
    assert_eq!(
        enqueue(tx, second, &target, i64::MAX, 2).await.unwrap(),
        Some((Some(true), None))
    );
    // The per-domain limit is counted under the same locks and refuses.
    assert_eq!(
        enqueue(tx, Uuid::new_v4(), &target, i64::MAX, 2)
            .await
            .unwrap(),
        Some((Some(false), Some("domain".to_owned())))
    );
    assert_eq!(generation(tx).await, before + 2);

    // Only the FIFO head is claimable, and the database draws its token.
    let claimed = claim(tx, &target, 10).await;
    assert_eq!(claimed.len(), 1);
    let (head, token) = claimed[0];
    assert_eq!(head, first);
    let stranger = Uuid::new_v4();
    for statement in [
        "SELECT northstar_s2s_outbox_complete($1, $2)",
        "SELECT northstar_s2s_outbox_renew($1, $2, 120)",
        "SELECT northstar_s2s_outbox_retry($1, $2, 5, 'route failed')",
    ] {
        let answer: Option<bool> = sqlx::query_scalar(statement)
            .bind(head)
            .bind(stranger)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(answer, Some(false), "{statement}");
    }
    let invalid: Option<bool> = sqlx::query_scalar("SELECT northstar_s2s_outbox_renew($1, $2, 0)")
        .bind(head)
        .bind(token)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(invalid, None);
    let renewed: Option<bool> =
        sqlx::query_scalar("SELECT northstar_s2s_outbox_renew($1, $2, 120)")
            .bind(head)
            .bind(token)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(renewed, Some(true));

    // A lapsed lease is never renewed, but its owner still finishes the row.
    sqlx::query("UPDATE s2s_outbox SET locked_until=NOW()-INTERVAL '1 second' WHERE id=$1")
        .bind(head)
        .execute(&mut *tx)
        .await
        .unwrap();
    let lapsed: Option<bool> = sqlx::query_scalar("SELECT northstar_s2s_outbox_renew($1, $2, 120)")
        .bind(head)
        .bind(token)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(lapsed, Some(false));
    let retried: Option<bool> =
        sqlx::query_scalar("SELECT northstar_s2s_outbox_retry($1, $2, 0, 'route failed')")
            .bind(head)
            .bind(token)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(retried, Some(true));
    let (head_again, token_again) = claim(tx, &target, 10).await[0];
    assert_eq!(head_again, head);
    assert_ne!(token_again, token);
    let completed: Option<bool> =
        sqlx::query_scalar("SELECT northstar_s2s_outbox_complete($1, $2)")
            .bind(head)
            .bind(token_again)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(completed, Some(true));
    assert!(!stored(tx, head).await);

    // A MIX-PAM withdrawal needs an operation that is still open.
    let withdrawn: Option<bool> =
        sqlx::query_scalar("SELECT northstar_s2s_outbox_withdraw_mix_pam_request($1)")
            .bind(second)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(withdrawn, Some(false));
    assert!(stored(tx, second).await);
    transaction.rollback().await.unwrap();
}

/// Admission is serialized on the outbox advisory lock and the generation
/// row: a second admission waits for the first, then counts its row.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn s2s_outbox_admissions_serialize_on_the_generation_fence() {
    let pool = crate::support::operation_mutation_pool().await;
    let target = domain("fence");

    let mut first = pool.begin().await.unwrap();
    let held = Uuid::new_v4();
    assert_eq!(
        enqueue(&mut first, held, &target, i64::MAX, 1)
            .await
            .unwrap(),
        Some((Some(true), None))
    );

    let mut waiting = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '300ms'")
        .execute(&mut *waiting)
        .await
        .unwrap();
    let error = enqueue(&mut waiting, Uuid::new_v4(), &target, i64::MAX, 1)
        .await
        .expect_err("a concurrent admission must wait for the outbox fence");
    assert_eq!(sqlstate(&error).as_deref(), Some("55P03"), "{error}");
    waiting.rollback().await.unwrap();

    let second_pool = pool.clone();
    let second_target = target.clone();
    let racer = Uuid::new_v4();
    let second = tokio::spawn(async move {
        let mut second = second_pool.begin().await.unwrap();
        let result = enqueue(&mut second, racer, &second_target, i64::MAX, 1)
            .await
            .unwrap();
        second.commit().await.unwrap();
        result
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!second.is_finished());
    first.commit().await.unwrap();
    assert_eq!(
        second.await.unwrap(),
        Some((Some(false), Some("domain".to_owned())))
    );
    let mut check = pool.acquire().await.unwrap();
    assert!(stored(&mut check, held).await);
    assert!(!stored(&mut check, racer).await);
    drop(check);
    remove(&pool, &target).await;
}

/// Concurrent claims skip each other's rows, an expired row still blocks its
/// successor while its lease is live, and expiry leaves that row to its
/// lease owner.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn s2s_outbox_claims_skip_locked_rows_and_expiry_respects_live_leases() {
    let pool = crate::support::operation_mutation_pool().await;
    let one = domain("skip-one");
    let two = domain("skip-two");
    let mut setup = pool.acquire().await.unwrap();
    let first = Uuid::new_v4();
    let successor = Uuid::new_v4();
    let other = Uuid::new_v4();
    for (id, target) in [(first, &one), (successor, &one), (other, &two)] {
        assert_eq!(
            enqueue(&mut setup, id, target, i64::MAX, 100)
                .await
                .unwrap(),
            Some((Some(true), None))
        );
    }

    // The holder locks the first domain's head row; a concurrent claim over
    // both domains skips it and takes only the other domain's head.
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM s2s_outbox WHERE id=$1 FOR UPDATE")
        .bind(first)
        .execute(&mut *holder)
        .await
        .unwrap();
    let claimed: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT id, lock_token FROM northstar_s2s_outbox_claim(10, 120, $1, '{}'::TEXT[])",
    )
    .bind(vec![one.clone(), two.clone()])
    .fetch_all(&mut *setup)
    .await
    .unwrap();
    assert_eq!(
        claimed.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        [other]
    );
    holder.rollback().await.unwrap();

    // The head is claimed, then expires while its lease is still live.
    let (head, token) = claim(&mut setup, &one, 10).await[0];
    assert_eq!(head, first);
    sqlx::query(
        "UPDATE s2s_outbox
            SET created_at=NOW()-INTERVAL '2 hours', expires_at=NOW()-INTERVAL '1 second'
          WHERE id=$1",
    )
    .bind(head)
    .execute(&mut *setup)
    .await
    .unwrap();
    assert!(claim(&mut setup, &one, 10).await.is_empty());
    let swept: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM northstar_s2s_outbox_expire(10000)")
        .fetch_all(&mut *setup)
        .await
        .unwrap();
    assert!(!swept.contains(&head));
    assert!(stored(&mut setup, head).await);
    // The owner cannot reschedule an expired row; it removes it with its
    // token, and the successor becomes claimable.
    let retried: Option<bool> =
        sqlx::query_scalar("SELECT northstar_s2s_outbox_retry($1, $2, 5, 'expired')")
            .bind(head)
            .bind(token)
            .fetch_one(&mut *setup)
            .await
            .unwrap();
    assert_eq!(retried, Some(false));
    let removed: Option<bool> = sqlx::query_scalar("SELECT northstar_s2s_outbox_complete($1, $2)")
        .bind(head)
        .bind(token)
        .fetch_one(&mut *setup)
        .await
        .unwrap();
    assert_eq!(removed, Some(true));
    assert_eq!(
        claim(&mut setup, &one, 10)
            .await
            .iter()
            .map(|(id, _)| *id)
            .collect::<Vec<_>>(),
        [successor]
    );
    drop(setup);
    remove(&pool, &one).await;
    remove(&pool, &two).await;
}
