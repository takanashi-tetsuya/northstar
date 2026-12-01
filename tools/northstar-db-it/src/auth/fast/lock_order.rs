//! FAST finalization lock order (C8-03): the account's generation lock at
//! SHARE strength, then the device's FAST gate, then the exact token row.

use super::*;
use sqlx::Postgres;
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(5);

async fn lock_order_pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(8)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    pool
}

async fn account(pool: &PgPool) -> Uuid {
    let user_id = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(user_id)
        .bind(format!(
            "fast-order-{}",
            &user_id.simple().to_string()[..10]
        ))
        .execute(pool)
        .await
        .unwrap();
    user_id
}

const MASTER: [u8; 32] = [0x52; 32];

/// Issue a pending token for `device` and verify it with `counters`, as the
/// separate proof transactions of that many sessions would.
async fn verified(
    pool: &PgPool,
    user_id: Uuid,
    device_id: Uuid,
    counters: &[i64],
) -> Vec<AuthenticatedFastToken> {
    let issued = issue_fast_token(
        pool,
        &MASTER,
        user_id,
        device_id,
        "HT-SHA-256-NONE",
        0,
        30,
        90,
        None,
    )
    .await
    .unwrap();
    let proof = auth::fast_proof(&issued.token, false, &[]);
    let mut verified = Vec::new();
    for &counter in counters {
        let request = FastAuthenticationRequest {
            user_id,
            device_id,
            mechanism: "HT-SHA-256-NONE",
            counter: Some(counter),
            initiator_proof: &proof,
            channel_binding: &[],
            invalidate: false,
            rotate_within_days: 7,
        };
        match authenticate_fast_token(pool, &MASTER, request)
            .await
            .unwrap()
        {
            FastAuthentication::Success(token) => verified.push(token),
            other => panic!("expected FAST success, got {other:?}"),
        }
    }
    verified
}

/// A credential-phase transaction: it holds the account at SHARE strength
/// before it finalizes, as every production finalizer does.
async fn credential_phase(pool: &PgPool, user_id: Uuid) -> sqlx::Transaction<'static, Postgres> {
    let mut tx = pool.begin().await.unwrap();
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT northstar_lock_auth_generation($1,0)")
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await
            .unwrap()
    );
    tx
}

async fn slots(pool: &PgPool, user_id: Uuid, device_id: Uuid) -> Vec<(Uuid, String)> {
    sqlx::query_as(
        "SELECT id,slot FROM fast_tokens
          WHERE user_id=$1 AND device_id=$2 AND revoked_at IS NULL
          ORDER BY slot",
    )
    .bind(user_id)
    .bind(device_id)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Wait until another backend is blocked on a lock while running a
/// statement that contains `statement`, or the task finished first.
async fn wait_for_lock(pool: &PgPool, statement: &str, task: &tokio::task::JoinHandle<impl Sized>) {
    let waited = tokio::time::timeout(WAIT, async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS(
                     SELECT 1 FROM pg_stat_activity
                      WHERE wait_event_type='Lock'
                        AND query LIKE '%' || $1 || '%'
                        AND query NOT LIKE '%pg_stat_activity%'
                        AND pid<>pg_backend_pid())",
            )
            .bind(statement)
            .fetch_one(pool)
            .await
            .unwrap();
            if waiting || task.is_finished() {
                return waiting;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or(false);
    assert!(waited, "no backend waited on a lock in {statement}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn fast_finalizers_never_wait_for_each_others_account_lock() {
    let pool = lock_order_pool().await;
    let user_id = account(&pool).await;
    let (phone, laptop) = (Uuid::new_v4(), Uuid::new_v4());
    let phone_token = verified(&pool, user_id, phone, &[1]).await.remove(0);
    let laptop_token = verified(&pool, user_id, laptop, &[1]).await.remove(0);

    // Both credential phases hold the account at SHARE strength. A finalizer
    // that upgraded to an UPDATE lock would wait for the other phase here,
    // and two of them would deadlock.
    let mut phone_phase = credential_phase(&pool, user_id).await;
    let mut laptop_phase = credential_phase(&pool, user_id).await;
    for (phase, token) in [
        (&mut phone_phase, &phone_token),
        (&mut laptop_phase, &laptop_token),
    ] {
        let finalized = tokio::time::timeout(
            WAIT,
            finalize_fast_token_in_transaction(phase, user_id, token.verified, false, 0),
        )
        .await
        .expect("a finalizer waited for another credential phase's account lock");
        assert!(finalized.unwrap());
    }
    phone_phase.commit().await.unwrap();
    laptop_phase.commit().await.unwrap();
    for (device, token) in [(phone, &phone_token), (laptop, &laptop_token)] {
        assert_eq!(
            slots(&pool, user_id, device).await,
            [(token.verified.id, "current".to_owned())]
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn one_devices_fast_finalizers_serialize_on_its_gate() {
    let pool = lock_order_pool().await;
    let user_id = account(&pool).await;
    let (phone, laptop) = (Uuid::new_v4(), Uuid::new_v4());
    // Two sessions verified the same pending token with distinct counters.
    let mut sessions = verified(&pool, user_id, phone, &[1, 2]).await;
    let (first, second) = (sessions.remove(0), sessions.remove(0));
    assert_eq!(first.verified, second.verified);
    let laptop_token = verified(&pool, user_id, laptop, &[1]).await.remove(0);

    let mut first_phase = credential_phase(&pool, user_id).await;
    assert!(finalize_fast_token_in_transaction(
        &mut first_phase,
        user_id,
        first.verified,
        false,
        0
    )
    .await
    .unwrap());
    let second_finalizer = tokio::spawn({
        let pool = pool.clone();
        async move {
            let mut phase = credential_phase(&pool, user_id).await;
            let finalized =
                finalize_fast_token_in_transaction(&mut phase, user_id, second.verified, false, 0)
                    .await
                    .unwrap();
            phase.commit().await.unwrap();
            finalized
        }
    });
    wait_for_lock(&pool, "pg_advisory_xact_lock", &second_finalizer).await;

    // Another device of the same account is not behind that gate.
    let mut laptop_phase = credential_phase(&pool, user_id).await;
    assert!(tokio::time::timeout(
        WAIT,
        finalize_fast_token_in_transaction(
            &mut laptop_phase,
            user_id,
            laptop_token.verified,
            false,
            0
        ),
    )
    .await
    .expect("another device waited for the phone's FAST gate")
    .unwrap());
    laptop_phase.commit().await.unwrap();

    first_phase.commit().await.unwrap();
    // The second finalization runs after the first promoted the token; its
    // promotion is then a no-op.
    assert!(second_finalizer.await.unwrap());
    assert_eq!(
        slots(&pool, user_id, phone).await,
        [(first.verified.id, "current".to_owned())]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_fast_finalizer_waits_for_a_credential_change_before_locking_its_token() {
    let pool = lock_order_pool().await;
    for (label, change) in [
        (
            "password change",
            "UPDATE users SET auth_generation=auth_generation+1 WHERE id=$1",
        ),
        ("disable", "UPDATE users SET is_disabled=TRUE WHERE id=$1"),
    ] {
        let user_id = account(&pool).await;
        let device_id = Uuid::new_v4();
        let token = verified(&pool, user_id, device_id, &[1]).await.remove(0);

        let mut change_tx = pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM users WHERE id=$1 FOR UPDATE")
            .bind(user_id)
            .execute(&mut *change_tx)
            .await
            .unwrap();
        let finalizer = tokio::spawn({
            let pool = pool.clone();
            let verified = token.verified;
            async move { finalize_fast_token(&pool, user_id, verified, true, 0).await }
        });
        wait_for_lock(&pool, "northstar_lock_auth_generation", &finalizer).await;

        // The waiting finalizer holds no lock on the token: the account comes
        // first, so it cannot invert against a credential change that locks
        // the account and then revokes the device's tokens.
        let mut probe = pool.begin().await.unwrap();
        sqlx::query("SELECT id FROM fast_tokens WHERE id=$1 FOR UPDATE NOWAIT")
            .bind(token.verified.id)
            .execute(&mut *probe)
            .await
            .unwrap_or_else(|error| {
                panic!("{label}: the finalizer locked its token first: {error}")
            });
        probe.rollback().await.unwrap();

        sqlx::query(change)
            .bind(user_id)
            .execute(&mut *change_tx)
            .await
            .unwrap();
        change_tx.commit().await.unwrap();
        assert!(
            !tokio::time::timeout(WAIT, finalizer)
                .await
                .expect("the finalizer did not resume after the change committed")
                .unwrap()
                .unwrap(),
            "{label}: a finalizer completed against a changed account"
        );
        // Neither promotion nor the requested invalidation took effect.
        assert_eq!(
            slots(&pool, user_id, device_id).await,
            [(token.verified.id, "new".to_owned())],
            "{label}"
        );
    }
}
