//! The migration 0178 OMEMO recovery capabilities hold their invariants
//! against any caller, not only the Rust adapter: runtime has no other way to
//! write or lock the recovery counters, transfers and poll capabilities, so
//! each test calls the routines directly with the arguments a compromised
//! runtime could choose.

use sqlx::{PgPool, Row};
use uuid::Uuid;

async fn recovery_pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    pool
}

fn digest() -> Vec<u8> {
    let mut bytes = Uuid::new_v4().as_bytes().to_vec();
    bytes.extend_from_slice(Uuid::new_v4().as_bytes());
    bytes
}

/// A fresh 64-character bearer, the shape every issued bearer has.
fn new_bearer() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

/// An enabled account and one live API session, written as the schema owner.
/// Returns the account and the session's bearer.
async fn account(pool: &PgPool, prefix: &str) -> (Uuid, String) {
    let user_id = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(user_id)
        .bind(format!("{prefix}-{}", &user_id.simple().to_string()[..10]))
        .execute(pool)
        .await
        .unwrap();
    let session = session(pool, user_id, "1 hour").await;
    (user_id, session)
}

/// One more API session for `user_id`, expiring after `lifetime`. Returns
/// its bearer; the table stores only the digest (migration 0238 makes every
/// recovery mutation present the bearer).
async fn session(pool: &PgPool, user_id: Uuid, lifetime: &str) -> String {
    let presented = new_bearer();
    let token_hash = northstar_auth_core::token_hash(&presented);
    sqlx::query(
        "INSERT INTO api_sessions(id,user_id,token_hash,expires_at)
         VALUES($1,$2,$3,clock_timestamp()+$4::interval)",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(&token_hash)
    .bind(lifetime)
    .execute(pool)
    .await
    .unwrap();
    presented
}

async fn generation(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT auth_generation FROM users WHERE id=$1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The authorization a mutation presents: account, generation and session.
struct Bearer<'a> {
    user_id: Uuid,
    generation: i64,
    session: &'a str,
}

async fn bearer_of<'a>(pool: &PgPool, user_id: Uuid, session: &'a str) -> Bearer<'a> {
    Bearer {
        user_id,
        generation: generation(pool, user_id).await,
        session,
    }
}

async fn prepare(
    pool: &PgPool,
    bearer: &Bearer<'_>,
    transfer: Uuid,
    device: i64,
    poll_hash: &[u8],
) -> Option<String> {
    sqlx::query_scalar("SELECT northstar_omemo_recovery_prepare($1,$2,$3,$4,$5,$6)")
        .bind(bearer.user_id)
        .bind(bearer.generation)
        .bind(bearer.session)
        .bind(transfer)
        .bind(device)
        .bind(poll_hash)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn seal(
    pool: &PgPool,
    bearer: &Bearer<'_>,
    transfer: Uuid,
    package: &[u8],
) -> Option<String> {
    sqlx::query_scalar("SELECT northstar_omemo_recovery_seal($1,$2,$3,$4,$5)")
        .bind(bearer.user_id)
        .bind(bearer.generation)
        .bind(bearer.session)
        .bind(transfer)
        .bind(package)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn consume(
    pool: &PgPool,
    bearer: &Bearer<'_>,
    transfer: Uuid,
    commitment: &[u8],
    package: &[u8],
) -> Option<String> {
    sqlx::query_scalar("SELECT northstar_omemo_recovery_consume($1,$2,$3,$4,$5,$6)")
        .bind(bearer.user_id)
        .bind(bearer.generation)
        .bind(bearer.session)
        .bind(transfer)
        .bind(commitment)
        .bind(package)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn revoke(pool: &PgPool, bearer: &Bearer<'_>, transfer: Uuid) -> Option<String> {
    sqlx::query_scalar("SELECT northstar_omemo_recovery_revoke($1,$2,$3,$4)")
        .bind(bearer.user_id)
        .bind(bearer.generation)
        .bind(bearer.session)
        .bind(transfer)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn cleanup(pool: &PgPool, limit: i32) -> i64 {
    sqlx::query_scalar("SELECT northstar_omemo_recovery_cleanup($1)")
        .bind(limit)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// `(state, generation)` of a transfer, or `None` once it is gone.
async fn transfer_state(pool: &PgPool, transfer: Uuid) -> Option<(String, i64)> {
    sqlx::query("SELECT state::TEXT,generation FROM omemo_recovery_transfers WHERE id=$1")
        .bind(transfer)
        .fetch_optional(pool)
        .await
        .unwrap()
        .map(|row| (row.get(0), row.get(1)))
}

async fn next_generation(pool: &PgPool, user_id: Uuid) -> Option<i64> {
    sqlx::query_scalar("SELECT next_generation FROM omemo_recovery_counters WHERE user_id=$1")
        .bind(user_id)
        .fetch_optional(pool)
        .await
        .unwrap()
}

async fn audit_count(pool: &PgPool, transfer: Uuid, action: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE target=$1 AND action=$2")
        .bind(transfer.to_string())
        .bind(action)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Remove the accounts, and with them their sessions, tokens and recovery
/// rows; their audit rows stay, detached from the deleted accounts.
async fn forget(pool: &PgPool, ids: &[Uuid]) {
    sqlx::query("DELETE FROM users WHERE id=ANY($1)")
        .bind(ids)
        .execute(pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn recovery_mutations_require_a_live_session_at_the_expected_generation() {
    let pool = recovery_pool().await;
    let (user_id, live) = account(&pool, "recovery-auth").await;
    let (other_id, other_session) = account(&pool, "recovery-auth-other").await;
    let expired = session(&pool, user_id, "-1 second").await;
    let current = generation(&pool, user_id).await;
    let transfer = Uuid::new_v4();
    let poll = digest();
    let forged = new_bearer();
    // The stored digest written as 64 hex characters: well formed, and
    // readable by runtime without the bearer.
    let live_digest = northstar_auth_core::token_hash(&live)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();

    // A stale generation, an unknown, foreign or expired session, the
    // session's digest in place of its bearer, a malformed bearer and a
    // disabled account write nothing, not even the account's counter.
    let refused = [
        Bearer {
            user_id,
            generation: current + 1,
            session: &live,
        },
        Bearer {
            user_id,
            generation: current,
            session: &forged,
        },
        Bearer {
            user_id,
            generation: current,
            session: &live_digest,
        },
        Bearer {
            user_id,
            generation: current,
            session: &other_session,
        },
        Bearer {
            user_id,
            generation: current,
            session: &expired,
        },
        Bearer {
            user_id,
            generation: -1,
            session: &live,
        },
        Bearer {
            user_id,
            generation: current,
            session: &live[..31],
        },
        Bearer {
            user_id,
            generation: current,
            session: &live[..63],
        },
    ];
    for bearer in &refused {
        assert_eq!(prepare(&pool, bearer, transfer, 1, &poll).await, None);
        assert_eq!(seal(&pool, bearer, transfer, &digest()).await, None);
        assert_eq!(revoke(&pool, bearer, transfer).await, None);
        assert_eq!(
            consume(&pool, bearer, transfer, &digest(), &digest()).await,
            None
        );
    }
    let bearer = bearer_of(&pool, user_id, &live).await;
    assert_eq!(prepare(&pool, &bearer, transfer, 0, &poll).await, None);
    assert_eq!(
        prepare(&pool, &bearer, transfer, 2_147_483_648, &poll).await,
        None
    );
    assert_eq!(
        prepare(&pool, &bearer, transfer, 1, &poll[..31]).await,
        None
    );
    assert_eq!(next_generation(&pool, user_id).await, None);
    assert_eq!(transfer_state(&pool, transfer).await, None);

    sqlx::query("UPDATE users SET is_disabled=TRUE WHERE id=$1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(prepare(&pool, &bearer, transfer, 1, &poll).await, None);
    sqlx::query("UPDATE users SET is_disabled=FALSE WHERE id=$1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    // The live session at the current generation prepares; the refused
    // bearers still cannot seal, consume or revoke what it prepared.
    assert_eq!(
        prepare(&pool, &bearer, transfer, 1, &poll).await.as_deref(),
        Some("prepared")
    );
    for refused in &refused {
        assert_eq!(seal(&pool, refused, transfer, &digest()).await, None);
        assert_eq!(revoke(&pool, refused, transfer).await, None);
    }
    let foreign = bearer_of(&pool, other_id, &other_session).await;
    assert_eq!(
        seal(&pool, &foreign, transfer, &digest()).await.as_deref(),
        Some("missing")
    );
    assert_eq!(
        revoke(&pool, &foreign, transfer).await.as_deref(),
        Some("missing")
    );
    assert_eq!(
        transfer_state(&pool, transfer).await,
        Some(("preparing".to_owned(), 1))
    );
    forget(&pool, &[user_id, other_id]).await;
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn preparation_allocates_each_transfer_once_and_keeps_one_active_transfer() {
    let pool = recovery_pool().await;
    let (user_id, live) = account(&pool, "recovery-prepare").await;
    let (other_id, other_session) = account(&pool, "recovery-prepare-other").await;
    let bearer = bearer_of(&pool, user_id, &live).await;
    let first = Uuid::new_v4();
    let poll = digest();

    assert_eq!(
        prepare(&pool, &bearer, first, 7, &poll).await.as_deref(),
        Some("prepared")
    );
    assert_eq!(next_generation(&pool, user_id).await, Some(2));
    assert_eq!(
        audit_count(&pool, first, "user.omemo_recovery.prepare").await,
        1
    );
    // One issue time bounds both lifetimes: seven days for the transfer and
    // one more day for its poll capability.
    let lifetimes: (bool, bool) = sqlx::query_as(
        "SELECT transfer.expires_at-transfer.created_at=INTERVAL '7 days',
                capability.expires_at-transfer.expires_at=INTERVAL '1 day'
           FROM omemo_recovery_transfers transfer
           JOIN omemo_recovery_poll_capabilities capability ON capability.transfer_id=transfer.id
          WHERE transfer.id=$1",
    )
    .bind(first)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(lifetimes, (true, true));

    // Only the exact retry replays; it allocates and audits nothing.
    assert_eq!(
        prepare(&pool, &bearer, first, 7, &poll).await.as_deref(),
        Some("replay")
    );
    assert_eq!(
        prepare(&pool, &bearer, first, 7, &digest())
            .await
            .as_deref(),
        Some("conflict")
    );
    assert_eq!(
        prepare(&pool, &bearer, first, 8, &poll).await.as_deref(),
        Some("conflict")
    );
    let foreign = bearer_of(&pool, other_id, &other_session).await;
    assert_eq!(
        prepare(&pool, &foreign, first, 7, &poll).await.as_deref(),
        Some("conflict")
    );
    assert_eq!(next_generation(&pool, user_id).await, Some(2));
    assert_eq!(
        audit_count(&pool, first, "user.omemo_recovery.prepare").await,
        1
    );

    // One account holds one active transfer.
    let second = Uuid::new_v4();
    assert_eq!(
        prepare(&pool, &bearer, second, 7, &digest())
            .await
            .as_deref(),
        Some("conflict")
    );
    assert_eq!(transfer_state(&pool, second).await, None);
    assert_eq!(
        revoke(&pool, &bearer, first).await.as_deref(),
        Some("revoked")
    );
    assert_eq!(
        revoke(&pool, &bearer, first).await.as_deref(),
        Some("replay")
    );
    assert_eq!(
        audit_count(&pool, first, "user.omemo_recovery.revoke").await,
        1
    );
    assert_eq!(
        prepare(&pool, &bearer, second, 7, &digest())
            .await
            .as_deref(),
        Some("prepared")
    );
    assert_eq!(
        transfer_state(&pool, second).await,
        Some(("preparing".to_owned(), 2))
    );

    // A seal binds one package digest once.
    let package = digest();
    assert_eq!(
        seal(&pool, &bearer, second, &package).await.as_deref(),
        Some("sealed")
    );
    assert_eq!(
        seal(&pool, &bearer, second, &package).await.as_deref(),
        Some("replay")
    );
    assert_eq!(
        seal(&pool, &bearer, second, &digest()).await.as_deref(),
        Some("conflict")
    );
    assert_eq!(seal(&pool, &bearer, second, &package[..31]).await, None);
    assert_eq!(
        audit_count(&pool, second, "user.omemo_recovery.seal").await,
        1
    );
    assert_eq!(
        revoke(&pool, &bearer, second).await.as_deref(),
        Some("revoked")
    );
    assert_eq!(
        seal(&pool, &bearer, second, &package).await.as_deref(),
        Some("conflict")
    );

    // Terminal history is compacted to the newest 63 rows before each new
    // transfer, so it never exceeds 64 rows.
    let mut last = 0;
    for _ in 0..66 {
        let transfer = Uuid::new_v4();
        assert_eq!(
            prepare(&pool, &bearer, transfer, 7, &digest())
                .await
                .as_deref(),
            Some("prepared")
        );
        last = transfer_state(&pool, transfer).await.unwrap().1;
        assert_eq!(
            revoke(&pool, &bearer, transfer).await.as_deref(),
            Some("revoked")
        );
    }
    let (kept, oldest): (i64, i64) = sqlx::query_as(
        "SELECT count(*),min(generation) FROM omemo_recovery_transfers WHERE user_id=$1",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((kept, oldest), (64, last - 63));
    assert_eq!(next_generation(&pool, user_id).await, Some(last + 1));
    forget(&pool, &[user_id, other_id]).await;
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_consume_is_the_one_authorization_boundary_and_replays_without_teardown() {
    let pool = recovery_pool().await;
    let (user_id, live) = account(&pool, "recovery-consume").await;
    let spare = session(&pool, user_id, "1 hour").await;
    sqlx::query(
        "INSERT INTO fast_tokens
         (id,user_id,device_id,mechanism,channel_binding,slot,derivation_nonce,token_hash,
          expires_at,auth_generation,strong_auth_at,chain_expires_at)
         SELECT $1,$2,$3,'HT-SHA-256-NONE','none','current',$4,$5,
                NOW()+INTERVAL '1 day',account.auth_generation,NOW(),NOW()+INTERVAL '1 day'
           FROM users account WHERE account.id=$2",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(Uuid::new_v4())
    .bind(digest())
    .bind(digest())
    .execute(&pool)
    .await
    .unwrap();
    let bearer = bearer_of(&pool, user_id, &live).await;
    let before = bearer.generation;
    let transfer = Uuid::new_v4();
    let package = digest();
    let commitment = digest();

    // Nothing to consume yet, then nothing sealed.
    assert_eq!(
        consume(&pool, &bearer, transfer, &commitment, &package)
            .await
            .as_deref(),
        Some("missing")
    );
    assert_eq!(
        prepare(&pool, &bearer, transfer, 3, &digest())
            .await
            .as_deref(),
        Some("prepared")
    );
    assert_eq!(
        consume(&pool, &bearer, transfer, &commitment, &package)
            .await
            .as_deref(),
        Some("conflict")
    );
    assert_eq!(
        seal(&pool, &bearer, transfer, &package).await.as_deref(),
        Some("sealed")
    );
    assert_eq!(
        consume(&pool, &bearer, transfer, &commitment, &digest())
            .await
            .as_deref(),
        Some("conflict")
    );
    assert_eq!(
        consume(&pool, &bearer, transfer, &commitment[..31], &package).await,
        None
    );
    assert_eq!(
        consume(&pool, &bearer, Uuid::new_v4(), &commitment, &package)
            .await
            .as_deref(),
        Some("missing")
    );
    assert_eq!(generation(&pool, user_id).await, before);

    // The consume advances the generation, revokes every session and FAST
    // token and raises the fence, all in one statement.
    assert_eq!(
        consume(&pool, &bearer, transfer, &commitment, &package)
            .await
            .as_deref(),
        Some("consumed")
    );
    let after = generation(&pool, user_id).await;
    assert_eq!(after, before + 1);
    let (sessions, live_tokens): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM api_sessions WHERE user_id=$1),
                (SELECT count(*) FROM fast_tokens WHERE user_id=$1 AND revoked_at IS NULL)",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((sessions, live_tokens), (0, 0));
    let fence = sqlx::query(
        "SELECT latest_consumed_generation,latest_consumed_transfer_id,
                latest_consumer_commitment,latest_consumed_auth_generation
           FROM omemo_recovery_counters WHERE user_id=$1",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(fence.get::<i64, _>(0), 1);
    assert_eq!(fence.get::<Option<Uuid>, _>(1), Some(transfer));
    assert_eq!(fence.get::<Option<Vec<u8>>, _>(2), Some(commitment.clone()));
    assert_eq!(fence.get::<i64, _>(3), after);
    let poll_left: f64 = sqlx::query_scalar(
        "SELECT EXTRACT(EPOCH FROM expires_at-clock_timestamp())::float8
           FROM omemo_recovery_poll_capabilities WHERE transfer_id=$1",
    )
    .bind(transfer)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(poll_left > 0.0 && poll_left <= 86_400.0);
    let details: serde_json::Value = sqlx::query_scalar(
        "SELECT details FROM audit_log WHERE target=$1 AND action='user.omemo_recovery.consume'",
    )
    .bind(transfer.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        details,
        serde_json::json!({"generation": 1, "consumed_auth_generation": after})
    );

    // The sessions of the old generation are gone; a fresh session replays
    // the exact consume without tearing anything down again.
    let stale = Bearer {
        user_id,
        generation: before,
        session: &spare,
    };
    assert_eq!(
        consume(&pool, &stale, transfer, &commitment, &package).await,
        None
    );
    let fresh = session(&pool, user_id, "1 hour").await;
    let bearer = bearer_of(&pool, user_id, &fresh).await;
    assert_eq!(
        consume(&pool, &bearer, transfer, &commitment, &package)
            .await
            .as_deref(),
        Some("replay")
    );
    assert_eq!(generation(&pool, user_id).await, after);
    assert_eq!(
        audit_count(&pool, transfer, "user.omemo_recovery.consume").await,
        1
    );
    assert_eq!(
        consume(&pool, &bearer, transfer, &digest(), &package)
            .await
            .as_deref(),
        Some("conflict")
    );
    assert_eq!(
        revoke(&pool, &bearer, transfer).await.as_deref(),
        Some("conflict")
    );
    assert_eq!(
        seal(&pool, &bearer, transfer, &package).await.as_deref(),
        Some("conflict")
    );
    assert_eq!(
        transfer_state(&pool, transfer).await,
        Some(("consumed".to_owned(), 1))
    );
    forget(&pool, &[user_id]).await;
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn cleanup_spends_one_bounded_budget_and_skips_held_rows() {
    let pool = recovery_pool().await;
    let (user_id, _) = account(&pool, "recovery-cleanup").await;
    assert_eq!(cleanup(&pool, 0).await, 0);
    assert_eq!(cleanup(&pool, 10_001).await, 0);

    // Written as the schema owner: an expired active transfer with an
    // expired poll capability, a terminal transfer past the 30-day history
    // window and a recent one.
    let expired = Uuid::new_v4();
    let old = Uuid::new_v4();
    let recent = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO omemo_recovery_transfers(
             id,user_id,generation,source_device_id,state,created_at,expires_at,revoked_at)
         VALUES
             ($1,$4,1,1,'revoked',clock_timestamp()-INTERVAL '40 days',
              clock_timestamp()-INTERVAL '39 days',clock_timestamp()-INTERVAL '35 days'),
             ($2,$4,2,1,'revoked',clock_timestamp()-INTERVAL '2 days',
              clock_timestamp()-INTERVAL '1 day',clock_timestamp()-INTERVAL '1 day'),
             ($3,$4,3,1,'preparing',clock_timestamp()-INTERVAL '2 days',
              clock_timestamp()-INTERVAL '1 second',NULL)",
    )
    .bind(old)
    .bind(recent)
    .bind(expired)
    .bind(user_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO omemo_recovery_poll_capabilities(
             transfer_id,user_id,secret_hash,created_at,expires_at)
         VALUES($1,$2,$3,clock_timestamp()-INTERVAL '2 days',
                clock_timestamp()-INTERVAL '1 second')",
    )
    .bind(expired)
    .bind(user_id)
    .bind(digest())
    .execute(&pool)
    .await
    .unwrap();

    // Three phases share one budget: a batch of one changes one row.
    assert_eq!(cleanup(&pool, 1).await, 1);

    // A row a live request holds is skipped, not waited for.
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM omemo_recovery_transfers WHERE id=$1 FOR UPDATE")
        .bind(old)
        .execute(&mut *holder)
        .await
        .unwrap();
    // Other tests may leave expired rows in a shared database; drain them.
    for _ in 0..64 {
        if cleanup(&pool, 10_000).await == 0 {
            break;
        }
    }
    let capability_left: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM omemo_recovery_poll_capabilities WHERE transfer_id=$1)",
    )
    .bind(expired)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!capability_left);
    assert_eq!(
        transfer_state(&pool, expired).await,
        Some(("revoked".to_owned(), 3))
    );
    assert_eq!(
        transfer_state(&pool, recent).await,
        Some(("revoked".to_owned(), 2))
    );
    assert_eq!(
        transfer_state(&pool, old).await,
        Some(("revoked".to_owned(), 1))
    );
    holder.rollback().await.unwrap();
    assert!(cleanup(&pool, 10_000).await >= 1);
    assert_eq!(transfer_state(&pool, old).await, None);
    assert_eq!(
        transfer_state(&pool, recent).await,
        Some(("revoked".to_owned(), 2))
    );
    forget(&pool, &[user_id]).await;
}
