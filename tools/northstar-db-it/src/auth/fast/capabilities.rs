//! The migration 0173 FAST capabilities hold their invariants against any
//! caller, not only the Rust adapter: runtime has no other way to write
//! `fast_tokens`, so each test calls the routines directly with the
//! arguments a compromised runtime could choose.

use super::*;
use northstar_time::{DateTime, Duration, Utc};

const MASTER: [u8; 32] = [0x54; 32];
const MECHANISM: &str = "HT-SHA-256-NONE";

/// Issue a pending token and verify it with counter 1 in its own proof
/// transaction.
async fn verified(pool: &PgPool, user_id: Uuid, device_id: Uuid) -> AuthenticatedFastToken {
    let issued = issue_fast_token(
        pool, &MASTER, user_id, device_id, MECHANISM, 0, 30, 90, None,
    )
    .await
    .unwrap();
    let proof = auth::fast_proof(&issued.token, false, &[]);
    let request = FastAuthenticationRequest {
        user_id,
        device_id,
        mechanism: MECHANISM,
        counter: Some(1),
        initiator_proof: &proof,
        channel_binding: &[],
        invalidate: false,
        rotate_within_days: 7,
    };
    match authenticate_fast_token(pool, &MASTER, request)
        .await
        .unwrap()
    {
        FastAuthentication::Success(token) => token,
        other => panic!("expected FAST success, got {other:?}"),
    }
}

async fn advance(
    pool: &PgPool,
    id: Uuid,
    user_id: Uuid,
    device_id: Uuid,
    generation: i64,
    counter: Option<i64>,
) -> bool {
    sqlx::query_scalar("SELECT northstar_fast_advance($1,$2,$3,$4,$5)")
        .bind(id)
        .bind(user_id)
        .bind(device_id)
        .bind(generation)
        .bind(counter)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn finalize(
    pool: &PgPool,
    id: Uuid,
    user_id: Uuid,
    device_id: Uuid,
    generation: i64,
    invalidate: bool,
) -> bool {
    sqlx::query_scalar("SELECT northstar_fast_finalize($1,$2,$3,$4,$5)")
        .bind(id)
        .bind(user_id)
        .bind(device_id)
        .bind(generation)
        .bind(invalidate)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn last_counter(pool: &PgPool, id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT last_counter FROM fast_tokens WHERE id=$1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Call the issue capability with explicit lifetimes and chain.
#[allow(clippy::too_many_arguments)]
async fn raw_issue(
    pool: &PgPool,
    user_id: Uuid,
    device_id: Uuid,
    generation: i64,
    ttl_days: i32,
    strong_reauth_max_days: i32,
    chain: Option<(DateTime<Utc>, DateTime<Utc>)>,
) -> Option<DateTime<Utc>> {
    // Migration 0239: the test login also holds the auth partition and issues
    // the grant the capability consumes.
    sqlx::query_scalar(
        "SELECT northstar_fast_issue($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,
                northstar_auth_grant_issue('fast_token',$2,$7,$6))",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(device_id)
    .bind(MECHANISM)
    .bind([0x11_u8; 32].as_slice())
    .bind([0x22_u8; 32].as_slice())
    .bind(generation)
    .bind(ttl_days)
    .bind(strong_reauth_max_days)
    .bind(chain.map(|(strong_auth_at, _)| strong_auth_at))
    .bind(chain.map(|(_, chain_expires_at)| chain_expires_at))
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn fast_capabilities_refuse_forged_stale_and_replayed_writes() {
    let pool = fast_pool().await;
    let user_id = fast_account(&pool, "fast-cap").await;
    let other_user = fast_account(&pool, "fast-cap").await;
    let device_id = Uuid::new_v4();
    let other_device = Uuid::new_v4();
    let token = verified(&pool, user_id, device_id).await;
    let id = token.verified.id;
    assert_eq!(last_counter(&pool, id).await, 1);

    // A token is addressed by its full identity at the current generation.
    for (user, device, generation) in [
        (other_user, device_id, 0),
        (user_id, other_device, 0),
        (user_id, device_id, 1),
    ] {
        assert!(!advance(&pool, id, user, device, generation, Some(9)).await);
        assert!(!finalize(&pool, id, user, device, generation, true).await);
    }
    assert_eq!(last_counter(&pool, id).await, 1);
    assert_eq!(
        fast_slots(&pool, user_id, device_id).await,
        [(id, "new".to_owned())]
    );

    // The counter only advances: a reused or negative counter is refused, a
    // larger one and an implicit increment are accepted.
    assert!(!advance(&pool, id, user_id, device_id, 0, Some(1)).await);
    assert!(!advance(&pool, id, user_id, device_id, 0, Some(-1)).await);
    assert!(advance(&pool, id, user_id, device_id, 0, Some(5)).await);
    assert!(advance(&pool, id, user_id, device_id, 0, None).await);
    assert_eq!(last_counter(&pool, id).await, 6);

    // A disabled account accepts no write at its old generation.
    sqlx::query("UPDATE users SET is_disabled=TRUE WHERE id=$1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(!advance(&pool, id, user_id, device_id, 0, Some(7)).await);
    assert!(!finalize(&pool, id, user_id, device_id, 0, false).await);
    assert_eq!(
        raw_issue(&pool, user_id, device_id, 0, 30, 90, None).await,
        None
    );
    sqlx::query("UPDATE users SET is_disabled=FALSE WHERE id=$1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    // An expired token accepts neither a proof nor a finalization.
    sqlx::query("UPDATE fast_tokens SET expires_at=strong_auth_at WHERE id=$1")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(!advance(&pool, id, user_id, device_id, 0, Some(8)).await);
    assert!(!finalize(&pool, id, user_id, device_id, 0, false).await);
    assert_eq!(last_counter(&pool, id).await, 6);
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_revoked_fast_token_never_returns() {
    let pool = fast_pool().await;
    let user_id = fast_account(&pool, "fast-cap").await;
    let device_id = Uuid::new_v4();
    let token = verified(&pool, user_id, device_id).await;
    let id = token.verified.id;

    // One finalization promotes and revokes; a second one finds nothing.
    assert!(finalize(&pool, id, user_id, device_id, 0, true).await);
    assert!(!finalize(&pool, id, user_id, device_id, 0, false).await);
    assert!(!advance(&pool, id, user_id, device_id, 0, Some(2)).await);
    let candidates: i64 =
        sqlx::query_scalar("SELECT count(*) FROM northstar_fast_candidates($1,$2,$3,0,7)")
            .bind(user_id)
            .bind(device_id)
            .bind(MECHANISM)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(candidates, 0);

    // Issuing again fills the pending slot with a fresh identity; the revoked
    // row keeps its revocation.
    let reissued = raw_issue(&pool, user_id, device_id, 0, 30, 90, None).await;
    assert!(reissued.is_some());
    let (slot, revoked): (String, bool) =
        sqlx::query_as("SELECT slot,revoked_at IS NOT NULL FROM fast_tokens WHERE id=$1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((slot.as_str(), revoked), ("current", true));

    // Account-wide revocation ends every live token and is idempotent.
    let revoked: i64 = sqlx::query_scalar("SELECT northstar_fast_revoke_account($1)")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(revoked, 1);
    let revoked: i64 = sqlx::query_scalar("SELECT northstar_fast_revoke_account($1)")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(revoked, 0);
    assert!(fast_slots(&pool, user_id, device_id).await.is_empty());
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn fast_issue_bounds_lifetimes_and_copies_only_an_existing_chain() {
    let pool = fast_pool().await;
    let user_id = fast_account(&pool, "fast-cap").await;
    let device_id = Uuid::new_v4();
    let other_device = Uuid::new_v4();
    let token = verified(&pool, user_id, device_id).await;
    let chain = (token.strong_auth_at, token.chain_expires_at);

    // Lifetimes stay within the configuration bounds.
    for (ttl_days, strong_reauth_max_days) in [(0, 90), (3651, 90), (30, 0), (30, 3651)] {
        assert_eq!(
            raw_issue(
                &pool,
                user_id,
                device_id,
                0,
                ttl_days,
                strong_reauth_max_days,
                None
            )
            .await,
            None,
            "ttl={ttl_days} strong={strong_reauth_max_days}"
        );
    }
    // A forged chain, or a real chain of another device, is refused, through
    // the capability and through the adapter.
    let now = Utc::now();
    let forged = (now - Duration::days(1), now + Duration::days(3650));
    for (device, chain) in [(device_id, forged), (other_device, chain)] {
        assert_eq!(
            raw_issue(&pool, user_id, device, 0, 30, 90, Some(chain)).await,
            None
        );
        assert!(issue_fast_token(
            &pool,
            &MASTER,
            user_id,
            device,
            MECHANISM,
            0,
            30,
            90,
            Some(chain)
        )
        .await
        .is_err());
    }
    // Only one chain endpoint is never accepted.
    let half: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT northstar_fast_issue($1,$2,$3,$4,$5,$6,0,30,90,$7,NULL,
                    northstar_auth_grant_issue('fast_token',$2,0,$6))",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(device_id)
    .bind(MECHANISM)
    .bind([0x11_u8; 32].as_slice())
    .bind([0x22_u8; 32].as_slice())
    .bind(chain.0)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(half, None);

    // The device's own chain is inherited unchanged and caps the lifetime.
    let issued = raw_issue(&pool, user_id, device_id, 0, 3650, 3650, Some(chain))
        .await
        .expect("the device's own chain must be inheritable");
    assert_eq!(issued, chain.1);
    let inherited: (DateTime<Utc>, DateTime<Utc>) = sqlx::query_as(
        "SELECT strong_auth_at,chain_expires_at FROM fast_tokens
          WHERE user_id=$1 AND device_id=$2 AND slot='new'",
    )
    .bind(user_id)
    .bind(device_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(inherited, chain);

    // Cleanup batches are bounded.
    for limit in [0, 10_001] {
        let deleted: i64 = sqlx::query_scalar("SELECT northstar_fast_cleanup($1)")
            .bind(limit)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(deleted, 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn concurrent_fast_invalidations_have_one_winner() {
    let pool = fast_pool().await;
    let user_id = fast_account(&pool, "fast-cap").await;
    let device_id = Uuid::new_v4();
    let id = verified(&pool, user_id, device_id).await.verified.id;

    let mut first = pool.begin().await.unwrap();
    let first_won: bool = sqlx::query_scalar("SELECT northstar_fast_finalize($1,$2,$3,0,TRUE)")
        .bind(id)
        .bind(user_id)
        .bind(device_id)
        .fetch_one(&mut *first)
        .await
        .unwrap();
    assert!(first_won);
    let second = tokio::spawn({
        let pool = pool.clone();
        async move { finalize(&pool, id, user_id, device_id, 0, true).await }
    });
    // The second invalidation waits on the device gate until the first
    // commits, then finds the token revoked.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(!second.is_finished());
    first.commit().await.unwrap();
    assert!(!second.await.unwrap());
    let revocations: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM fast_tokens WHERE id=$1 AND revoked_at IS NOT NULL",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(revocations, 1);
}
