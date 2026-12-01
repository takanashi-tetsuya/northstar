//! FAST effects when the SASL2 success reply never reaches the client
//! (C8-08).
//!
//! A proof consumes its counter in its own transaction; promotion,
//! invalidation and replacement issuance commit with the credential phase.
//! A reply lost after either commit rolls nothing back. Each test cuts one
//! exchange at a commit point and then retries as the client would, holding
//! only the token it last received.

use super::*;

const MASTER: [u8; 32] = [0x53; 32];
const MECHANISM: &str = "HT-SHA-256-NONE";

async fn issue(pool: &PgPool, user_id: Uuid, device_id: Uuid) -> IssuedFastToken {
    issue_fast_token(
        pool, &MASTER, user_id, device_id, MECHANISM, 0, 30, 90, None,
    )
    .await
    .unwrap()
}

/// Present `token` with `counter` in one proof transaction.
async fn prove(
    pool: &PgPool,
    user_id: Uuid,
    device_id: Uuid,
    token: &str,
    counter: i64,
    invalidate: bool,
) -> FastAuthentication {
    let proof = auth::fast_proof(token, false, &[]);
    let request = FastAuthenticationRequest {
        user_id,
        device_id,
        mechanism: MECHANISM,
        counter: Some(counter),
        initiator_proof: &proof,
        channel_binding: &[],
        invalidate,
        rotate_within_days: 7,
    };
    authenticate_fast_token(pool, &MASTER, request)
        .await
        .unwrap()
}

fn accepted(outcome: FastAuthentication) -> AuthenticatedFastToken {
    match outcome {
        FastAuthentication::Success(token) => token,
        other => panic!("expected FAST success, got {other:?}"),
    }
}

/// Commit the credential phase of an accepted proof. The reply that would
/// carry its outcome is then lost.
async fn commit(pool: &PgPool, user_id: Uuid, plan: FastCommitPlan) -> Option<IssuedFastToken> {
    commit_fast_state_with_login_epoch(pool, &MASTER, user_id, 0, &plan, None)
        .await
        .unwrap()
        .expect("the credential phase committed")
        .0
}

fn replacement(device_id: Uuid, chain_of: &AuthenticatedFastToken) -> Option<FastTokenIssue> {
    Some(FastTokenIssue {
        device_id,
        mechanism: auth::FastMechanism::HtSha256None,
        ttl_days: 30,
        strong_reauth_max_days: 90,
        inherited_chain: Some((chain_of.strong_auth_at, chain_of.chain_expires_at)),
    })
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_reply_lost_after_the_proof_keeps_the_counter_and_every_slot() {
    let pool = fast_pool().await;
    let user_id = fast_account(&pool, "fast-lost").await;
    let device_id = Uuid::new_v4();
    let issued = issue(&pool, user_id, device_id).await;
    let first = accepted(prove(&pool, user_id, device_id, &issued.token, 1, false).await);
    // The exchange ends before its credential phase commits.

    // The consumed counter stays consumed; a retry needs a higher one.
    assert!(matches!(
        prove(&pool, user_id, device_id, &issued.token, 1, false).await,
        FastAuthentication::Replayed
    ));
    let retry = accepted(prove(&pool, user_id, device_id, &issued.token, 2, false).await);
    assert_eq!(retry.verified, first.verified);
    assert_eq!(retry.verified.slot, auth::FastTokenSlot::New);
    assert_eq!(
        fast_slots(&pool, user_id, device_id).await,
        [(first.verified.id, "new".to_owned())]
    );
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_reply_lost_after_promotion_leaves_the_presented_token_current() {
    let pool = fast_pool().await;
    let user_id = fast_account(&pool, "fast-lost").await;
    let device_id = Uuid::new_v4();
    let old = issue(&pool, user_id, device_id).await;
    let old_proof = accepted(prove(&pool, user_id, device_id, &old.token, 1, false).await);
    let plan = FastCommitPlan {
        token: Some(old_proof.verified),
        ..FastCommitPlan::default()
    };
    assert!(commit(&pool, user_id, plan).await.is_none());
    // The client received a pending replacement and presents it.
    let new = issue(&pool, user_id, device_id).await;
    let presented = accepted(prove(&pool, user_id, device_id, &new.token, 1, false).await);
    assert_eq!(presented.verified.slot, auth::FastTokenSlot::New);
    let plan = FastCommitPlan {
        token: Some(presented.verified),
        ..FastCommitPlan::default()
    };
    assert!(commit(&pool, user_id, plan).await.is_none());

    // The client holds the token it presented, which is now current.
    assert_eq!(
        fast_slots(&pool, user_id, device_id).await,
        [(presented.verified.id, "current".to_owned())]
    );
    let retry = accepted(prove(&pool, user_id, device_id, &new.token, 2, false).await);
    assert_eq!(
        retry.verified,
        VerifiedFastToken {
            slot: auth::FastTokenSlot::Current,
            ..presented.verified
        }
    );
    // The token it replaced does not come back.
    assert!(matches!(
        prove(&pool, user_id, device_id, &old.token, 2, false).await,
        FastAuthentication::Invalid
    ));
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_reply_lost_after_invalidation_keeps_the_token_revoked() {
    let pool = fast_pool().await;
    let user_id = fast_account(&pool, "fast-lost").await;
    let device_id = Uuid::new_v4();
    let issued = issue(&pool, user_id, device_id).await;
    let presented = accepted(prove(&pool, user_id, device_id, &issued.token, 1, true).await);
    let plan = FastCommitPlan {
        token: Some(presented.verified),
        invalidate: true,
        issue: None,
    };
    assert!(commit(&pool, user_id, plan).await.is_none());

    // The client never learned of the revocation. Its retry is told to fall
    // back to the password, which it must then use.
    assert!(matches!(
        prove(&pool, user_id, device_id, &issued.token, 2, false).await,
        FastAuthentication::CredentialsExpired
    ));
    assert!(fast_slots(&pool, user_id, device_id).await.is_empty());
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_lost_replacement_waits_in_the_pending_slot_until_the_next_issue() {
    let pool = fast_pool().await;
    let user_id = fast_account(&pool, "fast-lost").await;
    let device_id = Uuid::new_v4();
    let current = issue(&pool, user_id, device_id).await;
    let promoted = accepted(prove(&pool, user_id, device_id, &current.token, 1, false).await);
    let plan = FastCommitPlan {
        token: Some(promoted.verified),
        ..FastCommitPlan::default()
    };
    assert!(commit(&pool, user_id, plan).await.is_none());

    let rotating = accepted(prove(&pool, user_id, device_id, &current.token, 2, false).await);
    let plan = FastCommitPlan {
        token: Some(rotating.verified),
        invalidate: false,
        issue: replacement(device_id, &rotating),
    };
    let lost = commit(&pool, user_id, plan)
        .await
        .expect("the credential phase issued a replacement");

    // The reply carrying `lost` never arrived. The current token still
    // authenticates and its finalization does not promote the replacement.
    let slots = fast_slots(&pool, user_id, device_id).await;
    assert_eq!(slots.len(), 2);
    assert_eq!(slots[0], (promoted.verified.id, "current".to_owned()));
    assert_eq!(slots[1].1, "new");
    let unreceived = slots[1].0;
    let retry = accepted(prove(&pool, user_id, device_id, &current.token, 3, false).await);
    assert_eq!(retry.verified, rotating.verified);
    assert_eq!(retry.verified.slot, auth::FastTokenSlot::Current);

    // The next issue overwrites the single pending slot.
    let plan = FastCommitPlan {
        token: Some(retry.verified),
        invalidate: false,
        issue: replacement(device_id, &retry),
    };
    let delivered = commit(&pool, user_id, plan)
        .await
        .expect("the credential phase issued a replacement");
    let slots = fast_slots(&pool, user_id, device_id).await;
    assert_eq!(slots.len(), 2);
    assert_eq!(slots[0], (promoted.verified.id, "current".to_owned()));
    assert_eq!(slots[1].1, "new");
    assert_ne!(slots[1].0, unreceived);
    assert!(matches!(
        prove(&pool, user_id, device_id, &lost.token, 1, false).await,
        FastAuthentication::Invalid
    ));
    let first_use = accepted(prove(&pool, user_id, device_id, &delivered.token, 1, false).await);
    assert_eq!(first_use.verified.id, slots[1].0);
    assert_eq!(first_use.verified.slot, auth::FastTokenSlot::New);
}
