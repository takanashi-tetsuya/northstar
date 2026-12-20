use anyhow::{Context, Result};
use northstar_auth_core as auth;
pub use northstar_auth_core::credential::VerifiedFastToken;
use northstar_time::{DateTime, Utc};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;
use zeroize::Zeroizing;

pub struct IssuedFastToken {
    pub token: Zeroizing<String>,
    pub expires_at: DateTime<Utc>,
}

impl std::fmt::Debug for IssuedFastToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IssuedFastToken")
            .field("token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct FastTokenIssue {
    pub device_id: Uuid,
    pub mechanism: auth::FastMechanism,
    pub ttl_days: i64,
    pub strong_reauth_max_days: i64,
    pub inherited_chain: Option<(DateTime<Utc>, DateTime<Utc>)>,
}

#[derive(Clone, Debug, Default)]
pub struct FastCommitPlan {
    pub token: Option<VerifiedFastToken>,
    pub invalidate: bool,
    pub issue: Option<FastTokenIssue>,
}

#[derive(Debug)]
pub enum FastCommitOutcome {
    Committed(Option<IssuedFastToken>),
    CredentialsExpired,
}

pub struct AuthenticatedFastToken {
    pub token: Zeroizing<String>,
    pub should_rotate: bool,
    pub verified: VerifiedFastToken,
    pub auth_generation: i64,
    pub strong_auth_at: DateTime<Utc>,
    pub chain_expires_at: DateTime<Utc>,
}

impl std::fmt::Debug for AuthenticatedFastToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthenticatedFastToken")
            .field("token", &"[REDACTED]")
            .field("should_rotate", &self.should_rotate)
            .field("verified", &self.verified)
            .field("auth_generation", &self.auth_generation)
            .field("strong_auth_at", &self.strong_auth_at)
            .field("chain_expires_at", &self.chain_expires_at)
            .finish()
    }
}

#[derive(Debug)]
pub enum FastAuthentication {
    Success(AuthenticatedFastToken),
    CredentialsExpired,
    Invalid,
    Replayed,
    /// Candidate rows existed, but none could be reproduced with the active
    /// derivation key. This is an operator-key mismatch or durable corruption,
    /// never an ordinary bad credential.
    IntegrityFailure,
}

/// All client-controlled inputs needed for one atomic FAST proof attempt.
/// Grouping them avoids positional argument mistakes between the mechanism,
/// channel binding, proof, counter, and post-authentication rotation policy.
pub struct FastAuthenticationRequest<'a> {
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub mechanism: &'a str,
    pub counter: Option<i64>,
    pub initiator_proof: &'a [u8],
    pub channel_binding: &'a [u8],
    pub invalidate: bool,
    pub rotate_within_days: i64,
}

struct FastTokenRow {
    id: Uuid,
    user_id: Uuid,
    device_id: Uuid,
    mechanism: String,
    channel_binding: String,
    /// `None` when the stored value names no slot; such a row fails closed.
    slot: Option<auth::FastTokenSlot>,
    nonce: Vec<u8>,
    token_hash: Vec<u8>,
    should_rotate: bool,
    auth_generation: i64,
    strong_auth_at: DateTime<Utc>,
    chain_expires_at: DateTime<Utc>,
}

fn row_from_pg(row: &sqlx::postgres::PgRow) -> FastTokenRow {
    FastTokenRow {
        id: row.get("id"),
        user_id: row.get("user_id"),
        device_id: row.get("device_id"),
        mechanism: row.get("mechanism"),
        channel_binding: row.get("channel_binding"),
        slot: auth::FastTokenSlot::from_stored(row.get::<&str, _>("slot")),
        nonce: row.get("derivation_nonce"),
        token_hash: row.get("token_hash"),
        should_rotate: row.get("should_rotate"),
        auth_generation: row.get("auth_generation"),
        strong_auth_at: row.get("strong_auth_at"),
        chain_expires_at: row.get("chain_expires_at"),
    }
}

fn derived_token(master_key: &[u8], row: &FastTokenRow) -> Result<Zeroizing<String>> {
    Ok(Zeroizing::new(auth::derive_fast_token(
        master_key,
        row.id,
        row.user_id,
        row.device_id,
        &row.mechanism,
        &row.nonce,
    )?))
}

/// Installs a pending token while retaining the current token.  This is the
/// two-slot rotation rule from XEP-0484: the old credential is invalidated
/// only once the client proves possession of the replacement.
/// Spend the HMAC work of checking one candidate token when there is none:
/// the account is unknown or disabled, or it holds no live token for this
/// device and mechanism. Without it, a missing token answers measurably
/// sooner than a present one and the refusal leaks what exists.
pub fn spend_dummy_fast_verification(
    master_key: &[u8],
    device_id: Uuid,
    mechanism: &str,
    channel_binding: &[u8],
    initiator_proof: &[u8],
) {
    const DUMMY_NONCE: [u8; 32] = [0; 32];
    let mechanism = if auth::is_fast_mechanism(mechanism) {
        mechanism
    } else {
        auth::FastMechanism::HtSha256None.as_str()
    };
    let Ok(token) = auth::derive_fast_token(
        master_key,
        Uuid::nil(),
        Uuid::nil(),
        device_id,
        mechanism,
        &DUMMY_NONCE,
    ) else {
        return;
    };
    let token = Zeroizing::new(token);
    std::hint::black_box(auth::constant_time_bytes_eq(
        &auth::token_hash(&token),
        &[0; 32],
    ));
    std::hint::black_box(auth::verify_fast_proof(
        &token,
        false,
        channel_binding,
        initiator_proof,
    ));
}

#[allow(clippy::too_many_arguments)]
#[cfg(any(test, feature = "test-support"))]
pub async fn issue_fast_token(
    pool: &PgPool,
    master_key: &[u8],
    user_id: Uuid,
    device_id: Uuid,
    mechanism: &str,
    expected_auth_generation: i64,
    ttl_days: i64,
    strong_reauth_max_days: i64,
    inherited_chain: Option<(DateTime<Utc>, DateTime<Utc>)>,
) -> Result<IssuedFastToken> {
    let mut tx = pool.begin().await?;
    let issued = issue_fast_token_in_transaction(
        &mut tx,
        &auth::IssuanceEntropy::default(),
        &crate::issuance::AuthIssuer::same_connection(),
        master_key,
        user_id,
        device_id,
        mechanism,
        expected_auth_generation,
        ttl_days,
        strong_reauth_max_days,
        inherited_chain,
    )
    .await?;
    tx.commit().await?;
    Ok(issued)
}

/// Installs a pending token in the caller's transaction. Its row id and
/// derivation nonce are drawn from `entropy` (C8-17).
#[allow(clippy::too_many_arguments)]
pub async fn issue_fast_token_in_transaction(
    tx: &mut Transaction<'_, Postgres>,
    entropy: &auth::IssuanceEntropy,
    issuer: &crate::issuance::AuthIssuer,
    master_key: &[u8],
    user_id: Uuid,
    device_id: Uuid,
    mechanism: &str,
    expected_auth_generation: i64,
    ttl_days: i64,
    strong_reauth_max_days: i64,
    inherited_chain: Option<(DateTime<Utc>, DateTime<Utc>)>,
) -> Result<IssuedFastToken> {
    anyhow::ensure!(
        auth::fast_channel_binding_name(mechanism).is_some(),
        "unsupported FAST mechanism"
    );
    let auth::NewFastToken { id, nonce } = entropy.fast_token();
    let token = Zeroizing::new(auth::derive_fast_token(
        master_key,
        id,
        user_id,
        device_id,
        mechanism,
        nonce.as_slice(),
    )?);
    let token_hash = auth::token_hash(&token);
    // Migration 0239: the token is stored only with a grant the
    // authentication login issued for exactly this token's digest.
    let grant = issuer
        .grant_in_tx(
            tx,
            crate::issuance::GrantPurpose::FastToken,
            user_id,
            expected_auth_generation,
            &token_hash,
        )
        .await?
        .context("the authentication login refused the FAST token grant")?;
    let ttl_days =
        i32::try_from(ttl_days).context("FAST token lifetime does not fit PostgreSQL")?;
    let strong_reauth_max_days = i32::try_from(strong_reauth_max_days)
        .context("FAST strong-auth lifetime does not fit PostgreSQL")?;
    // The capability holds the enabled, current-generation account at SHARE
    // strength, then the device gate (C8-03), and accepts an inherited
    // strong-authentication chain only when a token of this device and
    // generation already carries it. NULL means the account changed or the
    // chain is no longer usable.
    let expires_at = sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
        "SELECT northstar_fast_issue($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
    )
    .bind(id)
    .bind(user_id)
    .bind(device_id)
    .bind(mechanism)
    .bind(nonce.as_slice())
    .bind(token_hash)
    .bind(expected_auth_generation)
    .bind(ttl_days)
    .bind(strong_reauth_max_days)
    .bind(inherited_chain.map(|(strong_auth_at, _)| strong_auth_at))
    .bind(inherited_chain.map(|(_, chain_expires_at)| chain_expires_at))
    .bind(grant)
    .fetch_one(&mut **tx)
    .await
    .context("could not persist pending FAST token")?
    .context("FAST account credentials changed or its strong-auth chain expired")?;
    Ok(IssuedFastToken { token, expires_at })
}

/// Run the candidate lookup that an enabled account's FAST attempt runs, for
/// an account that is unknown or disabled. The capability returns at once
/// for the nil account, so this takes no lock; it only gives the refusal the
/// same number of database round trips as a token check, so its latency does
/// not tell an unauthenticated client whether the account exists.
pub(crate) async fn spend_dummy_candidate_lookup(
    tx: &mut Transaction<'_, Postgres>,
    device_id: Uuid,
    mechanism: &str,
    rotate_within_days: i64,
) {
    let _ = select_candidates(tx, Uuid::nil(), device_id, mechanism, 0, rotate_within_days).await;
}

async fn select_candidates(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    device_id: Uuid,
    mechanism: &str,
    auth_generation: i64,
    rotate_within_days: i64,
) -> Result<Vec<FastTokenRow>> {
    let rotate_within_days = i32::try_from(rotate_within_days)
        .context("FAST rotation window does not fit PostgreSQL")?;
    anyhow::ensure!(
        (0..=3650).contains(&rotate_within_days),
        "FAST rotation window is outside 0..=3650 days"
    );
    // The capability re-checks the account generation, takes the device
    // gate (C8-03) and locks the candidate rows until commit.
    let rows = sqlx::query(
        "SELECT id,user_id,device_id,mechanism,channel_binding,slot,derivation_nonce,
                token_hash,auth_generation,strong_auth_at,chain_expires_at,should_rotate
           FROM northstar_fast_candidates($1,$2,$3,$4,$5)",
    )
    .bind(user_id)
    .bind(device_id)
    .bind(mechanism)
    .bind(auth_generation)
    .bind(rotate_within_days)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows.iter().map(row_from_pg).collect())
}

/// Atomically verifies an HT proof and advances the replay counter.  Reusing
/// a counter, including in two concurrent sessions, can succeed at most once
/// because candidate rows are locked until commit.
#[cfg(any(test, feature = "test-support"))]
pub async fn authenticate_fast_token(
    pool: &PgPool,
    master_key: &[u8],
    request: FastAuthenticationRequest<'_>,
) -> Result<FastAuthentication> {
    let user_id = request.user_id;
    let mut tx = pool.begin().await?;
    // Lock order is user row then token row, matching password/status changes.
    // It closes the boundary where a token could authenticate concurrently
    // with a committed credential rotation or account disablement.
    let account_generation = sqlx::query_scalar::<_, i64>(
        "SELECT auth_generation FROM users WHERE id=$1 AND NOT is_disabled FOR SHARE",
    )
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(account_generation) = account_generation else {
        tx.rollback().await?;
        return Ok(FastAuthentication::CredentialsExpired);
    };
    let result =
        authenticate_fast_token_in_transaction(&mut tx, master_key, request, account_generation)
            .await?;
    if matches!(&result, FastAuthentication::Success(_)) {
        tx.commit().await?;
    } else {
        tx.rollback().await?;
    }
    Ok(result)
}

/// Verify and consume one FAST proof inside a caller-owned transaction.
///
/// The caller must first lock the matching enabled `users` row and pass the
/// generation read from that same row.  This lets AuthenticationService return
/// a sanitized account DTO from exactly the transaction which consumes the
/// one-time proof counter, rather than performing a racy username lookup before
/// or after token verification.
pub async fn authenticate_fast_token_in_transaction(
    tx: &mut Transaction<'_, Postgres>,
    master_key: &[u8],
    request: FastAuthenticationRequest<'_>,
    account_generation: i64,
) -> Result<FastAuthentication> {
    let FastAuthenticationRequest {
        user_id,
        device_id,
        mechanism,
        counter,
        initiator_proof,
        channel_binding,
        invalidate,
        rotate_within_days,
    } = request;
    if counter.is_some_and(|counter| counter < 0) || !auth::is_fast_mechanism(mechanism) {
        return Ok(FastAuthentication::Invalid);
    }
    let candidates = select_candidates(
        tx,
        user_id,
        device_id,
        mechanism,
        account_generation,
        rotate_within_days,
    )
    .await?;
    if candidates.is_empty() {
        spend_dummy_fast_verification(
            master_key,
            device_id,
            mechanism,
            channel_binding,
            initiator_proof,
        );
        return Ok(FastAuthentication::CredentialsExpired);
    }
    let mut selected = None;
    let mut derivation_integrity_failure = false;
    for row in candidates {
        let Some(slot) = row.slot else {
            derivation_integrity_failure = true;
            continue;
        };
        if auth::fast_channel_binding_name(&row.mechanism) != Some(row.channel_binding.as_str()) {
            derivation_integrity_failure = true;
            continue;
        }
        let token = derived_token(master_key, &row)?;
        // The stored digest detects an operator key mismatch or database
        // corruption before the HMAC credential is evaluated.
        if !auth::constant_time_bytes_eq(&auth::token_hash(&token), &row.token_hash) {
            derivation_integrity_failure = true;
            continue;
        }
        if selected.is_none()
            && auth::verify_fast_proof(&token, false, channel_binding, initiator_proof)
        {
            selected = Some((row, token, slot));
        }
    }
    // Fail closed if any active candidate row cannot be reproduced. In a
    // two-slot rotation, accepting the other slot would hide corruption or an
    // operator-key mismatch and could advance/invalidate credential state.
    if derivation_integrity_failure {
        return Ok(FastAuthentication::IntegrityFailure);
    }
    let Some((row, token, slot)) = selected else {
        return Ok(FastAuthentication::Invalid);
    };

    // The counter only advances, and only on a live token of this account,
    // device and generation.
    let advanced = sqlx::query_scalar::<_, bool>("SELECT northstar_fast_advance($1,$2,$3,$4,$5)")
        .bind(row.id)
        .bind(user_id)
        .bind(device_id)
        .bind(row.auth_generation)
        .bind(counter)
        .fetch_one(&mut **tx)
        .await?;
    if !advanced {
        return Ok(FastAuthentication::Replayed);
    }

    Ok(FastAuthentication::Success(AuthenticatedFastToken {
        token,
        should_rotate: !invalidate && row.should_rotate,
        verified: VerifiedFastToken {
            id: row.id,
            device_id: row.device_id,
            slot,
        },
        auth_generation: row.auth_generation,
        strong_auth_at: row.strong_auth_at,
        chain_expires_at: row.chain_expires_at,
    }))
}

/// Applies rotation/invalidation only after all SASL2 inline operations have
/// succeeded. The replay counter is deliberately consumed earlier, but a Bind
/// 2 backend failure cannot revoke the client's last usable token.
#[cfg(any(test, feature = "test-support"))]
pub async fn finalize_fast_token(
    pool: &PgPool,
    user_id: Uuid,
    token: VerifiedFastToken,
    invalidate: bool,
    expected_auth_generation: i64,
) -> Result<bool> {
    let mut tx = pool.begin().await?;
    let finalized = finalize_fast_token_in_transaction(
        &mut tx,
        user_id,
        token,
        invalidate,
        expected_auth_generation,
    )
    .await?;
    if !finalized {
        tx.rollback().await?;
        return Ok(false);
    }
    tx.commit().await?;
    Ok(true)
}

/// Promote or revoke exactly the token one proof verified (C8-03).
///
/// The lock order is the one every FAST writer takes: the account's
/// generation lock at the SHARE strength the credential phase already holds,
/// then the device's FAST gate, then the token row. Nothing upgrades the
/// account lock, so concurrent finalizers never wait on each other's account
/// lock, and a password change or disablement either commits first (the
/// generation check refuses) or waits for this transaction. The token is
/// addressed by the verified identity, not discovered from its row.
pub async fn finalize_fast_token_in_transaction(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    token: VerifiedFastToken,
    invalidate: bool,
    expected_auth_generation: i64,
) -> Result<bool> {
    // The capability takes the locks in that order and promotes from the
    // slot stored in the locked row, so a stale verified slot cannot demote
    // or duplicate a token.
    Ok(
        sqlx::query_scalar::<_, bool>("SELECT northstar_fast_finalize($1,$2,$3,$4,$5)")
            .bind(token.id)
            .bind(user_id)
            .bind(token.device_id)
            .bind(expected_auth_generation)
            .bind(invalidate)
            .fetch_one(&mut **tx)
            .await?,
    )
}

/// Applies FAST promotion/invalidation and replacement issuance in the
/// caller's short finalization transaction. Bind 2 stages a non-routable
/// cluster route first, then revalidates its durable lease in that transaction,
/// so a failed publication cannot leave a promoted, revoked, or newly-issued
/// credential behind without holding a database lock across Redis I/O.
pub async fn commit_fast_state_in_transaction(
    tx: &mut Transaction<'_, Postgres>,
    entropy: &auth::IssuanceEntropy,
    issuer: &crate::issuance::AuthIssuer,
    master_key: &[u8],
    user_id: Uuid,
    expected_auth_generation: i64,
    plan: &FastCommitPlan,
) -> Result<FastCommitOutcome> {
    if let Some(token) = plan.token {
        if !finalize_fast_token_in_transaction(
            tx,
            user_id,
            token,
            plan.invalidate,
            expected_auth_generation,
        )
        .await?
        {
            return Ok(FastCommitOutcome::CredentialsExpired);
        }
    }
    let issued = if let Some(issue) = plan.issue.as_ref() {
        Some(
            issue_fast_token_in_transaction(
                tx,
                entropy,
                issuer,
                master_key,
                user_id,
                issue.device_id,
                issue.mechanism.as_str(),
                expected_auth_generation,
                issue.ttl_days,
                issue.strong_reauth_max_days,
                issue.inherited_chain,
            )
            .await?,
        )
    } else {
        None
    };
    Ok(FastCommitOutcome::Committed(issued))
}

/// Commit every credential-side effect of a successful, unbound SASL2
/// authentication as one PostgreSQL unit.  In particular, a FAST token must
/// never be promoted, revoked, or issued if allocation of the XEP-0388
/// user-agent login epoch fails (and vice versa): SASL2 failures leave the
/// stream and session state unchanged.
#[cfg(any(test, feature = "test-support"))]
pub async fn commit_fast_state_with_login_epoch(
    pool: &PgPool,
    master_key: &[u8],
    user_id: Uuid,
    expected_auth_generation: i64,
    plan: &FastCommitPlan,
    device_id: Option<Uuid>,
) -> Result<Option<(Option<IssuedFastToken>, Option<i64>)>> {
    let Some(mut tx) =
        crate::users::lock_auth_generation(pool, user_id, expected_auth_generation).await?
    else {
        return Ok(None);
    };
    let login_epoch = if let Some(device_id) = device_id {
        let Some(epoch) = crate::users::next_user_agent_login_epoch_in_transaction(
            &mut tx,
            user_id,
            device_id,
            expected_auth_generation,
        )
        .await?
        else {
            tx.rollback().await?;
            return Ok(None);
        };
        Some(epoch)
    } else {
        None
    };
    let issued = match commit_fast_state_in_transaction(
        &mut tx,
        &auth::IssuanceEntropy::default(),
        &crate::issuance::AuthIssuer::same_connection(),
        master_key,
        user_id,
        expected_auth_generation,
        plan,
    )
    .await?
    {
        FastCommitOutcome::Committed(issued) => issued,
        FastCommitOutcome::CredentialsExpired => {
            tx.rollback().await?;
            return Ok(None);
        }
    };
    tx.commit().await?;
    Ok(Some((issued, login_epoch)))
}

/// Delete one bounded batch of expired, chain-expired and long-revoked
/// tokens.
pub async fn cleanup_fast_tokens(pool: &PgPool) -> Result<u64> {
    let deleted = sqlx::query_scalar::<_, i64>("SELECT northstar_fast_cleanup(1000)")
        .fetch_one(pool)
        .await?;
    u64::try_from(deleted).context("FAST cleanup returned a negative count")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_credentials_are_redacted_from_debug_output() {
        let secret = "fast-secret-that-must-never-reach-a-log";
        let issued = IssuedFastToken {
            token: Zeroizing::new(secret.to_owned()),
            expires_at: Utc::now(),
        };
        let authenticated = AuthenticatedFastToken {
            token: Zeroizing::new(secret.to_owned()),
            should_rotate: false,
            verified: VerifiedFastToken {
                id: Uuid::from_u128(0x5ec4e7),
                device_id: Uuid::nil(),
                slot: auth::FastTokenSlot::Current,
            },
            auth_generation: 7,
            strong_auth_at: Utc::now(),
            chain_expires_at: Utc::now(),
        };
        for formatted in [format!("{issued:?}"), format!("{authenticated:?}")] {
            assert!(formatted.contains("[REDACTED]"));
            assert!(!formatted.contains(secret));
        }
        let authenticated = format!("{authenticated:?}");
        assert!(!authenticated.contains(&Uuid::from_u128(0x5ec4e7).to_string()));
    }

    #[test]
    fn derived_token_is_bound_to_device_and_mechanism() {
        let key = [7_u8; 32];
        let token_id = Uuid::nil();
        let user = Uuid::from_u128(1);
        let device_a = Uuid::from_u128(2);
        let device_b = Uuid::from_u128(3);
        let nonce = [9_u8; 32];
        let a = auth::derive_fast_token(&key, token_id, user, device_a, "HT-SHA-256-ENDP", &nonce)
            .unwrap();
        let b = auth::derive_fast_token(&key, token_id, user, device_b, "HT-SHA-256-ENDP", &nonce)
            .unwrap();
        let downgraded =
            auth::derive_fast_token(&key, token_id, user, device_a, "HT-SHA-256-NONE", &nonce)
                .unwrap();
        assert_ne!(a, b);
        assert_ne!(a, downgraded);
    }

    #[test]
    fn dummy_fast_verification_accepts_any_presented_input() {
        // It runs before any input is known to be well formed, so it must
        // neither panic nor reject on an odd mechanism, proof or key.
        let key = [7_u8; 32];
        let device = Uuid::from_u128(2);
        spend_dummy_fast_verification(&key, device, "HT-SHA-256-NONE", &[], &[0x42; 32]);
        spend_dummy_fast_verification(&key, device, "HT-SHA-256-EXPR", &[1; 32], &[]);
        spend_dummy_fast_verification(&key, device, "PLAIN", &[], &[0x42; 32]);
        spend_dummy_fast_verification(&[1; 4], device, "HT-SHA-256-NONE", &[], &[]);
    }
}
