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

/// Serialize every FAST write of one device (C8-03). Each caller first holds
/// the account's generation lock at SHARE strength and takes no `fast_tokens`
/// row lock before this gate, so issuance, proof and finalization of one
/// device lock its slots in one order, and two devices of one account never
/// wait for each other. A hash collision only serializes two unrelated
/// devices.
async fn lock_fast_device(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    device_id: Uuid,
) -> Result<()> {
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1, 0))")
        .bind(format!("northstar.fast-device:{user_id}:{device_id}"))
        .execute(&mut **tx)
        .await
        .context("could not take the FAST device gate")?;
    Ok(())
}

/// Installs a pending token while retaining the current token.  This is the
/// two-slot rotation rule from XEP-0484: the old credential is invalidated
/// only once the client proves possession of the replacement.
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
    master_key: &[u8],
    user_id: Uuid,
    device_id: Uuid,
    mechanism: &str,
    expected_auth_generation: i64,
    ttl_days: i64,
    strong_reauth_max_days: i64,
    inherited_chain: Option<(DateTime<Utc>, DateTime<Utc>)>,
) -> Result<IssuedFastToken> {
    let channel_binding =
        auth::fast_channel_binding_name(mechanism).context("unsupported FAST mechanism")?;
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
    let ttl_days =
        i32::try_from(ttl_days).context("FAST token lifetime does not fit PostgreSQL")?;
    let strong_reauth_max_days = i32::try_from(strong_reauth_max_days)
        .context("FAST strong-auth lifetime does not fit PostgreSQL")?;
    // Serialize token issuance with password rotation and account disablement.
    // Both mutation paths lock the user row before touching fast_tokens.
    // The runtime role cannot lock users directly; the reviewed capability
    // takes the same FOR SHARE lock on the enabled, current-generation row.
    // The device gate then orders this upsert with the device's proofs and
    // finalizations (C8-03).
    let eligible = sqlx::query_scalar::<_, DateTime<Utc>>(
        "SELECT clock_timestamp() WHERE northstar_lock_auth_generation($1,$2)",
    )
    .bind(user_id)
    .bind(expected_auth_generation)
    .fetch_optional(&mut **tx)
    .await?;
    let now = eligible.context("FAST account credentials changed")?;
    lock_fast_device(tx, user_id, device_id).await?;
    let (strong_auth_at, chain_expires_at) = inherited_chain.unwrap_or_else(|| {
        (
            now,
            now + northstar_time::Duration::days(i64::from(strong_reauth_max_days)),
        )
    });
    anyhow::ensure!(
        strong_auth_at <= now && chain_expires_at > now,
        "FAST strong-auth chain expired"
    );
    let expires_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO fast_tokens
         (id, user_id, device_id, mechanism, channel_binding, slot,
          derivation_nonce, token_hash, last_counter, auth_generation,
          strong_auth_at, chain_expires_at, expires_at)
         VALUES ($1,$2,$3,$4,$5,'new',$6,$7,-1,$8,$9,$10,
                 LEAST($10, clock_timestamp() + make_interval(days => $11)))
         ON CONFLICT (user_id, device_id, slot) DO UPDATE SET
          id = EXCLUDED.id, channel_binding = EXCLUDED.channel_binding,
          mechanism = EXCLUDED.mechanism,
          derivation_nonce = EXCLUDED.derivation_nonce,
          token_hash = EXCLUDED.token_hash, last_counter = -1,
          auth_generation = EXCLUDED.auth_generation,
          strong_auth_at = EXCLUDED.strong_auth_at,
          chain_expires_at = EXCLUDED.chain_expires_at,
          expires_at = EXCLUDED.expires_at, created_at = clock_timestamp(),
          used_at = NULL, revoked_at = NULL
         RETURNING expires_at",
    )
    .bind(id)
    .bind(user_id)
    .bind(device_id)
    .bind(mechanism)
    .bind(channel_binding)
    .bind(nonce.as_slice())
    .bind(token_hash)
    .bind(expected_auth_generation)
    .bind(strong_auth_at)
    .bind(chain_expires_at)
    .bind(ttl_days)
    .fetch_one(&mut **tx)
    .await
    .context("could not persist pending FAST token")?;
    Ok(IssuedFastToken { token, expires_at })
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
    let rows = sqlx::query(
        "SELECT id,user_id,device_id,mechanism,channel_binding,slot,derivation_nonce,token_hash,
                auth_generation,strong_auth_at,chain_expires_at,expires_at,
                expires_at <= clock_timestamp() + make_interval(days => $4) AS should_rotate
         FROM fast_tokens
         WHERE user_id=$1 AND device_id=$2 AND mechanism=$3
           AND auth_generation=$5 AND chain_expires_at > clock_timestamp()
           AND revoked_at IS NULL AND expires_at > clock_timestamp()
         ORDER BY CASE slot WHEN 'new' THEN 0 ELSE 1 END
         FOR UPDATE",
    )
    .bind(user_id)
    .bind(device_id)
    .bind(mechanism)
    .bind(rotate_within_days)
    .bind(auth_generation)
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
    lock_fast_device(tx, user_id, device_id).await?;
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

    let advanced = sqlx::query(
        "UPDATE fast_tokens
            SET last_counter = CASE
                    WHEN $2::BIGINT IS NULL THEN last_counter + 1
                    ELSE $2
                END,
                used_at=clock_timestamp()
          WHERE id=$1
            AND revoked_at IS NULL
            AND expires_at > clock_timestamp()
            AND (($2::BIGINT IS NULL AND last_counter < 9223372036854775807)
                 OR ($2::BIGINT IS NOT NULL AND last_counter < $2))",
    )
    .bind(row.id)
    .bind(counter)
    .execute(&mut **tx)
    .await?
    .rows_affected()
        == 1;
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
    let account_current =
        sqlx::query_scalar::<_, bool>("SELECT northstar_lock_auth_generation($1,$2)")
            .bind(user_id)
            .bind(expected_auth_generation)
            .fetch_one(&mut **tx)
            .await?;
    if !account_current {
        return Ok(false);
    }
    lock_fast_device(tx, user_id, token.device_id).await?;
    let locked = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM fast_tokens
         WHERE id=$1 AND user_id=$2 AND device_id=$3
           AND revoked_at IS NULL
           AND expires_at > clock_timestamp()
           AND chain_expires_at > clock_timestamp()
           AND auth_generation=$4
         FOR UPDATE",
    )
    .bind(token.id)
    .bind(user_id)
    .bind(token.device_id)
    .bind(expected_auth_generation)
    .fetch_optional(&mut **tx)
    .await?;
    if locked.is_none() {
        return Ok(false);
    }
    if token.slot == auth::FastTokenSlot::New {
        sqlx::query(
            "DELETE FROM fast_tokens
             WHERE user_id=$1 AND device_id=$2
               AND slot='current' AND id<>$3",
        )
        .bind(user_id)
        .bind(token.device_id)
        .bind(token.id)
        .execute(&mut **tx)
        .await?;
        sqlx::query("UPDATE fast_tokens SET slot='current' WHERE id=$1")
            .bind(token.id)
            .execute(&mut **tx)
            .await?;
    }
    if invalidate {
        sqlx::query("UPDATE fast_tokens SET revoked_at=NOW() WHERE id=$1")
            .bind(token.id)
            .execute(&mut **tx)
            .await?;
    }
    Ok(true)
}

/// Applies FAST promotion/invalidation and replacement issuance in the
/// caller's short finalization transaction. Bind 2 stages a non-routable
/// cluster route first, then revalidates its durable lease in that transaction,
/// so a failed publication cannot leave a promoted, revoked, or newly-issued
/// credential behind without holding a database lock across Redis I/O.
pub async fn commit_fast_state_in_transaction(
    tx: &mut Transaction<'_, Postgres>,
    entropy: &auth::IssuanceEntropy,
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

pub async fn cleanup_fast_tokens(pool: &PgPool) -> Result<u64> {
    Ok(sqlx::query(
        "DELETE FROM fast_tokens WHERE id IN (
             SELECT id FROM fast_tokens
             WHERE expires_at <= NOW()
                OR chain_expires_at <= NOW()
                OR revoked_at < NOW() - INTERVAL '7 days'
             ORDER BY COALESCE(revoked_at, expires_at), id
             LIMIT 1000
         )",
    )
    .execute(pool)
    .await?
    .rows_affected())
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
}
