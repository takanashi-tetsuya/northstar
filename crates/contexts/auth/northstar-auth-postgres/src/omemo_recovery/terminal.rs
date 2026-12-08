//! Terminal recovery transitions: consume and revoke.

use super::*;

pub async fn consume_omemo_recovery_transfer(
    pool: &PgPool,
    request: ConsumeOmemoRecoveryRequest<'_>,
) -> Result<ConsumeOmemoRecovery> {
    let ConsumeOmemoRecoveryRequest {
        user_id,
        canonical_account,
        expected_auth_generation,
        presented_session,
        transfer_id,
        consumer_secret,
        package_sha256,
    } = request;
    let mut tx = pool.begin().await?;
    if !authorize_recovery_mutation(
        &mut tx,
        user_id,
        expected_auth_generation,
        presented_session,
    )
    .await?
    {
        tx.rollback().await?;
        return Ok(ConsumeOmemoRecovery::Unauthorized);
    }
    // Compute the proof only after the exact bearer and account generation are
    // locked.  The raw 256-bit secret is never bound to SQL or persisted.
    let consumer_commitment =
        omemo_recovery_consumer_commitment(canonical_account, transfer_id, consumer_secret);
    // The capability locks the account's counter before the transfer, checks
    // the consumed high-water fence and, in this transaction, advances the
    // authorization generation, revokes every FAST token and API session and
    // expires every older stream resumption. Rows are retained for
    // post-commit presence and MUC teardown.
    let outcome: Option<String> =
        sqlx::query_scalar("SELECT northstar_omemo_recovery_consume($1,$2,$3,$4,$5,$6)")
            .bind(user_id)
            .bind(expected_auth_generation)
            .bind(session_digest(presented_session))
            .bind(transfer_id)
            .bind(consumer_commitment.as_slice())
            .bind(package_sha256.as_slice())
            .fetch_one(&mut *tx)
            .await?;
    let outcome = match outcome.as_deref() {
        Some("consumed") => {
            ConsumeOmemoRecovery::Consumed(decided_transfer(&mut tx, user_id, transfer_id).await?)
        }
        // An exact earlier consume replays as history before the high-water
        // check, so its retry still resolves after a newer generation was
        // consumed (C9-15). It writes nothing and tears nothing down.
        Some("replay") => {
            ConsumeOmemoRecovery::Replay(decided_transfer(&mut tx, user_id, transfer_id).await?)
        }
        Some("expired") => ConsumeOmemoRecovery::Expired,
        Some("conflict") => ConsumeOmemoRecovery::Conflict,
        Some("missing") => ConsumeOmemoRecovery::Missing,
        other => anyhow::bail!(
            "OMEMO recovery consume returned {other:?} after its locked authorization"
        ),
    };
    tx.commit().await?;
    Ok(outcome)
}

pub async fn revoke_omemo_recovery_transfer(
    pool: &PgPool,
    user_id: Uuid,
    expected_auth_generation: i64,
    presented_session: &str,
    transfer_id: Uuid,
) -> Result<RevokeOmemoRecovery> {
    let mut tx = pool.begin().await?;
    if !authorize_recovery_mutation(
        &mut tx,
        user_id,
        expected_auth_generation,
        presented_session,
    )
    .await?
    {
        tx.rollback().await?;
        return Ok(RevokeOmemoRecovery::Unauthorized);
    }
    let outcome: Option<String> =
        sqlx::query_scalar("SELECT northstar_omemo_recovery_revoke($1,$2,$3,$4)")
            .bind(user_id)
            .bind(expected_auth_generation)
            .bind(session_digest(presented_session))
            .bind(transfer_id)
            .fetch_one(&mut *tx)
            .await?;
    let outcome = match outcome.as_deref() {
        Some("revoked") => RevokeOmemoRecovery::Revoked,
        Some("replay") => RevokeOmemoRecovery::Replay,
        Some("conflict") => RevokeOmemoRecovery::Conflict,
        Some("missing") => RevokeOmemoRecovery::Missing,
        other => anyhow::bail!(
            "OMEMO recovery revocation returned {other:?} after its locked authorization"
        ),
    };
    tx.commit().await?;
    Ok(outcome)
}
