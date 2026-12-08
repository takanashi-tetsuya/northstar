//! Preparing and sealing a recovery transfer.
//!
//! The runtime role cannot write recovery rows: after the caller's locked
//! authorization, migration 0178's typed capabilities decide and write each
//! transition, with its audit row, in the caller's transaction.

use super::*;

pub async fn prepare_omemo_recovery_transfer(
    pool: &PgPool,
    request: PrepareOmemoRecoveryRequest<'_>,
) -> Result<PrepareOmemoRecovery> {
    let PrepareOmemoRecoveryRequest {
        user_id,
        canonical_account,
        expected_auth_generation,
        presented_session,
        transfer_id,
        source_device_id,
        poll_secret,
    } = request;
    anyhow::ensure!(
        (1..=2_147_483_647).contains(&source_device_id),
        "OMEMO recovery source device ID is invalid"
    );
    let poll_secret_hash =
        omemo_recovery_poll_secret_hash(canonical_account, transfer_id, poll_secret);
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
        return Ok(PrepareOmemoRecovery::Unauthorized);
    }
    // The capability serializes retries of one transfer UUID, allocates the
    // account's next generation at most once and compacts old history.
    let outcome: Option<String> =
        sqlx::query_scalar("SELECT northstar_omemo_recovery_prepare($1,$2,$3,$4,$5,$6)")
            .bind(user_id)
            .bind(expected_auth_generation)
            .bind(session_digest(presented_session))
            .bind(transfer_id)
            .bind(source_device_id)
            .bind(poll_secret_hash.as_slice())
            .fetch_one(&mut *tx)
            .await?;
    let outcome = match outcome.as_deref() {
        Some("prepared") => {
            PrepareOmemoRecovery::Prepared(decided_transfer(&mut tx, user_id, transfer_id).await?)
        }
        Some("replay") => {
            PrepareOmemoRecovery::Replay(decided_transfer(&mut tx, user_id, transfer_id).await?)
        }
        Some("conflict") => PrepareOmemoRecovery::Conflict,
        other => anyhow::bail!(
            "OMEMO recovery preparation returned {other:?} after its locked authorization"
        ),
    };
    tx.commit().await?;
    Ok(outcome)
}

pub async fn seal_omemo_recovery_transfer(
    pool: &PgPool,
    user_id: Uuid,
    expected_auth_generation: i64,
    presented_session: &str,
    transfer_id: Uuid,
    package_sha256: &[u8; 32],
) -> Result<SealOmemoRecovery> {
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
        return Ok(SealOmemoRecovery::Unauthorized);
    }
    let outcome: Option<String> =
        sqlx::query_scalar("SELECT northstar_omemo_recovery_seal($1,$2,$3,$4,$5)")
            .bind(user_id)
            .bind(expected_auth_generation)
            .bind(session_digest(presented_session))
            .bind(transfer_id)
            .bind(package_sha256.as_slice())
            .fetch_one(&mut *tx)
            .await?;
    let outcome = match outcome.as_deref() {
        Some("sealed") => {
            SealOmemoRecovery::Sealed(decided_transfer(&mut tx, user_id, transfer_id).await?)
        }
        Some("replay") => {
            SealOmemoRecovery::Replay(decided_transfer(&mut tx, user_id, transfer_id).await?)
        }
        Some("expired") => SealOmemoRecovery::Expired,
        Some("conflict") => SealOmemoRecovery::Conflict,
        Some("missing") => SealOmemoRecovery::Missing,
        other => anyhow::bail!(
            "OMEMO recovery sealing returned {other:?} after its locked authorization"
        ),
    };
    tx.commit().await?;
    Ok(outcome)
}
