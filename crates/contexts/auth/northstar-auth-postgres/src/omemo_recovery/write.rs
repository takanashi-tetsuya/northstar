//! Preparing and sealing a recovery transfer.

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
    let mut advisory_bytes = [0_u8; 8];
    advisory_bytes.copy_from_slice(&transfer_id.as_bytes()[..8]);
    let advisory_key = i64::from_be_bytes(advisory_bytes);
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(advisory_key)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO omemo_recovery_counters(user_id,next_generation) VALUES($1,1) \
         ON CONFLICT (user_id) DO NOTHING",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    let next_generation: i64 = sqlx::query_scalar(
        "SELECT next_generation FROM omemo_recovery_counters \
         WHERE user_id=$1 FOR UPDATE",
    )
    .bind(user_id)
    .fetch_one(&mut *tx)
    .await?;

    // Recheck after taking the per-account generation lock. Two uncertain
    // HTTP retries with the same transfer UUID must never allocate twice.
    let any_existing = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {TRANSFER_COLUMNS} FROM omemo_recovery_transfers WHERE id=$1"
    )))
    .bind(transfer_id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(row) = any_existing {
        let existing = transfer_from_row(&row)?;
        if existing.user_id == user_id
            && existing.expired
            && matches!(existing.state.as_str(), "preparing" | "prepared")
        {
            revoke_expired_in_tx(&mut tx, transfer_id, user_id).await?;
            tx.commit().await?;
            return Ok(PrepareOmemoRecovery::Conflict);
        }
        let poll_hash = if existing.user_id == user_id {
            sqlx::query_scalar::<_, Vec<u8>>(
                "SELECT secret_hash FROM omemo_recovery_poll_capabilities \
                 WHERE transfer_id=$1 AND user_id=$2",
            )
            .bind(transfer_id)
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?
        } else {
            None
        };
        tx.commit().await?;
        return if existing.user_id == user_id
            && existing.source_device_id == source_device_id
            && poll_hash
                .as_deref()
                .is_some_and(|stored| secret_digest_matches(stored, &poll_secret_hash))
        {
            Ok(PrepareOmemoRecovery::Replay(existing))
        } else {
            Ok(PrepareOmemoRecovery::Conflict)
        };
    }

    sqlx::query(
        "UPDATE omemo_recovery_transfers SET state='revoked',\
                revoked_at=clock_timestamp() \
         WHERE user_id=$1 AND state IN ('preparing','prepared') \
           AND expires_at<=clock_timestamp()",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;

    let active_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM omemo_recovery_transfers \
         WHERE user_id=$1 AND state IN ('preparing','prepared'))",
    )
    .bind(user_id)
    .fetch_one(&mut *tx)
    .await?;
    if active_exists {
        tx.commit().await?;
        return Ok(PrepareOmemoRecovery::Conflict);
    }

    anyhow::ensure!(
        next_generation < 9_007_199_254_740_991_i64,
        "OMEMO recovery generation is exhausted"
    );
    sqlx::query(
        "UPDATE omemo_recovery_counters SET next_generation=next_generation+1,\
                updated_at=clock_timestamp() WHERE user_id=$1",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    // The high-water fence lives in omemo_recovery_counters, so old terminal
    // request rows may be compacted without allowing rollback. Keeping the
    // newest 63 plus the new active row bounds storage per account even if an
    // authenticated client repeatedly allocates and revokes transfers.
    sqlx::query(
        "DELETE FROM omemo_recovery_transfers WHERE id IN (\
             SELECT id FROM omemo_recovery_transfers \
              WHERE user_id=$1 AND state IN ('consumed','revoked') \
              ORDER BY generation DESC OFFSET 63)",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    // Use one database timestamp for both columns. Independent clock_timestamp()
    // calls can put expiry a few microseconds past the seven-day CHECK bound.
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "WITH issued_at AS MATERIALIZED (SELECT clock_timestamp() AS value) \
         INSERT INTO omemo_recovery_transfers(\
             id,user_id,generation,source_device_id,state,created_at,expires_at) \
         SELECT $1,$2,$3,$4,'preparing',issued_at.value,\
                issued_at.value+INTERVAL '7 days' FROM issued_at \
         RETURNING {TRANSFER_COLUMNS}"
    )))
    .bind(transfer_id)
    .bind(user_id)
    .bind(next_generation)
    .bind(source_device_id)
    .fetch_one(&mut *tx)
    .await?;
    let transfer = transfer_from_row(&row)?;
    sqlx::query(
        "INSERT INTO omemo_recovery_poll_capabilities(\
             transfer_id,user_id,secret_hash,expires_at) \
         VALUES($1,$2,$3,$4+INTERVAL '1 day')",
    )
    .bind(transfer_id)
    .bind(user_id)
    .bind(poll_secret_hash.as_slice())
    .bind(transfer.expires_at)
    .execute(&mut *tx)
    .await?;
    audit_transfer_in_tx(
        &mut tx,
        user_id,
        transfer_id,
        "user.omemo_recovery.prepare",
        serde_json::json!({
            "generation": transfer.generation,
            "source_device_id": source_device_id,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(PrepareOmemoRecovery::Prepared(transfer))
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
    let Some(existing) = transfer_for_update(&mut tx, user_id, transfer_id).await? else {
        tx.rollback().await?;
        return Ok(SealOmemoRecovery::Missing);
    };
    if existing.expired && matches!(existing.state.as_str(), "preparing" | "prepared") {
        revoke_expired_in_tx(&mut tx, transfer_id, user_id).await?;
        tx.commit().await?;
        return Ok(SealOmemoRecovery::Expired);
    }
    if existing.state == "prepared" && existing.package_sha256 == Some(*package_sha256) {
        tx.commit().await?;
        return Ok(SealOmemoRecovery::Replay(existing));
    }
    if existing.state != "preparing" || existing.package_sha256.is_some() {
        tx.rollback().await?;
        return Ok(SealOmemoRecovery::Conflict);
    }
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE omemo_recovery_transfers SET state='prepared',package_sha256=$3,\
                prepared_at=clock_timestamp() \
         WHERE id=$1 AND user_id=$2 RETURNING {TRANSFER_COLUMNS}"
    )))
    .bind(transfer_id)
    .bind(user_id)
    .bind(package_sha256.as_slice())
    .fetch_one(&mut *tx)
    .await?;
    let transfer = transfer_from_row(&row)?;
    audit_transfer_in_tx(
        &mut tx,
        user_id,
        transfer_id,
        "user.omemo_recovery.seal",
        serde_json::json!({"generation": transfer.generation}),
    )
    .await?;
    tx.commit().await?;
    Ok(SealOmemoRecovery::Sealed(transfer))
}
