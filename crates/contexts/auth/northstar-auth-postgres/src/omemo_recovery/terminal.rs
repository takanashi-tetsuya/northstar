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
    // Account authority is always locked before an individual transfer. This
    // is the same order used by prepare and prevents a newer generation from
    // racing the durable consumed high-water fence.
    let authority = sqlx::query(
        "SELECT next_generation,latest_consumed_generation \
         FROM omemo_recovery_counters WHERE user_id=$1 FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(authority) = authority else {
        tx.rollback().await?;
        return Ok(ConsumeOmemoRecovery::Missing);
    };
    let Some(existing) = transfer_for_update(&mut tx, user_id, transfer_id).await? else {
        tx.rollback().await?;
        return Ok(ConsumeOmemoRecovery::Missing);
    };
    if existing.expired && matches!(existing.state.as_str(), "preparing" | "prepared") {
        revoke_expired_in_tx(&mut tx, transfer_id, user_id).await?;
        tx.commit().await?;
        return Ok(ConsumeOmemoRecovery::Expired);
    }
    // An exact earlier consume replays as history before the high-water
    // check, so its retry still resolves after a newer generation was
    // consumed (C9-15). It writes nothing and tears nothing down.
    if existing.state == "consumed"
        && existing.consumer_commitment.as_ref().is_some_and(|stored| {
            bool::from(stored.as_slice().ct_eq(consumer_commitment.as_slice()))
        })
        && existing.package_sha256 == Some(*package_sha256)
        && existing.consumed_auth_generation.is_some()
    {
        tx.commit().await?;
        return Ok(ConsumeOmemoRecovery::Replay(existing));
    }
    if existing.state != "prepared" || existing.package_sha256 != Some(*package_sha256) {
        tx.rollback().await?;
        return Ok(ConsumeOmemoRecovery::Conflict);
    }
    let latest_consumed_generation: i64 = authority.try_get("latest_consumed_generation")?;
    let next_generation: i64 = authority.try_get("next_generation")?;
    if existing.generation <= latest_consumed_generation || existing.generation >= next_generation {
        tx.rollback().await?;
        return Ok(ConsumeOmemoRecovery::Conflict);
    }
    let newer: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM omemo_recovery_transfers \
         WHERE user_id=$1 AND generation>$2)",
    )
    .bind(user_id)
    .bind(existing.generation)
    .fetch_one(&mut *tx)
    .await?;
    if newer {
        tx.rollback().await?;
        return Ok(ConsumeOmemoRecovery::Conflict);
    }
    anyhow::ensure!(
        expected_auth_generation < i64::MAX,
        "OMEMO recovery authorization generation is exhausted"
    );
    let consumed_auth_generation: Option<i64> =
        sqlx::query_scalar("SELECT northstar_user_consume_recovery_generation($1,$2,$3)")
            .bind(user_id)
            .bind(expected_auth_generation)
            .bind(northstar_auth_core::token_hash(presented_session))
            .fetch_one(&mut *tx)
            .await?;
    let consumed_auth_generation = consumed_auth_generation
        .context("OMEMO recovery authorization changed after its locked validation")?;
    // The transfer of a live Double Ratchet state is an authorization
    // boundary, not merely a UI hint.  Make every bearer authenticated before
    // this commit ineligible in the same transaction as the one-consumer
    // fence.  Rows are retained for post-commit presence/MUC teardown.
    sqlx::query(
        "UPDATE fast_tokens SET revoked_at=clock_timestamp()
         WHERE user_id=$1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM api_sessions WHERE user_id=$1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query_scalar::<_, i64>("SELECT northstar_sm_expire_before_generation($1,$2)")
        .bind(user_id)
        .bind(consumed_auth_generation)
        .fetch_one(&mut *tx)
        .await?;
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE omemo_recovery_transfers SET state='consumed',consumer_commitment=$3,\
                consumed_auth_generation=$4,consumed_at=clock_timestamp() \
         WHERE id=$1 AND user_id=$2 RETURNING {TRANSFER_COLUMNS}"
    )))
    .bind(transfer_id)
    .bind(user_id)
    .bind(consumer_commitment.as_slice())
    .bind(consumed_auth_generation)
    .fetch_one(&mut *tx)
    .await?;
    let transfer = transfer_from_row(&row)?;
    let advanced = sqlx::query(
        "UPDATE omemo_recovery_counters SET \
             latest_consumed_generation=$2,latest_consumed_transfer_id=$3,\
             latest_consumer_commitment=$4,latest_consumed_auth_generation=$5,\
             updated_at=clock_timestamp() \
         WHERE user_id=$1 AND latest_consumed_generation<$2",
    )
    .bind(user_id)
    .bind(transfer.generation)
    .bind(transfer.id)
    .bind(consumer_commitment.as_slice())
    .bind(consumed_auth_generation)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    anyhow::ensure!(
        advanced == 1,
        "OMEMO recovery authority high-water fence did not advance"
    );
    sqlx::query(
        "UPDATE omemo_recovery_poll_capabilities \
         SET expires_at=LEAST(expires_at,clock_timestamp()+INTERVAL '24 hours') \
         WHERE transfer_id=$1 AND user_id=$2",
    )
    .bind(transfer_id)
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    audit_transfer_in_tx(
        &mut tx,
        user_id,
        transfer_id,
        "user.omemo_recovery.consume",
        serde_json::json!({
            "generation": transfer.generation,
            "consumed_auth_generation": consumed_auth_generation,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(ConsumeOmemoRecovery::Consumed(transfer))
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
    let Some(existing) = transfer_for_update(&mut tx, user_id, transfer_id).await? else {
        tx.rollback().await?;
        return Ok(RevokeOmemoRecovery::Missing);
    };
    let outcome = match existing.state.as_str() {
        "revoked" => RevokeOmemoRecovery::Replay,
        "preparing" | "prepared" => {
            sqlx::query(
                "UPDATE omemo_recovery_transfers SET state='revoked',\
                        revoked_at=clock_timestamp() WHERE id=$1 AND user_id=$2",
            )
            .bind(transfer_id)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "UPDATE omemo_recovery_poll_capabilities \
                 SET expires_at=LEAST(expires_at,clock_timestamp()+INTERVAL '24 hours') \
                 WHERE transfer_id=$1 AND user_id=$2",
            )
            .bind(transfer_id)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
            audit_transfer_in_tx(
                &mut tx,
                user_id,
                transfer_id,
                "user.omemo_recovery.revoke",
                serde_json::json!({"generation": existing.generation}),
            )
            .await?;
            RevokeOmemoRecovery::Revoked
        }
        _ => RevokeOmemoRecovery::Conflict,
    };
    tx.commit().await?;
    Ok(outcome)
}
