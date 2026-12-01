//! Recovery authority and transfer reads, including the source poll.

use super::*;

#[cfg(test)]
pub async fn omemo_recovery_authority(
    pool: &PgPool,
    user_id: Uuid,
) -> Result<OmemoRecoveryAuthority> {
    let mut tx = pool.begin().await?;
    let value = omemo_recovery_authority_in_tx(&mut tx, user_id).await?;
    tx.commit().await?;
    Ok(value)
}

pub(crate) async fn omemo_recovery_authority_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
) -> Result<OmemoRecoveryAuthority> {
    let row = sqlx::query(
        "SELECT next_generation,latest_consumed_generation,\
                latest_consumed_transfer_id,latest_consumer_commitment \
         FROM omemo_recovery_counters WHERE user_id=$1",
    )
    .bind(user_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else {
        return Ok(OmemoRecoveryAuthority {
            next_generation: 1,
            latest_consumed_generation: 0,
            latest_consumed_transfer_id: None,
            latest_consumer_commitment: None,
        });
    };
    Ok(OmemoRecoveryAuthority {
        next_generation: row.try_get("next_generation")?,
        latest_consumed_generation: row.try_get("latest_consumed_generation")?,
        latest_consumed_transfer_id: row.try_get("latest_consumed_transfer_id")?,
        latest_consumer_commitment: row
            .try_get::<Option<Vec<u8>>, _>("latest_consumer_commitment")?
            .map(|value| {
                value.try_into().map_err(|_| {
                    anyhow::anyhow!("stored OMEMO recovery authority commitment has invalid length")
                })
            })
            .transpose()?,
    })
}

/// Resolve the source's read-only completion capability without accepting an
/// ordinary API bearer.  A consume rotates that bearer in the same transaction
/// as the terminal fence, so tying this observation to the old session would
/// make an uncertain HTTP result unrecoverable.  The response deliberately
/// contains only the state and monotonic generation.
///
/// One database time, sampled once, judges both the capability's lifetime and
/// the transfer deadline, so node clocks do not take part (C9-13). The read
/// writes nothing and renews nothing.
pub async fn poll_omemo_recovery_transfer(
    pool: &PgPool,
    server_domain: &str,
    transfer_id: Uuid,
    poll_secret: &[u8; 32],
) -> Result<Option<OmemoRecoveryPollStatus>> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL statement_timeout = '1500ms'")
        .execute(&mut *tx)
        .await?;
    let row = sqlx::query(
        "WITH sampled AS (SELECT clock_timestamp() AS observed_at) \
         SELECT actor.username,transfer.generation,transfer.state,\
                transfer.expires_at AS transfer_expires_at,transfer.revoked_at,\
                transfer.expires_at<=sampled.observed_at AS transfer_expired,\
                capability.secret_hash \
         FROM sampled \
         JOIN omemo_recovery_poll_capabilities AS capability \
           ON capability.expires_at>sampled.observed_at \
         JOIN omemo_recovery_transfers AS transfer ON transfer.id=capability.transfer_id \
         JOIN users AS actor ON actor.id=transfer.user_id \
         WHERE capability.transfer_id=$1",
    )
    .bind(transfer_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let username: String = row.try_get("username")?;
    let canonical_account = format!("{username}@{server_domain}");
    let expected = omemo_recovery_poll_secret_hash(&canonical_account, transfer_id, poll_secret);
    let stored: Vec<u8> = row.try_get("secret_hash")?;
    if !secret_digest_matches(&stored, &expected) {
        return Ok(None);
    }
    let stored_state: String = row.try_get("state")?;
    let state = northstar_auth_application::omemo_recovery::observed_recovery_state(
        &stored_state,
        row.try_get("transfer_expired")?,
        row.try_get("revoked_at")?,
        row.try_get("transfer_expires_at")?,
    )
    .to_owned();
    let result = OmemoRecoveryPollStatus {
        generation: row.try_get("generation")?,
        state,
    };
    tx.commit().await?;
    Ok(Some(result))
}

pub(crate) async fn omemo_recovery_transfer_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    transfer_id: Uuid,
) -> Result<Option<OmemoRecoveryTransfer>> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {TRANSFER_COLUMNS} FROM omemo_recovery_transfers \
         WHERE id=$1 AND user_id=$2"
    )))
    .bind(transfer_id)
    .bind(user_id)
    .fetch_optional(&mut **tx)
    .await?;
    row.map(|row| transfer_from_row(&row)).transpose()
}
