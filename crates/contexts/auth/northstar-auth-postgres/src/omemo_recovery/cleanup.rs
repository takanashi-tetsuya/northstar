//! Expired recovery transfer cleanup.

use super::*;

pub async fn cleanup_omemo_recovery_transfers(pool: &PgPool, limit: i64) -> Result<u64> {
    anyhow::ensure!(
        (1..=10_000).contains(&limit),
        "invalid OMEMO recovery cleanup limit"
    );
    let mut tx = pool.begin().await?;
    let deleted_capabilities = sqlx::query(
        "DELETE FROM omemo_recovery_poll_capabilities WHERE transfer_id IN (\
             SELECT transfer_id FROM omemo_recovery_poll_capabilities \
              WHERE expires_at<=clock_timestamp() ORDER BY expires_at,transfer_id \
              FOR UPDATE SKIP LOCKED LIMIT $1)",
    )
    .bind(limit)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let after_capabilities =
        limit.saturating_sub(i64::try_from(deleted_capabilities).unwrap_or(limit));
    let expired = if after_capabilities > 0 {
        sqlx::query(
            "WITH candidates AS (\
             SELECT id FROM omemo_recovery_transfers \
              WHERE state IN ('preparing','prepared') \
                AND expires_at<=clock_timestamp() \
              ORDER BY expires_at,id FOR UPDATE SKIP LOCKED LIMIT $1) \
         UPDATE omemo_recovery_transfers transfer SET state='revoked',\
                revoked_at=clock_timestamp() FROM candidates \
          WHERE transfer.id=candidates.id",
        )
        .bind(after_capabilities)
        .execute(&mut *tx)
        .await?
        .rows_affected()
    } else {
        0
    };
    let consumed_budget = deleted_capabilities.saturating_add(expired);
    let remaining = limit.saturating_sub(i64::try_from(consumed_budget).unwrap_or(limit));
    let deleted = if remaining > 0 {
        sqlx::query(
            "DELETE FROM omemo_recovery_transfers WHERE id IN (\
                 SELECT id FROM omemo_recovery_transfers \
                  WHERE state IN ('consumed','revoked') \
                    AND COALESCE(consumed_at,revoked_at,created_at) \
                        < clock_timestamp()-INTERVAL '30 days' \
                  ORDER BY COALESCE(consumed_at,revoked_at,created_at),id \
                  FOR UPDATE SKIP LOCKED LIMIT $1)",
        )
        .bind(remaining)
        .execute(&mut *tx)
        .await?
        .rows_affected()
    } else {
        0
    };
    tx.commit()
        .await
        .context("could not commit OMEMO recovery cleanup")?;
    Ok(deleted_capabilities
        .saturating_add(expired)
        .saturating_add(deleted))
}
