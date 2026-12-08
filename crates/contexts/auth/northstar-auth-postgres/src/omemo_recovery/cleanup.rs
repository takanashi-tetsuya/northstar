//! Expired recovery transfer cleanup.

use super::*;

/// Delete expired poll capabilities, revoke expired active transfers and
/// delete terminal transfers older than 30 days, at most `limit` rows in
/// all, through migration 0178's cleanup capability.
pub async fn cleanup_omemo_recovery_transfers(pool: &PgPool, limit: i64) -> Result<u64> {
    anyhow::ensure!(
        (1..=10_000).contains(&limit),
        "invalid OMEMO recovery cleanup limit"
    );
    let batch_limit = i32::try_from(limit).context("invalid OMEMO recovery cleanup limit")?;
    let changed: i64 = sqlx::query_scalar("SELECT northstar_omemo_recovery_cleanup($1)")
        .bind(batch_limit)
        .fetch_one(pool)
        .await
        .context("could not clean OMEMO recovery transfers")?;
    u64::try_from(changed).context("OMEMO recovery cleanup returned a negative count")
}
