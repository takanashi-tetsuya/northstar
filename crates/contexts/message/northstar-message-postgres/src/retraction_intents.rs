//! Expiry of the personal retraction replay evidence.

use anyhow::Result;
use sqlx::PgPool;

/// Remove expired replay evidence only after its durable delivery owners have
/// released it. This repository operation needs no message HMAC capability.
pub async fn purge_expired_retraction_intents(pool: &PgPool, batch_size: i64) -> Result<u64> {
    anyhow::ensure!(
        (1..=10_000).contains(&batch_size),
        "retraction intent cleanup batch size must be between 1 and 10000"
    );
    let removed: Option<i64> =
        sqlx::query_scalar("SELECT northstar_personal_retraction_intents_expire($1)")
            .bind(batch_size)
            .fetch_one(pool)
            .await?;
    let Some(removed) = removed else {
        anyhow::bail!("retraction intent cleanup batch was refused");
    };
    Ok(u64::try_from(removed)?)
}
