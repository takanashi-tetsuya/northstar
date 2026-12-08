//! The anti-abuse adapter's steps over other contexts' tables.

use anyhow::{Context, Result};
use northstar_abuse_postgres::effects::{AbuseEffects, ForeignKeyReferences};
use northstar_time::{DateTime, Utc};
use sqlx::{PgPool, Postgres, Transaction};

pub struct WorkflowAbuseEffects;

impl AbuseEffects for WorkflowAbuseEffects {
    async fn foreign_key_references(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        key_id: &str,
        now: DateTime<Utc>,
    ) -> Result<ForeignKeyReferences> {
        let (
            offline_admissions,
            personal_message_identities,
            retraction_identities,
            mix_business_identities,
        ): (i64, i64, i64, i64) = sqlx::query_as(
            "SELECT
                 (SELECT COUNT(*)::bigint FROM offline_message_admissions
                   WHERE payload_key_id=$1
                     AND (offline_message_id IS NOT NULL
                          OR expires_at IS NULL OR expires_at > $2)),
                 (SELECT COUNT(*)::bigint FROM personal_message_admissions
                   WHERE payload_key_id=$1),
                  (SELECT COUNT(*)::bigint FROM personal_retraction_intents
                    WHERE semantic_key_id=$1 OR c2s_projection_key_id=$1
                       OR owner_projection_key_id=$1),
                  (SELECT COUNT(*)::bigint FROM mix_business_intents
                    WHERE semantic_key_id=$1 AND expires_at > $2)",
        )
        .bind(key_id)
        .bind(now)
        .fetch_one(&mut **transaction)
        .await
        .context("could not fence active references to the previous anti-abuse key")?;
        Ok(ForeignKeyReferences {
            offline_admissions,
            personal_message_identities,
            retraction_identities,
            mix_business_identities,
        })
    }

    async fn delete_expired_offline_admissions(&self, pool: &PgPool) -> Result<()> {
        let expired: Option<i64> =
            sqlx::query_scalar("SELECT northstar_offline_admissions_expire($1)")
                .bind(northstar_abuse_policy::MESSAGE_ADMISSION_CLEANUP_BATCH)
                .fetch_one(pool)
                .await?;
        anyhow::ensure!(
            expired.is_some(),
            "offline admission expiry refused its batch limit"
        );
        Ok(())
    }
}

/// A guard over the adapter for tests, keeping every durable artifact on the current key.
#[cfg(any(test, feature = "test-support"))]
pub fn persistent_guard(
    config: northstar_abuse_policy::AbuseConfig,
    pool: PgPool,
    shared_secret: Option<&[u8]>,
    previous_shared_secret: Option<&[u8]>,
) -> northstar_abuse_application::guard::AbuseGuard {
    northstar_abuse_application::guard::AbuseGuard::new_persistent_for_deployment(
        config,
        std::sync::Arc::new(
            northstar_abuse_postgres::persistence::PostgresAbusePersistence::new(
                pool,
                WorkflowAbuseEffects,
            ),
        ),
        shared_secret,
        previous_shared_secret,
        false,
        Some(DateTime::<Utc>::MAX_UTC),
    )
}
