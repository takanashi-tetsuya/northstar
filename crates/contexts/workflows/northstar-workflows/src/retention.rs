use anyhow::{Context, Result};
use northstar_time::{DateTime, Duration, Utc};
use sqlx::PgPool;

pub use northstar_operations_application::maintenance_repositories::RetentionStore;

/// `0` deliberately means that automated deletion is disabled. It never
/// means "delete everything now", which keeps a missing/zero configuration
/// from becoming a destructive operation during an upgrade.
pub fn retention_cutoff(now: DateTime<Utc>, retention_days: i64) -> Option<DateTime<Utc>> {
    (retention_days > 0).then(|| now - Duration::days(retention_days))
}

pub fn retention_delete_sql(store: RetentionStore) -> &'static str {
    match store {
        // Migration 0198: the capability keeps the legal-hold guard.
        RetentionStore::PersonalMam => "SELECT northstar_personal_archive_expire_before($1,$2)",
        // Migration 0202: the capability keeps the legal-hold guard and the
        // one-day floor.
        RetentionStore::MucMam => "SELECT northstar_muc_archive_expire_before($1,$2)",
        RetentionStore::OfflineMessages => "SELECT northstar_offline_messages_expire_before($1,$2)",
        // Migration 0187: the capability waits for every projection to end
        // and never shortens the fixed 720-hour replay grace.
        RetentionStore::PersonalDeliveryAdmissions => {
            "SELECT northstar_personal_admissions_expire($1,$2)"
        }
    }
}

pub fn resolved_retention_delete_sql(store: RetentionStore) -> Option<&'static str> {
    match store {
        RetentionStore::PersonalMam => {
            Some("SELECT northstar_personal_archive_expire_by_policy($1,$2,$3)")
        }
        RetentionStore::MucMam => Some("SELECT northstar_muc_archive_expire_by_policy($1,$2,$3)"),
        RetentionStore::OfflineMessages => {
            Some("SELECT northstar_offline_messages_expire_by_policy($1,$2,$3)")
        }
        RetentionStore::PersonalDeliveryAdmissions => None,
    }
}

/// Delete at most one chronological batch. Each statement is its own short
/// transaction and uses `FOR UPDATE SKIP LOCKED`, so concurrent nodes or a
/// restarted maintenance worker cannot delete the same row or wait behind a
/// long-running cleanup transaction. The `(created_at, id)` migration indexes
/// prevent an unbounded table scan.
pub async fn purge_retention_batch(
    pool: &PgPool,
    store: RetentionStore,
    cutoff: DateTime<Utc>,
    batch_size: i64,
) -> Result<u64> {
    let batch_size = batch_size.clamp(1, 10_000);
    if matches!(
        store,
        RetentionStore::OfflineMessages | RetentionStore::PersonalMam | RetentionStore::MucMam
    ) {
        // Migrations 0197, 0198 and 0202: the capability keeps every claim,
        // transport and legal-hold guard and is bounded the same way.
        let expired: i64 = sqlx::query_scalar(retention_delete_sql(store))
            .bind(cutoff)
            .bind(batch_size)
            .fetch_one(pool)
            .await?;
        return Ok(u64::try_from(expired)?);
    }
    if store == RetentionStore::PersonalDeliveryAdmissions {
        let expired: Option<i64> = sqlx::query_scalar(retention_delete_sql(store))
            .bind(cutoff)
            .bind(batch_size)
            .fetch_one(pool)
            .await?;
        let expired = expired.context("personal admission expiry refused its batch")?;
        return Ok(u64::try_from(expired)?);
    }
    Ok(sqlx::query(retention_delete_sql(store))
        .bind(cutoff)
        .bind(batch_size)
        .execute(pool)
        .await?
        .rows_affected())
}

/// Resolve an owner/room policy at the same database snapshot that locks and
/// deletes the candidate. `global_days=0` means inherited cleanup is disabled,
/// but an explicit shorter user/room policy remains effective.
pub async fn purge_resolved_retention_batch(
    pool: &PgPool,
    store: RetentionStore,
    now: DateTime<Utc>,
    global_days: i64,
    batch_size: i64,
) -> Result<u64> {
    anyhow::ensure!(
        (0..=36_500).contains(&global_days),
        "invalid retention ceiling"
    );
    // Migrations 0197, 0198 and 0202: every resolved policy runs through a
    // capability that keeps the legal-hold and claim guards.
    if let Some(sql) = resolved_retention_delete_sql(store) {
        let expired: i64 = sqlx::query_scalar(sql)
            .bind(now)
            .bind(global_days)
            .bind(batch_size.clamp(1, 10_000))
            .fetch_one(pool)
            .await?;
        return Ok(u64::try_from(expired)?);
    }
    let Some(cutoff) = retention_cutoff(now, global_days) else {
        return Ok(0);
    };
    purge_retention_batch(pool, store, cutoff, batch_size).await
}
