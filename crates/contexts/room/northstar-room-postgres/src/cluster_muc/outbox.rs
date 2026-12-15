//! Cluster MUC outbox claim, settlement, dead-letter and housekeeping persistence.

use super::*;
use northstar_room_application::cluster_muc_delivery_item::ItemAdmission;

/// Claim a bounded ordered batch for this exact node.  A later event for a
/// room cannot pass an earlier pending event, while equal-sequence audience
/// rows may be processed concurrently.
pub async fn claim_cluster_muc_outbox(
    pool: &PgPool,
    node_id: &str,
    limit: i64,
    lease: Duration,
) -> Result<Vec<ClusterMucOutboxDelivery>> {
    validate_node_id(node_id)?;
    let lease_seconds = i64::try_from(lease.as_secs()).context("outbox lease too large")?;
    anyhow::ensure!(
        (5..=300).contains(&lease_seconds),
        "invalid MUC outbox lease"
    );
    let claim_token = Uuid::new_v4();
    let rows = sqlx::query("SELECT * FROM northstar_cluster_muc_outbox_claim($1,$2,$3,$4)")
        .bind(node_id)
        .bind(limit.clamp(1, MAX_CLAIM_BATCH))
        .bind(claim_token)
        .bind(i32::try_from(lease_seconds).context("outbox lease too large")?)
        .fetch_all(pool)
        .await?;
    Ok(rows
        .into_iter()
        .map(|row| ClusterMucOutboxDelivery {
            delivery_id: row.get("delivery_id"),
            operation_id: row.get("operation_id"),
            room_id: row.get("room_id"),
            room_epoch: row.get("room_epoch"),
            event_sequence: row.get("event_sequence"),
            event_id: row.get("event_id"),
            audience_kind: row.get("audience_kind"),
            target_node_id: row.get("target_node_id"),
            recipient_full_jid: row.get("recipient_full_jid"),
            recipient_nick: row.get("recipient_nick"),
            recipient_occupant_incarnation: row.get("recipient_occupant_incarnation"),
            recipient_occupancy_epoch: row.get("recipient_occupancy_epoch"),
            recipient_connection_uuid: row.get("recipient_connection_uuid"),
            recipient_connection_epoch: row.get("recipient_connection_epoch"),
            payload: row.get("payload"),
            payload_digest: row.get("payload_digest"),
            attempt_count: row.get("attempt_count"),
            claim_token,
            handoff_version: row.get("handoff_version"),
        })
        .collect())
}

pub async fn ack_cluster_muc_outbox(
    pool: &PgPool,
    delivery_id: Uuid,
    claim_token: Uuid,
) -> Result<bool> {
    let acknowledged: Option<bool> =
        sqlx::query_scalar("SELECT northstar_cluster_muc_outbox_ack($1,$2)")
            .bind(delivery_id)
            .bind(claim_token)
            .fetch_one(pool)
            .await?;
    acknowledged.context("MUC outbox acknowledgement arguments were rejected")
}

pub async fn renew_cluster_muc_outbox_claim(
    pool: &PgPool,
    delivery: &ClusterMucOutboxDelivery,
    lease: Duration,
) -> Result<bool> {
    let seconds = i64::try_from(lease.as_secs()).context("MUC claim lease is too large")?;
    anyhow::ensure!(
        (5..=300).contains(&seconds),
        "invalid MUC claim renewal lease"
    );
    let renewed: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_cluster_muc_outbox_renew($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(delivery.delivery_id)
    .bind(delivery.claim_token)
    .bind(i32::try_from(seconds).context("MUC claim lease is too large")?)
    .bind(delivery.room_id)
    .bind(delivery.room_epoch)
    .bind(&delivery.target_node_id)
    .bind(delivery.recipient_occupant_incarnation)
    .bind(delivery.recipient_connection_uuid)
    .bind(delivery.recipient_connection_epoch)
    .bind(delivery.handoff_version)
    .fetch_one(pool)
    .await?;
    renewed.context("MUC claim renewal arguments were rejected")
}

fn validate_item_identity(ordinal: i32, stable_id: &str) -> Result<()> {
    anyhow::ensure!((0..64).contains(&ordinal), "invalid MUC delivery ordinal");
    anyhow::ensure!(
        !stable_id.is_empty() && stable_id.len() <= 128,
        "invalid MUC delivery item id"
    );
    Ok(())
}

pub async fn cluster_muc_delivery_item_completed(
    pool: &PgPool,
    delivery_id: Uuid,
    ordinal: i32,
    stable_id: &str,
) -> Result<bool> {
    validate_item_identity(ordinal, stable_id)?;
    let row: Option<(String, bool)> = sqlx::query_as(
        "SELECT stable_id,completed_at IS NOT NULL FROM cluster_muc_event_delivery_items
          WHERE delivery_id=$1 AND ordinal=$2",
    )
    .bind(delivery_id)
    .bind(ordinal)
    .fetch_optional(pool)
    .await?;
    item_completed(row, stable_id)
}

fn item_completed(row: Option<(String, bool)>, stable_id: &str) -> Result<bool> {
    let Some((stored_id, completed)) = row else {
        return Ok(false);
    };
    anyhow::ensure!(
        stored_id == stable_id,
        "MUC delivery ordinal identity conflict"
    );
    Ok(completed)
}

pub async fn reserve_cluster_muc_delivery_item(
    pool: &PgPool,
    delivery: &ClusterMucOutboxDelivery,
    ordinal: i32,
    stable_id: &str,
) -> Result<ItemAdmission> {
    validate_item_identity(ordinal, stable_id)?;
    // The capability locks the exact live claim and returns no row when the
    // claim, its room incarnation, its target or its handoff has moved on.
    let row: Option<(String, bool)> = sqlx::query_as(
        "SELECT stable_id,completed
           FROM northstar_cluster_muc_delivery_item_reserve($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(delivery.delivery_id)
    .bind(delivery.claim_token)
    .bind(delivery.room_id)
    .bind(delivery.room_epoch)
    .bind(&delivery.target_node_id)
    .bind(delivery.recipient_occupant_incarnation)
    .bind(delivery.recipient_connection_uuid)
    .bind(delivery.recipient_connection_epoch)
    .bind(delivery.handoff_version)
    .bind(ordinal)
    .bind(stable_id)
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Ok(ItemAdmission::Stale);
    };
    Ok(if item_completed(Some(row), stable_id)? {
        ItemAdmission::Completed
    } else {
        ItemAdmission::Ready
    })
}

pub async fn complete_cluster_muc_delivery_item(
    pool: &PgPool,
    delivery: &ClusterMucOutboxDelivery,
    ordinal: i32,
    stable_id: &str,
) -> Result<bool> {
    let completed: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_cluster_muc_delivery_item_complete($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(delivery.delivery_id)
    .bind(delivery.claim_token)
    .bind(delivery.room_id)
    .bind(delivery.room_epoch)
    .bind(&delivery.target_node_id)
    .bind(delivery.recipient_occupant_incarnation)
    .bind(delivery.recipient_connection_uuid)
    .bind(delivery.recipient_connection_epoch)
    .bind(delivery.handoff_version)
    .bind(ordinal)
    .bind(stable_id)
    .fetch_one(pool)
    .await?;
    completed.context("MUC delivery item completion arguments were rejected")
}

pub async fn retry_cluster_muc_outbox(
    pool: &PgPool,
    delivery: &ClusterMucOutboxDelivery,
    error: &str,
) -> Result<bool> {
    let error = bounded_error(error);
    if delivery.attempt_count >= 16 {
        return dead_letter_cluster_muc_outbox(pool, delivery, &error).await;
    }
    let delay_seconds = 2_i32.saturating_pow(delivery.attempt_count.clamp(1, 10) as u32);
    let retried: Option<bool> =
        sqlx::query_scalar("SELECT northstar_cluster_muc_outbox_retry($1,$2,$3,$4)")
            .bind(delivery.delivery_id)
            .bind(delivery.claim_token)
            .bind(&error)
            .bind(delay_seconds)
            .fetch_one(pool)
            .await?;
    if retried.context("MUC outbox retry arguments were rejected")? {
        Ok(true)
    } else {
        dead_letter_cluster_muc_outbox(pool, delivery, &error).await
    }
}

pub async fn dead_letter_cluster_muc_outbox(
    pool: &PgPool,
    delivery: &ClusterMucOutboxDelivery,
    reason: &str,
) -> Result<bool> {
    let reason = bounded_error(reason);
    let moved: Option<bool> =
        sqlx::query_scalar("SELECT northstar_cluster_muc_outbox_dead_letter($1,$2,$3)")
            .bind(delivery.delivery_id)
            .bind(delivery.claim_token)
            .bind(&reason)
            .fetch_one(pool)
            .await?;
    moved.context("MUC outbox dead-letter arguments were rejected")
}

pub async fn cleanup_cluster_muc_dead_letters(pool: &PgPool, limit: i64) -> Result<u64> {
    let removed: Option<i64> =
        sqlx::query_scalar("SELECT northstar_cluster_muc_dead_letters_cleanup($1)")
            .bind(limit.clamp(1, 1000))
            .fetch_one(pool)
            .await?;
    Ok(removed
        .context("MUC dead-letter cleanup arguments were rejected")?
        .max(0) as u64)
}

/// Remove MUC operation history and destroyed room incarnations after the
/// bounded online-recovery horizon. PostgreSQL rejects cleanup of live legal
/// holds and any operation which still has an outbox/dead-letter projection.
pub async fn cleanup_cluster_muc_history(
    pool: &PgPool,
    retention_days: i64,
    limit: i64,
) -> Result<(u64, u64)> {
    // The SQL function intentionally accepts INTEGER so callers cannot submit
    // unbounded retention or batch values.  Bind that exact PostgreSQL type;
    // binding Rust i64 values resolves the overload as (BIGINT, BIGINT) and
    // PostgreSQL will not implicitly narrow them to INTEGER.
    let retention_days = i32::try_from(retention_days.clamp(30, 36_500))
        .context("cluster MUC history retention exceeds i32")?;
    let limit = i32::try_from(limit.clamp(1, 1_000))
        .context("cluster MUC history cleanup limit exceeds i32")?;
    let (operations, rooms): (i64, i64) = sqlx::query_as(
        "SELECT operations_removed,rooms_removed
           FROM northstar_purge_cluster_muc_history($1,$2)",
    )
    .bind(retention_days)
    .bind(limit)
    .fetch_one(pool)
    .await?;
    Ok((operations.max(0) as u64, rooms.max(0) as u64))
}

pub async fn dead_letter_expired_cluster_muc_outbox(pool: &PgPool, limit: i64) -> Result<u64> {
    let moved: Option<i64> =
        sqlx::query_scalar("SELECT northstar_cluster_muc_outbox_dead_letter_expired($1)")
            .bind(limit.clamp(1, 1000))
            .fetch_one(pool)
            .await?;
    Ok(moved
        .context("MUC outbox expiry arguments were rejected")?
        .max(0) as u64)
}

pub async fn cluster_muc_outbox_snapshot(pool: &PgPool) -> Result<ClusterMucOutboxSnapshot> {
    let row = sqlx::query(
        "SELECT COUNT(*)::BIGINT AS queued_rows,
                COUNT(*) FILTER (WHERE expires_at<=clock_timestamp())::BIGINT AS expired_rows,
                COUNT(*) FILTER (WHERE claim_token IS NOT NULL
                                  AND lease_until>clock_timestamp())::BIGINT AS claimed_rows,
                COALESCE(EXTRACT(EPOCH FROM clock_timestamp()-MIN(created_at)),0)::BIGINT
                    AS oldest_age_seconds,
                (SELECT COUNT(*)::BIGINT FROM cluster_muc_event_dead_letters)
                    AS dead_letter_rows
           FROM cluster_muc_event_outbox",
    )
    .fetch_one(pool)
    .await?;
    Ok(ClusterMucOutboxSnapshot {
        queued_rows: row.get("queued_rows"),
        expired_rows: row.get("expired_rows"),
        claimed_rows: row.get("claimed_rows"),
        dead_letter_rows: row.get("dead_letter_rows"),
        oldest_age_seconds: row.get("oldest_age_seconds"),
    })
}
