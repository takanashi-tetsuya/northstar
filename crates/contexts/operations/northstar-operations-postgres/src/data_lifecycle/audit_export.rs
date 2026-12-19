//! Paginated export of an audit log snapshot.

use super::{
    chain_next, hash_optional_timestamp, hex, require_admin, AuditExport, AuditExportCursor,
    AuditExportEntry, LegalHoldError, GOVERNANCE_EXPORT_LEASE_SECONDS, MAX_GOVERNANCE_EXPORT_ROWS,
};
use anyhow::Context;
use northstar_time::{DateTime, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

pub(super) fn audit_chain_genesis(
    export_id: Uuid,
    actor_id: Uuid,
    snapshot_at: DateTime<Utc>,
    snapshot_max_id: i64,
    start: Option<DateTime<Utc>>,
    end: Option<DateTime<Utc>>,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"northstar/audit-export/v2\0");
    hasher.update(export_id.as_bytes());
    hasher.update(actor_id.as_bytes());
    hasher.update(snapshot_at.timestamp_micros().to_be_bytes());
    hasher.update(snapshot_max_id.to_be_bytes());
    hash_optional_timestamp(&mut hasher, start);
    hash_optional_timestamp(&mut hasher, end);
    hasher.finalize().into()
}

#[derive(Serialize)]
struct AuditHashPayload<'a> {
    id: i64,
    actor_id: Option<Uuid>,
    action: &'a str,
    target: Option<&'a str>,
    details: &'a serde_json::Value,
    ip_address: Option<&'a str>,
    request_id: Option<Uuid>,
    operation_id: Option<Uuid>,
    created_at: DateTime<Utc>,
}

/// Truncate to the microsecond precision PostgreSQL stores.
pub(super) fn postgres_precision(value: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp_micros(value.timestamp_micros()).unwrap_or(value)
}

pub(super) const AUDIT_EXPORT_PAGE_SQL: &str = r#"
SELECT id,actor_id,action,target,details,ip_address::TEXT AS ip_address,
       request_id,operation_id,created_at
  FROM audit_log
 WHERE ($1::TIMESTAMPTZ IS NULL OR created_at >= $1)
   AND ($2::TIMESTAMPTZ IS NULL OR created_at < $2)
   AND id > $3 AND id <= $4
   AND NOT (
       action='data.audit.export'
       AND target IS NOT DISTINCT FROM $5::TEXT
   )
 ORDER BY id LIMIT $6
"#;

/// Produce one keyset page from a fixed high-water mark.  Initial creation
/// takes a short SHARE table lock so every previously allocated audit id has
/// either committed or rolled back before `snapshot_max_id` is chosen.  The
/// access event for this page is inserted afterwards and therefore cannot
/// enter its own export.
pub struct AuditExportPageRequest<'a> {
    pub actor_id: Uuid,
    /// The actor's own API session bearer; migration 0236 binds every
    /// export capability to it.
    pub session_token: &'a str,
    pub start: Option<DateTime<Utc>>,
    pub end: Option<DateTime<Utc>>,
    pub max_rows: i64,
    pub initial_export_id: Uuid,
    pub continuation: Option<AuditExportCursor>,
    pub access_request_id: Uuid,
}

pub async fn export_audit_log_page_in_tx(
    transaction: &mut Transaction<'_, Postgres>,
    request: AuditExportPageRequest<'_>,
) -> std::result::Result<AuditExport, LegalHoldError> {
    let AuditExportPageRequest {
        actor_id,
        session_token,
        start,
        end,
        max_rows,
        initial_export_id,
        continuation,
        access_request_id,
    } = request;
    let max_rows = max_rows.clamp(1, MAX_GOVERNANCE_EXPORT_ROWS);
    // The lease stores PostgreSQL microseconds, and the cursor binds the same
    // precision. Compare and bind the client filter at it too, or a filter
    // with sub-microsecond digits can never continue its own export.
    let start = start.map(postgres_precision);
    let end = end.map(postgres_precision);
    require_admin(transaction, actor_id).await?;
    if start.zip(end).is_some_and(|(start, end)| start >= end) {
        return Err(LegalHoldError::Invalid);
    }
    let (export_id, snapshot_at, snapshot_max_id, expires_at, after_id, mut previous) =
        if let Some(cursor) = continuation {
            let database_now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
                .fetch_one(&mut **transaction)
                .await
                .map_err(|error| LegalHoldError::Internal(error.into()))?;
            // Migration 0210: the capability locks the lease FOR UPDATE only
            // for the enabled administrator who opened it.
            let lease = sqlx::query(
                "SELECT lease_filter_start,lease_filter_end,lease_snapshot_at,
                        lease_snapshot_max_id,lease_expires_at,lease_completed_at
                   FROM northstar_governance_export_lease_lock($1,$2,'audit',$3)",
            )
            .bind(actor_id)
            .bind(cursor.export_id)
            .bind(session_token)
            .fetch_optional(&mut **transaction)
            .await
            .map_err(|error| LegalHoldError::Internal(error.into()))?
            .ok_or(LegalHoldError::InvalidCursor)?;
            let lease_snapshot: DateTime<Utc> = lease.get("lease_snapshot_at");
            let lease_max: Option<i64> = lease.get("lease_snapshot_max_id");
            let lease_max = lease_max.ok_or(LegalHoldError::InvalidCursor)?;
            let lease_expires: DateTime<Utc> = lease.get("lease_expires_at");
            if lease.get::<Option<DateTime<Utc>>, _>("lease_filter_start") != start
                || lease.get::<Option<DateTime<Utc>>, _>("lease_filter_end") != end
                || lease_snapshot != cursor.snapshot_at
                || lease_max != cursor.snapshot_max_id
                || cursor.after_id < 0
                || cursor.after_id > lease_max
                || lease
                    .get::<Option<DateTime<Utc>>, _>("lease_completed_at")
                    .is_some()
                || database_now >= lease_expires
            {
                return Err(LegalHoldError::InvalidCursor);
            }
            (
                cursor.export_id,
                lease_snapshot,
                lease_max,
                lease_expires,
                cursor.after_id,
                cursor.chain_root,
            )
        } else {
            // Migration 0210: the capability serializes initial exporters on
            // the advisory lock, takes the audit_log SHARE barrier of 0201
            // (held for this bounded first page, so no uncommitted lower-id
            // row can enter a later continuation snapshot), and only then
            // chooses the snapshot time, the high-water mark and the expiry.
            let lease = sqlx::query(
                "SELECT lease_snapshot_at,lease_snapshot_max_id,lease_expires_at
                   FROM northstar_audit_export_lease_open($1,$2,$3,$4,$5,$6)",
            )
            .bind(actor_id)
            .bind(initial_export_id)
            .bind(start)
            .bind(end)
            .bind(GOVERNANCE_EXPORT_LEASE_SECONDS as i32)
            .bind(session_token)
            .fetch_optional(&mut **transaction)
            .await
            .map_err(|error| LegalHoldError::Internal(error.into()))?
            .ok_or(LegalHoldError::Forbidden)?;
            let snapshot_at: DateTime<Utc> = lease.get("lease_snapshot_at");
            let snapshot_max_id: i64 = lease.get("lease_snapshot_max_id");
            let expires_at: DateTime<Utc> = lease.get("lease_expires_at");
            (
                initial_export_id,
                snapshot_at,
                snapshot_max_id,
                expires_at,
                0,
                audit_chain_genesis(
                    initial_export_id,
                    actor_id,
                    snapshot_at,
                    snapshot_max_id,
                    start,
                    end,
                ),
            )
        };
    let chain_start = previous;
    sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_audit_log_append($1,'data.audit.export',$2,$3,$4,NULL)",
    )
    .bind(actor_id)
    .bind(export_id.to_string())
    .bind(serde_json::json!({
        "export_id":export_id,"start":start,"end":end,"max_rows":max_rows,
        "after_id":after_id,"snapshot_at":snapshot_at,
        "snapshot_max_id":snapshot_max_id
    }))
    .bind(access_request_id)
    .fetch_one(&mut **transaction)
    .await
    .and_then(northstar_postgres::audit_log_appended)
    .map_err(|error| LegalHoldError::Internal(error.into()))?;
    let rows = sqlx::query(AUDIT_EXPORT_PAGE_SQL)
        .bind(start)
        .bind(end)
        .bind(after_id)
        .bind(snapshot_max_id)
        // The high-water mark already excludes normally allocated access-event
        // IDs.  Binding the fresh export UUID here makes that invariant explicit
        // even if a database owner has moved the sequence behind existing rows.
        .bind(export_id.to_string())
        .bind(max_rows + 1)
        .fetch_all(&mut **transaction)
        .await
        .map_err(|error| LegalHoldError::Internal(error.into()))?;
    let has_more = rows.len() as i64 > max_rows;
    let mut entries = Vec::with_capacity(rows.len().min(max_rows as usize));
    for row in rows.into_iter().take(max_rows as usize) {
        let id = row.get("id");
        let actor_id = row.get("actor_id");
        let action: String = row.get("action");
        let target: Option<String> = row.get("target");
        let details: serde_json::Value = row.get("details");
        let ip_address: Option<String> = row.get("ip_address");
        let request_id = row.get("request_id");
        let operation_id = row.get("operation_id");
        let created_at = row.get("created_at");
        let payload = serde_json::to_vec(&AuditHashPayload {
            id,
            actor_id,
            action: &action,
            target: target.as_deref(),
            details: &details,
            ip_address: ip_address.as_deref(),
            request_id,
            operation_id,
            created_at,
        })
        .context("could not canonicalize audit export row")
        .map_err(LegalHoldError::Internal)?;
        let next = chain_next(previous, &payload);
        entries.push(AuditExportEntry {
            id,
            actor_id,
            action,
            target,
            details,
            ip_address,
            request_id,
            operation_id,
            created_at,
            previous_hash: hex(&previous),
            entry_hash: hex(&next),
        });
        previous = next;
    }
    if !has_more {
        let completed: Option<bool> = sqlx::query_scalar(
            "SELECT northstar_governance_export_lease_complete($1,$2,'audit',$3)",
        )
        .bind(actor_id)
        .bind(export_id)
        .bind(session_token)
        .fetch_one(&mut **transaction)
        .await
        .map_err(|error| LegalHoldError::Internal(error.into()))?;
        if completed != Some(true) {
            return Err(LegalHoldError::InvalidCursor);
        }
    }
    let next = if has_more {
        Some(AuditExportCursor {
            export_id,
            after_id: entries.last().map(|entry| entry.id).ok_or_else(|| {
                LegalHoldError::Internal(anyhow::anyhow!(
                    "audit page has continuation without a boundary"
                ))
            })?,
            snapshot_max_id,
            snapshot_at,
            chain_root: previous,
        })
    } else {
        None
    };
    Ok(AuditExport {
        format: "northstar-audit-chain-v2",
        export_id,
        exported_at: sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut **transaction)
            .await
            .map_err(|error| LegalHoldError::Internal(error.into()))?,
        snapshot_at,
        snapshot_max_id,
        lease_expires_at: expires_at,
        first_id: entries.first().map(|entry| entry.id),
        last_id: entries.last().map(|entry| entry.id),
        entries,
        chain_start_sha256: hex(&chain_start),
        chain_root_sha256: hex(&previous),
        complete: !has_more,
        truncated: has_more,
        next,
    })
}
