//! Legal hold creation, release, and audited listing.

use super::{require_admin, LegalHoldError, LegalHoldSummary, LegalHoldTarget, MAX_HOLD_TARGETS};
use sqlx::{Postgres, Row, Transaction};
use std::collections::HashSet;
use uuid::Uuid;

#[derive(Debug)]
pub struct CreateLegalHold<'a> {
    pub id: Uuid,
    pub title: &'a str,
    pub authority_reference: &'a str,
    pub reason: &'a str,
    pub targets: &'a [LegalHoldTarget],
    pub request_id: Uuid,
}

fn valid_hold_text(input: &CreateLegalHold<'_>) -> bool {
    !input.title.trim().is_empty()
        && input.title.len() <= 1_024
        && !input.authority_reference.trim().is_empty()
        && input.authority_reference.len() <= 2_048
        && !input.reason.trim().is_empty()
        && input.reason.len() <= 16_384
        && !input.targets.is_empty()
        && input.targets.len() <= MAX_HOLD_TARGETS
}

/// Create a typed hold with all of its targets through the reviewed
/// capability (migration 0209). The capability takes the SHARE barrier for
/// every controlled scope, row-locks each exact target FOR UPDATE and each
/// scope subject FOR KEY SHARE, and writes the hold and its targets in one
/// call, so a concurrent cleanup either finishes before the hold begins or
/// observes the committed scope. Runtime keeps the administrator and input
/// checks so it still answers before taking any lock; the capability checks
/// both again, and since migration 0236 also requires the actor's own live
/// API session bearer.
pub async fn create_legal_hold_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: Uuid,
    session_token: &str,
    input: &CreateLegalHold<'_>,
) -> std::result::Result<(), LegalHoldError> {
    require_admin(tx, actor_id).await?;
    if !valid_hold_text(input)
        || input.targets.iter().copied().collect::<HashSet<_>>().len() != input.targets.len()
    {
        return Err(LegalHoldError::Invalid);
    }
    let (target_kinds, target_ids): (Vec<&'static str>, Vec<Uuid>) = input
        .targets
        .iter()
        .map(|target| target_parts(*target))
        .unzip();
    let outcome: Option<String> =
        sqlx::query_scalar("SELECT northstar_legal_hold_create($1,$2,$3,$4,$5,$6,$7,$8,$9)")
            .bind(actor_id)
            .bind(input.id)
            .bind(input.title.trim())
            .bind(input.authority_reference.trim())
            .bind(input.reason.trim())
            .bind(input.request_id)
            .bind(&target_kinds)
            .bind(&target_ids)
            .bind(session_token)
            .fetch_one(&mut **tx)
            .await
            .map_err(|error| LegalHoldError::Internal(error.into()))?;
    match outcome.as_deref() {
        Some("created") => {}
        Some("forbidden") => return Err(LegalHoldError::Forbidden),
        Some("conflict") => return Err(LegalHoldError::Conflict),
        Some("not_found") => return Err(LegalHoldError::NotFound),
        None => return Err(LegalHoldError::Invalid),
        Some(other) => {
            return Err(LegalHoldError::Internal(anyhow::anyhow!(
                "unexpected legal hold create outcome {other}"
            )))
        }
    }
    sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_audit_log_append($1,'data.legal_hold.create',$2,$3,$4,NULL)",
    )
    .bind(actor_id)
    .bind(input.id.to_string())
    .bind(serde_json::json!({"target_count":input.targets.len(),"target_kinds":target_kinds}))
    .bind(input.request_id)
    .fetch_one(&mut **tx)
    .await
    .and_then(northstar_postgres::audit_log_appended)
    .map_err(|error| LegalHoldError::Internal(error.into()))?;
    Ok(())
}

/// The capability's kind name and the id of one hold target.
fn target_parts(target: LegalHoldTarget) -> (&'static str, Uuid) {
    match target {
        LegalHoldTarget::PersonalArchive(id) => ("personal_archive", id),
        LegalHoldTarget::MucArchive(id) => ("muc_archive", id),
        LegalHoldTarget::OfflineMessage(id) => ("offline_message", id),
        LegalHoldTarget::ReportEvidence(id) => ("report_evidence", id),
        LegalHoldTarget::PersonalArchiveOwner(id) => ("personal_archive_owner", id),
        LegalHoldTarget::MucArchiveRoom(id) => ("muc_archive_room", id),
        LegalHoldTarget::OfflineMessageRecipient(id) => ("offline_message_recipient", id),
        LegalHoldTarget::ReportEvidenceReport(id) => ("report_evidence_report", id),
    }
}

/// Release a hold. Migration 0236: the capability requires the actor's own
/// live API session bearer as well as an enabled administrator.
pub async fn release_legal_hold_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: Uuid,
    session_token: &str,
    hold_id: Uuid,
    reason: &str,
    request_id: Uuid,
) -> std::result::Result<(), LegalHoldError> {
    let outcome: String = sqlx::query_scalar("SELECT northstar_release_legal_hold($1,$2,$3,$4,$5)")
        .bind(actor_id)
        .bind(hold_id)
        .bind(reason)
        .bind(request_id)
        .bind(session_token)
        .fetch_one(&mut **tx)
        .await
        .map_err(|error| LegalHoldError::Internal(error.into()))?;
    match outcome.as_str() {
        "released" | "replayed" => Ok(()),
        "forbidden" => Err(LegalHoldError::Forbidden),
        "not_found" => Err(LegalHoldError::NotFound),
        "conflict" => Err(LegalHoldError::Conflict),
        "invalid" => Err(LegalHoldError::Invalid),
        unexpected => Err(LegalHoldError::Internal(anyhow::anyhow!(
            "database returned unknown legal-hold release outcome: {unexpected}"
        ))),
    }
}

/// The bounds of an audited legal hold listing, checked before the listing's transaction opens.
pub fn validate_legal_hold_listing(
    limit: i64,
    access_key_sha256: &str,
) -> std::result::Result<(), LegalHoldError> {
    if access_key_sha256.len() != 64
        || !access_key_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(LegalHoldError::Invalid);
    }
    if !(1..=100).contains(&limit) {
        return Err(LegalHoldError::Invalid);
    }
    Ok(())
}

/// Reading governance data is itself audited. The caller's repeatable-read
/// transaction gives the returned snapshot an exact audit boundary.
pub async fn list_legal_holds_audited_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: Uuid,
    active_only: bool,
    limit: i64,
    access_key_sha256: &str,
) -> std::result::Result<Vec<LegalHoldSummary>, LegalHoldError> {
    sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_audit_log_append($1,'data.legal_hold.view',NULL,$2,NULL,NULL)",
    )
    .bind(actor_id)
    .bind(serde_json::json!({
        "active_only":active_only,
        "limit":limit,
        "access_key_sha256":access_key_sha256
    }))
    .fetch_one(&mut **tx)
    .await
    .and_then(northstar_postgres::audit_log_appended)
    .map_err(|error| LegalHoldError::Internal(error.into()))?;
    let rows = sqlx::query(
        "SELECT hold.id,hold.title,hold.authority_reference,hold.reason,
                hold.created_by,hold.created_at,hold.released_by,hold.released_at,
                hold.release_reason,
                (SELECT COUNT(*) FROM (
                    SELECT archive_id FROM legal_hold_personal_archives WHERE hold_id=hold.id
                    UNION ALL SELECT message_id FROM legal_hold_muc_archives WHERE hold_id=hold.id
                    UNION ALL SELECT message_id FROM legal_hold_offline_messages WHERE hold_id=hold.id
                    UNION ALL SELECT evidence_id FROM legal_hold_report_evidence WHERE hold_id=hold.id
                    UNION ALL SELECT subject_id FROM legal_hold_scopes WHERE hold_id=hold.id
                ) targets)::BIGINT AS target_count
           FROM legal_holds hold
          WHERE (NOT $1 OR hold.released_at IS NULL)
          ORDER BY hold.created_at DESC,hold.id DESC LIMIT $2",
    )
    .bind(active_only)
    .bind(limit)
    .fetch_all(&mut **tx)
    .await
    .map_err(|error| LegalHoldError::Internal(error.into()))?;
    let output = rows
        .into_iter()
        .map(|row| LegalHoldSummary {
            id: row.get("id"),
            title: row.get("title"),
            authority_reference: row.get("authority_reference"),
            reason: row.get("reason"),
            created_by: row.get("created_by"),
            created_at: row.get("created_at"),
            released_by: row.get("released_by"),
            released_at: row.get("released_at"),
            release_reason: row.get("release_reason"),
            target_count: row.get("target_count"),
        })
        .collect();
    Ok(output)
}
