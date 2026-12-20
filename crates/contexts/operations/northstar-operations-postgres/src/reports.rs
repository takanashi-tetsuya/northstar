use anyhow::{Context, Result};
use northstar_auth_core as auth;
pub use northstar_operations_application::reports::ReportEvidenceInput;
use sqlx::PgPool;
use sqlx::Row;
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum AppealCreateError {
    #[error("report cannot be appealed, is not resolved, or already has an appeal")]
    Conflict,
    #[error("appeal backend failed")]
    Internal(#[source] anyhow::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum ReportCreateError {
    #[error("report evidence is not an archived message owned by the reporter and associated with the reported JID")]
    InvalidEvidence(&'static str),
    #[error("report backend failed")]
    Internal(#[source] anyhow::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum ModerationUpdateError {
    #[error("moderation record does not exist")]
    NotFound,
    #[error("administrator authorization changed")]
    Unauthorized,
    #[error("moderation status transition is not allowed")]
    InvalidTransition,
    #[error("moderation backend failed")]
    Internal(#[source] anyhow::Error),
}

pub async fn moderation_counts_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<(i64, i64, i64)> {
    let pending_reports = sqlx::query_scalar(
        "SELECT COUNT(*) FROM abuse_reports WHERE status IN ('submitted','reviewing')",
    )
    .fetch_one(&mut **tx)
    .await?;
    let pending_appeals = sqlx::query_scalar(
        "SELECT COUNT(*) FROM abuse_appeals WHERE status IN ('submitted','reviewing')",
    )
    .fetch_one(&mut **tx)
    .await?;
    let active_invitations = sqlx::query_scalar(
        "SELECT COUNT(*) FROM invitation_tokens WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > NOW()) AND use_count < max_uses",
    )
    .fetch_one(&mut **tx)
    .await?;
    Ok((pending_reports, pending_appeals, active_invitations))
}

/// Purge a bounded batch of completed moderation cases. Evidence and appeals
/// cascade with the report; pending reports and pending/reviewing appeals are
/// never eligible. Audit rows intentionally remain as a content-free action
/// trail after the copied message material has expired.
///
/// Appeal creation and report-scope legal holds lock the report row without
/// changing it, so a single locking statement could delete a report whose
/// appeal or hold committed after that statement's snapshot but before the
/// row lock: PostgreSQL re-checks only an updated row. The first capability
/// therefore only locks candidates (migration 0208,
/// `northstar_abuse_moderation_purge_candidates`), and the second locks them
/// again and re-checks eligibility in a later statement, with a newer
/// snapshot, before it deletes (`northstar_abuse_moderation_purge_delete`).
pub async fn purge_resolved_moderation_batch(
    pool: &PgPool,
    retention_days: i64,
    batch_size: i64,
) -> Result<u64> {
    if batch_size <= 0 {
        return Ok(0);
    }
    // Migration 0218 accepts 0 (no ceiling) or 30..=36500 days, the floor
    // of a per-user moderation_evidence_days policy; fail loudly here rather
    // than let the capabilities return an empty batch.
    anyhow::ensure!(
        retention_days == 0 || (30..=36_500).contains(&retention_days),
        "moderation retention ceiling must be 0 or between 30 and 36500 days"
    );
    let mut tx = pool.begin().await?;
    let candidates = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM northstar_abuse_moderation_purge_candidates($1,$2)",
    )
    .bind(retention_days)
    .bind(batch_size.min(10_000))
    .fetch_all(&mut *tx)
    .await?;
    let deleted = delete_locked_moderation_candidates(&mut tx, retention_days, &candidates).await?;
    tx.commit().await?;
    Ok(deleted)
}

/// Delete the locked purge candidates that are still eligible in a snapshot
/// taken after their row locks. Every appeal or report-scope hold that raced
/// the candidate snapshot committed before the candidate row lock was
/// granted, and later ones wait for this transaction.
async fn delete_locked_moderation_candidates(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    retention_days: i64,
    candidates: &[Uuid],
) -> Result<u64> {
    if candidates.is_empty() {
        return Ok(0);
    }
    let deleted: Option<i64> =
        sqlx::query_scalar("SELECT northstar_abuse_moderation_purge_delete($1,$2)")
            .bind(retention_days)
            .bind(candidates)
            .fetch_one(&mut **tx)
            .await?;
    let deleted = deleted.context("moderation purge rejected its candidate batch")?;
    Ok(u64::try_from(deleted).unwrap_or_default())
}

/// Re-check and delete moderation purge candidates chosen from an older
/// snapshot, as the second purge statement does after its row locks.
#[cfg(feature = "test-support")]
pub async fn delete_moderation_purge_candidates_for_test(
    pool: &PgPool,
    retention_days: i64,
    candidates: &[Uuid],
) -> Result<u64> {
    let mut tx = pool.begin().await?;
    let deleted = delete_locked_moderation_candidates(&mut tx, retention_days, candidates).await?;
    tx.commit().await?;
    Ok(deleted)
}

#[allow(clippy::too_many_arguments)]
pub async fn create_invitation_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor_id: Uuid,
    session_token: &str,
    id: Uuid,
    token: &str,
    label: &str,
    max_uses: i32,
    expires_in_hours: Option<i32>,
    request_id: Option<Uuid>,
) -> Result<()> {
    anyhow::ensure!(
        token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_alphanumeric()),
        "invalid invitation token"
    );
    anyhow::ensure!(
        !label.is_empty()
            && label.len() <= 512
            && label.chars().count() <= 128
            && label.chars().all(|character| {
                let code = character as u32;
                !(code <= 0x1f
                    || (0x7f..=0x9f).contains(&code)
                    || (0x202a..=0x202e).contains(&code))
            }),
        "invalid invitation label"
    );
    anyhow::ensure!(
        (1..=100_000).contains(&max_uses),
        "invalid invitation use limit"
    );
    anyhow::ensure!(
        expires_in_hours.is_none_or(|hours| (1..=8760).contains(&hours)),
        "invalid invitation expiry"
    );
    // Migration 0177: the capability re-checks these bounds, share-locks the
    // enabled administrator already authorized in `tx`, and writes the
    // invitation with its audit row. The runtime role cannot write
    // `invitation_tokens` itself. Migration 0237 also requires one of the
    // administrator's own live API session bearers.
    let created = sqlx::query_scalar::<_, bool>(
        "SELECT northstar_invitation_create($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(actor_id)
    .bind(id)
    .bind(auth::token_hash(token))
    .bind(label)
    .bind(max_uses)
    .bind(expires_in_hours)
    .bind(request_id)
    .bind(session_token)
    .fetch_one(&mut **tx)
    .await?;
    anyhow::ensure!(
        created,
        "invitation creation requires an enabled administrator"
    );
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvitationRevokeOutcome {
    Revoked,
    AlreadyRevoked,
    NotFound,
}

pub async fn revoke_invitation_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor_id: Uuid,
    session_token: &str,
    id: Uuid,
    request_id: Option<Uuid>,
) -> Result<InvitationRevokeOutcome> {
    // Migration 0177: the capability share-locks the enabled administrator,
    // locks the invitation, revokes it at most once and audits the outcome.
    // Migration 0237 also requires the administrator's own live bearer.
    let outcome =
        sqlx::query_scalar::<_, Option<String>>("SELECT northstar_invitation_revoke($1,$2,$3,$4)")
            .bind(actor_id)
            .bind(id)
            .bind(request_id)
            .bind(session_token)
            .fetch_one(&mut **tx)
            .await?;
    match outcome.as_deref() {
        Some("revoked") => Ok(InvitationRevokeOutcome::Revoked),
        Some("already_revoked") => Ok(InvitationRevokeOutcome::AlreadyRevoked),
        Some("not_found") => Ok(InvitationRevokeOutcome::NotFound),
        None => anyhow::bail!("invitation revocation requires an enabled administrator"),
        Some(other) => anyhow::bail!("invitation revocation returned unknown outcome {other}"),
    }
}

#[cfg(any(test, feature = "test-support"))]
pub async fn create_report(
    pool: &PgPool,
    reporter_id: Uuid,
    session_token: &str,
    reported_jid: &str,
    category: &str,
    description: &str,
    evidence: &[ReportEvidenceInput],
) -> std::result::Result<Uuid, ReportCreateError> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|error| ReportCreateError::Internal(error.into()))?;
    let id = create_report_in_tx(
        &mut tx,
        reporter_id,
        session_token,
        reported_jid,
        category,
        description,
        evidence,
        None,
    )
    .await?;
    tx.commit()
        .await
        .map_err(|error| ReportCreateError::Internal(error.into()))?;
    Ok(id)
}

struct ArchivedEvidence {
    peer_jid: String,
    stanza: String,
    encrypted: bool,
    stanza_id: Option<String>,
}

const VISIBLE_REPORT_EVIDENCE: &str =
    "FROM message_archive ma WHERE ma.owner_id=$1 AND ma.id=ANY($2)
     AND NOT EXISTS (SELECT 1 FROM mix_source_retractions f
         WHERE f.source_by=ma.source_by AND f.target_stanza_id=ma.source_stanza_id
           AND f.first_for_target)
     AND NOT EXISTS (SELECT 1 FROM personal_archive_display_changes d
                     WHERE d.archive_id=ma.id)
     ORDER BY ma.id";

#[allow(clippy::too_many_arguments)]
pub async fn create_report_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    reporter_id: Uuid,
    session_token: &str,
    reported_jid: &str,
    category: &str,
    description: &str,
    evidence: &[ReportEvidenceInput],
    request_id: Option<Uuid>,
) -> std::result::Result<Uuid, ReportCreateError> {
    if evidence.is_empty() || evidence.len() > 20 {
        return Err(ReportCreateError::InvalidEvidence(
            "a report carries between 1 and 20 pieces of evidence",
        ));
    }
    let mut unique = HashSet::with_capacity(evidence.len());
    if evidence.iter().any(|item| !unique.insert(item.archive_id)) {
        return Err(ReportCreateError::InvalidEvidence(
            "archive_id is duplicated",
        ));
    }
    let archive_ids = evidence
        .iter()
        .map(|item| item.archive_id)
        .collect::<Vec<_>>();
    let read_committed: bool =
        sqlx::query_scalar("SELECT current_setting('transaction_isolation') = 'read committed'")
            .fetch_one(&mut **tx)
            .await
            .map_err(|error| ReportCreateError::Internal(error.into()))?;
    if !read_committed {
        return Err(ReportCreateError::Internal(anyhow::anyhow!(
            "report evidence intake requires READ COMMITTED"
        )));
    }
    // Migration 0198: the capability applies the same visibility filter.
    let locked = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM northstar_personal_archive_lock_report_evidence($1,$2)",
    )
    .bind(reporter_id)
    .bind(&archive_ids)
    .fetch_all(&mut **tx)
    .await
    .map_err(|error| ReportCreateError::Internal(error.into()))?;
    if locked.len() != evidence.len() {
        return Err(ReportCreateError::InvalidEvidence(
            "archive_id is not owned by the reporter",
        ));
    }
    // A held-display writer can commit an overlay without updating the
    // tuple that the locking statement waited for. Check visibility again
    // in the fresh READ COMMITTED snapshot before fetching any payload.
    let payload_sql = format!(
        "SELECT ma.id,ma.peer_jid,ma.stanza,ma.encrypted,ma.stanza_id {VISIBLE_REPORT_EVIDENCE}"
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(payload_sql.as_str()))
        .bind(reporter_id)
        .bind(&locked)
        .fetch_all(&mut **tx)
        .await
        .map_err(|error| ReportCreateError::Internal(error.into()))?;
    if rows.len() != evidence.len() {
        return Err(ReportCreateError::InvalidEvidence(
            "archive_id is not owned by the reporter",
        ));
    }
    let mut archives = rows
        .into_iter()
        .map(|archive| {
            (
                archive.get::<Uuid, _>("id"),
                ArchivedEvidence {
                    peer_jid: archive.get("peer_jid"),
                    stanza: archive.get("stanza"),
                    encrypted: archive.get("encrypted"),
                    stanza_id: archive.get("stanza_id"),
                },
            )
        })
        .collect::<HashMap<_, _>>();
    let mut snapshots = Vec::with_capacity(evidence.len());
    for item in evidence {
        let archive =
            archives
                .remove(&item.archive_id)
                .ok_or(ReportCreateError::InvalidEvidence(
                    "archive_id is not owned by the reporter",
                ))?;
        let peer_jid = archive.peer_jid;
        if northstar_xmpp_types::jid::canonical_bare_key(&peer_jid)
            .ok()
            .as_deref()
            != Some(reported_jid)
        {
            return Err(ReportCreateError::InvalidEvidence(
                "archive_id is not associated with the reported JID",
            ));
        }
        let archive_client_id = archive.stanza_id;
        if item
            .client_message_id
            .as_ref()
            .is_some_and(|asserted| archive_client_id.as_deref() != Some(asserted.as_str()))
        {
            return Err(ReportCreateError::InvalidEvidence(
                "client_message_id does not match the archive",
            ));
        }
        let (sender_jid, body_text, _source) =
            evidence_from_archive(&archive.stanza, archive.encrypted, &item.body_text)?;
        snapshots.push((item.archive_id, sender_jid, body_text));
    }
    // Migration 0208: the capability re-checks the bounds, that the reporter
    // is enabled, and that every archive row is still the reporter's own
    // visible message (share-locking it again in a newer snapshot), then
    // derives the digest, client message id, timestamp, encryption flag and
    // evidence source from that row and writes the report, its evidence in
    // this order and the audit row. The sender and body come from the stanza
    // parsed above. Migration 0246 also requires the reporter's own live API
    // session bearer; the REST admission has already checked it, so a refusal
    // here means the session ended within this request.
    let id = Uuid::new_v4();
    let archive_ids = snapshots.iter().map(|item| item.0).collect::<Vec<_>>();
    let sender_jids = snapshots
        .iter()
        .map(|item| item.1.clone())
        .collect::<Vec<_>>();
    let bodies = snapshots.into_iter().map(|item| item.2).collect::<Vec<_>>();
    let created: Option<bool> =
        sqlx::query_scalar("SELECT northstar_abuse_report_create($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)")
            .bind(reporter_id)
            .bind(id)
            .bind(reported_jid)
            .bind(category)
            .bind(description)
            .bind(&archive_ids)
            .bind(&sender_jids)
            .bind(&bodies)
            .bind(request_id)
            .bind(session_token)
            .fetch_one(&mut **tx)
            .await
            .map_err(|error| ReportCreateError::Internal(error.into()))?;
    match created {
        Some(true) => Ok(id),
        Some(false) => Err(ReportCreateError::InvalidEvidence(
            "archive_id is not owned by the reporter",
        )),
        None => Err(ReportCreateError::InvalidEvidence(
            "report or evidence is outside the stored bounds",
        )),
    }
}

fn evidence_from_archive(
    stanza: &str,
    encrypted: bool,
    submitted_body: &str,
) -> std::result::Result<(String, String, &'static str), ReportCreateError> {
    let document = roxmltree::Document::parse(stanza)
        .map_err(|_| ReportCreateError::InvalidEvidence("archived stanza is not valid XML"))?;
    let root = document.root_element();
    if root.tag_name().name() != "message" {
        return Err(ReportCreateError::InvalidEvidence(
            "archive_id does not reference a message stanza",
        ));
    }
    let sender = root
        .attribute("from")
        .ok_or(ReportCreateError::InvalidEvidence(
            "archived message has no authoritative sender",
        ))?;
    let sender = northstar_xmpp_types::jid::canonicalize(sender)
        .map_err(|_| ReportCreateError::InvalidEvidence("archived message sender is invalid"))?;
    if encrypted {
        return Ok((
            sender,
            submitted_body.to_owned(),
            "user_decrypted_omemo_unverified",
        ));
    }
    let body = root
        .children()
        .find(|child| {
            child.is_element()
                && child.tag_name().name() == "body"
                && matches!(child.tag_name().namespace(), None | Some("jabber:client"))
        })
        .and_then(|body| body.text())
        .filter(|body| !body.trim().is_empty())
        .ok_or(ReportCreateError::InvalidEvidence(
            "plaintext archive has no message body",
        ))?;
    Ok((sender, body.to_owned(), "server_verified_plaintext"))
}

#[cfg(any(test, feature = "test-support"))]
pub async fn create_appeal(
    pool: &PgPool,
    report_id: Uuid,
    appellant_id: Uuid,
    session_token: &str,
    reason: &str,
) -> std::result::Result<Uuid, AppealCreateError> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|error| AppealCreateError::Internal(error.into()))?;
    let id = create_appeal_in_tx(
        &mut tx,
        report_id,
        appellant_id,
        session_token,
        reason,
        None,
    )
    .await?;
    tx.commit()
        .await
        .map_err(|error| AppealCreateError::Internal(error.into()))?;
    Ok(id)
}

pub async fn create_appeal_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    report_id: Uuid,
    appellant_id: Uuid,
    session_token: &str,
    reason: &str,
    request_id: Option<Uuid>,
) -> std::result::Result<Uuid, AppealCreateError> {
    // Migration 0208: the capability checks the enabled appellant, locks the
    // report, requires a resolved report filed by the appellant with no
    // appeal yet, and writes the appeal with its audit row. Migration 0246:
    // the appellant presents its own live API session bearer.
    let id = Uuid::new_v4();
    let created: Option<bool> =
        sqlx::query_scalar("SELECT northstar_abuse_appeal_create($1,$2,$3,$4,$5,$6)")
            .bind(report_id)
            .bind(appellant_id)
            .bind(id)
            .bind(reason)
            .bind(request_id)
            .bind(session_token)
            .fetch_one(&mut **tx)
            .await
            .map_err(|error| AppealCreateError::Internal(error.into()))?;
    match created {
        Some(true) => Ok(id),
        Some(false) => Err(AppealCreateError::Conflict),
        None => Err(AppealCreateError::Internal(anyhow::anyhow!(
            "appeal reason is outside the stored bounds"
        ))),
    }
}

pub async fn admin_update_report_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: Uuid,
    actor_id: Uuid,
    session_token: &str,
    status: &str,
    resolution: &str,
    request_id: Uuid,
) -> std::result::Result<(), ModerationUpdateError> {
    update_moderation_record_in_tx(
        tx,
        ModerationKind::Report,
        id,
        actor_id,
        session_token,
        status,
        resolution,
        Some(request_id),
    )
    .await
}

pub async fn admin_update_appeal_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: Uuid,
    actor_id: Uuid,
    session_token: &str,
    status: &str,
    resolution: &str,
    request_id: Uuid,
) -> std::result::Result<(), ModerationUpdateError> {
    update_moderation_record_in_tx(
        tx,
        ModerationKind::Appeal,
        id,
        actor_id,
        session_token,
        status,
        resolution,
        Some(request_id),
    )
    .await
}

#[derive(Clone, Copy)]
pub enum ModerationKind {
    Report,
    Appeal,
}

#[allow(clippy::too_many_arguments)]
pub async fn update_moderation_record_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    kind: ModerationKind,
    id: Uuid,
    actor_id: Uuid,
    session_token: &str,
    status: &str,
    resolution: &str,
    request_id: Option<Uuid>,
) -> std::result::Result<(), ModerationUpdateError> {
    // Migration 0208: the capability checks that the actor is an enabled
    // administrator, locks the record, applies the moderation state rules
    // and writes the change and its audit row; a missing record or a refused
    // transition is audited too. An empty result means the actor is not an
    // enabled administrator holding the presented live API session bearer
    // (migration 0237), or the input is outside the stored bounds.
    let outcome = sqlx::query_as::<_, (String, Option<String>)>(
        "SELECT outcome,previous_status FROM northstar_abuse_moderation_update($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(match kind {
        ModerationKind::Report => "report",
        ModerationKind::Appeal => "appeal",
    })
    .bind(id)
    .bind(actor_id)
    .bind(status)
    .bind(resolution)
    .bind(request_id)
    .bind(session_token)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| ModerationUpdateError::Internal(error.into()))?;
    match outcome {
        None => Err(ModerationUpdateError::Unauthorized),
        Some((outcome, _)) => match outcome.as_str() {
            "updated" => Ok(()),
            "not_found" => Err(ModerationUpdateError::NotFound),
            "invalid_transition" => Err(ModerationUpdateError::InvalidTransition),
            other => Err(ModerationUpdateError::Internal(anyhow::anyhow!(
                "moderation update returned unknown outcome {other}"
            ))),
        },
    }
}

#[cfg(test)]
#[path = "reports_tests.rs"]
mod tests;
