use super::*;
use northstar_delivery_core::{recipient_delivery_identity, RecipientDeliveryIdentity};
use northstar_session_application::replay::{ReplayPreparation, ReplayRoute};

pub(super) async fn lock_account(
    transaction: &mut Transaction<'_, Postgres>,
    recipient_id: Uuid,
    auth_generation: northstar_session_application::AuthGeneration,
) -> Result<bool> {
    Ok(
        sqlx::query_scalar("SELECT northstar_lock_auth_generation($1,$2)")
            .bind(recipient_id)
            .bind(auth_generation.get())
            .fetch_one(&mut **transaction)
            .await?,
    )
}

/// Read the effective policy inputs without locks or lease refreshes. Roster
/// writes bump the account's durable version; blocks, lists and selections
/// have no common revision, so compare their ordered facts instead.
pub(super) async fn policy_version(
    transaction: &mut Transaction<'_, Postgres>,
    route: &ReplayRoute,
    selected: Option<&str>,
) -> Result<Option<ReplayPolicyVersion>> {
    let version: Option<String> = sqlx::query_scalar(
        "SELECT jsonb_build_array(
             account.roster_version,
             (SELECT jsonb_agg(blocked_jid ORDER BY blocked_jid)
                FROM blocked_jids WHERE owner_id=account.id),
             (SELECT jsonb_agg(jsonb_build_array(name,updated_at) ORDER BY name)
                FROM privacy_lists WHERE owner_id=account.id),
             (SELECT jsonb_agg(to_jsonb(item) ORDER BY list_name,item_order)
                FROM privacy_list_items item WHERE owner_id=account.id),
             (SELECT list_name FROM privacy_default_lists WHERE owner_id=account.id),
             active.list_name
         )::TEXT
           FROM users account
           LEFT JOIN privacy_active_sessions active
             ON active.owner_id=account.id AND active.connection_id=$2
          WHERE account.id=$1 AND NOT account.is_disabled AND account.auth_generation=$4
            AND active.list_name IS NOT DISTINCT FROM $3::TEXT
            AND (active.list_name IS NULL OR active.expires_at>clock_timestamp())",
    )
    .bind(route.recipient_id)
    .bind(route.connection_id)
    .bind(selected)
    .bind(route.auth_generation.get())
    .fetch_optional(&mut **transaction)
    .await?;
    Ok(version.map(ReplayPolicyVersion))
}

// Migration 0198: the capability holds the proof query and its optional
// share lock on the archive rows.
const MAM_PROOF_SQL: &str = "SELECT message_id,archive_id
       FROM northstar_personal_archive_mam_proofs($1,$2,$3,$4,$5)";

pub(super) async fn mam_proofs(
    transaction: &mut Transaction<'_, Postgres>,
    recipient_id: Uuid,
    owner_bare_jid: &str,
    candidates: &[ClaimedOfflineCandidate],
    lock_projection: bool,
) -> Result<HashMap<Uuid, Uuid>> {
    let (messages, wire_projections): (Vec<_>, Vec<_>) = candidates
        .iter()
        .filter(|row| row.mam_backed)
        .map(|row| {
            (
                row.message.id,
                wire_matches_projection(&row.message.stanza, owner_bare_jid, row.message.id),
            )
        })
        .unzip();
    if messages.is_empty() {
        return Ok(HashMap::new());
    }
    Ok(read_mam_proofs(
        transaction,
        recipient_id,
        &messages,
        &wire_projections,
        None,
        lock_projection,
    )
    .await?
    .into_iter()
    .collect())
}

fn wire_matches_projection(stanza: &str, owner: &str, id: Uuid) -> bool {
    recipient_delivery_identity(stanza, owner) == RecipientDeliveryIdentity::Exact(id)
}

async fn read_mam_proofs(
    transaction: &mut Transaction<'_, Postgres>,
    recipient_id: Uuid,
    messages: &[Uuid],
    wire_projections: &[bool],
    exact_archive: Option<Uuid>,
    lock_projection: bool,
) -> Result<Vec<(Uuid, Uuid)>> {
    Ok(sqlx::query_as(MAM_PROOF_SQL)
        .bind(recipient_id)
        .bind(messages)
        .bind(wire_projections)
        .bind(exact_archive)
        .bind(lock_projection)
        .fetch_all(&mut **transaction)
        .await?)
}

pub(super) async fn delete_exact_claims(
    transaction: &mut Transaction<'_, Postgres>,
    recipient_id: Uuid,
    claim_token: Uuid,
    message_ids: &[Uuid],
) -> Result<()> {
    let removed =
        sqlx::query_scalar::<_, i64>("SELECT northstar_offline_message_remove_claimed($1,$2,$3)")
            .bind(recipient_id)
            .bind(claim_token)
            .bind(message_ids)
            .fetch_one(&mut **transaction)
            .await?;
    anyhow::ensure!(
        u64::try_from(removed)? == message_ids.len() as u64,
        "offline suppression lost its exact page claim"
    );
    Ok(())
}

pub(crate) async fn prepare_current_message(
    pool: &PgPool,
    session: &ReplaySession,
    message: ReplayMessageAuthority<'_>,
) -> Result<ReplayPreparation> {
    let route = session.route();
    let current = message.route.is_current;
    if !current() {
        return Ok(ReplayPreparation::RetryPage);
    }
    let mut transaction = pool.begin().await?;
    let authorized: Option<bool> = sqlx::query_scalar(
        "SELECT TRUE FROM northstar_lock_user_rows_update(ARRAY[$1::uuid]) locked
          WHERE locked.auth_generation=$2 AND NOT locked.is_disabled",
    )
    .bind(route.recipient_id)
    .bind(route.auth_generation.get())
    .fetch_optional(&mut *transaction)
    .await?;
    if authorized.is_none() {
        transaction.rollback().await?;
        return Ok(ReplayPreparation::StaleRoute);
    }
    if !current() {
        transaction.rollback().await?;
        return Ok(ReplayPreparation::RetryPage);
    }
    if let Some(selected) = message.route.active_privacy_list {
        let selection: Option<bool> = sqlx::query_scalar(
            "SELECT TRUE FROM privacy_active_sessions
              WHERE owner_id=$1 AND connection_id=$2 AND list_name=$3
                AND expires_at>clock_timestamp()
              FOR SHARE",
        )
        .bind(route.recipient_id)
        .bind(route.connection_id)
        .bind(selected)
        .fetch_optional(&mut *transaction)
        .await?;
        if selection.is_none() {
            transaction.rollback().await?;
            return Ok(ReplayPreparation::RetryPage);
        }
    }
    let exact: Option<String> =
        sqlx::query_scalar("SELECT stanza FROM northstar_offline_message_lock_claimed($1,$2,$3)")
            .bind(route.recipient_id)
            .bind(message.claim_token)
            .bind(message.message_id)
            .fetch_optional(&mut *transaction)
            .await?;
    let stanza = exact.context("offline replay lost its renewed message claim")?;
    let version =
        policy_version(&mut transaction, route, message.route.active_privacy_list).await?;
    if !current() || version.as_ref() != Some(message.policy_version) {
        transaction.rollback().await?;
        return Ok(ReplayPreparation::RetryPage);
    }
    let suppress = match message.disposition {
        ReplayDisposition::Deliver => false,
        ReplayDisposition::Denied => true,
        ReplayDisposition::MamProjection(archive_id) => {
            let wire_proven = archive_id == message.message_id
                && wire_matches_projection(&stanza, session.owner_bare_jid(), archive_id);
            !read_mam_proofs(
                &mut transaction,
                route.recipient_id,
                &[message.message_id],
                &[wire_proven],
                Some(archive_id),
                true,
            )
            .await?
            .is_empty()
        }
    };
    if !current() {
        transaction.rollback().await?;
        return Ok(ReplayPreparation::RetryPage);
    }
    if !suppress {
        return Ok(ReplayPreparation::Ready(
            northstar_session_application::replay::RecoveryReplayAuthorizationGuard::new(
                RecoveryReplayAuthorizationGuard { transaction },
            ),
        ));
    }
    delete_exact_claims(
        &mut transaction,
        route.recipient_id,
        message.claim_token,
        &[message.message_id],
    )
    .await?;
    let version =
        policy_version(&mut transaction, route, message.route.active_privacy_list).await?;
    if !current() || version.as_ref() != Some(message.policy_version) {
        transaction.rollback().await?;
        return Ok(ReplayPreparation::RetryPage);
    }
    transaction.commit().await?;
    Ok(ReplayPreparation::Suppressed)
}

#[cfg(test)]
mod tests;
