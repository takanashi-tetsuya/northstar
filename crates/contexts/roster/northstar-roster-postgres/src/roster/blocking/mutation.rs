use super::{blocked_jids, lock_block_policy_in_transaction, HashSet};
use anyhow::Result;
use northstar_roster_application::blocking_mutation::{
    BlockingMutation, BlockingMutationOutcome, BlockingRouteCandidate, CommittedBlockingChange,
};
use northstar_roster_application::RosterActor;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

mod presence_facts;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockJidsUpdate {
    Changed(Vec<String>),
    QuotaExceeded,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnblockJidsUpdate {
    Changed(Vec<String>),
    Unavailable,
}

pub async fn lock_enabled_block_owner_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    owner_id: Uuid,
) -> Result<bool> {
    // The runtime role has no UPDATE on users, so the exclusive account lock
    // goes through the reviewed row-lock capability.
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT TRUE FROM northstar_lock_user_rows_update(ARRAY[$1::uuid]) locked
          WHERE NOT locked.is_disabled",
    )
    .bind(owner_id)
    .fetch_optional(&mut **transaction)
    .await?
    .is_some())
}

pub fn canonical_blocking_jids(jids: &[String]) -> Result<Vec<String>> {
    let mut seen = HashSet::with_capacity(jids.len());
    let mut canonical = Vec::with_capacity(jids.len());
    for jid in jids {
        let jid = northstar_xmpp_types::jid::canonicalize(jid)?;
        if seen.insert(jid.clone()) {
            canonical.push(jid);
        }
    }
    Ok(canonical)
}

pub async fn block_jids(pool: &PgPool, owner_id: Uuid, jids: &[String]) -> Result<BlockJidsUpdate> {
    let jids = canonical_blocking_jids(jids)?;
    let mut transaction = pool.begin().await?;
    // Global account-row ordering is users -> block-policy advisory -> DML.
    // The blocked_jids FK can otherwise acquire a user key-share lock after
    // the advisory lock and deadlock with subscription admission, which owns
    // the user row while waiting for this advisory lock.
    if !lock_enabled_block_owner_in_transaction(&mut transaction, owner_id).await? {
        transaction.rollback().await?;
        return Ok(BlockJidsUpdate::Unavailable);
    }
    lock_block_policy_in_transaction(&mut transaction, owner_id).await?;
    let update = block_patterns(&mut transaction, owner_id, &jids).await?;
    match &update {
        BlockJidsUpdate::Changed(_) => transaction.commit().await?,
        _ => transaction.rollback().await?,
    }
    Ok(update)
}

/// Blocks the patterns through the capability, which locks the owner row
/// and the block policy again (the caller already holds both), counts the
/// list under those locks against the 1,024-pattern quota, and journals the
/// change with its revision in the same call (migration 0217).
async fn block_patterns(
    transaction: &mut Transaction<'_, Postgres>,
    owner_id: Uuid,
    jids: &[String],
) -> Result<BlockJidsUpdate> {
    if jids.is_empty() {
        return Ok(BlockJidsUpdate::Changed(Vec::new()));
    }
    let changed: Option<Vec<String>> =
        sqlx::query_scalar("SELECT changed FROM northstar_blocklist_block($1,$2)")
            .bind(owner_id)
            .bind(jids)
            .fetch_optional(&mut **transaction)
            .await?;
    // The owner is locked and enabled, so an empty result is the quota.
    Ok(changed.map_or(BlockJidsUpdate::QuotaExceeded, BlockJidsUpdate::Changed))
}

pub async fn unblock_jids(
    pool: &PgPool,
    owner_id: Uuid,
    jids: Option<&[String]>,
) -> Result<UnblockJidsUpdate> {
    let canonical_jids = jids.map(canonical_blocking_jids).transpose()?;
    let mut transaction = pool.begin().await?;
    if !lock_enabled_block_owner_in_transaction(&mut transaction, owner_id).await? {
        transaction.rollback().await?;
        return Ok(UnblockJidsUpdate::Unavailable);
    }
    lock_block_policy_in_transaction(&mut transaction, owner_id).await?;
    let changed = unblock_patterns(&mut transaction, owner_id, canonical_jids.as_deref()).await?;
    transaction.commit().await?;
    Ok(UnblockJidsUpdate::Changed(changed))
}

/// Unblocks the patterns, or every pattern when `jids` is `None`, through
/// the capability, which journals the change with its revision in the same
/// call (migration 0217).
async fn unblock_patterns(
    transaction: &mut Transaction<'_, Postgres>,
    owner_id: Uuid,
    jids: Option<&[String]>,
) -> Result<Vec<String>> {
    let changed: Option<Vec<String>> = match jids {
        Some([]) => return Ok(Vec::new()),
        Some(jids) => {
            sqlx::query_scalar("SELECT changed FROM northstar_blocklist_unblock($1,$2)")
                .bind(owner_id)
                .bind(jids)
                .fetch_optional(&mut **transaction)
                .await?
        }
        None => {
            sqlx::query_scalar("SELECT changed FROM northstar_blocklist_unblock_all($1)")
                .bind(owner_id)
                .fetch_optional(&mut **transaction)
                .await?
        }
    };
    changed.ok_or_else(|| anyhow::anyhow!("blocklist owner {owner_id} is no longer enabled"))
}

pub(in super::super) async fn apply_blocking(
    pool: &PgPool,
    actor: &RosterActor,
    mutation: &BlockingMutation,
    route_candidates: &[BlockingRouteCandidate],
) -> Result<BlockingMutationOutcome> {
    use BlockingMutationOutcome::*;

    let Some(mut transaction) = super::super::begin_authorized_roster_mutation(
        pool,
        actor.account_id,
        actor.auth_generation,
    )
    .await?
    else {
        return Ok(Unavailable);
    };
    let requested = mutation
        .patterns()
        .map(|patterns| patterns.iter().map(ToString::to_string).collect::<Vec<_>>());
    let before = blocked_jids(&mut *transaction, actor.account_id).await?;
    let existing = before.iter().map(String::as_str).collect::<HashSet<_>>();
    // Check for a no-op under the owner lock before touching the roster.
    let changes = match mutation {
        BlockingMutation::Block(_) => requested
            .iter()
            .flatten()
            .any(|jid| !existing.contains(jid.as_str())),
        BlockingMutation::Unblock(_) => requested
            .iter()
            .flatten()
            .any(|jid| existing.contains(jid.as_str())),
        BlockingMutation::UnblockAll => !before.is_empty(),
    };
    if changes && !route_candidates.is_empty() {
        sqlx::query("SELECT contact_jid FROM northstar_roster_owner_items_lock($1,TRUE)")
            .bind(actor.account_id)
            .execute(&mut *transaction)
            .await?;
    }
    lock_block_policy_in_transaction(&mut transaction, actor.account_id).await?;
    let delta = if !changes {
        Vec::new()
    } else if let BlockingMutation::Block(_) = mutation {
        match block_patterns(
            &mut transaction,
            actor.account_id,
            requested.as_deref().unwrap_or_default(),
        )
        .await?
        {
            BlockJidsUpdate::Changed(delta) => delta,
            BlockJidsUpdate::QuotaExceeded => {
                transaction.rollback().await?;
                return Ok(QuotaExceeded);
            }
            BlockJidsUpdate::Unavailable => unreachable!("owner already locked"),
        }
    } else {
        unblock_patterns(&mut transaction, actor.account_id, requested.as_deref()).await?
    };
    let contacts = if delta.is_empty() || route_candidates.is_empty() {
        Vec::new()
    } else {
        presence_facts::capture(&mut transaction, actor, route_candidates, &before, &delta).await?
    };
    // The capability journalled the delta with its revision, under the same
    // locks, before the presence facts were captured.
    let change = CommittedBlockingChange { delta, contacts };
    transaction.commit().await?;
    Ok(Committed(change))
}
