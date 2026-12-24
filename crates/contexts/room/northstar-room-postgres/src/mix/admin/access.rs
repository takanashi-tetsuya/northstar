use super::super::*;
use northstar_room_application::mix_service::{CommittedMixChange, MixChannelListFull};
use northstar_room_core::mix::{MixChannelAddress, MixChannelId, MixLocalParticipantId};

pub async fn authorized_mix_access_entries(
    pool: &PgPool,
    channel_id: Uuid,
    actor: &str,
    banned: bool,
    limit: i64,
) -> Result<MixReadOutcome<Vec<String>>> {
    let node = if banned { NODE_BANNED } else { NODE_ALLOWED };
    let mut transaction = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *transaction)
        .await?;
    match authorize_mix_node_read_tx(&mut transaction, channel_id, actor, node).await? {
        MixReadOutcome::Found(_) => {}
        MixReadOutcome::Unauthorized => {
            transaction.rollback().await?;
            return Ok(MixReadOutcome::Unauthorized);
        }
        MixReadOutcome::NotFound => {
            transaction.rollback().await?;
            return Ok(MixReadOutcome::NotFound);
        }
    }
    let table = if banned { "mix_banned" } else { "mix_allowed" };
    let statement = format!(
        "SELECT jid_pattern FROM {table} WHERE channel_id=$1 ORDER BY jid_pattern LIMIT $2"
    );
    let entries = sqlx::query_scalar(sqlx::AssertSqlSafe(statement.as_str()))
        .bind(channel_id)
        .bind(limit.clamp(1, 500))
        .fetch_all(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(MixReadOutcome::Found(entries))
}

pub async fn set_mix_access_entry(
    effects: &impl crate::effects::RoomEffects,
    pool: &PgPool,
    update: MixAccessEntryUpdate<'_>,
    payloads: &dyn MixEventPayloadRenderer,
    federated: Option<&FederatedMixMutation>,
) -> Result<Option<CommittedMixChange<AccessChangeOutcome>>> {
    let channel_id = update.channel_id;
    let actor = canonical_user_bare(update.actor)?;
    let actor_credential = update.actor_credential;
    let pattern = canonical_mix_access_pattern(update.pattern)?;
    let banned = update.list == MixAccessList::Banned;
    let (present, reason) = match update.operation {
        MixAccessEntryOperation::Publish { reason } => (true, reason),
        MixAccessEntryOperation::Retract => (false, None),
    };
    anyhow::ensure!(
        reason.is_none_or(|value| value.len() <= 1024),
        "ban reason too large"
    );
    let (mut transaction, delivery_fence) = begin_mix_delivery_admission(pool).await?;
    guard_federated_mix_mutation_tx(&mut transaction, federated).await?;
    // A ban and a withdrawn allowance may both remove participants.
    let grants_access = present != banned;
    let accounts = if !grants_access {
        lock_hosted_pam_accounts_tx(&mut transaction, &MixChannelId::new(channel_id), None, None)
            .await?
    } else {
        BTreeMap::new()
    };
    // Serialize against owner/administrator replacement before evaluating the
    // role. Checking first allowed a concurrent config transaction to revoke
    // the actor while this transaction waited for the channel lock, then
    // continue with stale authority.
    let channel_row = sqlx::query("SELECT * FROM northstar_mix_channel_lock($1, TRUE)")
        .bind(channel_id)
        .fetch_optional(&mut *transaction)
        .await?;
    let Some(channel_row) = channel_row else {
        transaction.rollback().await?;
        return Ok(None);
    };
    let authorized: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM mix_channel_roles WHERE channel_id = $1 AND jid = $2 AND role IN ('owner', 'administrator'))",
    )
    .bind(channel_id)
    .bind(&actor)
    .fetch_one(&mut *transaction)
    .await?;
    // A frozen channel admits no one new: administrators may still ban or
    // withdraw an allowance, but neither allow nor unban until it has owners.
    if !authorized || (grants_access && mix_channel_owner_frozen(&channel_row)) {
        transaction.rollback().await?;
        return Ok(None);
    }
    let mut outcome = AccessChangeOutcome::default();
    let channel = channel_from_row(&channel_row);
    let address = MixChannelAddress::parse(&channel.jid())?;
    let mut roster = Vec::new();
    if present {
        let opposite_exists: bool = if banned {
            sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM mix_allowed WHERE channel_id=$1 AND jid_pattern=$2)",
            )
            .bind(channel_id)
            .bind(&pattern)
            .fetch_one(&mut *transaction)
            .await?
        } else {
            sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM mix_banned WHERE channel_id=$1 AND jid_pattern=$2)",
            )
            .bind(channel_id)
            .bind(&pattern)
            .fetch_one(&mut *transaction)
            .await?
        };
        anyhow::ensure!(
            !opposite_exists,
            "a canonical MIX JID pattern cannot be both allowed and banned"
        );
    }
    let node = if banned { NODE_BANNED } else { NODE_ALLOWED };
    let item_id = pattern.clone();
    let access_payload = payloads.access_payload(&pattern);
    let mut access_event_id = None;
    let mut access_retract = false;
    let mut removed = Vec::new();
    let mut removed_details = Vec::<(
        MixParticipant,
        MixParticipantPreference,
        Vec<MixPresenceItem>,
    )>::new();
    if banned {
        if present {
            put_mix_access_entry_tx(
                &mut transaction,
                channel_id,
                true,
                &pattern,
                &actor,
                reason,
                actor_credential,
            )
            .await?;
            access_event_id = Some(
                store_mix_event_tx(
                    &mut transaction,
                    &channel,
                    node,
                    &item_id,
                    None,
                    &access_payload,
                    None,
                )
                .await?
                .context("MIX access event unexpectedly conflicted")?,
            );
            // Migration 0214: the capability locks and removes the
            // participants the stored ban entry matches.
            removed = sqlx::query("SELECT * FROM northstar_mix_banned_participants_remove($1, $2)")
                .bind(channel_id)
                .bind(&pattern)
                .fetch_all(&mut *transaction)
                .await?;
        } else {
            let changed = remove_mix_access_entry_tx(
                &mut transaction,
                channel_id,
                true,
                &pattern,
                &actor,
                actor_credential,
            )
            .await?;
            remove_mix_event_tx(&mut transaction, channel_id, node, &item_id).await?;
            if changed {
                access_event_id = Some(Uuid::new_v4());
                access_retract = true;
            }
        }
    } else if present {
        put_mix_access_entry_tx(
            &mut transaction,
            channel_id,
            false,
            &pattern,
            &actor,
            None,
            actor_credential,
        )
        .await?;
        access_event_id = Some(
            store_mix_event_tx(
                &mut transaction,
                &channel,
                node,
                &item_id,
                None,
                &access_payload,
                None,
            )
            .await?
            .context("MIX access event unexpectedly conflicted")?,
        );
    } else {
        let changed = remove_mix_access_entry_tx(
            &mut transaction,
            channel_id,
            false,
            &pattern,
            &actor,
            actor_credential,
        )
        .await?;
        remove_mix_event_tx(&mut transaction, channel_id, node, &item_id).await?;
        if changed {
            access_event_id = Some(Uuid::new_v4());
            access_retract = true;
            // Who was in the channel through this entry alone leaves with it.
            // The capability keeps owners, administrators and everybody whom
            // another entry allows, and does nothing for other access models.
            removed = sqlx::query(
                "SELECT * FROM northstar_mix_disallowed_participants_remove($1, $2, $3, $4)",
            )
            .bind(channel_id)
            .bind(&pattern)
            .bind(&actor)
            .bind(actor_credential.map(MixActorCredential::as_str))
            .fetch_all(&mut *transaction)
            .await?;
        }
    }
    for row in removed {
        let participant_id: Uuid = row.get("participant_id");
        let participant = participant_from_row(&row);
        let preference = MixParticipantPreference {
            jid_visibility: row.get("jid_visibility"),
            private_messages: row.get("private_messages"),
            vcard: row.get("vcard"),
            share_presence: row.get("share_presence"),
        };
        outcome.removed_participants.push(participant_id);
        let presence_items =
            remove_mix_presence_tx(&mut transaction, channel_id, participant_id).await?;
        remove_mix_event_tx(
            &mut transaction,
            channel_id,
            NODE_PARTICIPANTS,
            &participant_id.to_string(),
        )
        .await?;
        let local_users = delete_departed_pam_tx(
            &mut transaction,
            channel_id,
            Some(&MixLocalParticipantId::new(participant_id)),
            None,
        )
        .await?;
        outcome.removed_local_users.extend(&local_users);
        roster.extend(
            committed_pam_removals_tx(&mut transaction, &address, &accounts, local_users, false)
                .await?,
        );
        if !presence_items.is_empty() {
            outcome
                .removed_presence
                .push((participant.clone(), presence_items.clone()));
        }
        removed_details.push((participant, preference, presence_items));
    }
    if let Some(event_id) = access_event_id {
        enqueue_mix_node_event_tx(
            &mut transaction,
            &delivery_fence,
            MixNodeProjection {
                channel: &channel,
                node,
                item_id: &item_id,
                payload: (!access_retract).then_some(access_payload.as_str()),
                retract: access_retract,
                event_id,
                extra_recipients: Vec::new(),
            },
            payloads,
        )
        .await?;
    }
    for (participant, preference, presence_items) in &removed_details {
        for item in presence_items {
            enqueue_mix_presence_event_tx(
                &mut transaction,
                &delivery_fence,
                MixPresenceProjection {
                    channel: &channel,
                    participant,
                    preference,
                    item,
                    unavailable: true,
                    event_id: Uuid::new_v4(),
                    extra_recipients: vec![participant.clone()],
                },
                payloads,
            )
            .await?;
        }
        enqueue_mix_node_event_tx(
            &mut transaction,
            &delivery_fence,
            MixNodeProjection {
                channel: &channel,
                node: NODE_PARTICIPANTS,
                item_id: &participant.participant_id.to_string(),
                payload: None,
                retract: true,
                event_id: Uuid::new_v4(),
                extra_recipients: vec![participant.clone()],
            },
            payloads,
        )
        .await?;
    }
    finalize_federated_mix_mutation_tx(
        effects,
        &mut transaction,
        federated,
        FederatedMixSuccess::PubSubEmpty,
        payloads,
    )
    .await?;
    transaction.commit().await?;
    outcome.removed_local_users.sort_unstable();
    outcome.removed_local_users.dedup();
    Ok(Some(CommittedMixChange { outcome, roster }))
}

/// Store an access list entry through migration 0211's capability. The caller
/// has already checked the actor's role, the frozen state and the opposite
/// list under the channel lock, so any refusal here except a full list is an
/// invariant breach.
async fn put_mix_access_entry_tx(
    transaction: &mut Transaction<'_, Postgres>,
    channel_id: Uuid,
    banned: bool,
    pattern: &str,
    actor: &str,
    reason: Option<&str>,
    actor_credential: Option<&MixActorCredential>,
) -> Result<()> {
    let outcome: Option<String> =
        sqlx::query_scalar("SELECT northstar_mix_access_entry_put($1,$2,$3,$4,$5,$6)")
            .bind(channel_id)
            .bind(banned)
            .bind(pattern)
            .bind(actor)
            .bind(reason)
            .bind(actor_credential.map(MixActorCredential::as_str))
            .fetch_one(&mut **transaction)
            .await?;
    match outcome.as_deref() {
        Some("stored") => Ok(()),
        Some("full") => Err(MixChannelListFull.into()),
        _ => anyhow::bail!("MIX access entry capability returned {outcome:?}"),
    }
}

/// Remove an access list entry through migration 0211's capability; `true`
/// when an entry was removed.
async fn remove_mix_access_entry_tx(
    transaction: &mut Transaction<'_, Postgres>,
    channel_id: Uuid,
    banned: bool,
    pattern: &str,
    actor: &str,
    actor_credential: Option<&MixActorCredential>,
) -> Result<bool> {
    let outcome: Option<String> =
        sqlx::query_scalar("SELECT northstar_mix_access_entry_remove($1,$2,$3,$4,$5)")
            .bind(channel_id)
            .bind(banned)
            .bind(pattern)
            .bind(actor)
            .bind(actor_credential.map(MixActorCredential::as_str))
            .fetch_one(&mut **transaction)
            .await?;
    match outcome.as_deref() {
        Some("removed") => Ok(true),
        Some("absent") => Ok(false),
        _ => anyhow::bail!("MIX access entry capability returned {outcome:?}"),
    }
}
