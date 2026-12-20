use super::*;
use northstar_room_application::mix_service::{CommittedMixChange, HostedMixRefusal};
use northstar_room_core::mix::{
    MixChannelAddress, MixChannelId, MixLocalParticipantId, MixRealJid,
};

#[allow(clippy::too_many_arguments)]
pub async fn update_mix_subscriptions(
    effects: &impl crate::effects::RoomEffects,
    pool: &PgPool,
    channel_id: Uuid,
    actor: &str,
    subscribe: &[String],
    unsubscribe: &[String],
    payloads: &dyn MixEventPayloadRenderer,
    federated: Option<&FederatedMixMutation>,
    actor_credential: Option<&MixActorCredential>,
) -> Result<Option<UpdateSubscriptionsOutcome>> {
    let actor = canonical_user_bare(actor)?;
    let actor_jid = MixRealJid::parse(&actor)?;
    let channel_id_typed = MixChannelId::new(channel_id);
    let subscribe = valid_join_nodes(subscribe)?;
    let unsubscribe = valid_join_nodes(unsubscribe)?;
    anyhow::ensure!(
        subscribe.iter().all(|node| !unsubscribe.contains(node)),
        "a MIX node cannot be subscribed and unsubscribed together"
    );
    let (mut transaction, delivery_fence) = begin_mix_delivery_admission(pool).await?;
    guard_federated_mix_mutation_tx(&mut transaction, federated).await?;
    let accounts =
        lock_hosted_pam_accounts_tx(&mut transaction, &channel_id_typed, Some(&actor_jid), None)
            .await?;
    // Serialize subscription changes with message/retraction admission. Those
    // paths lock the channel before persisting an event and selecting its
    // committed audience. Without the same lock here, an unsubscribe could
    // commit after that audience was read but before the message transaction
    // committed, causing a delivery to a participant who had already left the
    // node by commit time. Keep the global lock order channel -> participant,
    // which also matches join/leave and avoids an inversion deadlock.
    let channel_row = sqlx::query("SELECT * FROM northstar_mix_channel_lock($1, TRUE)")
        .bind(channel_id)
        .fetch_optional(&mut *transaction)
        .await?;
    let Some(channel_row) = channel_row else {
        transaction.rollback().await?;
        return Err(HostedMixRefusal::MissingChannel.into());
    };
    let channel = channel_from_row(&channel_row);
    let participant_row = sqlx::query("SELECT * FROM northstar_mix_participant_lock($1, $2)")
        .bind(channel_id)
        .bind(&actor)
        .fetch_optional(&mut *transaction)
        .await?;
    let Some(preference_row) = participant_row else {
        transaction.rollback().await?;
        return Ok(None);
    };
    let participant = participant_from_row(&preference_row);
    let participant_id = participant.participant_id;
    let users = hosted_pam_users(&accounts, &actor_jid, None)?;
    let preference = MixParticipantPreference {
        jid_visibility: preference_row.get("jid_visibility"),
        private_messages: preference_row.get("private_messages"),
        vcard: preference_row.get("vcard"),
        share_presence: preference_row.get("share_presence"),
    };
    let changed: Option<bool> =
        sqlx::query_scalar("SELECT northstar_mix_subscriptions_change($1,$2,$3,$4,$5)")
            .bind(channel_id)
            .bind(participant_id)
            .bind(&subscribe)
            .bind(&unsubscribe)
            .bind(actor_credential.map(MixActorCredential::as_str))
            .fetch_one(&mut *transaction)
            .await?;
    anyhow::ensure!(
        changed == Some(true),
        "MIX subscription capability refused a locked participant"
    );
    let removed_presence = if unsubscribe.iter().any(|node| node == NODE_PRESENCE) {
        remove_mix_presence_tx(&mut transaction, channel_id, participant_id).await?
    } else {
        Vec::new()
    };
    let participant_uuid = MixLocalParticipantId::new(participant_id);
    let current =
        hosted_subscription_nodes_tx(&mut transaction, &channel_id_typed, &participant_uuid)
            .await?;
    mirror_hosted_pam_subscriptions_tx(
        &mut transaction,
        &channel_id_typed,
        &participant_uuid,
        &users,
    )
    .await?;
    for item in &removed_presence {
        enqueue_mix_presence_event_tx(
            &mut transaction,
            &delivery_fence,
            MixPresenceProjection {
                channel: &channel,
                participant: &participant,
                preference: &preference,
                item,
                unavailable: true,
                event_id: Uuid::new_v4(),
                extra_recipients: Vec::new(),
            },
            payloads,
        )
        .await?;
    }
    finalize_federated_mix_mutation_tx(
        effects,
        &mut transaction,
        federated,
        FederatedMixSuccess::UpdateSubscriptions {
            subscriptions: current.clone(),
        },
        payloads,
    )
    .await?;
    transaction.commit().await?;
    Ok(Some(UpdateSubscriptionsOutcome {
        subscriptions: current,
        participant,
        removed_presence,
    }))
}

#[allow(clippy::too_many_arguments)]
pub async fn set_mix_nick(
    effects: &impl crate::effects::RoomEffects,
    pool: &PgPool,
    channel_id: Uuid,
    actor: &str,
    nick: &str,
    payloads: &dyn MixEventPayloadRenderer,
    federated: Option<&FederatedMixMutation>,
    actor_credential: Option<&MixActorCredential>,
) -> Result<Result<MixParticipant, SetNickError>> {
    let actor = canonical_user_bare(actor)?;
    let actor_jid = MixRealJid::parse(&actor)?;
    let nick = prepare_mix_nick(nick)?;
    let (mut transaction, delivery_fence) = begin_mix_delivery_admission(pool).await?;
    guard_federated_mix_mutation_tx(&mut transaction, federated).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("mix-actor:{actor}"))
        .execute(&mut *transaction)
        .await?;
    // Nick registration takes the actor lock, then the nick lock, then each
    // channel lock; a nick change takes the same locks in the same order so
    // the two cannot deadlock and the registration checks below stay current.
    // A channel's service never changes, so it names the lock unlocked.
    let service_domain: Option<String> =
        sqlx::query_scalar("SELECT service_domain FROM mix_channels WHERE id=$1")
            .bind(channel_id)
            .fetch_optional(&mut *transaction)
            .await?;
    let service_domain = service_domain.ok_or(HostedMixRefusal::MissingChannel)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("mix-nick:{service_domain}:{nick}"))
        .execute(&mut *transaction)
        .await?;
    let accounts = lock_hosted_pam_accounts_tx(
        &mut transaction,
        &MixChannelId::new(channel_id),
        Some(&actor_jid),
        None,
    )
    .await?;
    let channel_row = sqlx::query("SELECT * FROM northstar_mix_channel_lock($1, TRUE)")
        .bind(channel_id)
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or(HostedMixRefusal::MissingChannel)?;
    let channel = channel_from_row(&channel_row);
    let row = sqlx::query("SELECT * FROM northstar_mix_participant_set_nick($1,$2,$3,$4)")
        .bind(channel_id)
        .bind(&actor)
        .bind(&nick)
        .bind(actor_credential.map(MixActorCredential::as_str))
        .fetch_optional(&mut *transaction)
        .await?
        .context("MIX nick capability refused its input")?;
    match row.get::<String, _>("outcome").as_str() {
        "set" => {}
        // Migration 0220: another participant holds the nick, another
        // address registered it on the service, or the channel enforces
        // registered nicks and this is not the actor's registered nick.
        "conflict" | "registered_nick_required" => {
            transaction.rollback().await?;
            return Ok(Err(SetNickError::Conflict));
        }
        "not_participant" => {
            transaction.rollback().await?;
            return Ok(Err(SetNickError::NotParticipant));
        }
        "missing" => return Err(HostedMixRefusal::MissingChannel.into()),
        other => anyhow::bail!("unknown MIX nick outcome {other}"),
    }
    let users = hosted_pam_users(&accounts, &actor_jid, None)?;
    let participant = participant_from_row(&row);
    let preference_row = sqlx::query(
        "SELECT jid_visibility,private_messages,vcard,share_presence
           FROM mix_participant_preferences
          WHERE channel_id=$1 AND participant_id=$2",
    )
    .bind(channel_id)
    .bind(participant.participant_id)
    .fetch_one(&mut *transaction)
    .await?;
    let preference = MixParticipantPreference {
        jid_visibility: preference_row.get("jid_visibility"),
        private_messages: preference_row.get("private_messages"),
        vcard: preference_row.get("vcard"),
        share_presence: preference_row.get("share_presence"),
    };
    let payload = payloads.participant_payload(&channel, &participant, &preference);
    let event_id = store_mix_event_tx(
        &mut transaction,
        &channel,
        NODE_PARTICIPANTS,
        &participant.participant_id.to_string(),
        Some(&participant),
        &payload,
        None,
    )
    .await?
    .context("MIX participant event unexpectedly conflicted")?;
    enqueue_mix_node_event_tx(
        &mut transaction,
        &delivery_fence,
        MixNodeProjection {
            channel: &channel,
            node: NODE_PARTICIPANTS,
            item_id: &participant.participant_id.to_string(),
            payload: Some(&payload),
            retract: false,
            event_id,
            extra_recipients: Vec::new(),
        },
        payloads,
    )
    .await?;
    if !users.is_empty() {
        // Migration 0233: the capability copies the participant's committed
        // nick onto the listed accounts' memberships.
        let mirrored: Option<bool> =
            sqlx::query_scalar("SELECT northstar_mix_pam_memberships_set_nick($1,$2,$3)")
                .bind(channel_id)
                .bind(participant.participant_id)
                .bind(&users)
                .fetch_one(&mut *transaction)
                .await?;
        anyhow::ensure!(
            mirrored == Some(true),
            "MIX-PAM nick mirror capability returned {mirrored:?}"
        );
    }
    finalize_federated_mix_mutation_tx(
        effects,
        &mut transaction,
        federated,
        FederatedMixSuccess::SetNick { nick: nick.clone() },
        payloads,
    )
    .await?;
    transaction.commit().await?;
    Ok(Ok(participant))
}

#[allow(clippy::too_many_arguments)]
pub async fn leave_mix_channel(
    effects: &impl crate::effects::RoomEffects,
    pool: &PgPool,
    channel_id: Uuid,
    actor: &str,
    pam_user_id: Option<Uuid>,
    payloads: &dyn MixEventPayloadRenderer,
    federated: Option<&FederatedMixMutation>,
    actor_credential: Option<&MixActorCredential>,
) -> Result<CommittedMixChange<Option<LeaveMixOutcome>>> {
    let actor = MixRealJid::parse(actor)?;
    let (mut transaction, delivery_fence) = begin_mix_delivery_admission(pool).await?;
    guard_federated_mix_mutation_tx(&mut transaction, federated).await?;
    let accounts = lock_hosted_pam_accounts_tx(
        &mut transaction,
        &MixChannelId::new(channel_id),
        Some(&actor),
        pam_user_id,
    )
    .await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(channel_id.to_string())
        .execute(&mut *transaction)
        .await?;
    let channel_row = sqlx::query("SELECT * FROM northstar_mix_channel_lock($1, TRUE)")
        .bind(channel_id)
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or(HostedMixRefusal::MissingChannel)?;
    let channel = channel_from_row(&channel_row);
    let channel_address = MixChannelAddress::parse(&channel.jid())?;
    let users = hosted_pam_users(&accounts, &actor, pam_user_id)?;
    let participant_row = sqlx::query("SELECT * FROM northstar_mix_participant_lock($1, $2)")
        .bind(channel_id)
        .bind(actor.as_str())
        .fetch_optional(&mut *transaction)
        .await?;
    let Some(participant_row) = participant_row else {
        if let Some(user_id) = pam_user_id {
            let removed =
                delete_departed_pam_tx(&mut transaction, channel_id, None, Some(&[user_id]))
                    .await?;
            let roster = committed_pam_removals_tx(
                &mut transaction,
                &channel_address,
                &accounts,
                removed,
                false,
            )
            .await?;
            transaction.commit().await?;
            return Ok(CommittedMixChange {
                outcome: None,
                roster,
            });
        }
        transaction.rollback().await?;
        return Ok(CommittedMixChange {
            outcome: None,
            roster: Vec::new(),
        });
    };
    let participant = participant_from_row(&participant_row);
    let participant_id = participant.participant_id;
    let preference = MixParticipantPreference {
        jid_visibility: participant_row.get("jid_visibility"),
        private_messages: participant_row.get("private_messages"),
        vcard: participant_row.get("vcard"),
        share_presence: participant_row.get("share_presence"),
    };
    let presence_items =
        remove_mix_presence_tx(&mut transaction, channel_id, participant_id).await?;
    let left: Option<bool> =
        sqlx::query_scalar("SELECT northstar_mix_participant_leave($1, $2, $3)")
            .bind(channel_id)
            .bind(actor.as_str())
            .bind(actor_credential.map(MixActorCredential::as_str))
            .fetch_one(&mut *transaction)
            .await?;
    anyhow::ensure!(
        left == Some(true),
        "MIX leave capability found no locked participant"
    );
    remove_mix_event_tx(
        &mut transaction,
        channel_id,
        NODE_PARTICIPANTS,
        &participant_id.to_string(),
    )
    .await?;
    for item in &presence_items {
        enqueue_mix_presence_event_tx(
            &mut transaction,
            &delivery_fence,
            MixPresenceProjection {
                channel: &channel,
                participant: &participant,
                preference: &preference,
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
            item_id: &participant_id.to_string(),
            payload: None,
            retract: true,
            event_id: Uuid::new_v4(),
            extra_recipients: vec![participant.clone()],
        },
        payloads,
    )
    .await?;
    let removed = delete_departed_pam_tx(
        &mut transaction,
        channel_id,
        Some(&MixLocalParticipantId::new(participant_id)),
        Some(&users),
    )
    .await?;
    let roster = committed_pam_removals_tx(
        &mut transaction,
        &channel_address,
        &accounts,
        removed,
        false,
    )
    .await?;
    let roster_change = roster.first().map(|delta| delta.change.clone());
    finalize_federated_mix_mutation_tx(
        effects,
        &mut transaction,
        federated,
        FederatedMixSuccess::Leave,
        payloads,
    )
    .await?;
    transaction.commit().await?;
    Ok(CommittedMixChange {
        outcome: Some(LeaveMixOutcome {
            participant,
            presence_items,
            roster_change,
        }),
        roster,
    })
}
