//! MIX nick registration and participant preferences.

use super::*;
use northstar_room_application::mix_service::{CommittedMixRosterDelta, PreferencePatch};
use northstar_room_core::mix::{MixChannelId, MixLocalParticipantId, MixParticipantId};

#[derive(Clone, Debug)]
pub enum RegisterMixNickOutcome {
    Registered { nick: String },
    Conflict,
}

#[allow(clippy::too_many_arguments)]
pub async fn register_mix_nick(
    effects: &impl crate::effects::RoomEffects,
    pool: &PgPool,
    service_domain: &str,
    actor: &str,
    nick: &str,
    payloads: &dyn MixEventPayloadRenderer,
    federated: Option<&FederatedMixMutation>,
    actor_credential: Option<&MixActorCredential>,
) -> Result<RegisterMixNickOutcome> {
    let service_domain = canonical_service_domain(service_domain)?;
    let actor = canonical_user_bare(actor)?;
    let nick = prepare_mix_nick(nick)?;
    let (mut transaction, delivery_fence) = begin_mix_delivery_admission(pool).await?;
    guard_federated_mix_mutation_tx(&mut transaction, federated).await?;
    // Registration is an account-wide projection over every participation.
    // Serialize it with join and per-channel nick changes before taking any
    // channel lock, establishing the global actor -> channel lock order.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("mix-actor:{actor}"))
        .execute(&mut *transaction)
        .await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("mix-nick:{service_domain}:{nick}"))
        .execute(&mut *transaction)
        .await?;
    let conflict: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM mix_registered_nicks WHERE service_domain = $1 AND nick = $2 AND jid <> $3)",
    )
    .bind(&service_domain)
    .bind(&nick)
    .bind(&actor)
    .fetch_one(&mut *transaction)
    .await?;
    if conflict {
        transaction.rollback().await?;
        return Ok(RegisterMixNickOutcome::Conflict);
    }
    let channel_ids = sqlx::query_scalar::<_, Uuid>(
        "SELECT c.id
           FROM mix_channels c
          WHERE c.service_domain=$1
            AND EXISTS (
                SELECT 1 FROM mix_participants p
                 WHERE p.channel_id=c.id AND p.jid=$2
            )
          ORDER BY c.id",
    )
    .bind(&service_domain)
    .bind(&actor)
    .fetch_all(&mut *transaction)
    .await?;
    let mut channels = Vec::with_capacity(channel_ids.len());
    for channel_id in channel_ids {
        let row = sqlx::query("SELECT * FROM northstar_mix_channel_lock($1, TRUE)")
            .bind(channel_id)
            .fetch_optional(&mut *transaction)
            .await?;
        if let Some(row) = row {
            let channel = channel_from_row(&row);
            let channel_conflict: bool = sqlx::query_scalar(
                "SELECT EXISTS(
                    SELECT 1 FROM mix_participants
                     WHERE channel_id=$1 AND nick=$2 AND jid<>$3
                )",
            )
            .bind(channel.id)
            .bind(&nick)
            .bind(&actor)
            .fetch_one(&mut *transaction)
            .await?;
            if channel_conflict {
                transaction.rollback().await?;
                return Ok(RegisterMixNickOutcome::Conflict);
            }
            channels.push(channel);
        }
    }
    // Migration 0214: the capability repeats both conflict checks under the
    // same actor, nick and channel locks.
    let registered: Option<String> =
        sqlx::query_scalar("SELECT northstar_mix_registered_nick_put($1,$2,$3,$4)")
            .bind(&service_domain)
            .bind(&actor)
            .bind(&nick)
            .bind(actor_credential.map(MixActorCredential::as_str))
            .fetch_one(&mut *transaction)
            .await?;
    match registered.as_deref() {
        Some("registered") => {}
        Some("conflict") => {
            transaction.rollback().await?;
            return Ok(RegisterMixNickOutcome::Conflict);
        }
        other => anyhow::bail!("MIX nick registration capability returned {other:?}"),
    }
    for channel in channels {
        let row = sqlx::query("SELECT * FROM northstar_mix_participant_set_nick($1,$2,$3,$4)")
            .bind(channel.id)
            .bind(&actor)
            .bind(&nick)
            .bind(actor_credential.map(MixActorCredential::as_str))
            .fetch_optional(&mut *transaction)
            .await?
            .context("MIX nick capability refused its input")?;
        match row.get::<String, _>("outcome").as_str() {
            "set" => {}
            // A leave which committed before this channel lock won the serial
            // order; it has no remaining projection to update.
            "not_participant" => continue,
            other => anyhow::bail!("MIX nick capability returned {other} under the channel lock"),
        }
        let participant = participant_from_row(&row);
        let preference_row = sqlx::query(
            "SELECT jid_visibility,private_messages,vcard,share_presence
               FROM mix_participant_preferences
              WHERE channel_id=$1 AND participant_id=$2",
        )
        .bind(channel.id)
        .bind(participant.participant_id)
        .fetch_one(&mut *transaction)
        .await?;
        let preference = MixParticipantPreference {
            jid_visibility: preference_row.get("jid_visibility"),
            private_messages: preference_row.get("private_messages"),
            vcard: preference_row.get("vcard"),
            share_presence: preference_row.get("share_presence"),
        };
        // Migration 0233: the capability copies the participant's committed
        // nick onto every membership that mirrors it.
        let mirrored: Option<bool> =
            sqlx::query_scalar("SELECT northstar_mix_pam_memberships_set_nick($1,$2,NULL)")
                .bind(channel.id)
                .bind(participant.participant_id)
                .fetch_one(&mut *transaction)
                .await?;
        anyhow::ensure!(
            mirrored == Some(true),
            "MIX-PAM nick mirror capability returned {mirrored:?}"
        );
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
    }
    finalize_federated_mix_mutation_tx(
        effects,
        &mut transaction,
        federated,
        FederatedMixSuccess::RegisterNick { nick: nick.clone() },
        payloads,
    )
    .await?;
    transaction.commit().await?;
    Ok(RegisterMixNickOutcome::Registered { nick })
}

pub async fn mix_participant_preference<'e>(
    executor: impl sqlx::Executor<'e, Database = Postgres>,
    channel_id: Uuid,
    actor: &str,
) -> Result<Option<MixParticipantPreference>> {
    let actor = canonical_user_bare(actor)?;
    let row = sqlx::query(
        "SELECT pref.jid_visibility, pref.private_messages, pref.vcard, pref.share_presence FROM mix_participant_preferences pref JOIN mix_participants p ON p.channel_id = pref.channel_id AND p.participant_id = pref.participant_id WHERE p.channel_id = $1 AND p.jid = $2",
    )
    .bind(channel_id)
    .bind(actor)
    .fetch_optional(executor)
    .await?;
    Ok(row.map(|row| MixParticipantPreference {
        jid_visibility: row.get("jid_visibility"),
        private_messages: row.get("private_messages"),
        vcard: row.get("vcard"),
        share_presence: row.get("share_presence"),
    }))
}

pub fn validate_mix_participant_preference(preference: &MixParticipantPreference) -> Result<()> {
    anyhow::ensure!(
        matches!(
            preference.jid_visibility.as_str(),
            "default" | "never" | "always" | "prefer not"
        ),
        "invalid MIX JID visibility preference"
    );
    anyhow::ensure!(
        matches!(preference.private_messages.as_str(), "allow" | "block")
            && matches!(preference.vcard.as_str(), "allow" | "block"),
        "invalid MIX participant preference"
    );
    Ok(())
}

enum PreferenceUpdate<'a> {
    Replacement(&'a MixParticipantPreference),
    Patch(PreferencePatch),
}

fn incompatible_preference(channel: &MixChannel, preference: &MixParticipantPreference) -> bool {
    matches!(
        (
            channel.jid_visibility.as_str(),
            preference.jid_visibility.as_str()
        ),
        ("visible", "never") | ("hidden", "always")
    )
}

#[allow(clippy::too_many_arguments)]
pub async fn update_mix_participant_preference(
    effects: &impl crate::effects::RoomEffects,
    pool: &PgPool,
    channel_id: Uuid,
    actor: &str,
    preference: &MixParticipantPreference,
    payloads: &dyn MixEventPayloadRenderer,
    federated: Option<&FederatedMixMutation>,
    actor_credential: Option<&MixActorCredential>,
) -> Result<Option<MixParticipantPreferenceUpdateOutcome>> {
    let actor = northstar_room_core::mix::MixRealJid::parse(actor)?;
    validate_mix_participant_preference(preference)?;
    Ok(apply_preference_update(
        effects,
        pool,
        MixChannelId::new(channel_id),
        &actor,
        PreferenceUpdate::Replacement(preference),
        payloads,
        federated,
        actor_credential,
    )
    .await?
    .map(|outcome| MixParticipantPreferenceUpdateOutcome {
        participant: outcome.participant,
        roster_changes: outcome
            .roster_changes
            .into_iter()
            .map(|(delta, _)| (delta.account.id, delta.change))
            .collect(),
    }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn apply_preference_patch(
    effects: &impl crate::effects::RoomEffects,
    pool: &PgPool,
    channel_id: MixChannelId,
    actor: &northstar_room_core::mix::MixRealJid,
    patch: PreferencePatch,
    payloads: &dyn MixEventPayloadRenderer,
    federated: Option<&FederatedMixMutation>,
    actor_credential: Option<&MixActorCredential>,
) -> Result<Option<northstar_room_application::mix_service::CommittedPreference>> {
    Ok(apply_preference_update(
        effects,
        pool,
        channel_id,
        actor,
        PreferenceUpdate::Patch(patch),
        payloads,
        federated,
        actor_credential,
    )
    .await?
    .map(
        |outcome| northstar_room_application::mix_service::CommittedPreference {
            participant_id: MixLocalParticipantId::new(outcome.participant.participant_id),
            preference: outcome.preference,
            roster_changes: outcome
                .roster_changes
                .into_iter()
                .filter_map(|(delta, disabled)| (!disabled).then_some(delta))
                .collect(),
        },
    ))
}

struct PreferenceCommit {
    participant: MixParticipant,
    preference: MixParticipantPreference,
    roster_changes: Vec<(CommittedMixRosterDelta, bool)>,
}

#[allow(clippy::too_many_arguments)]
async fn apply_preference_update(
    effects: &impl crate::effects::RoomEffects,
    pool: &PgPool,
    channel_key: MixChannelId,
    actor: &northstar_room_core::mix::MixRealJid,
    update: PreferenceUpdate<'_>,
    payloads: &dyn MixEventPayloadRenderer,
    federated: Option<&FederatedMixMutation>,
    actor_credential: Option<&MixActorCredential>,
) -> Result<Option<PreferenceCommit>> {
    let (mut transaction, delivery_fence) = begin_mix_delivery_admission(pool).await?;
    guard_federated_mix_mutation_tx(&mut transaction, federated).await?;
    let accounts = if matches!(
        &update,
        PreferenceUpdate::Patch(PreferencePatch {
            share_presence: None,
            ..
        })
    ) {
        BTreeMap::new()
    } else {
        let candidates =
            hosted_pam_candidates_tx(&mut transaction, &channel_key, Some(actor)).await?;
        lock_pam_accounts_with_generation_tx(&mut transaction, &candidates).await?
    };
    let channel_id = channel_key.as_uuid();
    let channel = sqlx::query("SELECT * FROM northstar_mix_channel_lock($1, TRUE)")
        .bind(channel_id)
        .fetch_optional(&mut *transaction)
        .await?
        .as_ref()
        .map(channel_from_row);
    let Some(channel) = channel else {
        transaction.rollback().await?;
        return Ok(None);
    };
    if matches!(&update, PreferenceUpdate::Replacement(preference) if incompatible_preference(&channel, preference))
    {
        transaction.rollback().await?;
        return Ok(None);
    }
    let participant_row = sqlx::query("SELECT * FROM northstar_mix_participant_lock($1, $2)")
        .bind(channel_id)
        .bind(actor.as_str())
        .fetch_optional(&mut *transaction)
        .await?;
    let Some(old_row) = participant_row else {
        transaction.rollback().await?;
        return Ok(None);
    };
    let participant = participant_from_row(&old_row);
    let old_preference = MixParticipantPreference {
        jid_visibility: old_row.get("jid_visibility"),
        private_messages: old_row.get("private_messages"),
        vcard: old_row.get("vcard"),
        share_presence: old_row.get("share_presence"),
    };
    let preference = match update {
        PreferenceUpdate::Replacement(preference) => preference.clone(),
        PreferenceUpdate::Patch(patch) => {
            let preference = patch.apply(old_preference.clone());
            validate_mix_participant_preference(&preference)?;
            if incompatible_preference(&channel, &preference) {
                transaction.rollback().await?;
                return Ok(None);
            }
            preference
        }
    };
    let channel_jid = channel.jid();
    let local_users = if old_preference.share_presence != preference.share_presence {
        let users = hosted_pam_candidates_tx(&mut transaction, &channel_key, Some(actor)).await?;
        anyhow::ensure!(
            users.iter().all(|user| accounts.contains_key(user)),
            "MIX preference PAM membership changed during admission"
        );
        users
    } else {
        Vec::new()
    };
    let stored: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_mix_participant_preferences_put($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(channel_id)
    .bind(participant.participant_id)
    .bind(&preference.jid_visibility)
    .bind(&preference.private_messages)
    .bind(&preference.vcard)
    .bind(preference.share_presence)
    .bind(actor_credential.map(MixActorCredential::as_str))
    .fetch_one(&mut *transaction)
    .await?;
    anyhow::ensure!(
        stored == Some(true),
        "MIX preference capability refused a checked preference"
    );
    let old_visible = participant_jid_visible(&channel, &old_preference);
    let new_visible = participant_jid_visible(&channel, &preference);
    if old_preference.share_presence != preference.share_presence || old_visible != new_visible {
        let old_presence =
            remove_mix_presence_tx(&mut transaction, channel_id, participant.participant_id)
                .await?;
        for item in old_presence {
            enqueue_mix_presence_event_tx(
                &mut transaction,
                &delivery_fence,
                MixPresenceProjection {
                    channel: &channel,
                    participant: &participant,
                    preference: &old_preference,
                    item: &item,
                    unavailable: true,
                    event_id: Uuid::new_v4(),
                    extra_recipients: Vec::new(),
                },
                payloads,
            )
            .await?;
            if preference.share_presence {
                let Some(source_full_jid) = item.source_full_jid.as_deref() else {
                    // A legacy row without its real publishing resource may
                    // be retracted, but must never be made newly JID-visible.
                    continue;
                };
                let source = northstar_xmpp_types::jid::CanonicalJid::parse(source_full_jid)?;
                let public_resource = if new_visible {
                    source
                        .resourcepart()
                        .context("MIX presence source lost its resource")?
                        .to_owned()
                } else {
                    Uuid::new_v4().simple().to_string()
                };
                let new_item_id =
                    mix_presence_item_id(&channel, participant.participant_id, &public_resource)?;
                let event_id = store_mix_event_tx(
                    &mut transaction,
                    &channel,
                    NODE_PRESENCE,
                    &new_item_id,
                    Some(&participant),
                    &item.payload,
                    Some(source_full_jid),
                )
                .await?
                .context("MIX preference presence event unexpectedly conflicted")?;
                let new_item = MixPresenceItem {
                    item_id: new_item_id,
                    payload: item.payload,
                    source_full_jid: Some(source_full_jid.to_owned()),
                };
                enqueue_mix_presence_event_tx(
                    &mut transaction,
                    &delivery_fence,
                    MixPresenceProjection {
                        channel: &channel,
                        participant: &participant,
                        preference: &preference,
                        item: &new_item,
                        unavailable: false,
                        event_id,
                        extra_recipients: Vec::new(),
                    },
                    payloads,
                )
                .await?;
            }
        }
    }
    let rendered = payloads.participant_payload(&channel, &participant, &preference);
    let participant_event_id = store_mix_event_tx(
        &mut transaction,
        &channel,
        NODE_PARTICIPANTS,
        &participant.participant_id.to_string(),
        Some(&participant),
        &rendered,
        None,
    )
    .await?
    .context("MIX preference participant event unexpectedly conflicted")?;
    enqueue_mix_node_event_tx(
        &mut transaction,
        &delivery_fence,
        MixNodeProjection {
            channel: &channel,
            node: NODE_PARTICIPANTS,
            item_id: &participant.participant_id.to_string(),
            payload: Some(&rendered),
            retract: false,
            event_id: participant_event_id,
            extra_recipients: Vec::new(),
        },
        payloads,
    )
    .await?;
    let mut roster_changes = Vec::with_capacity(local_users.len());
    let annotation =
        MixParticipantId::Local(MixLocalParticipantId::new(participant.participant_id));
    for user_id in local_users {
        let (account, disabled, auth_generation) = &accounts[&user_id];
        let change = upsert_mix_roster_tx(
            &mut transaction,
            user_id,
            &channel_jid,
            channel.name.as_deref(),
            preference.share_presence,
        )
        .await?;
        roster_changes.push((
            CommittedMixRosterDelta {
                auth_generation: Some(*auth_generation),
                ..CommittedMixRosterDelta::new(account.clone(), change, Some(annotation.clone()))
            },
            *disabled,
        ));
    }
    finalize_federated_mix_mutation_tx(
        effects,
        &mut transaction,
        federated,
        FederatedMixSuccess::Preference {
            preference: preference.clone(),
        },
        payloads,
    )
    .await?;
    transaction.commit().await?;
    Ok(Some(PreferenceCommit {
        participant,
        preference,
        roster_changes,
    }))
}
