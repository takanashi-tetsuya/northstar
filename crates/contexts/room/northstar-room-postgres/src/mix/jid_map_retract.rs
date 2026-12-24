//! MIX JID maps, invitations, private message recipients and message retraction.

use super::publish::matches_locked_publisher_identity;
use super::*;
use crate::effects::RoomEffects;
use northstar_room_application::mix_service::MixPublisherIdentity;
use northstar_room_core::mix::{MixChannelId, MixRealJid};

mod invitation;
pub(crate) use self::invitation::execute_mix_invitation;
use self::invitation::{store_mix_invitation, InvitationWrite};

#[cfg(any(test, feature = "test-support"))]
pub async fn mix_jid_map_entries(
    pool: &PgPool,
    channel_id: Uuid,
    actor: &str,
    limit: i64,
) -> Result<Option<Vec<(String, String)>>> {
    let actor = canonical_user_bare(actor)?;
    let mut transaction = pool.begin().await?;
    let exists = sqlx::query("SELECT id FROM northstar_mix_channel_lock($1, FALSE)")
        .bind(channel_id)
        .fetch_optional(&mut *transaction)
        .await?;
    if exists.is_none() {
        transaction.rollback().await?;
        return Ok(None);
    }
    let authorized: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM mix_channel_roles WHERE channel_id = $1 AND jid = $2)",
    )
    .bind(channel_id)
    .bind(&actor)
    .fetch_one(&mut *transaction)
    .await?;
    if !authorized {
        transaction.rollback().await?;
        return Ok(None);
    }
    let rows = sqlx::query(
        "SELECT participant_id::text AS participant_id, jid FROM mix_participants WHERE channel_id = $1 ORDER BY participant_id LIMIT $2",
    )
    .bind(channel_id)
    .bind(limit.clamp(1, 500))
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(Some(
        rows.into_iter()
            .map(|row| (row.get("participant_id"), row.get("jid")))
            .collect(),
    ))
}

pub async fn authorized_mix_jid_map_entries(
    pool: &PgPool,
    channel_id: Uuid,
    actor: &str,
    limit: i64,
) -> Result<MixReadOutcome<Vec<(String, String)>>> {
    let mut transaction = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *transaction)
        .await?;
    match authorize_mix_node_read_tx(&mut transaction, channel_id, actor, NODE_JIDMAP).await? {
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
    let rows = sqlx::query(
        "SELECT participant_id::text AS participant_id,jid FROM mix_participants WHERE channel_id=$1 ORDER BY participant_id LIMIT $2",
    )
    .bind(channel_id)
    .bind(limit.clamp(1, 500))
    .fetch_all(&mut *transaction)
    .await?;
    let entries = rows
        .into_iter()
        .map(|row| (row.get("participant_id"), row.get("jid")))
        .collect();
    transaction.commit().await?;
    Ok(MixReadOutcome::Found(entries))
}

#[expect(
    clippy::too_many_arguments,
    reason = "the atomic invitation mutation keeps its principals, token lifetime, renderer, and federation fence explicit"
)]
pub async fn issue_mix_invitation(
    effects: &impl crate::effects::RoomEffects,
    pool: &PgPool,
    channel_id: Uuid,
    inviter: &str,
    invitee: &str,
    token: &str,
    lifetime: northstar_time::Duration,
    payloads: &dyn MixEventPayloadRenderer,
    federated: Option<&FederatedMixMutation>,
    actor_credential: Option<&MixActorCredential>,
) -> Result<bool> {
    let inviter = MixRealJid::parse(inviter)?;
    let invitee = MixRealJid::parse(invitee)?;
    anyhow::ensure!(
        (16..=1024).contains(&token.len()),
        "invalid MIX invitation token"
    );
    store_mix_invitation(
        effects,
        pool,
        InvitationWrite {
            channel_id: &MixChannelId::new(channel_id),
            channel: None,
            inviter: &inviter,
            invitee: &invitee,
            token,
            token_hash: Sha256::digest(token.as_bytes()).into(),
            token_id: Uuid::new_v4(),
            lifetime,
            actor_credential,
        },
        payloads,
        federated,
    )
    .await
}

pub async fn mix_private_message_recipient(
    pool: &PgPool,
    channel_id: Uuid,
    sender: &str,
    recipient_id: Uuid,
) -> Result<Option<(MixParticipant, MixParticipant)>> {
    let sender = canonical_user_bare(sender)?;
    // One MVCC statement binds policy, sender membership, recipient membership
    // and recipient preference to the same snapshot. The previous four-step
    // lookup could deliver after a concurrent leave or policy revocation.
    let row = sqlx::query(
        "SELECT sender.participant_id AS sender_id, sender.jid AS sender_jid,
                sender.nick AS sender_nick, recipient.participant_id AS recipient_id,
                recipient.jid AS recipient_jid, recipient.nick AS recipient_nick
         FROM mix_channels channel
         JOIN mix_participants sender
           ON sender.channel_id = channel.id AND sender.jid = $2
         JOIN mix_participants recipient
           ON recipient.channel_id = channel.id AND recipient.participant_id = $3
         JOIN mix_participant_preferences preference
           ON preference.channel_id = recipient.channel_id
          AND preference.participant_id = recipient.participant_id
         WHERE channel.id = $1 AND channel.allow_private_messages
           AND preference.private_messages = 'allow'",
    )
    .bind(channel_id)
    .bind(sender)
    .bind(recipient_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|row| {
        (
            MixParticipant {
                participant_id: row.get("sender_id"),
                jid: row.get("sender_jid"),
                nick: row.get("sender_nick"),
            },
            MixParticipant {
                participant_id: row.get("recipient_id"),
                jid: row.get("recipient_jid"),
                nick: row.get("recipient_nick"),
            },
        )
    }))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RetractMixMessageOutcome {
    Retracted,
    Existing(MixIntentEvidence),
    IdentityPolicyChanged,
    NotFound,
    Forbidden,
}

#[derive(Clone, Debug)]
pub struct RetractMixMessageAdmission {
    pub outcome: RetractMixMessageOutcome,
    pub recipients: Vec<MixParticipant>,
}

#[expect(
    clippy::too_many_arguments,
    reason = "the channel-locked retraction transaction keeps replay identity and both durable projections explicit"
)]
pub async fn retract_mix_message(
    pool: &PgPool,
    channel_id: Uuid,
    actor: &str,
    target_id: Uuid,
    retraction_id: Uuid,
    tombstone_payload: &str,
    retraction_payload: &str,
    identity: Option<MixBusinessIdentity<'_>>,
    publisher_identity: &MixPublisherIdentity,
    visible_jid: Option<&str>,
    effects: &impl RoomEffects,
    payloads: &dyn MixEventPayloadRenderer,
    actor_credential: Option<&MixActorCredential>,
) -> Result<RetractMixMessageAdmission> {
    let actor = canonical_user_bare(actor)?;
    let (mut transaction, delivery_fence) = begin_mix_delivery_admission(pool).await?;
    let channel_row = sqlx::query("SELECT * FROM northstar_mix_channel_lock($1, TRUE)")
        .bind(channel_id)
        .fetch_optional(&mut *transaction)
        .await?;
    let Some(channel_row) = channel_row else {
        transaction.rollback().await?;
        return Ok(RetractMixMessageAdmission {
            outcome: RetractMixMessageOutcome::NotFound,
            recipients: Vec::new(),
        });
    };
    let channel = channel_from_row(&channel_row);
    if let Some(identity) = identity {
        if let Some(existing) = existing_mix_business_intent_tx(
            &mut transaction,
            channel_id,
            &actor,
            "retraction",
            identity.client_id,
        )
        .await?
        {
            transaction.rollback().await?;
            return Ok(RetractMixMessageAdmission {
                outcome: RetractMixMessageOutcome::Existing(existing),
                recipients: Vec::new(),
            });
        }
    }
    let target = sqlx::query("SELECT publisher_jid FROM northstar_mix_message_lock($1, $2)")
        .bind(channel_id)
        .bind(target_id.to_string())
        .fetch_optional(&mut *transaction)
        .await?;
    let Some(target) = target else {
        transaction.rollback().await?;
        return Ok(RetractMixMessageAdmission {
            outcome: RetractMixMessageOutcome::NotFound,
            recipients: Vec::new(),
        });
    };
    let publisher: Option<String> = target.get("publisher_jid");
    let role: Option<String> =
        sqlx::query_scalar("SELECT role FROM mix_channel_roles WHERE channel_id = $1 AND jid = $2")
            .bind(channel_id)
            .bind(&actor)
            .fetch_optional(&mut *transaction)
            .await?;
    let own_allowed = channel.allow_user_message_retraction && publisher.as_deref() == Some(&actor);
    let admin_allowed = match channel.administrator_retraction_rights.as_str() {
        "administrators" => role.is_some(),
        "owners" => role.as_deref() == Some("owner"),
        _ => false,
    };
    if !own_allowed && !admin_allowed {
        transaction.rollback().await?;
        return Ok(RetractMixMessageAdmission {
            outcome: RetractMixMessageOutcome::Forbidden,
            recipients: Vec::new(),
        });
    }
    let Some(sender) = mix_participant(&mut *transaction, channel_id, &actor).await? else {
        transaction.rollback().await?;
        return Ok(RetractMixMessageAdmission {
            outcome: RetractMixMessageOutcome::Forbidden,
            recipients: Vec::new(),
        });
    };
    if !matches_locked_publisher_identity(
        &mut transaction,
        &channel,
        &sender,
        publisher_identity,
        visible_jid,
    )
    .await?
    {
        transaction.rollback().await?;
        return Ok(RetractMixMessageAdmission {
            outcome: RetractMixMessageOutcome::IdentityPolicyChanged,
            recipients: Vec::new(),
        });
    }
    if let Some(identity) = identity {
        if let Some(existing) = admit_mix_business_intent_tx(
            &mut transaction,
            channel_id,
            &actor,
            "retraction",
            identity,
            retraction_id,
            Some(target_id),
        )
        .await?
        {
            transaction.rollback().await?;
            return Ok(RetractMixMessageAdmission {
                outcome: RetractMixMessageOutcome::Existing(existing),
                recipients: Vec::new(),
            });
        }
    }
    // Migration 0220: the capability repeats the retraction authority check
    // under the channel and message row locks.
    let tombstoned: Option<bool> =
        sqlx::query_scalar("SELECT northstar_mix_message_tombstone($1, $2, $3, $4, $5)")
            .bind(channel_id)
            .bind(target_id.to_string())
            .bind(&actor)
            .bind(tombstone_payload)
            .bind(actor_credential.map(MixActorCredential::as_str))
            .fetch_one(&mut *transaction)
            .await?;
    anyhow::ensure!(
        tombstoned == Some(true),
        "MIX retraction capability refused a checked retraction"
    );
    let stored = store_mix_event_tx(
        &mut transaction,
        &channel,
        NODE_MESSAGES,
        &retraction_id.to_string(),
        Some(&sender),
        retraction_payload,
        None,
    )
    .await?;
    anyhow::ensure!(stored.is_some(), "MIX retraction action identity collided");
    effects
        .record_mix_source_retraction_in_tx(
            &mut transaction,
            &channel.jid(),
            target_id,
            retraction_id,
            &sender.participant_id.to_string(),
        )
        .await?;
    let recipients = mix_subscribers_tx(&mut transaction, channel_id, NODE_MESSAGES).await?;
    let stanza_template = recipients
        .first()
        .map(|recipient| {
            payloads.retraction_delivery_stanza(
                &channel,
                &sender,
                recipient,
                retraction_id,
                target_id,
                visible_jid,
            )
        })
        .transpose()?
        .unwrap_or_default();
    enqueue_mix_deliveries_tx(
        &mut transaction,
        &delivery_fence,
        MixDeliveryProjection {
            channel: &channel,
            event_id: retraction_id,
            recipients: &recipients,
            stanza_template: &stanza_template,
            authoritative_stanza_id: Some(retraction_id),
            archive: true,
            encrypted: false,
            sender: Some(&sender),
        },
    )
    .await?;
    transaction.commit().await?;
    Ok(RetractMixMessageAdmission {
        outcome: RetractMixMessageOutcome::Retracted,
        recipients,
    })
}
