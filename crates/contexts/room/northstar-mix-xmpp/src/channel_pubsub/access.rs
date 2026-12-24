use super::*;
use northstar_room_application::mix_service::MixChannelListFull;
use northstar_room_core::mix::{MixChannelId, MixRealJid};

pub(super) async fn get(
    state: &Arc<impl MixHost>,
    request: &OwnedIq,
    channel: &MixChannel,
    actor: &str,
    reply_to: &str,
    node: &str,
    max: i64,
) -> Result<String> {
    let entries = match state
        .mix_service()
        .authorized_mix_access_entries(channel.id, actor, node == NODE_BANNED, max)
        .await?
    {
        MixReadOutcome::Found(entries) => entries,
        MixReadOutcome::Unauthorized | MixReadOutcome::NotFound => {
            return Ok(iq_error_to(
                &request.id,
                &channel.jid(),
                reply_to,
                "auth",
                "forbidden",
            ));
        }
    };
    let mut items = XmlElement::new("items").attr("node", node);
    for entry in &entries {
        items.push_child(XmlElement::new("item").attr("id", entry));
    }
    let payload = XmlElement::namespaced("pubsub", PUBSUB_NS)
        .child(items)
        .finish();
    Ok(iq_result_to(
        &request.id,
        &channel.jid(),
        reply_to,
        &payload,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn publish(
    state: &Arc<impl MixHost>,
    request: &OwnedIq,
    channel: &MixChannel,
    actor: &str,
    reply_to: &str,
    node: &str,
    item_count: usize,
    item_ids: &[String],
    fields: &BTreeMap<String, Vec<String>>,
    federated: Option<&FederatedMixMutation>,
    actor_credential: Option<&MixActorCredential>,
) -> Result<String> {
    anyhow::ensure!(
        item_count == 1 && item_ids.len() == 1,
        "MIX access publish requires one identified item"
    );
    anyhow::ensure!(
        fields.is_empty(),
        "MIX access items do not contain payloads"
    );
    let pattern =
        northstar_room_application::mix_service::canonical_mix_access_pattern(&item_ids[0])?;
    change(
        state,
        request,
        channel,
        actor,
        reply_to,
        node,
        &pattern,
        MixAccessEntryOperation::Publish { reason: None },
        federated,
        actor_credential,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn retract(
    state: &Arc<impl MixHost>,
    request: &OwnedIq,
    channel: &MixChannel,
    actor: &str,
    reply_to: &str,
    node: &str,
    item_ids: &[String],
    federated: Option<&FederatedMixMutation>,
    actor_credential: Option<&MixActorCredential>,
) -> Result<String> {
    let pattern =
        northstar_room_application::mix_service::canonical_mix_access_pattern(&item_ids[0])?;
    change(
        state,
        request,
        channel,
        actor,
        reply_to,
        node,
        &pattern,
        MixAccessEntryOperation::Retract,
        federated,
        actor_credential,
    )
    .await
}

/// Both a ban and a withdrawn allowance can remove participants, whose own
/// accounts then get a roster change.
#[allow(clippy::too_many_arguments)]
async fn change(
    state: &Arc<impl MixHost>,
    request: &OwnedIq,
    channel: &MixChannel,
    actor: &str,
    reply_to: &str,
    node: &str,
    pattern: &str,
    operation: MixAccessEntryOperation<'_>,
    federated: Option<&FederatedMixMutation>,
    actor_credential: Option<&MixActorCredential>,
) -> Result<String> {
    let committed = match state
        .mix_service()
        .set_mix_access_entry_committed(
            &MixChannelId::new(channel.id),
            &MixRealJid::parse(actor)?,
            pattern,
            if node == NODE_BANNED {
                MixAccessList::Banned
            } else {
                MixAccessList::Allowed
            },
            operation,
            federated,
            actor_credential,
        )
        .await
    {
        Ok(committed) => committed,
        Err(error) if error.is::<MixChannelListFull>() => {
            return Ok(iq_error_to(
                &request.id,
                &channel.jid(),
                reply_to,
                "wait",
                "resource-constraint",
            ));
        }
        Err(error) => return Err(error),
    };
    if committed.outcome.is_none() {
        return Ok(iq_error_to(
            &request.id,
            &channel.jid(),
            reply_to,
            "auth",
            "forbidden",
        ));
    }
    for delta in &committed.roster {
        push_mix_roster_update(state, delta).await?;
    }
    Ok(iq_result_to(
        &request.id,
        &channel.jid(),
        reply_to,
        &mix_empty_pubsub(),
    ))
}
