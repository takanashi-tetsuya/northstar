//! Handle federated voice requests and approvals.

use super::*;
use crate::muc::message::{addressed, voice_routes};
use crate::muc::MucVoiceForm;
use northstar_room_application::muc_service::{
    MucAddressedActor, MucAddressedOutcome, MucAddressedRequest,
};

pub(super) async fn handle_voice_request(
    state: &impl MucHost,
    authenticated_domain: &str,
    request: &FederatedMessageRequest,
    address: &MessageAddress<'_>,
) -> Result<MessageStep<()>> {
    let authenticated_domain = canonical_authenticated_domain(authenticated_domain);
    let actor = MucAddressedActor::Federated {
        authenticated_domain: &authenticated_domain,
        full_jid: &address.actor_full_jid,
    };
    let outcome = state
        .muc_service()
        .muc_addressed_authority(
            localpart(&address.room_jid),
            MucAddressedRequest::Voice { actor },
        )
        .await?;
    if matches!(
        outcome,
        MucAddressedOutcome::NotJoined
            | MucAddressedOutcome::MissingRoom
            | MucAddressedOutcome::NotAuthorized
    ) {
        let (error_type, condition) = addressed::rejection(&outcome);
        return Ok(MessageStep::Done(federated_error(
            &request.stanza,
            address.from,
            error_type,
            condition,
        )));
    }
    if address.to_jid.resourcepart().is_some()
        || !matches!(request.stanza.kind.as_deref(), None | Some("normal"))
    {
        return Ok(MessageStep::Done(federated_error(
            &request.stanza,
            address.from,
            "modify",
            "bad-request",
        )));
    }
    let MucAddressedOutcome::Voice {
        requester,
        moderators,
    } = outcome
    else {
        let (error_type, condition) = addressed::rejection(&outcome);
        return Ok(MessageStep::Done(federated_error(
            &request.stanza,
            address.from,
            error_type,
            condition,
        )));
    };
    voice_routes::deliver_voice_request(state, &address.room_jid, &requester, moderators, true)
        .await;
    Ok(MessageStep::Done(None))
}

pub(super) async fn handle_voice_form<S: MucHost>(
    state: &S,
    _authenticated_domain: &str,
    connection_id: &uuid::Uuid,
    request: &FederatedMessageRequest,
    address: &MessageAddress<'_>,
    occupancy: &RoomOccupancy<S>,
    voice_form: Option<&MucVoiceForm>,
) -> Result<MessageStep<()>> {
    let &MessageAddress {
        from,
        ref to_jid,
        ref room_jid,
        ..
    } = address;
    let RoomOccupancy { own, room } = occupancy;
    if let Some(voice_form) = voice_form {
        if to_jid.resourcepart().is_some()
            || !matches!(request.stanza.kind.as_deref(), None | Some("normal"))
        {
            return Ok(MessageStep::Done(federated_error(
                &request.stanza,
                from,
                "modify",
                "bad-request",
            )));
        }
        let mut occupants = state
            .federated_muc_global_occupants(room_jid)
            .await
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(nick, json)| {
                serde_json::from_str::<SerializableMucOccupant>(&json)
                    .ok()
                    .map(|occupant| (nick, occupant))
            })
            .collect::<std::collections::HashMap<_, _>>();
        for (_, occupant) in state.muc_occupants_for(room_jid) {
            occupants.insert(
                occupant.nick.clone(),
                SerializableMucOccupant::from(&occupant),
            );
        }
        match voice_form {
            crate::muc::MucVoiceForm::Request => {
                unreachable!("voice requests use addressed authority")
            }
            crate::muc::MucVoiceForm::Approval { jid, nick, allow } => {
                if own.role != "moderator" {
                    return Ok(MessageStep::Done(federated_error(
                        &request.stanza,
                        from,
                        "auth",
                        "forbidden",
                    )));
                }
                let Some(target) = occupants.get(nick) else {
                    return Ok(MessageStep::Done(federated_error(
                        &request.stanza,
                        from,
                        "cancel",
                        "item-not-found",
                    )));
                };
                if target.full_jid != *jid || target.role != "visitor" {
                    return Ok(MessageStep::Done(federated_error(
                        &request.stanza,
                        from,
                        "cancel",
                        "not-allowed",
                    )));
                }
                if !allow {
                    return Ok(MessageStep::Done(None));
                }
                let service = state.muc_service();
                let Some(actor_target) = service
                    .local_cluster_occupancy_target_by_nick(room.id, room.room_epoch, &own.nick)
                    .await?
                else {
                    return Ok(MessageStep::Done(federated_error(
                        &request.stanza,
                        from,
                        "auth",
                        "forbidden",
                    )));
                };
                let Some(target_authority) = service
                    .local_cluster_occupancy_target_by_nick(room.id, room.room_epoch, &target.nick)
                    .await?
                else {
                    return Ok(MessageStep::Done(federated_error(
                        &request.stanza,
                        from,
                        "cancel",
                        "item-not-found",
                    )));
                };
                if actor_target.full_jid != own.full_jid
                    || actor_target.connection_uuid != own.connection_id
                    || target_authority.full_jid != target.full_jid
                    || target_authority.connection_uuid != target.connection_id
                {
                    return Ok(MessageStep::Done(federated_error(
                        &request.stanza,
                        from,
                        "cancel",
                        "item-not-found",
                    )));
                }
                let operation_id =
                    northstar_room_application::muc_service::operation_id(&serde_json::json!({
                        "kind":"voice_approval","stream":*connection_id,
                        "stanza_id":request.stanza.id,"room":room_jid,
                        "actor":actor_target,"target":target_authority,"role":"participant"
                    }))?;
                match service
                    .change_local_cluster_role(
                        operation_id,
                        &actor_target,
                        &target_authority,
                        "participant",
                        None,
                        state.federated_muc_peer_credential(*connection_id).as_ref(),
                    )
                    .await?
                {
                    ClusterMucTransitionOutcome::Applied | ClusterMucTransitionOutcome::Replay => {}
                    ClusterMucTransitionOutcome::Unauthorized => {
                        return Ok(MessageStep::Done(federated_error(
                            &request.stanza,
                            from,
                            "auth",
                            "forbidden",
                        )));
                    }
                    _ => {
                        return Ok(MessageStep::Done(federated_error(
                            &request.stanza,
                            from,
                            "cancel",
                            "item-not-found",
                        )));
                    }
                }
                if let Err(error) = state.wake_committed_muc_operation(operation_id).await {
                    tracing::warn!(?error, %operation_id, "committed federated MUC voice approval wake failed; PostgreSQL outbox will catch up");
                }
                return Ok(MessageStep::Done(None));
            }
        }
    }
    Ok(MessageStep::Next(()))
}
