//! XEP-0045 room registration from a remote actor: the registration form and
//! reserving or releasing a nickname.

use super::*;

#[expect(
    clippy::too_many_arguments,
    reason = "the request context the registration path reads"
)]
pub(super) async fn registration_iq(
    state: &impl MucHost,
    request: FederatedIqRequest,
    facts: &MucRequestFacts,
    authenticated_domain: &str,
    connection_id: uuid::Uuid,
    actor_full_jid: &str,
    actor_bare_jid: &str,
    room_jid: &str,
    room: MucRoom,
    reserved_nick: Option<String>,
) -> Result<Option<String>> {
    let peer_credential = state.federated_muc_peer_credential(connection_id);
    let from = request.stanza.from.as_str();
    if !room.allow_registration {
        return Ok(federated_error(
            &request.stanza,
            from,
            "cancel",
            "not-allowed",
        ));
    }
    if matches!(&request.payload, FederatedIqPayload::RegisterGet) {
        let payload = if let Some(nick) = reserved_nick {
            XmlElement::namespaced("query", "jabber:iq:register")
                .child(XmlElement::new("registered"))
                .child(XmlElement::new("username").text(nick))
                .finish()
        } else {
            XmlElement::namespaced("query", "jabber:iq:register")
                .child(
                    XmlElement::namespaced("x", "jabber:x:data")
                        .attr("type", "form")
                        .child(XmlElement::new("title").text(format!(
                            "{} Registration",
                            room.title.as_deref().unwrap_or(&room.localpart)
                        )))
                        .child(
                            XmlElement::new("instructions")
                                .text("Choose the nickname to reserve in this room."),
                        )
                        .child(xdata_value_field(
                            "FORM_TYPE",
                            "hidden",
                            "http://jabber.org/protocol/muc#register",
                        ))
                        .child(
                            XmlElement::new("field")
                                .attr("var", "muc#register_roomnick")
                                .attr("type", "text-single")
                                .child(XmlElement::new("required")),
                        ),
                )
                .finish()
        };
        return Ok(Some(federated_iq_result(
            &request.stanza,
            room_jid,
            actor_full_jid,
            &payload,
        )));
    }
    let action = match parse_federated_registration_action(&request.stanza.raw) {
        Ok(action) => action,
        Err(condition) => {
            return Ok(federated_error(&request.stanza, from, "modify", condition));
        }
    };
    let room = { room };
    match action {
        FederatedRegistrationAction::Remove => {
            state.federated_muc_admit_mutation()?;
            let operation_id = facts.id;
            let outcome = state
                .muc_service()
                .mutate_local_cluster_registration(
                    operation_id,
                    room.id,
                    room.room_epoch,
                    room.config_version,
                    &ClusterMucPrincipal::Federated {
                        bare_jid: actor_bare_jid.to_owned(),
                        authenticated_domain: authenticated_domain.to_owned(),
                    },
                    actor_full_jid,
                    None,
                    peer_credential.as_ref(),
                )
                .await?;
            match outcome {
                ClusterMucRegistrationOutcome::Applied { .. }
                | ClusterMucRegistrationOutcome::Replay { .. } => Ok(committed_registration_reply(
                    state.wake_committed_muc_operation(operation_id),
                    operation_id,
                    &request.stanza,
                    room_jid,
                    actor_full_jid,
                )
                .await),
                ClusterMucRegistrationOutcome::Conflict => {
                    Ok(federated_error(&request.stanza, from, "cancel", "conflict"))
                }
                ClusterMucRegistrationOutcome::Outcast
                | ClusterMucRegistrationOutcome::NotAllowed => {
                    Ok(federated_error(&request.stanza, from, "auth", "forbidden"))
                }
                ClusterMucRegistrationOutcome::Stale | ClusterMucRegistrationOutcome::Destroyed => {
                    Ok(federated_error(
                        &request.stanza,
                        from,
                        "cancel",
                        "item-not-found",
                    ))
                }
            }
        }
        FederatedRegistrationAction::Register(nick) => {
            state.federated_muc_admit_mutation()?;
            let operation_id = facts.id;
            let outcome = state
                .muc_service()
                .mutate_local_cluster_registration(
                    operation_id,
                    room.id,
                    room.room_epoch,
                    room.config_version,
                    &ClusterMucPrincipal::Federated {
                        bare_jid: actor_bare_jid.to_owned(),
                        authenticated_domain: authenticated_domain.to_owned(),
                    },
                    actor_full_jid,
                    Some(&nick),
                    peer_credential.as_ref(),
                )
                .await?;
            match outcome {
                ClusterMucRegistrationOutcome::Applied { .. }
                | ClusterMucRegistrationOutcome::Replay { .. } => Ok(committed_registration_reply(
                    state.wake_committed_muc_operation(operation_id),
                    operation_id,
                    &request.stanza,
                    room_jid,
                    actor_full_jid,
                )
                .await),
                ClusterMucRegistrationOutcome::Conflict => {
                    Ok(federated_error(&request.stanza, from, "cancel", "conflict"))
                }
                ClusterMucRegistrationOutcome::Outcast
                | ClusterMucRegistrationOutcome::NotAllowed => {
                    Ok(federated_error(&request.stanza, from, "auth", "forbidden"))
                }
                ClusterMucRegistrationOutcome::Stale | ClusterMucRegistrationOutcome::Destroyed => {
                    Ok(federated_error(
                        &request.stanza,
                        from,
                        "cancel",
                        "item-not-found",
                    ))
                }
            }
        }
    }
}
