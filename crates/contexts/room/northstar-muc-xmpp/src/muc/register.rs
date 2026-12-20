//! XEP-0045 room registration IQ handlers.

use super::*;
use northstar_room_application::muc_service::{
    MucReadPrincipal, MucRoomView, MucRoomViewKind, MucRoomViewer,
};

pub async fn muc_register_get(
    session: &impl MucSession,
    id: &str,
    iq: Node<'_, '_>,
) -> Result<MucAction> {
    let Some(user) = session.user() else {
        return Ok(MucAction::Send(iq_error(id, "not-authorized")));
    };
    let Some((room_jid, room_localpart)) = iq
        .attribute("to")
        .and_then(|value| canonical_local_muc_room(value, &muc_domain(session)))
    else {
        return Ok(MucAction::Send(iq_error(id, "jid-malformed")));
    };
    let bare_jid = format!("{}@{}", user.username, session.host().local_domain());
    let MucRoomView::Found {
        room,
        reserved_nick,
        ..
    } = session
        .host()
        .muc_service()
        .room_view(
            &room_localpart,
            MucRoomViewer {
                full_jid: session.full_jid(),
                principal: Some(MucReadPrincipal::Local {
                    user_id: user.id,
                    bare_jid: &bare_jid,
                }),
                federated: false,
                occupancy: None,
            },
            MucRoomViewKind::Registration,
        )
        .await?
    else {
        return Ok(MucAction::Send(iq_error_from(
            id,
            &room_jid,
            "item-not-found",
        )));
    };
    let room = room.room;
    if !room.allow_registration {
        return Ok(MucAction::Send(iq_error_from(id, &room_jid, "not-allowed")));
    }
    let payload = if let Some(nick) = reserved_nick {
        XmlElement::namespaced("query", "jabber:iq:register")
            .child(XmlElement::new("registered"))
            .child(XmlElement::new("username").text(nick))
            .finish()
    } else {
        let title = format!(
            "{} Registration",
            room.title.as_deref().unwrap_or(&room.localpart)
        );
        XmlElement::namespaced("query", "jabber:iq:register")
            .child(
                XmlElement::namespaced("x", "jabber:x:data")
                    .attr("type", "form")
                    .child(XmlElement::new("title").text(title))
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
    Ok(MucAction::Send(iq_result_from(id, &room_jid, &payload)))
}

pub async fn muc_register_set(
    session: &impl MucSession,
    id: &str,
    iq: Node<'_, '_>,
    query: Node<'_, '_>,
) -> Result<MucAction> {
    let Some(user) = session.user() else {
        return Ok(MucAction::Send(iq_error(id, "not-authorized")));
    };
    if session.full_jid().is_none() {
        return Ok(MucAction::Send(iq_error(id, "not-authorized")));
    }
    let Some((room_jid, room_localpart)) = iq
        .attribute("to")
        .and_then(|value| canonical_local_muc_room(value, &muc_domain(session)))
    else {
        return Ok(MucAction::Send(iq_error(id, "jid-malformed")));
    };
    let Some(initial_room) = session
        .host()
        .muc_service()
        .local_room_snapshot(&room_localpart)
        .await?
    else {
        return Ok(MucAction::Send(iq_error_from(
            id,
            &room_jid,
            "item-not-found",
        )));
    };
    let gated_room_id = initial_room.id;
    let gated_room_epoch = initial_room.room_epoch;
    // The initial snapshot only identifies the room gate. Re-read all
    // mutable policy after acquiring it so a concurrent owner/admin
    // command cannot commit a new access model while this request applies
    // stale in-memory side effects.
    let Some(room) = session
        .host()
        .muc_service()
        .local_room_snapshot(&room_localpart)
        .await?
    else {
        return Ok(MucAction::Send(iq_error_from(
            id,
            &room_jid,
            "item-not-found",
        )));
    };
    if room.id != gated_room_id || room.room_epoch != gated_room_epoch {
        return Ok(MucAction::Send(iq_error_from(
            id,
            &room_jid,
            "item-not-found",
        )));
    }
    if !room.allow_registration {
        return Ok(MucAction::Send(iq_error_from(id, &room_jid, "not-allowed")));
    }
    let requester_bare = format!("{}@{}", user.username, session.host().local_domain());
    let elements = query
        .children()
        .filter(|node| node.is_element())
        .collect::<Vec<_>>();
    if elements.len() == 1
        && elements[0].tag_name().name() == "remove"
        && elements[0].tag_name().namespace() == Some("jabber:iq:register")
        && !elements[0].children().any(|node| node.is_element())
    {
        session.host().admit_muc_pg_mutation()?;
        let Some(full_jid) = session.full_jid() else {
            return Ok(MucAction::Send(iq_error_from(
                id,
                &room_jid,
                "not-authorized",
            )));
        };
        let Some(actor_credential) = session.muc_stream_credential().await? else {
            return Ok(MucAction::Send(iq_error_from(
                id,
                &room_jid,
                "resource-constraint",
            )));
        };
        let operation_id = session.host().muc_time_sources().new_uuid();
        let outcome = session
            .host()
            .muc_service()
            .mutate_local_cluster_registration(
                operation_id,
                room.id,
                room.room_epoch,
                room.config_version,
                &ClusterMucPrincipal::Local {
                    user_id: user.id,
                    bare_jid: requester_bare.clone(),
                },
                full_jid,
                None,
                Some(&actor_credential),
            )
            .await?;
        return match outcome {
            ClusterMucRegistrationOutcome::Applied { .. }
            | ClusterMucRegistrationOutcome::Replay { .. } => {
                session
                    .host()
                    .wake_committed_muc_operation(operation_id)
                    .await?;
                Ok(MucAction::Send(iq_result_from(id, &room_jid, "")))
            }
            ClusterMucRegistrationOutcome::Outcast | ClusterMucRegistrationOutcome::NotAllowed => {
                Ok(MucAction::Send(iq_error_from(id, &room_jid, "forbidden")))
            }
            ClusterMucRegistrationOutcome::Conflict => {
                Ok(MucAction::Send(iq_error_from(id, &room_jid, "conflict")))
            }
            ClusterMucRegistrationOutcome::Stale | ClusterMucRegistrationOutcome::Destroyed => Ok(
                MucAction::Send(iq_error_from(id, &room_jid, "item-not-found")),
            ),
        };
    }
    if elements.len() != 1
        || elements[0].tag_name().name() != "x"
        || elements[0].tag_name().namespace() != Some("jabber:x:data")
        || elements[0].attribute("type") != Some("submit")
        || xdata_field(elements[0], "FORM_TYPE") != Some("http://jabber.org/protocol/muc#register")
    {
        return Ok(MucAction::Send(iq_error_from(id, &room_jid, "bad-request")));
    }
    let Some(nick) = xdata_field(elements[0], "muc#register_roomnick") else {
        return Ok(MucAction::Send(iq_error_from(id, &room_jid, "bad-request")));
    };
    let Ok(nick) = prepare_muc_nick(nick) else {
        return Ok(MucAction::Send(iq_error_from(
            id,
            &room_jid,
            "not-acceptable",
        )));
    };
    session.host().admit_muc_pg_mutation()?;
    let Some(full_jid) = session.full_jid() else {
        return Ok(MucAction::Send(iq_error_from(
            id,
            &room_jid,
            "not-authorized",
        )));
    };
    let Some(actor_credential) = session.muc_stream_credential().await? else {
        return Ok(MucAction::Send(iq_error_from(
            id,
            &room_jid,
            "resource-constraint",
        )));
    };
    let operation_id = session.host().muc_time_sources().new_uuid();
    let outcome = session
        .host()
        .muc_service()
        .mutate_local_cluster_registration(
            operation_id,
            room.id,
            room.room_epoch,
            room.config_version,
            &ClusterMucPrincipal::Local {
                user_id: user.id,
                bare_jid: requester_bare.clone(),
            },
            full_jid,
            Some(&nick),
            Some(&actor_credential),
        )
        .await?;
    match outcome {
        ClusterMucRegistrationOutcome::Applied { .. }
        | ClusterMucRegistrationOutcome::Replay { .. } => {
            session
                .host()
                .wake_committed_muc_operation(operation_id)
                .await?;
            Ok(MucAction::Send(iq_result_from(id, &room_jid, "")))
        }
        ClusterMucRegistrationOutcome::Conflict => {
            Ok(MucAction::Send(iq_error_from(id, &room_jid, "conflict")))
        }
        ClusterMucRegistrationOutcome::Outcast | ClusterMucRegistrationOutcome::NotAllowed => {
            Ok(MucAction::Send(iq_error_from(id, &room_jid, "forbidden")))
        }
        ClusterMucRegistrationOutcome::Stale | ClusterMucRegistrationOutcome::Destroyed => Ok(
            MucAction::Send(iq_error_from(id, &room_jid, "item-not-found")),
        ),
    }
}
