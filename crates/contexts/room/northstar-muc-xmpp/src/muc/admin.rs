//! XEP-0045 admin IQ handlers.

use super::*;
use northstar_room_application::muc_service::{
    MucAdminList, MucAdminListKind, MucManagementViewer, MucOccupancyProof, MucReadPrincipal,
};

pub async fn muc_admin_get(
    session: &impl MucSession,
    id: &str,
    iq: Node<'_, '_>,
    query: Node<'_, '_>,
) -> Result<MucAction> {
    let Some(user) = session.user() else {
        return Ok(MucAction::Send(iq_error(id, "not-authorized")));
    };
    let Some(full_jid) = session.full_jid() else {
        return Ok(MucAction::Send(iq_error(id, "not-authorized")));
    };
    let Some((room_jid_owned, room_localpart)) = iq
        .attribute("to")
        .and_then(|value| canonical_local_muc_room(value, &muc_domain(session)))
    else {
        return Ok(MucAction::Send(iq_error(id, "jid-malformed")));
    };
    let room_jid = room_jid_owned.as_str();
    let fields = query
        .children()
        .find(|node| node.is_element() && node.tag_name().name() == "item")
        .map(|item| (item.attribute("affiliation"), item.attribute("role")));
    let kind = match fields {
        Some((None, Some(role @ ("moderator" | "participant" | "visitor")))) => {
            MucAdminListKind::Role(role)
        }
        Some((Some(affiliation @ ("owner" | "admin" | "member" | "outcast")), None)) => {
            MucAdminListKind::Affiliation(affiliation)
        }
        _ => MucAdminListKind::Invalid,
    };
    let actor = if matches!(kind, MucAdminListKind::Role(_)) {
        validated_muc_occupant(session, room_jid)
            .as_ref()
            .map(occupant_route)
    } else {
        None
    };
    let host = session.host();
    let bare_jid = canonical_bare_key(full_jid)?;
    let viewer = MucManagementViewer {
        principal: MucReadPrincipal::Local {
            user_id: user.id,
            bare_jid: &bare_jid,
        },
        full_jid,
        occupancy: actor.as_ref().map(|route| MucOccupancyProof {
            route,
            authenticated_domain: None,
            node_id: host.muc_cluster_node_id(),
        }),
    };
    let list = match host
        .muc_service()
        .admin_list(&room_localpart, viewer, kind)
        .await?
    {
        MucAdminSnapshot::Authorized(list) => list,
        MucAdminSnapshot::Unauthorized => {
            return Ok(MucAction::Send(iq_error_from(id, room_jid, "forbidden")))
        }
        MucAdminSnapshot::Stale => {
            return Ok(MucAction::Send(iq_error_from(
                id,
                room_jid,
                "item-not-found",
            )))
        }
    };
    let mut result = XmlElement::namespaced("query", "http://jabber.org/protocol/muc#admin");
    match list {
        MucAdminList::Roles(mut list) => {
            let reveal = list.non_anonymous || list.requester_role == "moderator";
            list.entries
                .sort_by(|left, right| left.nick.cmp(&right.nick));
            for entry in list.entries {
                result.push_child(
                    XmlElement::new("item")
                        .attr("nick", &entry.nick)
                        .attr("role", &entry.role)
                        .optional_attr("jid", reveal.then_some(entry.bare_jid.as_str())),
                );
            }
        }
        MucAdminList::Affiliations(entries) => {
            for entry in entries {
                result.push_child(
                    XmlElement::new("item")
                        .attr("affiliation", &entry.affiliation)
                        .attr("jid", &entry.bare_jid),
                );
            }
        }
        MucAdminList::Invalid => {
            return Ok(MucAction::Send(iq_error_from(id, room_jid, "bad-request")))
        }
    }
    Ok(MucAction::Send(iq_result_from(
        id,
        room_jid,
        &result.finish(),
    )))
}

pub async fn muc_admin_set(
    session: &impl MucSession,
    id: &str,
    iq: Node<'_, '_>,
    query: Node<'_, '_>,
) -> Result<MucAction> {
    let Some(user) = session.user() else {
        return Ok(MucAction::Send(iq_error(id, "not-authorized")));
    };
    let Some(full_jid) = session.full_jid() else {
        return Ok(MucAction::Send(iq_error(id, "not-authorized")));
    };
    let Some((room_jid_owned, room_localpart)) = iq
        .attribute("to")
        .and_then(|value| canonical_local_muc_room(value, &muc_domain(session)))
    else {
        return Ok(MucAction::Send(iq_error(id, "jid-malformed")));
    };
    let room_jid = room_jid_owned.as_str();
    let Some(room) = session
        .host()
        .muc_service()
        .local_room_snapshot(&room_localpart)
        .await?
    else {
        return Ok(MucAction::Send(iq_error_from(
            id,
            room_jid,
            "item-not-found",
        )));
    };
    let gated_room_id = room.id;
    let gated_room_epoch = room.room_epoch;
    let Some(room) = session
        .host()
        .muc_service()
        .local_room_snapshot(&room_localpart)
        .await?
    else {
        return Ok(MucAction::Send(iq_error_from(
            id,
            room_jid,
            "item-not-found",
        )));
    };
    if room.id != gated_room_id || room.room_epoch != gated_room_epoch {
        return Ok(MucAction::Send(iq_error_from(
            id,
            room_jid,
            "item-not-found",
        )));
    }
    let actor = authorized_muc_occupant(session, room_jid).await?;
    let items = query
        .children()
        .filter(|node| node.is_element())
        .collect::<Vec<_>>();
    if id.is_empty() || id.len() > 256 {
        return Ok(MucAction::Send(iq_error_from(id, room_jid, "bad-request")));
    }
    let parsed_batch = match parse_muc_admin_batch(&items) {
        Ok(batch) => batch,
        Err(MucAdminParseError::BadRequest) => {
            return Ok(MucAction::Send(iq_error_from(id, room_jid, "bad-request")));
        }
        Err(MucAdminParseError::JidMalformed) => {
            return Ok(MucAction::Send(iq_error_from(
                id,
                room_jid,
                "jid-malformed",
            )));
        }
        Err(MucAdminParseError::NotAcceptable) => {
            return Ok(MucAction::Send(iq_error_from(
                id,
                room_jid,
                "not-acceptable",
            )));
        }
    };
    session.host().admit_muc_pg_mutation()?;
    let actor_target = if let Some(actor) = actor.as_ref() {
        session
            .host()
            .muc_service()
            .local_cluster_occupancy_target(room.id, actor.cluster_epoch, actor.connection_id)
            .await?
    } else {
        None
    };
    let changes = match parsed_batch.service_changes(session.host().local_domain()) {
        Ok(changes) => changes,
        Err(MucAdminParseError::BadRequest) => {
            return Ok(MucAction::Send(iq_error_from(id, room_jid, "bad-request")));
        }
        Err(MucAdminParseError::JidMalformed) => {
            return Ok(MucAction::Send(iq_error_from(
                id,
                room_jid,
                "jid-malformed",
            )));
        }
        Err(MucAdminParseError::NotAcceptable) => {
            return Ok(MucAction::Send(iq_error_from(
                id,
                room_jid,
                "not-acceptable",
            )));
        }
    };
    let Some(actor_credential) = session.muc_stream_credential().await? else {
        return Ok(MucAction::Send(iq_error_from(
            id,
            room_jid,
            "resource-constraint",
        )));
    };
    let result = session
        .host()
        .muc_service()
        .apply_local_cluster_admin_batch(
            session.connection_id(),
            id,
            room_jid,
            room.id,
            room.room_epoch,
            room.config_version,
            actor_target.as_ref(),
            &ClusterMucPrincipal::Local {
                user_id: user.id,
                bare_jid: bare_jid(full_jid).to_owned(),
            },
            full_jid,
            &changes,
            Some(&actor_credential),
        )
        .await?;
    if let Some(condition) = muc_admin_batch_error(result.outcome) {
        return Ok(MucAction::Send(iq_error_from(id, room_jid, condition)));
    }
    if result.outcome == MucAdminBatchOutcome::Applied {
        if let Err(error) = session
            .host()
            .wake_committed_muc_operation(result.operation_id)
            .await
        {
            tracing::warn!(?error, operation_id=%result.operation_id, room=%room_jid,
                    "MUC admin batch committed; event wake will be recovered by polling");
        }
    }
    Ok(MucAction::Send(iq_result_from(id, room_jid, "")))
}
