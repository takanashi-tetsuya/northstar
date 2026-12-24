//! Federated MUC admin handling.

use super::*;

use northstar_room_application::muc_service::{
    MucAdminList, MucAdminListKind, MucAdminSnapshot, MucManagementViewer,
};

pub async fn federated_muc_admin_get<H: MucHost>(
    state: &H,
    stanza: &FederatedStanza,
    room_jid: &str,
    viewer: MucManagementViewer<'_>,
    requested_affiliation: Option<&str>,
    requested_role: Option<&str>,
) -> Result<Option<String>> {
    let kind = match (requested_affiliation, requested_role) {
        (None, Some(role @ ("moderator" | "participant" | "visitor"))) => {
            MucAdminListKind::Role(role)
        }
        (Some(affiliation), None) => MucAdminListKind::Affiliation(affiliation),
        _ => MucAdminListKind::Invalid,
    };
    let list = match state
        .muc_service()
        .admin_list(localpart(room_jid), viewer, kind)
        .await?
    {
        MucAdminSnapshot::Authorized(list) => list,
        MucAdminSnapshot::Stale => {
            return Ok(federated_error(
                stanza,
                &stanza.from,
                "cancel",
                "item-not-found",
            ))
        }
        MucAdminSnapshot::Unauthorized => {
            let condition = if viewer.occupancy.is_some() {
                "forbidden"
            } else {
                "not-authorized"
            };
            return Ok(federated_error(stanza, &stanza.from, "auth", condition));
        }
    };
    let mut payload = XmlElement::namespaced("query", "http://jabber.org/protocol/muc#admin");
    match list {
        MucAdminList::Roles(mut list) => {
            let reveal = list.non_anonymous || list.requester_role == "moderator";
            list.entries
                .sort_by(|left, right| left.nick.cmp(&right.nick));
            for entry in list.entries {
                payload.push_child(
                    XmlElement::new("item")
                        .attr("nick", &entry.nick)
                        .attr("role", &entry.role)
                        .optional_attr("jid", reveal.then_some(entry.bare_jid.as_str())),
                );
            }
        }
        MucAdminList::Affiliations(entries) => {
            for entry in entries {
                payload.push_child(
                    XmlElement::new("item")
                        .attr("affiliation", entry.affiliation)
                        .attr("jid", entry.bare_jid),
                );
            }
        }
        MucAdminList::Invalid => {
            return Ok(federated_error(
                stanza,
                &stanza.from,
                "modify",
                "bad-request",
            ))
        }
    }
    Ok(Some(federated_iq_result(
        stanza,
        room_jid,
        viewer.full_jid,
        &payload.finish(),
    )))
}

pub struct OccupantChange<'a> {
    pub affiliation: Option<&'a str>,
    pub role: Option<&'a str>,
    pub reason: Option<&'a str>,
}

pub async fn publish_occupant_change<H: MucHost>(
    state: &H,
    room: &MucRoom,
    actor: &Occupant<H>,
    mut target: Occupant<H>,
    change: OccupantChange<'_>,
) -> Result<()> {
    let proposed_affiliation = change.affiliation.unwrap_or(&target.affiliation).to_owned();
    let proposed_role = if let Some(role) = change.role {
        role
    } else {
        if matches!(proposed_affiliation.as_str(), "owner" | "admin") {
            "moderator"
        } else if room.moderated && proposed_affiliation == "none" {
            "visitor"
        } else {
            "participant"
        }
    };
    let removal_status = if proposed_affiliation == "outcast" {
        Some(301)
    } else if proposed_affiliation == "none" && room.members_only {
        Some(321)
    } else if proposed_role == "none" {
        Some(307)
    } else {
        None
    };
    let actor_nick = actor.nick.as_str();
    if let Some(status) = removal_status {
        let Some(mut departed) = state.remove_local_muc_occupant_exact(
            northstar_room_application::muc_service::LocalMucOccupantIdentity::from(&target),
        ) else {
            return Ok(());
        };
        departed.affiliation = proposed_affiliation.to_owned();
        departed.role = proposed_role.to_owned();
        departed.room_non_anonymous = target.room_non_anonymous;
        target = departed;
        let serializable = SerializableMucOccupant::from(&target);
        state
            .federated_muc_evict_occupant(&serializable, status, Some(actor_nick), change.reason)
            .await?;
        if state.muc_occupants_for(&target.room_jid).is_empty() {
            state.federated_muc_leave_room(&target.room_jid).await?;
        }
        state
            .federated_muc_publish_removal_presence(
                &target.room_jid,
                &serializable,
                Some(status),
                Some(actor_nick),
                change.reason,
            )
            .await?;
        for (_, recipient) in state.muc_occupants_for(&target.room_jid) {
            let presence = muc_presence_stanza_with_status(
                &serializable,
                &recipient.full_jid,
                true,
                false,
                false,
                None,
                target.room_non_anonymous || recipient.role == "moderator",
                Some(status),
                Some(actor_nick),
                change.reason,
            );
            let _ = state
                .deliver_to_muc_occupant_for_peer(&recipient, presence)
                .await;
        }
        let self_presence = muc_presence_stanza_with_status(
            &serializable,
            &target.full_jid,
            true,
            true,
            false,
            None,
            true,
            Some(status),
            Some(actor_nick),
            change.reason,
        );
        let _ = state
            .deliver_to_muc_occupant_for_peer(&target, self_presence)
            .await;
    } else {
        let Some(updated) = (if let Some(affiliation) = change.affiliation {
            state.set_local_muc_affiliation_exact(
                northstar_room_application::muc_service::LocalMucOccupantIdentity::from(&target),
                affiliation,
                room.moderated,
                false,
                Some(&target.affiliation),
            )
        } else {
            state.set_local_muc_role_exact(
                northstar_room_application::muc_service::LocalMucOccupantIdentity::from(&target),
                &target.role,
                proposed_role,
                Some(target.room_non_anonymous),
            )
        }) else {
            return Ok(());
        };
        target = updated;
        let serializable = SerializableMucOccupant::from(&target);
        let json = serde_json::to_string(&serializable)?;
        state
            .federated_muc_register_occupant(&target.room_jid, &target.nick, &json)
            .await?;
        state
            .federated_muc_publish_presence(&target.room_jid, &serializable, false, false, None)
            .await?;
        for (_, recipient) in state.muc_occupants_for(&target.room_jid) {
            let self_presence = same_remote_actor(&recipient.full_jid, &target.full_jid);
            let presence = muc_presence_stanza(
                &serializable,
                &recipient.full_jid,
                false,
                self_presence,
                false,
                None,
                target.room_non_anonymous || self_presence || recipient.role == "moderator",
            );
            let _ = state
                .deliver_to_muc_occupant_for_peer(&recipient, presence)
                .await;
        }
    }
    Ok(())
}

pub struct FederatedMucAdminActor<'a, L, E> {
    pub requester: Option<&'a MucOccupant<L, E>>,
    pub authenticated_domain: &'a str,
    pub connection_id: uuid::Uuid,
    pub full_jid: &'a str,
}

pub async fn federated_muc_admin_set<H: MucHost>(
    state: &H,
    stanza: &FederatedStanza,
    room: &MucRoom,
    actor: FederatedMucAdminActor<'_, H::Outbound, H::SuspendedEndpoint>,
    items: Vec<FederatedAdminItem>,
) -> Result<Option<String>> {
    let FederatedMucAdminActor {
        requester,
        authenticated_domain,
        connection_id,
        full_jid: actor_full_jid,
    } = actor;
    let guarded_room = None;
    let guarded_requester = None;
    let room = guarded_room.as_ref().unwrap_or(room);
    let requester = guarded_requester.as_ref().or(requester);
    if items.is_empty() {
        return Ok(federated_error(
            stanza,
            &stanza.from,
            "modify",
            "bad-request",
        ));
    }
    if items.iter().any(|item| {
        item.affiliation.is_some() == item.role.is_some()
            || (item.affiliation.is_some() && item.jid.is_none())
            || (item.role.is_some() && item.nick.is_none())
    }) {
        return Ok(federated_error(
            stanza,
            &stanza.from,
            "modify",
            "bad-request",
        ));
    }
    let raw_items = items
        .iter()
        .map(|item| super::super::muc::MucAdminRawItem {
            jid: item.jid.as_deref(),
            nick: item.nick.as_deref(),
            affiliation: item.affiliation.as_deref(),
            role: item.role.as_deref(),
            reason: item.reason.as_deref(),
        })
        .collect::<Vec<_>>();
    let parsed_batch = match super::super::muc::parse_muc_admin_raw_items(&raw_items) {
        Ok(batch) => batch,
        Err(error) => {
            let condition = match error {
                super::super::muc::MucAdminParseError::BadRequest => "bad-request",
                super::super::muc::MucAdminParseError::JidMalformed => "jid-malformed",
                super::super::muc::MucAdminParseError::NotAcceptable => "not-acceptable",
            };
            return Ok(federated_error(stanza, &stanza.from, "modify", condition));
        }
    };
    // Federated affiliation JIDs have always required a bare address.
    // Keep that validation when the shared parser normalizes targets.
    if items.iter().any(|item| {
        item.affiliation.is_some()
            && item.jid.as_deref().is_some_and(|jid| {
                northstar_xmpp_types::jid::CanonicalJid::parse_bare(jid).is_err()
            })
    }) {
        return Ok(federated_error(
            stanza,
            &stanza.from,
            "modify",
            "jid-malformed",
        ));
    }
    let Some(iq_id) = stanza
        .id
        .as_deref()
        .filter(|id| !id.is_empty() && id.len() <= 256)
    else {
        return Ok(federated_error(
            stanza,
            &stanza.from,
            "modify",
            "bad-request",
        ));
    };
    let room_jid = northstar_xmpp_types::jid::CanonicalJid::parse(&stanza.to)?.bare();
    state.federated_muc_admit_mutation()?;
    let actor_target = if let Some(requester) = requester.filter(|occupant| {
        occupant.connection_id == connection_id
            && federated_endpoint_matches(occupant, authenticated_domain)
    }) {
        state
            .muc_service()
            .local_cluster_occupancy_target(
                room.id,
                requester.cluster_epoch,
                requester.connection_id,
            )
            .await?
    } else {
        None
    };
    let changes = match parsed_batch.service_changes(state.local_domain()) {
        Ok(changes) => changes,
        Err(error) => {
            let condition = match error {
                super::super::muc::MucAdminParseError::BadRequest => "bad-request",
                super::super::muc::MucAdminParseError::JidMalformed => "jid-malformed",
                super::super::muc::MucAdminParseError::NotAcceptable => "not-acceptable",
            };
            return Ok(federated_error(stanza, &stanza.from, "modify", condition));
        }
    };
    let result = state
        .muc_service()
        .apply_local_cluster_admin_batch(
            connection_id,
            iq_id,
            &room_jid,
            room.id,
            room.room_epoch,
            room.config_version,
            actor_target.as_ref(),
            &ClusterMucPrincipal::Federated {
                bare_jid: bare_jid(actor_full_jid).to_owned(),
                authenticated_domain: canonical_authenticated_domain(authenticated_domain),
            },
            actor_full_jid,
            &changes,
            state.federated_muc_peer_credential(connection_id).as_ref(),
        )
        .await?;
    if let Some(condition) = super::super::muc::muc_admin_batch_error(result.outcome) {
        let kind = match condition {
            "bad-request" | "jid-malformed" => "modify",
            "forbidden" => "auth",
            "resource-constraint" => "wait",
            _ => "cancel",
        };
        return Ok(federated_error(stanza, &stanza.from, kind, condition));
    }
    if result.outcome == northstar_room_application::muc_service::MucAdminBatchOutcome::Applied {
        if let Err(error) = state
            .wake_committed_muc_operation(result.operation_id)
            .await
        {
            tracing::warn!(?error, operation_id=%result.operation_id, room=%room_jid,
                "federated MUC admin batch committed; event wake will be recovered by polling");
        }
    }
    Ok(Some(federated_iq_result(
        stanza,
        &room_jid,
        actor_full_jid,
        "",
    )))
}
