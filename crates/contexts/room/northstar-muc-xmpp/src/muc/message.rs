use super::request_facts::offline_delay;
use super::*;
use northstar_federation_core::OutboxBudget;
use northstar_room_application::muc_service::{
    LocalMediatedInvitation, LocalMediatedInvitationOutcome, MucAddressedOutcome,
    MucAddressedRequest,
};
use northstar_room_core::MucRequestFacts;

pub(crate) mod addressed;
mod invitation;
pub(crate) mod voice_routes;

pub async fn handle_muc_invitation_decline(
    session: &impl MucSession,
    root: Node<'_, '_>,
    raw: &str,
    from: &str,
    to_jid: &CanonicalJid,
    decline: (String, Option<String>),
    facts: MucRequestFacts,
) -> Result<MucAction> {
    let room_jid = to_jid.bare();
    let (target_raw, reason) = decline;
    if to_jid.resourcepart().is_some() || !matches!(root.attribute("type"), None | Some("normal")) {
        return Ok(MucAction::Send(muc_stanza_error(
            root,
            from,
            "modify",
            "bad-request",
        )));
    }
    let target = CanonicalJid::parse(&target_raw)
        .map_err(|error| anyhow::anyhow!("validated MUC decline target became invalid: {error}"))?;
    let occupant_target = target.bare() == room_jid && target.resourcepart().is_some();
    let nick = target.resourcepart().filter(|_| occupant_target);
    let MucAddressedOutcome::Decline { target: route } = session
        .host()
        .muc_service()
        .muc_addressed_authority(localpart(&room_jid), MucAddressedRequest::Decline { nick })
        .await?
    else {
        return Ok(MucAction::Send(muc_stanza_error(
            root,
            from,
            "cancel",
            "item-not-found",
        )));
    };
    let mut decline = XmlElement::new("decline").attr("from", bare_jid(from));
    if let Some(reason) = reason.as_deref() {
        decline.push_child(XmlElement::new("reason").text(reason.to_owned()));
    }
    let extension =
        XmlElement::namespaced("x", "http://jabber.org/protocol/muc#user").child(decline);
    let hints = processing_hints_fragment(root, raw);
    let temporary_storage = offline_storage_permitted(root);
    let forwarded = XmlElement::new("message")
        .attr("from", &room_jid)
        .attr("to", &target_raw)
        .attr("type", "normal")
        .attr(
            "id",
            root.attribute("id")
                .filter(|id| !id.is_empty() && id.len() <= 128)
                .unwrap_or("muc-decline"),
        )
        .child(extension)
        .validated_fragment(&hints)?
        .finish();
    if occupant_target {
        if let Some(route) = route {
            addressed::send_addressed(
                session.host(),
                &room_jid,
                &route,
                forwarded,
                from,
                addressed::AddressedDeliveryKind::Decline,
                false,
            )
            .await?;
        }
        return Ok(MucAction::None);
    }
    if target.domainpart() == session.host().local_domain() {
        let Some(username) = target.localpart() else {
            return Ok(MucAction::Send(muc_stanza_error(
                root,
                from,
                "modify",
                "jid-malformed",
            )));
        };
        let Some(recipient) = session
            .host()
            .muc_service()
            .enabled_local_account(username)
            .await?
        else {
            return Ok(MucAction::Send(muc_stanza_error(
                root,
                from,
                "cancel",
                "item-not-found",
            )));
        };
        let mut sessions = session.host().session_entries_for(&target_raw);
        if target.resourcepart().is_none() {
            sessions.retain(|(_, session)| session.is_available() && session.priority() >= 0);
            sessions.sort_by(|(left_jid, left), (right_jid, right)| {
                right
                    .priority()
                    .cmp(&left.priority())
                    .then_with(|| left_jid.cmp(right_jid))
            });
        }
        let Some(eligible) = addressed::allowed_decline_sessions(
            session.host(),
            sessions,
            recipient.id,
            &target_raw,
            &room_jid,
            from,
        )
        .await?
        else {
            return Ok(MucAction::None);
        };
        let mut delivered = eligible
            .sessions
            .into_iter()
            .any(|session| session.sender().try_send(forwarded.clone()).is_ok());
        if !delivered {
            delivered = session
                .host()
                .deliver_muc_primary_to_remote_node(&target_raw, &forwarded, None)
                .await
                .is_some();
        }
        if !delivered && temporary_storage && eligible.offline_allowed {
            let delayed = offline_delay(&forwarded, &room_jid, facts);
            let outcome = session
                .host()
                .muc_service()
                .store_local_muc_offline(
                    recipient.id,
                    &room_jid,
                    &delayed,
                    false,
                    temporary_muc_offline_policy(session.host()),
                )
                .await?;
            if outcome == OfflineStoreOutcome::QuotaExceeded {
                return Ok(MucAction::Send(muc_stanza_error(
                    root,
                    from,
                    "wait",
                    "resource-constraint",
                )));
            }
            if outcome == OfflineStoreOutcome::RecipientUnavailable {
                return Ok(MucAction::None);
            }
            session
                .host()
                .offer_stored_message(recipient.id, &target_raw);
            if let Err(error) = session
                .host()
                .dispatch_push_notification(recipient.id)
                .await
            {
                tracing::warn!(?error, recipient_id = %recipient.id, %room_jid, "accepted offline MUC invitation decline could not trigger push notification");
            }
        }
        return Ok(MucAction::None);
    }
    if !session
        .host()
        .xmpp_external_route_domain_allowed(target.domainpart())
        || !session
            .host()
            .send_federated(
                target.domainpart(),
                forwarded,
                Some(room_jid.clone()),
                OutboxBudget::Local,
            )
            .await
    {
        return Ok(MucAction::Send(muc_stanza_error(
            root,
            from,
            "wait",
            "remote-server-timeout",
        )));
    }
    Ok(MucAction::None)
}

pub async fn handle_muc_voice_form<S: MucSession>(
    session: &S,
    root: Node<'_, '_>,
    from: &str,
    to_jid: &CanonicalJid,
    room_jid: String,
    own: &Occupant<S::Host>,
    voice_form: MucVoiceForm,
) -> Result<MucAction> {
    if matches!(voice_form, MucVoiceForm::Request) {
        return handle_local_voice_request(session, root, from, to_jid, &room_jid).await;
    }
    if to_jid.resourcepart().is_some() || !matches!(root.attribute("type"), None | Some("normal")) {
        return Ok(MucAction::Send(muc_stanza_error(
            root,
            from,
            "modify",
            "bad-request",
        )));
    }
    let Some(room) = session
        .host()
        .muc_service()
        .local_room_snapshot(localpart(&room_jid))
        .await?
    else {
        return Ok(MucAction::Send(muc_stanza_error(
            root,
            from,
            "cancel",
            "item-not-found",
        )));
    };
    let mut occupants = session
        .host()
        .cached_muc_cluster_occupants(&room_jid)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(nick, json)| {
            serde_json::from_str::<
                    northstar_room_application::muc_service::SerializableMucOccupant,
                >(&json)
                .ok()
                .map(|occupant| (nick, occupant))
        })
        .collect::<std::collections::HashMap<_, _>>();
    for (_, occupant) in session.host().muc_occupants_for(&room_jid) {
        occupants.insert(
            occupant.nick.clone(),
            northstar_room_application::muc_service::SerializableMucOccupant::from(&occupant),
        );
    }
    match voice_form {
        MucVoiceForm::Request => unreachable!("voice requests use addressed authority"),
        MucVoiceForm::Approval { jid, nick, allow } => {
            if own.role != "moderator" {
                return Ok(MucAction::Send(muc_stanza_error(
                    root,
                    from,
                    "auth",
                    "forbidden",
                )));
            }
            let Some(target) = occupants.get(&nick) else {
                return Ok(MucAction::Send(muc_stanza_error(
                    root,
                    from,
                    "cancel",
                    "item-not-found",
                )));
            };
            if target.full_jid != jid || target.role != "visitor" {
                return Ok(MucAction::Send(muc_stanza_error(
                    root,
                    from,
                    "cancel",
                    "not-allowed",
                )));
            }
            if !allow {
                return Ok(MucAction::None);
            }
            let service = session.host().muc_service();
            let Some(actor_target) = service
                .local_cluster_occupancy_target_by_nick(room.id, room.room_epoch, &own.nick)
                .await?
            else {
                return Ok(MucAction::Send(muc_stanza_error(
                    root,
                    from,
                    "auth",
                    "forbidden",
                )));
            };
            let Some(target_authority) = service
                .local_cluster_occupancy_target_by_nick(room.id, room.room_epoch, &target.nick)
                .await?
            else {
                return Ok(MucAction::Send(muc_stanza_error(
                    root,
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
                return Ok(MucAction::Send(muc_stanza_error(
                    root,
                    from,
                    "cancel",
                    "item-not-found",
                )));
            }
            let operation_id =
                northstar_room_application::muc_service::operation_id(&serde_json::json!({
                    "kind":"voice_approval","stream":session.connection_id(),
                    "stanza_id":root.attribute("id"),"room":room_jid,
                    "actor":actor_target,"target":target_authority,"role":"participant"
                }))?;
            let Some(actor_credential) = session.muc_stream_credential().await? else {
                return Ok(MucAction::Send(muc_stanza_error(
                    root,
                    from,
                    "wait",
                    "resource-constraint",
                )));
            };
            match service
                .change_local_cluster_role(
                    operation_id,
                    &actor_target,
                    &target_authority,
                    "participant",
                    None,
                    Some(&actor_credential),
                )
                .await?
            {
                ClusterMucTransitionOutcome::Applied | ClusterMucTransitionOutcome::Replay => {}
                ClusterMucTransitionOutcome::Unauthorized => {
                    return Ok(MucAction::Send(muc_stanza_error(
                        root,
                        from,
                        "auth",
                        "forbidden",
                    )));
                }
                _ => {
                    return Ok(MucAction::Send(muc_stanza_error(
                        root,
                        from,
                        "cancel",
                        "item-not-found",
                    )));
                }
            }
            if let Err(error) = session
                .host()
                .wake_committed_muc_operation(operation_id)
                .await
            {
                tracing::warn!(?error, %operation_id, "committed MUC voice approval wake failed; PostgreSQL outbox will catch up");
            }
            Ok(MucAction::None)
        }
    }
}

pub async fn handle_muc_private_message<S: MucSession>(
    session: &S,
    root: Node<'_, '_>,
    raw: &str,
    from: &str,
    room_jid: String,
    to_jid: &CanonicalJid,
    stanza_id: uuid::Uuid,
) -> Result<MucAction> {
    let Some(actor) = addressed::local_actor(session, &room_jid, from) else {
        return Ok(MucAction::Send(muc_stanza_error(
            root,
            from,
            "auth",
            "not-acceptable",
        )));
    };
    let Some(nick) = to_jid.resourcepart() else {
        return Ok(MucAction::Send(muc_stanza_error(
            root,
            from,
            "modify",
            "jid-malformed",
        )));
    };
    let outcome = session
        .host()
        .muc_service()
        .muc_addressed_authority(
            localpart(&room_jid),
            MucAddressedRequest::Private { actor, nick },
        )
        .await?;
    let MucAddressedOutcome::Private {
        sender_nick,
        sender_occupant_id,
        target,
    } = outcome
    else {
        let (error_type, condition) = addressed::rejection(&outcome);
        return Ok(MucAction::Send(muc_stanza_error(
            root, from, error_type, condition,
        )));
    };
    if !matches!(
        root.attribute("type").unwrap_or("normal"),
        "chat" | "normal"
    ) {
        return Ok(MucAction::Send(muc_stanza_error(
            root,
            from,
            "modify",
            "bad-request",
        )));
    }
    let Some(target) = target else {
        return Ok(MucAction::Send(muc_stanza_error(
            root,
            from,
            "cancel",
            "item-not-found",
        )));
    };

    let rewritten = set_muc_occupant_id(
        &add_stanza_id(
            &set_to(
                &set_from(raw, &format!("{room_jid}/{sender_nick}")),
                &target.full_jid,
            ),
            &room_jid,
            stanza_id,
        ),
        &sender_occupant_id,
    );
    addressed::send_addressed(
        session.host(),
        &room_jid,
        &target,
        rewritten,
        from,
        addressed::AddressedDeliveryKind::Private {
            sender_nick: &sender_nick,
        },
        false,
    )
    .await?;
    Ok(MucAction::None)
}

pub(super) async fn handle_local_voice_request(
    session: &impl MucSession,
    root: Node<'_, '_>,
    from: &str,
    to_jid: &CanonicalJid,
    room: &str,
) -> Result<MucAction> {
    let Some(actor) = addressed::local_actor(session, room, from) else {
        return Ok(MucAction::Send(muc_stanza_error(
            root,
            from,
            "auth",
            "not-acceptable",
        )));
    };
    let outcome = session
        .host()
        .muc_service()
        .muc_addressed_authority(localpart(room), MucAddressedRequest::Voice { actor })
        .await?;
    if matches!(
        outcome,
        MucAddressedOutcome::NotJoined
            | MucAddressedOutcome::MissingRoom
            | MucAddressedOutcome::NotAuthorized
    ) {
        let (error_type, condition) = addressed::rejection(&outcome);
        return Ok(MucAction::Send(muc_stanza_error(
            root, from, error_type, condition,
        )));
    }
    if to_jid.resourcepart().is_some() || !matches!(root.attribute("type"), None | Some("normal")) {
        return Ok(MucAction::Send(muc_stanza_error(
            root,
            from,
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
        return Ok(MucAction::Send(muc_stanza_error(
            root, from, error_type, condition,
        )));
    };
    voice_routes::deliver_voice_request(session.host(), room, &requester, moderators, false).await;
    Ok(MucAction::None)
}

/// The most accounts one message can invite. Every invitation becomes a stored
/// message or a row of the federation outbox, so a single stanza must not be
/// able to ask for thousands.
pub(crate) const MAX_INVITATIONS_PER_MESSAGE: usize = 20;

/// The invitations a message asks a room to forward (XEP-0045 section 7.8.2).
pub(crate) fn mediated_invitations<'a, 'input: 'a>(
    root: Node<'a, 'input>,
) -> impl Iterator<Item = Node<'a, 'input>> {
    root.children()
        .filter(|node| {
            node.is_element()
                && node.tag_name().name() == "x"
                && node.tag_name().namespace() == Some("http://jabber.org/protocol/muc#user")
        })
        .flat_map(|extension| extension.children())
        .filter(|node| node.is_element() && node.tag_name().name() == "invite")
}

pub async fn handle_muc_invitation<S: MucSession>(
    session: &S,
    root: Node<'_, '_>,
    raw: &str,
    from: &str,
    room_jid: String,
    own: &Occupant<S::Host>,
    facts: MucRequestFacts,
) -> Result<MucAction> {
    if mediated_invitations(root).count() > MAX_INVITATIONS_PER_MESSAGE {
        return Ok(MucAction::Send(muc_stanza_error(
            root,
            from,
            "modify",
            "not-acceptable",
        )));
    }
    let mut has_invites = false;
    if let Some(room) = session
        .host()
        .muc_service()
        .local_room_snapshot(localpart(&room_jid))
        .await?
    {
        for x in root.children().filter(|n| {
            n.is_element()
                && n.tag_name().name() == "x"
                && n.tag_name().namespace() == Some("http://jabber.org/protocol/muc#user")
        }) {
            for invite in x
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "invite")
            {
                if let Some(invitee_raw) = invite.attribute("to") {
                    has_invites = true;
                    let Ok(invitee) = CanonicalJid::parse(invitee_raw) else {
                        return Ok(MucAction::Send(muc_stanza_error(
                            root,
                            from,
                            "modify",
                            "jid-malformed",
                        )));
                    };
                    let Some(invitee_localpart) = invitee.localpart() else {
                        return Ok(MucAction::Send(muc_stanza_error(
                            root,
                            from,
                            "modify",
                            "jid-malformed",
                        )));
                    };
                    let invitee_jid = invitee.to_string();
                    let invitee_bare = invitee.bare();
                    let invitee_domain = invitee.domainpart();
                    // XEP-0045 roomconfig_allowinvites grants members
                    // an additional privilege; it never restricts an
                    // owner or administrator's inherent privilege.
                    let privileged_inviter = matches!(own.affiliation.as_str(), "owner" | "admin");
                    let cached_denial =
                        !privileged_inviter && (own.role == "visitor" || !room.allow_invites);
                    let reason = child_text(invite, "reason");
                    let mut invite_out = XmlElement::new("invite").attr("from", from);
                    if let Some(r) = reason {
                        invite_out.push_child(XmlElement::new("reason").text(r.to_owned()));
                    }
                    let hints = processing_hints_fragment(root, raw);
                    let temporary_storage = offline_storage_permitted(root);

                    let local_durable_invite_id = if invitee_domain == session.host().local_domain()
                    {
                        Some(northstar_room_application::muc_service::operation_id(
                            &serde_json::json!({
                                "kind":"muc_invitation","stream":session.connection_id(),
                                "stanza_id":root.attribute("id"),"room":room_jid,
                                "actor":from,"invitee":invitee_bare,"reason":reason,
                            }),
                        )?)
                    } else {
                        None
                    };
                    let forwarded = set_muc_occupant_id(
                        &add_stanza_id(
                            &XmlElement::new("message")
                                .attr("from", &room_jid)
                                .attr("to", &invitee_jid)
                                .attr("type", "normal")
                                .child(
                                    XmlElement::namespaced(
                                        "x",
                                        "http://jabber.org/protocol/muc#user",
                                    )
                                    .child(invite_out),
                                )
                                .validated_fragment(&hints)?
                                .finish(),
                            &room_jid,
                            session.host().muc_time_sources().new_uuid(),
                        ),
                        &own.occupant_id,
                    );
                    let target = invitation::InviteTarget {
                        invitee: &invitee,
                        invitee_jid,
                        invitee_bare,
                        invitee_localpart,
                        invitee_domain,
                        reason,
                        forwarded,
                    };
                    let outcome = if invitee_domain == session.host().local_domain() {
                        invitation::deliver_local(
                            session,
                            root,
                            from,
                            &room_jid,
                            own,
                            &room,
                            facts,
                            target,
                            cached_denial,
                            temporary_storage,
                            local_durable_invite_id,
                        )
                        .await?
                    } else {
                        invitation::deliver_remote(
                            session, root, from, &room_jid, own, &room, target,
                        )
                        .await?
                    };
                    if let Some(action) = outcome {
                        return Ok(action);
                    }
                }
            }
        }
    }
    if has_invites {
        return Ok(MucAction::None);
    }
    Ok(MucAction::Send(muc_stanza_error(
        root,
        from,
        "modify",
        "bad-request",
    )))
}
