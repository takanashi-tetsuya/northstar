//! Admits a client message stanza, archives it and delivers it to online, offline, carbon and federated recipients.

use super::archive_admission::archive_candidate;
use super::*;
use northstar_message_application::messaging::invitation_admission::DirectInvitation;
use northstar_message_core::retraction::InvalidPersonalRetraction;
use northstar_message_core::{ActorGenerationFence, DirectMessagePolicy, PrivacySelection};
use northstar_stream::away_streams::AwayStreams;
use northstar_stream::suspended_resource::ResourceStanza;
use std::ops::ControlFlow;

use self::invitation_admission::GrantDelivery;
use crate::away_message::{offer_to_suspended, only_for_its_resource, OfferedMessage};

mod carbons;
mod durable_commit;
mod invitation_admission;
mod local_recipient;
mod local_targets;
mod offline_fallback;
mod outbound_remote;
mod rated_admission;
mod request;
mod retraction;
mod room_handoff;
mod route_outcome;

use self::local_recipient::RecipientSource;

pub async fn message<S: MessageSession>(
    session: &S,
    root: Node<'_, '_>,
    raw: &str,
    client_raw: &str,
) -> Result<S::Action> {
    let state = session.host();
    session.enter_frame_stage(MessageFrameStage::Policy);
    let telemetry = state.personal_message_telemetry();
    let _routing_timer = telemetry.start_routing_timer();
    let request::MessageRequest {
        user_id,
        from,
        message_actor,
        local_actor_fence,
        personal_retraction_target,
        target_jid,
        canonical_to,
        local_direct,
        degraded_spool_eligible,
    } = match request::admit(session, root) {
        ControlFlow::Continue(request) => request,
        ControlFlow::Break(action) => return Ok(action),
    };
    let personal_retraction = personal_retraction_target.is_some();
    let to = canonical_to.as_str();
    let proof = root
        .children()
        .find(|node| {
            node.is_element()
                && node.tag_name().name() == "pow"
                && node.tag_name().namespace() == Some("urn:northstar:pow:1")
        })
        .and_then(|node| {
            Some(PowProof {
                challenge_id: node.attribute("challenge")?.parse().ok()?,
                nonce: node.attribute("nonce")?.to_owned(),
            })
        });
    // The legacy XEP-0280 `<private/>` control applies independently at
    // the sender and recipient servers.  Preserve it on the routed copy;
    // removing it here would let the remote recipient server create a
    // Carbon the sender explicitly suppressed.  Only the local PoW
    // envelope and untrusted direct delay assertions are consumed.
    let routed_raw = strip_untrusted_direct_delays(&strip_pow_element(raw), None);
    let pow_intent_payload = message_pow_intent_payload(client_raw);
    let original_direct = OriginalDirectMessage::capture(root, user_id, from, to, &routed_raw);
    let address = northstar_abuse_policy::client_ip::ip_actor(session.peer_ip());
    let actors = if original_direct.is_receipt && proof.is_none() {
        // Whoever writes to this account makes its client send receipts. They
        // have a budget of their own, so that nobody can use up the budget
        // the owner writes with.
        vec![address, format!("receipts:{user_id}")]
    } else {
        vec![
            address,
            format!("user:{user_id}"),
            format!("behavior:{user_id}"),
        ]
    };
    let mut message_admission_lease = None;
    if let Some(action) = rated_admission::begin(
        session,
        state,
        root,
        user_id,
        from,
        to,
        &original_direct,
        &pow_intent_payload,
        &actors,
        &proof,
        &mut message_admission_lease,
    )
    .await?
    {
        return Ok(action);
    }
    session.enter_frame_stage(MessageFrameStage::Policy);
    if session.pubsub_authorization_response(root).await? {
        finalize_message_admission(session, &mut message_admission_lease, "pubsub").await;
        return Ok(S::Action::none());
    }
    let invitation_room = direct_invite_admission(session, root);
    let active_privacy = session.active_privacy();
    let sender_selection = message_actor.as_ref().map(|actor| PrivacySelection {
        connection_id: actor.connection_id,
        expects_active: active_privacy.is_some(),
    });
    let target_domain = target_jid.domainpart();
    let local_invitee = target_domain == state.local_domain()
        || target_domain == session.upload_domain()
        || target_domain == session.pubsub_domain();
    // Only an invitation needs the inviter's stream credential (0243).
    let invitation_credential = if invitation_room.is_some() {
        session.message_stream_credential().await?
    } else {
        None
    };
    let invitation = invitation_room.as_deref().map(|room| DirectInvitation {
        room,
        actor_id: user_id,
        actor_jid: from,
        invitee_jid: to,
        local_recipient_name: target_jid.localpart().filter(|_| local_invitee),
        active_privacy: active_privacy.as_deref(),
        actor: message_actor.as_ref(),
        actor_credential: invitation_credential.clone(),
    });
    let invitation_outcome = match invitation_admission::check(state, root, &invitation).await? {
        ControlFlow::Continue(outcome) => outcome,
        ControlFlow::Break(action) => return Ok(action),
    };
    if session.push_disable_message(root, from, to).await? {
        finalize_message_admission(session, &mut message_admission_lease, "push").await;
        return Ok(S::Action::none());
    }
    let invitation_admission::OutboundAuthorization {
        invitation_recipient,
        grant_revision,
    } = match invitation_admission::authorize(
        state,
        root,
        invitation_outcome,
        user_id,
        from,
        (
            sender_selection.map(|selection| selection.connection_id),
            active_privacy.as_deref(),
        ),
        to,
    )
    .await?
    {
        ControlFlow::Continue(authorization) => authorization,
        ControlFlow::Break(action) => return Ok(action),
    };
    session.enter_frame_stage(MessageFrameStage::Handler);
    if let Some(action) = room_handoff::route(
        session,
        root,
        &target_jid,
        &routed_raw,
        from,
        &mut message_admission_lease,
    )
    .await?
    {
        return Ok(action);
    }

    session.enter_frame_stage(MessageFrameStage::Policy);
    let remote_domain = (target_domain != state.local_domain()
        && target_domain != session.muc_domain()
        && target_domain != session.upload_domain()
        && target_domain != session.pubsub_domain())
    .then_some(target_domain);
    if let Some(action) = outbound_remote::route(
        session,
        state,
        root,
        remote_domain,
        &routed_raw,
        from,
        personal_retraction,
        grant_revision,
        &mut message_admission_lease,
        &personal_retraction_target,
        user_id,
        local_actor_fence,
        sender_selection,
        to,
        &invitation,
        &target_jid,
    )
    .await?
    {
        return Ok(action);
    }
    let recipient_source = if invitation.is_some() {
        RecipientSource::Invitation(invitation_recipient)
    } else {
        RecipientSource::Lookup
    };
    let recipient = match local_recipient::resolve(
        session,
        root,
        &target_jid,
        recipient_source,
        from,
        &mut message_admission_lease,
    )
    .await?
    {
        ControlFlow::Continue(recipient) => recipient,
        ControlFlow::Break(action) => return Ok(action),
    };
    let message_type = root.attribute("type").unwrap_or("normal");
    let bare_target = target_jid.resourcepart().is_none();
    let sender_stable_id = state.message_events().new_stanza_id();
    let recipient_stable_id = if recipient.id == user_id {
        sender_stable_id
    } else {
        state.message_events().new_stanza_id()
    };
    let recipient_by = format!("{}@{}", recipient.username, state.local_domain());
    let encrypted = is_encrypted(root);
    let local_projection = original_direct.project_local(
        LocalProjectionAuthority {
            recipient_id: recipient.id,
            recipient_bare: &recipient_by,
            sender_stable_id,
            recipient_stable_id,
            domain: state.local_domain(),
        },
        encrypted,
        personal_retraction_target.as_deref(),
    );
    let rewritten = local_projection.rewritten.as_str();
    let sender_archive = local_projection.sender_archive.as_str();
    let recipient_delivery = local_projection.recipient_delivery.as_str();
    let recipient_archive_stanza = local_projection.recipient_archive_stanza.as_str();
    // A receipt or a read marker holds no content, so with a `store` hint it may wait for a recipient who is offline.
    let durable_content_allowed = encrypted
        || !state.archive_requires_encryption()
        || northstar_xml_builder::message_policy::is_signal_only_message(root);
    let persistence_allowed = personal_retraction || offline_storage_permitted(root);
    let archive_eligible = !personal_retraction
        && state
            .message_service()
            .archive_content_eligible(mam_storage_eligible(root), encrypted);
    let archive_eligibility = LocalArchiveEligibility {
        sender_eligible: archive_eligible,
        recipient_eligible: archive_eligible,
    };
    let candidates = local_projection.archive_candidates(archive_eligibility);
    let local_targets::LocalTargets {
        spool_only_now,
        mut targets,
        remote_route_exists,
    } = match local_targets::select::<S>(
        state,
        root,
        local_direct,
        degraded_spool_eligible,
        to,
        bare_target,
        message_type,
        from,
        &recipient,
    )
    .await?
    {
        ControlFlow::Continue(targets) => targets,
        ControlFlow::Break(action) => return Ok(action),
    };
    let recipient_sessions = targets
        .iter()
        .map(|(_, target)| PrivacySelection {
            connection_id: target.connection_id,
            expects_active: target.privacy_active_snapshot().is_some(),
        })
        .collect::<Vec<_>>();
    let commit_policy = DirectMessagePolicy {
        from,
        to,
        sender: sender_selection,
        recipient_sessions: &recipient_sessions,
        remote_recipient_route: remote_route_exists,
    };
    // A trusted client origin-id is account scoped. Commit the durable
    // delivery and any selected archives before fanout. A retried origin-id is
    // consumed before any resource can observe a duplicate. The exact
    // sanitized client payload (without random server stanza-ids) is the
    // collision-safe replay value.
    let origin_id = original_direct.origin_id.as_deref();
    // The resource is away, and nobody else has the message for it.
    let direct_delivery_mode = direct_delivery_mode(root);
    let kept_by_suspended = !bare_target
        && !spool_only_now
        && targets.is_empty()
        && !remote_route_exists
        && only_for_its_resource(message_type, direct_delivery_mode)
        && state
            .hand_to_away_stream(ResourceStanza {
                account_id: recipient.id,
                full_jid: to,
                sender: from,
                room: None,
                stanza: recipient_delivery,
                screened: false,
            })
            .await;
    let exact_full_target_can_route = bare_target
        || kept_by_suspended
        || message_type == "chat"
        || !targets.is_empty()
        || (!spool_only_now && state.personal_message_remote_resource_exists(to).await);
    let mut history_committed = false;
    let mut durable_c2s_delivery = None;
    let mut prepared_live = None;
    let mut live_claim_id = None;
    let durable_direct_invite = match invitation_admission::commit_local(
        session,
        state,
        root,
        &invitation,
        grant_revision,
        message_type,
        persistence_allowed,
        exact_full_target_can_route,
        recipient_delivery,
        from,
        origin_id,
        to,
        rewritten,
        user_id,
        local_actor_fence,
        &candidates,
        recipient_stable_id,
        &recipient,
        &recipient_by,
        encrypted,
        &mut live_claim_id,
        &mut message_admission_lease,
    )
    .await?
    {
        ControlFlow::Continue(delivery) => delivery,
        ControlFlow::Break(action) => return Ok(action),
    };
    let direct_delivery_candidate = durable_direct_invite.is_none()
        && matches!(message_type, "normal" | "chat")
        && exact_full_target_can_route
        && !personal_retraction;
    if let Some(action) = durable_commit::commit(
        session,
        state,
        root,
        direct_delivery_candidate,
        direct_delivery_mode,
        durable_content_allowed,
        origin_id,
        from,
        to,
        rewritten,
        &local_projection,
        archive_eligibility,
        user_id,
        local_actor_fence,
        commit_policy,
        &candidates,
        recipient_stable_id,
        &recipient,
        &recipient_by,
        encrypted,
        degraded_spool_eligible,
        &mut message_admission_lease,
        &mut history_committed,
        &mut durable_c2s_delivery,
        &mut live_claim_id,
        &mut prepared_live,
    )
    .await?
    {
        return Ok(action);
    }
    if durable_c2s_delivery.is_some() {
        targets = local_targets::recheck_committed(state, targets, from).await;
    }
    if let Some(action) = retraction::apply(
        session,
        state,
        root,
        personal_retraction,
        message_type,
        exact_full_target_can_route,
        &local_projection,
        recipient_delivery,
        recipient_stable_id,
        &recipient,
        user_id,
        local_actor_fence,
        from,
        encrypted,
        to,
        &mut history_committed,
        &mut durable_c2s_delivery,
        &mut live_claim_id,
        &mut message_admission_lease,
    )
    .await?
    {
        return Ok(action);
    }
    let live_delivery_id = durable_direct_invite.or(durable_c2s_delivery);
    let delivery = match live_delivery_id {
        Some(message_id) => {
            DirectRouteDelivery::Committed(northstar_delivery_core::DurableDelivery {
                recipient_id: recipient.id,
                message_id,
                claim_id: live_claim_id,
            })
        }
        None => DirectRouteDelivery::Volatile,
    };
    let prepared_history = if live_delivery_id.is_none() && !personal_retraction {
        Some(
            state
                .message_service()
                .prepare_archive_history(&candidates)
                .await,
        )
    } else {
        None
    };
    session.enter_frame_stage(MessageFrameStage::Routing);
    let outcome = if kept_by_suspended {
        DirectRouteOutcome::Routed {
            accepted_full_jid: Some(to.to_owned()),
        }
    } else if let Some(live) = prepared_live {
        live.route_with(state, &targets).await?
    } else {
        let route_request = DirectRouteRequest {
            message_type,
            target: if bare_target {
                DirectRouteTarget::Bare(to)
            } else {
                DirectRouteTarget::Full {
                    jid: to,
                    bare: &recipient_by,
                }
            },
            sender: from,
            recipient_id: recipient.id,
            stanza: recipient_delivery,
            delivery,
            approved_targets: &targets,
            enforce_direct_health: local_direct,
        };
        DirectMessageRouter::route(state, route_request).await?
    };
    let route_outcome::LiveRoute {
        mut delivered,
        accepted_full_jid: delivered_key,
    } = match route_outcome::settle(session, root, outcome, &mut message_admission_lease).await {
        ControlFlow::Continue(route) => route,
        ControlFlow::Break(action) => return Ok(action),
    };

    session.enter_frame_stage(MessageFrameStage::Followup);
    delivered |= offer_to_suspended(
        state,
        OfferedMessage {
            root,
            from,
            to,
            stanza: recipient_delivery,
            delivered,
            accepted_full_jid: delivered_key.as_deref(),
        },
    )
    .await;
    let carbon_origin = carbons::origin(session);
    let carbon_primary = delivered_key.as_deref().map(CarbonExclusion::FullJid);
    let (mut sent_carbons, received_carbons) = if delivered {
        // Capture both audiences before any follow-up work.
        let sent = carbons::prepare(
            state,
            root,
            local_direct,
            &recipient,
            user_id,
            carbon_primary,
            from,
            sender_archive,
            carbon_origin.as_ref(),
        )
        .await;
        let received = carbons::prepare_received(
            state,
            root,
            local_direct,
            (recipient.id, bare_jid(to)),
            user_id,
            carbon_primary,
            recipient_delivery,
        )
        .await;
        (sent, received)
    } else {
        (None, None)
    };
    let mut stored_offline = false;
    if let Some(action) = offline_fallback::finish(
        session,
        state,
        root,
        delivered,
        direct_delivery_mode,
        live_delivery_id,
        &mut stored_offline,
        local_direct,
        &recipient,
        recipient_stable_id,
        message_type,
        persistence_allowed,
        durable_content_allowed,
        &mut message_admission_lease,
        recipient_archive_stanza,
        &recipient_by,
        from,
        encrypted,
        local_actor_fence,
        commit_policy,
        history_committed,
    )
    .await?
    {
        return Ok(action);
    }
    if !delivered {
        sent_carbons = carbons::prepare(
            state,
            root,
            local_direct,
            &recipient,
            user_id,
            carbon_primary,
            from,
            sender_archive,
            carbon_origin.as_ref(),
        )
        .await;
    }
    if let Some(fanout) = received_carbons {
        if !local_direct || state.message_service().direct_mode() == DirectPostCommitMode::Live {
            fanout.deliver(state).await;
        }
    }

    // Durable deliveries have already decided their archive projections.
    // Volatile deliveries reach history after route acceptance.
    let accepted_route = if stored_offline { "offline" } else { "online" };
    finalize_message_admission(session, &mut message_admission_lease, accepted_route).await;
    debug_assert!(
        !personal_retraction || history_committed,
        "a personal retraction reached fanout without durable admission"
    );
    if let Some(prepared_history) = prepared_history {
        let history_result = match prepared_history {
            Ok(prepared) => {
                state
                    .message_service()
                    .write_prepared_archive_history(prepared, local_actor_fence)
                    .await
            }
            Err(error) => Err(error),
        };
        if let Err(error) = history_result {
            state.personal_message_telemetry().post_accept_failed();
            tracing::warn!(?error, %sender_stable_id, route = accepted_route, "accepted message history transaction failed atomically");
        }
    }
    if let Some(fanout) = sent_carbons {
        if !local_direct || state.message_service().direct_mode() == DirectPostCommitMode::Live {
            fanout.deliver(state).await;
        }
    }
    state.personal_message_telemetry().message_routed();
    Ok(S::Action::none())
}

async fn finalize_admission<S: MessageSession>(
    session: &S,
    message_admission_lease: &mut Option<MessageAdmissionLease>,
    route: &'static str,
) {
    finalize_message_admission(session, message_admission_lease, route).await;
}
