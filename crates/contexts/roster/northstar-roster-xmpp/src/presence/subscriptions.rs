//! Handles local, federated and component presence subscription transitions and subscription stanza helpers.

use super::subscription_route::subscription_reply_allowed;
use super::*;
use crate::exact_presence::{ExactPresenceHost, PeerPresence};

pub(super) async fn update_remote_presence_subscription<S: PresenceSession>(
    session: &S,
    request: RemoteSubscriptionRequest<'_>,
) -> Result<SubscriptionMutationDisposition> {
    let RemoteSubscriptionRequest {
        actor_id,
        expected_auth_generation,
        contact,
        kind,
        target_domain,
        stanza,
        bounce_to,
    } = request;
    let contact = northstar_xmpp_types::jid::canonicalize_bare(contact)?;
    let outcome = session
        .presence_service()
        .transition_remote_with_outbox(
            actor_id,
            expected_auth_generation,
            session.privacy_connection_id(),
            session.session_local_domain(),
            &contact,
            kind,
            target_domain,
            stanza,
            Some(bounce_to),
            session.roster_outbox_policy(),
        )
        .await?;
    let transition = match outcome {
        PresenceMutation::Unauthorized => {
            return Ok(SubscriptionMutationDisposition::Unauthorized);
        }
        PresenceMutation::PolicyDenied(reason) => {
            return Ok(SubscriptionMutationDisposition::PolicyDenied(reason));
        }
        PresenceMutation::Missing => return Ok(SubscriptionMutationDisposition::Missing),
        PresenceMutation::Transition(transition) => transition,
    };
    if transition.routed {
        session.roster_wake_outbox(Some(target_domain));
    }
    // RFC 6121 sections 3.1.5 and 3.2.1: an approved contact sees the current presence of
    // every available resource, and one that lost its subscription sees them go offline.
    let presence = if transition.send_unavailable {
        Some(PeerPresence::Unavailable)
    } else {
        (transition.routed && kind == "subscribed").then_some(PeerPresence::Current)
    };
    let actor = transition.actor.clone();
    finish_remote_presence_transition(session, &contact, transition).await;
    if let Some(presence) = presence {
        let actor_bare = format!("{}@{}", actor.username, session.session_local_domain());
        if let Err(error) = session
            .exact_presence_host()
            .send_presence_to_peer(&actor, &actor_bare, &contact, presence)
            .await
        {
            tracing::warn!(?error, owner = %actor_bare, %contact, "presence after a subscription change failed");
        }
    }
    Ok(SubscriptionMutationDisposition::Accepted(false))
}

/// [`ExactPresenceHost::withdraw_presence`] after a committed change: a failure is only logged.
pub(crate) async fn withdraw_local_presence(
    host: &impl ExactPresenceHost,
    (owner, owner_bare): (&PresenceAccount, &str),
    (recipient, recipient_bare): (&PresenceAccount, &str),
) {
    if let Err(error) = host
        .withdraw_presence(owner, owner_bare, recipient, recipient_bare)
        .await
    {
        tracing::warn!(?error, owner = %owner_bare, recipient = %recipient_bare, "presence withdrawal failed");
    }
}

pub(super) async fn finish_remote_presence_transition<S: PresenceSession>(
    session: &S,
    contact: &str,
    transition: RemoteSubscriptionTransition,
) {
    if let Some(change) = transition.change.as_ref() {
        if let Err(error) = session
            .roster_push_change(transition.actor.id, &transition.actor.username, change)
            .await
        {
            tracing::warn!(
                owner = %transition.actor.username,
                %contact,
                version = change.version,
                ?error,
                "failed to deliver committed federated roster transition"
            );
        }
    }
}

pub(super) async fn update_presence_subscription<S: PresenceSession>(
    session: &S,
    actor: &PresenceAccount,
    target_jid: &str,
    kind: &str,
    raw: &str,
    expected_target: &PresenceAccount,
) -> Result<SubscriptionMutationDisposition> {
    let target_jid = northstar_xmpp_types::jid::CanonicalJid::parse_bare(target_jid)?;
    if target_jid.domainpart() != session.session_local_domain() {
        return Ok(SubscriptionMutationDisposition::Missing);
    }
    let Some(target_name) = target_jid.localpart() else {
        return Ok(SubscriptionMutationDisposition::Missing);
    };
    let actor_jid = format!("{}@{}", actor.username, session.session_local_domain());
    let target_jid = format!("{}@{}", target_name, session.session_local_domain());
    let stamped_stanza = set_to(&set_from(raw, &actor_jid), &target_jid);
    let outcome = session
        .presence_service()
        .transition_local(LocalSubscriptionRequest {
            actor_id: actor.id,
            expected_auth_generation: actor.auth_generation,
            connection_id: session.privacy_connection_id(),
            local_domain: session.session_local_domain(),
            target_username: target_name,
            kind,
            stanza: &stamped_stanza,
            expected_target,
        })
        .await?;
    let transition = match outcome {
        PresenceMutation::Unauthorized => {
            return Ok(SubscriptionMutationDisposition::Unauthorized);
        }
        PresenceMutation::PolicyDenied(reason) => {
            return Ok(SubscriptionMutationDisposition::PolicyDenied(reason));
        }
        PresenceMutation::Missing => return Ok(SubscriptionMutationDisposition::Missing),
        PresenceMutation::Transition(transition) => transition,
    };
    let actor = transition.actor.clone();
    let target = transition.target.clone();
    let actor_jid = format!("{}@{}", actor.username, session.session_local_domain());
    let target_jid = format!("{}@{}", target.username, session.session_local_domain());
    let stamped_stanza = set_to(&set_from(raw, &actor_jid), &target_jid);
    let replay = match transition.effect {
        LocalPresenceEffect::AutoApproved => Some((&target, &target_jid, &actor, &actor_jid)),
        LocalPresenceEffect::Forward if kind == "subscribed" => {
            Some((&actor, &actor_jid, &target, &target_jid))
        }
        _ => None,
    };
    let host = session.exact_presence_host();
    let routes = if let Some((_, _, recipient, address)) = replay {
        match host.capture_presence_routes(address, recipient, true).await {
            Ok(routes) => routes,
            Err(error) => {
                tracing::warn!(?error, %address, "could not capture approval replay routes");
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };

    // RFC 6121 requires the subscription notification to be delivered
    // before the resulting roster push.  Keep that ordering explicit here
    // instead of returning to the generic presence router (which cannot
    // distinguish available from roster-interested resources).
    match transition.effect {
        LocalPresenceEffect::AutoApproved => {
            let approved = XmlElement::namespaced("presence", "jabber:client")
                .attr("from", &target_jid)
                .attr("to", &actor_jid)
                .attr("type", "subscribed")
                .finish();
            if subscription_reply_allowed(session, &actor, &target_jid).await? {
                session.presence_try_send(approved.clone());
            }
            session
                .presence_deliver_approval(&target, &actor, &target_jid, &actor_jid, &approved)
                .await?;
        }
        LocalPresenceEffect::Forward => {
            session
                .presence_deliver_subscription(
                    &actor,
                    &target,
                    &actor_jid,
                    &target_jid,
                    &stamped_stanza,
                    transition
                        .pending_created_at_micros
                        .map(|created_at_micros| {
                            PendingSubscriptionKey::local(actor.id, created_at_micros)
                        }),
                )
                .await?;
        }
        LocalPresenceEffect::Suppressed => {}
    }

    if let Some(change) = transition.actor_change.as_ref() {
        if let Err(error) = session
            .roster_push_change(actor.id, &actor.username, change)
            .await
        {
            tracing::warn!(owner = %actor.username, version = change.version, ?error, "failed to deliver committed actor roster transition");
        }
    }
    if let Some(change) = transition.target_change.as_ref() {
        if let Err(error) = session
            .roster_push_change(target.id, &target.username, change)
            .await
        {
            tracing::warn!(owner = %target.username, version = change.version, ?error, "failed to deliver committed target roster transition");
        }
    }
    if transition.withdraw_actor {
        withdraw_local_presence(host, (&actor, &actor_jid), (&target, &target_jid)).await;
    }
    if transition.withdraw_target {
        withdraw_local_presence(host, (&target, &target_jid), (&actor, &actor_jid)).await;
    }
    match transition.effect {
        LocalPresenceEffect::AutoApproved => {
            if let Err(error) = host
                .replay_presence_to_routes(&target, &target_jid, &actor_jid, &routes)
                .await
            {
                tracing::warn!(?error, owner = %target_jid, "approval presence replay failed");
            }
            return Ok(SubscriptionMutationDisposition::Accepted(false));
        }
        LocalPresenceEffect::Suppressed => {
            return Ok(SubscriptionMutationDisposition::Accepted(false));
        }
        LocalPresenceEffect::Forward => {}
    }
    if kind == "subscribe" && session.privacy_local_resources(&target_jid) == 0 {
        if let Err(error) = session.presence_notify_offline(target.id).await {
            tracing::warn!(target = %target.username, ?error, "failed to send post-commit subscription notification");
        }
    }
    if kind == "subscribed" {
        if let Err(error) = host
            .replay_presence_to_routes(&actor, &actor_jid, &target_jid, &routes)
            .await
        {
            tracing::warn!(?error, owner = %actor_jid, "approval presence replay failed");
        }
    }
    // Subscription stanzas were routed above to preserve notification ->
    // roster-push ordering and exact available-resource semantics.
    Ok(SubscriptionMutationDisposition::Accepted(false))
}

pub(super) fn should_resend_pending_outbound_subscription(
    first_available: bool,
    ask: Option<&str>,
) -> bool {
    northstar_presence_core::should_resend_pending_subscription(first_available, ask)
}

pub(super) fn subscription_policy_error(
    root: Node<'_, '_>,
    reason: PresencePolicyDenial,
) -> String {
    match reason {
        PresencePolicyDenial::Blocking => blocked_stanza_error(root),
        PresencePolicyDenial::Privacy => stanza_error(root, "cancel", "service-unavailable"),
    }
}

pub(super) fn stamped_subscription_presence(raw: &str, from_bare: &str, to_bare: &str) -> String {
    set_to(&set_from(raw, from_bare), to_bare)
}

#[cfg(test)]
mod tests;
