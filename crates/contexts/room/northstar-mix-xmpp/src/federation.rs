//! Federated MIX: authenticated remote actors, disco#info, IQs, IQ relay, messages and presence.

use super::relay::relay_profile_reply;
use super::*;
use northstar_room_application::mix_service::{
    MixRelayProfileDenial, MixRelayProfileQuery, MixRelayProfileRequester, MixRelayProfileResult,
    PamDeliveryQuery, RecoveryPresenceSource,
};
use northstar_room_core::mix::{MixChannelAddress, MixChannelId, MixRealJid};

mod disco;
mod iq_dispatch;
mod pam_completion;
mod pam_ingress;
mod reflected_retraction;
mod relay_result;

pub use self::disco::federated_mix_disco_info;

#[derive(Debug, Eq, PartialEq)]
pub struct AuthenticatedMixIqActor {
    pub bare: String,
    pub reply_to: String,
}

pub fn authenticated_actor(
    from: &str,
    authenticated_domain: &str,
) -> Result<AuthenticatedMixIqActor> {
    let actor = northstar_xmpp_types::jid::CanonicalJid::parse(from)?;
    anyhow::ensure!(
        actor.localpart().is_some(),
        "federated MIX actor requires a user JID"
    );
    anyhow::ensure!(
        same_jid_domain(actor.domainpart(), authenticated_domain),
        "federated MIX actor domain is not authenticated"
    );
    Ok(AuthenticatedMixIqActor {
        bare: actor.bare(),
        reply_to: actor.to_string(),
    })
}

pub fn authenticated_mix_disco_requester(
    from: &str,
    authenticated_domain: &str,
) -> Result<AuthenticatedMixIqActor> {
    let actor = northstar_xmpp_types::jid::CanonicalJid::parse(from)?;
    anyhow::ensure!(
        same_jid_domain(actor.domainpart(), authenticated_domain),
        "federated MIX disco requester domain is not authenticated"
    );
    Ok(AuthenticatedMixIqActor {
        bare: actor.bare(),
        reply_to: actor.to_string(),
    })
}

pub fn authenticated_full_actor(from: &str, authenticated_domain: &str) -> Result<String> {
    let actor = northstar_xmpp_types::jid::CanonicalJid::parse(from)?;
    anyhow::ensure!(
        actor.localpart().is_some(),
        "federated MIX actor requires a user JID"
    );
    anyhow::ensure!(
        actor.resourcepart().is_some(),
        "federated MIX message actor requires a full JID"
    );
    anyhow::ensure!(
        same_jid_domain(actor.domainpart(), authenticated_domain),
        "federated MIX actor domain is not authenticated"
    );
    Ok(actor.to_string())
}

pub fn authenticated_mix_service(asserted_domain: &str, authenticated_domain: &str) -> bool {
    let Ok(authenticated_domain) = prepare_domainpart(authenticated_domain) else {
        return false;
    };
    prepare_domainpart(asserted_domain)
        .is_ok_and(|asserted| same_jid_domain(&asserted, &authenticated_domain))
}

pub fn pam_membership_receives(membership: &PamMembership, node: &str) -> bool {
    membership.state == "joined"
        && membership
            .subscriptions
            .iter()
            .any(|subscription| subscription == node)
}

pub fn federated_mix_iq_is_mutation(request: &OwnedIq) -> bool {
    request.operation.is_channel_command(&request.kind)
}

/// Whether an IQ answers something that a client of this server, or the server
/// itself, asked another MIX service. Only the answers to a join or leave that
/// the server sent for an account go to its bare address.
fn answers_a_client(raw: &str, local_domain: &str) -> Result<bool> {
    let document = Document::parse(raw).context("malformed federated MIX IQ")?;
    let root = document.root_element();
    Ok(root.tag_name().name() == "iq"
        && matches!(root.attribute("type"), Some("result" | "error"))
        && CanonicalJid::parse(root.attribute("to").unwrap_or_default()).is_ok_and(|to| {
            same_jid_domain(to.domainpart(), local_domain)
                && (to.localpart().is_none() || to.resourcepart().is_some())
        }))
}

/// S2S entry point.  The S2S layer must call this only after authenticating
/// `authenticated_domain`; the function independently verifies the stanza's
/// asserted `from` before creating or mutating a remote participant actor.
/// `peer_credential` is the peer-domain credential of the connection the IQ
/// arrived on (migration 0249), which PostgreSQL checks against the actor.
pub async fn federated_mix_iq(
    state: Arc<impl MixHost>,
    authenticated_domain: &str,
    peer_credential: Option<MixActorCredential>,
    raw: String,
) -> Result<bool> {
    if let Some(request) = parse_relay_iq(&raw)? {
        if federated_mix_iq_relay(&state, authenticated_domain, &raw, request).await? {
            return Ok(true);
        }
    }
    if answers_a_client(&raw, state.local_domain())? {
        return Ok(false);
    }
    if let Some(request) = parse_mix_disco_info(&raw)? {
        return iq_dispatch::dispatch_disco_info(&state, authenticated_domain, &request).await;
    }
    let local_mix = local_mix_domain(state.local_domain());
    let request = match parse_iq(&raw) {
        Ok(Some(request)) => request,
        Ok(None) => return Ok(false),
        Err(error) => {
            tracing::debug!(
                peer_domain = authenticated_domain,
                ?error,
                "refused a malformed federated MIX IQ"
            );
            return refuse_malformed_federated_iq(&state, authenticated_domain, &raw, &local_mix)
                .await;
        }
    };
    let from = request.from.as_deref().unwrap_or_default();
    let to = request.to.as_deref().unwrap_or_default();
    let to_jid = CanonicalJid::parse(to)?;
    if to_jid.domainpart() == local_mix {
        let actor = match authenticated_actor(from, authenticated_domain) {
            Ok(actor) => actor,
            Err(error) => {
                tracing::debug!(
                    peer_domain = authenticated_domain,
                    ?error,
                    "refused a federated MIX IQ from a non-user sender"
                );
                return refuse_malformed_federated_iq(
                    &state,
                    authenticated_domain,
                    &raw,
                    &local_mix,
                )
                .await;
            }
        };
        if is_mix_mam_request(&request) {
            return iq_dispatch::dispatch_mam(
                &state,
                authenticated_domain,
                &request,
                &to_jid,
                actor,
            )
            .await;
        }
        return iq_dispatch::dispatch_channel_iq(
            &state,
            authenticated_domain,
            &raw,
            &request,
            &to_jid,
            actor,
            peer_credential.as_ref(),
        )
        .await;
    }
    if same_jid_domain(to_jid.domainpart(), state.local_domain())
        && matches!(request.kind.as_str(), "result" | "error")
    {
        return pam_completion::complete_pam_response(
            &state,
            authenticated_domain,
            &raw,
            &request,
            from,
            to,
            &to_jid,
        )
        .await;
    }
    Ok(false)
}

/// Queues an answer to a peer's stanza. A peer decides how many of them there
/// are, so they use the smaller reply budget that keeps capacity for local
/// senders. An answer that the outbox refuses is lost.
async fn admit_reply(state: &Arc<impl MixHost>, reply: FederationAdmission) {
    let _ = state
        .federation_outbox()
        .admit(reply.budget(OutboxBudget::PeerReply))
        .await;
}

/// Answers a federated MIX IQ the parser or actor check refused with
/// `bad-request`, through the same outbox as every other MIX reply. Failing
/// the call instead would tear down the inbound S2S stream, and the peer
/// would resend the unacknowledged stanza after resumption.
async fn refuse_malformed_federated_iq(
    state: &Arc<impl MixHost>,
    authenticated_domain: &str,
    raw: &str,
    local_mix: &str,
) -> Result<bool> {
    let Some(reply_to) = Document::parse(raw)
        .ok()
        .and_then(|document| document.root_element().attribute("from").map(str::to_owned))
    else {
        return Ok(true);
    };
    if let Some(response) = malformed_mix_iq_error(raw, local_mix, &reply_to) {
        state
            .mix_service()
            .enqueue_s2s_response_batch(
                authenticated_domain,
                &[response],
                state.federation_outbox().outbox_policy().for_peer_replies(),
            )
            .await?;
        state.federation_outbox().wake_outbox();
    }
    Ok(true)
}

pub async fn federated_mix_iq_relay(
    state: &Arc<impl MixHost>,
    authenticated_domain: &str,
    raw: &str,
    request: RelayIq,
) -> Result<bool> {
    if request.from.is_empty() {
        return Ok(false);
    }
    if matches!(request.kind.as_str(), "result" | "error") {
        return relay_result::handle_relay_result(state, authenticated_domain, &request).await;
    }
    if request.kind != "get" {
        return Ok(false);
    }

    let local_mix = local_mix_domain(state.local_domain());
    let to = northstar_xmpp_types::jid::CanonicalJid::parse(&request.to)?;
    if to.domainpart() == local_mix && decode_participant_jid(&to.bare()).is_ok() {
        let actor = northstar_xmpp_types::jid::CanonicalJid::parse(&request.from)?;
        if actor.resourcepart().is_none()
            || !same_jid_domain(actor.domainpart(), authenticated_domain)
        {
            tracing::debug!(
                peer_domain = authenticated_domain,
                "refused a federated MIX IQ relay from a requester that is not an authenticated full JID"
            );
            return refuse_malformed_federated_iq(state, authenticated_domain, raw, &local_mix)
                .await;
        }
        let response = handle_channel_relay_request(state, &request, &request.from).await?;
        if !response.is_empty() {
            admit_reply(
                state,
                FederationAdmission::server_assigned(authenticated_domain, response),
            )
            .await;
        }
        return Ok(true);
    }

    if same_jid_domain(to.domainpart(), state.local_domain()) {
        let source = northstar_xmpp_types::jid::CanonicalJid::parse(&request.from)?;
        let channel_jid = match decode_participant_jid(&source.bare()) {
            Ok((_source_id, channel_jid))
                if authenticated_mix_service(source.domainpart(), authenticated_domain) =>
            {
                channel_jid
            }
            outcome => {
                tracing::debug!(
                    peer_domain = authenticated_domain,
                    error = ?outcome.err(),
                    "refused a federated MIX IQ relay whose source is not an authenticated participant"
                );
                return refuse_malformed_federated_iq(state, authenticated_domain, raw, &local_mix)
                    .await;
            }
        };
        if to.localpart().is_none() {
            return Ok(false);
        }
        let target_has_resource = to.resourcepart().is_some();
        let mut result = state
            .mix_service()
            .relay_profile_snapshot(MixRelayProfileQuery {
                channel: CanonicalJid::parse_bare(&channel_jid)?,
                requester: MixRelayProfileRequester::FederatedPam {
                    authenticated_service: authenticated_domain.to_owned(),
                },
                target: to,
                kind: request.request.context("missing relay request")?,
            })
            .await?;
        // Resource availability takes precedence over a missing profile for an admitted target.
        if !matches!(
            &result,
            MixRelayProfileResult::Denied(_) | MixRelayProfileResult::TargetMissing
        ) && target_has_resource
            && state.sessions_for(&request.to).is_empty()
        {
            result = MixRelayProfileResult::Denied(MixRelayProfileDenial::Forbidden);
        }
        let response = relay_profile_reply(&request.id, &request.to, &request.from, result)?;
        admit_reply(
            state,
            FederationAdmission::server_assigned(authenticated_domain, response),
        )
        .await;
        return Ok(true);
    }
    Ok(false)
}

/// As [`federated_mix_iq`], for a message to a local channel.
pub async fn federated_mix_message(
    state: Arc<impl MixHost>,
    authenticated_domain: &str,
    peer_credential: Option<MixActorCredential>,
    raw: String,
) -> Result<bool> {
    let local_mix = local_mix_domain(state.local_domain());
    let (
        from,
        to,
        id,
        kind,
        encrypted,
        reflected_identity,
        reflected_stanza_id,
        validation_error,
        claims_retraction,
        verified_target,
    ) = {
        let document = Document::parse(&raw).context("malformed federated MIX message")?;
        let root = document.root_element();
        if root.tag_name().name() != "message" {
            return Ok(false);
        }
        let validation_error = state.validate_routed_message(root).err().map(|condition| {
            (
                northstar_xml_builder::stanza::stanza_error_type(condition),
                condition,
            )
        });
        let reflected_stanza_id = reflected_mix_stanza_id(root);
        let claims_retraction = reflected_retraction::claims_retraction(root);
        let verified_target = if claims_retraction {
            reflected_stanza_id.as_ref().ok().and_then(|&action| {
                reflected_retraction::verified_target(
                    root,
                    action,
                    &local_mix,
                    authenticated_domain,
                )
            })
        } else {
            None
        };
        (
            root.attribute("from").unwrap_or_default().to_owned(),
            root.attribute("to").unwrap_or_default().to_owned(),
            root.attribute("id").unwrap_or_default().to_owned(),
            root.attribute("type").unwrap_or("normal").to_owned(),
            is_encrypted(root),
            validate_reflected_mix_identity(root),
            reflected_stanza_id,
            validation_error,
            claims_retraction,
            verified_target,
        )
    };
    let to_jid = CanonicalJid::parse(&to)?;
    let local_recipient = same_jid_domain(to_jid.domainpart(), state.local_domain());
    if local_recipient
        && claims_retraction
        && (verified_target.is_none() || reflected_identity.is_err() || validation_error.is_some())
    {
        return Ok(true);
    }
    if let Some((error_type, condition)) = validation_error {
        if kind != "error" {
            let response = message_error(&id, &to, &from, error_type, condition);
            admit_reply(
                &state,
                FederationAdmission::unstamped(authenticated_domain, response),
            )
            .await;
        }
        return Ok(true);
    }
    if to_jid.domainpart() == local_mix {
        let actor_full = authenticated_full_actor(&from, authenticated_domain)?;
        let actor_bare = northstar_xmpp_types::jid::CanonicalJid::parse(&actor_full)?.bare();
        if let Some(error) = process_channel_message(
            &state,
            &actor_bare,
            &actor_full,
            &raw,
            None,
            peer_credential.as_ref(),
        )
        .await?
        {
            admit_reply(
                &state,
                FederationAdmission::unstamped(authenticated_domain, error),
            )
            .await;
        }
        return Ok(true);
    }
    if local_recipient {
        return pam_ingress::admit_reflected_message(
            &state,
            authenticated_domain,
            raw,
            &from,
            &to,
            &kind,
            encrypted,
            reflected_identity,
            reflected_stanza_id,
            verified_target,
        )
        .await;
    }
    Ok(false)
}

/// C4-04: an empty available presence from a remote resource is a probe reply.
/// It refreshes the liveness of that resource's known presence and keeps its
/// payload; without a known row it is an ordinary publication (returns false).
async fn refresh_probe_liveness(
    state: &Arc<impl MixHost>,
    channel: &CanonicalJid,
    actor_full: &str,
) -> Result<bool> {
    let Some(localpart) = channel.localpart() else {
        return Ok(false);
    };
    let Some(channel) = state
        .mix_service()
        .mix_channel(channel.domainpart(), localpart)
        .await?
    else {
        return Ok(false);
    };
    let source = RecoveryPresenceSource::parse(actor_full)?;
    state
        .mix_service()
        .refresh_probe_presence_liveness(&MixChannelId::new(channel.id), &source)
        .await
}

pub async fn federated_mix_presence(
    state: Arc<impl MixHost>,
    authenticated_domain: &str,
    raw: String,
) -> Result<bool> {
    let (from, to, kind, reflected_identity) = {
        let document = Document::parse(&raw).context("malformed federated MIX presence")?;
        let root = document.root_element();
        if root.tag_name().name() != "presence" {
            return Ok(false);
        }
        (
            root.attribute("from").unwrap_or_default().to_owned(),
            root.attribute("to").unwrap_or_default().to_owned(),
            root.attribute("type").unwrap_or("available").to_owned(),
            validate_reflected_mix_presence_identity(root),
        )
    };
    let to_jid = CanonicalJid::parse(&to)?;
    if kind == "probe" && same_jid_domain(to_jid.domainpart(), state.local_domain()) {
        let channel = northstar_xmpp_types::jid::CanonicalJid::parse_bare(&from)?;
        anyhow::ensure!(
            channel.localpart().is_some()
                && authenticated_mix_service(channel.domainpart(), authenticated_domain),
            "forged federated MIX presence probe"
        );
        let target = northstar_xmpp_types::jid::CanonicalJid::parse_bare(&to)?;
        if target.localpart().is_none() {
            return Ok(false);
        }
        let channel = MixChannelAddress::parse(&from)?;
        let recipient = MixRealJid::parse(&to)?;
        let query = PamDeliveryQuery {
            recipient: &recipient,
            channel: &channel,
        };
        let Some(account_id) =
            pam_ingress::pam_delivery_account(state.as_ref(), query, NODE_PRESENCE).await?
        else {
            return Ok(true);
        };
        for (full_jid, session) in
            pam_ingress::reflection_routes(state.as_ref(), account_id, &target)
        {
            if session.is_available() {
                let response = XmlElement::namespaced("presence", "jabber:client")
                    .attr("from", &full_jid)
                    .attr("to", channel.to_string())
                    .finish();
                admit_reply(
                    &state,
                    FederationAdmission::server_assigned(authenticated_domain, response)
                        .bounce_to(to.clone()),
                )
                .await;
            }
        }
        return Ok(true);
    }
    let from_jid = northstar_xmpp_types::jid::CanonicalJid::parse(&from)?;
    let local_mix = local_mix_domain(state.local_domain());
    if to_jid.domainpart() == local_mix {
        if from_jid.resourcepart().is_none() {
            // A bare-JID presence to a channel is a state refresh request.
            // The participant server can obtain authoritative presence with
            // MAM/PubSub; silently accepting it as a publication would create
            // an unbounded ghost item.
            return Ok(true);
        }
        let actor = authenticated_full_actor(&from, authenticated_domain)?;
        let (children, unavailable) = presence_children(&raw)?;
        if !unavailable
            && children.is_empty()
            && refresh_probe_liveness(&state, &to_jid, &actor).await?
        {
            return Ok(true);
        }
        let actor_bare = northstar_xmpp_types::jid::CanonicalJid::parse(&actor)?.bare();
        if let Some(error) = process_channel_presence(&state, &actor_bare, &actor, &raw).await? {
            admit_reply(
                &state,
                FederationAdmission::unstamped(authenticated_domain, error),
            )
            .await;
        }
        return Ok(true);
    }
    if same_jid_domain(to_jid.domainpart(), state.local_domain()) {
        return pam_ingress::handle_reflected_presence(
            &state,
            authenticated_domain,
            raw,
            &from_jid,
            &to,
            &kind,
            reflected_identity,
        )
        .await;
    }
    Ok(false)
}
