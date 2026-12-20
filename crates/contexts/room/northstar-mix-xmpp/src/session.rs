//! ProtocolSession entry points for MIX IQs, messages and presence.

use super::*;
use crate::message::mix_retraction_target;

mod pam;
mod presence;
mod relay;
mod roster;

pub use self::presence::{
    forward_presence_to_mix_channels, mix_broadcast_presence_action, try_mix_presence,
};
pub use self::relay::try_mix_iq_relay;
pub use self::roster::push_mix_roster_update;

fn mix_domain(session: &impl MixSession) -> String {
    local_mix_domain(session.host().local_domain())
}

/// Intercept MIX/PAM IQs before ordinary entity and PubSub routing.
/// The participant relay applies resource policy. PAM and channel service
/// administration below use their operation-specific authorization.
pub async fn try_mix_iq(session: &impl MixSession, raw: &str) -> Result<Option<MixAction>> {
    if let Some(action) = try_mix_iq_relay(session, raw).await? {
        return Ok(Some(action));
    }
    if !mix_iq_route_candidate(raw, &mix_domain(session)) {
        return Ok(None);
    }
    let request = match parse_iq(raw) {
        Ok(Some(request)) => request,
        Ok(None) => return Ok(None),
        Err(error) => {
            tracing::debug!(?error, "refused a malformed MIX IQ from a client");
            let reply_to = session.full_jid().unwrap_or_default();
            return Ok(Some(
                malformed_mix_iq_error(raw, &mix_domain(session), reply_to)
                    .map_or(MixAction::None, MixAction::Send),
            ));
        }
    };
    let Some(user) = session.user() else {
        return Ok(Some(MixAction::Send(iq_error_to(
            &request.id,
            request
                .to
                .as_deref()
                .unwrap_or(session.host().local_domain()),
            request.from.as_deref().unwrap_or_default(),
            "auth",
            "not-authorized",
        ))));
    };
    let Some(full_jid) = session.full_jid() else {
        return Ok(Some(MixAction::Send(iq_error_to(
            &request.id,
            session.host().local_domain(),
            "",
            "auth",
            "not-authorized",
        ))));
    };
    let actor_bare = format!("{}@{}", user.username, session.host().local_domain());
    // Only a change carries the stream credential (migration 0245); a query
    // never issues one.
    let actor_credential = if request.kind == "set" {
        session.mix_actor_credential().await
    } else {
        None
    };
    let actor_credential = actor_credential.as_ref();
    if let Some(asserted) = request.from.as_deref() {
        let asserted = northstar_xmpp_types::jid::canonicalize(asserted).ok();
        if asserted.as_deref() != Some(full_jid) && asserted.as_deref() != Some(actor_bare.as_str())
        {
            return Ok(Some(MixAction::Send(iq_error_to(
                &request.id,
                request
                    .to
                    .as_deref()
                    .unwrap_or(session.host().local_domain()),
                full_jid,
                "auth",
                "not-authorized",
            ))));
        }
    }
    let own_target = request.to.as_deref().is_some_and(|to| {
        CanonicalJid::parse_bare(to).is_ok_and(|target| target.to_string() == actor_bare)
    });
    if matches!(
        request.operation,
        IqOperation::PamJoin { .. } | IqOperation::PamLeave { .. }
    ) {
        if !own_target || request.kind != "set" {
            return Ok(Some(MixAction::Send(iq_error_to(
                &request.id,
                &actor_bare,
                full_jid,
                "modify",
                "bad-request",
            ))));
        }
        return handle_pam_request(
            session,
            request,
            user.id,
            user.username,
            &actor_bare,
            full_jid,
            Sha256::digest(raw.as_bytes()).into(),
            actor_credential,
        )
        .await
        .map(Some);
    }
    let to = request.to.as_deref().unwrap_or_default();
    if !CanonicalJid::parse(to).is_ok_and(|target| target.domainpart() == mix_domain(session)) {
        return Ok(None);
    }
    handle_local_mix_iq(
        session,
        request,
        user,
        &actor_bare,
        full_jid,
        actor_credential,
    )
    .await
    .map(Some)
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_pam_request(
    session: &impl MixSession,
    request: OwnedIq,
    user_id: Uuid,
    username: &str,
    actor_bare: &str,
    full_jid: &str,
    request_digest: [u8; 32],
    actor_credential: Option<&MixActorCredential>,
) -> Result<MixAction> {
    match request.operation {
        IqOperation::PamJoin { channel, join } => {
            pam::handle_pam_join(
                session,
                &request.id,
                user_id,
                username,
                actor_bare,
                full_jid,
                request_digest,
                channel,
                join,
                actor_credential,
            )
            .await
        }
        IqOperation::PamLeave { channel } => {
            pam::handle_pam_leave(
                session,
                &request.id,
                user_id,
                username,
                actor_bare,
                full_jid,
                request_digest,
                channel,
                actor_credential,
            )
            .await
        }
        _ => unreachable!("PAM dispatcher only passes PAM requests"),
    }
}

async fn handle_local_mix_iq(
    session: &impl MixSession,
    request: OwnedIq,
    user: MixSessionUser<'_>,
    actor_bare: &str,
    reply_to: &str,
    actor_credential: Option<&MixActorCredential>,
) -> Result<MixAction> {
    let from = request
        .to
        .as_deref()
        .unwrap_or(&mix_domain(session))
        .to_owned();
    if is_mix_mam_request(&request) {
        let reply = MixMamReply {
            request: &request,
            addressed: &from,
            reply_to,
        };
        let actor = MixMamReadActor::Local {
            account_id: user.id,
            username: user.username.to_owned(),
            auth_generation: user.auth_generation,
            local_domain: session.host().local_domain().to_owned(),
        };
        let command = match reply.command(session.host().as_ref(), actor) {
            Ok(command) => command,
            Err(response) => return Ok(MixAction::SendMany(vec![response])),
        };
        let outcome = session.host().mix_service().read_mix_mam(command).await?;
        return Ok(MixAction::SendMany(reply.render(outcome)?));
    }
    let response = handle_channel_iq(
        session.host(),
        &request,
        actor_bare,
        &from,
        reply_to,
        None,
        actor_credential,
    )
    .await?;
    Ok(MixAction::Send(response))
}

/// Whether the routed stanza that the channel will process is a XEP-0369
/// retraction. The caller's node may carry server-added children, so the
/// routed text is checked, and only a stanza naming the MIX misc namespace is
/// parsed at all.
fn is_mix_retraction(raw: &str) -> bool {
    raw.contains(MISC_NS)
        && roxmltree::Document::parse(raw)
            .ok()
            .is_some_and(|document| {
                matches!(mix_retraction_target(document.root_element()), Ok(Some(_)))
            })
}

pub async fn try_mix_message(
    session: &impl MixSession,
    root: Node<'_, '_>,
    raw: &str,
) -> Result<Option<MixAction>> {
    let Some(to) = root.attribute("to") else {
        return Ok(None);
    };
    if !CanonicalJid::parse(to).is_ok_and(|target| target.domainpart() == mix_domain(session)) {
        return Ok(None);
    }
    session.frame_observer().enter(MixFrameStage::Policy);
    let Some(user) = session.user() else {
        return Ok(Some(MixAction::Send(stanza_error(
            root,
            "auth",
            "not-authorized",
        ))));
    };
    let Some(full_jid) = session.full_jid() else {
        return Ok(Some(MixAction::Send(stanza_error(
            root,
            "auth",
            "not-authorized",
        ))));
    };
    let actor_bare = format!("{}@{}", user.username, session.host().local_domain());
    // Ordinary messages stay off the credential path; only a retraction
    // changes the channel's history on the actor's behalf (migration 0245).
    let actor_credential = if is_mix_retraction(raw) {
        session.mix_actor_credential().await
    } else {
        None
    };
    let result = process_channel_message(
        session.host(),
        &actor_bare,
        full_jid,
        raw,
        Some(session.frame_observer()),
        actor_credential.as_ref(),
    )
    .await?;
    Ok(Some(result.map_or(MixAction::None, MixAction::Send)))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MixBroadcastPresenceAction {
    Publish,
    Retract,
    Ignore,
}
