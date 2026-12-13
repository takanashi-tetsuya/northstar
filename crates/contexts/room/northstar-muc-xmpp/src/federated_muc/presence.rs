//! Federated MUC presence handling for remote room actors.

use super::*;
use northstar_room_application::muc_service::{MucJoinCommitOutcome, MucJoinProjectionRequest};

mod existing;
mod join;

/// The authenticated remote actor and the room occupant JID it addressed.
struct PresenceActor<'a> {
    authenticated_domain: &'a str,
    connection_id: uuid::Uuid,
    actor_full_jid: String,
    actor_bare_jid: String,
    room_jid: String,
    nick: String,
}

/// Handle a presence addressed to a local conference room by a remote entity.
/// `authenticated_domain` and `connection_id` MUST come from the authenticated
/// S2S stream, never from stanza attributes.
pub fn federated_muc_presence<'a>(
    state: &'a impl MucHost,
    authenticated_domain: &str,
    connection_id: uuid::Uuid,
    root: Node<'_, '_>,
    raw: &str,
) -> impl std::future::Future<Output = Result<Option<String>>> + Send + 'a {
    let authenticated_domain = authenticated_domain.to_owned();
    let facts = state.muc_time_sources().prepare_request();
    let request = FederatedPresenceRequest::from_node(root, raw, facts);
    async move {
        federated_muc_presence_owned(state, &authenticated_domain, connection_id, request).await
    }
}

async fn federated_muc_presence_owned(
    state: &impl MucHost,
    authenticated_domain: &str,
    connection_id: uuid::Uuid,
    request: FederatedPresenceRequest,
) -> Result<Option<String>> {
    let from = request.stanza.from.as_str();
    let to = request.stanza.to.as_str();
    if !authenticated_remote_actor(authenticated_domain, from) {
        return Ok(federated_error(
            &request.stanza,
            from,
            "auth",
            "not-authorized",
        ));
    }
    let actor = northstar_xmpp_types::jid::CanonicalJid::parse(from)
        .expect("authenticated_remote_actor already validated the full JID");
    let actor_full_jid = actor.to_string();
    let actor_bare_jid = actor.bare();
    let Ok(to_jid) = northstar_xmpp_types::jid::CanonicalJid::parse(to) else {
        return Ok(federated_error(
            &request.stanza,
            from,
            "modify",
            "jid-malformed",
        ));
    };
    let room_jid = to_jid.bare();
    if to_jid.domainpart() != muc_domain(state) || to_jid.localpart().is_none() {
        return Ok(federated_error(
            &request.stanza,
            from,
            "cancel",
            "item-not-found",
        ));
    }
    let nick = to_jid.resourcepart().unwrap_or_default();
    if !valid_muc_room(localpart(&room_jid)) || !valid_muc_nick(nick) {
        return Ok(federated_error(
            &request.stanza,
            from,
            "modify",
            "jid-malformed",
        ));
    }

    let existing = state
        .muc_occupants_for(&room_jid)
        .into_iter()
        .find(|(_, occupant)| same_remote_actor(&occupant.full_jid, &actor_full_jid));
    if matches!(
        request.stanza.kind.as_deref(),
        Some("unavailable" | "error")
    ) {
        if let Some((_, occupant)) = existing {
            let exact_connection = matches!(
                &occupant.endpoint,
                MucOccupantEndpoint::Federated { connection_id: owner, .. }
                    if *owner == connection_id && occupant.connection_id == connection_id
            );
            if !federated_endpoint_matches(&occupant, authenticated_domain) || !exact_connection {
                return Ok(federated_error(
                    &request.stanza,
                    from,
                    "auth",
                    "not-authorized",
                ));
            }
            let status = (request.stanza.kind.as_deref() == Some("error")).then_some(333);
            unregister_remote_occupant(state, occupant, status).await?;
        }
        return Ok(None);
    }
    if request.stanza.kind.is_some() {
        return Ok(federated_error(
            &request.stanza,
            from,
            "modify",
            "bad-request",
        ));
    }
    let actor = PresenceActor {
        authenticated_domain,
        connection_id,
        actor_full_jid,
        actor_bare_jid,
        room_jid,
        nick: nick.to_owned(),
    };
    match existing {
        Some((_, occupant)) => existing::update(state, request, actor, occupant).await,
        None => join::join(state, request, actor).await,
    }
}
