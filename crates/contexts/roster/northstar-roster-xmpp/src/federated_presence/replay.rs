use crate::exact_presence::PeerPresence;
use crate::{
    FederatedPresenceEffect, FederatedPresenceHandoff, FederatedPresenceHost,
    FederatedPresenceOwnerHost,
};
use northstar_roster_application::probe_decision::PresenceRoute;
use northstar_roster_core::PresenceAccount;
use northstar_xml_builder::XmlElement;

pub(super) async fn send_unavailable_presence_to_remote(
    state: &(impl FederatedPresenceHost + FederatedPresenceOwnerHost),
    account: &PresenceAccount,
    handoff: FederatedPresenceHandoff<'_>,
    contact: &str,
    routes: &[PresenceRoute],
) {
    replay(
        state,
        account,
        handoff,
        contact,
        routes,
        Some("unavailable"),
    )
    .await;
}

pub(super) async fn send_current_presence_to_remote(
    state: &(impl FederatedPresenceHost + FederatedPresenceOwnerHost),
    account: &PresenceAccount,
    handoff: FederatedPresenceHandoff<'_>,
    contact: &str,
    routes: &[PresenceRoute],
) {
    replay(state, account, handoff, contact, routes, None).await;
}

/// Shows the owner's resources to a contact on another server after a change this server
/// committed: approving the contact or revoking its subscription (RFC 6121 sections 3.1.5
/// and 3.2.1).
pub async fn send_presence_to_peer(
    state: &impl FederatedPresenceOwnerHost,
    owner: &PresenceAccount,
    owner_bare: &str,
    contact: &str,
    presence: PeerPresence,
) -> anyhow::Result<()> {
    let routes = state.capture_federated_presence(owner_bare, owner).await?;
    if routes.is_empty() {
        return Ok(());
    }
    let contact = northstar_xmpp_types::jid::CanonicalJid::parse_bare(contact)?;
    let sender = contact.bare();
    let kind = (presence == PeerPresence::Unavailable).then_some("unavailable");
    let stanza = replay_request(&sender, owner_bare, kind);
    let handoff = FederatedPresenceHandoff {
        target: owner_bare,
        sender: &sender,
        remote_peer: contact.domainpart(),
        stanza: &stanza,
        effect: FederatedPresenceEffect::Replay,
    };
    state
        .handoff_federated_presence(owner, handoff, &routes)
        .await?;
    Ok(())
}

fn replay_request(contact: &str, owner: &str, kind: Option<&str>) -> String {
    XmlElement::namespaced("presence", "jabber:client")
        .attr("from", contact)
        .attr("to", owner)
        .optional_attr("type", kind)
        .finish()
}

async fn replay(
    state: &(impl FederatedPresenceHost + FederatedPresenceOwnerHost),
    account: &PresenceAccount,
    handoff: FederatedPresenceHandoff<'_>,
    contact: &str,
    routes: &[PresenceRoute],
    kind: Option<&str>,
) {
    let stanza = replay_request(contact, handoff.target, kind);
    let handoff = FederatedPresenceHandoff {
        sender: contact,
        stanza: &stanza,
        effect: FederatedPresenceEffect::Replay,
        ..handoff
    };
    if let Err(error) = state
        .handoff_federated_presence(account, handoff, routes)
        .await
    {
        state.post_accept_failure_telemetry().record_failure();
        tracing::warn!(?error, owner = handoff.target, %contact, "federated subscription replay failed after commit");
    }
}
