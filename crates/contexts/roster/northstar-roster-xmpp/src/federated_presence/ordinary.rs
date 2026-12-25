use crate::away_presence::offer_presence;
use crate::{FederatedPresenceHandoff, FederatedPresenceOwnerHost};
use anyhow::Result;
use northstar_roster_application::probe_decision::PresenceRoute;
use northstar_roster_core::PresenceAccount;
use northstar_stream::suspended_resource::{
    ResourceHandoff, ResourceStanza, SuspendedResourceHost, UnroutedStanza,
};
use roxmltree::Node;

const MUC_USER: &str = "http://jabber.org/protocol/muc#user";

pub(super) async fn dispatch_ordinary_presence(
    state: &(impl FederatedPresenceOwnerHost + SuspendedResourceHost),
    recipient: &PresenceAccount,
    handoff: FederatedPresenceHandoff<'_>,
    from_room: bool,
) -> Result<()> {
    let mut resource = ResourceHandoff::new(ResourceStanza {
        account_id: recipient.id,
        full_jid: handoff.target,
        sender: handoff.sender,
        room: Some(northstar_xmpp_types::jid_text::bare_jid(handoff.sender)),
        stanza: handoff.stanza,
        screened: false,
    });
    loop {
        let routes = state
            .capture_federated_presence(handoff.target, recipient)
            .await?;
        let handed_off = state
            .handoff_federated_presence(recipient, handoff, &routes)
            .await?;
        if !from_room {
            let connections = connections(&routes, &handed_off.missed);
            offer_presence(
                state,
                handoff.target,
                &connections,
                handoff.sender,
                handoff.stanza,
            )
            .await;
            return Ok(());
        }
        let lost = routes.is_empty() || !handed_off.missed.is_empty();
        if !lost || resource.unrouted(state).await != UnroutedStanza::RouteAgain {
            return Ok(());
        }
    }
}

/// The connections of `routes` except those that have ended before they took the stanza.
pub(super) fn connections(routes: &[PresenceRoute], missed: &[uuid::Uuid]) -> Vec<uuid::Uuid> {
    routes
        .iter()
        .map(|route| route.exact.connection_id)
        .filter(|connection| !missed.contains(connection))
        .collect()
}

/// Whether a room tells one resource about somebody in it.
pub(super) fn is_room_presence(root: Node<'_, '_>, to_resource: Option<&str>) -> bool {
    to_resource.is_some()
        && root
            .children()
            .any(|child| child.has_tag_name((MUC_USER, "x")))
}
