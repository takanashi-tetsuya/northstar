//! Presence and the suspended streams (XEP-0198): what their clients miss, and what
//! others see of them.

use northstar_roster_application::probe_decision::PresenceRoute;
use northstar_roster_core::ExactPresenceRoute;
use northstar_stream::away_streams::{AwayQuery, AwayStream, AwayStreams};
use northstar_xep_0016::PrivacyStanzaKind;
use northstar_xml_builder::rewrite::set_to;
use northstar_xmpp_types::jid_text::bare_jid;
use uuid::Uuid;

pub(crate) fn away_route(stream: &AwayStream) -> PresenceRoute {
    PresenceRoute {
        exact: ExactPresenceRoute {
            account_id: stream.account_id,
            auth_generation: stream.auth_generation,
            connection_id: stream.connection_id,
            full_jid: stream.full_jid.clone(),
            node_id: None,
        },
        active_list: None,
    }
}

/// The suspended streams of `accounts` that may see the presence of `peer`, as routes. The
/// streams of `known` are left out. Whoever reads the block lists and the default privacy
/// lists of all recipients at once later says so with `decided_later`.
pub(crate) async fn away_recipients<'a>(
    host: &impl AwayStreams,
    accounts: &[&str],
    known: impl IntoIterator<Item = &'a PresenceRoute>,
    peer: &str,
    decided_later: bool,
) -> Vec<PresenceRoute> {
    if accounts.is_empty() {
        return Vec::new();
    }
    let connections: Vec<_> = known
        .into_iter()
        .map(|route| route.exact.connection_id)
        .collect();
    let streams = host
        .away_streams(AwayQuery {
            accounts,
            known_connections: &connections,
            ..AwayQuery::default()
        })
        .await;
    let mut routes = Vec::new();
    for stream in streams.iter().filter(|stream| stream.available) {
        if decided_later && !stream.restricted
            || host
                .away_stream_admits(stream, peer, PrivacyStanzaKind::PresenceIn)
                .await
        {
            routes.push(away_route(stream));
        }
    }
    routes
}

/// Leaves presence of `peer` in the queues of the suspended streams at `address`, an account
/// or one resource, which the `connections` do not serve.
pub(crate) async fn offer_presence(
    host: &impl AwayStreams,
    address: &str,
    connections: &[Uuid],
    peer: &str,
    stanza: &str,
) {
    let streams = host
        .away_streams(AwayQuery {
            accounts: &[address],
            known_connections: connections,
            ..AwayQuery::default()
        })
        .await;
    for stream in streams
        .iter()
        .filter(|stream| stream.available && is_at(stream, address))
    {
        if host
            .away_stream_admits(stream, peer, PrivacyStanzaKind::PresenceIn)
            .await
        {
            let stanza = set_to(stanza, &stream.full_jid);
            host.hand_to_away_stream(stream.stanza(peer, &stanza)).await;
        }
    }
}

/// The suspended resources of `address` that others see as available.
pub(crate) async fn away_owners(
    host: &impl AwayStreams,
    address: &str,
    connections: &[Uuid],
) -> Vec<AwayStream> {
    let mut streams = host
        .away_streams(AwayQuery {
            accounts: &[address],
            known_connections: connections,
            with_presence: true,
            ..AwayQuery::default()
        })
        .await;
    streams.retain(|stream| {
        stream.available && stream.last_presence.is_some() && is_at(stream, address)
    });
    streams
}

fn is_at(stream: &AwayStream, address: &str) -> bool {
    stream.full_jid == address || bare_jid(&stream.full_jid) == address
}
