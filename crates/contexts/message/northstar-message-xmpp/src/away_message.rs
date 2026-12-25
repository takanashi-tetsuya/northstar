//! Messages for the resources whose stream is suspended while another resource of
//! the recipient is connected.

use crate::ports::MessageHost;
use northstar_message_core::{bare_message_route, BareMessageRoute, DirectDeliveryMode};
use northstar_stream::away_streams::{open_connections, AwayQuery, PrivacyStanzaKind};
use northstar_xep_0280::should_copy as should_carbon;
use northstar_xmpp_types::jid_text::bare_jid;

/// Whether the message has to wait for a suspended stream because no other
/// store has it. Everything else for a person is in the offline queue.
pub(crate) fn only_for_its_resource(message_type: &str, mode: DirectDeliveryMode) -> bool {
    matches!(message_type, "groupchat" | "headline" | "error")
        || mode == DirectDeliveryMode::VolatileExplicitNoStore
}

/// A message that the connected resources of its recipient have been offered.
pub(crate) struct OfferedMessage<'a> {
    pub root: roxmltree::Node<'a, 'a>,
    pub from: &'a str,
    pub to: &'a str,
    pub stanza: &'a str,
    pub delivered: bool,
    pub accepted_full_jid: Option<&'a str>,
}

/// Leaves a headline for the whole account in the queues of its suspended streams.
/// They also get a message that named one of them and went to another resource
/// instead, unless its Carbon tells them. Returns whether a resource gets it.
pub(crate) async fn offer_to_suspended<H: MessageHost>(
    state: &H,
    message: OfferedMessage<'_>,
) -> bool {
    let message_type = message.root.attribute("type").unwrap_or("normal");
    let account = bare_jid(message.to);
    let to_account = account == message.to;
    let wanted = if to_account {
        bare_message_route(message_type) == BareMessageRoute::All
    } else {
        message.delivered && message.accepted_full_jid != Some(message.to)
    };
    if !wanted {
        return false;
    }
    let connections = open_connections(&state.fallback_sessions(account));
    let streams = state
        .away_streams(AwayQuery {
            accounts: &[account],
            known_connections: &connections,
            ..AwayQuery::default()
        })
        .await;
    let mut kept = false;
    for stream in streams {
        let addressed = if to_account {
            stream.takes_account_messages()
        } else {
            stream.full_jid == message.to && !(stream.carbons && should_carbon(message.root))
        };
        if addressed
            && state
                .away_stream_admits(&stream, message.from, PrivacyStanzaKind::Message)
                .await
        {
            kept |= state
                .hand_to_away_stream(stream.stanza(message.from, message.stanza))
                .await;
        }
    }
    kept
}
