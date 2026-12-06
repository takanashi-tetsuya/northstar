//! Local routes that can belong to a terminal presence audience.
//!
//! The final audience read admits a route only when it is available and its
//! bare JID is a roster subscriber or the source's own account, or when it is
//! the recorded transport of a directed grant. Every other local route would
//! be discarded by that read, so it is not captured: offering the whole
//! session table made each disconnect cost O(sessions on the node).

use crate::local_routes::session::OnlineSession;
use dashmap::DashMap;
use northstar_session_application::sm_teardown_presence::{
    DirectedGrant, TerminalRoute, TerminalRouteCandidate,
};
use northstar_xmpp_types::jid_text::bare_jid;
use std::sync::atomic::Ordering;

/// Which available local routes may receive the terminal presence.
#[derive(Clone, Copy)]
pub(super) enum AvailableAudience<'a> {
    /// The source was not available: only directed grants remain.
    DirectedOnly,
    /// Routes of these sorted, deduplicated bare JIDs (roster hint plus the
    /// source's own account).
    Peers(&'a [String]),
    /// The roster hint failed: keep every available route for the final read.
    Any,
}

pub(super) fn local_candidates(
    recipients: &DashMap<String, OnlineSession>,
    audience: AvailableAudience<'_>,
    grants: &[DirectedGrant],
) -> Vec<TerminalRouteCandidate> {
    recipients
        .iter()
        .filter(|entry| entry.routable.load(Ordering::Acquire))
        .filter_map(|entry| {
            let recipient = entry.value();
            let available = recipient.available.load(Ordering::Acquire);
            let in_audience = available
                && match audience {
                    AvailableAudience::DirectedOnly => false,
                    AvailableAudience::Peers(peers) => peers
                        .binary_search_by(|peer| peer.as_str().cmp(bare_jid(entry.key())))
                        .is_ok(),
                    AvailableAudience::Any => true,
                };
            let granted = grants
                .iter()
                .any(|grant| grant.route.full_jid == *entry.key());
            if !in_audience && !granted {
                return None;
            }
            let candidate = TerminalRouteCandidate {
                route: TerminalRoute {
                    full_jid: entry.key().clone(),
                    account_id: recipient.user_id,
                    auth_generation: recipient.auth_generation.into(),
                    connection_id: recipient.connection_id,
                    node_id: None,
                },
                expects_active: recipient
                    .privacy_active
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .is_some(),
                available,
            };
            (in_audience
                || grants
                    .iter()
                    .any(|grant| candidate.route.same_transport(&grant.route)))
            .then_some(candidate)
        })
        .collect()
}

#[cfg(test)]
mod tests;
