use anyhow::Result;
use northstar_roster_application::probe_decision::{PresenceRoute, ProbeQuery, ProbeStatus};
use northstar_roster_core::{PresenceAccount, RosterActor};
use std::future::Future;

#[derive(Clone, Copy)]
pub enum PresenceEffect {
    /// Broadcast presence, tagged with the sender's process-local CSI epoch.
    Broadcast {
        source_epoch: Option<u64>,
    },
    CurrentReplay,
    ProbeResponse,
    /// The recipient lost its subscription. The resource may be on another node.
    Withdrawal,
    /// The last presence of a resource whose stream is suspended.
    SuspendedReplay,
}

/// What a contact on another server sees after a committed subscription change.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerPresence {
    Current,
    Unavailable,
}

/// Exact-route operations supplied by the composition root.
pub trait ExactPresenceHost: northstar_stream::away_streams::AwayStreams {
    fn capture_presence_routes(
        &self,
        target: &str,
        account: &PresenceAccount,
        available_only: bool,
    ) -> impl Future<Output = Result<Vec<PresenceRoute>>> + Send;

    /// A route that has lost its connection may have a suspended stream, which then
    /// keeps the stanza.
    fn send_presence_route(
        &self,
        source: &RosterActor,
        recipient: &PresenceRoute,
        stanza: &str,
        effect: PresenceEffect,
        available_only: bool,
    ) -> impl Future<Output = Result<bool>> + Send;

    fn answer_presence_probe(
        &self,
        owner: &PresenceAccount,
        target: &str,
        requester: &RosterActor,
        active_list: Option<String>,
        id: Option<&str>,
    ) -> impl Future<Output = Result<()>> + Send;

    fn replay_presence_to_routes(
        &self,
        owner: &PresenceAccount,
        target: &str,
        recipient: &str,
        routes: &[PresenceRoute],
    ) -> impl Future<Output = Result<()>> + Send;

    /// Show a local contact that lost its subscription that `owner` went offline.
    fn withdraw_presence(
        &self,
        owner: &PresenceAccount,
        owner_bare: &str,
        recipient: &PresenceAccount,
        recipient_bare: &str,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Show the available resources of `owner` to a bare JID on another server or component.
    fn send_presence_to_peer(
        &self,
        owner: &PresenceAccount,
        owner_bare: &str,
        contact: &str,
        presence: PeerPresence,
    ) -> impl Future<Output = Result<()>> + Send;

    fn request_captured_presence(
        &self,
        query: ProbeQuery<'_>,
        owners: &[PresenceRoute],
    ) -> impl Future<Output = Result<Option<ProbeStatus>>> + Send;
}

pub trait ExactPresenceSession: Sync {
    fn exact_presence_host(&self) -> &impl ExactPresenceHost;
}
