use anyhow::Result;
use northstar_roster_application::probe_decision::{PresenceHandoff, PresenceRoute};
use northstar_roster_core::PresenceAccount;
use northstar_stream::away_streams::AwayStreams;
use std::future::Future;

#[derive(Clone, Copy)]
pub enum FederatedPresenceEffect {
    Forward {
        pending_created_at_micros: Option<i64>,
    },
    Probe,
    Replay,
}

#[derive(Clone, Copy)]
pub struct FederatedPresenceHandoff<'a> {
    pub target: &'a str,
    /// The canonical stanza peer before subscription presence is stamped bare.
    pub sender: &'a str,
    /// The domain authenticated by the inbound S2S or component connection.
    pub remote_peer: &'a str,
    pub stanza: &'a str,
    pub effect: FederatedPresenceEffect,
}

/// Transport to the exact resource owners for authenticated inbound federation.
pub trait FederatedPresenceOwnerHost: AwayStreams {
    fn capture_federated_presence(
        &self,
        target: &str,
        account: &PresenceAccount,
    ) -> impl Future<Output = Result<Vec<PresenceRoute>>> + Send;

    fn handoff_federated_presence(
        &self,
        account: &PresenceAccount,
        request: FederatedPresenceHandoff<'_>,
        routes: &[PresenceRoute],
    ) -> impl Future<Output = Result<PresenceHandoff>> + Send;

    /// Queues presence of a local account for the server of its contact.
    fn send_to_presence_peer(
        &self,
        remote_peer: &str,
        stanza: String,
    ) -> impl Future<Output = bool> + Send;
}
