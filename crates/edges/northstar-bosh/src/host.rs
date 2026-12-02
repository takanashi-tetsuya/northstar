//! What BOSH needs from the node beyond every transport's [`TransportHost`]: the session manager
//! and its limits, the proxies it trusts, the web origins it admits, the services a BOSH actor
//! drives directly (offline replay, MIX transfer and the SM memory governor) and the session
//! metric. Its session must also be a [`RecordPort`].

use super::ownership::RecordPort;
use super::BoshManager;
use axum::http::HeaderMap;
use northstar_config::WebOriginAdmission;
use northstar_room_application::mix_service::{MixRepository, MixService};
use northstar_session_application::replay::{ReplayRepository, ReplayService};
use northstar_session_application::sm_capacity::SmMemoryGovernor;
use northstar_stream::host::TransportHost;
use std::{net::IpAddr, sync::Arc};

/// The configured BOSH limits, read once per session or request.
#[derive(Clone, Copy)]
pub struct BoshPolicy {
    pub max_wait_seconds: u64,
    pub inactivity_seconds: u64,
    pub polling_seconds: u64,
    pub max_pause_seconds: u64,
    pub body_read_timeout_seconds: u64,
    pub max_request_bytes: usize,
    pub max_response_bytes: usize,
    pub max_stanzas_per_request: usize,
    pub max_output_stanzas: usize,
    pub max_output_bytes: usize,
}

pub trait BoshHost: TransportHost<Session: RecordPort> {
    /// The repository behind a BOSH session's offline replay.
    type ReplayStore: ReplayRepository + Clone + 'static;

    /// The repository behind the transfer of pending MIX deliveries.
    type MixStore: MixRepository + Clone + 'static;

    fn bosh_manager(&self) -> &BoshManager;

    fn bosh_policy(&self) -> BoshPolicy;

    /// Proxies whose forwarded headers may vouch for a request's TLS.
    fn trusted_proxy_ips(&self) -> &[IpAddr];

    /// The client address behind trusted proxies, for admission and logs.
    fn client_ip(&self, peer_ip: IpAddr, headers: &HeaderMap) -> IpAddr;

    /// How the request's `Origin` stands against the deployment's web origins: the public URL's
    /// own and the configured allowlist the WebSocket upgrade also applies.
    fn admit_web_origin(&self, headers: &HeaderMap) -> WebOriginAdmission;

    fn replay_service(&self) -> &ReplayService<Self::ReplayStore>;

    fn mix_service(&self) -> &MixService<Self::MixStore>;

    fn sm_memory_governor(&self) -> &Arc<SmMemoryGovernor>;

    fn record_bosh_session_opened(&self);
}
