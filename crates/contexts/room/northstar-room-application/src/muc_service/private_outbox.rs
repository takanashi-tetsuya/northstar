//! The bounded outbox of MUC private messages, voice requests and declines
//! to a route on another node (migration 0252, design 4.3 in
//! `docs/architecture/cluster-reliability.zh-TW.md`).

use anyhow::Result;
use northstar_room_core::occupancy::MucOccupantRoute;
use std::future::Future;
use uuid::Uuid;

/// Rows a worker claims per round.
pub const PRIVATE_OUTBOX_CLAIM_LIMIT: i32 = 64;
/// Acknowledgements per database call; the database refuses more.
pub const PRIVATE_OUTBOX_ACK_BATCH: usize = 256;
/// Expired rows deleted per reap call.
pub const PRIVATE_OUTBOX_REAP_LIMIT: i32 = 5_000;

#[derive(Clone, Copy, Debug)]
pub struct PrivateOutboxEnqueue<'a> {
    pub id: Uuid,
    pub room_jid: &'a str,
    pub route: &'a MucOccupantRoute,
    pub require_moderator: bool,
    pub real_sender: &'a str,
    pub stanza: &'a str,
    pub source_node: &'a str,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClaimedPrivateDelivery {
    pub id: Uuid,
    pub room_jid: String,
    pub route: MucOccupantRoute,
    pub target_node_id: String,
    pub require_moderator: bool,
    pub real_sender: String,
    pub stanza: String,
    pub attempts: i32,
}

pub trait MucPrivateOutboxRepository: Send + Sync {
    /// Record a delivery to an exact route owned by another node that
    /// acknowledges outbox deliveries. `None` means the caller publishes
    /// fire-and-forget as before.
    fn enqueue_private_delivery(
        &self,
        delivery: PrivateOutboxEnqueue<'_>,
    ) -> impl Future<Output = Result<Option<String>>> + Send;

    /// Acknowledge at most [`PRIVATE_OUTBOX_ACK_BATCH`] rows addressed to `node`.
    fn ack_private_deliveries(
        &self,
        ids: &[Uuid],
        node: &str,
    ) -> impl Future<Output = Result<u64>> + Send;

    fn claim_private_deliveries(
        &self,
        limit: i32,
    ) -> impl Future<Output = Result<Vec<ClaimedPrivateDelivery>>> + Send;

    fn reap_private_deliveries(&self, limit: i32) -> impl Future<Output = Result<u64>> + Send;

    /// This node acknowledges outbox deliveries for the next 90 seconds.
    fn renew_private_receiver(&self, node: &str) -> impl Future<Output = Result<bool>> + Send;
}
