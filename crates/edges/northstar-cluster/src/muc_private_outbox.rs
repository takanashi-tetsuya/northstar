//! The MUC private delivery outbox on this node (migration 0252, design
//! `cluster-reliability.zh-TW.md` 4.3): the per-connection record of outbox
//! deliveries already handed to a route, the acknowledgements waiting for
//! the database, and the worker that retries unacknowledged rows.

use crate::{
    muc_delivery_endpoints::ClusterMucDeliveryEndpoints, ClusterAdapters, ClusterManager,
    ClusterMucDelivery,
};
use anyhow::Result;
use northstar_room_application::muc_service::private_outbox::{
    ClaimedPrivateDelivery, MucPrivateOutboxRepository, PRIVATE_OUTBOX_ACK_BATCH,
    PRIVATE_OUTBOX_CLAIM_LIMIT, PRIVATE_OUTBOX_REAP_LIMIT,
};
use northstar_runtime::workers::WorkerHeartbeat;
use northstar_telemetry::cluster_reliability_counters::{record, ReliabilityCounter};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub const PRIVATE_OUTBOX_INTERVAL: Duration = Duration::from_secs(1);
/// Outbox ids remembered per connection, and for how long.
pub const PRIVATE_SEEN_PER_CONNECTION: usize = 256;
pub const PRIVATE_SEEN_TTL: Duration = Duration::from_secs(120);
/// Acknowledgements waiting for the worker; more are dropped and the row is
/// sent again, which the seen record turns into another acknowledgement.
pub const PRIVATE_PENDING_ACKS: usize = 4_096;
/// Rounds between receiver renewals and reaps (about 30 seconds).
const MAINTENANCE_EVERY_ROUNDS: u32 = 30;

/// What the node of the route decided for one outbox delivery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrivateDeliveryOutcome {
    /// Handed to the route's queue; acknowledge.
    Delivered,
    /// The route is gone or the role no longer allows it; acknowledge so it
    /// is not retried (design D12).
    Dropped,
    /// The route exists but its queue refused; leave it for a retry.
    Retry,
}

#[derive(Default)]
pub struct PrivateOutboxState {
    seen: Mutex<HashMap<Uuid, VecDeque<(Uuid, Instant)>>>,
    acks: Mutex<Vec<Uuid>>,
}

impl PrivateOutboxState {
    /// Whether this connection already received `outbox_id`.
    pub fn already_delivered(&self, connection: Uuid, outbox_id: Uuid) -> bool {
        let now = Instant::now();
        let mut seen = self
            .seen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        seen.get_mut(&connection).is_some_and(|ids| {
            ids.retain(|(_, at)| now.duration_since(*at) < PRIVATE_SEEN_TTL);
            ids.iter().any(|(id, _)| *id == outbox_id)
        })
    }

    pub fn remember_delivered(&self, connection: Uuid, outbox_id: Uuid) {
        let now = Instant::now();
        let mut seen = self
            .seen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let ids = seen.entry(connection).or_default();
        ids.retain(|(_, at)| now.duration_since(*at) < PRIVATE_SEEN_TTL);
        if ids.len() >= PRIVATE_SEEN_PER_CONNECTION {
            ids.pop_front();
        }
        ids.push_back((outbox_id, now));
    }

    pub fn acknowledge(&self, outbox_id: Uuid) {
        let mut acks = self
            .acks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if acks.len() < PRIVATE_PENDING_ACKS {
            acks.push(outbox_id);
        }
    }

    /// Acknowledge a delivery unless it is to be tried again.
    pub fn settle(&self, outbox_id: Uuid, outcome: PrivateDeliveryOutcome) {
        if outcome != PrivateDeliveryOutcome::Retry {
            self.acknowledge(outbox_id);
        }
    }

    fn take_acks(&self) -> Vec<Uuid> {
        std::mem::take(
            &mut *self
                .acks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }

    /// Forget connections whose record expired.
    fn prune(&self) {
        let now = Instant::now();
        let mut seen = self
            .seen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        seen.retain(|_, ids| {
            ids.retain(|(_, at)| now.duration_since(*at) < PRIVATE_SEEN_TTL);
            !ids.is_empty()
        });
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn pending_acks(&self) -> Vec<Uuid> {
        self.acks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

pub struct ClusterPrivateOutboxContext<A: ClusterAdapters, R> {
    pub cluster: ClusterManager,
    pub endpoints: ClusterMucDeliveryEndpoints,
    pub delivery: ClusterMucDelivery<A>,
    pub repository: R,
}

/// The two ways to a route. Every node claims due rows, so the node that owns
/// the route claims its own ones too, and it accepts no envelope of its own.
trait PrivateResend {
    fn node(&self) -> &str;
    fn publish(&self, row: &ClaimedPrivateDelivery) -> impl Future<Output = Result<()>> + Send;
    fn deliver_here(
        &self,
        row: &ClaimedPrivateDelivery,
    ) -> impl Future<Output = PrivateDeliveryOutcome> + Send;
}

impl<A: ClusterAdapters, R: Send + Sync> PrivateResend for ClusterPrivateOutboxContext<A, R> {
    fn node(&self) -> &str {
        self.cluster.muc_cluster_node_id()
    }

    async fn publish(&self, row: &ClaimedPrivateDelivery) -> Result<()> {
        self.cluster
            .send_muc_private_to_node(
                &row.target_node_id,
                &row.room_jid,
                &row.route,
                &row.stanza,
                &row.real_sender,
                row.require_moderator,
                row.id,
            )
            .await
    }

    async fn deliver_here(&self, row: &ClaimedPrivateDelivery) -> PrivateDeliveryOutcome {
        crate::listener::deliver_private_row::<A>(&self.endpoints, &self.delivery, row).await
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PrivateOutboxRound {
    pub acknowledged: u64,
    pub resent: usize,
    pub reaped: u64,
}

/// Flush acknowledgements, then send due rows again to the node of their route.
async fn outbox_round<R: MucPrivateOutboxRepository, S: PrivateResend>(
    repository: &R,
    state: &PrivateOutboxState,
    resend: &S,
) -> Result<PrivateOutboxRound> {
    let mut round = PrivateOutboxRound::default();
    let node = resend.node();
    let acks = state.take_acks();
    for (index, batch) in acks.chunks(PRIVATE_OUTBOX_ACK_BATCH).enumerate() {
        match repository.ack_private_deliveries(batch, node).await {
            Ok(removed) => round.acknowledged += removed,
            Err(error) => {
                // Unflushed acknowledgements only cost a duplicate send that
                // the target's seen record acknowledges again.
                tracing::warn!(
                    ?error,
                    skipped = acks.len() - index * PRIVATE_OUTBOX_ACK_BATCH,
                    "private outbox acknowledgement failed"
                );
                break;
            }
        }
    }
    for row in repository
        .claim_private_deliveries(PRIVATE_OUTBOX_CLAIM_LIMIT)
        .await?
    {
        if row.target_node_id == node {
            let outcome = resend.deliver_here(&row).await;
            state.settle(row.id, outcome);
            round.resent += usize::from(outcome == PrivateDeliveryOutcome::Delivered);
        } else if resend.publish(&row).await.is_ok() {
            round.resent += 1;
        }
    }
    Ok(round)
}

async fn maintain<A: ClusterAdapters, R: MucPrivateOutboxRepository>(
    context: &ClusterPrivateOutboxContext<A, R>,
) -> Result<u64> {
    context
        .repository
        .renew_private_receiver(context.cluster.muc_cluster_node_id())
        .await?;
    context.endpoints.private_outbox.prune();
    context
        .repository
        .reap_private_deliveries(PRIVATE_OUTBOX_REAP_LIMIT)
        .await
}

pub async fn run<A, R>(
    context: Arc<ClusterPrivateOutboxContext<A, R>>,
    cancel: CancellationToken,
    heartbeat: WorkerHeartbeat,
) -> Result<()>
where
    A: ClusterAdapters,
    R: MucPrivateOutboxRepository + 'static,
{
    let mut interval = tokio::time::interval(PRIVATE_OUTBOX_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut rounds = 0u32;
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            _ = interval.tick() => {}
        }
        if rounds.is_multiple_of(MAINTENANCE_EVERY_ROUNDS) {
            match maintain(&context).await {
                Ok(reaped) => record(ReliabilityCounter::PrivateExpired, reaped),
                Err(error) => tracing::warn!(?error, "private outbox maintenance failed"),
            }
        }
        rounds = rounds.wrapping_add(1);
        let outcome = tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            outcome = outbox_round(&context.repository, &context.endpoints.private_outbox, &*context) => outcome,
        };
        match outcome {
            Ok(round) => {
                record(ReliabilityCounter::PrivateResent, round.resent as u64);
                heartbeat.ok();
            }
            Err(error) => {
                tracing::warn!(?error, "private outbox round failed");
                heartbeat.error(&error);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use northstar_room_application::muc_service::private_outbox::PrivateOutboxEnqueue;
    use northstar_room_core::occupancy::MucOccupantRoute;

    fn row(id: u128, node: &str) -> ClaimedPrivateDelivery {
        ClaimedPrivateDelivery {
            id: Uuid::from_u128(id),
            room_jid: "room@conference.example.test".to_owned(),
            route: MucOccupantRoute {
                nick: "bob".to_owned(),
                full_jid: "bob@example.test/desk".to_owned(),
                connection_id: Uuid::from_u128(1),
                cluster_epoch: Uuid::from_u128(2),
            },
            target_node_id: node.to_owned(),
            require_moderator: false,
            real_sender: "alice@example.test/desk".to_owned(),
            stanza: "<message/>".to_owned(),
            attempts: 1,
        }
    }

    #[derive(Default)]
    struct Rows {
        due: Mutex<Vec<ClaimedPrivateDelivery>>,
        acknowledged: Mutex<Vec<(Uuid, String)>>,
    }

    impl MucPrivateOutboxRepository for Rows {
        async fn enqueue_private_delivery(
            &self,
            _: PrivateOutboxEnqueue<'_>,
        ) -> Result<Option<String>> {
            Ok(None)
        }
        async fn ack_private_deliveries(&self, ids: &[Uuid], node: &str) -> Result<u64> {
            let mut acknowledged = self.acknowledged.lock().unwrap();
            acknowledged.extend(ids.iter().map(|id| (*id, node.to_owned())));
            Ok(ids.len() as u64)
        }
        async fn claim_private_deliveries(&self, _: i32) -> Result<Vec<ClaimedPrivateDelivery>> {
            Ok(std::mem::take(&mut *self.due.lock().unwrap()))
        }
        async fn reap_private_deliveries(&self, _: i32) -> Result<u64> {
            Ok(0)
        }
        async fn renew_private_receiver(&self, _: &str) -> Result<bool> {
            Ok(true)
        }
    }

    struct NodeA {
        outcome: PrivateDeliveryOutcome,
        published: Mutex<Vec<Uuid>>,
        delivered: Mutex<Vec<Uuid>>,
    }

    impl PrivateResend for NodeA {
        fn node(&self) -> &str {
            "node-a"
        }
        async fn publish(&self, row: &ClaimedPrivateDelivery) -> Result<()> {
            self.published.lock().unwrap().push(row.id);
            Ok(())
        }
        async fn deliver_here(&self, row: &ClaimedPrivateDelivery) -> PrivateDeliveryOutcome {
            self.delivered.lock().unwrap().push(row.id);
            self.outcome
        }
    }

    /// Whichever node claims a due row, the attempt must reach the route: the
    /// node of the route cannot send itself an envelope, so it delivers.
    #[tokio::test]
    async fn the_node_of_the_route_delivers_a_row_it_claims_itself() {
        let (own, other) = (Uuid::from_u128(10), Uuid::from_u128(11));
        for (outcome, resent, settled) in [
            (PrivateDeliveryOutcome::Delivered, 2, true),
            (PrivateDeliveryOutcome::Dropped, 1, true),
            (PrivateDeliveryOutcome::Retry, 1, false),
        ] {
            let rows = Rows::default();
            *rows.due.lock().unwrap() = vec![row(10, "node-a"), row(11, "node-b")];
            let state = PrivateOutboxState::default();
            let node = NodeA {
                outcome,
                published: Mutex::default(),
                delivered: Mutex::default(),
            };
            let round = outbox_round(&rows, &state, &node).await.unwrap();
            assert_eq!(*node.delivered.lock().unwrap(), [own]);
            assert_eq!(*node.published.lock().unwrap(), [other]);
            assert_eq!(round.resent, resent, "{outcome:?}");
            // The database learns of it with the next round, and only from
            // the node of the route.
            outbox_round(&rows, &state, &node).await.unwrap();
            let expected = settled.then(|| (own, "node-a".to_owned()));
            assert_eq!(
                *rows.acknowledged.lock().unwrap(),
                expected.into_iter().collect::<Vec<_>>(),
                "{outcome:?}"
            );
        }
    }

    #[test]
    fn a_connection_remembers_a_bounded_number_of_deliveries() {
        let state = PrivateOutboxState::default();
        let connection = Uuid::from_u128(1);
        let ids: Vec<Uuid> = (0..=PRIVATE_SEEN_PER_CONNECTION as u128)
            .map(|n| Uuid::from_u128(100 + n))
            .collect();
        for id in &ids {
            assert!(!state.already_delivered(connection, *id));
            state.remember_delivered(connection, *id);
        }
        assert!(
            !state.already_delivered(connection, ids[0]),
            "the oldest was dropped"
        );
        assert!(state.already_delivered(connection, *ids.last().unwrap()));
        assert!(
            !state.already_delivered(Uuid::from_u128(2), ids[1]),
            "per connection"
        );
        state.prune();
        assert!(state.already_delivered(connection, ids[1]));
    }

    #[test]
    fn pending_acknowledgements_are_bounded_and_taken_once() {
        let state = PrivateOutboxState::default();
        for n in 0..=PRIVATE_PENDING_ACKS as u128 {
            state.acknowledge(Uuid::from_u128(n));
        }
        assert_eq!(state.take_acks().len(), PRIVATE_PENDING_ACKS);
        assert!(state.take_acks().is_empty());
    }
}
