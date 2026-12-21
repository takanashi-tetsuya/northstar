//! The MUC private delivery outbox on this node (migration 0252, design
//! `cluster-reliability.zh-TW.md` 4.3): the per-connection record of outbox
//! deliveries already handed to a route, the acknowledgements waiting for
//! the database, and the worker that retries unacknowledged rows.

use crate::ClusterManager;
use anyhow::Result;
use northstar_room_application::muc_service::private_outbox::{
    MucPrivateOutboxRepository, PRIVATE_OUTBOX_ACK_BATCH, PRIVATE_OUTBOX_CLAIM_LIMIT,
    PRIVATE_OUTBOX_REAP_LIMIT,
};
use northstar_runtime::workers::WorkerHeartbeat;
use northstar_telemetry::cluster_reliability_counters::{record, ReliabilityCounter};
use std::collections::{HashMap, VecDeque};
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

/// What the listener decided for one outbox delivery.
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

pub struct ClusterPrivateOutboxContext<R> {
    pub cluster: ClusterManager,
    pub state: Arc<PrivateOutboxState>,
    pub repository: R,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PrivateOutboxRound {
    pub acknowledged: u64,
    pub resent: usize,
    pub reaped: u64,
}

/// Flush acknowledgements, then publish due rows again to their target node.
pub async fn outbox_round<R: MucPrivateOutboxRepository>(
    context: &ClusterPrivateOutboxContext<R>,
) -> Result<PrivateOutboxRound> {
    let mut round = PrivateOutboxRound::default();
    let node = context.cluster.muc_cluster_node_id();
    let acks = context.state.take_acks();
    for (index, batch) in acks.chunks(PRIVATE_OUTBOX_ACK_BATCH).enumerate() {
        match context.repository.ack_private_deliveries(batch, node).await {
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
    for row in context
        .repository
        .claim_private_deliveries(PRIVATE_OUTBOX_CLAIM_LIMIT)
        .await?
    {
        if context
            .cluster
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
            .is_ok()
        {
            round.resent += 1;
        }
    }
    Ok(round)
}

async fn maintain<R: MucPrivateOutboxRepository>(
    context: &ClusterPrivateOutboxContext<R>,
) -> Result<u64> {
    context
        .repository
        .renew_private_receiver(context.cluster.muc_cluster_node_id())
        .await?;
    context.state.prune();
    context
        .repository
        .reap_private_deliveries(PRIVATE_OUTBOX_REAP_LIMIT)
        .await
}

pub async fn run<R>(
    context: Arc<ClusterPrivateOutboxContext<R>>,
    cancel: CancellationToken,
    heartbeat: WorkerHeartbeat,
) -> Result<()>
where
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
            outcome = outbox_round(&context) => outcome,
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
