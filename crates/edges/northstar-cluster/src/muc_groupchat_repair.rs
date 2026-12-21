//! The node's groupchat repair worker (0250, design
//! `cluster-reliability.zh-TW.md` 4.1). Every two seconds it runs one
//! repair round over this node's groupchat cursors; every minute it also
//! reaps expired ledger rows.

use crate::muc_delivery_endpoints::ClusterMucDeliveryEndpoints;
use crate::{ClusterAdapters, ClusterMucDelivery};
use anyhow::Result;
use northstar_room_application::muc_service::groupchat_repair::{
    repair_round, GroupchatRepairSink,
};
use northstar_room_application::muc_service::MucGroupchatRepairRepository;
use northstar_room_core::occupancy::{GroupchatRepair, LocalMucOccupantIdentity};
use northstar_runtime::workers::WorkerHeartbeat;
use northstar_stream::local_routes::muc_table::with_local_muc_occupant_exact;
use northstar_telemetry::cluster_reliability_counters::{record, ReliabilityCounter};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub const GROUPCHAT_REPAIR_INTERVAL: Duration = Duration::from_secs(2);
/// Rounds between ledger reaps (about one minute).
const REAP_EVERY_ROUNDS: u32 = 30;
const REAP_LIMIT: i32 = 5_000;

pub struct ClusterGroupchatRepairContext<A: ClusterAdapters, R> {
    pub endpoints: ClusterMucDeliveryEndpoints,
    pub delivery: ClusterMucDelivery<A>,
    pub repository: R,
}

struct Sink<'a, A: ClusterAdapters> {
    endpoints: &'a ClusterMucDeliveryEndpoints,
    delivery: &'a ClusterMucDelivery<A>,
}

impl<A: ClusterAdapters> GroupchatRepairSink for Sink<'_, A> {
    fn is_live(&self, identity: LocalMucOccupantIdentity<'_>) -> bool {
        with_local_muc_occupant_exact(&self.endpoints.occupants, identity, |_| ()).is_some()
    }

    async fn deliver(&self, route: &GroupchatRepair, stanza: String, real_sender: &str) -> bool {
        let Some(occupant) =
            with_local_muc_occupant_exact(&self.endpoints.occupants, route.identity(), |current| {
                current.clone()
            })
        else {
            return false;
        };
        self.delivery
            .deliver_to_muc_occupant_from(&occupant, stanza, None, Some(real_sender))
            .await
    }
}

pub async fn run<A, R>(
    context: Arc<ClusterGroupchatRepairContext<A, R>>,
    cancel: CancellationToken,
    heartbeat: WorkerHeartbeat,
) -> Result<()>
where
    A: ClusterAdapters,
    R: MucGroupchatRepairRepository + 'static,
{
    let mut interval = tokio::time::interval(GROUPCHAT_REPAIR_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut rounds = 0u32;
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            _ = interval.tick() => {}
        }
        let sink = Sink::<A> {
            endpoints: &context.endpoints,
            delivery: &context.delivery,
        };
        let cursors = &context.endpoints.groupchat;
        let outcome = tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            outcome = repair_round(cursors, &context.repository, &sink) => outcome,
        };
        let (duplicates, gaps_skipped) = cursors.take_counts();
        record(ReliabilityCounter::GroupchatDuplicatesDropped, duplicates);
        record(ReliabilityCounter::GroupchatGapsSkipped, gaps_skipped);
        match outcome {
            Ok(round) => {
                record(ReliabilityCounter::GroupchatRepaired, round.repaired);
                record(
                    ReliabilityCounter::GroupchatUnrecoverable,
                    round.unrecoverable,
                );
                if round.repaired + round.unrecoverable + round.failed > 0 {
                    tracing::info!(
                        repaired = round.repaired,
                        unrecoverable = round.unrecoverable,
                        failed = round.failed,
                        "MUC groupchat repair refilled lost cross-node sequences"
                    );
                }
                heartbeat.ok();
            }
            Err(error) => {
                tracing::warn!(?error, "MUC groupchat repair round failed");
                heartbeat.error(&error);
            }
        }
        rounds = rounds.wrapping_add(1);
        if rounds.is_multiple_of(REAP_EVERY_ROUNDS) {
            if let Err(error) = context.repository.reap_groupchat_ledger(REAP_LIMIT).await {
                tracing::warn!(?error, "MUC groupchat ledger reap failed");
            }
        }
    }
}
