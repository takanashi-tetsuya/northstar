//! Fence transport delivery and support session stream management.

use super::*;
use crate::protocol::SessionHost;

impl<H: SessionHost> ProtocolSession<H> {
    pub async fn fence_c2s_socket_write(
        &self,
        delivery: crate::outbound::DurableDelivery,
    ) -> Result<crate::outbound::DurableDelivery> {
        self.host
            .replay_service()
            .fence_socket_write(delivery)
            .await
    }

    pub async fn fence_mix_socket_write(
        &self,
        delivery: crate::outbound::MixDelivery,
    ) -> Result<crate::outbound::MixDelivery> {
        self.host
            .mix_service()
            .fence_mix_socket_write(delivery)
            .await
    }

    pub async fn acknowledge_c2s_socket_write(
        &self,
        request: &northstar_delivery_core::native_write::AckRequest,
    ) -> Result<()> {
        let crate::outbound::TransportOwnershipSource::C2s(delivery) = request.source() else {
            anyhow::bail!("native C2S acknowledgement source mismatch");
        };
        self.host
            .replay_service()
            .acknowledge_socket_write_observed(delivery, Some(request))
            .await
    }

    pub async fn acknowledge_mix_socket_write(
        &self,
        request: &northstar_delivery_core::native_write::AckRequest,
    ) -> Result<bool> {
        self.host
            .mix_service()
            .acknowledge_mix_socket_write(request)
            .await
    }

    pub fn route_connection_id(&self) -> uuid::Uuid {
        self.connection_id
    }

    pub async fn record_outbound(&mut self, stanza: &str) -> Result<()> {
        self.record_outbound_with_source(stanza, None).await
    }

    pub fn record_replayed(&self) {
        self.host.outbound_stanza_telemetry().recorded();
    }

    pub(super) fn sm_snapshot_view(&self) -> sm_owner::SmSnapshotView<'_> {
        sm_owner::SmSnapshotView {
            available: &self.available,
            carbons: &self.carbons,
            priority: &self.priority,
            blocklist_requested: &self.blocklist_requested,
            roster_requested: &self.roster_requested,
            roster_version: received_roster_version(&self.roster_sync, &self.outbound),
            privacy_active: &self.privacy_active,
            privacy_requested: &self.privacy_requested,
            peer_ip: &self.peer_ip,
            user_agent_id: &self.user_agent_id,
            joined_rooms: &self.joined_rooms,
            directed_presence: &self.directed_presence,
            last_presence: &self.last_presence,
        }
    }

    pub(super) fn sm_transport_turn(
        &mut self,
    ) -> sm_owner::SmTransportTurn<'_, impl sm_owner::SmOwnerPort + '_> {
        // Constructing the borrowed view performs no cloning, and snapshot and
        // accounting sampling remains at its original call sites. Only the
        // received roster version is read here: an earlier reading is a lower
        // one, which is always safe.
        sm_owner::SmTransportTurn {
            sm: &mut self.sm,
            view: sm_owner::SmSnapshotView {
                available: &self.available,
                carbons: &self.carbons,
                priority: &self.priority,
                blocklist_requested: &self.blocklist_requested,
                roster_requested: &self.roster_requested,
                roster_version: received_roster_version(&self.roster_sync, &self.outbound),
                privacy_active: &self.privacy_active,
                privacy_requested: &self.privacy_requested,
                peer_ip: &self.peer_ip,
                user_agent_id: &self.user_agent_id,
                joined_rooms: &self.joined_rooms,
                directed_presence: &self.directed_presence,
                last_presence: &self.last_presence,
            },
            policy: &self.sm_runtime_policy,
            connection_id: self.connection_id,
            port: sm_owner::RealSmPort {
                service: self.host.sm_service(),
                governor: self.host.sm_memory_governor(),
                telemetry: self.host.outbound_stanza_telemetry(),
            },
        }
    }

    pub(crate) fn sm_snapshot(&self) -> northstar_session_application::sm::SmSessionSnapshot {
        self.sm_snapshot_with_unacked(self.sm.unacked.iter().cloned().collect())
    }

    /// Metadata for the exact SM selector transaction; it does not replace the durable queue.
    pub fn sm_privacy_selection_snapshot(
        &self,
    ) -> northstar_session_application::sm::SmSessionSnapshot {
        self.sm_snapshot_with_unacked(Vec::new())
    }

    pub(super) fn sm_snapshot_with_unacked(
        &self,
        unacked: Vec<crate::outbound::SmUnackedStanza>,
    ) -> northstar_session_application::sm::SmSessionSnapshot {
        self.sm_snapshot_view().snapshot(&self.sm, unacked)
    }

    /// Transfer the large replay FIFO into cleanup ownership. Finalization
    /// must not clone a full per-stream snapshot while the live actor still
    /// owns the same bytes; all remaining metadata is independently bounded.
    pub(super) fn take_sm_snapshot(
        &mut self,
    ) -> northstar_session_application::sm::SmSessionSnapshot {
        let unacked = std::mem::take(&mut self.sm.unacked).into();
        self.sm_snapshot_with_unacked(unacked)
    }

    /// Resident charge of the live SM state without cloning its replay FIFO.
    /// This mirrors `SmSessionSnapshot::resident_bytes` and is used to reserve
    /// both retained growth and short-lived snapshot clones before allocation.
    pub(crate) fn sm_resident_bytes(&self) -> Option<usize> {
        self.sm_snapshot_view().resident_bytes(&self.sm)
    }

    pub(crate) fn apply_sm_ownership_resolution(
        &mut self,
        resolution: &northstar_session_application::sm::SmQueueOwnershipResolution,
    ) {
        apply_sm_ownership_resolution_to_unacked(&mut self.sm.unacked, resolution);
    }
}

/// The roster version this stream has certainly taken over. The gate moves
/// its cursor after it queued a push, so with an empty outbound queue every
/// push up to the cursor is part of the stream. Otherwise the last recorded
/// version stays the lower bound: a resumed stream then sees some roster
/// pushes again but never misses one.
fn received_roster_version(
    gate: &northstar_roster_core::RosterSyncGate,
    outbound: &crate::outbound::OutboundSender,
) -> Option<i64> {
    let cursor = gate.cursor()?;
    outbound.is_drained().then_some(cursor)
}

pub(crate) fn apply_sm_ownership_resolution_to_unacked(
    stanzas: &mut VecDeque<crate::outbound::SmUnackedStanza>,
    resolution: &northstar_session_application::sm::SmQueueOwnershipResolution,
) {
    for stanza in stanzas {
        stanza.source = resolution.resolve_source(stanza.source);
    }
}

pub(crate) fn durable_delivery_managed_by_sm(
    sm_enabled: bool,
    stanza: &str,
    has_durable_delivery: bool,
) -> bool {
    sm_enabled && has_durable_delivery && is_counted_stanza(stanza)
}

#[cfg(test)]
mod tests {
    use super::received_roster_version;
    use crate::outbound::OutboundSender;
    use northstar_roster_core::{RosterFlushBatch, RosterSyncGate};
    use std::sync::atomic::AtomicBool;

    #[test]
    fn only_a_taken_roster_push_counts_as_received() {
        let (inner, mut transport) = tokio::sync::mpsc::channel(4);
        let outbound = OutboundSender::new(inner);
        let gate = RosterSyncGate::default();
        let (requested, annotations) = (AtomicBool::new(false), AtomicBool::new(false));
        assert_eq!(received_roster_version(&gate, &outbound), None);

        let sync = gate.begin(&requested, &annotations, false).unwrap();
        assert_eq!(received_roster_version(&gate, &outbound), None);
        assert_eq!(gate.start_flush(sync, 7), RosterFlushBatch::Complete);
        assert_eq!(received_roster_version(&gate, &outbound), Some(7));

        gate.route(&requested, &annotations, 8, "<iq/>".into(), None, |push| {
            outbound.try_send(push).is_ok()
        });
        assert_eq!(received_roster_version(&gate, &outbound), None);
        transport.try_recv().unwrap();
        assert_eq!(received_roster_version(&gate, &outbound), Some(8));
    }
}
