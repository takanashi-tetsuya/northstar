use super::super::session_sm::received_roster_version;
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
