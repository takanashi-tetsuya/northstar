use super::*;
use std::sync::mpsc::{channel, Receiver};

fn synchronized(snapshot: i64) -> (RosterSyncGate, AtomicBool, Receiver<RosterSyncPermit>) {
    let gate = RosterSyncGate::default();
    let requested = AtomicBool::new(false);
    let annotations = AtomicBool::new(false);
    let sync = gate.begin(&requested, &annotations, false).unwrap();
    let (scheduled, repair) = channel();
    gate.set_repair_scheduler(sync, move |permit| scheduled.send(permit).unwrap());
    assert_eq!(gate.start_flush(sync, snapshot), RosterFlushBatch::Complete);
    (gate, requested, repair)
}

fn proof(after: i64, through: i64) -> Vec<(i64, String)> {
    (after + 1..=through)
        .map(|version| (version, format!("v{version}")))
        .collect()
}

#[test]
fn a_gate_without_a_completed_sync_cannot_reconcile() {
    let gate = RosterSyncGate::default();
    assert_eq!(gate.reconcile(5), RosterReconcile::Unavailable);
    let requested = AtomicBool::new(false);
    let annotations = AtomicBool::new(false);
    let _sync = gate.begin(&requested, &annotations, false).unwrap();
    assert_eq!(gate.reconcile(5), RosterReconcile::Unavailable);
}

#[test]
fn a_lost_push_is_repaired_from_the_journal_after_one_more_round() {
    let (gate, requested, repair) = synchronized(10);
    assert_eq!(gate.reconcile(10), RosterReconcile::Current);
    // Version 11 was committed but its push never arrived.
    assert_eq!(gate.reconcile(11), RosterReconcile::Noticed);
    assert!(repair.try_recv().is_err(), "the first round only notices");
    assert_eq!(gate.reconcile(11), RosterReconcile::Repairing);
    let permit = repair.try_recv().unwrap();
    let gap = RosterGap {
        after: RosterVersion(10),
        through: RosterVersion(11),
    };
    assert_eq!(gate.next_flush_batch(permit), RosterFlushBatch::Repair(gap));
    let batch = gate.repair_batch(permit, gap, Some(proof(10, 11))).unwrap();
    assert_eq!(batch, vec![(11, "v11".to_owned())]);
    assert!(gate.accept_flushed(permit, 11));
    assert_eq!(gate.next_flush_batch(permit), RosterFlushBatch::Complete);
    // The late live push is covered, not delivered a second time.
    let annotations = AtomicBool::new(false);
    assert_eq!(
        gate.route(&requested, &annotations, 11, "late".into(), None, |_| {
            unreachable!()
        }),
        RosterPushDisposition::Covered
    );
    assert_eq!(gate.reconcile(11), RosterReconcile::Current);
    assert!(repair.try_recv().is_err());
}

#[test]
fn a_push_that_arrives_between_rounds_cancels_the_repair() {
    let (gate, requested, repair) = synchronized(10);
    let annotations = AtomicBool::new(false);
    assert_eq!(gate.reconcile(11), RosterReconcile::Noticed);
    assert_eq!(
        gate.route(&requested, &annotations, 11, "v11".into(), None, |_| true),
        RosterPushDisposition::Delivered
    );
    assert_eq!(gate.reconcile(11), RosterReconcile::Current);
    // A head that moves on while the cursor advanced is noticed afresh.
    assert_eq!(gate.reconcile(12), RosterReconcile::Noticed);
    assert!(repair.try_recv().is_err());
}

#[test]
fn a_long_lag_is_repaired_in_bounded_batches() {
    let (gate, _requested, repair) = synchronized(0);
    let head = MAX_BUFFERED_ROSTER_CHANGES as i64 + 3;
    assert_eq!(gate.reconcile(head), RosterReconcile::Noticed);
    assert_eq!(gate.reconcile(head), RosterReconcile::Repairing);
    let permit = repair.try_recv().unwrap();
    let mut after = 0;
    let mut batches = 0;
    while let RosterFlushBatch::Repair(gap) = gate.next_flush_batch(permit) {
        assert_eq!(gap.after, RosterVersion(after));
        assert!(gap.bounded_count().is_some());
        let batch = gate
            .repair_batch(permit, gap, Some(proof(after, gap.through.0)))
            .unwrap();
        for (version, _) in batch {
            assert!(gate.accept_flushed(permit, version));
        }
        after = gap.through.0;
        batches += 1;
    }
    assert_eq!((after, batches), (head, 2));
    assert_eq!(gate.reconcile(head), RosterReconcile::Current);
}

#[test]
fn a_flush_in_progress_is_left_alone() {
    let (gate, requested, repair) = synchronized(10);
    let annotations = AtomicBool::new(false);
    // A live gap starts its own repair flush.
    assert_eq!(
        gate.route(&requested, &annotations, 13, "v13".into(), None, |_| {
            unreachable!()
        }),
        RosterPushDisposition::Buffered
    );
    let _permit = repair.try_recv().unwrap();
    assert_eq!(gate.reconcile(13), RosterReconcile::Unavailable);
    assert_eq!(gate.reconcile(13), RosterReconcile::Unavailable);
    assert!(repair.try_recv().is_err());
}
