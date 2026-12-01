//! Busy upload capacity deletes nothing and returns the lease, on the
//! client path and in the recovery worker alike (C9-18).

use super::*;

#[tokio::test]
async fn the_client_path_returns_its_lease_when_upload_capacity_is_busy() {
    let job = job();
    let (context, recording, metrics) = leased_fixture(
        Failure::None,
        true,
        Claim::Claimed,
        true,
        Final::CapacityBusy,
    );
    assert_eq!(
        account_deletion::finalize(&context, job.user_id)
            .await
            .unwrap(),
        FinalizeAccountDeletion::CapacityBusy
    );
    // No fanout and no disconnect: nothing was deleted.
    assert_eq!(
        *recording.calls.lock().unwrap(),
        [
            Call::ClaimOne(job.user_id, 900),
            Call::Renew(job.claim_token(), 900),
            Call::Revoke(job.user_id),
            Call::Delete(job.user_id),
            Call::release(&job),
        ]
    );
    assert_eq!(
        metrics
            .account_deletion_recovery_lease_losses_total
            .load(Ordering::Relaxed),
        0
    );
}

#[tokio::test(start_paused = true)]
async fn the_recovery_worker_counts_busy_capacity_as_a_failed_turn_and_releases() {
    let (context, recording, metrics) = leased_fixture(
        Failure::None,
        true,
        Claim::Claimed,
        true,
        Final::CapacityBusy,
    );
    run_one_recovery_turn(context, &recording).await;
    let job = job();
    assert_eq!(
        *recording.calls.lock().unwrap(),
        [
            Call::Claim(16, 900),
            Call::Renew(job.claim_token(), 900),
            Call::Revoke(job.user_id),
            Call::Delete(job.user_id),
            Call::release(&job),
        ]
    );
    for (counter, expected) in [
        (&metrics.account_deletion_recovery_success_total, 0),
        (&metrics.account_deletion_recovery_failures_total, 1),
        (&metrics.account_deletion_recovery_lease_losses_total, 0),
    ] {
        assert_eq!(counter.load(Ordering::Relaxed), expected);
    }
}
