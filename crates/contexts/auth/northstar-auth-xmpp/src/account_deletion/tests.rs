use crate::account_deletion::{self, AccountDeletionRecoveryContext, AccountDeletionRecoveryPorts};
use anyhow::Result;
use northstar_auth_application::account::{
    AccountPolicy, AccountRepository, AccountService, DeleteQuiesced, DeletionClaim,
    DeletionQuiesceOutcome, DeletionQuiesceRequest, DeletionRecoveryJob, HttpRegistrationOutcome,
    HttpRegistrationRequest, PasswordChangeOutcome, PasswordChangeRequest,
    RegistrationGuardOutcome, RegistrationGuardRequest, RegistrationOutcome, RegistrationRequest,
    RemovedAccount,
};
use northstar_auth_application::account_teardown::FinalizeAccountDeletion;
use northstar_roster_core::{
    DeletedAccountContact, DeletedAccountFanout, DeletedAccountFanoutPorts, LocalRosterContact,
    PresenceAccount, RosterChange, SubscriptionCancellation,
};
use northstar_runtime::workers::{WorkerCriticality, WorkerMode, WorkerRegistry};
use northstar_security::password_work::PasswordWorkReservation;
use northstar_telemetry::metrics::Metrics;
use std::sync::{atomic::Ordering, Arc, Mutex};
use std::time::Duration;
use tokio::sync::{oneshot, Notify};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

mod capacity_busy;

#[derive(Debug, PartialEq, Eq)]
enum Call {
    Claim(i64, i64),
    ClaimOne(Uuid, i64),
    Renew(Uuid, i64),
    Revoke(Uuid),
    Delete(Uuid),
    /// A cancellation to the exact `(contact, generation)` incarnation.
    Cancellation(Uuid, i64, &'static str),
    /// A roster push to the exact incarnation, at the change's version.
    Push(Uuid, i64, i64),
    Disconnect(Uuid, String),
    Release {
        user_id: Uuid,
        username: String,
        token: Uuid,
        attempts: i32,
        error_code: String,
    },
}

impl Call {
    fn release(job: &DeletionRecoveryJob) -> Self {
        Self::Release {
            user_id: job.user_id,
            username: job.username.clone(),
            token: job.claim_token(),
            attempts: job.attempts(),
            error_code: "finalization-failed".into(),
        }
    }
}

#[derive(Clone, Copy)]
enum Failure {
    None,
    Revoke,
    Delete,
}

/// What the client path's claim of its own request observes.
#[derive(Clone, Copy)]
enum Claim {
    Claimed,
    Held,
    Missing,
}

/// What the final deletion transaction observes when it does not fail.
#[derive(Clone, Copy)]
enum Final {
    Deleted,
    Missing,
    LeaseLost,
    CapacityBusy,
}

struct Recording {
    calls: Mutex<Vec<Call>>,
    jobs: Mutex<Option<Vec<DeletionRecoveryJob>>>,
    failure: Failure,
    release_matches: bool,
    claim: Claim,
    renew_matches: bool,
    deletion: Final,
    finished: Notify,
}

struct Repository(Arc<Recording>);

impl AccountRepository for Repository {
    async fn register_http(
        &self,
        _: HttpRegistrationRequest<'_>,
        _: AccountPolicy,
    ) -> Result<HttpRegistrationOutcome> {
        panic!("unexpected HTTP registration")
    }

    async fn verify_registration_guard(
        &self,
        _: RegistrationGuardRequest<'_>,
    ) -> Result<RegistrationGuardOutcome> {
        panic!("unexpected registration guard")
    }

    async fn register(
        &self,
        _: RegistrationRequest<'_>,
        _: AccountPolicy,
        _: PasswordWorkReservation,
    ) -> Result<RegistrationOutcome> {
        panic!("unexpected registration")
    }

    async fn change_password(
        &self,
        _: PasswordChangeRequest<'_>,
        _: AccountPolicy,
    ) -> Result<PasswordChangeOutcome> {
        panic!("unexpected password change")
    }

    async fn quiesce_for_deletion(
        &self,
        _: DeletionQuiesceRequest<'_>,
    ) -> Result<DeletionQuiesceOutcome> {
        panic!("recovery must finish an already quiesced account")
    }

    async fn delete_quiesced(&self, job: &DeletionRecoveryJob) -> Result<DeleteQuiesced> {
        assert_eq!(job.claim_token(), self::job().claim_token());
        self.0.calls.lock().unwrap().push(Call::Delete(job.user_id));
        if matches!(self.0.failure, Failure::Delete) {
            anyhow::bail!("fixture deletion failed");
        }
        Ok(match self.0.deletion {
            Final::Deleted => DeleteQuiesced::Deleted(RemovedAccount { fanout: fanout() }),
            Final::Missing => DeleteQuiesced::Missing,
            Final::LeaseLost => {
                self.0.finished.notify_one();
                DeleteQuiesced::LeaseLost
            }
            Final::CapacityBusy => DeleteQuiesced::CapacityBusy,
        })
    }

    async fn claim_deletion(&self, user_id: Uuid, lease_seconds: i64) -> Result<DeletionClaim> {
        self.0
            .calls
            .lock()
            .unwrap()
            .push(Call::ClaimOne(user_id, lease_seconds));
        Ok(match self.0.claim {
            Claim::Claimed => DeletionClaim::Claimed(job()),
            Claim::Held => DeletionClaim::Held,
            Claim::Missing => DeletionClaim::Missing,
        })
    }

    async fn renew_deletion_lease(
        &self,
        job: &DeletionRecoveryJob,
        lease_seconds: i64,
    ) -> Result<bool> {
        self.0
            .calls
            .lock()
            .unwrap()
            .push(Call::Renew(job.claim_token(), lease_seconds));
        if !self.0.renew_matches {
            self.0.finished.notify_one();
        }
        Ok(self.0.renew_matches)
    }

    async fn claim_deletion_recovery(
        &self,
        limit: i64,
        lease_seconds: i64,
    ) -> Result<Vec<DeletionRecoveryJob>> {
        self.0
            .calls
            .lock()
            .unwrap()
            .push(Call::Claim(limit, lease_seconds));
        Ok(self
            .0
            .jobs
            .lock()
            .unwrap()
            .take()
            .expect("one recovery turn"))
    }

    async fn release_deletion_recovery(
        &self,
        job: &DeletionRecoveryJob,
        error_code: &str,
    ) -> Result<bool> {
        self.0.calls.lock().unwrap().push(Call::Release {
            user_id: job.user_id,
            username: job.username.clone(),
            token: job.claim_token(),
            attempts: job.attempts(),
            error_code: error_code.to_owned(),
        });
        self.0.finished.notify_one();
        Ok(self.0.release_matches)
    }
}

struct Ports(Arc<Recording>);

impl AccountDeletionRecoveryPorts for Ports {
    async fn revoke_sm(&self, user_id: Uuid) -> Result<usize> {
        self.0.calls.lock().unwrap().push(Call::Revoke(user_id));
        if matches!(self.0.failure, Failure::Revoke) {
            anyhow::bail!("fixture SM revocation failed");
        }
        Ok(3)
    }

    async fn disconnect_account(&self, user_id: Uuid, bare_jid: &str) {
        self.0
            .calls
            .lock()
            .unwrap()
            .push(Call::Disconnect(user_id, bare_jid.to_owned()));
        self.0.finished.notify_one();
    }
}

impl DeletedAccountFanoutPorts for Ports {
    async fn deliver_cancellation(
        &self,
        account: &PresenceAccount,
        contact: &LocalRosterContact,
        kind: SubscriptionCancellation,
    ) {
        assert_eq!(account, &fanout().account);
        self.0.calls.lock().unwrap().push(Call::Cancellation(
            contact.id,
            contact.auth_generation,
            kind.presence_type(),
        ));
    }

    async fn push_roster_change(&self, contact: &LocalRosterContact, change: &RosterChange) {
        self.0.calls.lock().unwrap().push(Call::Push(
            contact.id,
            contact.auth_generation,
            change.version,
        ));
    }
}

const CONTACT: Uuid = Uuid::from_u128(0x5830);

/// The deleted account owed one local contact both cancellations and a
/// roster push.
fn fanout() -> DeletedAccountFanout {
    DeletedAccountFanout {
        account: PresenceAccount {
            id: job().user_id,
            username: "recovery-user".into(),
            auth_generation: 3,
        },
        contacts: vec![DeletedAccountContact {
            contact: LocalRosterContact {
                id: CONTACT,
                username: "contact".into(),
                auth_generation: 11,
            },
            cancellations: SubscriptionCancellation::owed_for("both").collect(),
            roster_change: Some(RosterChange {
                version: 12,
                contact_jid: "recovery-user@example.test".into(),
                display_name: None,
                subscription: Some("none".into()),
                ask: None,
                groups: Vec::new(),
                approved: false,
                removed: false,
                owner_authority: None,
            }),
        }],
    }
}

/// The fanout a committed deletion delivers before it disconnects the account.
fn fanout_calls() -> [Call; 3] {
    [
        Call::Cancellation(CONTACT, 11, "unsubscribe"),
        Call::Cancellation(CONTACT, 11, "unsubscribed"),
        Call::Push(CONTACT, 11, 12),
    ]
}

fn job() -> DeletionRecoveryJob {
    DeletionRecoveryJob::from_lease(
        Uuid::from_u128(0x5821),
        "recovery-user".into(),
        Uuid::from_u128(0x5822),
        7,
    )
}

type Fixture = (
    Arc<AccountDeletionRecoveryContext<Repository, Ports>>,
    Arc<Recording>,
    Arc<Metrics>,
);

fn fixture(failure: Failure, release_matches: bool) -> Fixture {
    leased_fixture(
        failure,
        release_matches,
        Claim::Claimed,
        true,
        Final::Deleted,
    )
}

fn leased_fixture(
    failure: Failure,
    release_matches: bool,
    claim: Claim,
    renew_matches: bool,
    deletion: Final,
) -> Fixture {
    let recording = Arc::new(Recording {
        calls: Mutex::new(Vec::new()),
        jobs: Mutex::new(Some(vec![job()])),
        failure,
        release_matches,
        claim,
        renew_matches,
        deletion,
        finished: Notify::new(),
    });
    let metrics = Arc::new(Metrics::default());
    let context = Arc::new(AccountDeletionRecoveryContext::new(
        AccountService::new(Repository(Arc::clone(&recording)), false, 60, 8192, false),
        Ports(Arc::clone(&recording)),
        Arc::clone(&metrics),
        "example.test".into(),
    ));
    (context, recording, metrics)
}

#[tokio::test]
async fn recovery_context_forwards_claim_budget_and_complete_release_job() {
    for (label, release_matches) in [("matching lease", true), ("lost lease", false)] {
        let (context, recording, _) = fixture(Failure::None, release_matches);
        let jobs = context.claim().await.unwrap();
        assert_eq!(jobs.len(), 1, "{label}");
        let expected = job();
        assert_eq!(jobs[0].user_id, expected.user_id, "{label}");
        assert_eq!(jobs[0].username, expected.username, "{label}");
        assert_eq!(jobs[0].claim_token(), expected.claim_token(), "{label}");
        assert_eq!(jobs[0].attempts(), expected.attempts(), "{label}");
        assert_eq!(
            context.release(&jobs[0]).await.unwrap(),
            release_matches,
            "{label}"
        );
        assert_eq!(
            *recording.calls.lock().unwrap(),
            [Call::Claim(16, 900), Call::release(&expected)],
            "{label}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn recovery_revokes_before_deleting_and_releases_failed_jobs() {
    for (label, failure, release_matches) in [
        ("successful recovery", Failure::None, true),
        ("SM failure", Failure::Revoke, true),
        ("delete failure", Failure::Delete, true),
        ("lost release lease", Failure::Revoke, false),
    ] {
        let (context, recording, metrics) = fixture(failure, release_matches);
        let registry = WorkerRegistry::new();
        let supervisor_cancel = CancellationToken::new();
        let runner_cancel = CancellationToken::new();
        let (result_tx, result_rx) = oneshot::channel();
        let result_tx = Mutex::new(Some(result_tx));
        registry.supervise(
            "recording-account-recovery",
            WorkerCriticality::Restartable,
            WorkerMode::OneShot,
            None,
            supervisor_cancel.clone(),
            {
                let runner_cancel = runner_cancel.clone();
                move |heartbeat| {
                    let context = Arc::clone(&context);
                    let runner_cancel = runner_cancel.clone();
                    let result_tx = result_tx.lock().unwrap().take().expect("no restart");
                    async move {
                        let result =
                            account_deletion::serve(context, runner_cancel, heartbeat).await;
                        assert!(result_tx.send(result).is_ok(), "runner result receiver");
                        Ok(())
                    }
                }
            },
        );
        tokio::time::timeout(Duration::from_secs(1), recording.finished.notified())
            .await
            .expect("recovery did not finish its first job");
        runner_cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), result_rx)
            .await
            .expect("recovery did not observe cancellation")
            .unwrap()
            .unwrap();
        let shutdown = registry
            .shutdown_and_join(&supervisor_cancel, Duration::from_secs(1))
            .await;
        assert!(shutdown.is_clean(), "{label}: {shutdown:?}");

        let job = job();
        let mut expected = vec![
            Call::Claim(16, 900),
            Call::Renew(job.claim_token(), 900),
            Call::Revoke(job.user_id),
        ];
        if !matches!(failure, Failure::Revoke) {
            expected.push(Call::Delete(job.user_id));
        }
        let failed = !matches!(failure, Failure::None);
        if failed {
            expected.push(Call::release(&job));
        } else {
            expected.extend(fanout_calls());
            expected.push(Call::Disconnect(
                job.user_id,
                "recovery-user@example.test".into(),
            ));
        }
        assert_eq!(*recording.calls.lock().unwrap(), expected, "{label}");
        assert_eq!(
            metrics
                .account_deletion_recovery_success_total
                .load(Ordering::Relaxed),
            u64::from(!failed),
            "{label}"
        );
        assert_eq!(
            metrics
                .account_deletion_recovery_failures_total
                .load(Ordering::Relaxed),
            u64::from(failed),
            "{label}"
        );
        assert_eq!(
            metrics
                .account_deletion_recovery_lease_losses_total
                .load(Ordering::Relaxed),
            u64::from(failed && !release_matches),
            "{label}"
        );
    }
}

#[tokio::test]
async fn client_path_finishes_only_under_its_own_lease() {
    let job = job();
    for (label, claim, renew_matches, deletion, outcome, effects) in [
        (
            "own lease",
            Claim::Claimed,
            true,
            Final::Deleted,
            FinalizeAccountDeletion::Deleted,
            true,
        ),
        (
            "worker holds the lease",
            Claim::Held,
            true,
            Final::Deleted,
            FinalizeAccountDeletion::Pending,
            false,
        ),
        (
            "already deleted",
            Claim::Missing,
            true,
            Final::Deleted,
            FinalizeAccountDeletion::Missing,
            false,
        ),
        (
            "lease expired before teardown",
            Claim::Claimed,
            false,
            Final::Deleted,
            FinalizeAccountDeletion::Pending,
            false,
        ),
        (
            "lease taken over before the final transaction",
            Claim::Claimed,
            true,
            Final::LeaseLost,
            FinalizeAccountDeletion::Pending,
            false,
        ),
        (
            "deleted by another finalizer",
            Claim::Claimed,
            true,
            Final::Missing,
            FinalizeAccountDeletion::Missing,
            false,
        ),
    ] {
        let (context, recording, metrics) =
            leased_fixture(Failure::None, true, claim, renew_matches, deletion);
        assert_eq!(
            account_deletion::finalize(&context, job.user_id)
                .await
                .unwrap(),
            outcome,
            "{label}"
        );
        let mut expected = vec![Call::ClaimOne(job.user_id, 900)];
        if matches!(claim, Claim::Claimed) {
            expected.push(Call::Renew(job.claim_token(), 900));
            if renew_matches {
                expected.extend([Call::Revoke(job.user_id), Call::Delete(job.user_id)]);
            }
        }
        if effects {
            expected.extend(fanout_calls());
            expected.push(Call::Disconnect(
                job.user_id,
                "recovery-user@example.test".into(),
            ));
        }
        // The client path never releases a lease it did not fail under.
        assert_eq!(*recording.calls.lock().unwrap(), expected, "{label}");
        assert_eq!(
            metrics
                .account_deletion_recovery_lease_losses_total
                .load(Ordering::Relaxed),
            0,
            "{label}"
        );
    }
}

#[tokio::test]
async fn client_path_failure_returns_the_request_to_the_worker() {
    let job = job();
    for (label, failure, release_matches) in [
        ("SM failure", Failure::Revoke, true),
        ("delete failure", Failure::Delete, true),
        ("lease lost before release", Failure::Delete, false),
    ] {
        let (context, recording, metrics) = leased_fixture(
            failure,
            release_matches,
            Claim::Claimed,
            true,
            Final::Deleted,
        );
        assert!(
            account_deletion::finalize(&context, job.user_id)
                .await
                .is_err(),
            "{label}"
        );
        let mut expected = vec![
            Call::ClaimOne(job.user_id, 900),
            Call::Renew(job.claim_token(), 900),
            Call::Revoke(job.user_id),
        ];
        if matches!(failure, Failure::Delete) {
            expected.push(Call::Delete(job.user_id));
        }
        expected.push(Call::release(&job));
        assert_eq!(*recording.calls.lock().unwrap(), expected, "{label}");
        assert_eq!(
            metrics
                .account_deletion_recovery_lease_losses_total
                .load(Ordering::Relaxed),
            u64::from(!release_matches),
            "{label}"
        );
    }
}

/// Run the supervised recovery worker until the fixture observes the end of
/// its first job, then cancel it.
async fn run_one_recovery_turn(
    context: Arc<AccountDeletionRecoveryContext<Repository, Ports>>,
    recording: &Recording,
) {
    let registry = WorkerRegistry::new();
    let supervisor_cancel = CancellationToken::new();
    let runner_cancel = CancellationToken::new();
    let (result_tx, result_rx) = oneshot::channel();
    let result_tx = Mutex::new(Some(result_tx));
    registry.supervise(
        "recording-account-recovery",
        WorkerCriticality::Restartable,
        WorkerMode::OneShot,
        None,
        supervisor_cancel.clone(),
        {
            let runner_cancel = runner_cancel.clone();
            move |heartbeat| {
                let context = Arc::clone(&context);
                let runner_cancel = runner_cancel.clone();
                let result_tx = result_tx.lock().unwrap().take().expect("no restart");
                async move {
                    let result = account_deletion::serve(context, runner_cancel, heartbeat).await;
                    assert!(result_tx.send(result).is_ok(), "runner result receiver");
                    Ok(())
                }
            }
        },
    );
    tokio::time::timeout(Duration::from_secs(1), recording.finished.notified())
        .await
        .expect("recovery did not finish its first job");
    runner_cancel.cancel();
    tokio::time::timeout(Duration::from_secs(1), result_rx)
        .await
        .expect("recovery did not observe cancellation")
        .unwrap()
        .unwrap();
    let shutdown = registry
        .shutdown_and_join(&supervisor_cancel, Duration::from_secs(1))
        .await;
    assert!(shutdown.is_clean(), "{shutdown:?}");
}

#[tokio::test(start_paused = true)]
async fn a_worker_whose_lease_passed_on_performs_no_effects() {
    for (label, renew_matches, deletion) in [
        ("expired before teardown", false, Final::Deleted),
        (
            "taken over before the final transaction",
            true,
            Final::LeaseLost,
        ),
    ] {
        let (context, recording, metrics) =
            leased_fixture(Failure::None, true, Claim::Claimed, renew_matches, deletion);
        run_one_recovery_turn(context, &recording).await;
        let job = job();
        let mut expected = vec![Call::Claim(16, 900), Call::Renew(job.claim_token(), 900)];
        if renew_matches {
            expected.extend([Call::Revoke(job.user_id), Call::Delete(job.user_id)]);
        }
        // Neither a release nor a disconnect: the request belongs to the new
        // finalizer.
        assert_eq!(*recording.calls.lock().unwrap(), expected, "{label}");
        assert_eq!(
            metrics
                .account_deletion_recovery_lease_losses_total
                .load(Ordering::Relaxed),
            1,
            "{label}"
        );
        assert_eq!(
            metrics
                .account_deletion_recovery_success_total
                .load(Ordering::Relaxed),
            0,
            "{label}"
        );
        assert_eq!(
            metrics
                .account_deletion_recovery_failures_total
                .load(Ordering::Relaxed),
            0,
            "{label}"
        );
    }
}
