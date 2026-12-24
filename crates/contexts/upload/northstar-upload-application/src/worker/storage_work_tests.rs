//! What failing, waiting and unknown storage work does to the worker and, with it, to the server.

use super::*;
use crate::store::{fake::FakeStore, GuardedUploadStore};
use northstar_runtime::workers::{WorkerCriticality, WorkerMode, WorkerRegistry};
use std::{
    collections::HashSet,
    sync::{atomic::AtomicBool, Mutex},
};
use uuid::Uuid;

const GENERATION: UploadAuthorityGeneration = UploadAuthorityGeneration {
    namespace: 7,
    capacity_policy: 11,
};

#[derive(Default)]
struct Repository {
    live: HashSet<(Uuid, Uuid)>,
    lease_failures: Mutex<u32>,
    authority_unavailable: bool,
    queues_unavailable: bool,
    backlog: AtomicBool,
}

impl UploadMaintenanceRepository for Repository {
    async fn upload_storage_authority_matches(
        &self,
        _backend: &str,
        _namespace_sha256: &[u8; 32],
        _namespace_generation: i64,
        _capacity_policy_generation: i64,
        _pending_limit: i64,
        _retained_files_limit: i64,
        _retained_bytes_limit: i64,
    ) -> Result<UploadAuthorityProbe> {
        anyhow::ensure!(!self.authority_unavailable, "injected probe failure");
        Ok(UploadAuthorityProbe {
            namespace_matches: true,
            capacity_matches: true,
            recovery_draining: false,
        })
    }

    async fn audit_upload_capacity_authority(
        &self,
        _pending_limit: i64,
        _retained_files_limit: i64,
        _retained_bytes_limit: i64,
    ) -> Result<UploadCapacityAuthorityAudit> {
        Ok(UploadCapacityAuthorityAudit {
            relation_owner_violations: 0,
            relation_acl_violations: 0,
            function_authority_violations: 0,
            trigger_authority_violations: 0,
            policy_binding_violations: 0,
        })
    }

    async fn reconcile_upload_capacity_ledger(&self) -> Result<UploadCapacityReconciliation> {
        Ok(tests::reconciliation(false))
    }

    async fn upload_claim_is_live(&self, object_id: Uuid, claim_token: Uuid) -> Result<bool> {
        let mut failures = self.lease_failures.lock().unwrap();
        if *failures > 0 {
            *failures -= 1;
            anyhow::bail!("injected lease lookup failure");
        }
        Ok(self.live.contains(&(object_id, claim_token)))
    }

    async fn cleanup_expired_upload_slots(&self) -> Result<Vec<Uuid>> {
        anyhow::ensure!(!self.queues_unavailable, "injected cleanup failure");
        Ok(Vec::new())
    }

    async fn claim_upload_storage_jobs(&self) -> Result<Vec<UploadStorageJob>> {
        anyhow::ensure!(!self.queues_unavailable, "injected claim failure");
        Ok(Vec::new())
    }

    async fn queued_upload_cleanup(&self) -> Result<Vec<UploadCleanupJob>> {
        anyhow::ensure!(!self.queues_unavailable, "injected claim failure");
        Ok(Vec::new())
    }

    async fn claim_upload_scrub_jobs(&self) -> Result<Vec<UploadScrubJob>> {
        anyhow::ensure!(!self.queues_unavailable, "injected claim failure");
        Ok(Vec::new())
    }

    async fn upload_queue_metrics(&self) -> Result<UploadQueueMetrics> {
        let backlog = u64::from(self.backlog.load(Ordering::Relaxed));
        Ok(UploadQueueMetrics {
            storage_jobs_pending: 0,
            cleanup_jobs_pending: 2_000 * backlog,
            cleanup_obligation_debt: 0,
            configured_pending_limit: 100_000,
            legacy_overcommit_draining: 0,
            recovery_retained_files: 0,
            recovery_retained_bytes: 0,
            recovery_overcommit_draining: 0,
            oldest_pending_age_seconds: 3_600 * backlog,
            dead_letter_jobs_capped: backlog,
            scrub_failures_capped: backlog,
            scrub_due_capped: 1_001 * backlog,
            scrub_oldest_overdue_seconds: 200_000 * backlog,
            cleanup_obligations_due_capped: 1_001 * backlog,
            cleanup_oldest_overdue_seconds: 86_400 * backlog,
        })
    }

    async fn defer_upload_storage_job(&self, _: i64, _: Uuid) -> Result<bool> {
        unreachable!("no job is claimed")
    }
    async fn fail_upload_storage_job(&self, _: i64, _: Uuid, _: &str) -> Result<bool> {
        unreachable!("no job is claimed")
    }
    async fn defer_queued_upload_cleanup(&self, _: Uuid, _: Uuid) -> Result<bool> {
        unreachable!("no job is claimed")
    }
    async fn fail_queued_upload_cleanup(&self, _: Uuid, _: Uuid, _: &str) -> Result<bool> {
        unreachable!("no job is claimed")
    }
    async fn complete_upload_scrub(&self, _: Uuid, _: Uuid) -> Result<bool> {
        unreachable!("no job is claimed")
    }
    async fn defer_upload_scrub(&self, _: Uuid, _: Uuid) -> Result<bool> {
        unreachable!("no job is claimed")
    }
    async fn fail_upload_scrub(&self, _: Uuid, _: Uuid) -> Result<bool> {
        unreachable!("no job is claimed")
    }
    async fn begin_upload_promotion(&self, _: Uuid, _: Uuid, _: i64, _: Uuid) -> Result<bool> {
        unreachable!("no job is claimed")
    }
    async fn upload_attempt_is_committed(&self, _: CommittedUploadIdentity<'_>) -> Result<bool> {
        unreachable!("no job is claimed")
    }
    async fn complete_upload_storage_job(&self, _: i64, _: Uuid) -> Result<bool> {
        unreachable!("no job is claimed")
    }
    async fn retire_upload_promotion_for_cleanup(
        &self,
        _: Uuid,
        _: Uuid,
        _: i64,
        _: Uuid,
    ) -> Result<bool> {
        unreachable!("no job is claimed")
    }
    async fn complete_promoted_upload(&self, _: PromotedUploadProjection<'_>) -> Result<bool> {
        unreachable!("no job is claimed")
    }
    async fn confirm_upload_stage_absence(&self, _: i64, _: Uuid, _: bool, _: i64) -> Result<bool> {
        unreachable!("no job is claimed")
    }
    async fn upload_cleanup_generation_is_quiescent(
        &self,
        _: Uuid,
        _: Uuid,
        _: i64,
    ) -> Result<bool> {
        unreachable!("no job is claimed")
    }
    async fn confirm_upload_cleanup_absence(
        &self,
        _: Uuid,
        _: Uuid,
        _: bool,
        _: i64,
    ) -> Result<bool> {
        unreachable!("no job is claimed")
    }
    async fn complete_queued_upload_cleanup(&self, _: Uuid, _: Uuid) -> Result<bool> {
        unreachable!("no job is claimed")
    }
}

fn context(
    repository: Repository,
    store: &Arc<FakeStore>,
) -> Arc<UploadMaintenanceContext<Repository>> {
    let gate = UploadSafetyGate::new();
    gate.establish(GENERATION, false);
    let inner: Arc<dyn crate::store::UploadStore> = store.clone();
    Arc::new(UploadMaintenanceContext::new(
        repository,
        Arc::new(GuardedUploadStore::new(inner, Arc::clone(&gate))),
        UploadMaintenancePolicy {
            max_pending_jobs: 100_000,
            max_retained_files: 1_000_000,
            max_retained_bytes: 1 << 40,
            retention_seconds: 60,
            namespace_sha256: [3; 32],
            generation: GENERATION,
        },
        gate,
        Arc::default(),
        Arc::default(),
    ))
}

/// Runs the worker as the server does: when it stops, the token is cancelled.
fn start(
    context: &Arc<UploadMaintenanceContext<Repository>>,
) -> (Arc<WorkerRegistry>, CancellationToken) {
    let registry = WorkerRegistry::new();
    let cancel = CancellationToken::new();
    let (context, worker_cancel) = (Arc::clone(context), cancel.clone());
    registry.supervise(
        "test-upload-storage-work",
        WorkerCriticality::Critical,
        WorkerMode::Continuous,
        Some(Duration::from_secs(600)),
        cancel.clone(),
        move |heartbeat| serve(Arc::clone(&context), worker_cancel.clone(), heartbeat),
    );
    (registry, cancel)
}

fn stages(count: usize) -> Vec<(Uuid, Uuid)> {
    (0..count)
        .map(|_| (Uuid::new_v4(), Uuid::new_v4()))
        .collect()
}

#[tokio::test]
async fn every_abandoned_stage_goes_and_every_owned_one_stays() {
    let all = stages(20_000);
    let live = [all[0], all[9_999], all[19_999]];
    let store = Arc::new(FakeStore {
        stages: Mutex::new(all.iter().copied().collect()),
        stuck: Some(all[5]),
        ..FakeStore::default()
    });
    let context = context(
        Repository {
            live: HashSet::from(live),
            ..Repository::default()
        },
        &store,
    );
    remove_abandoned_stages(&context).await.unwrap();
    assert_eq!(
        *store.stages.lock().unwrap(),
        HashSet::from([live[0], all[5], live[1], live[2]])
    );
}

#[tokio::test(start_paused = true)]
async fn a_failed_sweep_is_repeated_beside_the_running_worker() {
    let store = Arc::new(FakeStore {
        stages: Mutex::new(stages(3).into_iter().collect()),
        ..FakeStore::default()
    });
    let context = context(
        Repository {
            lease_failures: Mutex::new(5),
            ..Repository::default()
        },
        &store,
    );
    let (registry, cancel) = start(&context);
    tokio::time::sleep(Duration::from_secs(4 * 60)).await;
    assert_eq!(store.stages.lock().unwrap().len(), 3);
    tokio::time::sleep(Duration::from_secs(2 * 60)).await;
    assert!(store.stages.lock().unwrap().is_empty());
    assert_eq!(registry.readiness_error(), None);
    assert!(!cancel.is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn storage_work_that_waits_or_fails_does_not_stop_the_server() {
    for queues_unavailable in [false, true] {
        let context = context(
            Repository {
                queues_unavailable,
                backlog: AtomicBool::new(true),
                ..Repository::default()
            },
            &Arc::default(),
        );
        let (registry, cancel) = start(&context);
        tokio::time::sleep(Duration::from_secs(20 * 60)).await;
        assert_eq!(registry.critical_failure(), None);
        assert_eq!(registry.readiness_error(), None);
        assert!(!cancel.is_cancelled());
        // It stays visible where the alerts look.
        let metrics = &context.metrics;
        assert_eq!(
            metrics
                .upload_storage_dead_letter_jobs
                .load(Ordering::Relaxed),
            1
        );
        assert!(
            metrics
                .upload_storage_reconciliation_failures_total
                .load(Ordering::Relaxed)
                > 100
        );
        cancel.cancel();
    }
}

#[tokio::test(start_paused = true)]
async fn an_authority_that_stays_unproven_still_stops_the_server() {
    let context = context(
        Repository {
            authority_unavailable: true,
            ..Repository::default()
        },
        &Arc::default(),
    );
    let (registry, cancel) = start(&context);
    tokio::time::timeout(Duration::from_secs(60), cancel.cancelled())
        .await
        .expect("three failed proofs must stop the server");
    assert!(registry
        .critical_failure()
        .unwrap()
        .contains("could not verify immutable upload-storage authority"));
}
