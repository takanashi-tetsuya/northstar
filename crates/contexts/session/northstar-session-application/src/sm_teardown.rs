//! Generation-fenced durable stream teardown. Persistence owns the lease;
//! transport effects must complete before the leased row is finalized.

use anyhow::{ensure, Result};
use std::{future::Future, time::Duration};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SmTeardownLease {
    pub session_id: Uuid,
    pub token: Uuid,
}

pub trait SmTeardownClaim: Send {
    fn teardown_lease(&self) -> SmTeardownLease;
}

pub struct SmTeardownBatch<S> {
    pub snapshots: Vec<S>,
    pub pending: usize,
}

/// A resource that a new connection has taken over without resuming the stream
/// that had it before.
#[derive(Clone, Copy, Debug)]
pub struct ReplacedResource<'a> {
    pub user_id: Uuid,
    pub full_jid: &'a str,
    /// The new connection.
    pub connection_id: Uuid,
}

pub trait SmTeardownRepository: Send + Sync {
    type Snapshot: SmTeardownClaim;

    fn take_replaced(
        &self,
        replaced: ReplacedResource<'_>,
        lease_seconds: u64,
    ) -> impl Future<Output = Result<Vec<Self::Snapshot>>> + Send;

    fn take_exact(
        &self,
        session_id: Uuid,
        lease_seconds: u64,
    ) -> impl Future<Output = Result<Option<Self::Snapshot>>> + Send;

    fn take_expired(
        &self,
        lease_seconds: u64,
    ) -> impl Future<Output = Result<Vec<Self::Snapshot>>> + Send;

    fn take_before_generation(
        &self,
        user_id: Uuid,
        generation_exclusive: i64,
        lease_seconds: u64,
    ) -> impl Future<Output = Result<SmTeardownBatch<Self::Snapshot>>> + Send;

    fn take_all(
        &self,
        lease_seconds: u64,
    ) -> impl Future<Output = Result<SmTeardownBatch<Self::Snapshot>>> + Send;

    fn count_all(&self) -> impl Future<Output = Result<i64>> + Send;

    fn take_user(
        &self,
        user_id: Uuid,
        lease_seconds: u64,
    ) -> impl Future<Output = Result<SmTeardownBatch<Self::Snapshot>>> + Send;

    fn count_user(&self, user_id: Uuid) -> impl Future<Output = Result<i64>> + Send;

    fn count_before_generation(
        &self,
        user_id: Uuid,
        generation_exclusive: i64,
    ) -> impl Future<Output = Result<i64>> + Send;

    fn finalize(&self, lease: SmTeardownLease) -> impl Future<Output = Result<bool>> + Send;
}

#[derive(Clone)]
pub struct SmTeardownService<R> {
    repository: R,
    lease_seconds: u64,
}

impl<R: SmTeardownRepository> SmTeardownService<R> {
    pub fn new(repository: R, lease_seconds: u64) -> Self {
        Self {
            repository,
            lease_seconds: lease_seconds.max(1),
        }
    }

    pub async fn finish<Render, RenderFuture>(
        &self,
        snapshot: R::Snapshot,
        render: Render,
    ) -> Result<()>
    where
        Render: FnOnce(R::Snapshot) -> RenderFuture + Send,
        RenderFuture: Future<Output = Result<()>> + Send,
    {
        let lease = snapshot.teardown_lease();
        // Volatile presence is settled within this claim by the renderer.
        // An error here leaves the row for required durable effects to retry.
        render(snapshot).await?;
        ensure!(
            self.repository.finalize(lease).await?,
            "durable SM teardown lease was lost before finalization"
        );
        Ok(())
    }

    pub async fn revoke_exact<Render, RenderFuture>(
        &self,
        session_id: Uuid,
        render: Render,
    ) -> Result<()>
    where
        Render: FnOnce(R::Snapshot) -> RenderFuture + Send,
        RenderFuture: Future<Output = Result<()>> + Send,
    {
        if let Some(snapshot) = self
            .repository
            .take_exact(session_id, self.lease_seconds)
            .await?
        {
            self.finish(snapshot, render).await?;
        }
        Ok(())
    }

    /// Finish the streams that a new connection has replaced. They cannot be
    /// resumed any more, so what they hold must not wait for their expiry.
    pub async fn finish_replaced<Render, RenderFuture>(
        &self,
        replaced: ReplacedResource<'_>,
        mut render: Render,
    ) -> Result<()>
    where
        Render: FnMut(R::Snapshot) -> RenderFuture + Send,
        RenderFuture: Future<Output = Result<()>> + Send,
    {
        for snapshot in self
            .repository
            .take_replaced(replaced, self.lease_seconds)
            .await?
        {
            self.finish(snapshot, &mut render).await?;
        }
        Ok(())
    }

    /// Finish every expired claim before reporting an effect failure. A failed
    /// effect leaves its leased row for the next maintenance pass.
    pub async fn cleanup_expired<Render, RenderFuture>(&self, mut render: Render) -> Result<usize>
    where
        Render: FnMut(R::Snapshot) -> RenderFuture + Send,
        RenderFuture: Future<Output = Result<()>> + Send,
    {
        let mut total = 0usize;
        let mut first_error = None;
        loop {
            let snapshots = self.repository.take_expired(self.lease_seconds).await?;
            let batch = snapshots.len();
            total = total.saturating_add(batch);
            for snapshot in snapshots {
                if let Err(error) = self.finish(snapshot, &mut render).await {
                    tracing::warn!(
                        ?error,
                        "expired SM teardown will be retried after its lease"
                    );
                    first_error.get_or_insert(error);
                }
            }
            if batch < 256 {
                break;
            }
            tokio::task::yield_now().await;
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        Ok(total)
    }

    pub async fn revoke_before_generation<Render, RenderFuture>(
        &self,
        user_id: Uuid,
        generation_exclusive: i64,
        render: Render,
    ) -> Result<usize>
    where
        Render: FnMut(R::Snapshot) -> RenderFuture + Send,
        RenderFuture: Future<Output = Result<()>> + Send,
    {
        ensure!(
            generation_exclusive > 0,
            "invalid SM authorization-generation teardown fence"
        );
        let repository = &self.repository;
        let lease_seconds = self.lease_seconds;
        self.drain(
            || repository.take_before_generation(user_id, generation_exclusive, lease_seconds),
            || repository.count_before_generation(user_id, generation_exclusive),
            render,
            "generation-fenced SM teardown claims did not quiesce before the deadline",
        )
        .await
    }

    pub async fn revoke_all<Render, RenderFuture>(&self, render: Render) -> Result<usize>
    where
        Render: FnMut(R::Snapshot) -> RenderFuture + Send,
        RenderFuture: Future<Output = Result<()>> + Send,
    {
        let repository = &self.repository;
        let lease_seconds = self.lease_seconds;
        self.drain(
            || repository.take_all(lease_seconds),
            || repository.count_all(),
            render,
            "global durable SM teardown claims did not quiesce before the deadline",
        )
        .await
    }

    pub async fn revoke_user<Render, RenderFuture>(
        &self,
        user_id: Uuid,
        render: Render,
    ) -> Result<usize>
    where
        Render: FnMut(R::Snapshot) -> RenderFuture + Send,
        RenderFuture: Future<Output = Result<()>> + Send,
    {
        let repository = &self.repository;
        let lease_seconds = self.lease_seconds;
        self.drain(
            || repository.take_user(user_id, lease_seconds),
            || repository.count_user(user_id),
            render,
            "durable SM account teardown claims did not quiesce before the deadline",
        )
        .await
    }

    /// Takes and finishes batches until no row is left within the lease.
    ///
    /// A failed effect leaves its row leased for a retry; the other rows are
    /// still finished, and the first failure is reported once a take returns
    /// nothing more (or the deadline passes), since the failed rows cannot
    /// quiesce before their lease expires.
    async fn drain<Take, TakeFuture, Remaining, RemainingFuture, Render, RenderFuture>(
        &self,
        mut take: Take,
        mut remaining: Remaining,
        mut render: Render,
        stalled: &'static str,
    ) -> Result<usize>
    where
        Take: FnMut() -> TakeFuture,
        TakeFuture: Future<Output = Result<SmTeardownBatch<R::Snapshot>>>,
        Remaining: FnMut() -> RemainingFuture,
        RemainingFuture: Future<Output = Result<i64>>,
        Render: FnMut(R::Snapshot) -> RenderFuture + Send,
        RenderFuture: Future<Output = Result<()>> + Send,
    {
        let deadline =
            tokio::time::Instant::now() + Duration::from_secs(self.lease_seconds.saturating_add(2));
        let mut total = 0usize;
        let mut first_error = None;
        loop {
            let batch = take().await?;
            let taken = batch.snapshots.len();
            total = total.saturating_add(taken);
            for snapshot in batch.snapshots {
                if let Err(error) = self.finish(snapshot, &mut render).await {
                    tracing::warn!(?error, "SM teardown will be retried after its lease");
                    first_error.get_or_insert(error);
                }
            }
            if first_error.is_none() && batch.pending == 0 && remaining().await? == 0 {
                return Ok(total);
            }
            if taken == 0 || tokio::time::Instant::now() >= deadline {
                if let Some(error) = first_error.take() {
                    return Err(error);
                }
            }
            ensure!(tokio::time::Instant::now() < deadline, stalled);
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::VecDeque,
        sync::{Arc, Mutex},
    };

    #[derive(Clone)]
    struct Snapshot(SmTeardownLease);

    impl SmTeardownClaim for Snapshot {
        fn teardown_lease(&self) -> SmTeardownLease {
            self.0
        }
    }

    #[derive(Default)]
    struct Trace {
        all_batches: VecDeque<SmTeardownBatch<Snapshot>>,
        all_counts: VecDeque<i64>,
        all_takes: Vec<u64>,
        user_batches: VecDeque<SmTeardownBatch<Snapshot>>,
        user_counts: VecDeque<i64>,
        user_takes: Vec<(Uuid, u64)>,
        exact: VecDeque<Option<Snapshot>>,
        exact_takes: Vec<(Uuid, u64)>,
        expired_batches: VecDeque<Vec<Snapshot>>,
        expired_takes: Vec<u64>,
        batches: VecDeque<SmTeardownBatch<Snapshot>>,
        counts: VecDeque<i64>,
        takes: Vec<(Uuid, i64, u64)>,
        finalized: Vec<SmTeardownLease>,
        reject_finalize: bool,
    }

    #[derive(Clone)]
    struct FakeRepository(Arc<Mutex<Trace>>);

    impl SmTeardownRepository for FakeRepository {
        type Snapshot = Snapshot;

        async fn take_replaced(
            &self,
            _: ReplacedResource<'_>,
            _: u64,
        ) -> Result<Vec<Self::Snapshot>> {
            panic!("no connection replaces another here")
        }

        async fn take_exact(
            &self,
            session_id: Uuid,
            lease_seconds: u64,
        ) -> Result<Option<Self::Snapshot>> {
            let mut trace = self.0.lock().unwrap();
            trace.exact_takes.push((session_id, lease_seconds));
            Ok(trace.exact.pop_front().expect("fixture exact claim"))
        }

        async fn take_expired(&self, lease_seconds: u64) -> Result<Vec<Self::Snapshot>> {
            let mut trace = self.0.lock().unwrap();
            trace.expired_takes.push(lease_seconds);
            Ok(trace
                .expired_batches
                .pop_front()
                .expect("fixture expired batch"))
        }

        async fn take_before_generation(
            &self,
            user_id: Uuid,
            generation_exclusive: i64,
            lease_seconds: u64,
        ) -> Result<SmTeardownBatch<Self::Snapshot>> {
            let mut trace = self.0.lock().unwrap();
            trace
                .takes
                .push((user_id, generation_exclusive, lease_seconds));
            Ok(trace.batches.pop_front().expect("fixture batch"))
        }

        async fn take_all(&self, lease_seconds: u64) -> Result<SmTeardownBatch<Self::Snapshot>> {
            let mut trace = self.0.lock().unwrap();
            trace.all_takes.push(lease_seconds);
            Ok(trace.all_batches.pop_front().expect("fixture global batch"))
        }

        async fn count_all(&self) -> Result<i64> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .all_counts
                .pop_front()
                .expect("fixture global count"))
        }

        async fn take_user(
            &self,
            user_id: Uuid,
            lease_seconds: u64,
        ) -> Result<SmTeardownBatch<Self::Snapshot>> {
            let mut trace = self.0.lock().unwrap();
            trace.user_takes.push((user_id, lease_seconds));
            Ok(trace.user_batches.pop_front().expect("fixture user batch"))
        }

        async fn count_user(&self, _user_id: Uuid) -> Result<i64> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .user_counts
                .pop_front()
                .expect("fixture user count"))
        }

        async fn count_before_generation(
            &self,
            _user_id: Uuid,
            _generation_exclusive: i64,
        ) -> Result<i64> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .counts
                .pop_front()
                .expect("fixture count"))
        }

        async fn finalize(&self, lease: SmTeardownLease) -> Result<bool> {
            let mut trace = self.0.lock().unwrap();
            trace.finalized.push(lease);
            Ok(!trace.reject_finalize)
        }
    }

    fn snapshot() -> Snapshot {
        Snapshot(SmTeardownLease {
            session_id: Uuid::new_v4(),
            token: Uuid::new_v4(),
        })
    }

    #[tokio::test]
    async fn exact_revocation_retries_effect_before_finalizing_the_claim() {
        let claimed = snapshot();
        let session_id = claimed.0.session_id;
        let trace = Arc::new(Mutex::new(Trace {
            exact: VecDeque::from([Some(claimed.clone()), Some(claimed.clone()), None]),
            ..Trace::default()
        }));
        let service = SmTeardownService::new(FakeRepository(Arc::clone(&trace)), 0);
        assert!(service
            .revoke_exact(session_id, |_| async { anyhow::bail!("delivery failed") })
            .await
            .is_err());
        assert!(trace.lock().unwrap().finalized.is_empty());
        service
            .revoke_exact(session_id, |_| async { Ok(()) })
            .await
            .unwrap();
        service
            .revoke_exact(session_id, |_| async { Ok(()) })
            .await
            .unwrap();
        let trace = trace.lock().unwrap();
        assert_eq!(trace.exact_takes, [(session_id, 1); 3]);
        assert_eq!(trace.finalized, [claimed.0]);
    }

    #[tokio::test]
    async fn expired_cleanup_finishes_other_claims_and_replays_a_failed_effect() {
        let failed = snapshot();
        let completed = snapshot();
        let trace = Arc::new(Mutex::new(Trace {
            expired_batches: VecDeque::from([
                vec![failed.clone(), completed.clone()],
                vec![failed.clone()],
            ]),
            ..Trace::default()
        }));
        let service = SmTeardownService::new(FakeRepository(Arc::clone(&trace)), 0);
        let failed_id = failed.0.session_id;
        assert!(service
            .cleanup_expired(|snapshot| async move {
                if snapshot.0.session_id == failed_id {
                    anyhow::bail!("presence failed");
                }
                Ok(())
            })
            .await
            .is_err());
        assert_eq!(trace.lock().unwrap().finalized, [completed.0]);
        assert_eq!(
            service.cleanup_expired(|_| async { Ok(()) }).await.unwrap(),
            1
        );
        let trace = trace.lock().unwrap();
        assert_eq!(trace.expired_takes, [1, 1]);
        assert_eq!(trace.finalized, [completed.0, failed.0]);
    }

    #[tokio::test]
    async fn global_revocation_waits_for_pending_claims_and_replays_failed_effects() {
        let claimed = snapshot();
        let trace = Arc::new(Mutex::new(Trace {
            all_batches: VecDeque::from([
                SmTeardownBatch {
                    snapshots: vec![claimed.clone()],
                    pending: 0,
                },
                SmTeardownBatch {
                    snapshots: vec![],
                    pending: 1,
                },
                SmTeardownBatch {
                    snapshots: vec![claimed.clone()],
                    pending: 0,
                },
                SmTeardownBatch {
                    snapshots: vec![],
                    pending: 0,
                },
            ]),
            all_counts: VecDeque::from([1, 0]),
            ..Trace::default()
        }));
        let service = SmTeardownService::new(FakeRepository(Arc::clone(&trace)), 0);
        assert!(service
            .revoke_all(|_| async { anyhow::bail!("presence failed") })
            .await
            .is_err());
        assert!(trace.lock().unwrap().finalized.is_empty());
        assert_eq!(service.revoke_all(|_| async { Ok(()) }).await.unwrap(), 1);
        let trace = trace.lock().unwrap();
        assert_eq!(trace.all_takes, [1; 4]);
        assert_eq!(trace.finalized, [claimed.0]);
    }

    #[tokio::test]
    async fn account_revocation_waits_for_pending_claims_and_replays_failed_effects() {
        let user_id = Uuid::new_v4();
        let claimed = snapshot();
        let trace = Arc::new(Mutex::new(Trace {
            user_batches: VecDeque::from([
                SmTeardownBatch {
                    snapshots: vec![claimed.clone()],
                    pending: 0,
                },
                SmTeardownBatch {
                    snapshots: vec![],
                    pending: 1,
                },
                SmTeardownBatch {
                    snapshots: vec![claimed.clone()],
                    pending: 0,
                },
                SmTeardownBatch {
                    snapshots: vec![],
                    pending: 0,
                },
            ]),
            user_counts: VecDeque::from([1, 0]),
            ..Trace::default()
        }));
        let service = SmTeardownService::new(FakeRepository(Arc::clone(&trace)), 0);
        assert!(service
            .revoke_user(user_id, |_| async { anyhow::bail!("delivery failed") })
            .await
            .is_err());
        assert!(trace.lock().unwrap().finalized.is_empty());
        assert_eq!(
            service
                .revoke_user(user_id, |_| async { Ok(()) })
                .await
                .unwrap(),
            1
        );
        let trace = trace.lock().unwrap();
        assert_eq!(trace.user_takes, [(user_id, 1); 4]);
        assert_eq!(trace.finalized, [claimed.0]);
    }

    #[tokio::test]
    async fn pending_and_remaining_rows_prevent_early_completion() {
        let user_id = Uuid::new_v4();
        let trace = Arc::new(Mutex::new(Trace {
            batches: VecDeque::from([
                SmTeardownBatch {
                    snapshots: vec![],
                    pending: 1,
                },
                SmTeardownBatch {
                    snapshots: vec![],
                    pending: 0,
                },
                SmTeardownBatch {
                    snapshots: vec![],
                    pending: 0,
                },
            ]),
            counts: VecDeque::from([1, 0]),
            ..Trace::default()
        }));
        let service = SmTeardownService::new(FakeRepository(Arc::clone(&trace)), 0);
        let count = service
            .revoke_before_generation(user_id, 7, |_| async { Ok(()) })
            .await
            .unwrap();
        assert_eq!(count, 0);
        let trace = trace.lock().unwrap();
        assert_eq!(trace.takes, [(user_id, 7, 1); 3]);
        assert!(trace.finalized.is_empty());
    }

    #[tokio::test]
    async fn failed_effect_is_not_finalized_and_replay_can_finish() {
        let user_id = Uuid::new_v4();
        let claimed = snapshot();
        let trace = Arc::new(Mutex::new(Trace {
            batches: VecDeque::from([
                SmTeardownBatch {
                    snapshots: vec![claimed.clone()],
                    pending: 0,
                },
                // The failed row stays leased: the next take finds nothing
                // and the pass reports the failure.
                SmTeardownBatch {
                    snapshots: vec![],
                    pending: 1,
                },
                SmTeardownBatch {
                    snapshots: vec![claimed.clone()],
                    pending: 0,
                },
            ]),
            counts: VecDeque::from([0]),
            ..Trace::default()
        }));
        let service = SmTeardownService::new(FakeRepository(Arc::clone(&trace)), 2);
        assert!(service
            .revoke_before_generation(user_id, 7, |_| async { anyhow::bail!("effect failed") })
            .await
            .is_err());
        assert!(trace.lock().unwrap().finalized.is_empty());
        let completed = service
            .revoke_before_generation(user_id, 7, |_| async { Ok(()) })
            .await
            .unwrap();
        assert_eq!(completed, 1);
        assert_eq!(trace.lock().unwrap().finalized, [claimed.0]);
    }

    #[tokio::test]
    async fn fenced_revocations_finish_every_claim_before_reporting_the_first_failure() {
        let user_id = Uuid::new_v4();
        for scope in ["generation", "account", "global"] {
            let failed = snapshot();
            let later = snapshot();
            let next_batch = snapshot();
            let batches = || {
                VecDeque::from([
                    SmTeardownBatch {
                        snapshots: vec![failed.clone(), later.clone()],
                        pending: 0,
                    },
                    SmTeardownBatch {
                        snapshots: vec![next_batch.clone()],
                        pending: 1,
                    },
                    SmTeardownBatch {
                        snapshots: vec![],
                        pending: 1,
                    },
                ])
            };
            let trace = Arc::new(Mutex::new(match scope {
                "generation" => Trace {
                    batches: batches(),
                    ..Trace::default()
                },
                "account" => Trace {
                    user_batches: batches(),
                    ..Trace::default()
                },
                _ => Trace {
                    all_batches: batches(),
                    ..Trace::default()
                },
            }));
            let service = SmTeardownService::new(FakeRepository(Arc::clone(&trace)), 2);
            let failed_id = failed.0.session_id;
            let render = move |snapshot: Snapshot| async move {
                if snapshot.0.session_id == failed_id {
                    anyhow::bail!("presence failed");
                }
                Ok(())
            };
            let error = match scope {
                "generation" => service.revoke_before_generation(user_id, 7, render).await,
                "account" => service.revoke_user(user_id, render).await,
                _ => service.revoke_all(render).await,
            }
            .expect_err("the failed effect is reported");
            assert_eq!(error.to_string(), "presence failed", "{scope}");
            let trace = trace.lock().unwrap();
            // Every other claim of the pass is finalized; the failed row is
            // left leased for a retry and no count is consulted.
            assert_eq!(trace.finalized, [later.0, next_batch.0], "{scope}");
            assert_eq!(
                trace.takes.len() + trace.user_takes.len() + trace.all_takes.len(),
                3,
                "{scope}"
            );
        }
    }

    #[tokio::test]
    async fn lost_finalize_lease_is_an_error() {
        let claimed = snapshot();
        let trace = Arc::new(Mutex::new(Trace {
            reject_finalize: true,
            ..Trace::default()
        }));
        let service = SmTeardownService::new(FakeRepository(Arc::clone(&trace)), 1);
        let rendered = Arc::new(Mutex::new(false));
        let signal = Arc::clone(&rendered);
        assert!(service
            .finish(claimed.clone(), move |_| async move {
                *signal.lock().unwrap() = true;
                Ok(())
            })
            .await
            .is_err());
        assert!(*rendered.lock().unwrap());
        assert_eq!(trace.lock().unwrap().finalized, [claimed.0]);
    }
}
