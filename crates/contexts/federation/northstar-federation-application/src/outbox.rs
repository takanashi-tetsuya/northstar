//! Durable federation admission and post-commit delivery wake-ups.
//! The repository owns PostgreSQL; protocol callers receive only this port.
use std::{collections::HashSet, future::Future, sync::Arc};

use tokio::sync::mpsc;

use northstar_federation_core::{
    FederationAdmission, FederationAdmissionOutcome, FederationAdmissionRejection,
    FederationOutboxAdmission, FederationRoute, OutboxBudget, S2sOutboxPolicy,
};

pub trait FederationOutboxRepository: Clone + Send + Sync {
    /// Persist one admission. A capacity refusal is an
    /// `S2sOutboxCapacityExceeded` error and a content refusal an
    /// `S2sOutboxInvalidAdmission` error.
    fn enqueue<'a>(
        &'a self,
        admission: &'a FederationAdmission,
        policy: S2sOutboxPolicy,
    ) -> impl Future<Output = anyhow::Result<()>> + Send + 'a;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ComponentRoute {
    NotConfigured,
    Delivered,
    Unavailable,
}

/// Wakes the current socket owner of a configured component domain after a durable enqueue commits.
/// The owner claims its own rows; `NotConfigured` leaves delivery to the generic federation dispatcher.
pub trait ComponentWake: Send + Sync {
    fn wake_route(&self, configured_domains: &HashSet<String>, target: &str) -> ComponentRoute;
}

#[derive(Clone)]
pub struct FederationOutboxService<R> {
    repository: R,
    wake: mpsc::Sender<()>,
    policy: S2sOutboxPolicy,
    components: Arc<dyn ComponentWake>,
    component_domains: Arc<HashSet<String>>,
}

impl<R: FederationOutboxRepository> FederationOutboxService<R> {
    pub fn channel(
        repository: R,
        policy: S2sOutboxPolicy,
        components: Arc<dyn ComponentWake>,
        component_domains: HashSet<String>,
    ) -> (Self, mpsc::Receiver<()>) {
        // Only PostgreSQL owns delivery. A coalesced wake-up never loses a row.
        let (wake, receiver) = mpsc::channel(1);
        (
            Self {
                repository,
                wake,
                policy,
                components,
                component_domains: Arc::new(component_domains),
            },
            receiver,
        )
    }

    /// Admit a reply to a peer's stanza under the smaller reply budget, so
    /// remote peers cannot take the capacity that local senders need.
    pub async fn admit_peer_reply(
        &self,
        admission: FederationAdmission,
    ) -> FederationAdmissionOutcome {
        self.admit(admission.budget(OutboxBudget::PeerReply)).await
    }

    /// Admit a stanza within the budget it names.
    pub async fn admit(&self, admission: FederationAdmission) -> FederationAdmissionOutcome {
        let policy = self.policy.within(admission.budget);
        match self.repository.enqueue(&admission, policy).await {
            Ok(()) => {
                self.wake_admitted_route(&admission.target_domain);
                FederationAdmissionOutcome::Admitted
            }
            Err(error) => {
                let rejection = FederationAdmissionRejection::classify(&error);
                tracing::warn!(
                    target_domain = %admission.target_domain,
                    ?rejection,
                    ?error,
                    "federation stanza was not persisted"
                );
                FederationAdmissionOutcome::Rejected(rejection)
            }
        }
    }

    /// Snapshot for callers that enqueue within their own transaction.
    pub fn outbox_policy(&self) -> S2sOutboxPolicy {
        self.policy
    }

    /// Call only after a caller-owned outbox transaction commits.
    pub fn wake_outbox(&self) {
        let _ = self.wake.try_send(());
    }

    /// Wake the current component owner or the federation dispatcher after commit.
    pub fn wake_admitted_route(&self, target_domain: &str) {
        let route = self
            .components
            .wake_route(&self.component_domains, target_domain);
        if route == ComponentRoute::NotConfigured {
            self.wake_outbox();
        }
    }

    /// The MAM service needs only a clone of this edge-triggered sender.
    pub fn outbox_wakeup(&self) -> mpsc::Sender<()> {
        self.wake.clone()
    }
}

impl<R: FederationOutboxRepository> FederationOutboxAdmission for FederationOutboxService<R> {
    fn admit(
        &self,
        admission: FederationAdmission,
    ) -> impl Future<Output = FederationAdmissionOutcome> + Send + '_ {
        FederationOutboxService::admit(self, admission)
    }
}

impl<R: FederationOutboxRepository + 'static> FederationRoute for FederationOutboxService<R> {
    fn outbox_policy(&self) -> S2sOutboxPolicy {
        FederationOutboxService::outbox_policy(self)
    }

    fn wake_outbox(&self) {
        FederationOutboxService::wake_outbox(self);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::sync::{oneshot, Notify};

    struct NoComponents;

    impl ComponentWake for NoComponents {
        fn wake_route(&self, _domains: &HashSet<String>, _target: &str) -> ComponentRoute {
            ComponentRoute::NotConfigured
        }
    }

    #[derive(Clone)]
    struct GatedRepository {
        entered: Arc<Notify>,
        result: Arc<Mutex<Option<oneshot::Receiver<anyhow::Result<()>>>>>,
    }

    impl FederationOutboxRepository for GatedRepository {
        async fn enqueue<'a>(
            &'a self,
            _admission: &'a FederationAdmission,
            _policy: S2sOutboxPolicy,
        ) -> anyhow::Result<()> {
            let receiver = self.result.lock().unwrap().take().unwrap();
            self.entered.notify_one();
            receiver.await.unwrap()
        }
    }

    fn gated_service() -> (
        FederationOutboxService<GatedRepository>,
        mpsc::Receiver<()>,
        Arc<Notify>,
        oneshot::Sender<anyhow::Result<()>>,
    ) {
        let (send, receive) = oneshot::channel();
        let entered = Arc::new(Notify::new());
        let repository = GatedRepository {
            entered: Arc::clone(&entered),
            result: Arc::new(Mutex::new(Some(receive))),
        };
        let (service, wake) = FederationOutboxService::channel(
            repository,
            S2sOutboxPolicy::new(300, 100, 1_000_000, 100),
            Arc::new(NoComponents),
            HashSet::new(),
        );
        (service, wake, entered, send)
    }

    #[tokio::test]
    async fn successful_commit_wakes_only_after_repository_completes() {
        let (service, mut wake, entered, finish) = gated_service();
        let task = tokio::spawn(async move {
            service
                .admit(FederationAdmission::server_assigned(
                    "remote.example",
                    "<message/>".into(),
                ))
                .await
        });
        entered.notified().await;
        assert!(wake.try_recv().is_err());
        finish.send(Ok(())).unwrap();
        assert_eq!(task.await.unwrap(), FederationAdmissionOutcome::Admitted);
        assert!(wake.try_recv().is_ok());
    }

    #[tokio::test]
    async fn failed_enqueue_never_wakes() {
        let (service, mut wake, entered, finish) = gated_service();
        let task = tokio::spawn(async move {
            service
                .admit(FederationAdmission::server_assigned(
                    "remote.example",
                    "<message/>".into(),
                ))
                .await
        });
        entered.notified().await;
        finish.send(Err(anyhow::anyhow!("rejected"))).unwrap();
        assert_eq!(
            task.await.unwrap(),
            FederationAdmissionOutcome::Rejected(FederationAdmissionRejection::Unavailable)
        );
        assert!(wake.try_recv().is_err());
    }

    #[tokio::test]
    async fn every_admission_is_checked_against_its_own_budget() {
        #[derive(Clone, Default)]
        struct Policies(Arc<Mutex<Vec<S2sOutboxPolicy>>>);
        impl FederationOutboxRepository for Policies {
            async fn enqueue<'a>(
                &'a self,
                _admission: &'a FederationAdmission,
                policy: S2sOutboxPolicy,
            ) -> anyhow::Result<()> {
                self.0.lock().unwrap().push(policy);
                Ok(())
            }
        }
        let repository = Policies::default();
        let policy = S2sOutboxPolicy::new(86_400, 100, 1_000_000, 100);
        let (service, _wake) = FederationOutboxService::channel(
            repository.clone(),
            policy,
            Arc::new(NoComponents),
            HashSet::new(),
        );
        let stanza =
            || FederationAdmission::server_assigned("remote.example", "<message/>".to_owned());
        for admission in [stanza(), stanza().budget(OutboxBudget::PeerDelivery)] {
            assert!(service.admit(admission).await.is_admitted());
        }
        assert!(service.admit_peer_reply(stanza()).await.is_admitted());
        assert_eq!(
            *repository.0.lock().unwrap(),
            [
                policy,
                policy.for_peer_deliveries(),
                policy.for_peer_replies()
            ]
        );
    }

    #[test]
    fn enqueue_errors_classify_into_typed_rejections() {
        use northstar_federation_core::{S2sOutboxCapacityExceeded, S2sOutboxInvalidAdmission};
        for (scope, expected) in [
            (
                S2sOutboxCapacityExceeded::PerDomain,
                FederationAdmissionRejection::DomainQuotaExceeded,
            ),
            (
                S2sOutboxCapacityExceeded::Global,
                FederationAdmissionRejection::QuotaExceeded,
            ),
        ] {
            let quota = anyhow::Error::new(scope).context("enqueue");
            assert_eq!(FederationAdmissionRejection::classify(&quota), expected);
        }
        let invalid = anyhow::Error::new(S2sOutboxInvalidAdmission("bad target"));
        assert_eq!(
            FederationAdmissionRejection::classify(&invalid),
            FederationAdmissionRejection::Invalid
        );
        assert_eq!(
            FederationAdmissionRejection::classify(&anyhow::anyhow!("pool closed")),
            FederationAdmissionRejection::Unavailable
        );
    }
}
