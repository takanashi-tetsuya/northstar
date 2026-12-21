//! Fixtures for the fault-race tests in northstar-db-it: the real health
//! state machine and its direct-commit gate, the admission bound to an exact
//! process authority claimed in PostgreSQL, and the revocation authority, all
//! without Redis. A test injects the control-plane failure the Redis client
//! or the PubSub listener would report and drives the recovery that the
//! maintenance pass would run.

use super::*;
use northstar_security::cluster_bus::ClusterFailurePolicy;

/// The health state an operator would read from the readiness probe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClusterHealthState {
    Disabled,
    Reconciling,
    Healthy,
    FailClosed,
    DurableDirectOnly,
    ShutdownRequired,
}

impl ClusterHealthState {
    fn from_raw(state: u8) -> Self {
        match state {
            CLUSTER_DISABLED => Self::Disabled,
            CLUSTER_RECONCILING => Self::Reconciling,
            CLUSTER_HEALTHY => Self::Healthy,
            CLUSTER_FAIL_CLOSED => Self::FailClosed,
            CLUSTER_DURABLE_DIRECT_ONLY => Self::DurableDirectOnly,
            CLUSTER_SHUTDOWN_REQUIRED => Self::ShutdownRequired,
            other => panic!("invalid cluster health state {other}"),
        }
    }
}

/// What one maintenance recovery attempt achieved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClusterRecoveryAttempt {
    /// A direct commit turn was active; the transition waits for it.
    DeferredForDirectCommits,
    Complete,
}

pub struct ClusterHealthFixture {
    health: Arc<ClusterHealth>,
    listener_rotation: Arc<tokio::sync::Notify>,
    policy: ClusterFailurePolicy,
}

impl ClusterHealthFixture {
    /// An enabled cluster whose initial listener self-loop confirmed, so its
    /// startup reconciliation completed.
    pub fn healthy(policy: ClusterFailurePolicy) -> Self {
        let health = Arc::new(ClusterHealth::enabled());
        let (generation, rotation_epoch) = health.begin_listener_attempt();
        confirm_listener_generation(&health, generation, rotation_epoch)
            .expect("initial listener confirmation completes startup reconciliation");
        let fixture = Self {
            health,
            listener_rotation: Arc::new(tokio::sync::Notify::new()),
            policy,
        };
        assert_eq!(fixture.state(), ClusterHealthState::Healthy);
        fixture
    }

    /// The admission the message adapters receive, bound to `authority`.
    pub fn admission(&self, authority: ClusterReadinessAuthority) -> ClusterAdmission {
        ClusterAdmission {
            health: Arc::clone(&self.health),
            direct_authority: Some(authority),
        }
    }

    /// The failure a Redis command reports (`record_control_plane_failure`).
    pub fn redis_command_failed(&self, error: &anyhow::Error) {
        record_cluster_failure(
            &self.health,
            &self.listener_rotation,
            true,
            Some(self.policy),
            ClusterFailureClass::RedisCommand,
            error,
        );
    }

    /// The state admission decisions observe, including a pending transition.
    pub fn state(&self) -> ClusterHealthState {
        ClusterHealthState::from_raw(self.health.effective_state())
    }

    /// The published state, which a pending transition has not replaced yet.
    pub fn published_state(&self) -> ClusterHealthState {
        ClusterHealthState::from_raw(self.health.state.load(Ordering::Acquire))
    }

    pub fn transition_pending(&self) -> bool {
        self.health.transition_pending()
    }

    pub fn readiness_error(&self) -> Option<String> {
        cluster_readiness_error(&self.health)
    }

    /// One maintenance recovery: begin reconciliation, re-establish the
    /// listener generation the failure required, then complete.
    pub fn recover(&self) -> Result<ClusterRecoveryAttempt> {
        let Some(rotation_epoch) = begin_cluster_reconciliation(&self.health, true)? else {
            return Ok(ClusterRecoveryAttempt::DeferredForDirectCommits);
        };
        let (generation, listener_epoch) = self.health.begin_listener_attempt();
        anyhow::ensure!(
            listener_epoch == rotation_epoch,
            "a failure invalidated the recovery"
        );
        confirm_listener_generation(&self.health, generation, rotation_epoch)?;
        Ok(
            match complete_cluster_reconciliation(&self.health, rotation_epoch)? {
                ReconciliationOutcome::Complete => ClusterRecoveryAttempt::Complete,
                ReconciliationOutcome::DeferredForDirectCommits => {
                    ClusterRecoveryAttempt::DeferredForDirectCommits
                }
                ReconciliationOutcome::WaitingForInitialListener => {
                    anyhow::bail!("recovery waited for the initial listener")
                }
            },
        )
    }

    /// The revocation worker's authority for one claimed process instance.
    pub fn revocation_authority(
        &self,
        authority: &ClusterReadinessAuthority,
        notify: Arc<tokio::sync::Notify>,
    ) -> ClusterRevocationAuthority {
        ClusterRevocationAuthority {
            domain: authority.key_identity.xmpp_domain.clone(),
            node_id: authority.instance_node_id.clone(),
            instance_uuid: authority.instance_uuid,
            instance_epoch: Arc::new(AtomicI64::new(authority.instance_epoch)),
            notify,
            enabled: true,
            failure_policy: Some(self.policy),
            health: Arc::clone(&self.health),
            listener_rotation: Arc::clone(&self.listener_rotation),
        }
    }
}
