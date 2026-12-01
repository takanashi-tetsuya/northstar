//! Capabilities needed to finish a committed account deletion and retry it.

use super::AccountDeletionRecoveryTelemetry;
use anyhow::Result;
use northstar_auth_application::account::{
    AccountRepository, AccountService, DeleteQuiesced, DeletionClaim, DeletionRecoveryJob,
};
use northstar_roster_core::{DeletedAccountFanout, DeletedAccountFanoutPorts};
use std::{future::Future, sync::Arc};
use uuid::Uuid;

/// Infrastructure reached by account removal; repositories remain generic
/// application ports. The deleting transaction committed the remote
/// cancellations to the durable S2S outbox (C9-04); the fanout ports reach
/// the exact local contact incarnations it captured.
pub trait AccountDeletionRecoveryPorts: DeletedAccountFanoutPorts + 'static {
    fn revoke_sm(&self, user_id: Uuid) -> impl Future<Output = Result<usize>> + Send;
    fn disconnect_account(&self, user_id: Uuid, bare_jid: &str) -> impl Future<Output = ()> + Send;
}

pub struct AccountDeletionRecoveryContext<R, P> {
    accounts: AccountService<R>,
    ports: P,
    metrics: Arc<northstar_telemetry::metrics::Metrics>,
    domain: String,
}

impl<R: AccountRepository, P: AccountDeletionRecoveryPorts> AccountDeletionRecoveryContext<R, P> {
    pub fn new(
        accounts: AccountService<R>,
        ports: P,
        metrics: Arc<northstar_telemetry::metrics::Metrics>,
        domain: String,
    ) -> Self {
        Self {
            accounts,
            ports,
            metrics,
            domain,
        }
    }

    pub fn local_domain(&self) -> &str {
        &self.domain
    }

    pub fn telemetry(&self) -> AccountDeletionRecoveryTelemetry<'_> {
        AccountDeletionRecoveryTelemetry::new(
            &self.metrics.account_deletion_recovery_success_total,
            &self.metrics.account_deletion_recovery_failures_total,
            &self.metrics.account_deletion_recovery_lease_losses_total,
        )
    }

    pub async fn claim(&self) -> Result<Vec<DeletionRecoveryJob>> {
        self.accounts
            .claim_deletion_recovery(16, super::DELETION_LEASE_SECONDS)
            .await
    }

    pub async fn claim_one(&self, user_id: Uuid) -> Result<DeletionClaim> {
        self.accounts
            .claim_deletion(user_id, super::DELETION_LEASE_SECONDS)
            .await
    }

    pub async fn renew(&self, job: &DeletionRecoveryJob) -> Result<bool> {
        self.accounts
            .renew_deletion_lease(job, super::DELETION_LEASE_SECONDS)
            .await
    }

    pub async fn release(&self, job: &DeletionRecoveryJob) -> Result<bool> {
        self.accounts
            .release_deletion_recovery(job, "finalization-failed")
            .await
    }

    pub async fn revoke_sm(&self, user_id: Uuid) -> Result<usize> {
        self.ports.revoke_sm(user_id).await
    }

    pub async fn delete_quiesced(&self, job: &DeletionRecoveryJob) -> Result<DeleteQuiesced> {
        self.accounts.delete_quiesced(job).await
    }

    /// Deliver what a committed deletion owes its local contacts.
    pub async fn deliver_fanout(&self, fanout: &DeletedAccountFanout) {
        fanout.deliver(&self.ports).await;
    }

    pub async fn disconnect_account(&self, user_id: Uuid, bare_jid: &str) {
        self.ports.disconnect_account(user_id, bare_jid).await;
    }
}
