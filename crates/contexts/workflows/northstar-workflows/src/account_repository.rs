//! Atomic account registration, credential mutation and deletion persistence.
use crate::account_lifecycle::LeasedDeletion;
use anyhow::{Context, Result};
use northstar_abuse_application::guard::AbuseGuard;
use northstar_auth_application::account::*;
use sqlx::PgPool;
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroize;

mod http_registration;
mod registration;

/// The account adapter with the workflows' roster transaction steps.
pub type WorkflowAccountRepository =
    PostgresAccountRepository<crate::roster::WorkflowRosterEffects>;

#[derive(Clone)]
pub struct PostgresAccountRepository<E> {
    pool: PgPool,
    domain: String,
    abuse: Arc<AbuseGuard>,
    api_control: Option<Arc<northstar_operations_postgres::api_control::ApiControlKeyring>>,
    effects: E,
    deletion_federation: Option<crate::account_lifecycle::AccountDeletionFederation>,
    lifecycle: northstar_auth_core::LifecycleEntropy,
    /// Grants each registration (migration 0242).
    auth_issuer: northstar_auth_postgres::issuance::AuthIssuer,
}
impl<E> PostgresAccountRepository<E> {
    pub fn new(pool: PgPool, domain: String, abuse: Arc<AbuseGuard>, effects: E) -> Self {
        Self {
            pool,
            domain,
            abuse,
            api_control: None,
            effects,
            deletion_federation: None,
            lifecycle: northstar_auth_core::LifecycleEntropy::default(),
            auth_issuer: northstar_auth_postgres::issuance::AuthIssuer::same_connection(),
        }
    }

    /// Where registration grants come from (migration 0242). The default
    /// issues on the registering connection, which only a login that may
    /// execute every partition (development, tests) can do.
    pub fn with_auth_issuer(
        mut self,
        issuer: northstar_auth_postgres::issuance::AuthIssuer,
    ) -> Self {
        self.auth_issuer = issuer;
        self
    }

    /// Where new account ids and deletion lease nonces come from. The
    /// default is the operating system CSPRNG (C9-17).
    pub fn with_lifecycle_entropy(
        mut self,
        lifecycle: northstar_auth_core::LifecycleEntropy,
    ) -> Self {
        self.lifecycle = lifecycle;
        self
    }

    /// Where account deletions federate their subscription cancellations.
    /// A repository without it refuses to finish a deletion.
    pub fn with_deletion_federation(
        mut self,
        federation: crate::account_lifecycle::AccountDeletionFederation,
    ) -> Self {
        self.deletion_federation = Some(federation);
        self
    }

    pub fn with_api_control(
        mut self,
        api_control: Arc<northstar_operations_postgres::api_control::ApiControlKeyring>,
    ) -> Self {
        self.api_control = Some(api_control);
        self
    }

    async fn yield_http_registration_lease(
        &self,
        lease: &northstar_operations_postgres::api_control::IdempotencyLease,
    ) -> Result<bool> {
        northstar_operations_postgres::api_control::yield_idempotency_lease(&self.pool, lease).await
    }
}
impl<E: northstar_roster_postgres::RosterTransactionEffects> AccountRepository
    for PostgresAccountRepository<E>
{
    async fn register_http(
        &self,
        request: HttpRegistrationRequest<'_>,
        policy: AccountPolicy,
    ) -> Result<HttpRegistrationOutcome> {
        self.register_http_body(request, policy).await
    }

    async fn verify_registration_guard(
        &self,
        request: RegistrationGuardRequest<'_>,
    ) -> Result<RegistrationGuardOutcome> {
        self.verify_registration_guard_body(request).await
    }

    async fn register(
        &self,
        request: RegistrationRequest<'_>,
        policy: AccountPolicy,
        password_work: northstar_security::password_work::PasswordWorkReservation,
    ) -> Result<RegistrationOutcome> {
        self.register_body(request, policy, password_work).await
    }

    async fn change_password(
        &self,
        request: PasswordChangeRequest<'_>,
        policy: AccountPolicy,
    ) -> Result<PasswordChangeOutcome> {
        match crate::account_lifecycle::change_password_guarded_v2(
            &self.pool,
            &self.abuse,
            request.subject,
            request.actors,
            request.proof,
            request.intent,
            request.user_id,
            request.expected_auth_generation,
            request.password,
            policy.scram_iterations,
            policy.scram_sha1_enabled,
            request.stream_credential,
        )
        .await
        {
            Ok(Ok(auth_generation_exclusive)) => Ok(PasswordChangeOutcome::Changed {
                auth_generation_exclusive,
            }),
            Ok(Err(error)) => Ok(PasswordChangeOutcome::AbuseDenied(
                error.requirement().clone(),
            )),
            Err(error) if northstar_security::password_work::is_overloaded(&error) => {
                Ok(PasswordChangeOutcome::PasswordWorkOverloaded)
            }
            Err(error) => Err(error).context("guarded password change failed"),
        }
    }

    async fn quiesce_for_deletion(
        &self,
        request: DeletionQuiesceRequest<'_>,
    ) -> Result<DeletionQuiesceOutcome> {
        match crate::account_lifecycle::begin_account_deletion_quiesce_guarded_v2(
            &self.pool,
            &self.abuse,
            request.subject,
            request.actors,
            request.proof,
            request.intent,
            request.user_id,
            request.expected_auth_generation,
        )
        .await?
        {
            Ok(crate::account_lifecycle::GuardedQuiesce::Quiesced) => {
                Ok(DeletionQuiesceOutcome::Quiesced)
            }
            Ok(crate::account_lifecycle::GuardedQuiesce::Missing) => {
                Ok(DeletionQuiesceOutcome::Missing)
            }
            Ok(crate::account_lifecycle::GuardedQuiesce::LastEnabledAdministrator) => {
                Ok(DeletionQuiesceOutcome::LastEnabledAdministrator)
            }
            Err(error) => Ok(DeletionQuiesceOutcome::AbuseDenied(
                error.requirement().clone(),
            )),
        }
    }

    async fn delete_quiesced(&self, job: &DeletionRecoveryJob) -> Result<DeleteQuiesced> {
        let federation = self
            .deletion_federation
            .as_ref()
            .context("account deletion federation is not configured")?;
        Ok(
            match crate::account_lifecycle::delete_user_with_roster_audited(
                &self.effects,
                &self.pool,
                job.user_id,
                job.claim_token(),
                &self.domain,
                serde_json::json!({"source":"xep-0077"}),
                federation,
            )
            .await?
            {
                LeasedDeletion::Deleted(removed) => DeleteQuiesced::Deleted(RemovedAccount {
                    fanout: removed.fanout,
                }),
                LeasedDeletion::Missing => DeleteQuiesced::Missing,
                LeasedDeletion::LeaseLost => DeleteQuiesced::LeaseLost,
                LeasedDeletion::CapacityBusy => DeleteQuiesced::CapacityBusy,
            },
        )
    }

    async fn claim_deletion(&self, user_id: Uuid, lease_seconds: i64) -> Result<DeletionClaim> {
        northstar_auth_postgres::account_deletion::claim_account_deletion_job_with(
            &self.pool,
            &self.lifecycle,
            user_id,
            lease_seconds,
        )
        .await
    }

    async fn renew_deletion_lease(
        &self,
        job: &DeletionRecoveryJob,
        lease_seconds: i64,
    ) -> Result<bool> {
        northstar_auth_postgres::account_deletion::renew_account_deletion_job(
            &self.pool,
            job,
            lease_seconds,
        )
        .await
    }

    async fn claim_deletion_recovery(
        &self,
        limit: i64,
        lease_seconds: i64,
    ) -> Result<Vec<DeletionRecoveryJob>> {
        northstar_auth_postgres::account_deletion::claim_account_deletion_jobs_with(
            &self.pool,
            &self.lifecycle,
            limit,
            lease_seconds,
        )
        .await
    }

    async fn release_deletion_recovery(
        &self,
        job: &DeletionRecoveryJob,
        error_code: &str,
    ) -> Result<bool> {
        northstar_auth_postgres::account_deletion::release_account_deletion_job(
            &self.pool, job, error_code,
        )
        .await
    }
}
