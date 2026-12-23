//! Durable REST login: idempotency, abuse admission, verifier work, and
//! session publication. Password work occurs outside SQL transactions. A
//! completed key replays its recorded response before admission or password
//! work.
use anyhow::{anyhow, Result};
use northstar_abuse_application::guard::{AbuseGuard, TransactionalGuardOutcome};
use northstar_abuse_policy::AbuseAction;
use northstar_auth_application::http_login::{
    HttpLoginOutcome, HttpLoginPolicy, HttpLoginRepository, HttpLoginRequest, LoginFailureMetrics,
};
use northstar_auth_core as auth;
use northstar_operations_core::api_mutations::{json_replay_headers, StoredApiResponse};
use serde::Serialize;
use sqlx::{PgPool, Postgres, Transaction};
use std::{collections::BTreeMap, sync::Arc};
use zeroize::Zeroize;

#[derive(Clone)]
pub struct PostgresHttpLoginRepository {
    pool: PgPool,
    abuse: Arc<AbuseGuard>,
    api_control: Arc<northstar_operations_postgres::api_control::ApiControlKeyring>,
    policy: HttpLoginPolicy,
    metrics: Arc<dyn LoginFailureMetrics>,
    issuance: auth::IssuanceEntropy,
    issuer: northstar_auth_postgres::issuance::AuthIssuer,
}

impl PostgresHttpLoginRepository {
    pub fn new(
        pool: PgPool,
        abuse: Arc<AbuseGuard>,
        api_control: Arc<northstar_operations_postgres::api_control::ApiControlKeyring>,
        policy: HttpLoginPolicy,
        metrics: Arc<dyn LoginFailureMetrics>,
    ) -> Self {
        Self {
            pool,
            abuse,
            api_control,
            policy,
            metrics,
            issuance: auth::IssuanceEntropy::default(),
            issuer: northstar_auth_postgres::issuance::AuthIssuer::same_connection(),
        }
    }

    /// Issues the API session and SCRAM upgrade grants of a REST login
    /// (migration 0239) through `issuer`, in production the dedicated
    /// `northstar_auth` pool.
    pub fn with_auth_issuer(
        mut self,
        issuer: northstar_auth_postgres::issuance::AuthIssuer,
    ) -> Self {
        self.issuer = issuer;
        self
    }

    /// Draws the API sessions this repository issues from `issuance` instead
    /// of the operating system (C8-17).
    pub fn with_issuance_entropy(mut self, issuance: auth::IssuanceEntropy) -> Self {
        self.issuance = issuance;
        self
    }

    async fn yield_lease(
        &self,
        lease: &northstar_operations_postgres::api_control::IdempotencyLease,
    ) -> Result<HttpLoginOutcome> {
        if northstar_operations_postgres::api_control::yield_idempotency_lease(&self.pool, lease)
            .await?
        {
            Ok(HttpLoginOutcome::BackendUnavailable)
        } else {
            Ok(HttpLoginOutcome::LeaseLost)
        }
    }

    async fn complete_failure(
        &self,
        mut tx: Transaction<'_, Postgres>,
        lease: &northstar_operations_postgres::api_control::IdempotencyLease,
        actors: &[String],
        attempt_already_recorded: bool,
    ) -> Result<HttpLoginOutcome> {
        if !attempt_already_recorded {
            northstar_abuse_postgres::transaction::record_failure_in_tx(
                &mut tx,
                &self.abuse,
                AbuseAction::Login,
                actors,
            )
            .await?;
        }
        if !northstar_operations_postgres::api_control::mark_idempotency_guard_verified_in_tx(
            &mut tx, lease,
        )
        .await?
        {
            return Ok(HttpLoginOutcome::LeaseLost);
        }
        let body = serde_json::to_vec(&serde_json::json!({
            "error": {"code": "unauthorized", "message": "authentication required"}
        }))?;
        let mut headers = json_replay_headers();
        headers.insert(
            "www-authenticate".to_owned(),
            "Bearer realm=\"northstar\"".to_owned(),
        );
        if !northstar_operations_postgres::api_control::complete_idempotency_in_tx(
            &self.api_control,
            &mut tx,
            lease,
            401,
            &headers,
            &body,
        )
        .await?
        {
            return Err(anyhow!("login failure idempotency lease changed"));
        }
        tx.commit().await?;
        Ok(HttpLoginOutcome::Committed(StoredApiResponse {
            status: 401,
            headers,
            body,
            replay_resource_id: None,
        }))
    }

    /// The login behind a reserved lease. An error leaves the lease to the
    /// caller, which gives it back.
    async fn login_with_lease(
        &self,
        request: &HttpLoginRequest<'_>,
        lease: &northstar_operations_postgres::api_control::IdempotencyLease,
    ) -> Result<HttpLoginOutcome> {
        use HttpLoginOutcome as Outcome;
        let mut proof_recorded_attempt = false;
        if !lease.guard_verified {
            let mut guard_tx = self.pool.begin().await?;
            if !northstar_operations_postgres::api_control::resume_idempotency_lease_in_tx(
                &mut guard_tx,
                lease,
                request.idempotency.lease_seconds,
            )
            .await?
            {
                guard_tx.rollback().await?;
                return Ok(Outcome::LeaseLost);
            }
            let requirement = northstar_abuse_postgres::transaction::advance_requirement_in_tx(
                &mut guard_tx,
                &self.abuse,
                AbuseAction::Login,
                request.actors,
            )
            .await?;
            if requirement.work_factor > 1 || requirement.retry_after_seconds > 0 {
                if request.proof.is_none() {
                    if !northstar_operations_postgres::api_control::abandon_idempotency_lease_in_tx(
                        &mut guard_tx,
                        lease,
                    )
                    .await?
                    {
                        guard_tx.rollback().await?;
                        return Ok(Outcome::LeaseLost);
                    }
                    guard_tx.commit().await?;
                    return Ok(Outcome::AbuseDenied(
                        northstar_abuse_policy::GuardError::Required(requirement),
                    ));
                }
                match northstar_abuse_postgres::transaction::verify_in_tx(
                    &mut guard_tx,
                    &self.abuse,
                    AbuseAction::Login,
                    request.subject,
                    request.actors,
                    request.proof,
                    Some(request.intent),
                )
                .await?
                {
                    TransactionalGuardOutcome::Allowed => {
                        proof_recorded_attempt = true;
                        if !northstar_operations_postgres::api_control::mark_idempotency_guard_verified_in_tx(&mut guard_tx, lease).await? {
                            guard_tx.rollback().await?;
                            return Ok(Outcome::LeaseLost);
                        }
                    }
                    TransactionalGuardOutcome::DeniedNeedsCommit(error) => {
                        if !northstar_operations_postgres::api_control::abandon_idempotency_lease_in_tx(&mut guard_tx, lease).await? {
                            guard_tx.rollback().await?;
                            return Ok(Outcome::LeaseLost);
                        }
                        guard_tx.commit().await?;
                        return Ok(Outcome::AbuseDenied(error));
                    }
                }
            }
            guard_tx.commit().await?;
        }

        // The reservation and guard transactions have committed before
        // bounded real/dummy Argon2 work begins.
        let prepared = match northstar_auth_postgres::users::prepare_login(
            &self.pool,
            request.username,
            request.password,
            self.policy.scram_iterations,
            self.policy.scram_sha1_enabled,
        )
        .await
        {
            Ok(prepared) => prepared,
            Err(error) if northstar_security::password_work::is_overloaded(&error) => {
                if !northstar_operations_postgres::api_control::yield_idempotency_lease(
                    &self.pool, lease,
                )
                .await?
                {
                    return Ok(Outcome::LeaseLost);
                }
                return Ok(Outcome::PasswordWorkOverloaded);
            }
            Err(error) if auth::is_password_verifier_integrity_error(&error) => {
                self.metrics.record_authentication_backend_failure();
                tracing::error!(
                    ?error,
                    "REST login stored verifier failed integrity validation"
                );
                None
            }
            Err(error) => {
                if !northstar_operations_postgres::api_control::yield_idempotency_lease(
                    &self.pool, lease,
                )
                .await?
                {
                    return Ok(Outcome::LeaseLost);
                }
                tracing::error!(
                    integrity_failure = auth::is_password_verifier_integrity_error(&error),
                    ?error,
                    "REST login verifier backend failed"
                );
                return Ok(Outcome::BackendUnavailable);
            }
        };
        let Some(prepared) = prepared else {
            let mut tx = self.pool.begin().await?;
            if !northstar_operations_postgres::api_control::resume_idempotency_lease_in_tx(
                &mut tx,
                lease,
                request.idempotency.lease_seconds,
            )
            .await?
            {
                tx.rollback().await?;
                return Ok(Outcome::LeaseLost);
            }
            return self
                .complete_failure(
                    tx,
                    lease,
                    request.actors,
                    lease.guard_verified || proof_recorded_attempt,
                )
                .await;
        };
        let user_id = prepared.user.id;
        let username = prepared.user.username.clone();
        let is_admin = prepared.user.is_admin;
        let auth_generation = prepared.user.auth_generation;
        let mut tx = self.pool.begin().await?;
        if !northstar_operations_postgres::api_control::resume_idempotency_lease_in_tx(
            &mut tx,
            lease,
            request.idempotency.lease_seconds,
        )
        .await?
        {
            tx.rollback().await?;
            return Ok(Outcome::LeaseLost);
        }
        let login_applied = match northstar_auth_postgres::users::apply_prepared_login_in_tx(
            &mut tx,
            &self.issuer,
            prepared,
        )
        .await
        {
            Ok(applied) => applied,
            Err(error) => {
                tx.rollback().await?;
                let yielded = self.yield_lease(lease).await?;
                if matches!(yielded, Outcome::LeaseLost) {
                    return Ok(yielded);
                }
                tracing::error!(?error, user_id = %user_id, "REST login publication backend failed");
                return Ok(Outcome::BackendUnavailable);
            }
        };
        if !login_applied {
            return self
                .complete_failure(
                    tx,
                    lease,
                    request.actors,
                    lease.guard_verified || proof_recorded_attempt,
                )
                .await;
        }
        if !northstar_operations_postgres::api_control::bind_idempotency_actor_in_tx(
            &mut tx, lease, user_id,
        )
        .await?
        {
            return Err(anyhow!("login idempotency ownership changed"));
        }
        let created_session = northstar_auth_postgres::users::create_api_session_in_tx(
            &mut tx,
            &self.issuance,
            &self.issuer,
            user_id,
            auth_generation,
            self.policy.session_ttl_hours,
            Some(lease.request_id),
        )
        .await?;
        if !northstar_operations_postgres::api_control::bind_idempotency_session_in_tx(
            &mut tx,
            lease,
            created_session.id,
            &created_session.token_hash,
            auth_generation,
            created_session.expires_at,
        )
        .await?
        {
            return Err(anyhow!("login replay session binding changed"));
        }
        let session = LoginSessionResponse {
            token: created_session.token,
            jid: format!("{}@{}", username, self.policy.domain),
            is_admin,
        };
        let body = serde_json::to_vec(&session)?;
        let headers: BTreeMap<String, String> = json_replay_headers();
        if !northstar_operations_postgres::api_control::complete_idempotency_in_tx(
            &self.api_control,
            &mut tx,
            lease,
            200,
            &headers,
            &body,
        )
        .await?
        {
            return Err(anyhow!("login idempotency lease changed"));
        }
        tx.commit().await?;
        Ok(Outcome::Committed(StoredApiResponse {
            status: 200,
            headers,
            body,
            replay_resource_id: None,
        }))
    }
}

#[derive(Serialize)]
struct LoginSessionResponse {
    token: String,
    jid: String,
    is_admin: bool,
}
impl Drop for LoginSessionResponse {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

impl HttpLoginRepository for PostgresHttpLoginRepository {
    async fn record_invalid_login(&self, actors: &[String]) -> Result<()> {
        self.abuse
            .record_failure(AbuseAction::Login, actors)
            .await
            .map(drop)
    }

    async fn login(&self, request: HttpLoginRequest<'_>) -> Result<HttpLoginOutcome> {
        use HttpLoginOutcome as Outcome;
        let mut reserve_tx = self.pool.begin().await?;
        let lease = match northstar_operations_postgres::api_control::acquire_idempotency_in_tx(
            &self.api_control,
            &mut reserve_tx,
            &request.idempotency,
        )
        .await?
        {
            northstar_operations_postgres::api_control::IdempotencyAcquire::Acquired(lease) => {
                reserve_tx.commit().await?;
                lease
            }
            // The acquisition authorized this replay: the stored fingerprint
            // covers the password-bearing body and the exact session it
            // recorded is still live. The replay returns those historical
            // bytes; repeating the password proof could not authorize them
            // and could only add overload or backend failures (C8-06).
            northstar_operations_postgres::api_control::IdempotencyAcquire::Replay(replay) => {
                reserve_tx.commit().await?;
                return Ok(Outcome::Replay(replay));
            }
            northstar_operations_postgres::api_control::IdempotencyAcquire::FingerprintConflict
            | northstar_operations_postgres::api_control::IdempotencyAcquire::RotationConflict => {
                reserve_tx.rollback().await?;
                return Ok(Outcome::IdempotencyConflict);
            }
            northstar_operations_postgres::api_control::IdempotencyAcquire::ReplayInvalidated => {
                reserve_tx.rollback().await?;
                return Ok(Outcome::ReplayInvalidated);
            }
            northstar_operations_postgres::api_control::IdempotencyAcquire::Busy {
                retry_after_seconds,
            } => {
                reserve_tx.rollback().await?;
                return Ok(Outcome::Busy(retry_after_seconds));
            }
            northstar_operations_postgres::api_control::IdempotencyAcquire::CapacityLimited {
                retry_after_seconds,
            } => {
                reserve_tx.rollback().await?;
                return Ok(Outcome::CapacityLimited(retry_after_seconds));
            }
            northstar_operations_postgres::api_control::IdempotencyAcquire::InProgress {
                retry_after_seconds,
            } => {
                reserve_tx.rollback().await?;
                return Ok(Outcome::InProgress(retry_after_seconds));
            }
        };
        let outcome = self.login_with_lease(&request, &lease).await;
        northstar_operations_postgres::idempotency_reservation::yield_after_failure(
            &self.pool, &lease, outcome,
        )
        .await
    }
}
