//! A committed reservation, then one transaction owning report/appeal
//! authorization, one-use proof, mutation and replay.
use anyhow::Result;
use northstar_abuse_application::guard::{AbuseGuard, TransactionalGuardOutcome};
use northstar_abuse_policy::AbuseAction;
use northstar_operations_application::reports::*;
use northstar_operations_core::api_mutations::*;
use sqlx::{PgPool, Postgres, Transaction};
use std::sync::Arc;

#[derive(Clone)]
pub struct PostgresReportRepository {
    pool: PgPool,
    keyring: Arc<northstar_operations_postgres::api_control::ApiControlKeyring>,
    abuse: Arc<AbuseGuard>,
}
enum MutationStart<'a> {
    Ready(
        Transaction<'a, Postgres>,
        northstar_operations_postgres::api_control::IdempotencyLease,
    ),
    Finished(ApiMutationOutcome<ReportCommit>),
}
impl PostgresReportRepository {
    pub fn new(
        pool: PgPool,
        keyring: Arc<northstar_operations_postgres::api_control::ApiControlKeyring>,
        abuse: Arc<AbuseGuard>,
    ) -> Self {
        Self {
            pool,
            keyring,
            abuse,
        }
    }
    async fn start(
        &self,
        admission: &UserMutationAdmission<'_>,
        action: AbuseAction,
    ) -> Result<MutationStart<'_>> {
        // The reservation commits on its own: the proof, the evidence locks
        // and the report itself never run under the cluster-wide idempotency
        // capacity lock (C17-01).
        let mut reserve = self.pool.begin().await?;
        if !self.authorize(&mut reserve, admission).await? {
            reserve.rollback().await?;
            return Ok(MutationStart::Finished(ApiMutationOutcome::Rejected(
                ApiMutationRejection::Unauthorized,
            )));
        }
        let lease =
            match northstar_operations_postgres::idempotency_reservation::commit_reservation(
                &self.keyring,
                reserve,
                &admission.idempotency,
            )
            .await?
            {
                Ok(lease) => lease,
                Err(exit) => return Ok(MutationStart::Finished(exit.outcome())),
            };
        let outcome = match self.resume(admission, action, &lease).await {
            Ok(Ok(tx)) => return Ok(MutationStart::Ready(tx, lease)),
            Ok(Err(outcome)) => Ok(outcome),
            Err(error) => Err(error),
        };
        northstar_operations_postgres::idempotency_reservation::settle(&self.pool, &lease, outcome)
            .await
            .map(MutationStart::Finished)
    }
    /// Open the mutation transaction: authorize again, resume the reserved
    /// lease and pass the one-use anti-abuse gate unless an earlier attempt
    /// committed its marker.
    async fn resume(
        &self,
        admission: &UserMutationAdmission<'_>,
        action: AbuseAction,
        lease: &northstar_operations_postgres::api_control::IdempotencyLease,
    ) -> Result<Result<Transaction<'_, Postgres>, ApiMutationOutcome<ReportCommit>>> {
        let mut tx = self.pool.begin().await?;
        if !self.authorize(&mut tx, admission).await? {
            tx.rollback().await?;
            return Ok(Err(ApiMutationOutcome::Rejected(
                ApiMutationRejection::Unauthorized,
            )));
        }
        if !northstar_operations_postgres::idempotency_reservation::resume_reservation_in_tx(
            &mut tx,
            lease,
            &admission.idempotency,
        )
        .await?
        {
            tx.rollback().await?;
            return Ok(Err(ApiMutationOutcome::Rejected(
                northstar_operations_postgres::idempotency_reservation::taken_over(),
            )));
        }
        if !lease.guard_verified {
            match northstar_abuse_postgres::transaction::verify_in_tx(
                &mut tx,
                &self.abuse,
                action,
                admission.subject,
                admission.actors,
                admission.proof,
                Some(admission.intent),
            )
            .await?
            {
                TransactionalGuardOutcome::Allowed => {
                    anyhow::ensure!(
                        northstar_operations_postgres::api_control::mark_idempotency_guard_verified_in_tx(&mut tx, lease).await?,
                        "report/appeal idempotency guard lease changed"
                    );
                }
                TransactionalGuardOutcome::DeniedNeedsCommit(error) => {
                    let response = guard_denial_response(error)?;
                    let result = self
                        .finish(tx, lease, response, ReportEffect::RateLimited)
                        .await?;
                    return Ok(Err(result));
                }
            }
        }
        Ok(Ok(tx))
    }
    async fn authorize(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        admission: &UserMutationAdmission<'_>,
    ) -> Result<bool> {
        let actor = &admission.authority;
        northstar_auth_postgres::users::authorize_user_in_tx(
            tx,
            actor.user_id,
            actor.auth_generation,
            actor.session_token,
        )
        .await
    }
    async fn finish(
        &self,
        mut tx: Transaction<'_, Postgres>,
        lease: &northstar_operations_postgres::api_control::IdempotencyLease,
        response: StoredApiResponse,
        effect: ReportEffect,
    ) -> Result<ApiMutationOutcome<ReportCommit>> {
        anyhow::ensure!(
            northstar_operations_postgres::api_mutations::persist_response_in_tx(
                &self.keyring,
                &mut tx,
                lease,
                &response
            )
            .await?,
            "report/appeal idempotency lease changed"
        );
        tx.commit().await?;
        Ok(ApiMutationOutcome::Committed(ReportCommit {
            response,
            effect,
        }))
    }
}
impl ReportRepository for PostgresReportRepository {
    async fn create_report(
        &self,
        command: ReportCommand<'_>,
    ) -> Result<ApiMutationOutcome<ReportCommit>> {
        let (mut tx, lease) = match self.start(&command.admission, AbuseAction::Report).await? {
            MutationStart::Ready(tx, lease) => (tx, lease),
            MutationStart::Finished(result) => return Ok(result),
        };
        let outcome = async {
            let content = match command.content {
                Ok(content) => content,
                Err(message) => {
                    return self
                        .finish(
                            tx,
                            &lease,
                            error_response(400, "bad_request", message)?,
                            ReportEffect::None,
                        )
                        .await
                }
            };
            let result = northstar_operations_postgres::reports::create_report_in_tx(
                &mut tx,
                command.admission.authority.user_id,
                command.admission.authority.session_token,
                &content.reported_jid,
                content.category,
                content.description,
                &content.evidence,
                Some(lease.request_id),
            )
            .await;
            let id = match result {
                Ok(id) => id,
                Err(
                    northstar_operations_postgres::reports::ReportCreateError::InvalidEvidence(_),
                ) => {
                    return self
                        .finish(
                            tx,
                            &lease,
                            error_response(400, "bad_request", "report evidence is invalid")?,
                            ReportEffect::None,
                        )
                        .await
                }
                Err(northstar_operations_postgres::reports::ReportCreateError::Internal(error)) => {
                    return Err(error)
                }
            };
            self.finish(
                tx,
                &lease,
                StoredApiResponse::json(201, serde_json::json!({"id":id,"status":"submitted"}))?,
                ReportEffect::ReportCreated,
            )
            .await
        }
        .await;
        northstar_operations_postgres::idempotency_reservation::settle(&self.pool, &lease, outcome)
            .await
    }
    async fn create_appeal(
        &self,
        command: AppealCommand<'_>,
    ) -> Result<ApiMutationOutcome<ReportCommit>> {
        let (mut tx, lease) = match self.start(&command.admission, AbuseAction::Appeal).await? {
            MutationStart::Ready(tx, lease) => (tx, lease),
            MutationStart::Finished(result) => return Ok(result),
        };
        let outcome = async {
            let reason = match command.reason {
                Ok(reason) => reason,
                Err(message) => {
                    return self
                        .finish(
                            tx,
                            &lease,
                            error_response(400, "bad_request", message)?,
                            ReportEffect::None,
                        )
                        .await
                }
            };
            let id = match northstar_operations_postgres::reports::create_appeal_in_tx(
                &mut tx,
                command.report_id,
                command.admission.authority.user_id,
                command.admission.authority.session_token,
                reason,
                Some(lease.request_id),
            )
            .await
            {
                Ok(id) => id,
                Err(
                    error @ northstar_operations_postgres::reports::AppealCreateError::Conflict,
                ) => {
                    return self
                        .finish(
                            tx,
                            &lease,
                            error_response(409, "conflict", &error.to_string())?,
                            ReportEffect::None,
                        )
                        .await
                }
                Err(northstar_operations_postgres::reports::AppealCreateError::Internal(error)) => {
                    return Err(error)
                }
            };
            self.finish(
                tx,
                &lease,
                StoredApiResponse::json(201, serde_json::json!({"id":id,"status":"submitted"}))?,
                ReportEffect::AppealCreated,
            )
            .await
        }
        .await;
        northstar_operations_postgres::idempotency_reservation::settle(&self.pool, &lease, outcome)
            .await
    }
}
