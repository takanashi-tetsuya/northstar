//! Shared transaction admission for administrative repository commands.
use anyhow::Result;
use northstar_operations_application::operations::{AdminMutationGate, AuthorizationPolicy};
use northstar_operations_core::api_mutations::*;
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Transaction};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone)]
pub struct AdminMutationStore {
    pool: PgPool,
    keyring: Arc<northstar_operations_postgres::api_control::ApiControlKeyring>,
    gate: Arc<dyn AdminMutationGate>,
}

pub enum AdminMutationStart<'a> {
    Ready(
        Transaction<'a, Postgres>,
        northstar_operations_postgres::api_control::IdempotencyLease,
    ),
    Finished(ApiMutationOutcome<StoredApiResponse>),
}
impl AdminMutationStore {
    pub fn new(
        pool: PgPool,
        keyring: Arc<northstar_operations_postgres::api_control::ApiControlKeyring>,
        gate: impl AdminMutationGate + 'static,
    ) -> Self {
        Self {
            pool,
            keyring,
            gate: Arc::new(gate),
        }
    }
    pub async fn start(
        &self,
        admission: &AdminMutationAdmission<'_>,
    ) -> Result<AdminMutationStart<'_>> {
        self.begin(admission, false).await
    }
    /// Start a command that changes an account's status or role. It takes the
    /// account-authority gate before revalidating the actor, so the actor's
    /// session and row locks follow the gate as in every other
    /// account-authority command; locking the actor first and waiting for the
    /// gate afterwards could deadlock with a command holding the gate.
    pub async fn start_account_authority(
        &self,
        admission: &AdminMutationAdmission<'_>,
    ) -> Result<AdminMutationStart<'_>> {
        self.begin(admission, true).await
    }
    async fn begin(
        &self,
        admission: &AdminMutationAdmission<'_>,
        account_authority: bool,
    ) -> Result<AdminMutationStart<'_>> {
        // The reservation commits on its own, so no administrator command
        // runs under the cluster-wide idempotency capacity lock (C17-01).
        // The account-authority gate serializes the commands themselves and
        // is taken only by the mutation transaction.
        let mut reserve = self.pool.begin().await?;
        if let Some(rejection) = self.admit(&mut reserve, admission, false).await? {
            reserve.rollback().await?;
            return Ok(AdminMutationStart::Finished(ApiMutationOutcome::Rejected(
                rejection,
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
                Err(exit) => return Ok(AdminMutationStart::Finished(exit.outcome())),
            };
        match self.resume(admission, account_authority, &lease).await {
            Ok(Ok(tx)) => Ok(AdminMutationStart::Ready(tx, lease)),
            Ok(Err(rejection)) => {
                northstar_operations_postgres::idempotency_reservation::release(&self.pool, &lease)
                    .await;
                Ok(AdminMutationStart::Finished(ApiMutationOutcome::Rejected(
                    rejection,
                )))
            }
            Err(error) => {
                northstar_operations_postgres::idempotency_reservation::release(&self.pool, &lease)
                    .await;
                Err(error)
            }
        }
    }
    /// Open the mutation transaction: admit the actor again and resume the
    /// reserved lease.
    async fn resume(
        &self,
        admission: &AdminMutationAdmission<'_>,
        account_authority: bool,
        lease: &northstar_operations_postgres::api_control::IdempotencyLease,
    ) -> Result<Result<Transaction<'_, Postgres>, ApiMutationRejection>> {
        let mut tx = self.pool.begin().await?;
        if let Some(rejection) = self.admit(&mut tx, admission, account_authority).await? {
            tx.rollback().await?;
            return Ok(Err(rejection));
        }
        if !northstar_operations_postgres::idempotency_reservation::resume_reservation_in_tx(
            &mut tx,
            lease,
            &admission.idempotency,
        )
        .await?
        {
            tx.rollback().await?;
            return Ok(Err(
                northstar_operations_postgres::idempotency_reservation::taken_over(),
            ));
        }
        Ok(Ok(tx))
    }
    /// Admit the actor in `tx`: the mutation gate, the account-authority gate
    /// when requested, then the administrator's session.
    async fn admit(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        admission: &AdminMutationAdmission<'_>,
        account_authority: bool,
    ) -> Result<Option<ApiMutationRejection>> {
        // Recheck after pool admission: health can change while waiting for a connection.
        if let Err(error) = self.gate.admit_admin_mutation() {
            return Ok(Some(ApiMutationRejection::Unavailable(error.to_string())));
        }
        if account_authority {
            northstar_auth_postgres::users::lock_account_authority_gate_in_tx(tx).await?;
        }
        let actor = &admission.authority;
        if !northstar_auth_postgres::users::authorize_admin_in_tx(
            tx,
            actor.user_id,
            actor.auth_generation,
            actor.session_token,
        )
        .await?
        {
            return Ok(Some(ApiMutationRejection::Forbidden));
        }
        Ok(None)
    }
    /// End a started command: anything but a committed response releases
    /// its reservation, so the request leaves no idempotency record.
    pub async fn settle<E>(
        &self,
        lease: &northstar_operations_postgres::api_control::IdempotencyLease,
        outcome: Result<ApiMutationOutcome<StoredApiResponse>, E>,
    ) -> Result<ApiMutationOutcome<StoredApiResponse>, E> {
        northstar_operations_postgres::idempotency_reservation::settle(&self.pool, lease, outcome)
            .await
    }
    pub async fn finish(
        &self,
        mut tx: Transaction<'_, Postgres>,
        lease: &northstar_operations_postgres::api_control::IdempotencyLease,
        response: StoredApiResponse,
    ) -> Result<ApiMutationOutcome<StoredApiResponse>> {
        anyhow::ensure!(
            northstar_operations_postgres::api_mutations::persist_response_in_tx(
                &self.keyring,
                &mut tx,
                lease,
                &response
            )
            .await?,
            "administrator idempotency lease changed"
        );
        tx.commit().await?;
        Ok(ApiMutationOutcome::Committed(response))
    }
}

// The caller persists replay bytes and commits together with domain side records.
pub struct AdminOperationIntent<'a> {
    pub kind: &'a str,
    pub target: Option<&'a str>,
    pub policy: AuthorizationPolicy,
    pub payload: &'a Value,
}

pub async fn enqueue_operation_response_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    admission: &AdminMutationAdmission<'_>,
    lease: &northstar_operations_postgres::api_control::IdempotencyLease,
    intent: AdminOperationIntent<'_>,
) -> Result<(StoredApiResponse, Uuid)> {
    let operation = northstar_operations_postgres::api_operations::enqueue_operation_in_tx(
        tx,
        &northstar_operations_postgres::api_operations::EnqueueOperation {
            request_id: lease.request_id,
            idempotency_id: lease.record_id,
            idempotency_lease_token: lease.lease_token(),
            actor_id: admission.authority.user_id,
            actor_auth_generation: admission.authority.auth_generation,
            authorization_policy: intent.policy,
            kind: intent.kind,
            target: intent.target,
            payload_version: 1,
            payload: intent.payload,
            max_attempts: 8,
            deadline_seconds: 24 * 60 * 60,
        },
    )
    .await?;
    let response =
        StoredApiResponse::json(202, json!({"operation_id":operation.id,"status":"pending"}))?
            .with_header(
                "location",
                format!("/api/v1/admin/operations/{}", operation.id),
            );
    Ok((response, operation.id))
}
