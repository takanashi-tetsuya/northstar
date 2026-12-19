//! A committed reservation, then complete authorization, retention policy
//! and response replay transactions.
use northstar_operations_application::retention_policy::*;
use northstar_operations_core::api_mutations::*;
use sqlx::{PgPool, Postgres, Transaction};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone)]
pub struct PostgresRetentionPolicyRepository {
    pool: PgPool,
    keyring: Arc<northstar_operations_postgres::api_control::ApiControlKeyring>,
}

enum RetentionMutationStart<'a> {
    Ready(
        Transaction<'a, Postgres>,
        Uuid,
        northstar_operations_postgres::api_control::IdempotencyLease,
    ),
    Finished(ApiMutationOutcome<StoredApiResponse>),
}

fn backend(error: impl Into<anyhow::Error>) -> RetentionPolicyError {
    RetentionPolicyError::Internal(error.into())
}

impl PostgresRetentionPolicyRepository {
    pub fn new(
        pool: PgPool,
        keyring: Arc<northstar_operations_postgres::api_control::ApiControlKeyring>,
    ) -> Self {
        Self { pool, keyring }
    }

    async fn authorized(
        &self,
        token: &str,
    ) -> Result<(Transaction<'_, Postgres>, Uuid), RetentionPolicyError> {
        let mut tx = self.pool.begin().await.map_err(backend)?;
        // Resolve and hold users -> exact bearer locks through the policy operation.
        let user = northstar_auth_postgres::users::user_for_token_in_tx(&mut tx, token)
            .await
            .map_err(backend)?
            .ok_or(RetentionPolicyError::Unauthorized)?;
        Ok((tx, user.id))
    }

    async fn start(
        &self,
        admission: &RetentionMutationAdmission<'_>,
    ) -> Result<RetentionMutationStart<'_>, RetentionPolicyError> {
        // The reservation commits on its own, so the policy change and its
        // audit never run under the cluster-wide idempotency capacity lock
        // (C17-01). The mutation transaction resolves the bearer again.
        let (reserve, _) = self.authorized(admission.session_token).await?;
        let lease =
            match northstar_operations_postgres::idempotency_reservation::commit_reservation(
                &self.keyring,
                reserve,
                &admission.idempotency,
            )
            .await
            .map_err(backend)?
            {
                Ok(lease) => lease,
                Err(exit) => return Ok(RetentionMutationStart::Finished(exit.outcome())),
            };
        let outcome = match self.resume(admission, &lease).await {
            Ok(Some((tx, user_id))) => {
                return Ok(RetentionMutationStart::Ready(tx, user_id, lease))
            }
            Ok(None) => Ok(ApiMutationOutcome::Rejected(
                northstar_operations_postgres::idempotency_reservation::taken_over(),
            )),
            Err(error) => Err(error),
        };
        northstar_operations_postgres::idempotency_reservation::settle(&self.pool, &lease, outcome)
            .await
            .map(RetentionMutationStart::Finished)
    }

    /// Open the mutation transaction: resolve the bearer again and resume the
    /// reserved lease, or `None` when a retry took the request over.
    async fn resume(
        &self,
        admission: &RetentionMutationAdmission<'_>,
        lease: &northstar_operations_postgres::api_control::IdempotencyLease,
    ) -> Result<Option<(Transaction<'_, Postgres>, Uuid)>, RetentionPolicyError> {
        let (mut tx, user_id) = self.authorized(admission.session_token).await?;
        if !northstar_operations_postgres::idempotency_reservation::resume_reservation_in_tx(
            &mut tx,
            lease,
            &admission.idempotency,
        )
        .await
        .map_err(backend)?
        {
            tx.rollback().await.map_err(backend)?;
            return Ok(None);
        }
        Ok(Some((tx, user_id)))
    }

    async fn finish(
        &self,
        mut tx: Transaction<'_, Postgres>,
        lease: &northstar_operations_postgres::api_control::IdempotencyLease,
        response: StoredApiResponse,
    ) -> Result<ApiMutationOutcome<StoredApiResponse>, RetentionPolicyError> {
        if !northstar_operations_postgres::api_mutations::persist_response_in_tx(
            &self.keyring,
            &mut tx,
            lease,
            &response,
        )
        .await
        .map_err(backend)?
        {
            return Err(backend(anyhow::anyhow!(
                "data-policy idempotency lease changed"
            )));
        }
        tx.commit().await.map_err(backend)?;
        Ok(ApiMutationOutcome::Committed(response))
    }
}

impl RetentionPolicyRepository for PostgresRetentionPolicyRepository {
    async fn user_policy(
        &self,
        session_token: &str,
    ) -> Result<UserRetentionPolicy, RetentionPolicyError> {
        let (mut tx, user_id) = self.authorized(session_token).await?;
        let policy = northstar_operations_postgres::data_lifecycle::user_retention_policy_in_tx(
            &mut tx, user_id,
        )
        .await
        .map_err(backend)?;
        tx.commit().await.map_err(backend)?;
        Ok(policy)
    }

    async fn muc_policy(
        &self,
        session_token: &str,
        room_id: Uuid,
    ) -> Result<Option<i32>, RetentionPolicyError> {
        let (mut tx, user_id) = self.authorized(session_token).await?;
        let policy =
            northstar_operations_postgres::data_lifecycle::muc_retention_policy_authorized_in_tx(
                &mut tx, user_id, room_id,
            )
            .await?;
        tx.commit().await.map_err(backend)?;
        Ok(policy)
    }

    async fn set_user_policy(
        &self,
        admission: RetentionMutationAdmission<'_>,
        requested: UserRetentionPolicy,
        limits: RetentionPolicyLimits,
    ) -> Result<ApiMutationOutcome<StoredApiResponse>, RetentionPolicyError> {
        let (mut tx, user_id, lease) = match self.start(&admission).await? {
            RetentionMutationStart::Ready(tx, user_id, lease) => (tx, user_id, lease),
            RetentionMutationStart::Finished(outcome) => return Ok(outcome),
        };
        let outcome = async {
            northstar_operations_postgres::data_lifecycle::set_user_retention_policy_in_tx(
                &mut tx,
                user_id,
                admission.session_token,
                user_id,
                requested,
                limits,
                lease.request_id,
            )
            .await?;
            let response = StoredApiResponse::json(200, serde_json::json!({"policy":requested}))
                .map_err(backend)?;
            self.finish(tx, &lease, response).await
        }
        .await;
        northstar_operations_postgres::idempotency_reservation::settle(&self.pool, &lease, outcome)
            .await
    }

    async fn set_muc_policy(
        &self,
        admission: RetentionMutationAdmission<'_>,
        room_id: Uuid,
        requested_days: Option<i32>,
        global_days: i64,
    ) -> Result<ApiMutationOutcome<StoredApiResponse>, RetentionPolicyError> {
        let (mut tx, user_id, lease) = match self.start(&admission).await? {
            RetentionMutationStart::Ready(tx, user_id, lease) => (tx, user_id, lease),
            RetentionMutationStart::Finished(outcome) => return Ok(outcome),
        };
        let outcome = async {
            northstar_operations_postgres::data_lifecycle::set_muc_retention_policy_in_tx(
                &mut tx,
                user_id,
                admission.session_token,
                room_id,
                requested_days,
                global_days,
                lease.request_id,
            )
            .await?;
            let response = StoredApiResponse::json(
                200,
                serde_json::json!({"room_id":room_id,"retention_days":requested_days}),
            )
            .map_err(backend)?;
            self.finish(tx, &lease, response).await
        }
        .await;
        northstar_operations_postgres::idempotency_reservation::settle(&self.pool, &lease, outcome)
            .await
    }
}
