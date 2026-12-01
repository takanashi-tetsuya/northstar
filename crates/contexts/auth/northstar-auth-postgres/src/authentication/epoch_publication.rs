//! Login-epoch staging and credential-commit publication.

use super::*;

const LOGIN_EPOCH_STAGE_TTL_SECONDS: u64 = 120;

impl<E: AuthenticationEffects> PostgresAuthenticationRepository<E> {
    // The legacy repository entry and observed control publication share the
    // exact SQL body. Observation changes no predicate or error mapping.
    pub(super) async fn publish_credential_commit_inner(
        &self,
        receipt: &CredentialCommitReceipt,
        invocation: Option<&publication::Invocation<'_>>,
    ) -> AuthenticationResult<Option<i64>> {
        if !receipt.requires_publication() {
            if invocation.is_some_and(|invocation| invocation.not_required().is_err()) {
                return AuthenticationResult::IntegrityFailure;
            }
            return AuthenticationResult::Authenticated(None);
        }
        let mut tx = match self.pool.begin().await {
            Ok(tx) => tx,
            Err(error) => return AuthenticationResult::BackendFailure(error.into()),
        };
        // Take the user/generation and operation locks before capacity rows,
        // matching phase-two finalization. If the binding transfer fails, the
        // epoch publication and claim consumption roll back with it.
        let published_epoch = if let Some(stage) = receipt.staged_login_epoch() {
            match self
                .effects
                .publish_user_agent_login_epoch(
                    &mut tx,
                    stage.operation_id,
                    stage.connection_id,
                    stage.user_id,
                    stage.device_id,
                    stage.auth_generation,
                    receipt.binding_publication().is_some(),
                )
                .await
            {
                Ok(Some(epoch)) => Some(epoch),
                Ok(None) => {
                    let _ = match invocation {
                        Some(invocation) => invocation
                            .rollback(tx.rollback())
                            .await
                            .map_err(anyhow::Error::from),
                        None => tx.rollback().await.map_err(anyhow::Error::from),
                    };
                    return AuthenticationResult::ExpiredCredentials;
                }
                Err(error) => return AuthenticationResult::BackendFailure(error),
            }
        } else {
            // Without a device stage nothing above checked the account: a
            // bound continuation rechecks the incarnation phase two admitted
            // before its binding becomes live (C8-02).
            if let Some(authority) = receipt.bound_authority() {
                let current =
                    sqlx::query_scalar::<_, bool>("SELECT northstar_lock_auth_generation($1,$2)")
                        .bind(authority.user_id)
                        .bind(authority.auth_generation)
                        .fetch_one(&mut *tx)
                        .await;
                match current {
                    Ok(true) => {}
                    Ok(false) => {
                        let _ = match invocation {
                            Some(invocation) => invocation
                                .rollback(tx.rollback())
                                .await
                                .map_err(anyhow::Error::from),
                            None => tx.rollback().await.map_err(anyhow::Error::from),
                        };
                        return AuthenticationResult::ExpiredCredentials;
                    }
                    Err(error) => return AuthenticationResult::BackendFailure(error.into()),
                }
            }
            None
        };
        if let Some(binding) = receipt.binding_publication() {
            match self
                .effects
                .publish_binding_live_session(
                    &mut tx,
                    binding.connection_id,
                    binding.user_id,
                    &binding.full_jid,
                    binding.lease_seconds,
                )
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    let _ = match invocation {
                        Some(invocation) => invocation
                            .rollback(tx.rollback())
                            .await
                            .map_err(anyhow::Error::from),
                        None => tx.rollback().await.map_err(anyhow::Error::from),
                    };
                    return AuthenticationResult::ExpiredCredentials;
                }
                Err(error) => return AuthenticationResult::BackendFailure(error),
            }
        }
        let committed = match invocation {
            Some(invocation) => invocation
                .commit(tx.commit(), published_epoch)
                .await
                .map_err(anyhow::Error::from),
            None => tx.commit().await.map_err(anyhow::Error::from),
        };
        match committed {
            Ok(()) => AuthenticationResult::Authenticated(published_epoch),
            Err(error) => AuthenticationResult::BackendFailure(error),
        }
    }
}
/// Unobserved compatibility helper for existing SQL controls.
#[cfg(any(test, feature = "test-support"))]
pub async fn stage_login_epoch_in_transaction(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    device_id: Option<Uuid>,
    auth_generation: i64,
    connection_id: Uuid,
) -> anyhow::Result<Option<StagedLoginEpoch>> {
    stage_login_epoch_in_transaction_observed(
        tx,
        &auth::IssuanceEntropy::default(),
        user_id,
        device_id,
        auth_generation,
        connection_id,
        None,
    )
    .await
}
/// Stages the device's next login epoch in the caller's transaction. The
/// stage's operation id is drawn from `entropy` (C8-17).
pub async fn stage_login_epoch_in_transaction_observed(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    entropy: &auth::IssuanceEntropy,
    user_id: Uuid,
    device_id: Option<Uuid>,
    auth_generation: i64,
    connection_id: Uuid,
    observation: Option<&publication::CredentialInvocation<'_>>,
) -> anyhow::Result<Option<StagedLoginEpoch>> {
    if let Some(observation) = observation {
        observation.preparation_entered(publication::CredentialPreparation::Stage);
    }
    let Some(device_id) = device_id else {
        if let Some(observation) = observation {
            observation.stage_returned(&Ok(None));
        }
        return Ok(None);
    };
    let operation_id = entropy.epoch_stage();
    if let Some(observation) = observation {
        observation.stage_id(operation_id);
    }
    let result = crate::users::stage_user_agent_login_epoch_in_transaction(
        tx,
        user_id,
        device_id,
        auth_generation,
        connection_id,
        operation_id,
        LOGIN_EPOCH_STAGE_TTL_SECONDS,
    )
    .await
    .map(|epoch| {
        epoch.map(|epoch| StagedLoginEpoch {
            operation_id,
            connection_id,
            user_id,
            device_id,
            auth_generation,
            epoch,
        })
    });
    if let Some(observation) = observation {
        observation.stage_returned(&result);
    }
    result
}
