//! FAST authentication and its generation-fenced commit.

use super::*;

impl<E: AuthenticationEffects> PostgresAuthenticationRepository<E> {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn commit_fast_with_login_epoch_inner(
        &self,
        user_id: Uuid,
        expected_auth_generation: i64,
        plan: &FastCommitPlan,
        device_id: Option<Uuid>,
        connection_id: Uuid,
        observation: Option<&publication::CredentialInvocation<'_>>,
    ) -> AuthenticationResult<CredentialCommitReceipt> {
        use publication::{
            CredentialInvocation, CredentialPreparation, CredentialRollbackSite, PreparationResult,
        };
        if let Some(observation) = observation {
            if observation
                .enter_fast(
                    user_id,
                    expected_auth_generation.into(),
                    plan,
                    device_id,
                    connection_id,
                )
                .is_err()
            {
                return AuthenticationResult::IntegrityFailure;
            }
        }
        let db_plan = crate::fast::FastCommitPlan::from(plan);
        let mut tx = match crate::users::lock_auth_generation_observed(
            &self.pool,
            user_id,
            expected_auth_generation,
            observation,
        )
        .await
        {
            Ok(Some(tx)) => tx,
            Ok(None) => return AuthenticationResult::ExpiredCredentials,
            Err(error) => return AuthenticationResult::BackendFailure(error),
        };
        let staged = match stage_login_epoch_in_transaction_observed(
            &mut tx,
            &self.issuance,
            user_id,
            device_id,
            expected_auth_generation,
            connection_id,
            observation,
        )
        .await
        {
            Ok(staged) => staged,
            Err(error) => return AuthenticationResult::BackendFailure(error),
        };
        if let Some(observation) = observation {
            observation.preparation_entered(CredentialPreparation::Fast);
        }
        let fast_result = crate::fast::commit_fast_state_in_transaction(
            &mut tx,
            &self.issuance,
            &self.issuer,
            self.fast_token_secret.as_slice(),
            user_id,
            expected_auth_generation,
            &db_plan,
        )
        .await;
        if let Some(observation) = observation {
            observation.preparation_returned(
                CredentialPreparation::Fast,
                match &fast_result {
                    Ok(crate::fast::FastCommitOutcome::Committed(_)) => PreparationResult::Present,
                    Ok(crate::fast::FastCommitOutcome::CredentialsExpired) => {
                        PreparationResult::Absent
                    }
                    Err(_) => PreparationResult::Err,
                },
            );
        }
        let issued = match fast_result {
            Ok(crate::fast::FastCommitOutcome::Committed(issued)) => issued,
            Ok(crate::fast::FastCommitOutcome::CredentialsExpired) => {
                let _ = CredentialInvocation::rollback(
                    observation,
                    CredentialRollbackSite::FastExpired,
                    tx.rollback(),
                )
                .await;
                return AuthenticationResult::ExpiredCredentials;
            }
            Err(error) => return AuthenticationResult::BackendFailure(error),
        };
        match CredentialInvocation::commit(observation, tx.commit()).await {
            Ok(()) => {
                let receipt =
                    CredentialCommitReceipt::new(issued.map(IssuedFastToken::from), staged, None);
                if let Some(observation) = observation {
                    observation.constructed(&receipt);
                }
                AuthenticationResult::Authenticated(receipt)
            }
            Err(error) => {
                AuthenticationResult::BackendFailure(publication::credential_error(error))
            }
        }
    }
    pub async fn authenticate_fast_with_hook<F, Fut>(
        &self,
        request: FastProofRequest<'_>,
        after_account_locked: F,
    ) -> AuthenticationResult<FastAuthenticationSuccess>
    where
        F: FnOnce(AuthenticationFence) -> Fut,
        Fut: Future<Output = ()>,
    {
        // An unknown or disabled account spends the candidate lookup and the
        // HMAC work of a token check, as an account without a matching token
        // does, so the refusal does not reveal by its timing which of them it
        // was. The edge maps all three to one uncharged condition.
        let spend_dummy_verification = || {
            crate::fast::spend_dummy_fast_verification(
                self.fast_token_secret.as_slice(),
                request.device_id,
                request.mechanism.as_str(),
                request.channel_binding,
                request.initiator_proof,
            )
        };
        let spend_dummy_lookup = |transaction| {
            crate::fast::spend_dummy_candidate_lookup(
                transaction,
                request.device_id,
                request.mechanism.as_str(),
                request.rotate_within_days,
            )
        };
        let username = match auth::normalize_username(request.username) {
            Ok(username) => username,
            Err(_) => {
                spend_dummy_verification();
                return AuthenticationResult::UnknownCredentials;
            }
        };
        let mut transaction = match self.pool.begin().await {
            Ok(transaction) => transaction,
            Err(error) => return AuthenticationResult::BackendFailure(error.into()),
        };
        let user = match load_sanitized_user_by_username_in_transaction(&mut transaction, &username)
            .await
        {
            Ok(Some(user)) if user.is_disabled => {
                spend_dummy_lookup(&mut transaction).await;
                let _ = transaction.rollback().await;
                spend_dummy_verification();
                return AuthenticationResult::Disabled;
            }
            Ok(Some(user)) => user.account,
            Ok(None) => {
                spend_dummy_lookup(&mut transaction).await;
                let _ = transaction.rollback().await;
                spend_dummy_verification();
                return AuthenticationResult::UnknownCredentials;
            }
            Err(error) => return AuthenticationResult::BackendFailure(error),
        };
        after_account_locked(AuthenticationFence {
            user_id: user.id,
            auth_generation: user.auth_generation,
        })
        .await;
        let verified = crate::fast::authenticate_fast_token_in_transaction(
            &mut transaction,
            self.fast_token_secret.as_slice(),
            crate::fast::FastAuthenticationRequest {
                user_id: user.id,
                device_id: request.device_id,
                mechanism: request.mechanism.as_str(),
                counter: request.counter,
                initiator_proof: request.initiator_proof,
                channel_binding: request.channel_binding,
                invalidate: request.invalidate,
                rotate_within_days: request.rotate_within_days,
            },
            user.auth_generation,
        )
        .await;
        let verified = match verified {
            Ok(crate::fast::FastAuthentication::Success(verified)) => verified,
            Ok(crate::fast::FastAuthentication::CredentialsExpired) => {
                let _ = transaction.rollback().await;
                return AuthenticationResult::ExpiredCredentials;
            }
            Ok(crate::fast::FastAuthentication::Invalid) => {
                let _ = transaction.rollback().await;
                return AuthenticationResult::UnknownCredentials;
            }
            Ok(crate::fast::FastAuthentication::Replayed) => {
                let _ = transaction.rollback().await;
                return AuthenticationResult::ReplayedCredentials;
            }
            Ok(crate::fast::FastAuthentication::IntegrityFailure) => {
                let _ = transaction.rollback().await;
                return AuthenticationResult::IntegrityFailure;
            }
            Err(error) => return AuthenticationResult::BackendFailure(error),
        };
        let crate::fast::AuthenticatedFastToken {
            token,
            should_rotate,
            verified,
            auth_generation,
            strong_auth_at,
            chain_expires_at,
        } = verified;
        if let Err(error) = transaction.commit().await {
            return AuthenticationResult::BackendFailure(error.into());
        }
        let responder = Zeroizing::new(auth::fast_proof(&token, true, request.channel_binding));
        AuthenticationResult::Authenticated(FastAuthenticationSuccess::new(
            user,
            responder,
            should_rotate,
            verified,
            auth_generation,
            strong_auth_at,
            chain_expires_at,
        ))
    }
}
