//! XMPP registration bodies of the account repository: guard verification
//! and guarded account creation.

use super::*;

impl<E: northstar_roster_postgres::RosterTransactionEffects> PostgresAccountRepository<E> {
    pub(super) async fn verify_registration_guard_body(
        &self,
        request: RegistrationGuardRequest<'_>,
    ) -> Result<RegistrationGuardOutcome> {
        let mut transaction = self.pool.begin().await?;
        if !northstar_operations_postgres::api_control::resume_idempotency_lease_fence_in_tx(
            &mut transaction,
            request.lease.record_id,
            request.lease.lease_token,
            request.lease_seconds,
        )
        .await?
        {
            transaction.rollback().await?;
            return Ok(RegistrationGuardOutcome::LeaseLost);
        }
        let outcome = northstar_abuse_postgres::transaction::verify_in_tx(
            &mut transaction,
            &self.abuse,
            northstar_abuse_policy::AbuseAction::Registration,
            request.subject,
            request.actors,
            request.proof,
            Some(request.intent),
        )
        .await?;
        match outcome {
            northstar_abuse_application::guard::TransactionalGuardOutcome::Allowed => {
                if !northstar_operations_postgres::api_control::mark_idempotency_guard_verified_fence_in_tx(
                    &mut transaction,
                    request.lease.record_id,
                    request.lease.lease_token,
                )
                .await?
                {
                    transaction.rollback().await?;
                    return Ok(RegistrationGuardOutcome::LeaseLost);
                }
                transaction.commit().await?;
                Ok(RegistrationGuardOutcome::Verified)
            }
            northstar_abuse_application::guard::TransactionalGuardOutcome::DeniedNeedsCommit(
                error,
            ) => {
                if !northstar_operations_postgres::api_control::abandon_idempotency_lease_fence_in_tx(
                    &mut transaction,
                    request.lease.record_id,
                    request.lease.lease_token,
                )
                .await?
                {
                    transaction.rollback().await?;
                    return Ok(RegistrationGuardOutcome::LeaseLost);
                }
                transaction.commit().await?;
                Ok(RegistrationGuardOutcome::Denied(error))
            }
        }
    }

    pub(super) async fn register_body(
        &self,
        request: RegistrationRequest<'_>,
        policy: AccountPolicy,
        password_work: northstar_security::password_work::PasswordWorkReservation,
    ) -> Result<RegistrationOutcome> {
        let mut transaction = self
            .pool
            .begin()
            .await
            .context("could not begin registration admission")?;
        // The database decides closure before the proof is consumed and the
        // password is derived; the stream only offers forms from its cached
        // copy of the setting (C9-09).
        if northstar_auth_postgres::users::registration_closed_in_tx(&mut transaction)
            .await
            .context("could not read the registration setting")?
        {
            if let Err(rollback_error) = transaction.rollback().await {
                tracing::error!(?rollback_error, "registration rollback failed");
            }
            return Ok(RegistrationOutcome::Closed);
        }
        let admission_outcome = northstar_abuse_postgres::transaction::verify_in_tx(
            &mut transaction,
            &self.abuse,
            northstar_abuse_policy::AbuseAction::Registration,
            request.subject,
            request.actors,
            request.proof,
            Some(request.intent),
        )
        .await
        .context("registration anti-abuse admission failed")?;
        match admission_outcome {
            northstar_abuse_application::guard::TransactionalGuardOutcome::Allowed => {}
            northstar_abuse_application::guard::TransactionalGuardOutcome::DeniedNeedsCommit(
                error,
            ) => {
                let requirement = error.requirement().clone();
                transaction
                    .commit()
                    .await
                    .context("registration denial commit failed")?;
                return Ok(RegistrationOutcome::AbuseDenied(requirement));
            }
        }

        let prepared = match northstar_auth_postgres::users::prepare_registration_with_reservation(
            &self.lifecycle,
            request.username,
            request.password,
            policy.scram_iterations,
            policy.scram_sha1_enabled,
            password_work,
        )
        .await
        {
            Ok(prepared) => prepared,
            Err(northstar_auth_postgres::users::RegistrationError::InvalidUsername(_)) => {
                if let Err(rollback_error) = transaction.rollback().await {
                    tracing::error!(?rollback_error, "registration rollback failed");
                }
                return Ok(RegistrationOutcome::InvalidUsername);
            }
            Err(northstar_auth_postgres::users::RegistrationError::PasswordWorkOverloaded) => {
                if let Err(rollback_error) = transaction.rollback().await {
                    tracing::error!(?rollback_error, "registration rollback failed");
                }
                return Ok(RegistrationOutcome::PasswordWorkOverloaded);
            }
            Err(northstar_auth_postgres::users::RegistrationError::Internal(error)) => {
                if let Err(rollback_error) = transaction.rollback().await {
                    tracing::error!(?rollback_error, "registration rollback failed");
                }
                return Err(error);
            }
            Err(error) => {
                if let Err(rollback_error) = transaction.rollback().await {
                    tracing::error!(?rollback_error, "registration rollback failed");
                }
                return Err(anyhow::anyhow!(error)
                    .context("registration preparation returned an impossible outcome"));
            }
        };
        let outcome = crate::account_lifecycle::create_user_with_invitation_guarded_in_tx_v2(
            &mut transaction,
            &self.abuse,
            request.subject,
            request.actors,
            request.proof,
            request.intent,
            true,
            prepared,
            request.invitation_token,
            policy.invitation_required,
            policy.registration_rate_per_hour,
            None,
        )
        .await;
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(error) => {
                if let Err(rollback_error) = transaction.rollback().await {
                    tracing::error!(?rollback_error, "guarded registration rollback failed");
                }
                return Err(error).context("guarded registration failed");
            }
        };
        transaction
            .commit()
            .await
            .context("guarded registration commit failed")?;

        Ok(match outcome {
            crate::account_lifecycle::GuardedRegistrationOutcome::Created(mut user) => {
                let username = std::mem::take(&mut user.username);
                user.password_hash.zeroize();
                user.password_hash.clear();
                RegistrationOutcome::Created(RegistrationAccount { username })
            }
            crate::account_lifecycle::GuardedRegistrationOutcome::AbuseDenied(error) => {
                RegistrationOutcome::AbuseDenied(error.requirement().clone())
            }
            crate::account_lifecycle::GuardedRegistrationOutcome::Rejected(error) => match error {
                northstar_auth_postgres::users::RegistrationError::InvalidUsername(_) => {
                    RegistrationOutcome::InvalidUsername
                }
                northstar_auth_postgres::users::RegistrationError::InvitationRejected => {
                    RegistrationOutcome::InvitationRejected
                }
                northstar_auth_postgres::users::RegistrationError::UsernameTaken => {
                    RegistrationOutcome::UsernameTaken
                }
                northstar_auth_postgres::users::RegistrationError::RateLimited => {
                    RegistrationOutcome::RateLimited
                }
                northstar_auth_postgres::users::RegistrationError::CapacityExhausted => {
                    RegistrationOutcome::CapacityExhausted
                }
                northstar_auth_postgres::users::RegistrationError::PasswordWorkOverloaded => {
                    RegistrationOutcome::PasswordWorkOverloaded
                }
                northstar_auth_postgres::users::RegistrationError::Closed => {
                    RegistrationOutcome::Closed
                }
                northstar_auth_postgres::users::RegistrationError::Internal(error) => {
                    return Err(error)
                }
            },
        })
    }
}
