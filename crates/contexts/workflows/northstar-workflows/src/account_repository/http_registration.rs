//! HTTP registration body of the account repository: idempotent lease,
//! guard verification and account creation.

use super::*;

impl<E: northstar_roster_postgres::RosterTransactionEffects> PostgresAccountRepository<E> {
    pub(super) async fn register_http_body(
        &self,
        request: HttpRegistrationRequest<'_>,
        policy: AccountPolicy,
    ) -> Result<HttpRegistrationOutcome> {
        use HttpRegistrationOutcome as Outcome;

        let keyring = self
            .api_control
            .as_ref()
            .context("HTTP registration API control keyring is missing")?;
        let mut reservation = self.pool.begin().await?;
        let lease = match northstar_operations_postgres::api_control::acquire_idempotency_in_tx(
            keyring,
            &mut reservation,
            &request.idempotency,
        )
        .await?
        {
            northstar_operations_postgres::api_control::IdempotencyAcquire::Acquired(lease) => {
                lease
            }
            northstar_operations_postgres::api_control::IdempotencyAcquire::Replay(replay) => {
                reservation.commit().await?;
                return Ok(Outcome::Replay(replay));
            }
            northstar_operations_postgres::api_control::IdempotencyAcquire::FingerprintConflict
            | northstar_operations_postgres::api_control::IdempotencyAcquire::RotationConflict => {
                reservation.rollback().await?;
                return Ok(Outcome::IdempotencyConflict);
            }
            northstar_operations_postgres::api_control::IdempotencyAcquire::ReplayInvalidated => {
                reservation.rollback().await?;
                return Ok(Outcome::ReplayInvalidated);
            }
            northstar_operations_postgres::api_control::IdempotencyAcquire::Busy {
                retry_after_seconds,
            } => {
                reservation.rollback().await?;
                return Ok(Outcome::Busy(retry_after_seconds));
            }
            northstar_operations_postgres::api_control::IdempotencyAcquire::CapacityLimited {
                retry_after_seconds,
            } => {
                reservation.rollback().await?;
                return Ok(Outcome::CapacityLimited(retry_after_seconds));
            }
            northstar_operations_postgres::api_control::IdempotencyAcquire::InProgress {
                retry_after_seconds,
            } => {
                reservation.rollback().await?;
                return Ok(Outcome::InProgress(retry_after_seconds));
            }
        };

        // A replay precedes policy checks. A policy refusal releases or
        // yields the cheap reservation in the same transaction. Closure is read from the database, not from the node's cached
        // setting, before proof verification and password work (C9-09).
        let closed = request.availability.is_locked()
            || northstar_auth_postgres::users::registration_closed_in_tx(&mut reservation).await?;
        let rate_limited = if closed {
            false
        } else {
            northstar_auth_postgres::users::registrations_last_hour_in_tx(&mut reservation).await?
                >= i64::from(policy.registration_rate_per_hour)
        };
        if closed || rate_limited {
            // Both refusals clear without a change to the request. A retry
            // whose proof an earlier attempt already consumed keeps that
            // committed marker (C9-12); a request without one has nothing
            // to keep and releases its reservation.
            let released = if lease.guard_verified {
                northstar_operations_postgres::api_control::yield_idempotency_lease_in_tx(
                    &mut reservation,
                    &lease,
                )
                .await?
            } else {
                northstar_operations_postgres::api_control::abandon_idempotency_lease_in_tx(
                    &mut reservation,
                    &lease,
                )
                .await?
            };
            if !released {
                reservation.rollback().await?;
                return Ok(Outcome::LeaseLost);
            }
            reservation.commit().await?;
            return Ok(if closed {
                Outcome::Closed
            } else {
                Outcome::RateLimited
            });
        }
        reservation.commit().await?;

        let outcome = self
            .register_with_lease(keyring, &request, &policy, &lease)
            .await;
        northstar_operations_postgres::idempotency_reservation::yield_after_failure(
            &self.pool, &lease, outcome,
        )
        .await
    }

    /// The registration behind a reserved lease. An error leaves the lease to
    /// the caller, which gives it back.
    async fn register_with_lease(
        &self,
        keyring: &northstar_operations_postgres::api_control::ApiControlKeyring,
        request: &HttpRegistrationRequest<'_>,
        policy: &AccountPolicy,
        lease: &northstar_operations_postgres::api_control::IdempotencyLease,
    ) -> Result<HttpRegistrationOutcome> {
        use HttpRegistrationOutcome as Outcome;

        if !lease.guard_verified {
            match self
                .verify_registration_guard(RegistrationGuardRequest {
                    lease: RegistrationGuardLease {
                        record_id: lease.record_id,
                        lease_token: lease.lease_token(),
                    },
                    lease_seconds: request.idempotency.lease_seconds,
                    subject: request.subject,
                    actors: request.actors,
                    proof: request.proof,
                    intent: request.intent,
                })
                .await?
            {
                RegistrationGuardOutcome::Verified => {}
                RegistrationGuardOutcome::Denied(error) => return Ok(Outcome::AbuseDenied(error)),
                RegistrationGuardOutcome::LeaseLost => return Ok(Outcome::LeaseLost),
            }
        }

        // No transaction spans password work. The committed guard marker
        // allows an exact retry to skip already-consumed proof after a worker
        // or database failure, while the rotated lease fences the old worker.
        let prepared = match northstar_auth_postgres::users::prepare_registration(
            &self.lifecycle,
            request.username,
            request.password,
            policy.scram_iterations,
            policy.scram_sha1_enabled,
        )
        .await
        {
            Ok(prepared) => prepared,
            Err(error) => {
                if !self.yield_http_registration_lease(lease).await? {
                    return Ok(Outcome::LeaseLost);
                }
                return match error {
                    northstar_auth_postgres::users::RegistrationError::InvalidUsername(_) => {
                        Ok(Outcome::InvalidUsername)
                    }
                    northstar_auth_postgres::users::RegistrationError::PasswordWorkOverloaded => {
                        Ok(Outcome::PasswordWorkOverloaded)
                    }
                    northstar_auth_postgres::users::RegistrationError::Internal(error) => {
                        Err(error)
                    }
                    other => Err(anyhow::anyhow!(other)
                        .context("registration preparation returned an impossible outcome")),
                };
            }
        };

        let mut publication = self.pool.begin().await?;
        if !northstar_operations_postgres::api_control::resume_idempotency_lease_in_tx(
            &mut publication,
            lease,
            request.idempotency.lease_seconds,
        )
        .await?
        {
            publication.rollback().await?;
            return Ok(Outcome::LeaseLost);
        }
        let outcome = crate::account_lifecycle::create_user_with_invitation_guarded_in_tx_v2(
            &mut publication,
            &self.abuse,
            request.subject,
            request.actors,
            request.proof,
            request.intent,
            true,
            prepared,
            request.invitation_token,
            &self.auth_issuer,
            Some(lease.request_id),
        )
        .await;
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(error) => {
                publication.rollback().await?;
                if !self.yield_http_registration_lease(lease).await? {
                    return Ok(Outcome::LeaseLost);
                }
                return Err(error).context("guarded HTTP registration failed");
            }
        };
        match outcome {
            crate::account_lifecycle::GuardedRegistrationOutcome::Created(mut user) => {
                let username = std::mem::take(&mut user.username);
                let user_id = user.id;
                user.password_hash.zeroize();
                user.password_hash.clear();
                anyhow::ensure!(
                    northstar_operations_postgres::api_control::mark_idempotency_guard_verified_in_tx(&mut publication, lease).await?,
                    "registration idempotency guard marker changed"
                );
                anyhow::ensure!(
                    northstar_operations_postgres::api_control::bind_idempotency_actor_in_tx(
                        &mut publication,
                        lease,
                        user_id
                    )
                    .await?,
                    "registration idempotency ownership changed"
                );
                let body = serde_json::to_vec(&serde_json::json!({
                    "jid": format!("{}@{}", username, self.domain)
                }))?;
                anyhow::ensure!(
                    northstar_operations_postgres::api_control::complete_idempotency_in_tx(
                        keyring,
                        &mut publication,
                        lease,
                        201,
                        &northstar_operations_core::api_mutations::json_replay_headers(),
                        &body,
                    )
                    .await?,
                    "registration idempotency lease changed"
                );
                publication.commit().await?;
                Ok(Outcome::Created(body))
            }
            crate::account_lifecycle::GuardedRegistrationOutcome::AbuseDenied(error) => {
                if !northstar_operations_postgres::api_control::abandon_idempotency_lease_in_tx(
                    &mut publication,
                    lease,
                )
                .await?
                {
                    publication.rollback().await?;
                    return Ok(Outcome::LeaseLost);
                }
                publication.commit().await?;
                Ok(Outcome::AbuseDenied(error))
            }
            crate::account_lifecycle::GuardedRegistrationOutcome::Rejected(
                error @ (northstar_auth_postgres::users::RegistrationError::UsernameTaken
                | northstar_auth_postgres::users::RegistrationError::InvitationRejected),
            ) => {
                let reason = match error {
                    northstar_auth_postgres::users::RegistrationError::UsernameTaken => {
                        "username_unavailable"
                    }
                    northstar_auth_postgres::users::RegistrationError::InvitationRejected => {
                        "invitation_rejected"
                    }
                    _ => unreachable!("pattern is restricted above"),
                };
                northstar_auth_postgres::users::audit_registration_rejection_in_tx(
                    &mut publication,
                    lease.request_id,
                    reason,
                )
                .await?;
                let body = serde_json::to_vec(&serde_json::json!({
                    "error": {
                        "code": "bad_request",
                        "message": "registration request could not be accepted"
                    }
                }))?;
                anyhow::ensure!(
                    northstar_operations_postgres::api_control::complete_idempotency_in_tx(
                        keyring,
                        &mut publication,
                        lease,
                        400,
                        &northstar_operations_core::api_mutations::json_replay_headers(),
                        &body,
                    )
                    .await?,
                    "registration rejection idempotency lease changed"
                );
                publication.commit().await?;
                Ok(Outcome::Rejected(body))
            }
            crate::account_lifecycle::GuardedRegistrationOutcome::Rejected(error) => {
                // The proof marker committed before password work. A refusal
                // that can clear on its own yields the lease and keeps the
                // marker for the exact retry, as password-work overload
                // does; any other refusal releases the reservation (C9-12).
                let released = if refusal_keeps_proof_marker(&error) {
                    northstar_operations_postgres::api_control::yield_idempotency_lease_in_tx(
                        &mut publication,
                        lease,
                    )
                    .await?
                } else {
                    northstar_operations_postgres::api_control::abandon_idempotency_lease_in_tx(
                        &mut publication,
                        lease,
                    )
                    .await?
                };
                if !released {
                    publication.rollback().await?;
                    return Ok(Outcome::LeaseLost);
                }
                publication.commit().await?;
                match error {
                    northstar_auth_postgres::users::RegistrationError::CapacityExhausted => {
                        Ok(Outcome::CapacityExhausted)
                    }
                    northstar_auth_postgres::users::RegistrationError::Closed => {
                        Ok(Outcome::Closed)
                    }
                    northstar_auth_postgres::users::RegistrationError::RateLimited => {
                        Ok(Outcome::RateLimited)
                    }
                    northstar_auth_postgres::users::RegistrationError::PasswordWorkOverloaded => {
                        Ok(Outcome::PasswordWorkOverloaded)
                    }
                    northstar_auth_postgres::users::RegistrationError::InvalidUsername(_) => {
                        Ok(Outcome::InvalidUsername)
                    }
                    northstar_auth_postgres::users::RegistrationError::InvitationRejected => {
                        Ok(Outcome::InvitationRejected)
                    }
                    northstar_auth_postgres::users::RegistrationError::UsernameTaken => {
                        Ok(Outcome::UsernameTaken)
                    }
                    northstar_auth_postgres::users::RegistrationError::Internal(error) => {
                        Err(error)
                    }
                }
            }
        }
    }
}

/// Whether a registration refusal can clear without any change to the
/// request: an administrator reopens registration, the hourly admission
/// window moves on, account capacity is freed or password work drains. The
/// exact retry of such a request keeps its committed proof marker; every
/// other refusal is final for that request (C9-12).
fn refusal_keeps_proof_marker(error: &northstar_auth_postgres::users::RegistrationError) -> bool {
    use northstar_auth_postgres::users::RegistrationError as Error;
    match error {
        Error::Closed
        | Error::RateLimited
        | Error::CapacityExhausted
        | Error::PasswordWorkOverloaded => true,
        Error::InvalidUsername(_)
        | Error::InvitationRejected
        | Error::UsernameTaken
        | Error::Internal(_) => false,
    }
}

#[cfg(test)]
mod tests;
