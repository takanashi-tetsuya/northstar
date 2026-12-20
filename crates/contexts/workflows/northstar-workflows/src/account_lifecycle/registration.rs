//! Guarded account registration inside the caller's transaction.

use super::*;

#[derive(Debug)]
pub enum GuardedRegistrationOutcome {
    Created(User),
    AbuseDenied(GuardError),
    Rejected(RegistrationError),
}

/// Atomically consume the registration proof, advance its actor state and
/// create the account (including invitation consumption, hourly capacity and
/// audit). Most callers prepare password material before entering this short
/// transaction. The XMPP application service instead reserves bounded CPU
/// capacity before opening the transaction and hashes only after the v2 guard
/// succeeds, preserving the same rollback boundary without allowing invalid
/// proofs to consume Argon2 work. Callers must commit every returned outcome;
/// an internal error is returned as `Err` so dropping/rolling back restores the
/// one-use proof and every registration side effect for a safe retry.
/// Body-bound registration entry point used by HTTP and both XMPP registration
/// profiles. The expected intent is reconstructed from the parsed request and
/// is never accepted from the proof envelope.
#[allow(clippy::too_many_arguments)]
pub async fn create_user_with_invitation_guarded_in_tx_v2(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    abuse: &AbuseGuard,
    subject: &str,
    actors: &[String],
    proof: Option<&PowProof>,
    intent: &northstar_abuse_policy::PowIntent,
    guard_already_verified: bool,
    prepared: PreparedRegistration,
    invitation_token: Option<&str>,
    auth_issuer: &northstar_auth_postgres::issuance::AuthIssuer,
    request_id: Option<Uuid>,
) -> Result<GuardedRegistrationOutcome> {
    create_user_with_invitation_guarded_in_tx_bound(
        tx,
        abuse,
        subject,
        actors,
        proof,
        intent,
        guard_already_verified,
        prepared,
        invitation_token,
        auth_issuer,
        request_id,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn create_user_with_invitation_guarded_in_tx_bound(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    abuse: &AbuseGuard,
    subject: &str,
    actors: &[String],
    proof: Option<&PowProof>,
    intent: &northstar_abuse_policy::PowIntent,
    guard_already_verified: bool,
    prepared: PreparedRegistration,
    invitation_token: Option<&str>,
    auth_issuer: &northstar_auth_postgres::issuance::AuthIssuer,
    request_id: Option<Uuid>,
) -> Result<GuardedRegistrationOutcome> {
    if !guard_already_verified {
        let decision = northstar_abuse_postgres::transaction::verify_in_tx(
            tx,
            abuse,
            AbuseAction::Registration,
            subject,
            actors,
            proof,
            Some(intent),
        )
        .await?;
        match decision {
            TransactionalGuardOutcome::Allowed => {}
            TransactionalGuardOutcome::DeniedNeedsCommit(error) => {
                return Ok(GuardedRegistrationOutcome::AbuseDenied(error));
            }
        }
    }
    // Migration 0242: the database decides the invitation requirement and
    // the hourly limit, and the authentication login grants the account.
    match create_user_with_invitation_in_tx(tx, auth_issuer, prepared, invitation_token, request_id)
        .await
    {
        Ok(user) => Ok(GuardedRegistrationOutcome::Created(user)),
        Err(RegistrationError::Internal(error)) => Err(error),
        Err(error) => Ok(GuardedRegistrationOutcome::Rejected(error)),
    }
}
