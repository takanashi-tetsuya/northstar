//! How one XMPP authentication attempt ended, whatever transport carried it
//! (C8-18).
//!
//! A protocol edge classifies its credential result here and maps only the
//! disposition to its own wire condition. Whether the attempt charges the
//! pre-authentication abuse budget is decided by the disposition, not by the
//! exit path the edge happened to take.

use crate::authentication::AuthenticationResult;

/// The terminal outcome of one credential attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttemptDisposition {
    /// The client completed a credential exchange for an identity other than
    /// the one its stream asserted. The authoritative credential command is
    /// never invoked (C8-05).
    IdentityMismatch,
    /// The credential did not prove a current account.
    ProofFailure,
    /// A FAST proof that matched no live token: the token lapsed, predates a
    /// credential change, or its account is unknown or disabled. The client
    /// is told to fall back to its password. Every such refusal reads the
    /// same and none is charged, so FAST is not an account-existence oracle
    /// and a client whose token lapsed is not locked out of its password
    /// fallback. A FAST proof cannot guess a password, so there is nothing
    /// for the budget to slow down.
    CredentialsExpired,
    /// The stored credential could not be reproduced: an operator-key
    /// mismatch or durable corruption, never a client error.
    IntegrityFailure,
    /// The backend could not decide; nothing is known about the credential.
    BackendFailure,
    Authenticated,
}

impl AttemptDisposition {
    /// Classify the result of a password-backed mechanism (PLAIN, SCRAM or
    /// EXTERNAL). Every refusal is a proof failure there: a stale or replayed
    /// fence reads the same as a wrong password.
    pub fn of_password<T>(result: &AuthenticationResult<T>) -> Self {
        match result {
            AuthenticationResult::Authenticated(_) => Self::Authenticated,
            AuthenticationResult::UnknownCredentials
            | AuthenticationResult::Disabled
            | AuthenticationResult::StaleGeneration
            | AuthenticationResult::ExpiredCredentials
            | AuthenticationResult::ReplayedCredentials => Self::ProofFailure,
            AuthenticationResult::IntegrityFailure => Self::IntegrityFailure,
            AuthenticationResult::BackendFailure(_) => Self::BackendFailure,
        }
    }

    /// Classify the result of a FAST proof. A replayed counter is a proof
    /// failure. An unknown or disabled account, and a token that lapsed,
    /// is stale or does not exist, all ask for the password the same way:
    /// distinguishing them would tell an unauthenticated client whether an
    /// account exists.
    pub fn of_fast<T>(result: &AuthenticationResult<T>) -> Self {
        match result {
            AuthenticationResult::Authenticated(_) => Self::Authenticated,
            AuthenticationResult::ReplayedCredentials => Self::ProofFailure,
            AuthenticationResult::UnknownCredentials
            | AuthenticationResult::Disabled
            | AuthenticationResult::StaleGeneration
            | AuthenticationResult::ExpiredCredentials => Self::CredentialsExpired,
            AuthenticationResult::IntegrityFailure => Self::IntegrityFailure,
            AuthenticationResult::BackendFailure(_) => Self::BackendFailure,
        }
    }

    /// Whether the attempt charges the pre-authentication abuse budget of its
    /// client address and claimed account, exactly once.
    pub fn charges_login_failure(self) -> bool {
        matches!(self, Self::IdentityMismatch | Self::ProofFailure)
    }
}

#[cfg(test)]
mod tests;
