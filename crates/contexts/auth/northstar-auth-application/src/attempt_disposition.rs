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
    /// A FAST token that lapsed or predates a credential change: the client
    /// is told to fall back to its password and is not charged.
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
    /// failure; a lapsed or stale token asks for the password instead.
    pub fn of_fast<T>(result: &AuthenticationResult<T>) -> Self {
        match result {
            AuthenticationResult::Authenticated(_) => Self::Authenticated,
            AuthenticationResult::UnknownCredentials
            | AuthenticationResult::Disabled
            | AuthenticationResult::ReplayedCredentials => Self::ProofFailure,
            AuthenticationResult::StaleGeneration | AuthenticationResult::ExpiredCredentials => {
                Self::CredentialsExpired
            }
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
