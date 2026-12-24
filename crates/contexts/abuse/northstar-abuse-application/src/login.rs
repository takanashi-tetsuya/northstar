//! Login-specific anti-abuse capabilities for SASL and Passkeys.

use anyhow::Result;
use northstar_abuse_policy::{GuardError, LoginActors, PowIntent, PowProof, WorkRequirement};
use std::{future::Future, time::Duration};

/// How long an address counts as known to an account after a login.
pub const KNOWN_SOURCE_LIFETIME: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// A login renews a mark that is older than this, so a client that reconnects
/// often writes it once a day.
const KNOWN_SOURCE_RENEWAL: Duration = Duration::from_secs(24 * 60 * 60);

pub trait SaslLoginAbuseRepository: Send + Sync {
    /// Advance the actors' abuse state to now and return the work it
    /// requires. This is an admission command, not an observation: it applies
    /// decay and carries state across an abuse key rotation, and persists the
    /// result (C8-20). It creates no state for an actor that has none.
    fn advance_requirement(
        &self,
        actors: &[String],
    ) -> impl Future<Output = Result<WorkRequirement>> + Send;
    /// Charge one failure and return the requirement that applied before it.
    /// A failure that finds the budget spent is not charged.
    fn record_failure(
        &self,
        actors: &[String],
    ) -> impl Future<Output = Result<WorkRequirement>> + Send;
    /// Whether `mark` stays valid for longer than `remaining`. A plain read.
    fn marked_beyond(
        &self,
        mark: &str,
        remaining: Duration,
    ) -> impl Future<Output = Result<bool>> + Send;
    fn mark(&self, mark: &str, lifetime: Duration) -> impl Future<Output = Result<()>> + Send;
}

/// Whether a SASL credential attempt may proceed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoginAdmission {
    Admitted,
    /// The actors must wait or prove work first; SASL offers no proof step,
    /// so the attempt fails.
    Limited,
}

impl LoginAdmission {
    fn of(requirement: &WorkRequirement) -> Self {
        if requirement.is_pending() {
            Self::Limited
        } else {
            Self::Admitted
        }
    }
}

/// What the client proves its identity with.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoginCredential {
    /// A password or a certificate.
    Password,
    /// A token the server drew at random. Guessing one is hopeless, so only
    /// the pair of address and account limits it.
    Token,
}

pub struct SaslLoginAbuseService<R> {
    repository: R,
}

impl<R: SaslLoginAbuseRepository> SaslLoginAbuseService<R> {
    pub fn new(repository: R) -> Self {
        Self { repository }
    }

    /// Admit one credential attempt by advancing the actors' abuse state.
    /// Each call is an admission that writes; it is never a passive check.
    pub async fn admit(
        &self,
        actors: &LoginActors,
        credential: LoginCredential,
    ) -> Result<LoginAdmission> {
        let actors = self.answerable(actors, credential).await?;
        let requirement = self.repository.advance_requirement(&actors).await?;
        Ok(LoginAdmission::of(&requirement))
    }

    /// Charge one failed attempt. `Limited` means the budget was already
    /// spent when this failure arrived: attempts that were admitted together
    /// must not learn whether their credential was right.
    pub async fn record_failure(
        &self,
        actors: &LoginActors,
        credential: LoginCredential,
    ) -> Result<LoginAdmission> {
        let actors = self.answerable(actors, credential).await?;
        let requirement = self.repository.record_failure(&actors).await?;
        Ok(LoginAdmission::of(&requirement))
    }

    /// The actors this attempt answers for.
    ///
    /// An address that logged in to this account before answers only for the
    /// pair. What strangers do to the same account, or neighbours behind the
    /// same address do to other accounts, cannot shut its owner out.
    async fn answerable(
        &self,
        actors: &LoginActors,
        credential: LoginCredential,
    ) -> Result<Vec<String>> {
        let known = match (credential, actors.known_mark()) {
            (LoginCredential::Token, _) => true,
            (LoginCredential::Password, Some(mark)) => {
                self.repository.marked_beyond(mark, Duration::ZERO).await?
            }
            (LoginCredential::Password, None) => false,
        };
        Ok(if known {
            actors.primary()
        } else {
            actors.all()
        })
    }

    /// Remember that this address logged in to this account.
    pub async fn remember_source(&self, actors: &LoginActors) -> Result<()> {
        let Some(mark) = actors.known_mark() else {
            return Ok(());
        };
        let renewed = KNOWN_SOURCE_LIFETIME.saturating_sub(KNOWN_SOURCE_RENEWAL);
        if self.repository.marked_beyond(mark, renewed).await? {
            return Ok(());
        }
        self.repository.mark(mark, KNOWN_SOURCE_LIFETIME).await
    }
}

pub trait PasskeyLoginAbuseRepository: Send + Sync {
    fn verify(
        &self,
        subject: &str,
        actors: &[String],
        proof: Option<&PowProof>,
        intent: &PowIntent,
    ) -> impl Future<Output = Result<std::result::Result<WorkRequirement, GuardError>>> + Send;
}

pub struct PasskeyLoginAbuseService<R> {
    repository: R,
}

impl<R: PasskeyLoginAbuseRepository> PasskeyLoginAbuseService<R> {
    pub fn new(repository: R) -> Self {
        Self { repository }
    }

    pub async fn verify(
        &self,
        subject: &str,
        actors: &[String],
        proof: Option<&PowProof>,
        intent: &PowIntent,
    ) -> Result<std::result::Result<WorkRequirement, GuardError>> {
        self.repository.verify(subject, actors, proof, intent).await
    }
}

#[cfg(test)]
mod tests;
