//! Login-specific anti-abuse capabilities for SASL and Passkeys.

use anyhow::Result;
use northstar_abuse_policy::{GuardError, PowIntent, PowProof, WorkRequirement};
use std::future::Future;

pub trait SaslLoginAbuseRepository: Send + Sync {
    /// Advance the actors' abuse state to now and return the work it
    /// requires. This is an admission command, not an observation: it creates
    /// missing actor state, applies decay and carries state across an abuse
    /// key rotation, and persists the result (C8-20).
    fn advance_requirement(
        &self,
        actors: &[String],
    ) -> impl Future<Output = Result<WorkRequirement>> + Send;
    fn record_failure(&self, actors: &[String]) -> impl Future<Output = Result<()>> + Send;
}

/// Whether a SASL credential attempt may proceed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoginAdmission {
    Admitted,
    /// The actors must wait or prove work first; SASL offers no proof step,
    /// so the attempt fails.
    Limited,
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
    pub async fn admit(&self, actors: &[String]) -> Result<LoginAdmission> {
        let requirement = self.repository.advance_requirement(actors).await?;
        Ok(
            if requirement.work_factor > 1 || requirement.retry_after_seconds > 0 {
                LoginAdmission::Limited
            } else {
                LoginAdmission::Admitted
            },
        )
    }

    pub async fn record_failure(&self, actors: &[String]) -> Result<()> {
        self.repository.record_failure(actors).await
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
