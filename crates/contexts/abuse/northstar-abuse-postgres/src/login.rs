//! PostgreSQL-backed login abuse adapters with distinct SASL and Passkey grants.

use anyhow::Result;
use northstar_abuse_application::guard::AbuseGuard;
use northstar_abuse_application::login::{PasskeyLoginAbuseRepository, SaslLoginAbuseRepository};
use northstar_abuse_policy::{AbuseAction, GuardError, PowIntent, PowProof, WorkRequirement};
use std::{sync::Arc, time::Duration};

pub struct PostgresSaslLoginAbuseRepository {
    guard: Arc<AbuseGuard>,
}

impl PostgresSaslLoginAbuseRepository {
    pub fn new(guard: Arc<AbuseGuard>) -> Self {
        Self { guard }
    }
}

impl SaslLoginAbuseRepository for PostgresSaslLoginAbuseRepository {
    async fn advance_requirement(&self, actors: &[String]) -> Result<WorkRequirement> {
        self.guard
            .advance_requirement(AbuseAction::Login, actors)
            .await
    }

    async fn record_failure(&self, actors: &[String]) -> Result<WorkRequirement> {
        self.guard.record_failure(AbuseAction::Login, actors).await
    }

    async fn marked_beyond(&self, mark: &str, remaining: Duration) -> Result<bool> {
        self.guard
            .marked_beyond(AbuseAction::Login, mark, remaining)
            .await
    }

    async fn mark(&self, mark: &str, lifetime: Duration) -> Result<()> {
        self.guard.mark(AbuseAction::Login, mark, lifetime).await
    }
}

pub struct PostgresPasskeyLoginAbuseRepository {
    guard: Arc<AbuseGuard>,
}

impl PostgresPasskeyLoginAbuseRepository {
    pub fn new(guard: Arc<AbuseGuard>) -> Self {
        Self { guard }
    }
}

impl PasskeyLoginAbuseRepository for PostgresPasskeyLoginAbuseRepository {
    async fn verify(
        &self,
        subject: &str,
        actors: &[String],
        proof: Option<&PowProof>,
        intent: &PowIntent,
    ) -> Result<std::result::Result<WorkRequirement, GuardError>> {
        self.guard
            .verify_or_allow_v2(AbuseAction::Login, subject, actors, proof, intent)
            .await
    }
}
