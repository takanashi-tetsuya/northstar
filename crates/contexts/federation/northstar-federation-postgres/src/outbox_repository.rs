//! PostgreSQL implementation of durable federation admission.
use northstar_federation_application::outbox::FederationOutboxRepository;
use northstar_federation_core::{FederationAdmission, S2sOutboxPolicy};
use sqlx::PgPool;

#[derive(Clone)]
pub struct PostgresFederationOutboxRepository {
    pool: PgPool,
}

impl PostgresFederationOutboxRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl FederationOutboxRepository for PostgresFederationOutboxRepository {
    async fn enqueue<'a>(
        &'a self,
        admission: &'a FederationAdmission,
        policy: S2sOutboxPolicy,
    ) -> anyhow::Result<()> {
        crate::enqueue_s2s_outbox(&self.pool, admission, policy).await?;
        Ok(())
    }
}
