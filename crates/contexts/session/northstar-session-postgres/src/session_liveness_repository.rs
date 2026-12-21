//! Bounded session lease liveness read (migration 0253).

use anyhow::Result;
use northstar_session_application::session_liveness::{
    SessionLivenessRepository, SESSION_LIVENESS_BATCH,
};
use sqlx::PgPool;

#[derive(Clone)]
pub struct PostgresSessionLivenessRepository {
    pool: PgPool,
}

impl PostgresSessionLivenessRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl SessionLivenessRepository for PostgresSessionLivenessRepository {
    async fn alive_full_jids(&self, full_jids: &[String]) -> Result<Vec<String>> {
        anyhow::ensure!(
            full_jids.len() <= SESSION_LIVENESS_BATCH,
            "session liveness reads at most {SESSION_LIVENESS_BATCH} full JIDs"
        );
        if full_jids.is_empty() {
            return Ok(Vec::new());
        }
        Ok(
            sqlx::query_scalar("SELECT full_jid FROM northstar_session_leases_alive($1)")
                .bind(full_jids)
                .fetch_all(&self.pool)
                .await?,
        )
    }
}
