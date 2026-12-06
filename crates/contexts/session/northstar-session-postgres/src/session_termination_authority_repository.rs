//! PostgreSQL adapter for an exact cluster session-route authority read.

use anyhow::Result;
use northstar_session_application::session_termination_authority::{
    SessionRouteAuthority, SessionTerminationAuthorityRepository,
};
use sqlx::PgPool;

pub struct PostgresSessionTerminationAuthorityRepository {
    pool: PgPool,
}

impl PostgresSessionTerminationAuthorityRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl SessionTerminationAuthorityRepository for PostgresSessionTerminationAuthorityRepository {
    async fn route_authority(
        &self,
        namespace: &str,
        full_jid: &str,
    ) -> Result<Option<SessionRouteAuthority>> {
        crate::cluster_session_route::cluster_session_route_authority(
            &self.pool, namespace, full_jid,
        )
        .await
    }
}
