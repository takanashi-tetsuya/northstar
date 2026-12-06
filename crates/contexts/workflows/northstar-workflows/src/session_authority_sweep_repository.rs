//! Read-only PostgreSQL adapter for live-session credential maintenance.

use anyhow::Result;
use northstar_session_application::session_authority_sweep::{
    AccountAuthState, SessionAuthorityProjection, SessionAuthoritySweepRepository,
};
use sqlx::PgPool;
use uuid::Uuid;

pub struct PostgresSessionAuthoritySweepRepository {
    pool: PgPool,
}

impl PostgresSessionAuthoritySweepRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl SessionAuthoritySweepRepository for PostgresSessionAuthoritySweepRepository {
    async fn authority_projection(
        &self,
        user_ids: &[Uuid],
        agents: &[(Uuid, Uuid)],
    ) -> Result<SessionAuthorityProjection> {
        let rows =
            northstar_auth_postgres::users::session_authority_rows(&self.pool, user_ids, agents)
                .await?;
        Ok(SessionAuthorityProjection {
            accounts: rows
                .accounts
                .into_iter()
                .map(|(user_id, state)| {
                    (
                        user_id,
                        AccountAuthState {
                            auth_generation: state.auth_generation.into(),
                            is_disabled: state.is_disabled,
                        },
                    )
                })
                .collect(),
            device_epochs: rows.device_epochs,
        })
    }
}
