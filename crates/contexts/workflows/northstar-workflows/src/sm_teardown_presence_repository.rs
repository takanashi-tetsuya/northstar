//! PostgreSQL reads for durable SM unavailable presence authorization.

use anyhow::Result;
use northstar_session_application::sm_teardown_presence::*;
use sqlx::PgPool;
use uuid::Uuid;

mod terminal;

#[derive(Clone)]
pub struct PostgresSmTeardownPresenceRepository {
    pool: PgPool,
}

impl PostgresSmTeardownPresenceRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl SmTeardownPresenceRepository for PostgresSmTeardownPresenceRepository {
    /// A row whose subscription is not an RFC 6121 state names no presence
    /// subscriber, so it is left out as it was when the state was a string.
    async fn roster_contacts(&self, owner_id: Uuid) -> Result<Vec<RosterPresenceContact>> {
        Ok(
            northstar_roster_postgres::roster::roster(&self.pool, owner_id)
                .await?
                .into_iter()
                .filter_map(|(jid, _, subscription, _)| {
                    SubscriptionType::parse(&subscription)
                        .map(|subscription| RosterPresenceContact { jid, subscription })
                })
                .collect(),
        )
    }
}
