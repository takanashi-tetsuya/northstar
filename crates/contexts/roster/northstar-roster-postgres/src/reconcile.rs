//! Bounded roster and subscription reconcile read (migration 0251).

use anyhow::Result;
use northstar_roster_application::reconcile::{
    RosterReconcileHead, RosterReconcileRepository, ROSTER_RECONCILE_BATCH,
};
use sqlx::{PgPool, Row};
use uuid::Uuid;

#[derive(Clone)]
pub struct PostgresRosterReconcileRepository {
    pool: PgPool,
}

impl PostgresRosterReconcileRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl RosterReconcileRepository for PostgresRosterReconcileRepository {
    async fn reconcile_heads(&self, accounts: &[(Uuid, i64)]) -> Result<Vec<RosterReconcileHead>> {
        anyhow::ensure!(
            accounts.len() <= ROSTER_RECONCILE_BATCH,
            "roster reconcile reads at most {ROSTER_RECONCILE_BATCH} accounts"
        );
        if accounts.is_empty() {
            return Ok(Vec::new());
        }
        let (ids, generations): (Vec<Uuid>, Vec<i64>) = accounts.iter().copied().unzip();
        let rows = sqlx::query(
            "SELECT account_id, auth_generation, roster_version, aged_pending, \
                    (EXTRACT(EPOCH FROM aged_newest) * 1000000)::BIGINT AS aged_newest, \
                    (EXTRACT(EPOCH FROM aged_before) * 1000000)::BIGINT AS aged_before \
               FROM northstar_roster_reconcile_heads($1, $2)",
        )
        .bind(&ids)
        .bind(&generations)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(RosterReconcileHead {
                    account_id: row.try_get("account_id")?,
                    auth_generation: row.try_get("auth_generation")?,
                    roster_version: row.try_get("roster_version")?,
                    aged_pending: row.try_get("aged_pending")?,
                    aged_newest_micros: row.try_get("aged_newest")?,
                    aged_before_micros: row.try_get("aged_before")?,
                })
            })
            .collect()
    }
}
