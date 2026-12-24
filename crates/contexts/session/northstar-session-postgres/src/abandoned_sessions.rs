//! Ends the sessions that a stopped process left behind.
//!
//! A process that is killed cannot close its sessions, and their leases go on
//! for up to two minutes. Until then the server would refuse to resume those
//! streams and to bind their resources again.

use anyhow::{Context, Result};
use sqlx::{pool::PoolConnection, PgPool, Postgres};
use std::time::Duration;

const CLAIM_ATTEMPTS: u32 = 10;
const CLAIM_RETRY: Duration = Duration::from_millis(200);

/// Claims the client sessions of this database for the process that holds
/// `connection`, which must stay open for the life of the process. PostgreSQL
/// drops the claim with the connection. Returns false while another process
/// holds it; PostgreSQL may need a moment to notice that a killed one is gone.
pub async fn claim_session_ownership(connection: &mut PoolConnection<Postgres>) -> Result<bool> {
    connection.close_on_drop();
    for attempt in 0..CLAIM_ATTEMPTS {
        if attempt > 0 {
            tokio::time::sleep(CLAIM_RETRY).await;
        }
        let claimed: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtextextended(current_database() || ':' || current_schema() || ':northstar:client-sessions:v1', 0))")
            .fetch_one(&mut **connection)
            .await
            .context("could not claim the client sessions")?;
        if claimed {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Ends every session lease. Only the process that owns all client sessions
/// may do this, before it accepts connections. Returns how many were ended.
pub async fn end_abandoned_sessions(pool: &PgPool) -> Result<i64> {
    sqlx::query_scalar("SELECT northstar_session_end_abandoned_leases()")
        .fetch_one(pool)
        .await
        .context("could not end the sessions of the previous process")
}
