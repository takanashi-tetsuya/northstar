//! Bounded PostgreSQL cleanup for durable anti-abuse state.

use crate::effects::AbuseEffects;
use anyhow::Result;
use sqlx::PgPool;
use std::future::Future;
use std::time::{Duration, Instant};

/// The most rows one call of a deletion capability of migration 0218 removes.
const DELETION_BATCH: i64 = 1_000;
/// How long one run works on the backlog of one table. Strangers can add more
/// rows in a minute than one batch removes.
const BACKLOG_BUDGET: Duration = Duration::from_secs(5);

/// Each statement commits independently, as it did before this repository
/// boundary. A failed later deletion does not roll back an earlier batch.
pub(crate) async fn cleanup(
    pool: &PgPool,
    effects: &impl AbuseEffects,
    issue_window_seconds: u64,
    actor_stale_seconds: u64,
) -> Result<()> {
    // A flood must not turn one maintenance tick into an unbounded delete or
    // lock spike on the same database that serves live sessions. Each batch
    // is short and commits on its own, and the time for all of them is
    // limited; the next run continues.
    delete_backlog(BACKLOG_BUDGET, || {
        sqlx::query_scalar("SELECT northstar_abuse_pow_challenges_delete_expired()").fetch_one(pool)
    })
    .await?;
    let window = i64::try_from(issue_window_seconds).unwrap_or(i64::MAX);
    delete_backlog(BACKLOG_BUDGET, || {
        sqlx::query_scalar("SELECT northstar_abuse_challenge_issue_windows_delete_stale($1)")
            .bind(window)
            .fetch_one(pool)
    })
    .await?;
    let stale = i64::try_from(actor_stale_seconds).unwrap_or(i64::MAX);
    delete_backlog(BACKLOG_BUDGET, || {
        sqlx::query_scalar("SELECT northstar_abuse_actor_states_delete_stale($1)")
            .bind(stale)
            .fetch_one(pool)
    })
    .await?;
    // Migration 0222: expired admissions are deleted by a capability; the
    // delete trigger still releases each row's shard slot.
    sqlx::query("SELECT northstar_abuse_message_admissions_delete_expired($1)")
        .bind(northstar_abuse_policy::MESSAGE_ADMISSION_CLEANUP_BATCH)
        .fetch_one(pool)
        .await?;
    effects.delete_expired_offline_admissions(pool).await
}

/// Delete batch after batch until one is not full or `budget` is used up. The
/// deletion returns its row count, or nothing for a horizon it refuses.
async fn delete_backlog<F>(budget: Duration, mut delete_batch: impl FnMut() -> F) -> Result<()>
where
    F: Future<Output = Result<Option<i64>, sqlx::Error>>,
{
    let started = Instant::now();
    while delete_batch().await?.unwrap_or(0) >= DELETION_BATCH && started.elapsed() < budget {}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    /// The result of a future that never waits.
    fn ready<T>(future: impl Future<Output = T>) -> T {
        match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(result) => result,
            Poll::Pending => panic!("nothing here waits"),
        }
    }

    /// How many batches a run takes over `backlog` rows.
    fn batches(budget: Duration, mut backlog: i64) -> usize {
        let mut batches = 0;
        ready(delete_backlog(budget, || {
            let deleted = backlog.min(DELETION_BATCH);
            backlog -= deleted;
            batches += 1;
            async move { Ok(Some(deleted)) }
        }))
        .unwrap();
        batches
    }

    #[test]
    fn a_run_deletes_until_the_backlog_is_gone_or_its_time_is_used_up() {
        let budget = Duration::from_secs(60);
        assert_eq!(batches(budget, 0), 1);
        assert_eq!(batches(budget, 999), 1);
        assert_eq!(batches(budget, 12_500), 13);
        assert_eq!(batches(Duration::ZERO, 12_500), 1);
    }

    #[test]
    fn a_refused_horizon_ends_the_run() {
        let mut calls = 0;
        ready(delete_backlog(Duration::from_secs(60), || {
            calls += 1;
            async { Ok(None) }
        }))
        .unwrap();
        assert_eq!(calls, 1);
    }
}
