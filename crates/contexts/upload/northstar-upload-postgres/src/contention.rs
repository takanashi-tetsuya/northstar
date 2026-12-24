//! Waiting for a lock that another upload holds.
//!
//! Every upload changes the one row of the capacity ledger, and the database
//! refuses at once when another transaction holds it. Applications do not
//! repeat a refused upload, so two files sent together would lose one of them.
//! A refused statement has released its locks and its connection, so nothing is
//! held while waiting here.

use super::*;
use std::time::Duration;
use tokio::time::Instant;

const CONTENTION_BUDGET: Duration = Duration::from_secs(5);

pub(super) struct ContentionBackoff {
    deadline: Instant,
    attempt: u32,
}

impl ContentionBackoff {
    pub(super) fn new() -> Self {
        Self {
            deadline: Instant::now() + CONTENTION_BUDGET,
            attempt: 0,
        }
    }

    /// Sleeps before the next attempt. `false` once the time is used up.
    pub(super) async fn wait(&mut self) -> bool {
        if Instant::now() >= self.deadline {
            return false;
        }
        let range = 20_u64 << self.attempt.min(3);
        self.attempt += 1;
        let jitter = Uuid::new_v4().as_u128() as u64 % range;
        tokio::time::sleep(Duration::from_millis(5 + jitter)).await;
        true
    }
}

/// Repeats a statement that found the capacity ledger or a slot locked.
pub(super) async fn retry_contention<T, F, Fut>(mut call: F) -> std::result::Result<T, sqlx::Error>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<T, sqlx::Error>>,
{
    let mut backoff = ContentionBackoff::new();
    loop {
        match call().await {
            Err(error) if is_retryable_upload_capacity_lock(&error) && backoff.wait().await => {}
            result => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn waiting_ends_when_the_budget_is_used_up() {
        let started = Instant::now();
        let mut backoff = ContentionBackoff::new();
        let mut waits = 0;
        while backoff.wait().await {
            waits += 1;
        }
        let elapsed = started.elapsed();
        assert!(elapsed >= CONTENTION_BUDGET);
        assert!(elapsed < CONTENTION_BUDGET + Duration::from_millis(200));
        assert!(waits > 20, "{waits}");
    }

    #[tokio::test(start_paused = true)]
    async fn only_contention_is_repeated() {
        let mut calls = 0;
        let result = retry_contention(|| {
            calls += 1;
            async { Err::<(), _>(sqlx::Error::RowNotFound) }
        })
        .await;
        assert!(matches!(result, Err(sqlx::Error::RowNotFound)));
        assert_eq!(calls, 1);
    }
}
