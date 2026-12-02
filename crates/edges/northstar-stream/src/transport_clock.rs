//! The transports' clock.
//!
//! Every transport deadline is a Tokio [`Instant`], so a paused test runtime
//! moves the timers and the times they are compared with together. A deadline
//! that does not apply is `None`, not a far-future sentinel.

pub use tokio::time::Instant;

/// Completes at `deadline`, and never when there is none.
pub async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn a_deadline_fires_on_time_and_no_deadline_never_fires() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut timer = Box::pin(sleep_until(Some(deadline)));
        let mut never = Box::pin(sleep_until(None));
        assert!(futures::poll!(timer.as_mut()).is_pending());
        tokio::time::advance(Duration::from_millis(4_999)).await;
        assert!(futures::poll!(timer.as_mut()).is_pending());
        // The timer wheel rounds a deadline up to its next millisecond tick.
        tokio::time::advance(Duration::from_millis(2)).await;
        assert!(futures::poll!(timer.as_mut()).is_ready());
        tokio::time::advance(Duration::from_secs(365 * 24 * 60 * 60)).await;
        assert!(futures::poll!(never.as_mut()).is_pending());
    }
}
