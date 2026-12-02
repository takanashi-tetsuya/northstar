//! Claim-bounded waits and route takeover for stream resumption.

use std::sync::{atomic::Ordering, Arc};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SmRouteTakeover {
    Acquired,
    Dropping,
    Conflict,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RouteRemovalWait {
    Removed,
    ConnectionCancelled,
    ClaimLeaseExpired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ClaimBoundWaitAbort {
    ConnectionCancelled,
    ClaimLeaseExpired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PendingAuthorityWait {
    AuthorityChanged,
    RouteRemoved,
    ConnectionCancelled,
    RetryBoundary,
}

async fn wait_for_route_removed(mut removed: tokio::sync::watch::Receiver<bool>) {
    while !*removed.borrow() {
        if removed.changed().await.is_err() {
            break;
        }
    }
}

pub(super) async fn wait_for_pending_authority(
    subscription: &mut northstar_session_application::sm::SmAuthoritySubscription,
    route_removed: Option<tokio::sync::watch::Receiver<bool>>,
    disconnect: &tokio_util::sync::CancellationToken,
    retry_at: tokio::time::Instant,
) -> PendingAuthorityWait {
    let route = async move {
        match route_removed {
            Some(removed) => wait_for_route_removed(removed).await,
            None => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(route);
    tokio::select! {
        biased;
        _ = subscription.changed() => PendingAuthorityWait::AuthorityChanged,
        _ = &mut route => PendingAuthorityWait::RouteRemoved,
        _ = disconnect.cancelled() => PendingAuthorityWait::ConnectionCancelled,
        _ = tokio::time::sleep_until(retry_at) => PendingAuthorityWait::RetryBoundary,
    }
}

pub(super) async fn lock_mix_presence_gate_for_claim(
    gate: Arc<tokio::sync::Mutex<()>>,
    disconnect: &tokio_util::sync::CancellationToken,
    claim_deadline: tokio::time::Instant,
) -> std::result::Result<tokio::sync::OwnedMutexGuard<()>, ClaimBoundWaitAbort> {
    if tokio::time::Instant::now() >= claim_deadline {
        return Err(ClaimBoundWaitAbort::ClaimLeaseExpired);
    }
    let guard = tokio::select! {
        biased;
        _ = disconnect.cancelled() => return Err(ClaimBoundWaitAbort::ConnectionCancelled),
        _ = tokio::time::sleep_until(claim_deadline) => return Err(ClaimBoundWaitAbort::ClaimLeaseExpired),
        guard = gate.lock_owned() => guard,
    };
    if tokio::time::Instant::now() >= claim_deadline {
        drop(guard);
        return Err(ClaimBoundWaitAbort::ClaimLeaseExpired);
    }
    Ok(guard)
}

/// Wait for the terminal notification of one exact route incarnation.
///
/// `watch` retains the terminal value, which closes the subscribe-after-remove
/// lost-wakeup window. Callers must still re-read the route map after
/// `Removed`: another connection may already have installed the same full JID.
pub(super) async fn wait_for_exact_route_removal(
    mut removed: tokio::sync::watch::Receiver<bool>,
    disconnect: &tokio_util::sync::CancellationToken,
    claim_deadline: tokio::time::Instant,
) -> RouteRemovalWait {
    loop {
        if *removed.borrow() {
            return RouteRemovalWait::Removed;
        }
        tokio::select! {
            biased;
            changed = removed.changed() => {
                if changed.is_err() || *removed.borrow() {
                    return RouteRemovalWait::Removed;
                }
            }
            _ = disconnect.cancelled() => {
                // Prefer a concurrently committed removal over abandoning the
                // claim; either result is safe, but this preserves progress.
                return if *removed.borrow() {
                    RouteRemovalWait::Removed
                } else {
                    RouteRemovalWait::ConnectionCancelled
                };
            }
            _ = tokio::time::sleep_until(claim_deadline) => {
                return if *removed.borrow() {
                    RouteRemovalWait::Removed
                } else {
                    RouteRemovalWait::ClaimLeaseExpired
                };
            }
        }
    }
}

pub(super) fn claim_sm_route_lifecycle(lifecycle: &std::sync::atomic::AtomicU8) -> SmRouteTakeover {
    match lifecycle.compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => SmRouteTakeover::Acquired,
        Err(1) => SmRouteTakeover::Dropping,
        Err(_) => SmRouteTakeover::Conflict,
    }
}
