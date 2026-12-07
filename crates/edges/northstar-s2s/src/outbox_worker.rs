//! The supervised worker that drains the durable federation outbox: expiry and its bounces,
//! authenticated route recovery and claims. It runs beside the S2S listener rather than inside
//! its accept loop, so a slow drain never delays an accept. With federation disabled by policy it
//! still expires rows (and bounces them), since admission does not depend on that policy.

use crate::host::S2sHost;
use crate::outbound::{dispatch_due_outbox, expire_due_outbox};
use std::{sync::Arc, time::Duration};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// How often the worker drains without a wake-up.
const OUTBOX_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Drain the outbox every poll interval and after every wake-up until `cancel` fires. Closing
/// every sender of `wake` only stops the wake-ups: the poll keeps running.
pub async fn serve<H: S2sHost>(
    state: Arc<H>,
    mut wake: mpsc::Receiver<()>,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    let federation_enabled = state.s2s_federation_enabled();
    let context = state.s2s_outbox_dispatch_context();
    let mut poll = tokio::time::interval(OUTBOX_POLL_INTERVAL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut wake_open = true;
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            _ = poll.tick() => {}
            woken = wake.recv(), if wake_open => {
                if woken.is_none() {
                    wake_open = false;
                    continue;
                }
            }
        }
        let drained = if federation_enabled {
            dispatch_due_outbox(&context, &state).await
        } else {
            expire_due_outbox(&context, &state).await
        };
        if let Err(error) = drained {
            tracing::error!(?error, "failed to drain the durable federation outbox");
        }
    }
}
