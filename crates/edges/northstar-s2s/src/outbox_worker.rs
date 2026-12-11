//! The supervised worker that drains the durable federation outbox: expiry and its bounces,
//! authenticated route recovery and claims. It runs beside the S2S listener rather than inside
//! its accept loop, so a slow drain never delays an accept. With federation disabled by policy it
//! still expires rows (and bounces them), since admission does not depend on that policy.

use crate::host::S2sHost;
use crate::outbound::{dispatch_due_outbox, expire_due_outbox};
use northstar_federation_application::registry::S2sConnectionRegistry;
use std::{future::Future, sync::Arc, time::Duration};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// How often the worker drains without a wake-up.
const OUTBOX_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Drain the outbox every poll interval, after every wake-up and after every completed delivery
/// until `cancel` fires. Closing every sender of `wake` only stops the wake-ups: the poll keeps
/// running.
pub async fn serve<H: S2sHost>(
    state: Arc<H>,
    wake: mpsc::Receiver<()>,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    let federation_enabled = state.s2s_federation_enabled();
    let context = state.s2s_outbox_dispatch_context();
    let registry = Arc::clone(&context.registry);
    let (context, state) = (&context, &state);
    drive(wake, &registry, cancel, || async move {
        if federation_enabled {
            dispatch_due_outbox(context, state).await
        } else {
            expire_due_outbox(context, state).await
        }
    })
    .await
}

/// Only a domain's FIFO head can be claimed. A completed delivery therefore
/// wakes this loop through the registry, so the domain's next row goes out at
/// once instead of one row per poll interval.
async fn drive<Drain, Drained>(
    mut wake: mpsc::Receiver<()>,
    registry: &S2sConnectionRegistry,
    cancel: CancellationToken,
    mut drain: Drain,
) -> anyhow::Result<()>
where
    Drain: FnMut() -> Drained,
    Drained: Future<Output = anyhow::Result<()>>,
{
    let mut poll = tokio::time::interval(OUTBOX_POLL_INTERVAL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut wake_open = true;
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            _ = poll.tick() => {}
            _ = registry.outbox_progress() => {}
            woken = wake.recv(), if wake_open => {
                if woken.is_none() {
                    wake_open = false;
                    continue;
                }
            }
        }
        if let Err(error) = drain().await {
            tracing::error!(?error, "failed to drain the durable federation outbox");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::VecDeque, sync::Mutex};

    /// A burst for one domain, where only the FIFO head is claimable and each
    /// claimed row completes shortly after the drain hands it to its route.
    #[tokio::test(start_paused = true)]
    async fn completed_delivery_claims_the_next_row_without_waiting_a_poll() {
        const ROWS: usize = 20;
        let registry = Arc::new(S2sConnectionRegistry::default());
        let queue = Arc::new(Mutex::new((0..ROWS).collect::<VecDeque<_>>()));
        let in_flight = Arc::new(Mutex::new(false));
        let (delivered_tx, mut delivered) = mpsc::unbounded_channel();
        let (_wake_tx, wake) = mpsc::channel(1);
        let cancel = CancellationToken::new();
        let started = tokio::time::Instant::now();
        let worker = tokio::spawn({
            let (registry, cancel) = (Arc::clone(&registry), cancel.clone());
            async move {
                let drain_registry = Arc::clone(&registry);
                drive(wake, &registry, cancel, move || {
                    let (queue, in_flight) = (Arc::clone(&queue), Arc::clone(&in_flight));
                    let (registry, delivered) = (Arc::clone(&drain_registry), delivered_tx.clone());
                    async move {
                        // The head stays unclaimable while its delivery is in flight.
                        if std::mem::replace(&mut *in_flight.lock().unwrap(), true) {
                            return Ok(());
                        }
                        let Some(row) = queue.lock().unwrap().pop_front() else {
                            *in_flight.lock().unwrap() = false;
                            return Ok(());
                        };
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                            *in_flight.lock().unwrap() = false;
                            delivered.send(row).unwrap();
                            registry.notify_outbox_progress();
                        });
                        Ok(())
                    }
                })
                .await
            }
        });
        for expected in 0..ROWS {
            assert_eq!(delivered.recv().await, Some(expected), "per-domain order");
        }
        let elapsed = started.elapsed();
        assert!(
            elapsed < OUTBOX_POLL_INTERVAL,
            "{ROWS} queued rows took {elapsed:?}; each waited for a poll"
        );
        cancel.cancel();
        worker.await.unwrap().unwrap();
    }
}
