//! Live messages wait here while an offline replay hands older ones to the
//! same transport queue, so that one sender's messages keep their order
//! (RFC 6120, section 10.1).
//!
//! Only items with a durable C2S source wait. Their row stays in the spool
//! until the transport owns it, so a waiting message is as safe as a queued
//! one when the connection or the process ends. Everything else (IQ,
//! presence, errors, Carbons, group chat, MIX and messages that must not be
//! stored) has no such copy and is queued at once.

use super::{bounded_queue::BoundedQueue, OutboundItem};
use northstar_delivery_core::OutboundQueueError;
use std::{
    collections::{HashSet, VecDeque},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard, PoisonError,
    },
    time::Duration,
};
use tokio::{
    sync::mpsc,
    time::{sleep_until, Instant},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// The same bytes as the stanzas deferred for an inactive client (XEP-0352).
/// The number is bounded by the item capacity of the transport queue.
const MAX_WAITING_BYTES: usize = 2 * 1024 * 1024;

/// How long live messages wait behind one replay at most. A replay that takes
/// longer continues, and new messages may then arrive before older ones.
const LIMIT: Duration = Duration::from_secs(5);

type Offered = Result<(), OutboundQueueError<OutboundItem>>;

pub(super) struct LiveLine {
    queue: BoundedQueue,
    backpressure_disconnect: CancellationToken,
    waiting: Mutex<Waiting>,
}

#[derive(Default)]
struct Waiting {
    holds: usize,
    /// The end of the latest hold; nothing starts to wait after it.
    until: Option<Instant>,
    items: VecDeque<OutboundItem>,
    bytes: usize,
    /// Messages the replay queued itself during these holds. The replay took
    /// over their row, so the live item is superseded and must not follow.
    replayed: HashSet<Uuid>,
}

impl Waiting {
    /// The size of the message that [`Self::pop`] takes next.
    fn next_bytes(&mut self) -> Option<usize> {
        while let Some(item) = self.items.front() {
            let bytes = item.stanza.len();
            if !item
                .c2s_delivery()
                .is_some_and(|delivery| self.replayed.contains(&delivery.message_id))
            {
                return Some(bytes);
            }
            self.items.pop_front();
            self.bytes -= bytes;
        }
        None
    }

    fn pop(&mut self) -> Option<OutboundItem> {
        self.bytes -= self.next_bytes()?;
        self.items.pop_front()
    }
}

impl LiveLine {
    pub(super) fn new(queue: BoundedQueue, backpressure_disconnect: CancellationToken) -> Self {
        Self {
            queue,
            backpressure_disconnect,
            waiting: Mutex::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.lock().items.is_empty()
    }

    /// Take a live item: it waits during a hold and is sent otherwise. When
    /// no more may wait, or not for longer, the oldest waiting message goes
    /// out as it would without a replay, so live messages never overtake each
    /// other.
    #[expect(
        clippy::result_large_err,
        reason = "the refused item goes back to the caller unchanged"
    )]
    pub(super) fn offer(
        &self,
        item: OutboundItem,
        send: impl Fn(OutboundItem) -> Offered,
    ) -> Offered {
        if item.c2s_delivery().is_none() {
            return send(item);
        }
        let mut waiting = self.lock();
        if waiting.holds == 0 {
            drop(waiting);
            return send(item);
        }
        while waiting.items.len() >= self.queue.max_items()
            || waiting.bytes.saturating_add(item.stanza.len()) > MAX_WAITING_BYTES
            || waiting.until.is_some_and(|until| until <= Instant::now())
        {
            let Some(oldest) = waiting.pop() else {
                return send(item);
            };
            // The caller closes a transport that refuses a durable item, and
            // the rows of all waiting messages stay in the spool.
            match send(oldest) {
                Ok(()) => {}
                Err(OutboundQueueError::Backpressured(_)) => {
                    return Err(OutboundQueueError::Backpressured(item));
                }
                Err(OutboundQueueError::Closed(_)) => {
                    return Err(OutboundQueueError::Closed(item));
                }
            }
        }
        waiting.bytes += item.stanza.len();
        waiting.items.push_back(item);
        Ok(())
    }

    /// The replay is about to queue this message itself.
    pub(super) fn replayed(&self, message_id: Uuid) {
        let mut waiting = self.lock();
        if waiting.holds > 0 {
            waiting.replayed.insert(message_id);
        }
    }

    pub(super) fn hold(self: &Arc<Self>) -> LiveMessageHold {
        let until = Instant::now() + LIMIT;
        let mut waiting = self.lock();
        waiting.holds += 1;
        waiting.until = Some(until);
        LiveMessageHold {
            line: Arc::clone(self),
            until,
            released: AtomicBool::new(false),
        }
    }
}

/// Live messages of one transport wait while this exists.
pub struct LiveMessageHold {
    line: Arc<LiveLine>,
    until: Instant,
    released: AtomicBool,
}

impl LiveMessageHold {
    /// End the hold when its time is over.
    pub async fn expire(&self) {
        sleep_until(self.until).await;
        self.release().await;
    }

    /// End the hold: every waiting message takes the next free place in the
    /// queue. This waits for a slow transport instead of closing it, and may
    /// be cancelled and called again.
    pub async fn release(&self) {
        while !self.leave() {
            let Some(bytes) = self.line.lock().next_bytes() else {
                continue;
            };
            let place = tokio::select! {
                biased;
                () = self.line.backpressure_disconnect.cancelled() => return,
                place = self.line.queue.reserve(bytes) => place,
            };
            let Some(place) = place else { return };
            // Under the lock, so that no later message can go first. The
            // message this place was made for may have gone out already.
            let mut waiting = self.line.lock();
            if waiting.next_bytes() == Some(bytes) {
                if let Some(item) = waiting.pop() {
                    place.send(item);
                }
            }
        }
    }

    /// Leave, unless this is the last hold and messages still wait.
    fn leave(&self) -> bool {
        let mut waiting = self.line.lock();
        if self.released.load(Ordering::Relaxed) {
            return true;
        }
        if waiting.holds == 1 {
            if !waiting.items.is_empty() {
                return false;
            }
            waiting.replayed = HashSet::new();
        }
        waiting.holds -= 1;
        self.released.store(true, Ordering::Relaxed);
        true
    }
}

impl Drop for LiveMessageHold {
    /// The replay never started, was cancelled or panicked. Nothing can wait
    /// for room here, so a full queue closes the transport as it does for
    /// every durable item; the rows stay in the spool.
    fn drop(&mut self) {
        while !self.leave() {
            let mut waiting = self.line.lock();
            let refused = waiting.pop().is_some_and(|item| {
                self.line.backpressure_disconnect.is_cancelled()
                    || match self.line.queue.try_send(item) {
                        Ok(()) => false,
                        Err(mpsc::error::TrySendError::Closed(_)) => true,
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            self.line.backpressure_disconnect.cancel();
                            true
                        }
                    }
            });
            if refused {
                waiting.items.clear();
                waiting.bytes = 0;
            }
        }
    }
}

#[cfg(test)]
#[path = "live_hold_tests.rs"]
mod tests;
