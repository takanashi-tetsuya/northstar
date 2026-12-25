//! The queue between every producer of stanzas and one transport. The Tokio
//! channel bounds the number of items; the bytes are counted here, because a
//! few hundred stanzas of the largest size would otherwise hold hundreds of
//! megabytes for one client that does not read or acknowledge.

use super::OutboundItem;
use std::sync::Arc;
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};

/// How many bytes of stanzas wait for one transport at most: what a stream
/// may leave unacknowledged by default (XEP-0198), and several times the
/// largest stanza a client can send.
const MAX_QUEUED_BYTES: usize = 4 * 1024 * 1024;

/// A stanza larger than the whole budget takes all of it, so that it still
/// fits into an empty queue.
fn permits(bytes: usize) -> u32 {
    bytes.min(MAX_QUEUED_BYTES) as u32
}

#[derive(Clone)]
pub(super) struct BoundedQueue {
    items: mpsc::Sender<OutboundItem>,
    bytes: Arc<Semaphore>,
}

/// Room for one item. Without its bytes it still counts as a queued item, so
/// the queue is not drained while a sender waits for them.
pub(super) struct Place<'a> {
    slot: mpsc::Permit<'a, OutboundItem>,
    bytes: OwnedSemaphorePermit,
}

impl Place<'_> {
    pub(super) fn send(self, mut item: OutboundItem) {
        item.queued_bytes = Some(Arc::new(self.bytes));
        self.slot.send(item);
    }
}

impl BoundedQueue {
    pub(super) fn new(items: mpsc::Sender<OutboundItem>) -> Self {
        Self {
            items,
            bytes: Arc::new(Semaphore::new(MAX_QUEUED_BYTES)),
        }
    }

    pub(super) fn max_items(&self) -> usize {
        self.items.max_capacity()
    }

    pub(super) fn is_closed(&self) -> bool {
        self.items.is_closed()
    }

    pub(super) fn is_drained(&self) -> bool {
        // A dropped receiver discards its queue and returns the room, so the
        // capacity is read first: it only counts while the queue is open.
        let empty = self.items.capacity() == self.items.max_capacity();
        empty && !self.items.is_closed()
    }

    #[expect(
        clippy::result_large_err,
        reason = "the refused item goes back to the caller unchanged"
    )]
    pub(super) fn try_send(
        &self,
        item: OutboundItem,
    ) -> Result<(), mpsc::error::TrySendError<OutboundItem>> {
        let slot = match self.items.try_reserve() {
            Ok(slot) => slot,
            Err(mpsc::error::TrySendError::Full(())) => {
                return Err(mpsc::error::TrySendError::Full(item));
            }
            Err(mpsc::error::TrySendError::Closed(())) => {
                return Err(mpsc::error::TrySendError::Closed(item));
            }
        };
        let bytes = Arc::clone(&self.bytes).try_acquire_many_owned(permits(item.stanza.len()));
        let Ok(bytes) = bytes else {
            return Err(mpsc::error::TrySendError::Full(item));
        };
        Place { slot, bytes }.send(item);
        Ok(())
    }

    /// Wait for room for a stanza of this many bytes. A sender that waits for
    /// bytes keeps later ones out, as one that waits for a slot does. `None`
    /// once the transport is gone.
    pub(super) async fn reserve(&self, bytes: usize) -> Option<Place<'_>> {
        let slot = self.items.reserve().await.ok()?;
        let bytes = tokio::select! {
            biased;
            () = self.items.closed() => return None,
            bytes = Arc::clone(&self.bytes).acquire_many_owned(permits(bytes)) => bytes.ok()?,
        };
        Some(Place { slot, bytes })
    }
}

#[cfg(test)]
#[path = "bounded_queue_tests.rs"]
mod tests;
