//! What the offline replays of one connection hold in the database.
//!
//! The end of a connection can stop a replay between any two steps, and leave
//! claimed messages in a queue that nobody reads any more. The client is often
//! back within a second. Its next replay would find the lease taken and the
//! messages claimed until both expire, so whoever closes the connection gives
//! them up.
//!
//! Every token is written down before the database sees it: a claim can commit
//! although the replay that asked for it is gone.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use uuid::Uuid;

/// Far more pages than fit into the queue of a transport, and more replays
/// than one connection runs at the same time.
const REMEMBERED: usize = 64;

/// The owner lease of a replay that has not come to its end.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeldReplayLease {
    pub recipient_id: Uuid,
    pub resource: String,
    pub owner_token: Uuid,
}

#[derive(Debug, Default)]
pub struct ReplayLeftovers {
    /// Several replays of one connection overlap: the one of the login, and
    /// those for messages stored since.
    pub leases: Vec<HeldReplayLease>,
    /// The account and the claim of each page. Messages that the client has
    /// got are gone, so what still has one of these claims was not delivered.
    pub pages: Vec<(Uuid, Uuid)>,
}

fn remember<T>(list: &mut Vec<T>, item: T) {
    if list.len() == REMEMBERED {
        list.remove(0);
    }
    list.push(item);
}

/// Shared by every clone of a transport's sender.
#[derive(Clone, Debug, Default)]
pub struct ReplayRecord(Arc<Mutex<ReplayLeftovers>>);

impl ReplayRecord {
    fn lock(&self) -> MutexGuard<'_, ReplayLeftovers> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn starting(&self, lease: HeldReplayLease) {
        remember(&mut self.lock().leases, lease);
    }

    /// The replay holds this lease no longer, or never got it.
    pub fn finished(&self, owner_token: Uuid) {
        self.lock()
            .leases
            .retain(|lease| lease.owner_token != owner_token);
    }

    pub fn claiming(&self, recipient_id: Uuid, page_claim: Uuid) {
        remember(&mut self.lock().pages, (recipient_id, page_claim));
    }

    pub fn take(&self) -> ReplayLeftovers {
        std::mem::take(&mut *self.lock())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_replay_does_not_hide_the_lease_of_the_first() {
        let record = ReplayRecord::default();
        let lease = |token| HeldReplayLease {
            recipient_id: Uuid::from_u128(1),
            resource: "phone".to_owned(),
            owner_token: Uuid::from_u128(token),
        };
        record.starting(lease(10));
        // It finds the lease taken.
        record.starting(lease(11));
        record.finished(Uuid::from_u128(11));
        assert_eq!(record.take().leases, [lease(10)]);
        for token in 0..100 {
            record.starting(lease(token));
        }
        let kept = record.take().leases;
        assert_eq!((kept.len(), &kept[63]), (REMEMBERED, &lease(99)));
    }
}
