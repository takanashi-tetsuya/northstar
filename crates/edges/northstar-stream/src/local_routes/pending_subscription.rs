use super::session::OnlineSession;
use northstar_session_application::replay::PendingPresenceCursor;
use std::{
    collections::HashSet,
    sync::{atomic::Ordering, Mutex},
};
use uuid::Uuid;

#[derive(Clone, Eq, Hash, PartialEq)]
pub struct PendingSubscriptionKey {
    source: i16,
    requester: String,
    created_at_micros: i64,
}

impl PendingSubscriptionKey {
    pub fn local(requester: Uuid, created_at_micros: i64) -> Self {
        Self {
            source: 0,
            requester: requester.to_string(),
            created_at_micros,
        }
    }

    pub fn federated(requester: String, created_at_micros: i64) -> Self {
        Self {
            source: 1,
            requester,
            created_at_micros,
        }
    }
}

impl From<&PendingPresenceCursor> for PendingSubscriptionKey {
    fn from(cursor: &PendingPresenceCursor) -> Self {
        Self {
            source: cursor.source,
            requester: cursor.key.clone(),
            created_at_micros: cursor.created_at.timestamp_micros(),
        }
    }
}

/// The identity a subscription request keeps on every path to a resource:
/// the requester's bare JID and the stanza `id` the requester chose. A
/// cluster peer delivers the live request without the pending row's
/// creation time, so this is how a later replay recognises it.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct LiveSubscriptionKey {
    requester: String,
    id: Option<String>,
}

/// Live keys recorded per availability epoch; the per-recipient pending
/// limit is 500, so a full set stops recording rather than growing.
pub const MAX_LIVE_SUBSCRIPTION_KEYS: usize = 512;

impl LiveSubscriptionKey {
    /// Read the key of a `type="subscribe"` presence; any other stanza has none.
    pub fn from_request(stanza: &str) -> Option<Self> {
        let document = roxmltree::Document::parse(stanza).ok()?;
        let root = document.root_element();
        if root.tag_name().name() != "presence" || root.attribute("type") != Some("subscribe") {
            return None;
        }
        Self::new(root.attribute("from")?, root.attribute("id"))
    }

    pub fn new(requester: &str, id: Option<&str>) -> Option<Self> {
        let requester = northstar_xmpp_types::jid::CanonicalJid::parse(requester)
            .ok()?
            .to_bare()
            .to_string();
        Some(Self {
            requester,
            id: id.filter(|id| !id.is_empty()).map(str::to_owned),
        })
    }
}

#[derive(Default)]
struct EpochDeliveries {
    epoch: u64,
    accepted: HashSet<PendingSubscriptionKey>,
    live: HashSet<LiveSubscriptionKey>,
    reconciled: Option<(i32, i64)>,
}

impl EpochDeliveries {
    fn for_epoch(&mut self, epoch: u64) -> &mut Self {
        if self.epoch != epoch {
            *self = Self {
                epoch,
                ..Self::default()
            };
        }
        self
    }

    fn remember_live(&mut self, live: Option<LiveSubscriptionKey>) {
        if let Some(live) = live {
            if self.live.len() < MAX_LIVE_SUBSCRIPTION_KEYS {
                self.live.insert(live);
            }
        }
    }
}

/// Accepted subscription requests in one availability epoch of one resource.
#[derive(Default)]
pub struct PendingSubscriptionDelivery {
    accepted: Mutex<EpochDeliveries>,
}

impl PendingSubscriptionDelivery {
    fn lock(&self) -> std::sync::MutexGuard<'_, EpochDeliveries> {
        self.accepted
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Record the aged pending summary (count, newest microsecond) a
    /// reconcile round replayed for this epoch. Returns false when the same
    /// summary was already replayed, so an unchanged backlog is not read again.
    pub fn begin_reconcile(&self, epoch: u64, summary: (i32, i64)) -> bool {
        let mut deliveries = self.lock();
        let deliveries = deliveries.for_epoch(epoch);
        if deliveries.reconciled == Some(summary) {
            return false;
        }
        deliveries.reconciled = Some(summary);
        true
    }
}

fn session_accepts(session: &OnlineSession, availability_epoch: u64) -> bool {
    session.routable.load(Ordering::Acquire)
        && session.lifecycle.load(Ordering::Acquire) == 0
        && !session.disconnect.is_cancelled()
        && session.available.load(Ordering::Acquire)
        && session.availability_generation.load(Ordering::Acquire) == availability_epoch
}

/// How a delivery path uses the live key of a subscription request.
#[derive(Clone, Debug)]
pub enum LiveSubscription {
    /// No live key (tests and paths without a parsable request).
    Untracked,
    /// A live path: deliver and remember the key. A new request may reuse
    /// an earlier key, so a live path never skips on it.
    Record(LiveSubscriptionKey),
    /// A replay of a stored request: skip it when this resource already
    /// received the same key live in this epoch.
    Replay(LiveSubscriptionKey),
}

impl LiveSubscription {
    pub fn record(stanza: &str) -> Self {
        LiveSubscriptionKey::from_request(stanza).map_or(Self::Untracked, Self::Record)
    }

    pub fn replay(stanza: &str) -> Self {
        LiveSubscriptionKey::from_request(stanza).map_or(Self::Untracked, Self::Replay)
    }
}

/// Admit an exact pending subscription at the synchronous queue boundary.
/// A refused enqueue leaves the request eligible for replay. A replay of a
/// request this resource already received live from a cluster peer (same
/// live key) is not delivered again.
pub fn deliver_pending_subscription(
    session: &OnlineSession,
    availability_epoch: u64,
    key: PendingSubscriptionKey,
    live: LiveSubscription,
    enqueue: impl FnOnce() -> bool,
) -> bool {
    let mut deliveries = session.pending_subscription_delivery.lock();
    if !session_accepts(session, availability_epoch) {
        return false;
    }
    let deliveries = deliveries.for_epoch(availability_epoch);
    let live = match live {
        LiveSubscription::Untracked => None,
        LiveSubscription::Record(live) => Some(live),
        LiveSubscription::Replay(live) => {
            if deliveries.live.contains(&live) {
                return false;
            }
            Some(live)
        }
    };
    if deliveries.accepted.contains(&key) || !enqueue() {
        return false;
    }
    deliveries.accepted.insert(key);
    deliveries.remember_live(live);
    true
}

/// Deliver a live subscription request from a cluster peer, which carries
/// no pending-row key, and remember its live key for this availability
/// epoch, so a reconcile replay of the same pending row skips this resource
/// (ARCH-CLU-VOLATILE, design 4.2). The key is remembered under the same
/// lock as the enqueue.
pub fn deliver_live_subscription_request(
    session: &OnlineSession,
    availability_epoch: u64,
    live: LiveSubscriptionKey,
    enqueue: impl FnOnce() -> bool,
) -> bool {
    let mut deliveries = session.pending_subscription_delivery.lock();
    if !session_accepts(session, availability_epoch) || !enqueue() {
        return false;
    }
    deliveries
        .for_epoch(availability_epoch)
        .remember_live(Some(live));
    true
}
