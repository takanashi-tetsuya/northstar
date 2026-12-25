pub use northstar_delivery_core::{
    recipient_delivery_identity, DurableDelivery, DurableDeliverySuperseded, MixDelivery,
    MixTransportCompletion, RecipientDeliveryIdentity, SmUnackedStanza, TransportOwnershipSource,
};
use northstar_delivery_core::{
    GuardedEnqueue, OrderedOutboundSink, OutboundFuture, OutboundQueueError,
};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

mod bounded_queue;
use bounded_queue::BoundedQueue;
mod live_hold;
pub use live_hold::LiveMessageHold;
mod volatile_policy;
use volatile_policy::{FinalOutboundAdmission, FinalOutboundPolicy, VolatilePolicySink};

/// The transport's sealed authentication control. The session layer only
/// checks that the queued bytes are the sealed control; the transport reads
/// its own holder back through `OutboundItem::auth_control`.
pub trait AuthControl: std::any::Any + std::fmt::Debug + Send + Sync {
    fn validate_control(&self, control: &str) -> anyhow::Result<()>;
}

/// Process-local provenance; it is not a stanza attribute or part of SM storage.
#[derive(Clone, Copy, Debug)]
pub enum PresenceDelivery {
    Status {
        source_epoch: Option<u64>,
    },
    RemoteStatus {
        connection: uuid::Uuid,
        sequence: u64,
    },
    ProbeReply,
    Directed,
}

/// A database-backed C2S delivery which must not be acknowledged merely
/// because it entered an in-memory channel. The transport removes the exact
/// durable row only after the transport's recoverable acknowledgement
/// boundary (XEP-0198 h, BOSH response ack, or the explicit non-SM socket
/// write fallback).
#[derive(Clone, Debug)]
pub struct OutboundItem {
    pub stanza: String,
    /// Selection membership for the exact BOSH authentication control. Clone
    /// copies membership and aliases the same one-use holder below; this bit
    /// alone grants no publication authority. Neither field is persisted in SM
    /// or the BOSH response cache.
    bosh_auth_control: bool,
    auth_publication: Option<std::sync::Arc<dyn AuthControl>>,
    /// The one authoritative durable source, if this stanza is recoverable.
    /// C2S offline messages and MIX recipient leases are deliberately a tagged
    /// union: a transport can transfer or acknowledge exactly one source.
    pub durable_source: Option<TransportOwnershipSource>,
    /// One-shot completion for a durable MIX source. This is intentionally
    /// distinct from the legacy generic receipt: it names an exact lease and
    /// distinguishes direct socket completion from SM/BOSH persistence.
    pub mix_handoff: Option<MixTransportHandoff>,
    /// Completion signal for a clustered MUC policy outbox item. It is fired
    /// at durable SM/BOSH ownership or after a non-SM socket write, never when
    /// the stanza merely enters the bounded process channel.
    pub transport_receipt: Option<mpsc::UnboundedSender<()>>,
    /// Process-local shutdown notification completion. TCP/WS confirm only
    /// after their write succeeds; BOSH waits for the client's response ACK.
    /// SM persistence alone never confirms this signal or stores it for replay.
    pub transport_write_receipt: Option<mpsc::UnboundedSender<()>>,
    /// Process-wide transient SM replay reservation. BOSH attaches the same
    /// shared hold to every control/replay fragment until the corresponding
    /// HTTP response body is completed or discarded. Ordinary routed stanzas
    /// never set this field.
    pub transient_sm_capacity: Option<std::sync::Arc<Vec<crate::sm_capacity::SmCapacityLease>>>,
    snapshot_push_fence: Option<CancellationToken>,
    pub presence_delivery: Option<PresenceDelivery>,
    /// The item's share of the byte bound of the queue it waits in.
    queued_bytes: Option<std::sync::Arc<tokio::sync::OwnedSemaphorePermit>>,
}

pub type RouteEnqueue = northstar_message_core::route_item::RouteEnqueue<OutboundItem>;
pub type RouteSendError = northstar_message_core::route_item::RouteSendError<OutboundItem>;

impl northstar_message_core::route_item::RouteItem for OutboundItem {
    fn plain(stanza: String) -> Self {
        Self::plain(stanza)
    }
    fn durable(stanza: String, delivery: DurableDelivery) -> Self {
        Self::durable(stanza, delivery)
    }
    fn stanza(&self) -> &str {
        &self.stanza
    }
    fn c2s_delivery(&self) -> Option<DurableDelivery> {
        self.c2s_delivery()
    }
    fn validate_durable_source_shape(&self) -> bool {
        self.validate_durable_source_shape()
    }
}

impl OutboundItem {
    pub fn plain(stanza: String) -> Self {
        Self {
            stanza,
            bosh_auth_control: false,
            auth_publication: None,
            durable_source: None,
            mix_handoff: None,
            transport_receipt: None,
            transport_write_receipt: None,
            transient_sm_capacity: None,
            snapshot_push_fence: None,
            presence_delivery: None,
            queued_bytes: None,
        }
    }

    pub fn durable(stanza: String, delivery: DurableDelivery) -> Self {
        Self {
            stanza,
            bosh_auth_control: false,
            auth_publication: None,
            durable_source: Some(TransportOwnershipSource::C2s(delivery)),
            mix_handoff: None,
            transport_receipt: None,
            transport_write_receipt: None,
            transient_sm_capacity: None,
            snapshot_push_fence: None,
            presence_delivery: None,
            queued_bytes: None,
        }
    }

    pub fn durable_mix(
        stanza: String,
        delivery: MixDelivery,
    ) -> (Self, oneshot::Receiver<MixTransportCompletion>) {
        let (handoff, receiver) = MixTransportHandoff::new();
        (
            Self {
                stanza,
                bosh_auth_control: false,
                auth_publication: None,
                durable_source: Some(TransportOwnershipSource::Mix(delivery)),
                mix_handoff: Some(handoff),
                transport_receipt: None,
                transport_write_receipt: None,
                transient_sm_capacity: None,
                snapshot_push_fence: None,
                presence_delivery: None,
                queued_bytes: None,
            },
            receiver,
        )
    }

    pub fn c2s_delivery(&self) -> Option<DurableDelivery> {
        self.durable_source.and_then(TransportOwnershipSource::c2s)
    }

    pub fn mix_delivery(&self) -> Option<MixDelivery> {
        self.durable_source.and_then(TransportOwnershipSource::mix)
    }

    /// Only MIX sources carry a hand-off completion capability.  Keeping
    /// this invariant explicit prevents a generic BOSH receipt from ever
    /// standing in for a durable MIX acknowledgement.
    pub fn validate_durable_source_shape(&self) -> bool {
        matches!(
            (self.durable_source, self.mix_handoff.is_some()),
            (None | Some(TransportOwnershipSource::C2s(_)), false)
                | (Some(TransportOwnershipSource::Mix(_)), true)
        )
    }

    pub fn complete_mix_handoff(&self, completion: MixTransportCompletion) {
        if let Some(handoff) = &self.mix_handoff {
            handoff.complete(completion);
        }
    }

    pub fn with_transport_receipt(stanza: String, receipt: mpsc::UnboundedSender<()>) -> Self {
        Self {
            stanza,
            bosh_auth_control: false,
            auth_publication: None,
            durable_source: None,
            mix_handoff: None,
            transport_receipt: Some(receipt),
            transport_write_receipt: None,
            transient_sm_capacity: None,
            snapshot_push_fence: None,
            presence_delivery: None,
            queued_bytes: None,
        }
    }

    pub fn with_transport_write_receipt(
        stanza: String,
        receipt: mpsc::UnboundedSender<()>,
    ) -> Self {
        Self {
            transport_write_receipt: Some(receipt),
            ..Self::plain(stanza)
        }
    }

    pub fn resume_fragment(
        stanza: String,
        capacity: std::sync::Arc<Vec<crate::sm_capacity::SmCapacityLease>>,
    ) -> Self {
        Self {
            stanza,
            bosh_auth_control: false,
            auth_publication: None,
            durable_source: None,
            mix_handoff: None,
            transport_receipt: None,
            transport_write_receipt: None,
            transient_sm_capacity: Some(capacity),
            snapshot_push_fence: None,
            presence_delivery: None,
            queued_bytes: None,
        }
    }

    /// The transport took the item: it makes room for the next one, also when
    /// the transport keeps it (XEP-0352, BOSH) under a bound of its own.
    pub fn leave_queue(&mut self) {
        self.queued_bytes = None;
    }

    /// Whether a sender hears of the loss of this item and delivers it again.
    pub fn is_recoverable(&self) -> bool {
        self.durable_source.is_some()
            || self.transport_receipt.is_some()
            || self.transport_write_receipt.is_some()
            || self.auth_publication.is_some()
    }

    pub fn is_bosh_auth_control(&self) -> bool {
        self.bosh_auth_control
    }

    pub fn snapshot_push_is_current(&self) -> Option<bool> {
        self.snapshot_push_fence
            .as_ref()
            .map(|fence| !fence.is_cancelled())
    }

    pub fn with_auth_publication(mut self, holder: impl AuthControl) -> anyhow::Result<Self> {
        holder.validate_control(&self.stanza)?;
        self.bosh_auth_control = true;
        self.auth_publication = Some(std::sync::Arc::new(holder));
        Ok(self)
    }

    pub fn auth_control(&self) -> Option<&dyn AuthControl> {
        self.auth_publication.as_deref()
    }

    pub fn confirm_transport_ownership(&self) {
        if let Some(receipt) = &self.transport_receipt {
            let _ = receipt.send(());
        }
    }

    pub fn confirm_transport_write(&self) {
        if let Some(receipt) = &self.transport_write_receipt {
            let _ = receipt.send(());
        }
    }
}

pub use northstar_delivery_core::bosh_ownership::BoshResponseOwnership;

/// Clone-safe, exactly-once completion capability for one MIX outbound item.
/// Multiple queue stages may clone an item, but only the stage that durably
/// owns or actually writes it can take the sender.
#[derive(Clone)]
pub struct MixTransportHandoff {
    completion: std::sync::Arc<std::sync::Mutex<Option<oneshot::Sender<MixTransportCompletion>>>>,
}

impl std::fmt::Debug for MixTransportHandoff {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let completion_available = self
            .completion
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some();
        formatter
            .debug_struct("MixTransportHandoff")
            .field("completion_available", &completion_available)
            .finish()
    }
}

impl MixTransportHandoff {
    fn new() -> (Self, oneshot::Receiver<MixTransportCompletion>) {
        let (sender, receiver) = oneshot::channel();
        (
            Self {
                completion: std::sync::Arc::new(std::sync::Mutex::new(Some(sender))),
            },
            receiver,
        )
    }

    fn complete(&self, completion: MixTransportCompletion) {
        let sender = self
            .completion
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(sender) = sender {
            let _ = sender.send(completion);
        }
    }
}

/// Session-facing ordered output port. The session and protocol layers do not
/// own a Tokio channel: the concrete queue is injected behind the
/// transport-neutral `OrderedOutboundSink` capability.
#[derive(Clone)]
pub struct OutboundSender {
    inner: std::sync::Arc<dyn VolatilePolicySink>,
    /// Live messages that wait behind an offline replay; shared by every clone.
    live: std::sync::Arc<live_hold::LiveLine>,
    /// A full durable queue is a transport failure, not an offline-routing
    /// decision.  Every clone shares this latch so the owning transport is
    /// torn down before a later stanza can cross the delivery gap.
    backpressure_disconnect: CancellationToken,
    /// Shared by every clone, like the transport.
    replay: crate::replay::ReplayRecord,
}

impl std::fmt::Debug for OutboundSender {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OutboundSender")
            .field(
                "backpressure_disconnected",
                &self.backpressure_disconnect.is_cancelled(),
            )
            .finish_non_exhaustive()
    }
}

impl OutboundSender {
    pub fn new(inner: mpsc::Sender<OutboundItem>) -> Self {
        let backpressure_disconnect = CancellationToken::new();
        let queue = BoundedQueue::new(inner);
        Self {
            live: std::sync::Arc::new(live_hold::LiveLine::new(
                queue.clone(),
                backpressure_disconnect.clone(),
            )),
            inner: std::sync::Arc::new(TokioOutboundSink {
                queue,
                backpressure_disconnect: backpressure_disconnect.clone(),
            }),
            backpressure_disconnect,
            replay: Default::default(),
        }
    }

    /// What the offline replays on this transport hold in the database.
    pub fn replay_record(&self) -> &crate::replay::ReplayRecord {
        &self.replay
    }

    pub fn backpressure_disconnect(&self) -> CancellationToken {
        self.backpressure_disconnect.clone()
    }

    /// Whether the transport has taken every accepted stanza. A send that
    /// still waits for room, or a closed transport, counts as not taken.
    pub fn is_drained(&self) -> bool {
        self.inner.is_drained() && self.live.is_empty()
    }

    /// Let live messages with a durable source wait until the hold ends, so
    /// that an offline replay can queue older messages before them.
    pub fn hold_live_messages(&self) -> LiveMessageHold {
        self.live.hold()
    }

    /// Ends a stream that has a gap or falls behind. It cannot be resumed: its
    /// client starts anew, and asks for what it may have missed.
    pub fn disconnect_backpressured_transport(&self) {
        self.backpressure_disconnect.cancel();
    }

    /// Queue a stanza that nobody has stored and nobody sends again, such as
    /// one of a room. When the queue is full, the stream has a gap that its
    /// client cannot see, so it ends.
    pub fn try_send_unstored(
        &self,
        stanza: String,
    ) -> Result<(), mpsc::error::TrySendError<String>> {
        let sent = self.try_send(stanza);
        if matches!(sent, Err(mpsc::error::TrySendError::Full(_))) {
            self.disconnect_backpressured_transport();
        }
        sent
    }

    /// Whether the connection has ended or ends now.
    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }

    pub fn is_backpressured(&self) -> bool {
        self.backpressure_disconnect.is_cancelled()
    }

    pub fn try_send(&self, stanza: String) -> Result<(), mpsc::error::TrySendError<String>> {
        self.try_send_item(OutboundItem::plain(stanza))
            .map_err(map_try_send_error)
    }

    pub fn try_send_snapshot_push(
        &self,
        stanza: String,
        fence: &CancellationToken,
    ) -> Result<(), mpsc::error::TrySendError<String>> {
        self.try_send_item(OutboundItem {
            snapshot_push_fence: Some(fence.clone()),
            ..OutboundItem::plain(stanza)
        })
        .map_err(map_try_send_error)
    }

    pub fn try_send_presence(
        &self,
        stanza: String,
        delivery: PresenceDelivery,
    ) -> Result<(), mpsc::error::TrySendError<String>> {
        let mut item = OutboundItem::plain(stanza);
        item.presence_delivery = Some(delivery);
        self.try_send_item(item).map_err(map_try_send_error)
    }

    pub fn try_send_durable(
        &self,
        stanza: String,
        delivery: DurableDelivery,
    ) -> Result<(), mpsc::error::TrySendError<String>> {
        self.try_send_route_item(RouteEnqueue::unobserved(OutboundItem::durable(
            stanza, delivery,
        )))
        .map_err(|error| match error {
            RouteSendError::Full(item) => mpsc::error::TrySendError::Full(item.stanza),
            RouteSendError::Closed(item) => mpsc::error::TrySendError::Closed(item.stanza),
            RouteSendError::Binding(_) => unreachable!("unobserved enqueue has no binding permit"),
        })
    }

    /// Preserve the exact refused item, including its source and completion
    /// channels. A positive receipt is retained at the actual queue boundary.
    #[expect(
        clippy::result_large_err,
        reason = "A refused route returns the same item and ownership by value for recovery."
    )]
    pub fn try_send_route_item(&self, enqueue: RouteEnqueue) -> Result<(), RouteSendError> {
        use northstar_message_core::route_item::QueueRefusal;
        enqueue.send_with(|item| {
            let durable = item.c2s_delivery().is_some();
            self.try_send_item(item).map_err(|error| match error {
                mpsc::error::TrySendError::Full(item) => {
                    if durable {
                        self.backpressure_disconnect.cancel();
                    }
                    QueueRefusal::Full(item)
                }
                mpsc::error::TrySendError::Closed(item) => QueueRefusal::Closed(item),
            })
        })
    }

    /// Enqueue one leased MIX source and return the completion receiver for
    /// its actual transport boundary. Queue admission alone is never a
    /// completion: a full queue latches the transport closed so an ordered
    /// source cannot be overtaken by a later retry.
    pub fn try_send_durable_mix(
        &self,
        stanza: String,
        delivery: MixDelivery,
    ) -> Result<oneshot::Receiver<MixTransportCompletion>, mpsc::error::TrySendError<String>> {
        let (item, receiver) = OutboundItem::durable_mix(stanza, delivery);
        match self.try_send_item(item) {
            Ok(()) => Ok(receiver),
            Err(mpsc::error::TrySendError::Full(item)) => {
                self.backpressure_disconnect.cancel();
                Err(mpsc::error::TrySendError::Full(item.stanza))
            }
            Err(mpsc::error::TrySendError::Closed(item)) => {
                Err(mpsc::error::TrySendError::Closed(item.stanza))
            }
        }
    }

    pub async fn send(&self, stanza: String) -> Result<(), mpsc::error::SendError<String>> {
        self.send_item(OutboundItem::plain(stanza))
            .await
            .map_err(|error| mpsc::error::SendError(error.0.stanza))
    }

    pub async fn send_if_current<F, P>(
        &self,
        stanza: String,
        is_current: F,
        policy: P,
    ) -> Result<bool, mpsc::error::SendError<String>>
    where
        F: Fn() -> bool + Send + Sync,
        P: std::future::Future<Output = bool> + Send,
    {
        self.send_if_current_and(stanza, is_current, policy, || true)
            .await
    }

    /// After capacity and policy are confirmed, run the last admission check
    /// immediately before the reserved queue slot accepts the stanza.
    pub async fn send_if_current_and<F, P, A>(
        &self,
        stanza: String,
        is_current: F,
        policy: P,
        admit: A,
    ) -> Result<bool, mpsc::error::SendError<String>>
    where
        F: Fn() -> bool + Send + Sync,
        P: std::future::Future<Output = bool> + Send,
        A: FnOnce() -> bool + Send,
    {
        match self
            .inner
            .enqueue_with_policy(
                OutboundItem::plain(stanza),
                &is_current,
                Some(Box::pin(policy)),
                Some(Box::new(admit)),
            )
            .await
        {
            Ok(GuardedEnqueue::Queued) => Ok(true),
            Ok(GuardedEnqueue::Stale(_)) => Ok(false),
            Err(error) => Err(mpsc::error::SendError(error.into_item().stanza)),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn send_durable(
        &self,
        stanza: String,
        delivery: DurableDelivery,
    ) -> Result<(), mpsc::error::SendError<String>> {
        self.send_item(OutboundItem::durable(stanza, delivery))
            .await
            .map_err(|error| mpsc::error::SendError(error.0.stanza))
    }

    /// Queue one durable delivery only while its caller-owned routing fence is
    /// still current. The predicate is evaluated before waiting for channel
    /// capacity and again after capacity is reserved, immediately before the
    /// item crosses the in-memory transport boundary. It does not wait behind
    /// [`Self::hold_live_messages`]: this is the replay's own path.
    ///
    /// `Ok(false)` means the routing fence changed and the item was not queued;
    /// the caller still owns its durable database projection and must release
    /// or retry that projection. A transport closure remains an error.
    pub async fn send_durable_if_current<F>(
        &self,
        stanza: String,
        delivery: DurableDelivery,
        is_current: F,
    ) -> Result<bool, mpsc::error::SendError<String>>
    where
        F: Fn() -> bool + Send + Sync,
    {
        self.send_item_if_current(OutboundItem::durable(stanza, delivery), is_current)
            .await
            .map_err(|error| mpsc::error::SendError(error.0.stanza))
    }

    pub fn try_send_with_transport_receipt(
        &self,
        stanza: String,
        receipt: mpsc::UnboundedSender<()>,
    ) -> Result<(), mpsc::error::TrySendError<String>> {
        self.try_send_receipted_item(OutboundItem::with_transport_receipt(stanza, receipt))
    }

    pub fn try_send_with_transport_write_receipt(
        &self,
        stanza: String,
        receipt: mpsc::UnboundedSender<()>,
    ) -> Result<(), mpsc::error::TrySendError<String>> {
        self.try_send_receipted_item(OutboundItem::with_transport_write_receipt(stanza, receipt))
    }

    fn try_send_receipted_item(
        &self,
        item: OutboundItem,
    ) -> Result<(), mpsc::error::TrySendError<String>> {
        match self.try_send_item(item) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(item)) => {
                // A receipted item cannot be silently skipped in stream order.
                // Durable policy/outbox items retain their database recovery;
                // a volatile shutdown notification instead remains explicitly
                // unconfirmed. In both cases close an overloaded transport so
                // later stanzas cannot overtake the rejected item.
                self.backpressure_disconnect.cancel();
                Err(mpsc::error::TrySendError::Full(item.stanza))
            }
            Err(mpsc::error::TrySendError::Closed(item)) => {
                Err(mpsc::error::TrySendError::Closed(item.stanza))
            }
        }
    }

    #[expect(
        clippy::result_large_err,
        reason = "Rejected queue admission returns the same item and ownership by value for recovery"
    )]
    fn try_send_item(
        &self,
        item: OutboundItem,
    ) -> Result<(), mpsc::error::TrySendError<OutboundItem>> {
        if self.backpressure_disconnect.is_cancelled() {
            return Err(mpsc::error::TrySendError::Closed(item));
        }
        self.live
            .offer(item, |item| self.inner.try_enqueue(item))
            .map_err(map_queue_error)
    }

    async fn send_item(
        &self,
        item: OutboundItem,
    ) -> Result<(), mpsc::error::SendError<OutboundItem>> {
        self.inner
            .enqueue(item)
            .await
            .map_err(|error| mpsc::error::SendError(error.into_item()))
    }

    async fn send_item_if_current<F>(
        &self,
        item: OutboundItem,
        is_current: F,
    ) -> Result<bool, mpsc::error::SendError<OutboundItem>>
    where
        F: Fn() -> bool + Send + Sync,
    {
        let replayed = item.c2s_delivery();
        let admit = || {
            if let Some(delivery) = replayed {
                self.live.replayed(delivery.message_id);
            }
            true
        };
        match self
            .inner
            .enqueue_with_policy(item, &is_current, None, Some(Box::new(admit)))
            .await
        {
            Ok(GuardedEnqueue::Queued) => Ok(true),
            Ok(GuardedEnqueue::Stale(_)) => Ok(false),
            Err(error) => Err(mpsc::error::SendError(error.into_item())),
        }
    }
}

struct TokioOutboundSink {
    queue: BoundedQueue,
    backpressure_disconnect: CancellationToken,
}

impl OrderedOutboundSink<OutboundItem> for TokioOutboundSink {
    fn try_enqueue(&self, item: OutboundItem) -> Result<(), OutboundQueueError<OutboundItem>> {
        if self.backpressure_disconnect.is_cancelled() {
            return Err(OutboundQueueError::Closed(item));
        }
        self.queue.try_send(item).map_err(|error| match error {
            mpsc::error::TrySendError::Full(item) => OutboundQueueError::Backpressured(item),
            mpsc::error::TrySendError::Closed(item) => OutboundQueueError::Closed(item),
        })
    }

    fn enqueue<'a>(&'a self, item: OutboundItem) -> OutboundFuture<'a, OutboundItem, ()> {
        Box::pin(async move {
            let always_current = || true;
            match self.enqueue_if_current(item, &always_current).await? {
                GuardedEnqueue::Queued => Ok(()),
                GuardedEnqueue::Stale(_) => {
                    unreachable!("an unconditional outbound send cannot lose its guard")
                }
            }
        })
    }

    fn enqueue_if_current<'a>(
        &'a self,
        item: OutboundItem,
        is_current: &'a (dyn Fn() -> bool + Send + Sync),
    ) -> OutboundFuture<'a, OutboundItem, GuardedEnqueue<OutboundItem>> {
        self.enqueue_with_policy(item, is_current, None, None)
    }
}

impl VolatilePolicySink for TokioOutboundSink {
    fn is_drained(&self) -> bool {
        self.queue.is_drained()
    }

    fn is_closed(&self) -> bool {
        self.backpressure_disconnect.is_cancelled() || self.queue.is_closed()
    }

    fn enqueue_with_policy<'a>(
        &'a self,
        item: OutboundItem,
        is_current: &'a (dyn Fn() -> bool + Send + Sync),
        policy: Option<FinalOutboundPolicy<'a>>,
        admit: Option<FinalOutboundAdmission<'a>>,
    ) -> OutboundFuture<'a, OutboundItem, GuardedEnqueue<OutboundItem>> {
        Box::pin(async move {
            if !is_current() {
                return Ok(GuardedEnqueue::Stale(item));
            }
            let place = tokio::select! {
                biased;
                _ = self.backpressure_disconnect.cancelled() => {
                    return Err(OutboundQueueError::Closed(item));
                }
                place = self.queue.reserve(item.stanza.len()) => match place {
                    Some(place) => place,
                    None => return Err(OutboundQueueError::Closed(item)),
                },
            };
            if self.backpressure_disconnect.is_cancelled() {
                return Err(OutboundQueueError::Closed(item));
            }
            if !is_current() {
                return Ok(GuardedEnqueue::Stale(item));
            }
            if let Some(policy) = policy {
                if !policy.await {
                    return Ok(GuardedEnqueue::Stale(item));
                }
                if self.backpressure_disconnect.is_cancelled() {
                    return Err(OutboundQueueError::Closed(item));
                }
                if !is_current() {
                    return Ok(GuardedEnqueue::Stale(item));
                }
            }
            if admit.is_some_and(|admit| !admit()) {
                return Ok(GuardedEnqueue::Stale(item));
            }
            place.send(item);
            Ok(GuardedEnqueue::Queued)
        })
    }
}

fn map_queue_error(
    error: OutboundQueueError<OutboundItem>,
) -> mpsc::error::TrySendError<OutboundItem> {
    match error {
        OutboundQueueError::Backpressured(item) => mpsc::error::TrySendError::Full(item),
        OutboundQueueError::Closed(item) => mpsc::error::TrySendError::Closed(item),
    }
}

fn map_try_send_error(
    error: mpsc::error::TrySendError<OutboundItem>,
) -> mpsc::error::TrySendError<String> {
    match error {
        mpsc::error::TrySendError::Full(item) => mpsc::error::TrySendError::Full(item.stanza),
        mpsc::error::TrySendError::Closed(item) => mpsc::error::TrySendError::Closed(item.stanza),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn a_queue_is_drained_only_while_the_transport_took_everything() {
        let (inner, mut transport) = mpsc::channel(2);
        let sender = OutboundSender::new(inner);
        assert!(sender.is_drained());
        sender.try_send("<presence/>".to_owned()).unwrap();
        assert!(!sender.is_drained());
        transport.try_recv().unwrap();
        assert!(sender.is_drained());
        // A lost transport drops its queue without taking the stanzas.
        sender.try_send("<presence/>".to_owned()).unwrap();
        drop(transport);
        assert!(!sender.is_drained());
    }

    #[test]
    fn recovers_only_the_recipient_authoritative_identity() {
        let message_id = Uuid::from_u128(2);
        let stanza = format!(
            "<message to='Bob@Example.COM/Phone'><stanza-id xmlns='urn:xmpp:sid:0' by='sender.test' id='ignored'/><stanza-id xmlns='urn:xmpp:sid:0' by='bob@example.com' id='{message_id}'/></message>"
        );
        assert_eq!(
            recipient_delivery_identity(&stanza, "bob@example.com/OtherResource"),
            RecipientDeliveryIdentity::Exact(message_id)
        );
    }

    #[test]
    fn rejects_ambiguous_or_unrelated_identities() {
        let first = Uuid::from_u128(3);
        let second = Uuid::from_u128(4);
        let ambiguous = format!(
            "<message><stanza-id xmlns='urn:xmpp:sid:0' by='bob@example.com' id='{first}'/><stanza-id xmlns='urn:xmpp:sid:0' by='Bob@Example.COM' id='{second}'/></message>"
        );
        assert_eq!(
            recipient_delivery_identity(&ambiguous, "bob@example.com"),
            RecipientDeliveryIdentity::Invalid
        );

        let unrelated = format!(
            "<message><stanza-id xmlns='urn:xmpp:sid:0' by='mallory.example' id='{first}'/></message>"
        );
        assert_eq!(
            recipient_delivery_identity(&unrelated, "bob@example.com"),
            RecipientDeliveryIdentity::Missing
        );

        let malformed = "<message><stanza-id xmlns='urn:xmpp:sid:0' by='bob@example.com' id='not-a-uuid'/></message>";
        assert_eq!(
            recipient_delivery_identity(malformed, "bob@example.com"),
            RecipientDeliveryIdentity::Invalid
        );
    }

    #[tokio::test]
    async fn durable_queue_saturation_latches_the_transport_closed() {
        let (inner, mut receiver) = mpsc::channel(1);
        let sender = OutboundSender::new(inner);
        let disconnect = sender.backpressure_disconnect();
        sender.try_send("older".to_owned()).unwrap();

        let delivery = DurableDelivery {
            recipient_id: Uuid::from_u128(10),
            message_id: Uuid::from_u128(11),
            claim_id: None,
        };
        assert!(matches!(
            sender.try_send_durable("gap".to_owned(), delivery),
            Err(mpsc::error::TrySendError::Full(stanza)) if stanza == "gap"
        ));
        assert!(disconnect.is_cancelled());

        // Even if capacity later becomes available, no newer stanza can pass
        // the durable gap on this connection.
        assert_eq!(receiver.recv().await.unwrap().stanza, "older");
        assert!(matches!(
            sender.try_send("newer".to_owned()),
            Err(mpsc::error::TrySendError::Closed(stanza)) if stanza == "newer"
        ));
    }

    #[tokio::test]
    async fn volatile_queue_saturation_does_not_latch_the_transport_closed() {
        let (inner, _receiver) = mpsc::channel(1);
        let sender = OutboundSender::new(inner);
        sender.try_send("first".to_owned()).unwrap();
        assert!(matches!(
            sender.try_send("second".to_owned()),
            Err(mpsc::error::TrySendError::Full(stanza)) if stanza == "second"
        ));
        assert!(!sender.backpressure_disconnect().is_cancelled());
    }

    #[tokio::test]
    async fn guarded_durable_send_rechecks_after_waiting_for_capacity() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };

        let (inner, mut receiver) = mpsc::channel(1);
        let sender = OutboundSender::new(inner);
        sender.try_send("older".to_owned()).unwrap();
        let current = Arc::new(AtomicBool::new(true));
        let first_check = Arc::new(tokio::sync::Notify::new());
        let delivery = DurableDelivery {
            recipient_id: Uuid::from_u128(12),
            message_id: Uuid::from_u128(13),
            claim_id: Some(Uuid::from_u128(14)),
        };

        let guarded_send = sender.send_durable_if_current("guarded".to_owned(), delivery, {
            let current = Arc::clone(&current);
            let first_check = Arc::clone(&first_check);
            move || {
                first_check.notify_one();
                current.load(Ordering::Acquire)
            }
        });
        let invalidate_after_wait_started = async {
            first_check.notified().await;
            current.store(false, Ordering::Release);
            assert_eq!(receiver.recv().await.unwrap().stanza, "older");
        };
        let (sent, ()) = tokio::join!(guarded_send, invalidate_after_wait_started);

        assert!(!sent.unwrap());
        assert!(receiver.try_recv().is_err());
        assert!(!sender.backpressure_disconnect().is_cancelled());
    }

    #[tokio::test]
    async fn receipt_queue_saturation_latches_the_transport_closed() {
        let (inner, mut receiver) = mpsc::channel(1);
        let sender = OutboundSender::new(inner);
        let disconnect = sender.backpressure_disconnect();
        sender.try_send("older".to_owned()).unwrap();

        let (receipt, mut receipt_rx) = mpsc::unbounded_channel();
        assert!(matches!(
            sender.try_send_with_transport_receipt("policy-gap".to_owned(), receipt),
            Err(mpsc::error::TrySendError::Full(stanza)) if stanza == "policy-gap"
        ));
        assert!(disconnect.is_cancelled());
        assert!(receipt_rx.recv().await.is_none());

        assert_eq!(receiver.recv().await.unwrap().stanza, "older");
        assert!(matches!(
            sender.try_send("newer".to_owned()),
            Err(mpsc::error::TrySendError::Closed(stanza)) if stanza == "newer"
        ));
    }
}
