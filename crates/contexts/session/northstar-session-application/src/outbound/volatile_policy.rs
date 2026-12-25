use super::{GuardedEnqueue, OrderedOutboundSink, OutboundFuture, OutboundItem};
use std::{future::Future, pin::Pin};

pub(super) type FinalOutboundPolicy<'a> = Pin<Box<dyn Future<Output = bool> + Send + 'a>>;
pub(super) type FinalOutboundAdmission<'a> = Box<dyn FnOnce() -> bool + Send + 'a>;

pub(super) trait VolatilePolicySink: OrderedOutboundSink<OutboundItem> {
    /// Whether the transport has taken every accepted stanza.
    fn is_drained(&self) -> bool;

    /// Whether the transport takes nothing more.
    fn is_closed(&self) -> bool;

    fn enqueue_with_policy<'a>(
        &'a self,
        item: OutboundItem,
        is_current: &'a (dyn Fn() -> bool + Send + Sync),
        policy: Option<FinalOutboundPolicy<'a>>,
        admit: Option<FinalOutboundAdmission<'a>>,
    ) -> OutboundFuture<'a, OutboundItem, GuardedEnqueue<OutboundItem>>;
}
