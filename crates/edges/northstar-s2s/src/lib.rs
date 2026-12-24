//! The server-to-server transport of Northstar: federation endpoint discovery (SRV, XEP-0368 and XEP-0487
//! host-meta), TLS and certificate identity for XMPP servers, bounded stream reads and writes, stream management and
//! resumption (XEP-0198), the supervised outbox worker and the outbound connection actors that deliver what it
//! claims, inbound stream negotiation and sessions, and external components (XEP-0114 and XEP-0225). It reaches the node only through the
//! ports in [`host`] and [`inbound_host`]; inbound authorization and routing stay generic over the node.

#![forbid(unsafe_code)]

pub mod admission;
pub mod components;
pub mod dns;
pub mod host;
pub mod inbound;
pub mod inbound_host;
pub mod outbound;
pub mod outbox;
pub mod outbox_worker;
pub mod peer_failures;
pub mod resume;
mod sm;
#[cfg(test)]
mod test_host;
pub mod tls;
pub mod util;

/// Pause of an S2S or component listener after `accept` ran out of
/// descriptors, buffers or memory.
const ACCEPT_RESOURCE_BACKOFF: std::time::Duration = std::time::Duration::from_secs(1);
