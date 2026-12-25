//! Session core for Northstar XMPP streams: transport-neutral stanza dispatch.
//!
//! Handlers and routers are generic over the session and reply types until
//! those types move into this crate in subsequent stages.

#![forbid(unsafe_code)]

pub mod auth_publication;
pub mod away_streams;
pub mod capacity_maintenance;
pub mod caps_effects;
pub mod client_admission;
pub mod frame_execution;
pub mod handler;
pub mod host;
pub mod iq;
pub mod local_routes;
pub mod muc_delivery;
pub use northstar_session_application::outbound;
pub mod protocol;
pub mod replay;
pub mod resume;
pub mod session;
pub mod session_cleanup;
pub mod suspended_resource;
pub mod transport;
pub mod transport_clock;
pub mod transport_entropy;
pub mod transport_parsing;
pub mod wire;

/// The largest XMPP frame any transport accepts and any cluster node forwards.
pub const MAX_XMPP_FRAME_BYTES: usize = 1024 * 1024;
/// Stream negotiation, authentication and registration need a few kilobytes.
pub const MAX_UNAUTHENTICATED_XMPP_FRAME_BYTES: usize = 64 * 1024;

/// The size of one XML frame that a connection may send. A stranger cannot
/// make the server hold and parse as much as a signed-in user.
pub fn max_xmpp_frame_bytes(authenticated: bool) -> usize {
    if authenticated {
        MAX_XMPP_FRAME_BYTES
    } else {
        MAX_UNAUTHENTICATED_XMPP_FRAME_BYTES
    }
}

pub use handler::{HandlerFuture, IqHandler};
pub use iq::{DuplicateIqRoute, IqKind, IqRequest, IqRoute, IqRouter};
