//! XMPP adapter of the message context: the client message stanza pipeline, from policy and abuse
//! admission through archiving, delivery, Carbons and personal retraction, and XEP-0215 external
//! service discovery.

#![forbid(unsafe_code)]

mod away_message;
pub mod extdisco;
pub mod federated_message;
pub mod messaging;
pub mod ports;
mod protocol_session;
pub use self::protocol_session::ExtDiscoHandlers;
pub mod push_routing;
mod retractions;

#[cfg(test)]
mod test_support;
