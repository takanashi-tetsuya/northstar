//! Capability-injected XMPP session application boundaries and signals.

#![forbid(unsafe_code)]

pub use northstar_session_core::*;
pub mod capacity_maintenance;
pub mod cluster_authority;
pub mod cluster_instance_release;
pub mod cluster_replay_maintenance;
pub mod cluster_session_route_maintenance;
pub mod cluster_session_store;
pub mod node_message_contract_verifier;
pub mod outbound;
pub mod post_actions;
pub mod repository;
pub mod session_authority_sweep;
pub use repository::*;
pub mod replay;
pub mod routing;
pub use routing::RemoteRoutePort;
pub mod session_route_maintenance;
pub mod session_termination_authority;
pub mod sm;
pub mod sm_capacity;
pub mod sm_suspension;
pub mod sm_teardown;
pub mod sm_teardown_presence;
pub mod telemetry;
use std::sync::Arc;
use tokio::sync::watch;
use uuid::Uuid;

/// Lossless lifecycle signal for one exact local route incarnation.
///
/// The sender retains the terminal state, so a waiter which subscribes after
/// the compare-and-remove has committed still observes `Removed`. Binding the
/// signal to the connection UUID prevents a full-JID ABA replacement from
/// satisfying a waiter for the previous transport.
#[derive(Debug)]
pub struct RouteIncarnationSignal {
    connection_id: Uuid,
    removed: watch::Sender<bool>,
}

impl RouteIncarnationSignal {
    pub fn new(connection_id: Uuid) -> Arc<Self> {
        let (removed, _) = watch::channel(false);
        Arc::new(Self {
            connection_id,
            removed,
        })
    }

    pub fn connection_id(&self) -> Uuid {
        self.connection_id
    }

    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.removed.subscribe()
    }

    pub fn publish_removed(&self) {
        self.removed.send_replace(true);
    }
}

/// Durable account identity captured for session quiescing and cleanup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionCleanupAccount {
    pub user_id: Uuid,
    pub address: AccountAddress,
    pub auth_generation: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_incarnation_signal_flow() {
        let cid = Uuid::new_v4();
        let signal = RouteIncarnationSignal::new(cid);
        assert_eq!(signal.connection_id(), cid);

        let rx = signal.subscribe();
        assert!(!*rx.borrow());

        signal.publish_removed();
        assert!(*rx.borrow());

        // Late subscriber observes terminal state
        let late_rx = signal.subscribe();
        assert!(*late_rx.borrow());
    }
}
