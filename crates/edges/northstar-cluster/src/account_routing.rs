//! Account-scoped cluster delivery used by roster, privacy, and blocking.

use crate::ClusterManager;

mod blocking_presence;
mod policy_push;
#[cfg(test)]
pub(crate) use policy_push::require_policy_push_ack;

#[cfg(test)]
pub(crate) use blocking_presence::send_blocking_pages;

pub struct RemoteRouteFailure {
    pub node_id: String,
    pub error: anyhow::Error,
}

pub enum RemoteRosterPushFailure {
    NotAccepted { node_id: String },
    Delivery(RemoteRouteFailure),
}

impl ClusterManager {
    /// Push-service notifications use deterministic node order and stop when
    /// one primary resource accepts the IQ.
    pub async fn route_push_service_notification_remote(
        &self,
        service_jid: &str,
        notification: &str,
    ) -> bool {
        let mut nodes = self.lookup_nodes(service_jid).await.unwrap_or_default();
        nodes.sort();
        for node_id in nodes {
            if node_id != self.node_id
                && self
                    .send_to_node_primary(&node_id, service_jid, notification)
                    .await
                    .is_ok_and(|receipt| receipt.delivered)
            {
                return true;
            }
        }
        false
    }

    /// A roster removal's subscription presence is best effort, as it was
    /// before this routing adapter. The authority fences remain unchanged.
    pub async fn route_remote_roster_removal_presence(
        &self,
        target_bare: &str,
        stanza: &str,
        authority: crate::ClusterPresenceAuthority,
    ) {
        self.route_presence_subscription_remote(target_bare, stanza, authority)
            .await;
    }
}
