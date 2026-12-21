//! Builds the cluster MUC delivery endpoints (`cluster::muc_delivery_endpoints`) over the live route tables.

use crate::node::ServerNode;
use northstar_cluster::muc_delivery_endpoints::ClusterMucDeliveryEndpoints;
use std::sync::Arc;

impl ServerNode {
    pub(crate) fn cluster_muc_delivery_endpoints(&self) -> ClusterMucDeliveryEndpoints {
        ClusterMucDeliveryEndpoints {
            sessions: Arc::clone(self.session.live().sessions()),
            occupants: Arc::clone(&self.room.muc_occupants),
            groupchat: Arc::clone(&self.room.groupchat_cursors),
            private_outbox: Arc::clone(&self.room.private_outbox),
        }
    }
}
