//! `ServerNode` methods for suspended SM MUC endpoints that need the cluster or the SM suspension context; the
//! endpoint predicates, pause/resume transitions and buffer operations are in northstar-stream's
//! `local_routes::suspended_muc`.

use crate::node::*;

impl ServerNode {
    pub async fn mark_suspended_muc_durable(
        &self,
        connection_id: uuid::Uuid,
        endpoints: Vec<Arc<SuspendedMucEndpoint>>,
    ) -> bool {
        self.sm_suspension_context()
            .mark_suspended_muc_durable(connection_id, endpoints)
            .await
    }

    pub async fn seal_suspended_muc_endpoints(
        &self,
        connection_id: uuid::Uuid,
        endpoints: &[Arc<SuspendedMucEndpoint>],
    ) {
        self.sm_suspension_context()
            .seal_suspended_muc_endpoints(connection_id, endpoints)
            .await
    }
}
