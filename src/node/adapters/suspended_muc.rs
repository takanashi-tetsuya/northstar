//! `ServerNode` methods for suspended SM MUC endpoints that need the cluster or the SM suspension context; the
//! endpoint predicates, pause/resume transitions and buffer operations are in northstar-stream's
//! `local_routes::suspended_muc`.

use crate::node::*;

impl ServerNode {
    /// Takes over the suspended room occupants of the previous process, so that
    /// their rooms go on sending to their streams. Returns how many there are.
    pub(crate) async fn adopt_suspended_occupants(
        &self,
        lease: std::time::Duration,
    ) -> anyhow::Result<usize> {
        let occupants = northstar_room_postgres::cluster_muc::adopt_suspended_occupancies(
            &self.pool,
            &self.config.domain,
            &self.cluster.node_id,
            lease,
        )
        .await?;
        Ok(
            northstar_stream::local_routes::suspended_muc::restore_suspended_occupants(
                &self.room.muc_occupants,
                &self.room.suspended_muc_sessions,
                occupants,
            ),
        )
    }

    /// Ends the other room occupants of the previous process and returns those
    /// of other servers.
    pub(crate) async fn end_abandoned_occupants(
        &self,
    ) -> anyhow::Result<Vec<SerializableMucOccupant>> {
        northstar_room_postgres::cluster_muc::end_abandoned_occupancies(
            &self.pool,
            &self.config.domain,
        )
        .await
    }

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
