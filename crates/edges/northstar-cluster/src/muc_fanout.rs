//! Cluster MUC fan-out: room, private, presence, nickname and destruction delivery.

use super::*;

mod live_audience;

impl ClusterManager {
    pub async fn send_to_muc(&self, room_jid: &str, stanza: &str) -> Result<()> {
        self.send_to_muc_internal(room_jid, stanza, None).await
    }

    /// Best-effort signed wake after PostgreSQL committed a MUC operation.
    /// The envelope contains only immutable IDs; receivers must pull and
    /// authorize the operation/outbox row from PostgreSQL.
    pub async fn send_muc_operation_wake(
        &self,
        descriptor: &northstar_room_core::ClusterMucWakeDescriptor,
    ) -> Result<()> {
        self.sm_suspension()
            .send_muc_operation_wake(descriptor)
            .await
    }

    pub async fn send_to_muc_from(
        &self,
        room_jid: &str,
        stanza: &str,
        real_sender: &str,
    ) -> Result<()> {
        let real_sender = northstar_xmpp_types::jid::canonicalize(real_sender)?;
        self.send_to_muc_internal(room_jid, stanza, Some(&real_sender))
            .await
    }

    pub(super) async fn send_to_muc_internal(
        &self,
        room_jid: &str,
        stanza: &str,
        real_sender: Option<&str>,
    ) -> Result<()> {
        let Some(pool) = &self.pool else {
            return Ok(());
        };
        let nodes = self.active_muc_nodes(room_jid).await?;
        let payload = serde_json::json!({
            "target": room_jid,
            "stanza": stanza,
            "muc_broadcast": true,
            "real_sender": real_sender,
        });
        let mut conn = pool.get().await?;
        self.publish_muc_fan_out(&mut conn, nodes, payload).await
    }

    pub(super) async fn publish_muc_fan_out(
        &self,
        conn: &mut redis::aio::MultiplexedConnection,
        nodes: Vec<String>,
        payload: serde_json::Value,
    ) -> Result<()> {
        let mut first_error = None;
        for node_id in nodes {
            if node_id != self.node_id {
                let channel = self.key(format!("node:{node_id}"));
                // A destination-specific authority error must not suppress
                // other recipients. Each attempt still uses publish_signed's
                // admission gate: global degradation remains fail-closed.
                if let Err(error) = self
                    .publish_signed(conn, &node_id, &channel, payload.clone())
                    .await
                {
                    first_error.get_or_insert_with(|| {
                        error.context(format!("MUC volatile fan-out to node {node_id} failed"))
                    });
                }
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    pub async fn send_muc_private_from(
        &self,
        room_jid: &str,
        route: &northstar_room_core::occupancy::MucOccupantRoute,
        stanza: &str,
        real_sender: &str,
        require_moderator: bool,
    ) -> Result<()> {
        let real_sender = northstar_xmpp_types::jid::canonicalize(real_sender)?;
        self.send_muc_private_internal(room_jid, route, stanza, &real_sender, require_moderator)
            .await
    }

    pub(super) async fn send_muc_private_internal(
        &self,
        room_jid: &str,
        route: &northstar_room_core::occupancy::MucOccupantRoute,
        stanza: &str,
        real_sender: &str,
        require_moderator: bool,
    ) -> Result<()> {
        let Some(pool) = &self.pool else {
            return Ok(());
        };
        let nodes = self.active_muc_nodes(room_jid).await?;
        let mut payload = serde_json::json!({
            "target": room_jid,
            "muc_private": true,
            "envelope_version": northstar_room_core::occupancy::MUC_EXACT_ROUTE_ENVELOPE_VERSION,
            "target_nick": route.nick,
            "target_route": route,
            "stanza": stanza,
            "real_sender": real_sender,
        });
        if require_moderator {
            payload["require_role"] = serde_json::Value::from("moderator");
        }
        let mut conn = pool.get().await?;
        for node_id in nodes {
            if node_id != self.node_id {
                let channel = self.key(format!("node:{node_id}"));
                let _ = self
                    .publish_signed(&mut conn, &node_id, &channel, payload.clone())
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn send_muc_presence(
        &self,
        room_jid: &str,
        occupant: &northstar_room_application::muc_service::SerializableMucOccupant,
        unavailable: bool,
        created: bool,
        id: Option<&str>,
    ) -> Result<()> {
        self.send_muc_presence_with_status(
            room_jid,
            occupant,
            unavailable,
            created,
            id,
            None,
            None,
            None,
        )
        .await
    }

    pub async fn send_muc_nickname_change(
        &self,
        room_jid: &str,
        old_occupant: &northstar_room_application::muc_service::SerializableMucOccupant,
        new_occupant: &northstar_room_application::muc_service::SerializableMucOccupant,
        id: Option<&str>,
    ) -> Result<()> {
        let Some(pool) = &self.pool else {
            return Ok(());
        };
        anyhow::ensure!(
            old_occupant.cluster_epoch == new_occupant.cluster_epoch
                && old_occupant.full_jid == new_occupant.full_jid
                && old_occupant.room_jid == new_occupant.room_jid
                && old_occupant.nick != new_occupant.nick,
            "invalid clustered MUC nickname change"
        );
        let nodes = self.active_muc_nodes(room_jid).await?;
        let payload = serde_json::json!({
            "target": room_jid,
            "muc_nickname_change": true,
            "old_occupant": old_occupant,
            "new_occupant": new_occupant,
            "id": id,
        });
        let mut conn = pool.get().await?;
        for node_id in nodes {
            if node_id != self.node_id {
                let channel = self.key(format!("node:{node_id}"));
                let _ = self
                    .publish_signed(&mut conn, &node_id, &channel, payload.clone())
                    .await?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_muc_presence_with_status(
        &self,
        room_jid: &str,
        occupant: &northstar_room_application::muc_service::SerializableMucOccupant,
        unavailable: bool,
        created: bool,
        id: Option<&str>,
        removal_status: Option<u16>,
        actor_nick: Option<&str>,
        reason: Option<&str>,
    ) -> Result<()> {
        self.signed_publisher()
            .send_muc_presence_with_status(
                room_jid,
                occupant,
                unavailable,
                created,
                id,
                removal_status,
                actor_nick,
                reason,
            )
            .await
    }
}
