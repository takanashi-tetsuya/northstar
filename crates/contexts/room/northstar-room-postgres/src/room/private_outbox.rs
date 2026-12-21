//! The MUC private delivery outbox (0252, design 4.3).

use super::*;
use northstar_room_application::muc_service::private_outbox::{
    ClaimedPrivateDelivery, MucPrivateOutboxRepository, PrivateOutboxEnqueue,
    PRIVATE_OUTBOX_ACK_BATCH,
};
use northstar_room_core::occupancy::MucOccupantRoute;
use sqlx::Row;

impl<E: RoomEffects> MucPrivateOutboxRepository for PostgresMucRepository<E> {
    async fn enqueue_private_delivery(
        &self,
        delivery: PrivateOutboxEnqueue<'_>,
    ) -> Result<Option<String>> {
        Ok(sqlx::query_scalar(
            "SELECT northstar_muc_private_outbox_enqueue($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
        )
        .bind(delivery.id)
        .bind(delivery.room_jid)
        .bind(delivery.route.cluster_epoch)
        .bind(delivery.route.connection_id)
        .bind(&delivery.route.full_jid)
        .bind(&delivery.route.nick)
        .bind(delivery.require_moderator)
        .bind(delivery.real_sender)
        .bind(delivery.stanza)
        .bind(delivery.source_node)
        .fetch_one(&self.pool)
        .await?)
    }

    async fn ack_private_deliveries(&self, ids: &[Uuid], node: &str) -> Result<u64> {
        anyhow::ensure!(
            ids.len() <= PRIVATE_OUTBOX_ACK_BATCH,
            "private outbox acknowledgements take at most {PRIVATE_OUTBOX_ACK_BATCH} rows"
        );
        if ids.is_empty() {
            return Ok(0);
        }
        let removed: i32 = sqlx::query_scalar("SELECT northstar_muc_private_outbox_ack($1,$2)")
            .bind(ids)
            .bind(node)
            .fetch_one(&self.pool)
            .await?;
        Ok(u64::try_from(removed).unwrap_or(0))
    }

    async fn claim_private_deliveries(&self, limit: i32) -> Result<Vec<ClaimedPrivateDelivery>> {
        let rows = sqlx::query(
            "SELECT id,room_jid,occupant_incarnation,target_node_id,target_connection,
                    target_full_jid,target_nick,require_moderator,real_sender,stanza,attempts
               FROM northstar_muc_private_outbox_claim($1)",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(ClaimedPrivateDelivery {
                    id: row.try_get("id")?,
                    room_jid: row.try_get("room_jid")?,
                    route: MucOccupantRoute {
                        nick: row.try_get("target_nick")?,
                        full_jid: row.try_get("target_full_jid")?,
                        connection_id: row.try_get("target_connection")?,
                        cluster_epoch: row.try_get("occupant_incarnation")?,
                    },
                    target_node_id: row.try_get("target_node_id")?,
                    require_moderator: row.try_get("require_moderator")?,
                    real_sender: row.try_get("real_sender")?,
                    stanza: row.try_get("stanza")?,
                    attempts: row.try_get("attempts")?,
                })
            })
            .collect()
    }

    async fn reap_private_deliveries(&self, limit: i32) -> Result<u64> {
        let removed: i32 = sqlx::query_scalar("SELECT northstar_muc_private_outbox_reap($1)")
            .bind(limit)
            .fetch_one(&self.pool)
            .await?;
        Ok(u64::try_from(removed).unwrap_or(0))
    }

    async fn renew_private_receiver(&self, node: &str) -> Result<bool> {
        Ok(
            sqlx::query_scalar("SELECT northstar_muc_private_receiver_renew($1)")
                .bind(node)
                .fetch_one(&self.pool)
                .await?,
        )
    }
}
