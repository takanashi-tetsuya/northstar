//! Reads for the per-node groupchat repair worker (0250, design 4.1).

use super::*;
use sqlx::Row;

impl<E: RoomEffects> MucGroupchatRepairRepository for PostgresMucRepository<E> {
    async fn groupchat_heads(&self, rooms: &[Uuid]) -> Result<Vec<(Uuid, i64)>> {
        anyhow::ensure!(rooms.len() <= 256, "groupchat heads take at most 256 rooms");
        if rooms.is_empty() {
            return Ok(Vec::new());
        }
        Ok(sqlx::query_as::<_, (Uuid, i64)>(
            "SELECT room_id,last_sequence FROM northstar_muc_groupchat_sequence_heads($1)",
        )
        .bind(rooms)
        .fetch_all(&self.pool)
        .await?)
    }

    async fn groupchat_repair_range(
        &self,
        room_id: Uuid,
        after: i64,
        through: i64,
    ) -> Result<Vec<GroupchatRepairEntry>> {
        let rows = sqlx::query(
            "SELECT sequence,sender_jid,stanza,created_at
               FROM northstar_muc_groupchat_repair_read($1,$2,$3)",
        )
        .bind(room_id)
        .bind(after)
        .bind(through)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(GroupchatRepairEntry {
                    sequence: row.try_get("sequence")?,
                    sender_jid: row.try_get("sender_jid")?,
                    stanza: row.try_get("stanza")?,
                    created_at: row.try_get("created_at")?,
                })
            })
            .collect()
    }

    async fn reap_groupchat_ledger(&self, limit: i32) -> Result<u64> {
        let removed: i32 = sqlx::query_scalar("SELECT northstar_muc_groupchat_ledger_reap($1)")
            .bind(limit)
            .fetch_one(&self.pool)
            .await?;
        Ok(u64::try_from(removed).unwrap_or(0))
    }
}
