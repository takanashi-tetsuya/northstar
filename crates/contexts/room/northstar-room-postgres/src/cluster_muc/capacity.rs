use super::{lock_room, Postgres, Result, Transaction, Uuid};

pub(super) struct CapacityPlan(Vec<i16>);

impl CapacityPlan {
    pub(super) fn new(shards: impl IntoIterator<Item = i16>) -> Self {
        let mut shards: Vec<i16> = shards.into_iter().collect();
        shards.sort_unstable();
        shards.dedup();
        Self(shards)
    }

    pub(super) fn all() -> Self {
        Self::new(0..64)
    }

    pub(super) async fn lock_outbox_if_multiple(
        &self,
        tx: &mut Transaction<'_, Postgres>,
    ) -> Result<()> {
        if self.0.len() > 1 {
            self.lock_outbox(tx).await?;
        }
        Ok(())
    }

    pub(super) async fn lock_outbox(&self, tx: &mut Transaction<'_, Postgres>) -> Result<()> {
        sqlx::query("SELECT northstar_cluster_muc_outbox_capacity_lock($1)")
            .bind(&self.0)
            .fetch_one(&mut **tx)
            .await?;
        Ok(())
    }
}

pub(crate) async fn lock_room_event_capacity(
    tx: &mut Transaction<'_, Postgres>,
    room_ids: &[Uuid],
    local_user_id: Option<Uuid>,
) -> Result<()> {
    if room_ids.is_empty() || (room_ids.len() == 1 && local_user_id.is_none()) {
        return Ok(());
    }
    if local_user_id.is_some() {
        for room_id in room_ids {
            lock_room(tx, *room_id).await?;
        }
    }
    sqlx::query_scalar::<_, Option<i64>>(
        "SELECT northstar_cluster_muc_occupancy_lock_rooms($1,$2)",
    )
    .bind(room_ids)
    .bind(local_user_id)
    .fetch_one(&mut **tx)
    .await?
    .ok_or_else(|| anyhow::anyhow!("MUC occupancy lock rejected its room list"))?;
    CapacityPlan::all().lock_outbox(tx).await
}

#[cfg(test)]
mod tests;
