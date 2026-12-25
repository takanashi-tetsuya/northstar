//! PostgreSQL adapter for the expiry of locked and of abandoned rooms.

use anyhow::Result;
use northstar_room_application::locked_muc_expiry::LockedMucExpiryRepository;
use northstar_room_application::muc_service::CommittedRoomRetirement;
use northstar_room_core::MucTimeSources;
use sqlx::PgPool;
use std::time::Duration;

#[derive(Clone)]
pub struct PostgresLockedMucExpiryRepository {
    pool: PgPool,
    time_sources: MucTimeSources,
}

impl PostgresLockedMucExpiryRepository {
    pub fn new(pool: PgPool) -> Self {
        Self::new_with_time_sources(pool, MucTimeSources::default())
    }

    pub fn new_with_time_sources(pool: PgPool, time_sources: MucTimeSources) -> Self {
        Self { pool, time_sources }
    }
}

impl LockedMucExpiryRepository for PostgresLockedMucExpiryRepository {
    async fn expire_locked_rooms(&self, limit: i64) -> Result<Vec<CommittedRoomRetirement>> {
        crate::muc::expire_locked_muc_rooms_with_ids(&self.pool, limit, &self.time_sources).await
    }

    async fn expire_abandoned_rooms(
        &self,
        idle: Duration,
        limit: i64,
    ) -> Result<Vec<CommittedRoomRetirement>> {
        let mut destroyed = Vec::new();
        for (room, config_version) in
            crate::muc::abandoned_temporary_rooms(&self.pool, idle, limit).await?
        {
            // Decided again under the lock of the room: somebody may be entering.
            let operation = self.time_sources.new_uuid();
            destroyed.extend(
                crate::muc::delete_temporary_muc_room_with_id(
                    &self.pool,
                    room,
                    Some(config_version),
                    operation,
                )
                .await?,
            );
        }
        Ok(destroyed)
    }
}
