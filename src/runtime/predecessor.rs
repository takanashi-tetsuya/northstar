//! What a process does about the unfinished work of the one before it.
//!
//! A process that is killed leaves its sessions, room occupancies and outbox
//! claims leased for up to two and a half minutes. Without a cluster nobody
//! else can own them, so the next process ends them before it serves anybody.

use crate::node::ServerNode;
use anyhow::{Context, Result};
use northstar_room_application::muc_service::SerializableMucOccupant;
use sqlx::PgPool;

/// Room occupants of other servers whose occupancy ended with the previous
/// process. They are told once the federation outbox works.
#[derive(Default)]
pub(crate) struct EndedOccupants(Vec<SerializableMucOccupant>);

/// Ends every lease of the previous process. The caller must own all client
/// sessions of this database.
pub(crate) async fn end_abandoned_work(pool: &PgPool, domain: &str) -> Result<EndedOccupants> {
    let sessions =
        northstar_session_postgres::abandoned_sessions::end_abandoned_sessions(pool).await?;
    let occupants = northstar_room_postgres::cluster_muc::end_abandoned_occupancies(pool, domain)
        .await
        .context("could not end the room occupancies of the previous process")?;
    let stanzas = northstar_federation_postgres::end_abandoned_s2s_claims(pool)
        .await
        .context("could not release the federation outbox of the previous process")?;
    if sessions > 0 || !occupants.is_empty() || stanzas > 0 {
        tracing::info!(
            sessions,
            remote_occupants = occupants.len(),
            federation_stanzas = stanzas,
            "ended what the previous server process left behind; clients can resume or log in again now"
        );
    }
    Ok(EndedOccupants(occupants))
}

impl EndedOccupants {
    /// Tells the occupants of other servers that they have to join again.
    pub(crate) async fn notify(self, state: &ServerNode) {
        if self.0.is_empty() {
            return;
        }
        let notified = state.notify_ended_remote_occupants(&self.0).await;
        tracing::info!(
            occupants = self.0.len(),
            notified,
            "told room occupants of other servers that this server restarted"
        );
    }
}
