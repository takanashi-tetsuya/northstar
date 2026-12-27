//! What a process does about the unfinished work of the one before it.
//!
//! A process that is killed leaves its sessions, room occupancies and outbox
//! claims leased for up to two and a half minutes. Without a cluster nobody
//! else can own them, so the next process ends them before it serves anybody.

use crate::node::ServerNode;
use anyhow::{Context, Result};
use northstar_room_application::muc_service::SerializableMucOccupant;
use sqlx::PgPool;
use std::time::Duration;

/// How long the lease of an occupant lasts that this process takes over. The
/// occupancy maintenance renews it.
const OCCUPANCY_LEASE: Duration = Duration::from_secs(90);

/// Room occupants of other servers whose occupancy ended with the previous
/// process. They are told once the federation outbox works.
#[derive(Default)]
pub(crate) struct EndedOccupants(Vec<SerializableMucOccupant>);

/// Ends the leases that the previous process held on sessions and on stanzas
/// for other servers. The caller must own all client sessions of this database.
pub(crate) async fn end_abandoned_work(pool: &PgPool) -> Result<()> {
    let sessions =
        northstar_session_postgres::abandoned_sessions::end_abandoned_sessions(pool).await?;
    let stanzas = northstar_federation_postgres::end_abandoned_s2s_claims(pool)
        .await
        .context("could not release the federation outbox of the previous process")?;
    if sessions > 0 || stanzas > 0 {
        tracing::info!(
            sessions,
            federation_stanzas = stanzas,
            "ended what the previous server process left behind; clients can resume or log in again now"
        );
    }
    Ok(())
}

/// Decides about the room occupants of the previous process. Those whose
/// stream can be resumed stay in their rooms, which keep sending to them; the
/// others leave. The caller must own all client sessions of this database, and
/// neither workers nor listeners may run yet.
pub(crate) async fn take_over_occupants(state: &ServerNode) -> Result<EndedOccupants> {
    let suspended = state
        .adopt_suspended_occupants(OCCUPANCY_LEASE)
        .await
        .context("could not take over the suspended room occupants of the previous process")?;
    let ended = state
        .end_abandoned_occupants()
        .await
        .context("could not end the room occupancies of the previous process")?;
    if suspended > 0 || !ended.is_empty() {
        tracing::info!(
            suspended_occupants = suspended,
            remote_occupants = ended.len(),
            "took over the room occupants of the previous server process"
        );
    }
    Ok(EndedOccupants(ended))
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
