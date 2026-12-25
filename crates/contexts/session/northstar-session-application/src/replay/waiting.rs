//! Messages that wait in the offline queue of a connected account.

use super::ReplayService;
use anyhow::Result;
use northstar_time::{DateTime, Utc};
use std::{future::Future, time::Duration};
use uuid::Uuid;

/// A connected resource that takes offline messages.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WaitingCandidate {
    pub recipient_id: Uuid,
    pub resource: String,
    /// Only messages that were stored at least this long ago count. The
    /// resource was not there yet, so it has no carbon copy of them.
    pub stored_before: Duration,
}

/// What a replay may bring to one candidate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WaitingMessages {
    /// The position in the list of candidates.
    pub candidate: usize,
    /// The messages stored until then, by the clock of the database.
    pub cutoff: DateTime<Utc>,
}

pub trait WaitingMessageRepository: Send + Sync {
    /// The candidates for which a message waits that no transport owns.
    fn waiting(
        &self,
        candidates: &[WaitingCandidate],
    ) -> impl Future<Output = Result<Vec<WaitingMessages>>> + Send;
}

impl<R: WaitingMessageRepository> ReplayService<R> {
    pub async fn waiting(&self, candidates: &[WaitingCandidate]) -> Result<Vec<WaitingMessages>> {
        self.repository.waiting(candidates).await
    }
}
