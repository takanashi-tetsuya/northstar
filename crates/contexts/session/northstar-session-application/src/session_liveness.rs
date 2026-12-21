//! Which full JIDs still hold a live or resumable session lease
//! (migration 0253, design 4.6 in `docs/architecture/cluster-reliability.zh-TW.md`).

use anyhow::Result;
use std::future::Future;

/// Full JIDs per liveness read; the database refuses more.
pub const SESSION_LIVENESS_BATCH: usize = 2_048;

pub trait SessionLivenessRepository: Send + Sync {
    /// Return the subset of `full_jids` (at most [`SESSION_LIVENESS_BATCH`])
    /// that hold an unexpired session lease.
    fn alive_full_jids(
        &self,
        full_jids: &[String],
    ) -> impl Future<Output = Result<Vec<String>>> + Send;
}
