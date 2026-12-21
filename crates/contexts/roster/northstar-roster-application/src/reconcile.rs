//! Roster and subscription reconcile reads (ARCH-CLU-VOLATILE, design 4.2 in
//! `docs/architecture/cluster-reliability.zh-TW.md`; migration 0251).

use anyhow::Result;
use std::future::Future;
use uuid::Uuid;

/// Accounts per reconcile read; the database refuses more.
pub const ROSTER_RECONCILE_BATCH: usize = 512;

/// One account's durable roster version and the summary of its pending
/// subscription requests that are at least 60 seconds old.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RosterReconcileHead {
    pub account_id: Uuid,
    pub auth_generation: i64,
    pub roster_version: i64,
    pub aged_pending: i32,
    /// Microseconds since the epoch of the newest aged request.
    pub aged_newest_micros: Option<i64>,
    /// Database time the aged requests were cut at, in microseconds.
    pub aged_before_micros: i64,
}

impl RosterReconcileHead {
    pub fn aged_before(&self) -> Option<northstar_time::DateTime<northstar_time::Utc>> {
        northstar_time::DateTime::from_timestamp_micros(self.aged_before_micros)
    }

    /// The summary a replay round records per availability epoch.
    pub fn aged_summary(&self) -> Option<(i32, i64)> {
        (self.aged_pending > 0).then(|| (self.aged_pending, self.aged_newest_micros.unwrap_or(0)))
    }
}

pub trait RosterReconcileRepository: Send + Sync {
    /// Read at most [`ROSTER_RECONCILE_BATCH`] accounts, each with the
    /// authentication generation its sessions run under. Accounts whose
    /// generation changed or that are disabled are omitted.
    fn reconcile_heads(
        &self,
        accounts: &[(Uuid, i64)],
    ) -> impl Future<Output = Result<Vec<RosterReconcileHead>>> + Send;
}
