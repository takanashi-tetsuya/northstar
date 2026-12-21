use crate::{MucDiscussion, MucDiscussionAdmission, MucRetractionMutation, MucRetractionOutcome};
use anyhow::Result;
use northstar_room_core::occupancy::MucOccupantRoute;
use std::{future::Future, sync::Arc};

/// The live routes and their hosting nodes at room admission, not a delivery receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiveAudience {
    routes: Arc<[(String, MucOccupantRoute)]>,
    groupchat: Option<GroupchatSequence>,
}

/// The room sequence a cluster admission allocated to a groupchat (0250).
/// Receiving nodes use it to drop duplicates and to find a lost envelope.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct GroupchatSequence {
    pub room_id: uuid::Uuid,
    pub sequence: i64,
}

impl LiveAudience {
    pub const LIMIT: usize = 10_000;

    pub fn new(routes: Vec<(String, MucOccupantRoute)>) -> Result<Self> {
        anyhow::ensure!(
            routes.len() <= Self::LIMIT,
            "MUC live audience exceeds its bound"
        );
        anyhow::ensure!(
            routes
                .iter()
                .all(|(node, route)| !node.is_empty() && route.is_exact()),
            "MUC live audience contains an inexact route"
        );
        Ok(Self {
            routes: routes.into(),
            groupchat: None,
        })
    }

    pub fn routes(&self) -> &[(String, MucOccupantRoute)] {
        &self.routes
    }

    #[must_use]
    pub fn with_groupchat(mut self, groupchat: GroupchatSequence) -> Self {
        self.groupchat = Some(groupchat);
        self
    }

    pub fn groupchat(&self) -> Option<GroupchatSequence> {
        self.groupchat
    }
}

/// No audience is returned for rejected or replayed traffic. Compatibility
/// adapters with process-local authority may also omit it on fresh admission.
#[derive(Debug)]
pub struct DiscussionCommit {
    pub outcome: MucDiscussionAdmission,
    pub audience: Option<LiveAudience>,
}

#[derive(Debug)]
pub struct RetractionCommit {
    pub outcome: MucRetractionOutcome,
    pub audience: Option<LiveAudience>,
}

pub trait MucLiveAudienceRepository: Send + Sync {
    fn admit_live_discussion(
        &self,
        command: &MucDiscussion,
    ) -> impl Future<Output = Result<DiscussionCommit>> + Send;

    fn commit_live_retraction(
        &self,
        mutation: MucRetractionMutation<'_>,
    ) -> impl Future<Output = Result<RetractionCommit>> + Send;
}

/// One ledger entry of a groupchat repair range (0250). `stanza` is the
/// archived form when the message can be refilled: archived, of the same
/// room, neither retracted nor moderated. `None` means unrecoverable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroupchatRepairEntry {
    pub sequence: i64,
    pub sender_jid: Option<String>,
    pub stanza: Option<String>,
    pub created_at: Option<northstar_time::DateTime<northstar_time::Utc>>,
}

/// Reads for the per-node groupchat repair worker (design 4.1).
pub trait MucGroupchatRepairRepository: Send + Sync {
    /// The current sequence of at most 256 rooms.
    fn groupchat_heads(
        &self,
        rooms: &[uuid::Uuid],
    ) -> impl Future<Output = Result<Vec<(uuid::Uuid, i64)>>> + Send;

    /// The ledger of one room in `(after, through]`, at most 256 sequences.
    fn groupchat_repair_range(
        &self,
        room_id: uuid::Uuid,
        after: i64,
        through: i64,
    ) -> impl Future<Output = Result<Vec<GroupchatRepairEntry>>> + Send;

    /// Delete at most `limit` expired ledger rows.
    fn reap_groupchat_ledger(&self, limit: i32) -> impl Future<Output = Result<u64>> + Send;
}
