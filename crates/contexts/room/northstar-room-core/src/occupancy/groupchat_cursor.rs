//! Per-route groupchat cursors of one node (ARCH-CLU-VOLATILE, design
//! `cluster-reliability.zh-TW.md` 4.1).
//!
//! Each sequenced groupchat (a discussion or an author retraction admitted
//! in cluster mode) carries the room's sequence. A node remembers, for each
//! local occupant route, the highest contiguous sequence it delivered and
//! the few delivered above a gap. Live delivery and repair both ask the
//! cursor first, so one connection never receives the same sequence twice.
//! A route that stays behind the room head (or its own highest delivered
//! sequence) for two planning rounds gets a bounded repair range.
//!
//! Cursors live only in memory: a node restart drops its occupants anyway.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};

use dashmap::DashMap;
use uuid::Uuid;

use super::LocalMucOccupantIdentity;

/// Most sequences one route keeps above a gap before giving the gap up.
pub const GROUPCHAT_AHEAD_LIMIT: usize = 512;
/// Most sequences one repair range covers; also the database read bound.
pub const GROUPCHAT_REPAIR_SPAN: i64 = 256;
/// A cursor registered by a join is kept this long even before its route is
/// published in the local route table.
pub const GROUPCHAT_REGISTRATION_GRACE: std::time::Duration = std::time::Duration::from_secs(30);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GroupchatRouteKey {
    pub room_jid: String,
    /// It stays the same when the stream of the occupant is resumed on another
    /// connection, and so does the cursor: nothing is taken for a duplicate
    /// that the last connection did not get.
    pub cluster_epoch: Uuid,
}

impl GroupchatRouteKey {
    pub fn of(identity: &LocalMucOccupantIdentity<'_>) -> Self {
        Self {
            room_jid: identity.room_jid.to_owned(),
            cluster_epoch: identity.cluster_epoch,
        }
    }
}

#[derive(Debug)]
struct RouteCursor {
    room_id: Uuid,
    nick: String,
    full_jid: String,
    connection_id: Uuid,
    delivered_through: i64,
    ahead: BTreeSet<i64>,
    pending_target: Option<i64>,
    created: std::time::Instant,
}

impl RouteCursor {
    fn new(room_id: Uuid, identity: &LocalMucOccupantIdentity<'_>, through: i64) -> Self {
        Self {
            room_id,
            nick: identity.nick.to_owned(),
            full_jid: identity.full_jid.to_owned(),
            connection_id: identity.connection_id,
            delivered_through: through,
            ahead: BTreeSet::new(),
            pending_target: None,
            created: std::time::Instant::now(),
        }
    }

    fn absorb(&mut self) {
        while self
            .ahead
            .first()
            .is_some_and(|next| Some(*next) == self.delivered_through.checked_add(1))
        {
            self.delivered_through = self.ahead.pop_first().expect("first ahead sequence");
        }
    }

    /// Returns whether the sequence is new for this route; records it.
    fn record(&mut self, sequence: i64) -> GroupchatAdmission {
        if sequence <= self.delivered_through || self.ahead.contains(&sequence) {
            return GroupchatAdmission::Duplicate;
        }
        self.ahead.insert(sequence);
        self.absorb();
        if self.ahead.len() > GROUPCHAT_AHEAD_LIMIT {
            // The gap below is too old to keep waiting for; skip it.
            self.delivered_through = *self.ahead.first().expect("ahead is not empty") - 1;
            self.absorb();
            return GroupchatAdmission::DeliverAfterGapSkipped;
        }
        GroupchatAdmission::Deliver
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupchatAdmission {
    Deliver,
    /// Deliver; a gap of more than [`GROUPCHAT_AHEAD_LIMIT`] sequences was
    /// given up as unrecoverable.
    DeliverAfterGapSkipped,
    Duplicate,
}

impl GroupchatAdmission {
    pub fn deliver(self) -> bool {
        !matches!(self, Self::Duplicate)
    }
}

/// One bounded repair of one route: sequences in `(after, through]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupchatRepair {
    pub key: GroupchatRouteKey,
    pub room_id: Uuid,
    pub nick: String,
    pub full_jid: String,
    pub connection_id: Uuid,
    pub after: i64,
    pub through: i64,
}

impl GroupchatRepair {
    pub fn identity(&self) -> LocalMucOccupantIdentity<'_> {
        LocalMucOccupantIdentity {
            room_jid: &self.key.room_jid,
            nick: &self.nick,
            full_jid: &self.full_jid,
            connection_id: self.connection_id,
            cluster_epoch: self.key.cluster_epoch,
        }
    }
}

#[derive(Default)]
pub struct MucGroupchatCursors {
    routes: DashMap<GroupchatRouteKey, RouteCursor>,
    duplicates: AtomicU64,
    gaps_skipped: AtomicU64,
}

impl std::fmt::Debug for MucGroupchatCursors {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MucGroupchatCursors")
            .field("routes", &self.routes.len())
            .finish()
    }
}

impl MucGroupchatCursors {
    /// A join committed with the room at `joined_at`: every later sequence
    /// captured this route and none before it did. Register before the route
    /// is published in the local route table, so no delivery precedes it.
    pub fn register(&self, identity: LocalMucOccupantIdentity<'_>, room_id: Uuid, joined_at: i64) {
        self.routes.insert(
            GroupchatRouteKey::of(&identity),
            RouteCursor::new(room_id, &identity, joined_at.max(0)),
        );
    }

    /// Ask before delivering a sequenced groupchat to a local route. A route
    /// without a cursor (resumed, federated or joined before this node
    /// tracked it) starts at its first sequenced delivery.
    pub fn admit(
        &self,
        identity: LocalMucOccupantIdentity<'_>,
        room_id: Uuid,
        sequence: i64,
    ) -> GroupchatAdmission {
        if sequence < 1 {
            return GroupchatAdmission::Duplicate;
        }
        let key = GroupchatRouteKey::of(&identity);
        let mut cursor = self
            .routes
            .entry(key)
            .or_insert_with(|| RouteCursor::new(room_id, &identity, sequence - 1));
        if cursor.room_id != room_id {
            // A recreated room under the same address restarts its sequence.
            *cursor = RouteCursor::new(room_id, &identity, sequence - 1);
        }
        identity.nick.clone_into(&mut cursor.nick);
        cursor.connection_id = identity.connection_id;
        let admission = cursor.record(sequence);
        match admission {
            GroupchatAdmission::Duplicate => self.duplicates.fetch_add(1, Ordering::Relaxed),
            GroupchatAdmission::DeliverAfterGapSkipped => {
                self.gaps_skipped.fetch_add(1, Ordering::Relaxed)
            }
            GroupchatAdmission::Deliver => 0,
        };
        admission
    }

    /// Duplicates dropped and gaps given up since the previous call.
    pub fn take_counts(&self) -> (u64, u64) {
        (
            self.duplicates.swap(0, Ordering::Relaxed),
            self.gaps_skipped.swap(0, Ordering::Relaxed),
        )
    }

    /// The rooms that have at least one cursor.
    pub fn rooms(&self) -> Vec<Uuid> {
        let mut rooms: Vec<Uuid> = self.routes.iter().map(|entry| entry.room_id).collect();
        rooms.sort_unstable();
        rooms.dedup();
        rooms
    }

    /// Compare every cursor with the room heads read from PostgreSQL and
    /// its own highest delivered sequence. A route repairs up to the target
    /// it already missed in the previous round, at most
    /// [`GROUPCHAT_REPAIR_SPAN`] sequences.
    pub fn plan(&self, heads: &HashMap<Uuid, i64>) -> Vec<GroupchatRepair> {
        let mut repairs = Vec::new();
        for mut entry in self.routes.iter_mut() {
            let (key, cursor) = entry.pair_mut();
            let head = heads.get(&cursor.room_id).copied().unwrap_or(0);
            let target = head.max(cursor.ahead.last().copied().unwrap_or(0));
            if target <= cursor.delivered_through {
                cursor.pending_target = None;
                continue;
            }
            if let Some(previous) = cursor
                .pending_target
                .filter(|previous| *previous > cursor.delivered_through)
            {
                repairs.push(GroupchatRepair {
                    key: key.clone(),
                    room_id: cursor.room_id,
                    nick: cursor.nick.clone(),
                    full_jid: cursor.full_jid.clone(),
                    connection_id: cursor.connection_id,
                    after: cursor.delivered_through,
                    through: previous.min(cursor.delivered_through + GROUPCHAT_REPAIR_SPAN),
                });
            }
            cursor.pending_target = Some(target);
        }
        repairs
    }

    /// Drop cursors whose route is no longer a local occupant, except those
    /// created within `grace` ([`GROUPCHAT_REGISTRATION_GRACE`] in
    /// production). Returns how many were removed.
    pub fn retain(
        &self,
        grace: std::time::Duration,
        mut live: impl FnMut(LocalMucOccupantIdentity<'_>) -> bool,
    ) -> usize {
        let before = self.routes.len();
        self.routes.retain(|key, cursor| {
            cursor.created.elapsed() < grace
                || live(LocalMucOccupantIdentity {
                    room_jid: &key.room_jid,
                    nick: &cursor.nick,
                    full_jid: &cursor.full_jid,
                    connection_id: cursor.connection_id,
                    cluster_epoch: key.cluster_epoch,
                })
        });
        before - self.routes.len()
    }

    pub fn len(&self) -> usize {
        self.routes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    /// The highest contiguous sequence delivered to a route, for tests and
    /// diagnostics.
    pub fn delivered_through(&self, key: &GroupchatRouteKey) -> Option<i64> {
        self.routes.get(key).map(|cursor| cursor.delivered_through)
    }
}

#[cfg(test)]
mod tests;
