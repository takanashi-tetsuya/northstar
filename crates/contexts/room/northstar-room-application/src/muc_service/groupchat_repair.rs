//! One round of the per-node groupchat repair (0250, design
//! `cluster-reliability.zh-TW.md` 4.1).
//!
//! The round drops cursors of departed routes, reads the heads of the rooms
//! this node tracks (256 per query), plans the routes that stayed behind for
//! a round, reads one bounded ledger range per room and refills each missing
//! sequence once per route. A sequence without an archive row is counted as
//! unrecoverable and still advances the cursor.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;

use anyhow::Result;
use northstar_room_core::occupancy::{
    groupchat_cursor::{GROUPCHAT_REGISTRATION_GRACE, GROUPCHAT_REPAIR_SPAN},
    GroupchatRepair, LocalMucOccupantIdentity, MucGroupchatCursors,
};
use uuid::Uuid;

use super::{GroupchatRepairEntry, MucGroupchatRepairRepository};

/// Most rooms one heads query names.
pub const GROUPCHAT_HEADS_BATCH: usize = 256;

/// Where a repaired groupchat goes: the node's live local routes.
pub trait GroupchatRepairSink: Send + Sync {
    /// Whether the route is still a local occupant.
    fn is_live(&self, identity: LocalMucOccupantIdentity<'_>) -> bool;

    /// Deliver the rendered stanza to the route, with the same blocking
    /// policy as a live delivery from `real_sender`.
    fn deliver(
        &self,
        route: &GroupchatRepair,
        stanza: String,
        real_sender: &str,
    ) -> impl Future<Output = bool> + Send;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GroupchatRepairRound {
    pub removed_cursors: usize,
    pub repaired: u64,
    pub unrecoverable: u64,
    pub failed: u64,
}

/// Render an archived groupchat for one route: addressed to the occupant,
/// with an XEP-0203 delay from the room, because it may arrive after a
/// later sequence.
pub fn render_repaired_groupchat(
    entry: &GroupchatRepairEntry,
    stanza: &str,
    room_jid: &str,
    occupant_full_jid: &str,
) -> String {
    let addressed = northstar_xml_builder::rewrite::set_to(stanza, occupant_full_jid);
    match entry.created_at {
        Some(created_at) => northstar_xml_builder::message_policy::add_delay_from(
            &addressed,
            created_at,
            Some(room_jid),
        ),
        None => addressed,
    }
}

pub async fn repair_round<R, S>(
    cursors: &MucGroupchatCursors,
    repository: &R,
    sink: &S,
) -> Result<GroupchatRepairRound>
where
    R: MucGroupchatRepairRepository,
    S: GroupchatRepairSink,
{
    let mut round = GroupchatRepairRound {
        removed_cursors: cursors.retain(GROUPCHAT_REGISTRATION_GRACE, |identity| {
            sink.is_live(identity)
        }),
        ..Default::default()
    };
    let rooms = cursors.rooms();
    if rooms.is_empty() {
        return Ok(round);
    }
    let mut heads = HashMap::with_capacity(rooms.len());
    for batch in rooms.chunks(GROUPCHAT_HEADS_BATCH) {
        heads.extend(repository.groupchat_heads(batch).await?);
    }
    let mut by_room: BTreeMap<Uuid, Vec<GroupchatRepair>> = BTreeMap::new();
    for repair in cursors.plan(&heads) {
        by_room.entry(repair.room_id).or_default().push(repair);
    }
    for (room_id, repairs) in by_room {
        let after = repairs.iter().map(|repair| repair.after).min().unwrap_or(0);
        let through = repairs
            .iter()
            .map(|repair| repair.through)
            .max()
            .unwrap_or(after)
            .min(after + GROUPCHAT_REPAIR_SPAN);
        if through <= after {
            continue;
        }
        let entries: HashMap<i64, GroupchatRepairEntry> = repository
            .groupchat_repair_range(room_id, after, through)
            .await?
            .into_iter()
            .map(|entry| (entry.sequence, entry))
            .collect();
        for repair in &repairs {
            refill_route(cursors, sink, repair, through, &entries, &mut round).await;
        }
    }
    Ok(round)
}

async fn refill_route<S: GroupchatRepairSink>(
    cursors: &MucGroupchatCursors,
    sink: &S,
    repair: &GroupchatRepair,
    through: i64,
    entries: &HashMap<i64, GroupchatRepairEntry>,
    round: &mut GroupchatRepairRound,
) {
    for sequence in repair.after + 1..=repair.through.min(through) {
        if !sink.is_live(repair.identity()) {
            return;
        }
        // The cursor decides; a live envelope that arrived meanwhile wins.
        if !cursors
            .admit(repair.identity(), repair.room_id, sequence)
            .deliver()
        {
            continue;
        }
        let Some((entry, stanza, sender)) = entries.get(&sequence).and_then(|entry| {
            Some((
                entry,
                entry.stanza.as_deref()?,
                entry.sender_jid.as_deref()?,
            ))
        }) else {
            round.unrecoverable += 1;
            continue;
        };
        let rendered =
            render_repaired_groupchat(entry, stanza, &repair.key.room_jid, &repair.full_jid);
        if sink.deliver(repair, rendered, sender).await {
            round.repaired += 1;
        } else {
            round.failed += 1;
        }
    }
}

#[cfg(test)]
mod tests;
