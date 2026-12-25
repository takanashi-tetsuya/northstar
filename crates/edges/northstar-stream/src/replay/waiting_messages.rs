//! Messages that wait in the offline queue although their recipient is
//! connected.
//!
//! A message returns to the queue when the connection that had taken it ends:
//! with the end of an XEP-0198 session that was not resumed, or, when the
//! server was killed, with the expiry of a claim. A client that has logged in
//! anew by then has already replayed the queue. This watch looks at regular
//! intervals for such messages and replays the queue once more.

use super::stored_message::is_open;
use super::*;
use crate::local_routes::session::OnlineSession;
use dashmap::DashMap;
use northstar_session_application::replay::{WaitingCandidate, WaitingMessageRepository};
use std::collections::HashSet;

/// Younger messages are still on their way to a transport.
const ON_ITS_WAY: Duration = Duration::from_secs(30);
const CANDIDATES_PER_QUERY: usize = 500;

/// Replay the queue of every account that has a waiting message, to one of its
/// resources. Returns the number of accounts.
pub async fn offer_waiting_messages<R>(offer: &StoredMessageOffer<'_, R>) -> Result<usize>
where
    R: ReplayAuthorityRepository + WaitingMessageRepository + Clone + 'static,
{
    let candidates = candidates(offer.sessions);
    let mut served = HashSet::new();
    for page in candidates.chunks(CANDIDATES_PER_QUERY) {
        let resources: Vec<_> = page
            .iter()
            .map(|candidate| candidate.resource.clone())
            .collect();
        for found in offer.replay.waiting(&resources).await? {
            let candidate = page
                .get(found.candidate)
                .context("a waiting message names no candidate")?;
            let account = candidate.session.user_id;
            if !served.contains(&account)
                && offer.replay_to(
                    candidate.full_jid.clone(),
                    &candidate.session,
                    candidate.generation,
                    Some(found.cutoff),
                )
            {
                served.insert(account);
            }
        }
    }
    Ok(served.len())
}

struct Candidate {
    full_jid: String,
    session: OnlineSession,
    generation: u64,
    resource: WaitingCandidate,
}

/// The resources that may get a waiting message, the best of each account
/// first.
///
/// A resource whose queue is not empty is left out: what waits may be in that
/// queue. One with message carbons gets only what is older than its presence,
/// because it has a copy of everything since.
fn candidates(sessions: &DashMap<String, OnlineSession>) -> Vec<Candidate> {
    let mut candidates: Vec<_> = sessions
        .iter()
        .filter(|entry| is_open(entry.value()) && entry.value().sender.is_drained())
        .filter_map(|entry| {
            let session = entry.value();
            let (_, resource) = entry.key().split_once('/')?;
            let generation = session.availability_generation.load(Ordering::Acquire);
            let present = if session.carbons.load(Ordering::Acquire) {
                session.available_since.elapsed()
            } else {
                Duration::ZERO
            };
            Some(Candidate {
                full_jid: entry.key().clone(),
                generation,
                resource: WaitingCandidate {
                    recipient_id: session.user_id,
                    resource: resource.to_owned(),
                    stored_before: present.max(ON_ITS_WAY),
                },
                session: session.clone(),
            })
        })
        .collect();
    candidates.sort_by_cached_key(|candidate| {
        (
            std::cmp::Reverse(candidate.session.priority.load(Ordering::Acquire)),
            candidate.full_jid.clone(),
        )
    });
    candidates
}
