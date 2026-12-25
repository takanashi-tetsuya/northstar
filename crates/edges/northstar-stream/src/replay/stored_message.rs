//! The second look for a resource that can take a message just stored.
//!
//! The server stores a message when no resource takes it. A resource may
//! become available after the sender has looked for one and before the row is
//! committed. Its own replay then reads the queue too early, and the message
//! would wait for the next login although the client is connected.
//!
//! Whoever stores a message therefore looks again after the commit. Either
//! that look finds the resource, or the resource became available later and
//! its own replay, which begins with the availability, finds the row. Two
//! replays of one queue never deliver a row twice: each claims it first.

use super::*;
use crate::local_routes::session::OnlineSession;
use dashmap::DashMap;
use northstar_session_application::post_actions::PostActionTelemetry;

/// Whether this exact resource can still take offline messages, in the same
/// availability epoch.
pub fn takes_offline_messages(
    sessions: &DashMap<String, OnlineSession>,
    full_jid: &str,
    expected: &OnlineSession,
    expected_generation: u64,
) -> bool {
    sessions.get(full_jid).is_some_and(|current| {
        current.connection_id == expected.connection_id
            && Arc::ptr_eq(&current.route_incarnation, &expected.route_incarnation)
            && current.user_id == expected.user_id
            && current.auth_generation == expected.auth_generation
            && is_open(&current)
            && current.availability_generation.load(Ordering::Acquire) == expected_generation
    })
}

pub(super) fn is_open(session: &OnlineSession) -> bool {
    session.routable.load(Ordering::Acquire)
        && session.lifecycle.load(Ordering::Acquire) == 0
        && !session.disconnect.is_cancelled()
        && !session.sender.backpressure_disconnect().is_cancelled()
        && session.available.load(Ordering::Acquire)
        && session.priority.load(Ordering::Acquire) >= 0
}

/// The resources of this node, and the replay that hands a row to one.
pub struct StoredMessageOffer<'a, R> {
    pub sessions: &'a Arc<DashMap<String, OnlineSession>>,
    pub replay: &'a ReplayService<R>,
    pub telemetry: PostActionTelemetry<'a>,
}

impl<R: ReplayAuthorityRepository + Clone + 'static> StoredMessageOffer<'_, R> {
    /// Replay the offline queue of `recipient_id` to the resource that a
    /// message for `to` would go to now. Call this after the commit of the
    /// row. `false` means that no resource can take it: its next
    /// availability brings the message.
    pub fn offer(&self, recipient_id: Uuid, to: &str) -> bool {
        self.resources(recipient_id, to)
            .into_iter()
            .any(|(full_jid, session)| {
                let generation = session.availability_generation.load(Ordering::Acquire);
                // Without a cutoff the queue is read as of the moment the
                // replay owns it, so one replay serves every earlier row.
                self.replay_to(full_jid, &session, generation, None)
            })
    }

    /// Replay what was stored until `cutoff`, as long as the resource stays in
    /// this availability epoch. `false` means that it is too busy.
    pub(super) fn replay_to(
        &self,
        full_jid: String,
        session: &OnlineSession,
        generation: u64,
        cutoff: Option<northstar_time::DateTime<northstar_time::Utc>>,
    ) -> bool {
        let recipient_id = session.user_id;
        let sessions = Arc::clone(self.sessions);
        let (route_key, route) = (full_jid.clone(), session.clone());
        let target = ReplayTarget::new(
            ReplayRoute {
                recipient_id,
                auth_generation: session.auth_generation.into(),
                connection_id: session.connection_id,
                full_jid,
            },
            session.privacy_active.clone(),
            Arc::new(move || takes_offline_messages(&sessions, &route_key, &route, generation)),
        )
        // Messages that others send from now on are newer than the stored one.
        .with_live_hold(Some(session.sender.hold_live_messages()));
        let availability = AvailabilityFence {
            available: session.available.clone(),
            generation: session.availability_generation.clone(),
            expected_generation: generation,
        };
        let service = self.replay.clone();
        let outbound = session.sender.clone();
        let deferred = session.post_actions.defer_recovery(
            "stored-message-replay",
            async move {
                if let Err(error) = drain_offline(
                    &service,
                    &outbound,
                    &target,
                    false,
                    cutoff,
                    Some(&availability),
                    false,
                )
                .await
                {
                    tracing::warn!(?error, %recipient_id, "a message stored for a connected resource stays in the offline queue");
                }
            },
            &self.telemetry,
        );
        if let Err(error) = &deferred {
            tracing::warn!(?error, %recipient_id, "a connected resource could not be offered a stored message");
        }
        deferred.is_ok()
    }

    /// The resource named by `to` first, then the ones that a message to the
    /// bare address reaches: by the highest priority, then by name.
    fn resources(&self, recipient_id: Uuid, to: &str) -> Vec<(String, OnlineSession)> {
        let mut resources: Vec<_> = self
            .sessions
            .iter()
            .filter(|entry| entry.user_id == recipient_id && is_open(entry.value()))
            .map(|entry| (entry.key().clone(), entry.value().clone()))
            .collect();
        resources.sort_by_cached_key(|(full_jid, session)| {
            (
                full_jid != to,
                std::cmp::Reverse(session.priority.load(Ordering::Acquire)),
                full_jid.clone(),
            )
        });
        resources
    }
}
