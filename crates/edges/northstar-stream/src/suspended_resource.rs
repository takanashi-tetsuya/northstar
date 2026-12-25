//! What another server sends to one resource while its stream is suspended
//! (XEP-0198). A client that resumes does not ask for what it missed, and a
//! room removes an occupant whose server refuses its messages, so the stanza
//! has to wait in the queue of the stream.

use anyhow::Result;
pub use northstar_session_application::sm_suspension::{ResourceQueue, ResourceStanza};
use std::{
    collections::HashMap,
    future::Future,
    sync::{Mutex, PoisonError},
    time::Duration,
};
use tokio::time::Instant;

/// The end of a connection and its resumption take some milliseconds, in which
/// the resource has neither a connection nor a suspended stream.
pub(crate) const CHANGE_POLL: Duration = Duration::from_millis(50);
pub(crate) const CHANGE_POLLS: u32 = 20;
/// The stanzas of another server come one after the other, and each wait delays
/// all that follow. After one in vain, as for a resource on a node that has
/// just failed, nobody waits for the resource for this long.
const NO_MORE_WAITS: Duration = Duration::from_secs(30);
/// After this many, as when the process was killed and its clients are not back
/// yet, nobody waits for any resource.
const MAX_REMEMBERED: usize = 32;

/// The resources for which a wait was in vain.
#[derive(Debug, Default)]
pub struct VainWaits(Mutex<HashMap<String, Instant>>);

impl VainWaits {
    pub(crate) fn is_known(&self, full_jid: &str) -> bool {
        let known = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let recent = |since: &Instant| since.elapsed() < NO_MORE_WAITS;
        known.get(full_jid).is_some_and(recent)
            || known.len() >= MAX_REMEMBERED && known.values().all(recent)
    }

    pub(crate) fn remember(&self, full_jid: &str) {
        let mut known = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        known.retain(|_, since| since.elapsed() < NO_MORE_WAITS);
        if known.len() < MAX_REMEMBERED {
            known.insert(full_jid.to_owned(), Instant::now());
        }
    }
}

pub trait SuspendedResourceHost: Send + Sync {
    fn vain_waits(&self) -> &VainWaits;

    /// End the stream of `full_jid` on this node when its client has joined
    /// `room`: it has lost a stanza of the room, which nobody repeats.
    fn end_incomplete_stream(&self, full_jid: &str, room: &str);

    /// Append `stanza` to the queue of the suspended stream of its resource.
    fn queue_for_resource(
        &self,
        stanza: ResourceStanza<'_>,
    ) -> impl Future<Output = Result<ResourceQueue>> + Send;
}

/// What becomes of a stanza that no connection of its resource has taken.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnroutedStanza {
    /// The client gets it when it resumes.
    Kept,
    /// The resource may have a connection now.
    RouteAgain,
    /// The resource is gone, or its queue is full.
    Refused,
}

/// One stanza on its way to one resource.
pub struct ResourceHandoff<'a> {
    stanza: ResourceStanza<'a>,
    polls: u32,
}

impl<'a> ResourceHandoff<'a> {
    pub fn new(stanza: ResourceStanza<'a>) -> Self {
        Self { stanza, polls: 0 }
    }

    /// Call this each time no connection has taken the stanza.
    pub async fn unrouted(&mut self, host: &impl SuspendedResourceHost) -> UnroutedStanza {
        let ResourceStanza { full_jid, room, .. } = self.stanza;
        match host.queue_for_resource(self.stanza).await {
            Ok(ResourceQueue::Queued) => UnroutedStanza::Kept,
            Ok(ResourceQueue::Pending) if self.polls == CHANGE_POLLS => {
                host.vain_waits().remember(full_jid);
                // It is connected, but does not read what it gets.
                if let Some(room) = room {
                    host.end_incomplete_stream(full_jid, room);
                }
                UnroutedStanza::Refused
            }
            Ok(ResourceQueue::Pending)
                if self.polls > 0 || !host.vain_waits().is_known(full_jid) =>
            {
                self.polls += 1;
                tokio::time::sleep(CHANGE_POLL).await;
                UnroutedStanza::RouteAgain
            }
            Ok(
                ResourceQueue::Pending
                | ResourceQueue::Full
                | ResourceQueue::Absent
                | ResourceQueue::Restricted,
            ) => UnroutedStanza::Refused,
            Err(error) => {
                tracing::warn!(?error, %full_jid, "a stanza for a suspended stream was refused");
                UnroutedStanza::Refused
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    struct Always(ResourceQueue, VainWaits, Mutex<Vec<String>>);

    impl SuspendedResourceHost for Always {
        fn vain_waits(&self) -> &VainWaits {
            &self.1
        }

        fn end_incomplete_stream(&self, full_jid: &str, room: &str) {
            self.2.lock().unwrap().push(format!("{full_jid} {room}"));
        }

        async fn queue_for_resource(&self, _: ResourceStanza<'_>) -> Result<ResourceQueue> {
            Ok(self.0)
        }
    }

    /// The end of the handoff, and after how many milliseconds.
    async fn hand_off(host: &Always, full_jid: &str) -> (UnroutedStanza, u128) {
        let started = Instant::now();
        let mut handoff = ResourceHandoff::new(ResourceStanza {
            account_id: Uuid::from_u128(1),
            full_jid,
            sender: "r@s/n",
            room: Some("r@s"),
            stanza: "<message/>",
            screened: true,
        });
        loop {
            match handoff.unrouted(host).await {
                UnroutedStanza::RouteAgain => {}
                end => return (end, started.elapsed().as_millis()),
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_change_of_connections_is_awaited_for_a_limited_time() {
        for (queue, end) in [
            (ResourceQueue::Queued, UnroutedStanza::Kept),
            (ResourceQueue::Full, UnroutedStanza::Refused),
            (ResourceQueue::Absent, UnroutedStanza::Refused),
        ] {
            let host = Always(queue, VainWaits::default(), Mutex::default());
            assert_eq!(hand_off(&host, "a@b/c").await, (end, 0));
        }
        let changing = Always(
            ResourceQueue::Pending,
            VainWaits::default(),
            Mutex::default(),
        );
        let refused = |after| (UnroutedStanza::Refused, after);
        assert_eq!(hand_off(&changing, "a@b/c").await, refused(1_000));
        // The next stanzas of the same server do not wait as well.
        assert_eq!(hand_off(&changing, "a@b/c").await, refused(0));
        assert_eq!(hand_off(&changing, "a@b/d").await, refused(1_000));
        assert_eq!(*changing.2.lock().unwrap(), ["a@b/c r@s", "a@b/d r@s"]);
        tokio::time::advance(NO_MORE_WAITS).await;
        assert_eq!(hand_off(&changing, "a@b/c").await, refused(1_000));
    }

    /// The clients of a server that was killed come back later than the stanzas for them.
    #[tokio::test(start_paused = true)]
    async fn many_vain_waits_end_all_others() {
        let waits = VainWaits::default();
        for n in 0..MAX_REMEMBERED {
            assert!(!waits.is_known("a@b/new"), "{n}");
            waits.remember(&format!("a@b/{n}"));
        }
        assert!(waits.is_known("a@b/new"));
        tokio::time::advance(NO_MORE_WAITS).await;
        assert!(!waits.is_known("a@b/new"));
        waits.remember("a@b/new");
        assert!(waits.is_known("a@b/new") && !waits.is_known("a@b/0"));
    }
}
