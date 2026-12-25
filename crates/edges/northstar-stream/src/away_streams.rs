//! What happens to an account while the stream of one of its resources is
//! suspended (XEP-0198) and another resource is connected.
//!
//! A client that resumes its stream does not ask for what it missed: not for the
//! copies of messages, not for the presence of its contacts and not for changes
//! of the block list. Whoever hands something to the connected resources of an
//! account therefore asks for the streams that are away as well, and leaves it in
//! their queues.

use crate::local_routes::session::OnlineSession;
use crate::suspended_resource::{
    ResourceHandoff, ResourceStanza, SuspendedResourceHost, UnroutedStanza, VainWaits, CHANGE_POLL,
    CHANGE_POLLS,
};
use anyhow::Result;
pub use northstar_session_application::sm_suspension::AwayStream;
pub use northstar_xep_0016::PrivacyStanzaKind;
use std::future::Future;
use uuid::Uuid;

/// The streams of some accounts, except those that are taken care of.
#[derive(Clone, Copy, Debug, Default)]
pub struct AwayQuery<'a> {
    /// Addresses of local accounts.
    pub accounts: &'a [&'a str],
    pub known_connections: &'a [Uuid],
    pub known_resources: &'a [&'a str],
    pub with_presence: bool,
    /// Do not wait for the streams whose connection is ending, but include them. The end of
    /// a connection must not wait for that of another one, which may wait for this one.
    pub unsettled: bool,
}

/// The suspended streams of all nodes. Their loss is never an error of the one who
/// sends something, so failures are only logged.
pub trait AwayStreams: Send + Sync {
    fn away_streams(&self, _: AwayQuery<'_>) -> impl Future<Output = Vec<AwayStream>> + Send {
        std::future::ready(Vec::new())
    }

    /// Whether the block list of the account and the privacy list of the stream
    /// let it have a stanza of `peer`.
    fn away_stream_admits(
        &self,
        _stream: &AwayStream,
        _peer: &str,
        _kind: PrivacyStanzaKind,
    ) -> impl Future<Output = bool> + Send {
        std::future::ready(true)
    }

    /// Leaves `stanza` in the queue of the stream, or sends it when the resource has
    /// a connection again. Whether the client gets it.
    fn hand_to_away_stream(
        &self,
        _stanza: ResourceStanza<'_>,
    ) -> impl Future<Output = bool> + Send {
        std::future::ready(false)
    }

    /// Whether neither the stream nor another connection of its resource exists any more.
    /// `false` when that is not certain.
    fn away_stream_is_gone(&self, _stream: &AwayStream) -> impl Future<Output = bool> + Send {
        std::future::ready(false)
    }
}

/// The connections of `sessions` that still take stanzas. The streams of the others are
/// suspended or about to be.
pub fn open_connections(sessions: &[(String, OnlineSession)]) -> Vec<Uuid> {
    sessions
        .iter()
        .filter(|(_, session)| !session.sender.is_closed())
        .map(|(_, session)| session.connection_id)
        .collect()
}

/// Implements [`AwayStreams`] for a type that holds an implementation in a field.
#[macro_export]
macro_rules! delegate_away_streams {
    ($type:ty, $($field:ident).+) => {
        impl $crate::away_streams::AwayStreams for $type {
            async fn away_streams(
                &self,
                query: $crate::away_streams::AwayQuery<'_>,
            ) -> Vec<$crate::away_streams::AwayStream> {
                self.$($field).+.away_streams(query).await
            }

            async fn away_stream_admits(
                &self,
                stream: &$crate::away_streams::AwayStream,
                peer: &str,
                kind: $crate::away_streams::PrivacyStanzaKind,
            ) -> bool {
                self.$($field).+.away_stream_admits(stream, peer, kind).await
            }

            async fn hand_to_away_stream(
                &self,
                stanza: $crate::suspended_resource::ResourceStanza<'_>,
            ) -> bool {
                self.$($field).+.hand_to_away_stream(stanza).await
            }

            async fn away_stream_is_gone(
                &self,
                stream: &$crate::away_streams::AwayStream,
            ) -> bool {
                self.$($field).+.away_stream_is_gone(stream).await
            }
        }
    };
}

/// The suspended streams of a test, and what was left in their queues.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Default)]
pub struct TestAwayStreams {
    pub streams: Vec<AwayStream>,
    /// The connection whose policy admits nothing.
    pub refusing: Option<Uuid>,
    kept: std::sync::Mutex<Vec<(String, String)>>,
}

#[cfg(any(test, feature = "test-support"))]
impl TestAwayStreams {
    pub fn new(streams: Vec<AwayStream>) -> Self {
        Self {
            streams,
            ..Self::default()
        }
    }

    /// The resources and stanzas since the last call.
    pub fn take_kept(&self) -> Vec<(String, String)> {
        std::mem::take(&mut *self.kept.lock().unwrap())
    }
}

#[cfg(any(test, feature = "test-support"))]
impl AwayStreams for TestAwayStreams {
    async fn away_streams(&self, query: AwayQuery<'_>) -> Vec<AwayStream> {
        use northstar_xmpp_types::jid_text::bare_jid;
        let mut streams = self.streams.clone();
        streams.retain(|stream| {
            let account = bare_jid(&stream.full_jid);
            query.accounts.iter().any(|name| bare_jid(name) == account)
                && !query.known_connections.contains(&stream.connection_id)
                && !query.known_resources.contains(&stream.full_jid.as_str())
        });
        streams
    }

    async fn away_stream_admits(&self, stream: &AwayStream, _: &str, _: PrivacyStanzaKind) -> bool {
        self.refusing != Some(stream.connection_id)
    }

    async fn hand_to_away_stream(&self, stanza: ResourceStanza<'_>) -> bool {
        let known = |stream: &AwayStream| {
            (stream.account_id, stream.full_jid.as_str()) == (stanza.account_id, stanza.full_jid)
        };
        let exists = self.streams.iter().any(known);
        if exists {
            let kept = (stanza.full_jid.to_owned(), stanza.stanza.to_owned());
            self.kept.lock().unwrap().push(kept);
        }
        exists
    }

    async fn away_stream_is_gone(&self, stream: &AwayStream) -> bool {
        !self.streams.contains(stream)
    }
}

/// Reads the streams until none of them is changing its connection. Those of a node
/// that has failed never settle, and are left out.
pub async fn settled_streams<Read: Future<Output = Result<Vec<AwayStream>>>>(
    vain_waits: &VainWaits,
    mut read: impl FnMut() -> Read,
    connected: impl Fn(&AwayStream) -> bool,
) -> Result<Vec<AwayStream>> {
    let mut polls = 0;
    loop {
        let mut streams = read().await?;
        let settled = |stream: &AwayStream| stream.suspended || connected(stream);
        let changing = streams
            .iter()
            .any(|stream| !settled(stream) && !vain_waits.is_known(&stream.full_jid));
        if changing && polls < CHANGE_POLLS {
            polls += 1;
            tokio::time::sleep(CHANGE_POLL).await;
            continue;
        }
        streams.retain(|stream| {
            let settled = settled(stream);
            if !settled && changing {
                vain_waits.remember(&stream.full_jid);
            }
            settled
        });
        return Ok(streams);
    }
}

/// Offers `stanza` to the connection of the resource and to its queue in turn, until one
/// of them has it.
pub async fn hand_over(
    host: &impl SuspendedResourceHost,
    stanza: ResourceStanza<'_>,
    connection_takes: impl Fn() -> bool,
) -> bool {
    let mut handoff = ResourceHandoff::new(stanza);
    loop {
        if connection_takes() {
            return true;
        }
        match handoff.unrouted(host).await {
            UnroutedStanza::Kept => return true,
            UnroutedStanza::Refused => return false,
            UnroutedStanza::RouteAgain => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use tokio::time::Instant;

    fn stream(resource: &str, suspended: bool) -> AwayStream {
        AwayStream {
            full_jid: format!("a@b/{resource}"),
            suspended,
            ..AwayStream::default()
        }
    }

    /// The resources that are left, and after how many milliseconds.
    async fn settle(
        waits: &VainWaits,
        reads: &[Vec<AwayStream>],
        connected: &str,
    ) -> (Vec<String>, u128) {
        let started = Instant::now();
        let next = Cell::new(0);
        let streams = settled_streams(
            waits,
            || {
                let read = reads[next.get().min(reads.len() - 1)].clone();
                next.set(next.get() + 1);
                async { Ok(read) }
            },
            |stream| stream.full_jid == connected,
        )
        .await
        .unwrap();
        (
            streams.into_iter().map(|stream| stream.full_jid).collect(),
            started.elapsed().as_millis(),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_that_is_about_to_be_suspended_is_awaited() {
        let waits = VainWaits::default();
        let reads = [
            vec![stream("phone", false), stream("tablet", true)],
            vec![stream("phone", false), stream("tablet", true)],
            vec![stream("phone", true), stream("tablet", true)],
        ];
        let both = vec!["a@b/phone".to_owned(), "a@b/tablet".to_owned()];
        assert_eq!(settle(&waits, &reads, "").await, (both.clone(), 100));
        // It has resumed since the connections were read.
        assert_eq!(settle(&waits, &reads[..1], "a@b/phone").await, (both, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn the_stream_of_a_failed_node_is_awaited_once() {
        let waits = VainWaits::default();
        let reads = [vec![stream("phone", false), stream("tablet", true)]];
        let tablet = vec!["a@b/tablet".to_owned()];
        assert_eq!(settle(&waits, &reads, "").await, (tablet.clone(), 1_000));
        assert_eq!(settle(&waits, &reads, "").await, (tablet, 0));
    }

    #[test]
    fn only_an_available_stream_takes_what_is_for_the_account() {
        let takes = |available, priority| {
            AwayStream {
                available,
                priority,
                ..AwayStream::default()
            }
            .takes_account_messages()
        };
        assert!(takes(true, 0));
        assert!(!takes(true, -1));
        assert!(!takes(false, 0));
    }
}
