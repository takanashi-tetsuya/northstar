//! The suspended streams of all nodes, for whoever hands something to an account.

use crate::node::{OnlineSession, ServerNode};
use anyhow::{Context, Result};
use northstar_cluster::ClusterManager;
use northstar_roster_application::{
    CommunicationDecision, CommunicationPolicyQuery, PolicyDirection, PolicySubject,
};
use northstar_roster_postgres::privacy::read_communication_policies;
use northstar_stream::away_streams::{
    hand_over, settled_streams, AwayQuery, AwayStream, AwayStreams,
};
use northstar_stream::local_routes::session_table::LocalSessionTable;
use northstar_stream::suspended_resource::{
    ResourceQueue, ResourceStanza, SuspendedResourceHost, VainWaits,
};
use northstar_workflows::privacy::privacy_denies_for_sm_session;
use northstar_xep_0016::PrivacyStanzaKind;
use northstar_xmpp_types::jid_text::bare_jid;
use sqlx::PgPool;
use std::sync::{atomic::Ordering, Arc, PoisonError};
use uuid::Uuid;

#[derive(Clone)]
pub(crate) struct SuspendedStreams {
    pool: PgPool,
    sessions: LocalSessionTable,
    vain_waits: Arc<VainWaits>,
    cluster: ClusterManager,
    max_stanzas: usize,
    max_bytes: usize,
}

impl ServerNode {
    pub(crate) fn suspended_streams(&self) -> SuspendedStreams {
        SuspendedStreams {
            pool: self.pool.clone(),
            sessions: self.session.live().sessions().clone(),
            vain_waits: Arc::clone(&self.message.vain_waits),
            cluster: self.cluster.clone(),
            max_stanzas: self.config.sm_max_unacked_stanzas,
            max_bytes: self.config.sm_max_unacked_bytes,
        }
    }
}

impl SuspendedResourceHost for SuspendedStreams {
    fn vain_waits(&self) -> &VainWaits {
        &self.vain_waits
    }

    fn end_incomplete_stream(&self, full_jid: &str, room: &str) {
        for (_, session) in self.sessions.session_entries_for(full_jid) {
            let joined = session
                .directed_presence
                .iter()
                .any(|target| bare_jid(target.key()) == room);
            if joined {
                session.sender.disconnect_backpressured_transport();
            }
        }
    }

    async fn queue_for_resource(&self, stanza: ResourceStanza<'_>) -> Result<ResourceQueue> {
        let kind = kind_of(stanza.stanza);
        // The sender's side has applied the default privacy list to messages only.
        if stanza.screened || kind != PrivacyStanzaKind::PresenceIn {
            let queue = self.append(stanza).await?;
            if queue != ResourceQueue::Restricted {
                return Ok(queue);
            }
        }
        let names = [account_name(stanza.full_jid)?];
        let streams = self.streams_of(&names, &[], false).await?;
        let Some(stream) = streams
            .iter()
            .find(|stream| stream.full_jid == stanza.full_jid)
        else {
            return Ok(ResourceQueue::Absent);
        };
        if !stream.suspended {
            return Ok(ResourceQueue::Pending);
        }
        if !self.admits(stream, stanza.sender, kind).await? {
            return Ok(ResourceQueue::Restricted);
        }
        self.append(ResourceStanza {
            screened: true,
            ..stanza
        })
        .await
    }
}

fn account_name(jid: &str) -> Result<String> {
    let (name, _) = bare_jid(jid)
        .split_once('@')
        .context("not the address of an account")?;
    Ok(name.to_owned())
}

fn kind_of(stanza: &str) -> PrivacyStanzaKind {
    if stanza.starts_with("<presence") {
        PrivacyStanzaKind::PresenceIn
    } else if stanza.starts_with("<iq") {
        PrivacyStanzaKind::Iq
    } else {
        PrivacyStanzaKind::Message
    }
}

/// How many streams that end at the same moment as another one of the account learn of it.
const MAX_UNSETTLED: usize = 32;

impl SuspendedStreams {
    async fn append(&self, stanza: ResourceStanza<'_>) -> Result<ResourceQueue> {
        northstar_workflows::sm::append_resource_sm_stanza(
            &self.pool,
            stanza,
            self.max_stanzas,
            self.max_bytes,
        )
        .await
    }

    async fn streams_of(
        &self,
        names: &[String],
        known: &[Uuid],
        with_presence: bool,
    ) -> Result<Vec<AwayStream>> {
        northstar_workflows::sm::account_sm_streams(&self.pool, names, known, with_presence).await
    }

    /// The connection of this node that serves the resource now.
    fn connection_at(&self, full_jid: &str, account_id: Uuid) -> Option<OnlineSession> {
        self.sessions
            .session_entries_for(full_jid)
            .into_iter()
            .map(|(_, session)| session)
            .find(|session| session.user_id == account_id && !session.sender.is_closed())
    }

    /// Whether the client has signed in again, so that it does not come back to the stream.
    fn is_replaced(&self, stream: &AwayStream) -> bool {
        self.connection_of(stream).is_some_and(|session| {
            let resumed = session.sm_session_id.read();
            *resumed.unwrap_or_else(PoisonError::into_inner) != Some(stream.id)
        })
    }

    fn connection_of(&self, stream: &AwayStream) -> Option<OnlineSession> {
        self.connection_at(&stream.full_jid, stream.account_id)
    }

    /// Whether another node serves the stream.
    async fn drop_remote(&self, streams: &mut Vec<AwayStream>) -> Result<()> {
        if !self.cluster.is_enabled() {
            return Ok(());
        }
        let unknown: Vec<_> = streams
            .iter()
            .filter(|stream| !stream.suspended && self.connection_of(stream).is_none())
            .map(|stream| {
                (
                    stream.full_jid.clone(),
                    stream.account_id,
                    stream.auth_generation,
                )
            })
            .collect();
        for (full_jid, account_id, auth_generation) in unknown {
            let routes = self
                .cluster
                .capture_remote_message_routes(&full_jid, account_id, auth_generation)
                .await?;
            streams.retain(|stream| {
                stream.full_jid != full_jid
                    || !routes
                        .iter()
                        .any(|route| route.connection_id == stream.connection_id)
            });
        }
        Ok(())
    }

    async fn admits(
        &self,
        stream: &AwayStream,
        peer: &str,
        kind: PrivacyStanzaKind,
    ) -> Result<bool> {
        let account = CommunicationPolicyQuery {
            account_id: stream.account_id,
            expected_auth_generation: Some(stream.auth_generation),
            subject: PolicySubject::AccountDefault,
            peer: peer.to_owned(),
            kind,
            direction: PolicyDirection::Inbound,
            check_owner_block: bare_jid(peer) != bare_jid(&stream.full_jid),
            check_peer_block: false,
        };
        let decisions = read_communication_policies(&self.pool, &[account]).await?;
        // The privacy list of the stream takes the place of the default one.
        if !matches!(
            decisions.as_slice(),
            [CommunicationDecision::Allow | CommunicationDecision::PrivacyDenies]
        ) {
            return Ok(false);
        }
        if !stream.restricted {
            return Ok(decisions == [CommunicationDecision::Allow]);
        }
        Ok(privacy_denies_for_sm_session(&self.pool, stream.id, peer, kind).await? == Some(false))
    }
}

impl AwayStreams for SuspendedStreams {
    async fn away_streams(&self, query: AwayQuery<'_>) -> Vec<AwayStream> {
        let names: Vec<_> = query
            .accounts
            .iter()
            .filter_map(|account| account_name(account).ok())
            .collect();
        if names.is_empty() {
            return Vec::new();
        }
        let read = || async {
            let mut streams = self
                .streams_of(&names, query.known_connections, query.with_presence)
                .await?;
            streams.retain(|stream| {
                !query.known_resources.contains(&stream.full_jid.as_str())
                    && !(stream.suspended && self.is_replaced(stream))
            });
            // The first of several streams of one resource is the newest.
            streams.dedup_by(|left, right| left.full_jid == right.full_jid);
            self.drop_remote(&mut streams).await?;
            Ok(streams)
        };
        let streams = if query.unsettled {
            read().await.map(|mut streams| {
                let mut unsettled = 0;
                streams.retain(|stream| {
                    unsettled += usize::from(!stream.suspended);
                    stream.suspended || unsettled <= MAX_UNSETTLED
                });
                streams
            })
        } else {
            let connected = |stream: &AwayStream| self.connection_of(stream).is_some();
            settled_streams(&self.vain_waits, read, connected).await
        };
        let mut streams = streams.unwrap_or_else(|error| {
            tracing::warn!(
                ?error,
                "the suspended streams of an account could not be read"
            );
            Vec::new()
        });
        for stream in streams.iter_mut().filter(|stream| !stream.suspended) {
            if let Some(session) = self.connection_of(stream) {
                let (available, priority) = session.presence_route_state();
                stream.available = available;
                stream.priority = priority;
                stream.carbons = session.carbons.load(Ordering::Acquire);
                stream.blocklist_requested = session.blocklist_requested.load(Ordering::Acquire);
                stream.privacy_requested = session.privacy_requested.load(Ordering::Acquire);
                stream.last_presence = session.current_presence().flatten();
            } else {
                // Its last state is stored when it is suspended.
                stream.available = true;
            }
        }
        streams
    }

    async fn away_stream_admits(
        &self,
        stream: &AwayStream,
        peer: &str,
        kind: PrivacyStanzaKind,
    ) -> bool {
        self.admits(stream, peer, kind).await.unwrap_or_else(|error| {
            tracing::warn!(?error, full_jid = %stream.full_jid, "the policy of a suspended stream could not be read");
            false
        })
    }

    async fn hand_to_away_stream(&self, stanza: ResourceStanza<'_>) -> bool {
        hand_over(self, stanza, || {
            self.connection_at(stanza.full_jid, stanza.account_id)
                .is_some_and(|session| {
                    // Nobody has applied the privacy list that the client has selected.
                    (stanza.screened || session.privacy_active_snapshot().is_none())
                        && session.sender.try_send(stanza.stanza.to_owned()).is_ok()
                })
        })
        .await
    }

    async fn away_stream_is_gone(&self, stream: &AwayStream) -> bool {
        let gone = async {
            let (full_jid, account_id) = (&stream.full_jid, stream.account_id);
            let names = [account_name(full_jid)?];
            let streams = self.streams_of(&names, &[], false).await?;
            let exists = streams.iter().any(|stream| stream.full_jid == *full_jid);
            if exists || self.connection_of(stream).is_some() {
                return Ok(false);
            }
            let generation = stream.auth_generation;
            anyhow::Ok(
                !self.cluster.is_enabled()
                    || self
                        .cluster
                        .capture_remote_message_routes(full_jid, account_id, generation)
                        .await?
                        .is_empty(),
            )
        };
        gone.await.unwrap_or_else(|error| {
            tracing::warn!(?error, full_jid = %stream.full_jid, "the end of a suspended stream could not be read");
            false
        })
    }
}

impl AwayStreams for ServerNode {
    async fn away_streams(&self, query: AwayQuery<'_>) -> Vec<AwayStream> {
        self.suspended_streams().away_streams(query).await
    }

    async fn away_stream_admits(
        &self,
        stream: &AwayStream,
        peer: &str,
        kind: PrivacyStanzaKind,
    ) -> bool {
        self.suspended_streams()
            .away_stream_admits(stream, peer, kind)
            .await
    }

    async fn hand_to_away_stream(&self, stanza: ResourceStanza<'_>) -> bool {
        self.suspended_streams().hand_to_away_stream(stanza).await
    }

    async fn away_stream_is_gone(&self, stream: &AwayStream) -> bool {
        self.suspended_streams().away_stream_is_gone(stream).await
    }
}
