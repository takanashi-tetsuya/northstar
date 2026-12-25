//! Durable operations needed to recover an exact SM suspension.
use crate::sm::{SmMucMembership, SmSessionSnapshot};
use anyhow::Result;
use northstar_room_core::occupancy::MucOccupantRoute;
use northstar_room_core::{ClusterMucOccupancy, ClusterMucWakeDescriptor};
use std::time::Duration;
use uuid::Uuid;

/// The answer to a stanza for the suspended stream of one resource.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceQueue {
    Queued,
    Full,
    /// The stream is not suspended: the resource is connected, or its
    /// connection changes at this moment.
    Pending,
    /// The resource has no stream that could be resumed.
    Absent,
    /// Its client has selected a privacy list, and nobody has applied it yet.
    Restricted,
}

/// A stanza for the suspended stream of one resource.
#[derive(Clone, Copy, Debug)]
pub struct ResourceStanza<'a> {
    pub account_id: Uuid,
    pub full_jid: &'a str,
    /// Who caused it. Strangers of other servers fill only a part of the queue.
    pub sender: &'a str,
    /// The room it comes from, which the client must have joined.
    pub room: Option<&'a str>,
    pub stanza: &'a str,
    /// The privacy list of the stream has admitted it, or does not apply.
    pub screened: bool,
}

#[derive(Clone, Copy)]
pub struct SmSuspensionLimits {
    pub max_stanzas: usize,
    pub max_bytes: usize,
}

pub struct SmSuspensionRequest<'a> {
    pub session_id: Uuid,
    pub connection_id: Uuid,
    pub user_id: Uuid,
    pub auth_generation: crate::AuthGeneration,
    pub snapshot: &'a SmSessionSnapshot,
    pub ttl_seconds: u64,
}

pub struct MucSuspensionRequest<'a> {
    pub operation_id: Uuid,
    pub room_localpart: &'a str,
    pub occupant: &'a MucOccupantRoute,
    pub sm_session_id: Uuid,
    pub node_id: &'a str,
    pub lease: Duration,
}

pub trait SmSuspensionRepository: Send + Sync {
    fn suspend_exact_session(
        &self,
        request: SmSuspensionRequest<'_>,
        limits: SmSuspensionLimits,
    ) -> impl std::future::Future<Output = Result<bool>> + Send;
    fn append_suspended_stanza(
        &self,
        session_id: Uuid,
        source_id: Uuid,
        stanza: &str,
        max_stanzas: usize,
        max_bytes: usize,
    ) -> impl std::future::Future<Output = Result<bool>> + Send;
    fn suspend_muc_occupant(
        &self,
        request: MucSuspensionRequest<'_>,
    ) -> impl std::future::Future<Output = Result<Option<ClusterMucOccupancy>>> + Send;
    fn committed_muc_wake(
        &self,
        operation_id: Uuid,
    ) -> impl std::future::Future<Output = Result<Option<ClusterMucWakeDescriptor>>> + Send;
}

/// A resource with a stream, but without a connection that the reader knew.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AwayStream {
    pub id: Uuid,
    pub account_id: Uuid,
    pub auth_generation: i64,
    /// The last connection of the stream.
    pub connection_id: Uuid,
    pub full_jid: String,
    /// It can be resumed now. Otherwise the stream is about to be suspended, or
    /// has a connection again.
    pub suspended: bool,
    pub available: bool,
    pub priority: i16,
    pub carbons: bool,
    pub blocklist_requested: bool,
    pub privacy_requested: bool,
    /// The client has selected a privacy list.
    pub restricted: bool,
    pub joined_rooms: Vec<SmMucMembership>,
    /// The last broadcast presence, when it was asked for.
    pub last_presence: Option<String>,
}

impl AwayStream {
    /// `stanza` for this stream, which its privacy list admits.
    pub fn stanza<'a>(&'a self, sender: &'a str, stanza: &'a str) -> ResourceStanza<'a> {
        ResourceStanza {
            account_id: self.account_id,
            full_jid: &self.full_jid,
            sender,
            room: None,
            stanza,
            screened: true,
        }
    }

    /// Whether it gets what is addressed to the account (RFC 6121 section 8.5.2).
    pub fn takes_account_messages(&self) -> bool {
        self.available && self.priority >= 0
    }

    pub fn joined_muc_as(&self, room: &str, nick: &str) -> bool {
        self.joined_rooms
            .iter()
            .any(|membership| membership.room_jid == room && membership.nick == nick)
    }
}
