//! Operations on the live C2S session table: authority and lease snapshots, staged activation, SM route claims,
//! epoch predicates, fences and routable lookups. The composition root owns the table itself.

use super::session::{OnlineSession, SmPresenceEpoch, SmStagedRouteClaim};
use dashmap::{DashMap, DashSet};
use northstar_protocol_runtime::caps::{CapsObservationOwner, CapsResourceIndex, PendingCapsIndex};
use northstar_room_application::muc_service::SerializableMucOccupant;
use northstar_room_core::mix::{MixSessionCapability, CORE_NS, PAM_NS};
use northstar_session_core::{
    staged_route_activation_allowed, LocalCapsEpoch, StagedRouteActivationCheck,
    StagedRouteIdentity,
};
use std::sync::{
    atomic::{AtomicU8, Ordering},
    Arc,
};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

mod carbons;
mod direct_routes;

pub use self::direct_routes::{
    session_entries_for_in, session_lookup, try_send_to_available_entries_in,
    try_send_to_entries_in,
};

/// A detached view of a local route for PostgreSQL credential maintenance.
/// Pending bind and resume routes are included so they can be cancelled before
/// their final activation check; no map guard survives the database read.
pub struct LocalSessionAuthoritySnapshot {
    pub full_jid: String,
    pub authority: northstar_session_application::session_authority_sweep::SessionAuthoritySnapshot,
    pub disconnect: CancellationToken,
    pub termination: crate::transport::TerminationCause,
}

/// Captured only after instance authority is refreshed, immediately before
/// Redis route leases are renewed. This is deliberately a second snapshot.
pub struct LocalSessionLeaseSnapshot {
    pub full_jid: String,
    pub activity_age_seconds: u64,
    pub connection_id: uuid::Uuid,
    pub disconnect: CancellationToken,
}

pub fn local_session_authority_snapshots_in(
    sessions: &DashMap<String, OnlineSession>,
) -> Vec<LocalSessionAuthoritySnapshot> {
    sessions
        .iter()
        .map(|entry| LocalSessionAuthoritySnapshot {
            full_jid: entry.key().clone(),
            authority:
                northstar_session_application::session_authority_sweep::SessionAuthoritySnapshot {
                    user_id: entry.user_id,
                    auth_generation: entry.auth_generation.into(),
                    device_id: entry.user_agent_id,
                    device_epoch: entry.user_agent_epoch,
                },
            disconnect: entry.disconnect.clone(),
            termination: entry.termination.clone(),
        })
        .collect()
}

pub fn local_session_lease_snapshots_in(
    sessions: &DashMap<String, OnlineSession>,
) -> Vec<LocalSessionLeaseSnapshot> {
    sessions
        .iter()
        .map(|entry| {
            let activity_age_seconds = entry
                .last_activity
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .elapsed()
                .as_secs();
            LocalSessionLeaseSnapshot {
                full_jid: entry.key().clone(),
                activity_age_seconds,
                connection_id: entry.connection_id,
                disconnect: entry.disconnect.clone(),
            }
        })
        .collect()
}

pub fn try_stage_bound_session_in(
    sessions: &DashMap<String, OnlineSession>,
    key: String,
    session: OnlineSession,
) -> bool {
    debug_assert!(!session.routable.load(Ordering::Acquire));
    match sessions.entry(key) {
        dashmap::mapref::entry::Entry::Vacant(entry) => {
            entry.insert(session);
            true
        }
        dashmap::mapref::entry::Entry::Occupied(_) => false,
    }
}

pub fn publish_user_agent_epoch_if_current_in(
    sessions: &DashMap<String, OnlineSession>,
    key: &str,
    connection_id: uuid::Uuid,
    user_id: uuid::Uuid,
    auth_generation: i64,
    lifecycle: &Arc<AtomicU8>,
    user_agent_epoch: Option<i64>,
) -> bool {
    let Some(mut session) = sessions.get_mut(key) else {
        return false;
    };
    if session.connection_id != connection_id
        || session.user_id != user_id
        || session.auth_generation != auth_generation
        || !Arc::ptr_eq(&session.lifecycle, lifecycle)
        || session.disconnect.is_cancelled()
        || session.lifecycle.load(Ordering::Acquire) != 0
    {
        return false;
    }
    session.user_agent_epoch = user_agent_epoch;
    true
}

pub fn activate_session_if_current_in(
    sessions: &DashMap<String, OnlineSession>,
    full_jid: &str,
    connection_id: uuid::Uuid,
    user_id: uuid::Uuid,
    auth_generation: i64,
    lifecycle: &Arc<AtomicU8>,
    disconnect: &CancellationToken,
) -> bool {
    let Some(session) = sessions.get_mut(full_jid) else {
        return false;
    };
    if !staged_route_activation_allowed(StagedRouteActivationCheck {
        session: StagedRouteIdentity {
            connection_id: session.connection_id,
            user_id: session.user_id,
            auth_generation: session.auth_generation.into(),
        },
        expected: StagedRouteIdentity {
            connection_id,
            user_id,
            auth_generation: auth_generation.into(),
        },
        same_lifecycle: Arc::ptr_eq(&session.lifecycle, lifecycle),
        lifecycle_state: session.lifecycle.load(Ordering::Acquire),
        session_cancelled: session.disconnect.is_cancelled(),
        owner_cancelled: disconnect.is_cancelled(),
    }) {
        return false;
    }
    session.routable.store(true, Ordering::Release);
    if session.lifecycle.load(Ordering::Acquire) != 0
        || session.disconnect.is_cancelled()
        || disconnect.is_cancelled()
    {
        session.routable.store(false, Ordering::Release);
        return false;
    }
    true
}

pub fn stage_sm_resumed_session_in(
    sessions: &DashMap<String, OnlineSession>,
    key: String,
    candidate: OnlineSession,
    claimant_user: uuid::Uuid,
    claimed_sm_id: uuid::Uuid,
    expected_gate: &Arc<tokio::sync::Mutex<()>>,
) -> SmStagedRouteClaim {
    debug_assert!(!candidate.routable.load(Ordering::Acquire));
    match sessions.entry(key) {
        dashmap::mapref::entry::Entry::Vacant(entry) => {
            entry.insert(candidate);
            SmStagedRouteClaim::Inserted
        }
        dashmap::mapref::entry::Entry::Occupied(entry) => {
            let existing = entry.get();
            let existing_sm_id = *existing
                .sm_session_id
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !matching_sm_route(
                existing.user_id,
                existing_sm_id,
                claimant_user,
                claimed_sm_id,
            ) {
                SmStagedRouteClaim::Conflict
            } else if !Arc::ptr_eq(expected_gate, &existing.mix_presence_gate) {
                SmStagedRouteClaim::AdoptPresenceEpoch(SmPresenceEpoch {
                    gate: Arc::clone(&existing.mix_presence_gate),
                    fallback_suppressed: Arc::clone(&existing.mix_presence_fallback_suppressed),
                    caps_generation: Arc::clone(&existing.caps_observation_generation),
                })
            } else {
                SmStagedRouteClaim::Replace {
                    connection_id: existing.connection_id,
                    lifecycle: Arc::clone(&existing.lifecycle),
                    disconnect: existing.disconnect.clone(),
                    termination: existing.termination.clone(),
                    route_incarnation: Arc::clone(&existing.route_incarnation),
                }
            }
        }
    }
}

pub enum LocalSessionFence {
    Instance(uuid::Uuid),
    Sm(uuid::Uuid),
    Admin {
        user_id: uuid::Uuid,
        auth_generation: i64,
        connection_id: uuid::Uuid,
    },
}

impl LocalSessionFence {
    /// Why a fenced route's transport says its stream ended. A durable SM
    /// teardown revokes the session's authority: the account is being
    /// deleted or its credentials changed, so the client hears
    /// not-authorized. An exact instance or administrator fence ends one
    /// session by policy.
    pub fn reason(&self) -> crate::transport::TerminationReason {
        match self {
            Self::Sm(_) => crate::transport::TerminationReason::CredentialRevoked,
            Self::Instance(_) | Self::Admin { .. } => {
                crate::transport::TerminationReason::PolicyRevoked
            }
        }
    }
}

pub fn local_caps_route_epoch_matches(
    current_connection_id: uuid::Uuid,
    current_generation: u64,
    routable: bool,
    cancelled: bool,
    lifecycle: u8,
    same_gate: bool,
    expected: LocalCapsEpoch,
) -> bool {
    current_connection_id == expected.connection_id
        && current_generation == expected.generation
        && routable
        && !cancelled
        && lifecycle == 0
        && same_gate
}

/// The same verified observation and stale-local-epoch eviction used by
/// ordinary CAPS routing. An unknown observation keeps durable delivery
/// parked until verification or the recipient's next route wake.
pub fn session_mix_capability_in(
    sessions: &DashMap<String, OnlineSession>,
    caps_by_jid: &CapsResourceIndex,
    pending_caps: &PendingCapsIndex,
    full_jid: &str,
) -> MixSessionCapability {
    let Ok(full_jid) = northstar_xmpp_types::jid::canonical_session_key(full_jid) else {
        return MixSessionCapability::Unknown;
    };
    let Some(observation) = caps_by_jid.snapshot(&full_jid) else {
        return MixSessionCapability::Unknown;
    };
    if let CapsObservationOwner::Local(epoch) = observation.owner {
        let current = sessions.get(&full_jid).is_some_and(|session| {
            local_caps_route_epoch_matches(
                session.connection_id,
                session.caps_observation_generation.load(Ordering::Acquire),
                session.routable.load(Ordering::Acquire),
                session.disconnect.is_cancelled(),
                session.lifecycle.load(Ordering::Acquire),
                true,
                epoch,
            )
        });
        if !current {
            pending_caps.remove_local_epoch(&full_jid, epoch);
            caps_by_jid.remove_local_epoch(&full_jid, epoch);
            return MixSessionCapability::Unknown;
        }
    }
    match observation.summary {
        Some(summary) if summary.has_feature(CORE_NS) || summary.has_feature(PAM_NS) => {
            MixSessionCapability::Supported
        }
        Some(_) => MixSessionCapability::Unsupported,
        None => MixSessionCapability::Unknown,
    }
}

pub fn mix_presence_epoch_is_current(
    current_connection_id: uuid::Uuid,
    expected_connection_id: uuid::Uuid,
    current_caps_generation: u64,
    expected_caps_generation: u64,
    routable: bool,
    available: bool,
    same_gate: bool,
) -> bool {
    current_connection_id == expected_connection_id
        && current_caps_generation == expected_caps_generation
        && routable
        && available
        && same_gate
}

pub fn mix_presence_fallback_is_suppressed(
    suppressed: &DashSet<String>,
    channel_jid: &str,
) -> bool {
    suppressed.contains("*") || suppressed.contains(channel_jid)
}

pub(crate) fn matching_sm_route(
    existing_user: uuid::Uuid,
    existing_sm_id: Option<uuid::Uuid>,
    claimant_user: uuid::Uuid,
    claimed_sm_id: uuid::Uuid,
) -> bool {
    existing_user == claimant_user && existing_sm_id == Some(claimed_sm_id)
}

pub fn fence_local_session_in(
    sessions: &DashMap<String, OnlineSession>,
    full_jid: &str,
    fence: LocalSessionFence,
) -> bool {
    let reason = fence.reason();
    fence_local_session_if(sessions, full_jid, reason, |session| match fence {
        LocalSessionFence::Instance(connection_id) => {
            !connection_id.is_nil() && session.connection_id == connection_id
        }
        LocalSessionFence::Sm(sm_session_id) => {
            *session
                .sm_session_id
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                == Some(sm_session_id)
        }
        LocalSessionFence::Admin {
            user_id,
            auth_generation,
            connection_id,
        } => {
            session.user_id == user_id
                && session.auth_generation == auth_generation
                && session.connection_id == connection_id
        }
    })
}

pub(crate) fn fence_local_session_if(
    sessions: &DashMap<String, OnlineSession>,
    full_jid: &str,
    reason: crate::transport::TerminationReason,
    matches: impl FnOnce(&OnlineSession) -> bool,
) -> bool {
    let Some(session) = sessions.get_mut(full_jid) else {
        return false;
    };
    if !matches(&session) {
        return false;
    }
    // Serialize the fence with two-phase route activation and revocation.
    session.routable.store(false, Ordering::Release);
    session.terminate(reason);
    true
}

#[cfg(any(test, feature = "test-support"))]
pub fn cancel_local_session_if_connection_in(
    sessions: &DashMap<String, OnlineSession>,
    full_jid: &str,
    connection_id: uuid::Uuid,
) -> bool {
    let Some(session) = sessions.get(full_jid) else {
        return false;
    };
    if session.connection_id != connection_id {
        return false;
    }
    session.disconnect.cancel();
    true
}

#[derive(Debug, Eq, PartialEq)]
pub enum SessionLookup {
    Bare(String),
    Full(String),
}

/// The live C2S session table, keyed by full JID. The composition root holds one; workers that need only the raw
/// routes take a clone of the shared map, which the table dereferences to.
#[derive(Clone, Default)]
pub struct LocalSessionTable(Arc<DashMap<String, OnlineSession>>);

impl LocalSessionTable {
    /// The table over the shared map `sessions`.
    pub fn new(sessions: Arc<DashMap<String, OnlineSession>>) -> Self {
        Self(sessions)
    }

    /// Revoke the exact live protocol actor membership represented by an
    /// occupant.  All four identities are required so a delayed kick or
    /// teardown cannot affect a later connection or a reused nickname.
    pub fn remove_live_muc_membership(&self, occupant: &SerializableMucOccupant) -> bool {
        super::muc_table::remove_live_muc_membership_in(&self.0, occupant)
    }

    /// Reserve a non-routable bind candidate under the same map entry guard
    /// that rejects a concurrent bind or resume for this full JID.
    pub fn try_stage_bound_session(&self, key: String, session: OnlineSession) -> bool {
        try_stage_bound_session_in(&self.0, key, session)
    }

    pub fn staged_session_is_current(
        &self,
        key: &str,
        connection_id: uuid::Uuid,
        user_id: uuid::Uuid,
        auth_generation: i64,
        lifecycle: &Arc<AtomicU8>,
    ) -> bool {
        self.0.get(key).is_some_and(|session| {
            session.connection_id == connection_id
                && session.user_id == user_id
                && session.auth_generation == auth_generation
                && Arc::ptr_eq(&session.lifecycle, lifecycle)
                && !session.disconnect.is_cancelled()
                && session.lifecycle.load(Ordering::Acquire) == 0
        })
    }

    pub fn publish_user_agent_epoch_if_current(
        &self,
        key: &str,
        connection_id: uuid::Uuid,
        user_id: uuid::Uuid,
        auth_generation: i64,
        lifecycle: &Arc<AtomicU8>,
        user_agent_epoch: Option<i64>,
    ) -> bool {
        publish_user_agent_epoch_if_current_in(
            &self.0,
            key,
            connection_id,
            user_id,
            auth_generation,
            lifecycle,
            user_agent_epoch,
        )
    }

    pub fn sm_pending_route_removal_signal(
        &self,
        key: &str,
        old_connection_id: uuid::Uuid,
        user_id: uuid::Uuid,
        sm_session_id: uuid::Uuid,
        cancel_live_route: bool,
    ) -> Option<tokio::sync::watch::Receiver<bool>> {
        let session = self.0.get(key)?;
        let exact_sm = session
            .sm_session_id
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some_and(|current| current == sm_session_id);
        if session.connection_id != old_connection_id || session.user_id != user_id || !exact_sm {
            return None;
        }
        if cancel_live_route {
            session.terminate(crate::transport::TerminationReason::Replaced);
        }
        Some(session.route_incarnation.subscribe())
    }

    pub fn sm_presence_epoch(&self, key: &str) -> Option<SmPresenceEpoch> {
        self.0.get(key).map(|session| SmPresenceEpoch {
            gate: Arc::clone(&session.mix_presence_gate),
            fallback_suppressed: Arc::clone(&session.mix_presence_fallback_suppressed),
            caps_generation: Arc::clone(&session.caps_observation_generation),
        })
    }

    /// Inspect/insert inside one DashMap entry operation. The caller owns the
    /// returned gate and route-incarnation handles before any async wait.
    pub fn stage_sm_resumed_session(
        &self,
        key: String,
        candidate: OnlineSession,
        claimant_user: uuid::Uuid,
        claimed_sm_id: uuid::Uuid,
        expected_gate: &Arc<tokio::sync::Mutex<()>>,
    ) -> SmStagedRouteClaim {
        stage_sm_resumed_session_in(
            &self.0,
            key,
            candidate,
            claimant_user,
            claimed_sm_id,
            expected_gate,
        )
    }

    /// The command protocol receives only the delivered account identities,
    /// not mutable access to the session table.
    pub fn send_local_announcement(&self, stanza: &str) -> std::collections::BTreeSet<String> {
        let mut recipients = std::collections::BTreeSet::new();
        for entry in self.0.iter() {
            if entry.routable.load(Ordering::Acquire)
                && entry.available.load(Ordering::Acquire)
                && entry.priority.load(Ordering::Acquire) >= 0
                && entry.sender.try_send(stanza.to_owned()).is_ok()
            {
                if let Ok(bare) = northstar_xmpp_types::jid::canonical_bare_key(entry.key()) {
                    recipients.insert(bare);
                }
            }
        }
        recipients
    }

    pub fn local_online_bare_jids(&self) -> std::collections::BTreeSet<String> {
        self.0
            .iter()
            .filter(|entry| entry.routable.load(Ordering::Acquire))
            .filter_map(|entry| northstar_xmpp_types::jid::canonical_bare_key(entry.key()).ok())
            .collect()
    }

    pub fn local_activity_bare_jids(
        &self,
        idle_after: Duration,
    ) -> (
        std::collections::BTreeSet<String>,
        std::collections::BTreeSet<String>,
    ) {
        let mut online = std::collections::BTreeSet::new();
        let mut active = std::collections::BTreeSet::new();
        for entry in self.0.iter() {
            if !entry.routable.load(Ordering::Acquire) {
                continue;
            }
            let Ok(bare) = northstar_xmpp_types::jid::canonical_bare_key(entry.key()) else {
                continue;
            };
            online.insert(bare.clone());
            if entry
                .last_activity
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .elapsed()
                < idle_after
            {
                active.insert(bare);
            }
        }
        (online, active)
    }

    /// Initial key snapshot for an account presence probe. The protocol then
    /// rechecks each incarnation after its privacy/database awaits.
    pub fn local_presence_owner_keys(&self) -> Vec<String> {
        self.0.iter().map(|entry| entry.key().clone()).collect()
    }

    pub fn local_presence_owner_candidate(
        &self,
        key: &str,
        user_id: uuid::Uuid,
        auth_generation: i64,
    ) -> Option<OnlineSession> {
        self.0.get(key).and_then(|session| {
            (session.routable.load(Ordering::Acquire)
                && session.user_id == user_id
                && session.auth_generation == auth_generation
                && session.available.load(Ordering::Relaxed))
            .then(|| session.value().clone())
        })
    }

    pub fn local_presence_owner_if_current(
        &self,
        key: &str,
        expected: &OnlineSession,
        user_id: uuid::Uuid,
        auth_generation: i64,
    ) -> Option<OnlineSession> {
        self.0.get(key).and_then(|current| {
            (current.connection_id == expected.connection_id
                && Arc::ptr_eq(&current.route_incarnation, &expected.route_incarnation)
                && current.user_id == user_id
                && current.auth_generation == auth_generation
                && current.routable.load(Ordering::Acquire)
                && current.available.load(Ordering::Relaxed))
            .then(|| current.value().clone())
        })
    }

    pub fn send_presence_if_owner_current(
        &self,
        key: &str,
        expected: &OnlineSession,
        user_id: uuid::Uuid,
        auth_generation: i64,
        recipient: &crate::outbound::OutboundSender,
        presence: &str,
    ) -> bool {
        let Some(current) = self.0.get(key) else {
            return false;
        };
        if current.connection_id != expected.connection_id
            || !Arc::ptr_eq(&current.route_incarnation, &expected.route_incarnation)
            || current.user_id != user_id
            || current.auth_generation != auth_generation
            || !current.routable.load(Ordering::Acquire)
            || !current.available.load(Ordering::Relaxed)
        {
            return false;
        }
        recipient
            .try_send_presence(
                presence.to_owned(),
                crate::outbound::PresenceDelivery::ProbeReply,
            )
            .is_ok()
    }

    pub fn local_caps_epoch_is_current(
        &self,
        full_jid: &str,
        epoch: LocalCapsEpoch,
        expected_gate: Option<&Arc<tokio::sync::Mutex<()>>>,
    ) -> bool {
        self.0.get(full_jid).is_some_and(|session| {
            local_caps_route_epoch_matches(
                session.connection_id,
                session.caps_observation_generation.load(Ordering::Acquire),
                session.routable.load(Ordering::Acquire),
                session.disconnect.is_cancelled(),
                session.lifecycle.load(Ordering::Acquire),
                expected_gate.is_none_or(|gate| Arc::ptr_eq(&session.mix_presence_gate, gate)),
                epoch,
            )
        })
    }

    pub fn local_caps_observer_connection_is_current(
        &self,
        full_jid: &str,
        connection_id: uuid::Uuid,
        expected_gate: &Arc<tokio::sync::Mutex<()>>,
    ) -> bool {
        self.0.get(full_jid).is_some_and(|session| {
            session.connection_id == connection_id
                && Arc::ptr_eq(&session.mix_presence_gate, expected_gate)
                && session.routable.load(Ordering::Acquire)
                && !session.disconnect.is_cancelled()
                && session.lifecycle.load(Ordering::Acquire) == 0
        })
    }

    pub fn local_mix_presence_route_is_current(
        &self,
        full_jid: &str,
        expected_connection_id: uuid::Uuid,
        expected_gate: &Arc<tokio::sync::Mutex<()>>,
        require_available: bool,
    ) -> bool {
        self.0.get(full_jid).is_some_and(|session| {
            session.connection_id == expected_connection_id
                && Arc::ptr_eq(&session.mix_presence_gate, expected_gate)
                && session.routable.load(Ordering::Acquire)
                && (!require_available || session.available.load(Ordering::Acquire))
                && !session.disconnect.is_cancelled()
                && session.lifecycle.load(Ordering::Acquire) == 0
        })
    }

    /// Publish only the exact staged route incarnation that survived every
    /// authorization and lifecycle fence.  The DashMap write guard provides
    /// a local linearization point with account/session revocation helpers;
    /// the cancellation/lifecycle recheck after publication also closes a
    /// concurrent out-of-band transport cancellation window.
    pub fn activate_session_if_current(
        &self,
        full_jid: &str,
        connection_id: uuid::Uuid,
        user_id: uuid::Uuid,
        auth_generation: i64,
        lifecycle: &Arc<AtomicU8>,
        disconnect: &CancellationToken,
    ) -> bool {
        activate_session_if_current_in(
            &self.0,
            full_jid,
            connection_id,
            user_id,
            auth_generation,
            lifecycle,
            disconnect,
        )
    }
}

impl std::ops::Deref for LocalSessionTable {
    type Target = Arc<DashMap<String, OnlineSession>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod mix_presence_tests;
