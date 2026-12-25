//! Exact operations on the live MUC occupant table and on session MUC memberships. The composition root owns the
//! tables themselves.

use super::muc::{MucOccupant, MucOccupantEndpoint};
use super::session::OnlineSession;
use super::suspended_muc::muc_actor_identity_matches;
use dashmap::DashMap;
use northstar_room_application::muc_service::{LocalMucOccupantIdentity, SerializableMucOccupant};
use northstar_room_core::occupancy::{
    muc_departure_identity_matches, LocalMucJoinPublication, LocalMucNicknameMove,
};
use northstar_session_core::JoinedMucMembership;
use std::sync::Arc;

pub fn remove_local_muc_occupant_exact_from(
    occupants: &DashMap<String, MucOccupant>,
    identity: LocalMucOccupantIdentity<'_>,
) -> Option<MucOccupant> {
    if identity.connection_id.is_nil() || identity.cluster_epoch.is_nil() {
        return None;
    }
    let room_jid = northstar_xmpp_types::jid::canonicalize_bare(identity.room_jid).ok()?;
    let key = northstar_room_core::stanza::muc_occupant_key(&room_jid, identity.nick);
    occupants
        .remove_if(&key, |_, current| {
            current.room_jid == room_jid
                && muc_departure_identity_matches(
                    current,
                    identity.full_jid,
                    identity.connection_id,
                    identity.cluster_epoch,
                )
        })
        .map(|(_, occupant)| occupant)
}

pub fn with_local_muc_occupant_exact<R>(
    occupants: &DashMap<String, MucOccupant>,
    identity: LocalMucOccupantIdentity<'_>,
    update: impl FnOnce(&mut MucOccupant) -> R,
) -> Option<R> {
    if identity.connection_id.is_nil() || identity.cluster_epoch.is_nil() {
        return None;
    }
    let room_jid = northstar_xmpp_types::jid::canonicalize_bare(identity.room_jid).ok()?;
    let key = northstar_room_core::stanza::muc_occupant_key(&room_jid, identity.nick);
    let mut occupant = occupants.get_mut(&key)?;
    if occupant.room_jid != room_jid
        || !muc_departure_identity_matches(
            &occupant,
            identity.full_jid,
            identity.connection_id,
            identity.cluster_epoch,
        )
    {
        return None;
    }
    Some(update(&mut occupant))
}

/// The occupant that a room event names, also when it has another connection
/// than `identity` says: a resumed stream keeps its occupancy, and the event
/// may have been committed before the resume or while it was going on.
pub fn local_muc_occupancy_in(
    occupants: &DashMap<String, MucOccupant>,
    identity: LocalMucOccupantIdentity<'_>,
) -> Option<MucOccupant> {
    if identity.cluster_epoch.is_nil() {
        return None;
    }
    let room_jid = northstar_xmpp_types::jid::canonicalize_bare(identity.room_jid).ok()?;
    let key = northstar_room_core::stanza::muc_occupant_key(&room_jid, identity.nick);
    occupants
        .get(&key)
        .filter(|current| {
            current.room_jid == room_jid
                && current.full_jid == identity.full_jid
                && current.cluster_epoch == identity.cluster_epoch
        })
        .map(|current| current.clone())
}

pub fn set_local_muc_affiliation_exact_in(
    occupants: &DashMap<String, MucOccupant>,
    identity: LocalMucOccupantIdentity<'_>,
    affiliation: &str,
    moderated: bool,
    only_if_none: bool,
    expected_affiliation: Option<&str>,
) -> Option<MucOccupant> {
    with_local_muc_occupant_exact(occupants, identity, |current| {
        if expected_affiliation.is_some_and(|expected| current.affiliation != expected) {
            return None;
        }
        if !only_if_none || current.affiliation == "none" {
            current.affiliation = affiliation.to_owned();
            current.role = if matches!(current.affiliation.as_str(), "owner" | "admin") {
                "moderator"
            } else if moderated && current.affiliation == "none" {
                "visitor"
            } else {
                "participant"
            }
            .to_owned();
        }
        Some(current.clone())
    })
    .flatten()
}

pub fn set_local_muc_role_exact_in(
    occupants: &DashMap<String, MucOccupant>,
    identity: LocalMucOccupantIdentity<'_>,
    expected_role: &str,
    role: &str,
    non_anonymous: Option<bool>,
) -> Option<MucOccupant> {
    with_local_muc_occupant_exact(occupants, identity, |current| {
        if current.role != expected_role {
            return None;
        }
        current.role = role.to_owned();
        if let Some(non_anonymous) = non_anonymous {
            current.room_non_anonymous = non_anonymous;
        }
        Some(current.clone())
    })
    .flatten()
}

pub fn refresh_local_muc_policy_exact_in(
    occupants: &DashMap<String, MucOccupant>,
    identity: LocalMucOccupantIdentity<'_>,
    moderated: Option<bool>,
    non_anonymous: Option<bool>,
) -> Option<(MucOccupant, bool)> {
    with_local_muc_occupant_exact(occupants, identity, |current| {
        let before_role = current.role.clone();
        let before_non_anonymous = current.room_non_anonymous;
        if let Some(moderated) = moderated {
            current.role = if matches!(current.affiliation.as_str(), "owner" | "admin") {
                "moderator"
            } else if moderated && current.affiliation == "none" {
                "visitor"
            } else {
                "participant"
            }
            .to_owned();
        }
        if let Some(non_anonymous) = non_anonymous {
            current.room_non_anonymous = non_anonymous;
        }
        let changed =
            current.role != before_role || current.room_non_anonymous != before_non_anonymous;
        (current.clone(), changed)
    })
}

pub(crate) fn muc_presence_endpoint_matches(current: &MucOccupant, prepared: &MucOccupant) -> bool {
    match (&current.endpoint, &prepared.endpoint) {
        (MucOccupantEndpoint::Local(_), MucOccupantEndpoint::Local(_)) => true,
        (
            MucOccupantEndpoint::Federated {
                authenticated_domain: current_domain,
                connection_id: current_connection,
            },
            MucOccupantEndpoint::Federated {
                authenticated_domain: prepared_domain,
                connection_id: prepared_connection,
            },
        ) => current_domain == prepared_domain && current_connection == prepared_connection,
        (MucOccupantEndpoint::Suspended(current), MucOccupantEndpoint::Suspended(prepared)) => {
            Arc::ptr_eq(current, prepared)
        }
        _ => false,
    }
}

pub fn refresh_local_muc_presence_exact_in(
    occupants: &DashMap<String, MucOccupant>,
    prepared: &MucOccupant,
    apply_policy: bool,
) -> Option<MucOccupant> {
    with_local_muc_occupant_exact(occupants, prepared.into(), |current| {
        if !muc_presence_endpoint_matches(current, prepared) {
            return None;
        }
        current.payload.clone_from(&prepared.payload);
        if apply_policy {
            current.affiliation.clone_from(&prepared.affiliation);
            current.role.clone_from(&prepared.role);
            current.room_non_anonymous = prepared.room_non_anonymous;
        }
        Some(current.clone())
    })
    .flatten()
}

pub fn rebind_local_federated_muc_occupant_exact_in(
    occupants: &DashMap<String, MucOccupant>,
    old: &MucOccupant,
    new_connection_id: uuid::Uuid,
) -> Option<MucOccupant> {
    let MucOccupantEndpoint::Federated {
        authenticated_domain,
        ..
    } = &old.endpoint
    else {
        return None;
    };
    if new_connection_id.is_nil() || new_connection_id == old.connection_id {
        return None;
    }
    with_local_muc_occupant_exact(occupants, old.into(), |current| {
        if !muc_presence_endpoint_matches(current, old) {
            return None;
        }
        current.connection_id = new_connection_id;
        current.endpoint = MucOccupantEndpoint::Federated {
            authenticated_domain: authenticated_domain.clone(),
            connection_id: new_connection_id,
        };
        Some(current.clone())
    })
    .flatten()
}

pub fn publish_local_muc_join_if_vacant_in(
    occupants: &DashMap<String, MucOccupant>,
    joining: &MucOccupant,
) -> LocalMucJoinPublication {
    let Some(room_jid) = northstar_xmpp_types::jid::canonicalize_bare(&joining.room_jid).ok()
    else {
        return LocalMucJoinPublication::Occupied;
    };
    if joining.connection_id.is_nil() || joining.cluster_epoch.is_nil() {
        return LocalMucJoinPublication::Occupied;
    }
    let key = northstar_room_core::stanza::muc_occupant_key(&room_jid, &joining.nick);
    match occupants.entry(key) {
        dashmap::mapref::entry::Entry::Vacant(entry) => {
            entry.insert(joining.clone());
            LocalMucJoinPublication::Published
        }
        dashmap::mapref::entry::Entry::Occupied(entry)
            if entry.get().room_jid == room_jid
                && entry.get().nick == joining.nick
                && muc_departure_identity_matches(
                    entry.get(),
                    &joining.full_jid,
                    joining.connection_id,
                    joining.cluster_epoch,
                ) =>
        {
            LocalMucJoinPublication::AlreadyPublished
        }
        dashmap::mapref::entry::Entry::Occupied(_) => LocalMucJoinPublication::Occupied,
    }
}

pub fn move_local_muc_nickname_exact_in(
    occupants: &DashMap<String, MucOccupant>,
    old: LocalMucOccupantIdentity<'_>,
    renamed: &MucOccupant,
    cluster_committed: bool,
) -> LocalMucNicknameMove {
    let Some(room_jid) = northstar_xmpp_types::jid::canonicalize_bare(old.room_jid).ok() else {
        return LocalMucNicknameMove::OldMissing;
    };
    if old.nick == renamed.nick
        || renamed.room_jid != room_jid
        || renamed.full_jid != old.full_jid
        || renamed.connection_id != old.connection_id
        || renamed.cluster_epoch != old.cluster_epoch
        || old.connection_id.is_nil()
        || old.cluster_epoch.is_nil()
    {
        return LocalMucNicknameMove::OldMissing;
    }
    let old_key = northstar_room_core::stanza::muc_occupant_key(&room_jid, old.nick);
    let removed_old = remove_local_muc_occupant_exact_from(occupants, old);
    if removed_old.is_none() {
        return if cluster_committed {
            LocalMucNicknameMove::DeferredToReconciliation
        } else {
            LocalMucNicknameMove::OldMissing
        };
    }
    let new_key = northstar_room_core::stanza::muc_occupant_key(&room_jid, &renamed.nick);
    let destination = match occupants.entry(new_key) {
        dashmap::mapref::entry::Entry::Vacant(entry) => {
            entry.insert(renamed.clone());
            LocalMucNicknameMove::Published
        }
        dashmap::mapref::entry::Entry::Occupied(entry)
            if entry.get().room_jid == room_jid
                && muc_departure_identity_matches(
                    entry.get(),
                    &renamed.full_jid,
                    renamed.connection_id,
                    renamed.cluster_epoch,
                ) =>
        {
            LocalMucNicknameMove::AlreadyPublished
        }
        dashmap::mapref::entry::Entry::Occupied(_) => {
            LocalMucNicknameMove::DeferredToReconciliation
        }
    };
    if destination != LocalMucNicknameMove::DeferredToReconciliation || cluster_committed {
        return destination;
    }
    let old_occupant = removed_old.expect("old occupancy was removed above");
    match occupants.entry(old_key) {
        dashmap::mapref::entry::Entry::Vacant(entry) => {
            entry.insert(old_occupant);
            LocalMucNicknameMove::CollisionRestored
        }
        dashmap::mapref::entry::Entry::Occupied(_) => LocalMucNicknameMove::CollisionRestoreFailed,
    }
}

pub fn remove_live_muc_membership_in(
    sessions: &DashMap<String, OnlineSession>,
    occupant: &SerializableMucOccupant,
) -> bool {
    let Ok(full_jid) = northstar_xmpp_types::jid::canonical_session_key(&occupant.full_jid) else {
        return false;
    };
    let Some(session) = sessions.get(&full_jid) else {
        return false;
    };
    if occupant.connection_id.is_nil() || session.connection_id != occupant.connection_id {
        return false;
    }
    session
        .muc_memberships
        .remove_if(&occupant.room_jid, |_, membership| {
            membership.nick == occupant.nick
                && membership.cluster_epoch == occupant.cluster_epoch
                && !membership.cluster_epoch.is_nil()
        })
        .is_some()
}

pub fn local_cluster_muc_projection_snapshot_in(
    occupants: &DashMap<String, MucOccupant>,
) -> Vec<MucOccupant> {
    occupants
        .iter()
        .map(|entry| entry.value().clone())
        .collect()
}

/// Every live occupant of one room, with its table key.
pub fn muc_occupants_for_room_in(
    occupants: &DashMap<String, MucOccupant>,
    room_jid: &str,
) -> Vec<(String, MucOccupant)> {
    let Ok(room_jid) = northstar_xmpp_types::jid::canonicalize_bare(room_jid) else {
        return Vec::new();
    };
    occupants
        .iter()
        .filter(|entry| entry.value().room_jid == room_jid)
        .map(|entry| (entry.key().clone(), entry.value().clone()))
        .collect()
}

/// Resolve a room membership only when it is still owned by the exact
/// live transport and occupancy incarnation.  A room/nickname pair is
/// deliberately insufficient because both values can be reused after a
/// kick, disconnect, or resume race.
pub fn validated_local_muc_occupant_in(
    sessions: &DashMap<String, OnlineSession>,
    occupants: &DashMap<String, MucOccupant>,
    full_jid: &str,
    connection_id: uuid::Uuid,
    room_jid: &str,
    membership: &JoinedMucMembership,
) -> Option<MucOccupant> {
    if connection_id.is_nil() || membership.cluster_epoch.is_nil() {
        return None;
    }
    let full_jid = northstar_xmpp_types::jid::canonical_session_key(full_jid).ok()?;
    let room_jid = northstar_xmpp_types::jid::canonicalize_bare(room_jid).ok()?;
    let session = sessions.get(&full_jid)?;
    if session.connection_id != connection_id
        || !session
            .muc_memberships
            .get(&room_jid)
            .is_some_and(|current| current.value() == membership)
    {
        return None;
    }
    drop(session);
    let key = northstar_room_core::stanza::muc_occupant_key(&room_jid, &membership.nick);
    occupants
        .get(&key)
        .filter(|occupant| {
            muc_actor_identity_matches(occupant, &full_jid, connection_id, &room_jid, membership)
        })
        .map(|occupant| occupant.value().clone())
}

/// Identify the federated occupants of one server, or only those bound to
/// one of its connections. The caller later removes each exact incarnation, so
/// a rebind that happens after this snapshot cannot be removed by cleanup.
pub fn federated_muc_occupants_of_in(
    occupants: &DashMap<String, MucOccupant>,
    authenticated_domain: &str,
    connection_id: Option<uuid::Uuid>,
) -> Vec<MucOccupant> {
    let Ok(expected_domain) = northstar_xmpp_types::jid::prepare_domainpart(authenticated_domain)
    else {
        return Vec::new();
    };
    occupants
        .iter()
        .filter_map(|entry| {
            let MucOccupantEndpoint::Federated {
                authenticated_domain,
                connection_id: bound_connection,
            } = &entry.value().endpoint
            else {
                return None;
            };
            (northstar_xmpp_types::jid::prepare_domainpart(authenticated_domain)
                .is_ok_and(|domain| domain == expected_domain)
                && connection_id.is_none_or(|expected| *bound_connection == expected))
            .then(|| entry.value().clone())
        })
        .collect()
}

/// The live MUC occupant table, keyed by room and nickname. The composition root holds one; workers that need only
/// the raw occupants take a clone of the shared map, which the table dereferences to.
#[derive(Clone, Default)]
pub struct LocalMucOccupantTable(Arc<DashMap<String, MucOccupant>>);

impl LocalMucOccupantTable {
    pub fn local_muc_occupancy(
        &self,
        identity: LocalMucOccupantIdentity<'_>,
    ) -> Option<MucOccupant> {
        local_muc_occupancy_in(&self.0, identity)
    }

    pub fn local_muc_occupant_exact(
        &self,
        identity: LocalMucOccupantIdentity<'_>,
    ) -> Option<MucOccupant> {
        with_local_muc_occupant_exact(&self.0, identity, |current| current.clone())
    }

    /// Refresh presence fields only while this exact transport still owns the
    /// nickname. Keep the current endpoint so an SM suspension cannot be undone.
    pub fn refresh_local_muc_presence_exact(
        &self,
        prepared: &MucOccupant,
        apply_policy: bool,
    ) -> Option<MucOccupant> {
        refresh_local_muc_presence_exact_in(&self.0, prepared, apply_policy)
    }

    /// Update only the exact old federated actor after PostgreSQL commits a
    /// connection rebind. A late old-stream disconnect cannot remove it.
    pub fn rebind_local_federated_muc_occupant_exact(
        &self,
        old: &MucOccupant,
        new_connection_id: uuid::Uuid,
    ) -> Option<MucOccupant> {
        rebind_local_federated_muc_occupant_exact_in(&self.0, old, new_connection_id)
    }

    /// Move a nickname after the caller's room gate or PG transition. A local
    /// collision restores the exact removed old value; a committed cluster
    /// collision leaves the other incarnation untouched for reconciliation.
    pub fn move_local_muc_nickname_exact(
        &self,
        old: LocalMucOccupantIdentity<'_>,
        renamed: &MucOccupant,
        cluster_committed: bool,
    ) -> LocalMucNicknameMove {
        move_local_muc_nickname_exact_in(&self.0, old, renamed, cluster_committed)
    }

    /// Publish a join under one map shard lock without replacing a later
    /// transport that acquired the same nickname.
    pub fn publish_local_muc_join_if_vacant(
        &self,
        joining: &MucOccupant,
    ) -> LocalMucJoinPublication {
        publish_local_muc_join_if_vacant_in(&self.0, joining)
    }

    /// Compare and remove under one map shard lock. Callers retain the removed
    /// value for any post-removal delivery; no map guard crosses an await.
    pub fn remove_local_muc_occupant_exact(
        &self,
        identity: LocalMucOccupantIdentity<'_>,
    ) -> Option<MucOccupant> {
        remove_local_muc_occupant_exact_from(&self.0, identity)
    }

    /// Apply a registration or admin affiliation change to the same live
    /// occupancy that was authorized. The returned snapshot holds no map lock.
    pub fn set_local_muc_affiliation_exact(
        &self,
        identity: LocalMucOccupantIdentity<'_>,
        affiliation: &str,
        moderated: bool,
        only_if_none: bool,
        expected_affiliation: Option<&str>,
    ) -> Option<MucOccupant> {
        set_local_muc_affiliation_exact_in(
            &self.0,
            identity,
            affiliation,
            moderated,
            only_if_none,
            expected_affiliation,
        )
    }

    /// Change only the role and optional room visibility of an exact occupant.
    pub fn set_local_muc_role_exact(
        &self,
        identity: LocalMucOccupantIdentity<'_>,
        expected_role: &str,
        role: &str,
        non_anonymous: Option<bool>,
    ) -> Option<MucOccupant> {
        set_local_muc_role_exact_in(&self.0, identity, expected_role, role, non_anonymous)
    }

    pub fn muc_occupants_for(&self, room_jid: &str) -> Vec<(String, MucOccupant)> {
        muc_occupants_for_room_in(&self.0, room_jid)
    }

    /// See [`validated_local_muc_occupant_in`].
    pub fn validated_local_muc_occupant(
        &self,
        sessions: &DashMap<String, OnlineSession>,
        full_jid: &str,
        connection_id: uuid::Uuid,
        room_jid: &str,
        membership: &JoinedMucMembership,
    ) -> Option<MucOccupant> {
        validated_local_muc_occupant_in(
            sessions,
            &self.0,
            full_jid,
            connection_id,
            room_jid,
            membership,
        )
    }

    /// See [`federated_muc_occupants_of_in`].
    pub fn federated_muc_occupants_of(
        &self,
        authenticated_domain: &str,
        connection_id: Option<uuid::Uuid>,
    ) -> Vec<MucOccupant> {
        federated_muc_occupants_of_in(&self.0, authenticated_domain, connection_id)
    }
}

impl std::ops::Deref for LocalMucOccupantTable {
    type Target = Arc<DashMap<String, MucOccupant>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(test)]
fn apply_cluster_muc_policy_projection_exact_in(
    occupants: &DashMap<String, MucOccupant>,
    snapshot: &SerializableMucOccupant,
) -> bool {
    apply_cluster_muc_projection_exact_in(occupants, snapshot, true)
}

#[cfg(test)]
fn apply_cluster_muc_role_projection_exact_in(
    occupants: &DashMap<String, MucOccupant>,
    snapshot: &SerializableMucOccupant,
) -> bool {
    apply_cluster_muc_projection_exact_in(occupants, snapshot, false)
}

#[cfg(test)]
fn apply_cluster_muc_projection_exact_in(
    occupants: &DashMap<String, MucOccupant>,
    snapshot: &SerializableMucOccupant,
    update_anonymity: bool,
) -> bool {
    with_local_muc_occupant_exact(
        occupants,
        LocalMucOccupantIdentity::from(snapshot),
        |current| {
            current.affiliation.clone_from(&snapshot.affiliation);
            current.role.clone_from(&snapshot.role);
            if update_anonymity {
                current.room_non_anonymous = snapshot.room_non_anonymous;
            }
        },
    )
    .is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn occupant(connection_id: Uuid, cluster_epoch: Uuid) -> MucOccupant {
        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        MucOccupant {
            full_jid: "alice@example.test/Phone".to_owned(),
            room_jid: "room@conference.example.test".to_owned(),
            nick: "Alice".to_owned(),
            endpoint: MucOccupantEndpoint::Local(crate::outbound::OutboundSender::new(sender)),
            affiliation: "member".to_owned(),
            role: "participant".to_owned(),
            room_non_anonymous: false,
            occupant_id: "opaque".to_owned(),
            cluster_epoch,
            connection_id,
            sm_session_id: None,
            payload: String::new(),
        }
    }

    #[test]
    fn an_event_finds_the_occupancy_on_its_next_connection_but_no_other_occupancy() {
        let occupants = DashMap::new();
        let named = occupant(Uuid::new_v4(), Uuid::new_v4());
        let key = northstar_room_core::stanza::muc_occupant_key(&named.room_jid, &named.nick);
        let find = |occupants: &DashMap<_, _>| {
            local_muc_occupancy_in(occupants, (&named).into()).map(|found| found.connection_id)
        };
        assert_eq!(find(&occupants), None);
        let resumed = occupant(Uuid::new_v4(), named.cluster_epoch);
        occupants.insert(key.clone(), resumed.clone());
        assert_eq!(find(&occupants), Some(resumed.connection_id));

        let joined_again = occupant(named.connection_id, Uuid::new_v4());
        let mut stranger = resumed;
        stranger.full_jid = "mallory@example.test/Phone".to_owned();
        for other in [joined_again, stranger] {
            occupants.insert(key.clone(), other);
            assert_eq!(find(&occupants), None);
        }
    }

    #[test]
    fn policy_projection_requires_exact_authority_and_cannot_overwrite_rejoined_occupant() {
        let occupants = DashMap::new();
        let first = occupant(Uuid::new_v4(), Uuid::new_v4());
        let key = northstar_room_core::stanza::muc_occupant_key(&first.room_jid, &first.nick);
        occupants.insert(key.clone(), first.clone());

        let mut snapshot = SerializableMucOccupant::from(&first);
        snapshot.affiliation = "admin".to_owned();
        snapshot.role = "moderator".to_owned();
        snapshot.room_non_anonymous = true;

        let mut stale = snapshot.clone();
        stale.connection_id = Uuid::new_v4();
        assert!(!apply_cluster_muc_policy_projection_exact_in(
            &occupants, &stale
        ));
        stale = snapshot.clone();
        stale.cluster_epoch = Uuid::new_v4();
        assert!(!apply_cluster_muc_policy_projection_exact_in(
            &occupants, &stale
        ));
        stale = snapshot.clone();
        stale.full_jid = "mallory@example.test/Phone".to_owned();
        assert!(!apply_cluster_muc_policy_projection_exact_in(
            &occupants, &stale
        ));
        stale = snapshot.clone();
        stale.room_jid = "other@conference.example.test".to_owned();
        assert!(!apply_cluster_muc_policy_projection_exact_in(
            &occupants, &stale
        ));
        stale = snapshot.clone();
        stale.nick = "Mallory".to_owned();
        assert!(!apply_cluster_muc_policy_projection_exact_in(
            &occupants, &stale
        ));
        stale = snapshot.clone();
        stale.cluster_epoch = Uuid::nil();
        assert!(!apply_cluster_muc_policy_projection_exact_in(
            &occupants, &stale
        ));
        assert_eq!(occupants.get(&key).unwrap().role, "participant");

        assert!(apply_cluster_muc_policy_projection_exact_in(
            &occupants, &snapshot
        ));
        let updated = occupants.get(&key).unwrap();
        assert_eq!(updated.affiliation, "admin");
        assert_eq!(updated.role, "moderator");
        assert!(updated.room_non_anonymous);
        drop(updated);

        let replacement = occupant(Uuid::new_v4(), Uuid::new_v4());
        occupants.insert(key.clone(), replacement.clone());
        assert!(!apply_cluster_muc_policy_projection_exact_in(
            &occupants, &snapshot
        ));
        let current = occupants.get(&key).unwrap();
        assert_eq!(current.connection_id, replacement.connection_id);
        assert_eq!(current.cluster_epoch, replacement.cluster_epoch);
        assert_eq!(current.role, "participant");
    }

    #[test]
    fn role_projection_preserves_anonymity_and_rejects_late_old_connection() {
        let occupants = DashMap::new();
        let first = occupant(Uuid::new_v4(), Uuid::new_v4());
        let key = northstar_room_core::stanza::muc_occupant_key(&first.room_jid, &first.nick);
        occupants.insert(key.clone(), first.clone());
        let captured = local_cluster_muc_projection_snapshot_in(&occupants);
        assert_eq!(captured.len(), 1);

        let mut role_event = SerializableMucOccupant::from(&first);
        role_event.role = "visitor".to_owned();
        role_event.affiliation = "none".to_owned();
        role_event.room_non_anonymous = true;
        assert!(apply_cluster_muc_role_projection_exact_in(
            &occupants,
            &role_event
        ));
        let current = occupants.get(&key).unwrap();
        assert_eq!(current.role, "visitor");
        assert_eq!(current.affiliation, "none");
        assert!(!current.room_non_anonymous);
        drop(current);

        let replacement = occupant(Uuid::new_v4(), first.cluster_epoch);
        occupants.insert(key.clone(), replacement.clone());
        assert!(!apply_cluster_muc_role_projection_exact_in(
            &occupants,
            &role_event
        ));
        assert_eq!(occupants.get(&key).unwrap().role, "participant");
        assert_eq!(captured[0].connection_id, first.connection_id);
    }

    #[test]
    fn federated_disconnect_snapshot_selects_exact_endpoint_and_cannot_remove_rebind() {
        let occupants = DashMap::new();
        let closing_connection = Uuid::new_v4();
        let mut first = occupant(closing_connection, Uuid::new_v4());
        first.endpoint = MucOccupantEndpoint::Federated {
            authenticated_domain: "Remote.Example".to_owned(),
            connection_id: closing_connection,
        };
        let key = northstar_room_core::stanza::muc_occupant_key(&first.room_jid, &first.nick);
        occupants.insert(key.clone(), first.clone());

        let mut other_connection = occupant(Uuid::new_v4(), Uuid::new_v4());
        other_connection.nick = "Bob".to_owned();
        other_connection.endpoint = MucOccupantEndpoint::Federated {
            authenticated_domain: "remote.example".to_owned(),
            connection_id: other_connection.connection_id,
        };
        occupants.insert(
            northstar_room_core::stanza::muc_occupant_key(
                &other_connection.room_jid,
                &other_connection.nick,
            ),
            other_connection,
        );

        let departed =
            federated_muc_occupants_of_in(&occupants, "remote.example", Some(closing_connection));
        assert_eq!(departed.len(), 1);
        assert_eq!(departed[0].connection_id, closing_connection);
        assert!(federated_muc_occupants_of_in(
            &occupants,
            "other.example",
            Some(closing_connection),
        )
        .is_empty());

        assert_eq!(
            federated_muc_occupants_of_in(&occupants, "remote.example", None).len(),
            2
        );

        let mut rebound = occupant(Uuid::new_v4(), Uuid::new_v4());
        rebound.endpoint = MucOccupantEndpoint::Federated {
            authenticated_domain: "remote.example".to_owned(),
            connection_id: rebound.connection_id,
        };
        occupants.insert(key.clone(), rebound.clone());
        assert!(remove_local_muc_occupant_exact_from(&occupants, (&departed[0]).into(),).is_none());
        assert_eq!(
            occupants.get(&key).unwrap().connection_id,
            rebound.connection_id
        );
    }
}
