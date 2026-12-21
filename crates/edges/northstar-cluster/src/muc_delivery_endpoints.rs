//! Process-local endpoints and projections for committed MUC outbox events.

use dashmap::DashMap;
use northstar_room_application::muc_service::{LocalMucOccupantIdentity, SerializableMucOccupant};
use northstar_room_core::{
    occupancy::MucOccupantRoute, ClusterMucAudienceSnapshot, ClusterMucOutboxDelivery,
};
use northstar_stream::local_routes::muc::{MucOccupant, MucOccupantEndpoint, SuspendedMucEndpoint};
use northstar_stream::local_routes::muc_table::{
    remove_local_muc_occupant_exact_from, with_local_muc_occupant_exact,
};
use northstar_stream::local_routes::session::OnlineSession;
use std::sync::Arc;

pub struct ClusterMucDeliveryEndpoints {
    pub sessions: Arc<DashMap<String, OnlineSession>>,
    pub occupants: Arc<DashMap<String, MucOccupant>>,
    /// Per-route groupchat cursors shared with the local fan-out (0250).
    pub groupchat: Arc<northstar_room_core::occupancy::MucGroupchatCursors>,
    /// Outbox deliveries already handed to a connection and their pending
    /// acknowledgements, shared with the outbox worker (0252).
    pub private_outbox: Arc<crate::muc_private_outbox::PrivateOutboxState>,
}

impl ClusterMucDeliveryEndpoints {
    pub fn room_occupants(&self, room_jid: &str) -> Vec<MucOccupant> {
        let Ok(room_jid) = northstar_xmpp_types::jid::canonicalize_bare(room_jid) else {
            return Vec::new();
        };
        self.occupants
            .iter()
            .filter(|entry| entry.value().room_jid == room_jid)
            .map(|entry| entry.value().clone())
            .collect()
    }

    pub fn cached_recipient(&self, room_jid: &str, nick: &str) -> Option<MucOccupant> {
        let room_jid = northstar_xmpp_types::jid::canonicalize_bare(room_jid).ok()?;
        let key = northstar_room_core::stanza::muc_occupant_key(&room_jid, nick);
        self.occupants
            .get(&key)
            .filter(|occupant| occupant.room_jid == room_jid)
            .map(|occupant| occupant.value().clone())
    }

    /// A terminal event may outlive the live occupancy. Reconstruct only its
    /// endpoint from the immutable audience; this never restores membership.
    pub fn recipient_from_snapshot(
        &self,
        snapshot: &ClusterMucAudienceSnapshot,
        room_jid: &str,
        room_non_anonymous: bool,
        occupant_id: String,
    ) -> Option<MucOccupant> {
        let endpoint = match snapshot.identity_kind.as_str() {
            "local" => {
                if let Some(session) = self.sessions.get(&snapshot.full_jid) {
                    if session.connection_id == snapshot.connection_uuid
                        && snapshot.local_user_id == Some(session.user_id)
                    {
                        MucOccupantEndpoint::Local(session.sender.clone())
                    } else {
                        drop(session);
                        let sm_session_id = snapshot.sm_session_id?;
                        MucOccupantEndpoint::Suspended(Arc::new(SuspendedMucEndpoint::new_durable(
                            sm_session_id,
                        )))
                    }
                } else {
                    let sm_session_id = snapshot.sm_session_id?;
                    MucOccupantEndpoint::Suspended(Arc::new(SuspendedMucEndpoint::new_durable(
                        sm_session_id,
                    )))
                }
            }
            "federated" => MucOccupantEndpoint::Federated {
                authenticated_domain: snapshot.authenticated_domain.clone()?,
                connection_id: snapshot.connection_uuid,
            },
            _ => return None,
        };
        Some(MucOccupant {
            full_jid: snapshot.full_jid.clone(),
            room_jid: room_jid.to_owned(),
            nick: snapshot.nick.clone(),
            endpoint,
            affiliation: snapshot.affiliation.clone(),
            role: snapshot.role.clone(),
            room_non_anonymous,
            occupant_id,
            cluster_epoch: snapshot.occupant_incarnation,
            connection_id: snapshot.connection_uuid,
            sm_session_id: snapshot.sm_session_id,
            // Delivery-only snapshots never resurrect advertised presence.
            payload: String::new(),
        })
    }

    pub(super) fn exact_cached_recipient(
        &self,
        room_jid: &str,
        delivery: &ClusterMucOutboxDelivery,
    ) -> Option<MucOccupant> {
        let route = MucOccupantRoute {
            nick: delivery.recipient_nick.clone()?,
            full_jid: delivery.recipient_full_jid.clone()?,
            connection_id: delivery.recipient_connection_uuid?,
            cluster_epoch: delivery.recipient_occupant_incarnation?,
        };
        if !route.is_exact() {
            return None;
        }
        let recipient = self.cached_recipient(room_jid, &route.nick)?;
        (recipient.nick == route.nick
            && recipient.full_jid == route.full_jid
            && recipient.connection_id == route.connection_id
            && recipient.cluster_epoch == route.cluster_epoch)
            .then_some(recipient)
    }

    pub fn apply_role_projection_exact(&self, snapshot: &SerializableMucOccupant) -> bool {
        self.apply_projection_exact(snapshot, false)
    }

    pub fn apply_policy_projection_exact(&self, snapshot: &SerializableMucOccupant) -> bool {
        self.apply_projection_exact(snapshot, true)
    }

    fn apply_projection_exact(
        &self,
        snapshot: &SerializableMucOccupant,
        update_anonymity: bool,
    ) -> bool {
        with_local_muc_occupant_exact(
            &self.occupants,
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

    /// The protocol membership and cached occupant share the same exact
    /// incarnation fence; a later nickname or transport owner is untouched.
    pub fn revoke_exact_recipient(&self, occupant: &SerializableMucOccupant) {
        self.revoke_exact_recipient_returning_local(occupant);
    }

    /// Listener eviction needs the removed endpoint for its self-presence.
    /// Keep live-membership removal ahead of the local occupancy removal.
    pub fn revoke_exact_recipient_returning_local(
        &self,
        occupant: &SerializableMucOccupant,
    ) -> Option<MucOccupant> {
        self.remove_live_membership_exact(occupant);
        self.remove_local_exact(LocalMucOccupantIdentity::from(occupant))
    }

    pub fn remove_local_exact(
        &self,
        identity: LocalMucOccupantIdentity<'_>,
    ) -> Option<MucOccupant> {
        remove_local_muc_occupant_exact_from(&self.occupants, identity)
    }

    pub fn remove_live_membership_exact(&self, occupant: &SerializableMucOccupant) -> bool {
        let Ok(full_jid) = northstar_xmpp_types::jid::canonical_session_key(&occupant.full_jid)
        else {
            return false;
        };
        let Some(session) = self.sessions.get(&full_jid) else {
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
}
