//! Expire locked and abandoned rooms after the database commits their tombstones
//! and outbox.

use dashmap::DashMap;
use northstar_federation_core::FederationRoute;
use northstar_room_application::cluster_muc_receipt_claim::ClusterMucReceiptClaimRepository;
use northstar_room_application::locked_muc_expiry::{
    LockedMucExpiryRepository, LockedMucExpiryService,
};
use northstar_room_application::muc_delivery::MucDeliveryRepository;
use northstar_room_application::muc_service::{CommittedRoomRetirement, SerializableMucOccupant};
use northstar_room_core::ClusterMucOutboxDelivery;
use northstar_runtime::workers::WorkerHeartbeat;
use northstar_stream::local_routes::muc::MucOccupant;
use northstar_stream::local_routes::muc_table::{
    remove_live_muc_membership_in, remove_local_muc_occupant_exact_from,
};
use northstar_stream::local_routes::session::OnlineSession;
use northstar_stream::muc_delivery::MucDeliveryContext;
use std::{
    sync::{Arc, Weak},
    time::Duration,
};

mod retirement;

/// A temporary room ends when nobody has been in it for this long.
const ABANDONED_ROOM_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const ABANDONED_ROOM_INTERVAL: Duration = Duration::from_secs(60 * 60);

pub(crate) use retirement::{remove_retired_muc_memberships, take_retired_occupants};

pub struct LockedMucExpiryContext<E, R, C, F> {
    pub service: LockedMucExpiryService<E>,
    pub local: LockedMucExpiryLocal,
    pub delivery: MucDeliveryContext<R, C, F>,
    pub domain: String,
    pub cluster_enabled: bool,
}

pub struct LockedMucExpiryLocal {
    pub sessions: Arc<DashMap<String, OnlineSession>>,
    pub occupants: Arc<DashMap<String, MucOccupant>>,
}

impl<E, R, C, F> LockedMucExpiryContext<E, R, C, F>
where
    E: LockedMucExpiryRepository,
    R: MucDeliveryRepository,
    C: ClusterMucReceiptClaimRepository<Delivery = ClusterMucOutboxDelivery>,
    F: FederationRoute,
{
    /// The service returns exact effects only after the tombstone and terminal
    /// outbox transaction commits. Never clean local routes on a DB error.
    async fn settle(
        &self,
        expired: anyhow::Result<Vec<CommittedRoomRetirement>>,
        heartbeat: &WorkerHeartbeat,
    ) {
        let expired = match expired {
            Ok(expired) => expired,
            Err(error) => {
                heartbeat.error(&error);
                tracing::error!(?error, "could not expire locked or abandoned MUC rooms");
                return;
            }
        };
        heartbeat.ok();
        for retirement in expired {
            let room_jid = format!("{}@conference.{}", retirement.localpart, self.domain);
            for occupant in self.local.take_retirement(&retirement, &room_jid) {
                let serializable = SerializableMucOccupant::from(&occupant);
                if !self.cluster_enabled {
                    let unavailable = northstar_room_core::stanza::muc_destroy_presence(
                        &serializable,
                        None,
                        None,
                    );
                    let _ = self
                        .delivery
                        .deliver_to_muc_occupant(&occupant, unavailable)
                        .await;
                }
            }
            // Cluster nodes catch the committed outbox up from PostgreSQL.
            // A Redis destroy command would create a second execution authority.
        }
    }
}

impl LockedMucExpiryLocal {
    fn take_retirement(
        &self,
        retirement: &CommittedRoomRetirement,
        room_jid: &str,
    ) -> Vec<MucOccupant> {
        take_retired_occupants(retirement, room_jid, |identity| {
            let occupant = remove_local_muc_occupant_exact_from(&self.occupants, identity)?;
            remove_live_muc_membership_in(
                &self.sessions,
                &SerializableMucOccupant::from(&occupant),
            );
            Some(occupant)
        })
    }

    #[cfg(test)]
    fn occupants_for(&self, room_jid: &str) -> Vec<MucOccupant> {
        let Ok(room_jid) = northstar_xmpp_types::jid::canonicalize_bare(room_jid) else {
            return Vec::new();
        };
        self.occupants
            .iter()
            .filter(|entry| entry.value().room_jid == room_jid)
            .map(|entry| entry.value().clone())
            .collect()
    }

    #[cfg(test)]
    fn remove_exact(&self, occupant: &MucOccupant, serializable: &SerializableMucOccupant) {
        remove_live_muc_membership_in(&self.sessions, serializable);
        remove_local_muc_occupant_exact_from(&self.occupants, occupant.into());
    }
}

pub async fn run_locked_muc_expiry<E, R, C, F>(
    weak: Weak<LockedMucExpiryContext<E, R, C, F>>,
    heartbeat: WorkerHeartbeat,
) -> anyhow::Result<()>
where
    E: LockedMucExpiryRepository,
    R: MucDeliveryRepository,
    C: ClusterMucReceiptClaimRepository<Delivery = ClusterMucOutboxDelivery>,
    F: FederationRoute,
{
    let mut interval = tokio::time::interval(Duration::from_secs(5));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Clients get an hour to come back to their rooms after a long outage.
    let start = tokio::time::Instant::now() + ABANDONED_ROOM_INTERVAL;
    let mut abandoned = tokio::time::interval_at(start, ABANDONED_ROOM_INTERVAL);
    abandoned.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let locked = tokio::select! {
            _ = interval.tick() => true,
            _ = abandoned.tick() => false,
        };
        let Some(context) = weak.upgrade() else {
            return Ok(());
        };
        let service = &context.service;
        let expired = if locked {
            service.expire_locked_rooms(100).await
        } else {
            service
                .expire_abandoned_rooms(ABANDONED_ROOM_AGE, 100)
                .await
        };
        context.settle(expired, &heartbeat).await;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use northstar_stream::local_routes::muc::MucOccupantEndpoint;
    use northstar_stream::outbound::OutboundSender;

    pub(crate) fn occupant(
        full_jid: &str,
        connection_id: uuid::Uuid,
        epoch: uuid::Uuid,
    ) -> MucOccupant {
        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        MucOccupant {
            full_jid: full_jid.to_owned(),
            room_jid: "room@conference.example.test".to_owned(),
            nick: "Alice".to_owned(),
            endpoint: MucOccupantEndpoint::Local(OutboundSender::new(sender)),
            affiliation: "member".to_owned(),
            role: "participant".to_owned(),
            room_non_anonymous: true,
            occupant_id: "opaque".to_owned(),
            cluster_epoch: epoch,
            connection_id,
            sm_session_id: None,
            payload: String::new(),
        }
    }

    #[test]
    fn stale_expiry_snapshot_keeps_reused_nickname() {
        let occupants = Arc::new(DashMap::new());
        let local = LockedMucExpiryLocal {
            sessions: Arc::new(DashMap::new()),
            occupants: Arc::clone(&occupants),
        };
        let old = occupant(
            "alice@example.test/Phone",
            uuid::Uuid::new_v4(),
            uuid::Uuid::new_v4(),
        );
        let key = northstar_room_core::stanza::muc_occupant_key(&old.room_jid, &old.nick);
        occupants.insert(key.clone(), old.clone());
        let snapshot = local.occupants_for(&old.room_jid);
        assert_eq!(snapshot.len(), 1);

        let replacement = occupant(
            "alice@example.test/Tablet",
            old.connection_id,
            old.cluster_epoch,
        );
        occupants.insert(key.clone(), replacement.clone());
        let serializable = SerializableMucOccupant::from(&snapshot[0]);
        local.remove_exact(&snapshot[0], &serializable);
        assert_eq!(occupants.get(&key).unwrap().full_jid, replacement.full_jid);
    }
}

#[cfg(test)]
mod committed_retirement_tests;
