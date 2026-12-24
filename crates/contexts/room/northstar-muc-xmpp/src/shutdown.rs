//! XEP-0045 system-shutdown notices to this node's live MUC endpoints.

use northstar_federation_core::{FederationAdmission, FederationOutboxAdmission, FederationRoute};
use northstar_room_application::cluster_muc_receipt_claim::ClusterMucReceiptClaimRepository;
use northstar_room_application::muc_delivery::MucDeliveryRepository;
use northstar_room_application::muc_service::SerializableMucOccupant;
use northstar_room_core::ClusterMucOutboxDelivery;
use northstar_stream::local_routes::muc::MucOccupantEndpoint;
use northstar_stream::muc_delivery::MucDeliveryContext;

/// Fixed concurrency keeps one slow transport from blocking other shutdown
/// notices without spawning tasks or increasing the root's total deadline.
pub async fn count_shutdown_notification_completions<I, F>(notifications: I) -> usize
where
    I: IntoIterator<Item = F>,
    F: std::future::Future<Output = bool>,
{
    use futures::StreamExt;
    futures::stream::iter(notifications)
        .buffer_unordered(16)
        .fold(0, |confirmed, written| async move {
            confirmed + usize::from(written)
        })
        .await
}

/// Give live locally-owned MUC endpoints XEP-0045 system-shutdown status.
/// Count only completed TCP/WS writes or BOSH client response ACKs; SM
/// persistence alone cannot satisfy this process-local completion. The
/// root supervises the whole loop under one bounded, cancellable window.
pub async fn notify_muc_system_shutdown<R, C, F>(delivery: &MucDeliveryContext<R, C, F>) -> usize
where
    R: MucDeliveryRepository,
    C: ClusterMucReceiptClaimRepository<Delivery = ClusterMucOutboxDelivery>,
    F: FederationRoute,
{
    let occupants = delivery
        .muc_occupants
        .iter()
        .filter(|entry| matches!(&entry.value().endpoint, MucOccupantEndpoint::Local(_)))
        .map(|entry| entry.value().clone())
        .collect::<Vec<_>>();
    count_shutdown_notification_completions(occupants.into_iter().map(|occupant| async move {
        let stanza = shutdown_notice(&SerializableMucOccupant::from(&occupant));
        let (receipt, mut received) = tokio::sync::mpsc::unbounded_channel();
        delivery
            .deliver_to_muc_occupant_inner(&occupant, stanza, None, Some(receipt))
            .await
            && received.recv().await.is_some()
    }))
    .await
}

/// Tells occupants of other servers that the previous process of this server
/// ended their occupancy. Without it their applications go on showing a room
/// that no longer sends them anything. The federation outbox keeps the
/// notices until each server can be reached. Returns how many it accepted.
pub async fn notify_ended_remote_occupants<F: FederationOutboxAdmission>(
    federation_outbox: &F,
    occupants: &[SerializableMucOccupant],
) -> usize {
    count_shutdown_notification_completions(occupants.iter().map(|occupant| async move {
        let Some(domain) = occupant.federated_domain.as_deref() else {
            return false;
        };
        federation_outbox
            .admit(FederationAdmission::preassigned(
                domain,
                shutdown_notice(occupant),
            ))
            .await
            .is_admitted()
    }))
    .await
}

/// The occupant's own unavailable presence with status 332.
fn shutdown_notice(occupant: &SerializableMucOccupant) -> String {
    northstar_room_core::stanza::muc_presence_stanza_with_status(
        occupant,
        &occupant.full_jid,
        true,
        true,
        false,
        None,
        true,
        Some(332),
        None,
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use northstar_federation_core::FederationAdmissionOutcome;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Outbox(Mutex<Vec<(String, String)>>);

    impl FederationOutboxAdmission for Outbox {
        async fn admit(&self, admission: FederationAdmission) -> FederationAdmissionOutcome {
            self.0
                .lock()
                .unwrap()
                .push((admission.target_domain, admission.stanza));
            FederationAdmissionOutcome::Admitted
        }
    }

    fn occupant(full_jid: &str, domain: Option<&str>) -> SerializableMucOccupant {
        SerializableMucOccupant {
            full_jid: full_jid.to_owned(),
            room_jid: "tea@conference.local.test".to_owned(),
            nick: "guest".to_owned(),
            affiliation: "member".to_owned(),
            role: "participant".to_owned(),
            room_non_anonymous: false,
            occupant_id: String::new(),
            cluster_epoch: uuid::Uuid::new_v4(),
            connection_id: uuid::Uuid::new_v4(),
            federated_domain: domain.map(str::to_owned),
            sm_session_id: None,
            payload: String::new(),
        }
    }

    #[tokio::test]
    async fn remote_occupants_learn_that_the_server_restarted() {
        let outbox = Outbox::default();
        let occupants = [
            occupant("ann@remote.test/phone", Some("remote.test")),
            occupant("bob@local.test/desk", None),
        ];
        assert_eq!(notify_ended_remote_occupants(&outbox, &occupants).await, 1);
        let sent = outbox.0.into_inner().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, "remote.test");
        let document = roxmltree::Document::parse(&sent[0].1).unwrap();
        let presence = document.root_element();
        assert_eq!(presence.attribute("type"), Some("unavailable"));
        assert_eq!(
            presence.attribute("from"),
            Some("tea@conference.local.test/guest")
        );
        assert_eq!(presence.attribute("to"), Some("ann@remote.test/phone"));
        let codes = presence
            .descendants()
            .filter(|node| node.has_tag_name(("http://jabber.org/protocol/muc#user", "status")))
            .filter_map(|node| node.attribute("code"))
            .collect::<Vec<_>>();
        assert_eq!(codes, ["110", "332"]);
    }
}
