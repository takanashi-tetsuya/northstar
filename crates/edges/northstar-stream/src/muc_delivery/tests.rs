use super::*;
use northstar_federation_core::{
    FederationAdmissionOutcome, FederationOutboxAdmission, S2sOutboxPolicy,
};
use std::collections::HashSet;
use std::sync::Mutex;
use uuid::Uuid;

/// An occupant on another server needs nothing from the database.
struct NoRepository;

impl northstar_room_application::room_delivery_policy::RoomDeliveryPolicyReader for NoRepository {
    async fn read_room_delivery_policies(
        &self,
        _: &[RoomDeliveryPolicyQuery<'_>],
    ) -> anyhow::Result<Vec<RoomDeliveryDecision>> {
        panic!("unexpected policy query")
    }
}

impl MucDeliveryRepository for NoRepository {
    async fn current_muc_moderators(
        &self,
        _: &str,
        _: &[northstar_room_core::occupancy::MucOccupantRoute],
    ) -> anyhow::Result<Vec<northstar_room_core::occupancy::MucOccupantRoute>> {
        panic!("unexpected moderator query")
    }
    async fn blocked_local_accounts(
        &self,
        _: &str,
        _: &[String],
        _: &[String],
    ) -> anyhow::Result<HashSet<String>> {
        panic!("unexpected blocklist query")
    }
    async fn privacy_allows_session(
        &self,
        _: Uuid,
        _: Uuid,
        _: Option<&str>,
        _: &str,
        _: PrivacyStanzaKind,
    ) -> anyhow::Result<bool> {
        panic!("unexpected privacy query")
    }
    async fn append_suspended_stanza(
        &self,
        _: Uuid,
        _: Uuid,
        _: &str,
        _: usize,
        _: usize,
    ) -> anyhow::Result<bool> {
        panic!("unexpected suspended stanza")
    }
}

impl ClusterMucReceiptClaimRepository for NoRepository {
    type Delivery = ClusterMucOutboxDelivery;

    async fn renew_exact(&self, _: &ClusterMucOutboxDelivery, _: Duration) -> anyhow::Result<bool> {
        Ok(true)
    }
}

#[derive(Default)]
struct Budgets(Mutex<Vec<OutboxBudget>>);

impl FederationOutboxAdmission for Budgets {
    async fn admit(&self, admission: FederationAdmission) -> FederationAdmissionOutcome {
        self.0.lock().unwrap().push(admission.budget);
        FederationAdmissionOutcome::Admitted
    }
}

impl FederationRoute for Budgets {
    fn outbox_policy(&self) -> S2sOutboxPolicy {
        panic!("the outbox applies its own policy")
    }
    fn wake_outbox(&self) {
        panic!("the outbox wakes itself")
    }
}

fn row() -> ClusterMucOutboxDelivery {
    ClusterMucOutboxDelivery {
        delivery_id: Uuid::nil(),
        operation_id: Uuid::nil(),
        room_id: Uuid::nil(),
        room_epoch: Uuid::nil(),
        event_sequence: 1,
        event_id: Uuid::nil(),
        audience_kind: "occupant".to_owned(),
        target_node_id: "node".to_owned(),
        recipient_full_jid: None,
        recipient_nick: None,
        recipient_occupant_incarnation: None,
        recipient_occupancy_epoch: None,
        recipient_connection_uuid: None,
        recipient_connection_epoch: None,
        payload: String::new(),
        payload_digest: Vec::new(),
        attempt_count: 1,
        claim_token: Uuid::nil(),
        handoff_version: 1,
    }
}

#[tokio::test]
async fn a_room_stanza_uses_the_outbox_budget_of_who_caused_it() {
    const LOCAL: &str = "alice@local.test/phone";
    const REMOTE: &str = "mallory@remote.test/phone";
    let context = MucDeliveryContext {
        repository: NoRepository,
        receipt_claim: ClusterMucReceiptClaimService::new(NoRepository),
        local_domain: "local.test".to_owned(),
        sessions: Arc::default(),
        muc_occupants: Arc::default(),
        suspended_muc_sessions: Arc::default(),
        sm_memory_governor: northstar_session_application::sm_capacity::SmMemoryGovernor::new(
            4096,
            4096,
            1,
            1024,
            Arc::default(),
        )
        .unwrap(),
        sm_max_unacked_stanzas: 8,
        sm_max_unacked_bytes: 4096,
        federation_outbox: Budgets::default(),
    };
    let recipient = MucOccupant {
        full_jid: "carol@third.test/desk".to_owned(),
        room_jid: "room@conference.local.test".to_owned(),
        nick: "Carol".to_owned(),
        endpoint: MucOccupantEndpoint::Federated {
            authenticated_domain: "third.test".to_owned(),
            connection_id: Uuid::nil(),
        },
        affiliation: "member".to_owned(),
        role: "participant".to_owned(),
        room_non_anonymous: false,
        occupant_id: "opaque".to_owned(),
        cluster_epoch: Uuid::nil(),
        connection_id: Uuid::nil(),
        sm_session_id: None,
        payload: String::new(),
    };
    let stanza = || {
        "<message xmlns='jabber:client' from='room@conference.local.test/Nick' \
         type='groupchat'><body>hi</body></message>"
            .to_owned()
    };

    for (sender, budget) in [
        (Some(LOCAL), OutboxBudget::Local),
        (Some(REMOTE), OutboxBudget::PeerDelivery),
        (None, OutboxBudget::Local),
    ] {
        assert!(
            context
                .deliver_to_muc_occupant_from(&recipient, stanza(), None, sender)
                .await
        );
        // Who caused a committed room event counts, not whom it is about.
        let about = if sender == Some(REMOTE) {
            LOCAL
        } else {
            REMOTE
        };
        assert_eq!(
            context
                .deliver_reserved_muc_item_with_receipt(
                    &recipient,
                    stanza(),
                    sender,
                    Some(about),
                    &row(),
                )
                .await
                .unwrap(),
            MucDelivery::Sent
        );
        let budgets = std::mem::take(&mut *context.federation_outbox.0.lock().unwrap());
        assert_eq!(budgets, [budget, budget], "{sender:?}");
    }
    assert!(context.deliver_to_muc_occupant(&recipient, stanza()).await);
    assert!(
        context
            .deliver_to_muc_occupant_for_peer(&recipient, stanza())
            .await
    );
    assert_eq!(
        *context.federation_outbox.0.lock().unwrap(),
        [OutboxBudget::Local, OutboxBudget::PeerDelivery]
    );
}
