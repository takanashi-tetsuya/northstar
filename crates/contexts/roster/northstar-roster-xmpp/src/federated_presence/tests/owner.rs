use super::super::{
    ordinary::{dispatch_ordinary_presence, is_room_presence},
    probe::route_inbound_presence_probe,
    transition::forward_committed_subscription,
};
use crate::{FederatedPresenceEffect, FederatedPresenceHandoff, FederatedPresenceOwnerHost};
use anyhow::Result;
use northstar_roster_application::probe_decision::{PresenceHandoff, PresenceRoute, ProbeStatus};
use northstar_roster_core::{ExactPresenceRoute, PresenceAccount};
use northstar_stream::away_streams::{AwayStream, TestAwayStreams};
use northstar_stream::local_routes::{
    pending_subscription::{
        deliver_pending_subscription, LiveSubscription, PendingSubscriptionKey,
    },
    session::{test_online_session, OnlineSession},
};
use northstar_stream::outbound::OutboundItem;
use northstar_stream::suspended_resource::{
    ResourceQueue, ResourceStanza, SuspendedResourceHost, VainWaits,
};
use roxmltree::Document;
use std::sync::{atomic::Ordering, Mutex};
use tokio::sync::mpsc;
use uuid::Uuid;

const TARGET: &str = "bob@local.test";
const SENDER: &str = "alice@remote.test/Phone";
const PEER: &str = "remote.test";
const PROBE: &str =
    "<presence type='probe' id='probe' from='alice@remote.test/Phone' to='bob@local.test'/>";
const SUBSCRIBE: &str = "<presence type='subscribe' from='alice@remote.test' to='bob@local.test'/>";
const AVAILABLE: &str =
    "<presence from='alice@remote.test/Phone' to='bob@local.test'><status>ready</status></presence>";

struct OwnerHost {
    account: PresenceAccount,
    routes: Vec<PresenceRoute>,
    resources: Vec<OnlineSession>,
    status: Option<ProbeStatus>,
    handed_off: Mutex<Vec<(String, Uuid)>>,
    kept: Mutex<Vec<String>>,
    away: TestAwayStreams,
    shown: Mutex<Vec<String>>,
    vain_waits: VainWaits,
}

impl OwnerHost {
    fn new(
        resources: &[&str],
        status: Option<ProbeStatus>,
    ) -> (Self, Vec<mpsc::Receiver<OutboundItem>>) {
        let account = PresenceAccount {
            id: Uuid::new_v4(),
            auth_generation: 7,
            username: "bob".to_owned(),
        };
        let mut host = Self {
            account,
            routes: Vec::new(),
            resources: Vec::new(),
            status,
            handed_off: Mutex::default(),
            kept: Mutex::default(),
            away: TestAwayStreams::default(),
            shown: Mutex::default(),
            vain_waits: VainWaits::default(),
        };
        let mut output = Vec::new();
        for resource in resources {
            let connection_id = Uuid::new_v4();
            host.routes.push(PresenceRoute {
                exact: ExactPresenceRoute {
                    account_id: host.account.id,
                    auth_generation: host.account.auth_generation,
                    connection_id,
                    full_jid: format!("{TARGET}/{resource}"),
                    node_id: Some("owner-node".to_owned()),
                },
                active_list: None,
            });
            let (session, receiver) = test_online_session(
                host.account.id,
                host.account.auth_generation,
                connection_id,
                resource,
                4,
            );
            session.available.store(true, Ordering::Release);
            host.resources.push(session);
            output.push(receiver);
        }
        (host, output)
    }
}

impl SuspendedResourceHost for OwnerHost {
    fn vain_waits(&self) -> &VainWaits {
        &self.vain_waits
    }

    fn end_incomplete_stream(&self, _: &str, _: &str) {}

    async fn queue_for_resource(&self, stanza: ResourceStanza<'_>) -> Result<ResourceQueue> {
        assert_eq!(stanza.room, Some("alice@remote.test"));
        assert_eq!(
            (stanza.account_id, stanza.full_jid),
            (self.account.id, TARGET)
        );
        let mut kept = self.kept.lock().unwrap();
        kept.push(stanza.stanza.to_owned());
        // The connection has ended, and the stream is suspended a moment later.
        Ok(if kept.len() == 1 {
            ResourceQueue::Pending
        } else {
            ResourceQueue::Queued
        })
    }
}

northstar_stream::delegate_away_streams!(OwnerHost, away);

#[tokio::test]
async fn a_suspended_stream_keeps_only_the_presence_of_a_room() {
    let forward = FederatedPresenceEffect::Forward {
        pending_created_at_micros: None,
    };
    // Without a connection, and with one that ends at this moment.
    for resources in [&[][..], &["Phone"][..]] {
        let (host, connections) = OwnerHost::new(resources, None);
        drop(connections);
        for (from_room, kept) in [(false, 0), (true, 2)] {
            let presence = handoff(AVAILABLE, forward);
            dispatch_ordinary_presence(&host, &host.account, presence, from_room)
                .await
                .unwrap();
            assert_eq!(*host.kept.lock().unwrap(), vec![AVAILABLE; kept]);
        }
    }
    for (raw, resource, expected) in [
        (
            "<presence><x xmlns='http://jabber.org/protocol/muc#user'/></presence>",
            Some("phone"),
            true,
        ),
        (
            "<presence><x xmlns='http://jabber.org/protocol/muc#user'/></presence>",
            None,
            false,
        ),
        (
            "<presence><x xmlns='vcard-temp:x:update'/></presence>",
            Some("phone"),
            false,
        ),
    ] {
        let document = Document::parse(raw).unwrap();
        assert_eq!(
            is_room_presence(document.root_element(), resource),
            expected
        );
    }
}

fn suspended(host: &OwnerHost, resource: &str, available: bool) -> AwayStream {
    AwayStream {
        account_id: host.account.id,
        connection_id: Uuid::new_v4(),
        full_jid: format!("{TARGET}/{resource}"),
        suspended: true,
        available,
        last_presence: Some(format!("<presence xmlns='jabber:client' from='{TARGET}/{resource}'><show>away</show></presence>")),
        ..AwayStream::default()
    }
}

#[tokio::test]
async fn presence_of_a_contact_waits_for_the_suspended_resources() {
    let forward = FederatedPresenceEffect::Forward {
        pending_created_at_micros: None,
    };
    let (mut host, _output) = OwnerHost::new(&["Laptop"], None);
    host.away.streams = vec![
        suspended(&host, "Phone", true),
        suspended(&host, "Silent", false),
        AwayStream {
            // It has the stanza already.
            connection_id: host.routes[0].exact.connection_id,
            ..suspended(&host, "Laptop", true)
        },
    ];
    let phone = |stanza: &str| {
        (
            format!("{TARGET}/Phone"),
            stanza.replace(TARGET, "bob@local.test/Phone"),
        )
    };
    dispatch_ordinary_presence(&host, &host.account, handoff(AVAILABLE, forward), false)
        .await
        .unwrap();
    assert_eq!(host.away.take_kept(), [phone(AVAILABLE)]);
    let request = handoff(SUBSCRIBE, forward);
    forward_committed_subscription(&host, &host.account, request, &host.routes, None)
        .await
        .unwrap();
    assert_eq!(host.away.take_kept(), [phone(SUBSCRIBE)]);
}

#[tokio::test]
async fn a_probe_finds_the_suspended_resources() {
    for (status, shown, answer) in [
        (ProbeStatus::Unavailable, 1, None),
        (ProbeStatus::Available, 1, None),
        (ProbeStatus::Silent, 0, None),
        (ProbeStatus::Unsubscribed, 0, Some("unsubscribed")),
    ] {
        let (mut host, _) = OwnerHost::new(&[], Some(status));
        host.away.streams = vec![
            suspended(&host, "Phone", true),
            suspended(&host, "Silent", false),
        ];
        let document = Document::parse(PROBE).unwrap();
        let response = route_inbound_presence_probe(
            &host,
            document.root_element(),
            &host.account,
            TARGET,
            handoff(PROBE, FederatedPresenceEffect::Probe),
        )
        .await
        .unwrap();
        let kind = response.as_deref().map(|response| {
            let document = Document::parse(response).unwrap();
            document.root_element().attribute("type").map(str::to_owned)
        });
        assert_eq!(kind.flatten().as_deref(), answer, "{status:?}");
        let presences = host.shown.lock().unwrap();
        assert_eq!(presences.len(), shown, "{status:?}");
        for presence in &*presences {
            let document = Document::parse(presence).unwrap();
            let presence = document.root_element();
            assert_eq!(presence.attribute("from"), Some("bob@local.test/Phone"));
            assert_eq!(presence.attribute("to"), Some(SENDER));
            assert_eq!(presence.first_element_child().unwrap().text(), Some("away"));
        }
    }
}

impl FederatedPresenceOwnerHost for OwnerHost {
    async fn capture_federated_presence(
        &self,
        target: &str,
        account: &PresenceAccount,
    ) -> Result<Vec<PresenceRoute>> {
        assert_eq!(target, TARGET);
        assert_eq!(account, &self.account);
        Ok(self.routes.clone())
    }

    async fn handoff_federated_presence(
        &self,
        account: &PresenceAccount,
        request: FederatedPresenceHandoff<'_>,
        routes: &[PresenceRoute],
    ) -> Result<PresenceHandoff> {
        assert_eq!(account, &self.account);
        assert_eq!(request.remote_peer, PEER);
        let mut missed = Vec::new();
        for (route, session) in routes.iter().zip(&self.resources) {
            let node = route
                .exact
                .node_id
                .as_ref()
                .expect("ingress holds no local routes");
            self.handed_off
                .lock()
                .unwrap()
                .push((node.clone(), route.exact.connection_id));
            let enqueue = || session.sender.try_send(request.stanza.to_owned()).is_ok();
            match request.effect {
                FederatedPresenceEffect::Forward {
                    pending_created_at_micros: Some(micros),
                } => {
                    let key =
                        PendingSubscriptionKey::federated("alice@remote.test".to_owned(), micros);
                    deliver_pending_subscription(
                        session,
                        0,
                        key,
                        LiveSubscription::Untracked,
                        enqueue,
                    );
                }
                FederatedPresenceEffect::Forward {
                    pending_created_at_micros: None,
                } => {
                    if !enqueue() {
                        missed.push(route.exact.connection_id);
                    }
                }
                _ => unreachable!(),
            }
        }
        Ok(PresenceHandoff {
            status: self.status,
            missed,
        })
    }

    async fn send_to_presence_peer(&self, remote_peer: &str, stanza: String) -> bool {
        assert_eq!(remote_peer, PEER);
        self.shown.lock().unwrap().push(stanza);
        true
    }
}

fn handoff(stanza: &str, effect: FederatedPresenceEffect) -> FederatedPresenceHandoff<'_> {
    FederatedPresenceHandoff {
        target: TARGET,
        sender: SENDER,
        remote_peer: PEER,
        stanza,
        effect,
    }
}

#[tokio::test]
async fn federated_presence_ingress_with_no_local_routes_hands_off_to_the_owner() {
    let (host, mut output) = OwnerHost::new(&["Tablet"], None);
    dispatch_ordinary_presence(
        &host,
        &host.account,
        handoff(
            AVAILABLE,
            FederatedPresenceEffect::Forward {
                pending_created_at_micros: None,
            },
        ),
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        *host.handed_off.lock().unwrap(),
        [("owner-node".to_owned(), host.routes[0].exact.connection_id)],
    );
    assert_eq!(output[0].try_recv().unwrap().stanza, AVAILABLE);
}

#[tokio::test]
async fn blocked_federated_probe_has_no_response() {
    let (host, _) = OwnerHost::new(&[], Some(ProbeStatus::Silent));
    let document = Document::parse(PROBE).unwrap();
    assert!(route_inbound_presence_probe(
        &host,
        document.root_element(),
        &host.account,
        TARGET,
        handoff(PROBE, FederatedPresenceEffect::Probe),
    )
    .await
    .unwrap()
    .is_none());
}

#[tokio::test]
async fn unauthorized_federated_probe_returns_unsubscribed() {
    let (host, _) = OwnerHost::new(&[], Some(ProbeStatus::Unsubscribed));
    let document = Document::parse(PROBE).unwrap();
    let response = route_inbound_presence_probe(
        &host,
        document.root_element(),
        &host.account,
        TARGET,
        handoff(PROBE, FederatedPresenceEffect::Probe),
    )
    .await
    .unwrap()
    .unwrap();
    let document = Document::parse(&response).unwrap();
    assert_eq!(
        document.root_element().attribute("type"),
        Some("unsubscribed")
    );
    assert_eq!(document.root_element().attribute("id"), Some("probe"));
}

#[tokio::test]
async fn subscription_handoff_shares_one_pending_identity_per_resource() {
    let (host, mut output) = OwnerHost::new(&["Tablet", "Laptop"], None);
    let request = handoff(
        SUBSCRIBE,
        FederatedPresenceEffect::Forward {
            pending_created_at_micros: None,
        },
    );
    for _ in 0..2 {
        forward_committed_subscription(&host, &host.account, request, &host.routes, Some(123))
            .await
            .unwrap();
    }
    for receiver in &mut output {
        assert_eq!(receiver.try_recv().unwrap().stanza, SUBSCRIBE);
        assert!(receiver.try_recv().is_err());
    }
}
