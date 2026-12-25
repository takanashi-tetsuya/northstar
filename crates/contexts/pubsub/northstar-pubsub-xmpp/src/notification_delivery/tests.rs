use super::*;

#[test]
fn show_filtered_delivery_requires_a_matching_available_state() {
    let allowed = [
        "away".to_owned(),
        "dnd".to_owned(),
        "unavailable".to_owned(),
    ];
    assert!(show_matches(2, &allowed));
    assert!(show_matches(4, &allowed));
    assert!(!show_matches(0, &allowed));
    assert!(!show_matches(3, &allowed));
    assert!(!show_matches(10, &allowed));
}

#[test]
fn retry_depends_on_eligible_routes_and_policy_suppression() {
    assert!(!notification_requires_retry(false, true, false));
    assert!(notification_requires_retry(false, true, true));
    assert!(notification_requires_retry(false, false, false));
    assert!(!notification_requires_retry(true, true, true));
}

mod routing {
    use super::super::*;
    use northstar_stream::away_streams::{AwayStream, TestAwayStreams};
    use northstar_stream::local_routes::{
        notification_admission::NotificationHandoff, session::test_online_session,
    };
    use std::sync::{atomic::Ordering, Mutex};
    use tokio::sync::mpsc;

    const DOMAIN: &str = "example.test";
    const BARE: &str = "reader@example.test";

    /// One remote hand-off the delivery asked for.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Sent {
        node: String,
        recipient: String,
        show_values: Option<Vec<String>>,
    }

    struct Ports {
        nodes: Vec<String>,
        answers: Vec<NotificationHandoff>,
        sent: Mutex<Vec<Sent>>,
        allow: bool,
        away: TestAwayStreams,
    }

    impl Ports {
        fn new(nodes: &[&str], answers: &[NotificationHandoff]) -> Self {
            Self {
                nodes: nodes.iter().map(|node| (*node).to_owned()).collect(),
                answers: answers.to_vec(),
                sent: Mutex::default(),
                allow: true,
                away: TestAwayStreams::default(),
            }
        }

        fn sent(&self) -> Vec<Sent> {
            self.sent.lock().unwrap().clone()
        }
    }

    impl NotificationAdmission for Ports {
        async fn authorize_notification(
            &self,
            _: NotificationRecipient<'_>,
            _: NotificationSource<'_>,
        ) -> Result<bool> {
            Ok(self.allow)
        }
    }

    northstar_stream::delegate_away_streams!(Ports, away);

    impl PubSubNotificationPorts for Ports {
        async fn remote_nodes(&self, _: &str) -> Result<Vec<String>> {
            Ok(self.nodes.clone())
        }

        async fn send_pubsub_notification(
            &self,
            node_id: &str,
            recipient: &str,
            _: &str,
            _: Option<Uuid>,
            show_values: Option<&[String]>,
        ) -> Result<NotificationHandoff> {
            let mut sent = self.sent.lock().unwrap();
            let answer = self.answers[sent.len()];
            sent.push(Sent {
                node: node_id.to_owned(),
                recipient: recipient.to_owned(),
                show_values: show_values.map(<[String]>::to_vec),
            });
            Ok(answer)
        }

        fn federation_domain_allowed(&self, _: &str) -> bool {
            false
        }

        async fn send_federated(
            &self,
            _: &str,
            _: String,
            _: Option<String>,
        ) -> FederationAdmissionOutcome {
            unreachable!("these tests deliver to the local domain")
        }
    }

    /// A local resource with its presence state.
    fn resource(
        sessions: &LocalSessionTable,
        resource: &str,
        available: bool,
        priority: i16,
        show: SessionShowState,
    ) -> mpsc::Receiver<northstar_stream::outbound::OutboundItem> {
        let (session, output) =
            test_online_session(Uuid::from_u128(7), 1, Uuid::new_v4(), resource, 4);
        session.available.store(available, Ordering::Release);
        session.priority.store(priority, Ordering::Relaxed);
        session.show.store(show as u8, Ordering::Relaxed);
        sessions.insert(format!("{BARE}/{resource}"), session);
        output
    }

    fn delivery(sessions: &LocalSessionTable, ports: Ports) -> PubSubNotificationDelivery<Ports> {
        PubSubNotificationDelivery::new(sessions.clone(), DOMAIN.to_owned(), ports)
    }

    const EVENT: &str =
        "<event xmlns='http://jabber.org/protocol/pubsub#event'><items node='n'/></event>";

    #[tokio::test(flavor = "current_thread")]
    async fn a_bare_jid_notification_reaches_every_node_after_a_local_acceptance() {
        let sessions = LocalSessionTable::default();
        let mut phone = resource(&sessions, "phone", true, 0, SessionShowState::Online);
        let delivery = delivery(
            &sessions,
            Ports::new(
                &["node-b", "node-c"],
                &[NotificationHandoff::Accepted, NotificationHandoff::Accepted],
            ),
        );
        delivery
            .route_children(BARE, EVENT, None, Uuid::from_u128(1))
            .await
            .unwrap();
        assert!(phone.try_recv().is_ok());
        let sent = delivery.ports.sent();
        assert_eq!(
            sent.iter()
                .map(|sent| sent.node.as_str())
                .collect::<Vec<_>>(),
            ["node-b", "node-c"]
        );
        assert!(sent
            .iter()
            .all(|sent| sent.recipient == BARE && sent.show_values.is_none()));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_bare_jid_skips_unavailable_and_negative_priority_resources() {
        let sessions = LocalSessionTable::default();
        let mut bound = resource(&sessions, "bound", false, 0, SessionShowState::Unavailable);
        let mut hidden = resource(&sessions, "hidden", true, -1, SessionShowState::Online);
        let mut laptop = resource(&sessions, "laptop", true, 5, SessionShowState::Away);
        let delivery = delivery(&sessions, Ports::new(&[], &[]));
        delivery
            .route_children(BARE, EVENT, None, Uuid::from_u128(2))
            .await
            .unwrap();
        assert!(bound.try_recv().is_err());
        assert!(hidden.try_recv().is_err());
        assert!(laptop.try_recv().is_ok());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_notification_waits_for_the_suspended_resources() {
        let stream = |resource: &str, priority| AwayStream {
            account_id: Uuid::from_u128(7),
            connection_id: Uuid::new_v4(),
            full_jid: format!("{BARE}/{resource}"),
            suspended: true,
            available: true,
            priority,
            ..AwayStream::default()
        };
        for connected in [false, true] {
            let sessions = LocalSessionTable::default();
            let _laptop =
                connected.then(|| resource(&sessions, "laptop", true, 5, SessionShowState::Online));
            let mut ports = Ports::new(&[], &[]);
            ports.away.streams = vec![stream("phone", 0), stream("hidden", -1)];
            let delivery = delivery(&sessions, ports);
            for (recipient, kept) in [
                (BARE.to_owned(), "phone"),
                (format!("{BARE}/hidden"), "hidden"),
            ] {
                delivery
                    .route_children(&recipient, EVENT, None, Uuid::from_u128(4))
                    .await
                    .unwrap();
                let got = delivery.ports.away.take_kept();
                assert_eq!(got.len(), 1);
                assert_eq!(got[0].0, format!("{BARE}/{kept}"));
                assert!(got[0].1.contains(EVENT));
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_bare_jid_without_an_eligible_resource_is_retried() {
        let sessions = LocalSessionTable::default();
        let _bound = resource(&sessions, "bound", false, 0, SessionShowState::Unavailable);
        let delivery = delivery(&sessions, Ports::new(&[], &[]));
        let error = delivery
            .route_children(BARE, EVENT, None, Uuid::from_u128(3))
            .await
            .unwrap_err();
        assert!(
            !error.is::<RecipientWithoutSession>(),
            "the recipient has a session"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_recipient_without_any_session_is_told_apart() {
        let sessions = LocalSessionTable::default();
        let show = vec!["online".to_owned()];
        let absent = delivery(&sessions, Ports::new(&[], &[]));
        for (recipient, show_values) in [
            (BARE.to_owned(), None),
            (format!("{BARE}/phone"), None),
            (BARE.to_owned(), Some(show.as_slice())),
        ] {
            let error = absent
                .route_children(&recipient, EVENT, show_values, Uuid::from_u128(9))
                .await
                .unwrap_err();
            assert!(error.is::<RecipientWithoutSession>(), "{recipient}");
        }
        // A session on another node that did not take the event is a session.
        for show_values in [None, Some(show.as_slice())] {
            let elsewhere = delivery(
                &sessions,
                Ports::new(&["node-b"], &[NotificationHandoff::Retry]),
            );
            let error = elsewhere
                .route_children(BARE, EVENT, show_values, Uuid::from_u128(10))
                .await
                .unwrap_err();
            assert!(!error.is::<RecipientWithoutSession>());
        }
        // So is one here whose presence state the subscriber did not choose.
        let _away = resource(&sessions, "away", true, 0, SessionShowState::Away);
        let error = delivery(&sessions, Ports::new(&[], &[]))
            .route_children(BARE, EVENT, Some(&show), Uuid::from_u128(11))
            .await
            .unwrap_err();
        assert!(!error.is::<RecipientWithoutSession>());
        // The answer of another server says nothing about sessions.
        let error = delivery(&LocalSessionTable::default(), Ports::new(&[], &[]))
            .route_children("reader@remote.test", EVENT, None, Uuid::from_u128(12))
            .await
            .unwrap_err();
        assert!(!error.is::<RecipientWithoutSession>());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_full_jid_names_its_resource_whatever_its_presence() {
        let sessions = LocalSessionTable::default();
        let mut bound = resource(&sessions, "bound", false, -3, SessionShowState::Unavailable);
        let delivery = delivery(&sessions, Ports::new(&[], &[]));
        delivery
            .route_children(&format!("{BARE}/bound"), EVENT, None, Uuid::from_u128(4))
            .await
            .unwrap();
        assert!(bound.try_recv().is_ok());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn presence_based_delivery_asks_other_nodes_with_the_show_values() {
        let sessions = LocalSessionTable::default();
        let mut away = resource(&sessions, "away", true, 0, SessionShowState::Away);
        let show = vec!["online".to_owned(), "chat".to_owned()];
        let delivery = delivery(
            &sessions,
            Ports::new(&["node-b"], &[NotificationHandoff::Accepted]),
        );
        delivery
            .route_children(BARE, EVENT, Some(&show), Uuid::from_u128(5))
            .await
            .unwrap();
        assert!(away.try_recv().is_err(), "the local resource is away");
        assert_eq!(
            delivery.ports.sent(),
            [Sent {
                node: "node-b".into(),
                recipient: BARE.into(),
                show_values: Some(show),
            }]
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn presence_based_delivery_retries_until_some_node_accepts() {
        let sessions = LocalSessionTable::default();
        let show = vec!["online".to_owned()];
        let delivery = delivery(
            &sessions,
            Ports::new(&["node-b"], &[NotificationHandoff::Retry]),
        );
        assert!(delivery
            .route_children(BARE, EVENT, Some(&show), Uuid::from_u128(6))
            .await
            .is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_remote_policy_suppression_settles_the_notification() {
        let sessions = LocalSessionTable::default();
        let show = vec!["online".to_owned()];
        let delivery = delivery(
            &sessions,
            Ports::new(&["node-b"], &[NotificationHandoff::Suppressed]),
        );
        delivery
            .route_children(BARE, EVENT, Some(&show), Uuid::from_u128(7))
            .await
            .unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_local_policy_suppression_still_offers_other_nodes() {
        let sessions = LocalSessionTable::default();
        let mut phone = resource(&sessions, "phone", true, 0, SessionShowState::Online);
        let mut ports = Ports::new(&["node-b"], &[NotificationHandoff::Accepted]);
        ports.allow = false;
        let delivery = delivery(&sessions, ports);
        delivery
            .route_children(BARE, EVENT, None, Uuid::from_u128(8))
            .await
            .unwrap();
        assert!(phone.try_recv().is_err());
        assert_eq!(delivery.ports.sent().len(), 1);
    }
}
