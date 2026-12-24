use super::*;
use northstar_pubsub_application::profile::PublicVCard;
use northstar_roster_core::PresenceAccount;
use northstar_stream::local_routes::session::OnlineSession;
use northstar_stream::protocol::iq_visibility::{ExactMessageRoute, IqVisibilityHost};
use roxmltree::Node;
use std::sync::Mutex;
use uuid::Uuid;

const FROM: &str = "alice@remote.test/Phone";
const TO: &str = "bob@example.test/Desktop";
const BARE: &str = "bob@example.test";
const ACCOUNT: Uuid = Uuid::from_u128(7);
const DISCO: &str = "<iq type='get' id='caps'><query xmlns='http://jabber.org/protocol/disco#info' node='client#hash'/></iq>";

struct Host {
    allows: bool,
    current: bool,
    /// What the bare address of the recipient stands for.
    account: Option<Account>,
    calls: Mutex<Vec<&'static str>>,
}

#[derive(Clone, Copy, Default)]
struct Account {
    contact: bool,
    blocked: bool,
    /// Its vCard and its PEP node can be read by everybody.
    published: bool,
}

impl Host {
    fn new(allows: bool, current: bool) -> Self {
        Self {
            allows,
            current,
            account: None,
            calls: Mutex::default(),
        }
    }

    fn with_account(account: Option<Account>) -> Self {
        Self {
            account,
            ..Self::new(true, true)
        }
    }

    /// The reply of a PEP handler, which has an error of its own for an
    /// account that does not publish the node.
    fn pep_reply(&self, request: &InboundPepRequest<'_, '_>) -> String {
        let InboundPepRequest { id, to, from, .. } = request;
        match self.account {
            None => s2s_iq_error(id, to, from, StanzaErrorCondition::ItemNotFound),
            Some(Account {
                published: false, ..
            }) => s2s_iq_error(id, to, from, StanzaErrorCondition::NotAuthorized),
            Some(_) => s2s_iq_result(id, to, from, "<pubsub/>"),
        }
    }

    fn pep_description(&self, node: Option<&str>) -> Option<String> {
        self.account
            .filter(|account| node.is_none() || account.published)
            .map(|_| "<query/>".to_owned())
    }

    fn record(&self, call: &'static str) {
        self.calls.lock().unwrap().push(call);
    }

    async fn route(&self, raw: &str, to: &str) -> Option<String> {
        let doc = Document::parse(raw).unwrap();
        route_inbound_iq(self, doc.root_element(), raw, FROM, to, uuid::Uuid::nil())
            .await
            .unwrap()
    }
}

impl IqVisibilityHost for Host {
    async fn authorize_iq_resource(&self, _: &LocalIqAdmission<'_>) -> Result<bool> {
        panic!("unexpected local admission")
    }

    fn local_iq_handoff(&self, _: &LocalIqAdmission<'_>, _: Option<&str>) -> bool {
        panic!("unexpected local handoff")
    }

    async fn capture_remote_iq_route(&self, _: &str) -> Result<Option<ExactMessageRoute>> {
        Ok(Some(ExactMessageRoute {
            full_jid: TO.to_owned(),
            account_id: Uuid::from_u128(1),
            auth_generation: 1,
            connection_id: Uuid::from_u128(2),
            node_id: Some("owner-node".to_owned()),
            priority: None,
            available: None,
        }))
    }

    async fn remote_iq_handoff(
        &self,
        route: &ExactMessageRoute,
        _: &str,
        check_only: bool,
    ) -> bool {
        assert_eq!(route.connection_id, Uuid::from_u128(2));
        self.record(if check_only { "admit" } else { "forward" });
        self.allows
    }

    async fn remote_iq_route_current(&self, route: &ExactMessageRoute) -> Result<bool> {
        assert_eq!(route.connection_id, Uuid::from_u128(2));
        self.record("revalidate");
        Ok(self.current)
    }
}

impl InboundHost for Host {
    fn local_domain(&self) -> &str {
        "example.test"
    }
    fn island_mode_enabled(&self) -> bool {
        false
    }
    fn federation_entity_allowed(&self, _: &str) -> bool {
        true
    }
    fn s2s_component_domain_configured(&self, _: &str) -> bool {
        false
    }
    fn s2s_ping_route_enabled(&self) -> bool {
        true
    }
    fn s2s_ping_feature_enabled(&self) -> bool {
        true
    }
    async fn send_to_component(&self, _: &str, _: String) -> bool {
        unreachable!()
    }
    async fn federated_mix_iq(self: Arc<Self>, _: &str, _: uuid::Uuid, _: String) -> Result<bool> {
        unreachable!()
    }
    async fn federated_mix_message(
        self: Arc<Self>,
        _: &str,
        _: uuid::Uuid,
        _: String,
    ) -> Result<bool> {
        unreachable!()
    }
    async fn federated_mix_presence(self: Arc<Self>, _: &str, _: String) -> Result<bool> {
        unreachable!()
    }
    async fn federated_muc_presence(
        &self,
        _: &str,
        _: Uuid,
        _: Node<'_, '_>,
        _: &str,
    ) -> Result<Option<String>> {
        unreachable!()
    }
    async fn federated_muc_message(
        &self,
        _: &str,
        _: Uuid,
        _: Node<'_, '_>,
        _: &str,
    ) -> Result<Option<String>> {
        unreachable!()
    }
    async fn federated_muc_iq(
        &self,
        _: &str,
        _: Uuid,
        _: Node<'_, '_>,
        _: &str,
    ) -> Result<Option<String>> {
        unreachable!()
    }
    async fn handle_pubsub_authorization_response(&self, _: &str, _: Node<'_, '_>) -> Result<()> {
        unreachable!()
    }
    async fn route_inbound_message(
        &self,
        _: Node<'_, '_>,
        _: &str,
        from: &str,
        to: &str,
        verified_peer: &str,
        origin: InboundMessageOrigin,
    ) -> Result<Option<String>> {
        assert_eq!((from, to, verified_peer), (BOUNCER, TO, "remote.test"));
        self.record(match origin {
            InboundMessageOrigin::Own => "message",
            InboundMessageOrigin::Peer => "peer message",
        });
        Ok(None)
    }
    async fn route_inbound_presence(
        &self,
        root: Node<'_, '_>,
        _: &str,
        from: &str,
        to: &str,
        _: Uuid,
        verified_peer: &str,
    ) -> Result<Option<String>> {
        assert_eq!(root.attribute("type"), Some("error"));
        assert_eq!((from, to, verified_peer), (BOUNCER, TO, "remote.test"));
        self.record("presence");
        // The router's answer to a bounce is dropped.
        Ok(Some("<presence type='error'/>".to_owned()))
    }
    async fn find_enabled_presence_user(&self, name: &str) -> Result<Option<PresenceAccount>> {
        assert_eq!(name, "bob");
        self.record("account");
        Ok(self.account.map(|_| PresenceAccount {
            id: ACCOUNT,
            username: "bob".to_owned(),
            auth_generation: 1,
        }))
    }
    async fn is_blocked_for_account(&self, id: Uuid, bare: &str, from: &str) -> Result<bool> {
        assert_eq!((bare, from), (BARE, FROM));
        self.record("blocklist");
        Ok(id == ACCOUNT && self.account.is_some_and(|account| account.blocked))
    }
    async fn shares_presence(&self, id: Uuid, contact: &str) -> Result<bool> {
        assert_eq!(contact, "alice@remote.test");
        self.record("roster");
        Ok(id == ACCOUNT && self.account.is_some_and(|account| account.contact))
    }
    async fn handle_federated_caps_response(
        &self,
        id: &str,
        _: &str,
        _: Node<'_, '_>,
        _: &str,
    ) -> bool {
        id == "correlated"
    }
    async fn handle_push_delivery_response(&self, _: &str, _: &str, _: &str) -> Result<bool> {
        Ok(false)
    }
    fn cached_disco_result(&self, _: &str, _: &str, _: Option<&str>) -> Option<String> {
        self.record("cache");
        Some("<iq type='result' id='caps'><query/></iq>".to_owned())
    }
    fn sessions_for(&self, _: &str) -> Vec<OnlineSession> {
        unreachable!()
    }
    fn session_entries_for(&self, _: &str) -> Vec<(String, OnlineSession)> {
        Vec::new()
    }
    async fn s2s_remote_recipient_route_exists(&self, _: &str) -> bool {
        unreachable!()
    }
    async fn route_s2s_iq_request_remote(&self, _: &str, _: &str, _: bool) -> bool {
        false
    }
    async fn public_vcard(&self, _: &str) -> Result<PublicVCard> {
        Ok(match self.account {
            None => PublicVCard::MissingAccount,
            Some(account) => PublicVCard::Profile(
                account
                    .published
                    .then(|| "<vCard xmlns='vcard-temp'><FN>Bob</FN></vCard>".to_owned()),
            ),
        })
    }
    async fn handle_pubsub_request(
        &self,
        _: &str,
        _: &str,
        _: Node<'_, '_>,
        _: uuid::Uuid,
    ) -> Result<PubSubReply> {
        unreachable!()
    }
    async fn pubsub_disco_info(&self, _: &str, _: Option<&str>) -> Result<PubSubReply> {
        unreachable!()
    }
    async fn pubsub_disco_items(&self, _: &str, _: Node<'_, '_>) -> Result<PubSubReply> {
        unreachable!()
    }
    async fn federated_pep_items(&self, request: InboundPepRequest<'_, '_>) -> Result<String> {
        Ok(self.pep_reply(&request))
    }
    async fn federated_pep_subscription(
        &self,
        request: InboundPepRequest<'_, '_>,
    ) -> Result<String> {
        Ok(self.pep_reply(&request))
    }
    async fn pep_disco_info(&self, _: &str, _: &str, node: Option<&str>) -> Result<Option<String>> {
        Ok(self.pep_description(node))
    }
    async fn pep_disco_items(
        &self,
        _: &str,
        _: &str,
        node: Option<&str>,
    ) -> Result<Option<String>> {
        Ok(self.pep_description(node))
    }
}

#[tokio::test]
async fn denied_remote_resource_never_reads_the_caps_cache() {
    let host = Host::new(false, true);
    assert!(host
        .route(DISCO, TO)
        .await
        .unwrap()
        .contains("service-unavailable"));
    assert_eq!(*host.calls.lock().unwrap(), ["admit"]);
}

#[tokio::test]
async fn remote_cache_answer_is_discarded_if_the_route_was_replaced() {
    let host = Host::new(true, false);
    assert!(host
        .route(DISCO, TO)
        .await
        .unwrap()
        .contains("service-unavailable"));
    assert_eq!(
        *host.calls.lock().unwrap(),
        ["admit", "cache", "revalidate"]
    );
}

#[tokio::test]
async fn remote_forwarding_checks_once_at_the_owning_node() {
    let host = Host::new(true, true);
    assert!(host
        .route(
            "<iq type='get' id='forward'><query xmlns='test:forward'/></iq>",
            TO
        )
        .await
        .is_none());
    assert_eq!(*host.calls.lock().unwrap(), ["forward"]);
}

#[tokio::test]
async fn server_ping_and_correlated_control_skip_the_resource_gate() {
    let host = Host::new(false, false);
    let result = host
        .route(
            "<iq type='get' id='ping'><ping xmlns='urn:xmpp:ping'/></iq>",
            "example.test",
        )
        .await
        .unwrap();
    assert_eq!(
        Document::parse(&result)
            .unwrap()
            .root_element()
            .attribute("type"),
        Some("result")
    );
    assert!(host
        .route("<iq type='result' id='correlated'/>", TO)
        .await
        .is_none());
    assert!(host.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn denied_uncorrelated_responses_do_not_emit_errors() {
    let host = Host::new(false, true);
    for kind in ["error", "result"] {
        let raw = format!("<iq type='{kind}' id='ordinary'/>");
        assert!(host.route(&raw, TO).await.is_none());
    }
    assert_eq!(*host.calls.lock().unwrap(), ["forward", "forward"]);
}

/// Every kind of request that the router answers for a bare account address,
/// some that it does not know and some that are malformed.
const BARE_REQUESTS: [&str; 16] = [
    "<iq type='get' id='q'><ping xmlns='urn:xmpp:ping'/></iq>",
    "<iq type='get' id='q'><vCard xmlns='vcard-temp'/></iq>",
    "<iq type='get' id='q'><query xmlns='jabber:iq:last'/></iq>",
    "<iq type='get' id='q'><query xmlns='jabber:iq:version'/></iq>",
    "<iq type='get' id='q'><time xmlns='urn:xmpp:time'/></iq>",
    "<iq type='get' id='q'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>",
    "<iq type='get' id='q'><query xmlns='http://jabber.org/protocol/disco#info' node='n'/></iq>",
    "<iq type='get' id='q'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>",
    "<iq type='get' id='q'><query xmlns='http://jabber.org/protocol/disco#items' node='n'/></iq>",
    "<iq type='get' id='q'><pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='n'/></pubsub></iq>",
    "<iq type='set' id='q'><pubsub xmlns='http://jabber.org/protocol/pubsub'><subscribe node='n' jid='alice@remote.test'/></pubsub></iq>",
    "<iq type='set' id='q'><pubsub xmlns='http://jabber.org/protocol/pubsub'><publish node='n'><item><notification xmlns='urn:xmpp:push:0'/></item></publish></pubsub></iq>",
    "<iq type='set' id='q'><vCard xmlns='vcard-temp'/></iq>",
    "<iq type='set' id='q'><jingle xmlns='urn:xmpp:jingle:1'/></iq>",
    "<iq type='set' id='q'><unknown xmlns='test:unknown'/></iq>",
    "<iq type='get' id='q'/>",
];

#[tokio::test]
async fn strangers_cannot_tell_whether_an_account_exists() {
    for request in BARE_REQUESTS {
        let missing = Host::with_account(None);
        let answer = missing.route(request, BARE).await.unwrap();
        assert!(is_error_reply(&answer), "{request}: {answer}");
        let lookups = missing.calls.lock().unwrap().clone();
        assert_eq!(lookups, ["account", "blocklist", "roster"], "{request}");

        for account in [
            Account::default(),
            Account {
                blocked: true,
                ..Account::default()
            },
            Account {
                blocked: true,
                contact: true,
                published: true,
            },
        ] {
            let host = Host::with_account(Some(account));
            assert_eq!(
                host.route(request, BARE).await.as_ref(),
                Some(&answer),
                "{request}"
            );
            assert_eq!(*host.calls.lock().unwrap(), lookups, "{request}");
        }
    }
}

#[tokio::test]
async fn an_account_without_a_vcard_answers_contacts_like_a_missing_one() {
    let request = BARE_REQUESTS[1];
    let missing = Host::with_account(None).route(request, BARE).await;
    let contact = Host::with_account(Some(Account {
        contact: true,
        ..Account::default()
    }));
    assert_eq!(contact.route(request, BARE).await, missing);
    assert!(missing.unwrap().contains("<service-unavailable "));
}

#[tokio::test]
async fn published_data_and_the_answers_for_contacts_stay_available() {
    let results = |account: Account| async move {
        let mut results = Vec::new();
        for (index, request) in BARE_REQUESTS.iter().enumerate() {
            let host = Host::with_account(Some(account));
            let answer = host.route(request, BARE).await.unwrap();
            if !is_error_reply(&answer) {
                results.push(index);
            }
        }
        results
    };
    let published = Account {
        published: true,
        ..Account::default()
    };
    assert_eq!(results(published).await, [1, 6, 8, 9, 10]);
    let contact = Account {
        contact: true,
        ..Account::default()
    };
    assert_eq!(results(contact).await, [0, 5, 7]);
}

#[tokio::test]
async fn the_answer_for_a_missing_node_is_the_one_that_clients_expect() {
    let host = Host::with_account(None);
    let answer = host.route(BARE_REQUESTS[9], BARE).await.unwrap();
    assert!(answer.contains("<item-not-found "), "{answer}");
    let answer = host.route(BARE_REQUESTS[11], BARE).await.unwrap();
    assert!(answer.contains("<service-unavailable "), "{answer}");
}

#[tokio::test]
async fn only_messages_of_other_servers_count_as_those_of_a_peer() {
    let host = Arc::new(Host::new(true, true));
    let raw = format!(
        "<message xmlns='jabber:server' from='{BOUNCER}' to='{TO}'><body>hello</body></message>"
    );
    let connection = Uuid::from_u128(3);
    crate::inbound::route_inbound_for_connection(
        &host,
        "remote.test",
        "example.test",
        connection,
        &raw,
    )
    .await
    .unwrap();
    crate::inbound::route_inbound_component(&host, "remote.test", connection, &raw)
        .await
        .unwrap();
    assert_eq!(*host.calls.lock().unwrap(), ["peer message", "message"]);
}

// Outbox bounces enter the same router, so this host also observes them.

const BOUNCER: &str = "alice@remote.test";

fn bounce(kind: &str, to: &str) -> String {
    format!(
        "<{kind} xmlns='jabber:client' type='error' id='b1' from='{BOUNCER}' to='{to}'>\
         <error type='cancel'><remote-server-not-found \
         xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></{kind}>"
    )
}

#[tokio::test]
async fn outbox_bounces_reach_local_users_through_the_inbound_router() {
    let host = Arc::new(Host::new(true, true));
    for kind in ["message", "presence"] {
        crate::inbound::route_outbox_bounce(&host, "remote.test", &bounce(kind, TO))
            .await
            .unwrap();
    }
    assert_eq!(*host.calls.lock().unwrap(), ["message", "presence"]);
}

#[tokio::test]
async fn outbox_bounces_to_rooms_channels_and_services_are_dropped() {
    let host = Arc::new(Host::new(true, true));
    for to in [
        "room@conference.example.test/nick",
        "channel@mix.example.test",
        "pubsub.example.test",
        "upload.example.test",
        "carol@elsewhere.test",
    ] {
        crate::inbound::route_outbox_bounce(&host, "remote.test", &bounce("message", to))
            .await
            .unwrap();
    }
    assert!(host.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_outbox_bounce_must_be_a_stanza_error() {
    let host = Arc::new(Host::new(true, true));
    let message = format!("<message xmlns='jabber:client' from='{BOUNCER}' to='{TO}'/>");
    assert!(
        crate::inbound::route_outbox_bounce(&host, "remote.test", &message)
            .await
            .is_err()
    );
    assert!(host.calls.lock().unwrap().is_empty());
}
