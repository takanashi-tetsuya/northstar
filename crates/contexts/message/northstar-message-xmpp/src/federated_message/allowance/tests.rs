use super::*;
use crate::federated_message::route_inbound_message;
use crate::test_support::{Event, Host, State, RECIPIENT, TARGET};
use northstar_federation_core::InboundMessageOrigin;
use roxmltree::Document;

const STRANGER: Sender<'_> = Sender::Stranger {
    domain: "remote.test",
};
const OTHER_STRANGER: Sender<'_> = Sender::Stranger {
    domain: "other.test",
};
const SERVICE: Sender<'_> = Sender::Service {
    domain: "remote.test",
};
const CONTACT_SENDER: Sender<'_> = Sender::Contact("alice@remote.test");
const SMALL: Cost = Cost {
    weight: MESSAGE_WEIGHT,
    bytes: 500,
};

/// How many of `attempts` equal messages are let through at `now`.
fn admitted(
    allowance: &FederatedMessageAllowance,
    recipient: Uuid,
    sender: Sender<'_>,
    cost: Cost,
    attempts: usize,
    now: Instant,
) -> usize {
    (0..attempts)
        .filter(|_| allowance.admit(recipient, sender, cost, now))
        .count()
}

#[test]
fn strangers_share_the_allowance_of_a_recipient() {
    let allowance = FederatedMessageAllowance::default();
    let now = Instant::now();
    // One domain does not get all of it.
    assert_eq!(
        admitted(&allowance, RECIPIENT, STRANGER, SMALL, 200, now),
        150
    );
    assert_eq!(
        admitted(&allowance, RECIPIENT, OTHER_STRANGER, SMALL, 100, now),
        50
    );

    // Neither another recipient nor a contact of this one is concerned.
    assert!(allowance.admit(Uuid::from_u128(99), STRANGER, SMALL, now));
    assert!(allowance.admit(RECIPIENT, CONTACT_SENDER, SMALL, now));

    let late = now + WINDOW - Duration::from_secs(1);
    assert!(!allowance.admit(RECIPIENT, STRANGER, SMALL, late));
    assert!(allowance.admit(RECIPIENT, STRANGER, SMALL, now + WINDOW));
}

#[test]
fn a_domain_reaches_a_limited_number_of_strangers() {
    let allowance = FederatedMessageAllowance::default();
    let now = Instant::now();
    let reached = (0..3_000)
        .filter(|id| allowance.admit(Uuid::from_u128(*id), STRANGER, SMALL, now))
        .count();
    assert_eq!(reached, 2_000);
    // The refused messages did not use up the allowance of their recipients.
    let last = Uuid::from_u128(2_999);
    assert_eq!(
        admitted(&allowance, last, OTHER_STRANGER, SMALL, 300, now),
        150
    );
}

#[test]
fn a_contact_may_send_a_long_queue_at_once() {
    let allowance = FederatedMessageAllowance::default();
    let now = Instant::now();
    assert_eq!(
        admitted(&allowance, RECIPIENT, CONTACT_SENDER, SMALL, 4_000, now),
        3_600
    );
    let other = Sender::Contact("carol@remote.test");
    assert!(allowance.admit(RECIPIENT, other, SMALL, now));
}

#[test]
fn large_messages_are_limited_by_their_size() {
    let allowance = FederatedMessageAllowance::default();
    let now = Instant::now();
    let large = Cost {
        weight: MESSAGE_WEIGHT,
        bytes: MIB,
    };
    assert_eq!(admitted(&allowance, RECIPIENT, STRANGER, large, 20, now), 6);
    assert_eq!(
        admitted(&allowance, RECIPIENT, OTHER_STRANGER, large, 20, now),
        2
    );
    assert_eq!(
        admitted(&allowance, RECIPIENT, CONTACT_SENDER, large, 100, now),
        64
    );
    assert_eq!(
        admitted(&allowance, RECIPIENT, SERVICE, large, 100, now),
        16
    );
}

#[test]
fn one_domain_does_not_use_up_what_all_services_and_archives_share() {
    let allowance = FederatedMessageAllowance::default();
    let now = Instant::now();
    let names = [
        "one.test",
        "two.test",
        "three.test",
        "four.test",
        "five.test",
    ];
    let services = names.map(|domain| {
        let sender = Sender::Service { domain };
        admitted(&allowance, RECIPIENT, sender, SMALL, 4_000, now)
    });
    assert_eq!(services, [3_600, 3_600, 0, 0, 0]);
    let archives = names.map(|domain| {
        let sender = Sender::Archive {
            domain,
            known: false,
        };
        admitted(&allowance, RECIPIENT, sender, SMALL, 40_000, now)
    });
    assert_eq!(archives, [36_000, 36_000, 36_000, 36_000, 0]);
    // The room that the client is in does not depend on what others send.
    let joined = Sender::Archive {
        domain: "five.test",
        known: true,
    };
    assert_eq!(
        admitted(&allowance, RECIPIENT, joined, SMALL, 40_000, now),
        36_000
    );
}

#[test]
fn signals_weigh_less_but_are_not_free() {
    let cost = |raw: &str| {
        let document = Document::parse(raw).unwrap();
        Cost::of(document.root_element(), raw.len()).weight
    };
    for signal in [
        "<message type='chat'><composing xmlns='http://jabber.org/protocol/chatstates'/></message>",
        "<message><received xmlns='urn:xmpp:receipts' id='1'/></message>",
        "<message type='error'><body>returned</body><error type='cancel'/></message>",
    ] {
        assert_eq!(cost(signal), SIGNAL_WEIGHT, "{signal}");
    }
    for message in [
        "<message type='chat'><body>hello</body><active xmlns='http://jabber.org/protocol/chatstates'/></message>",
        "<message><body>hello</body><no-store xmlns='urn:xmpp:hints'/></message>",
        "<message><unknown xmlns='test:payload'/></message>",
        // This one waits for a recipient who is offline.
        "<message><received xmlns='urn:xmpp:receipts' id='1'/><store xmlns='urn:xmpp:hints'/></message>",
    ] {
        assert_eq!(cost(message), MESSAGE_WEIGHT, "{message}");
    }

    let allowance = FederatedMessageAllowance::default();
    let now = Instant::now();
    let signal = Cost {
        weight: SIGNAL_WEIGHT,
        bytes: 200,
    };
    assert_eq!(
        admitted(&allowance, RECIPIENT, STRANGER, signal, 3_000, now),
        1_500
    );
}

#[test]
fn invented_names_do_not_displace_other_counters() {
    let allowance = FederatedMessageAllowance::with_capacity(4);
    let now = Instant::now();
    assert_eq!(
        admitted(&allowance, RECIPIENT, CONTACT_SENDER, SMALL, 3_600, now),
        3_600
    );
    assert_eq!(
        admitted(&allowance, RECIPIENT, STRANGER, SMALL, 150, now),
        150
    );
    assert_eq!(
        admitted(&allowance, RECIPIENT, OTHER_STRANGER, SMALL, 50, now),
        50
    );
    for number in 0..100_u128 {
        let domain = format!("invented-{number}.test");
        let stranger = Sender::Stranger { domain: &domain };
        assert!(allowance.admit(Uuid::from_u128(1_000 + number), stranger, SMALL, now));
    }
    assert!(!allowance.admit(RECIPIENT, CONTACT_SENDER, SMALL, now));
    assert!(!allowance.admit(RECIPIENT, STRANGER, SMALL, now));
    let counters = allowance.lock();
    assert!(counters.tables.iter().all(|table| table.len() <= 4));
}

#[test]
fn refusals_are_logged_once_a_minute() {
    let allowance = FederatedMessageAllowance::default();
    let now = Instant::now();
    assert_eq!(allowance.note_refusal(now), Some(1));
    for second in 1..60 {
        let later = now + Duration::from_secs(second);
        assert_eq!(allowance.note_refusal(later), None);
    }
    assert_eq!(allowance.note_refusal(now + LOG_INTERVAL), Some(60));
}

const FROM: &str = "alice@remote.test/phone";
const PHONE: &str = "bob@example.test/phone";
const EVENT: &str = "<event xmlns='http://jabber.org/protocol/pubsub#event'>\
    <items node='news'><item id='1'/></items></event>";

async fn sender_of(host: &Host, raw: &str, address: &str, to: &str) -> Option<String> {
    let document = Document::parse(raw).unwrap();
    identify(
        host,
        document.root_element(),
        address,
        "remote.test",
        to,
        RECIPIENT,
    )
    .await
    .unwrap()
    .map(|sender| format!("{sender:?}"))
}

fn name(sender: Sender<'_>) -> Option<String> {
    Some(format!("{sender:?}"))
}

#[tokio::test]
async fn the_account_of_the_recipient_tells_who_a_sender_is() {
    let host = Host::new(State {
        contact: Some("alice@remote.test"),
        ..State::default()
    });
    let chat = "<message type='chat'><body>hello</body></message>";
    assert_eq!(
        sender_of(&host, chat, "alice@remote.test", TARGET).await,
        name(CONTACT_SENDER)
    );
    assert_eq!(
        sender_of(&host, chat, "mallory@remote.test", TARGET).await,
        name(STRANGER)
    );

    let notification = format!("<message type='headline'>{EVENT}</message>");
    assert_eq!(
        sender_of(&host, &notification, "news.remote.test", TARGET).await,
        name(SERVICE)
    );
    // A text beside the event is a message like any other.
    let text = format!("<message type='headline'>{EVENT}<body>buy</body></message>");
    assert_eq!(
        sender_of(&host, &text, "news.remote.test", TARGET).await,
        name(STRANGER)
    );
}

#[tokio::test]
async fn reading_an_archive_does_not_use_up_the_allowance_for_messages() {
    let host = Host::new(State::default());
    let page = "<message><result xmlns='urn:xmpp:mam:2' queryid='q'><forwarded xmlns='urn:xmpp:forward:0'/></result></message>";
    let room = "room@conference.remote.test";
    let archive = |known| Sender::Archive {
        domain: "remote.test",
        known,
    };
    assert_eq!(
        sender_of(&host, page, room, PHONE).await,
        name(archive(false))
    );
    let text = page.replace("</message>", "<body>buy</body></message>");
    assert_eq!(sender_of(&host, &text, room, PHONE).await, name(STRANGER));

    let allowance = FederatedMessageAllowance::default();
    let now = Instant::now();
    assert_eq!(
        admitted(&allowance, RECIPIENT, archive(false), SMALL, 40_000, now),
        36_000
    );
    assert!(allowance.admit(RECIPIENT, STRANGER, SMALL, now));

    host.state.sessions[0]
        .1
        .directed_presence
        .insert(format!("{room}/Bob"));
    assert_eq!(
        sender_of(&host, page, room, PHONE).await,
        name(archive(true))
    );
}

#[tokio::test]
async fn joined_rooms_are_told_apart_by_the_presence_of_the_client() {
    let room = "room@conference.remote.test";
    let host = Host::new(State::default());
    host.state.sessions[0]
        .1
        .directed_presence
        .insert(format!("{room}/Bob"));
    let groupchat = "<message type='groupchat'><body>hello</body></message>";
    let private = "<message type='chat'><body>hello</body></message>";
    assert_eq!(sender_of(&host, groupchat, room, PHONE).await, None);
    assert_eq!(
        sender_of(&host, private, room, PHONE).await,
        name(Sender::Contact(room))
    );
    // The other client of the account has not joined, and neither has
    // anybody joined the other room.
    let tablet = "bob@example.test/tablet";
    assert_eq!(
        sender_of(&host, groupchat, room, tablet).await,
        name(STRANGER)
    );
    assert_eq!(
        sender_of(&host, groupchat, "other@conference.remote.test", PHONE).await,
        name(STRANGER)
    );
    assert_eq!(
        sender_of(&host, groupchat, room, "bob@example.test/elsewhere").await,
        name(Sender::DistantRoom {
            domain: "remote.test"
        })
    );
}

async fn deliver(host: &Host, origin: InboundMessageOrigin, kind: &str) -> Option<String> {
    let raw = format!(
        "<message xmlns='jabber:client' from='{FROM}' to='{TARGET}' type='{kind}'><body>hello</body></message>"
    );
    let document = Document::parse(&raw).unwrap();
    route_inbound_message(
        host,
        document.root_element(),
        &raw,
        FROM,
        TARGET,
        "remote.test",
        origin,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn a_message_over_the_allowance_is_refused_before_it_is_stored() {
    let host = Host::new(State::default());
    let now = Instant::now();
    let used = admitted(
        host.federated_message_allowance(),
        RECIPIENT,
        STRANGER,
        SMALL,
        149,
        now,
    );
    assert_eq!(used, 149);
    assert_eq!(
        deliver(&host, InboundMessageOrigin::Peer, "chat").await,
        None
    );
    assert!(host.state.committed.lock().unwrap().take().is_some());
    host.state.events();

    let refusal = deliver(&host, InboundMessageOrigin::Peer, "chat")
        .await
        .expect("a refusal");
    let refusal = Document::parse(&refusal).unwrap();
    let error = refusal
        .descendants()
        .find(|node| node.has_tag_name(("jabber:client", "error")))
        .unwrap();
    assert_eq!(error.attribute("type"), Some("wait"));
    assert!(error.children().any(|condition| {
        condition.has_tag_name(("urn:ietf:params:xml:ns:xmpp-stanzas", "resource-constraint"))
    }));
    assert!(host.state.committed.lock().unwrap().is_none());
    assert_eq!(
        host.state
            .events()
            .iter()
            .filter(|event| **event == Event::Refused)
            .count(),
        1
    );

    // What this server builds itself and what its components send is not
    // traffic of another server.
    assert_eq!(
        deliver(&host, InboundMessageOrigin::Own, "chat").await,
        None
    );
    assert!(host.state.committed.lock().unwrap().is_some());
}
