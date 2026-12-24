//! The server asks for an acknowledgement of what it sent and holds traffic back while the client
//! owes too many answers (XEP-0198 section 4).

use super::host::TestHost;
use crate::outbound::SmUnackedStanza;
use crate::protocol::ProtocolSession;
use crate::transport_clock::Instant;

fn send(session: &mut ProtocolSession<TestHost>, count: usize) {
    for _ in 0..count {
        session.sm.outbound_h = session.sm.outbound_h.wrapping_add(1);
        session
            .sm
            .unacked
            .push_back(SmUnackedStanza::plain("<message/>".to_owned()));
    }
}

async fn answer(session: &mut ProtocolSession<TestHost>, h: u32) {
    let xml = format!("<a xmlns='urn:xmpp:sm:3' h='{h}'/>");
    let document = roxmltree::Document::parse(&xml).unwrap();
    session
        .stream_management(document.root_element())
        .await
        .unwrap();
}

#[tokio::test]
async fn an_answered_request_is_followed_by_one_for_what_came_after_it() {
    let host = TestHost::new();
    let mut session = host.session();
    let now = Instant::now();
    send(&mut session, 1);
    assert_eq!(
        session.take_sm_ack_request(now),
        None,
        "no stream management"
    );

    session.sm.enabled = true;
    assert_eq!(
        session.take_sm_ack_request(now),
        Some("<r xmlns='urn:xmpp:sm:3'/>")
    );
    assert_eq!(session.sm_ack_requested_at(), Some(now));
    send(&mut session, 2);
    assert_eq!(session.take_sm_ack_request(now), None, "one is on the way");

    answer(&mut session, 1).await;
    assert_eq!(session.sm.unacked.len(), 2);
    assert!(session.take_sm_ack_request(now).is_some());
    answer(&mut session, 3).await;
    assert_eq!(session.sm_ack_requested_at(), None);
    assert_eq!(session.take_sm_ack_request(now), None, "nothing is owed");
    assert_eq!(
        session.liveness_probe(now).as_deref(),
        Some("<r xmlns='urn:xmpp:sm:3'/>")
    );
    assert_eq!(session.liveness_probe(now), None, "one is on the way");
}

#[tokio::test]
async fn queued_stanzas_wait_while_half_of_the_queue_is_unanswered() {
    let host = TestHost::new();
    let mut session = host.session();
    session.sm.enabled = true;
    let half = session
        .sm_runtime_policy
        .buffer
        .max_unacked_stanzas
        .div_ceil(2);
    send(&mut session, half - 1);
    assert!(session.sm_window_open());
    send(&mut session, 1);
    assert!(!session.sm_window_open());
    answer(&mut session, 1).await;
    assert!(session.sm_window_open());
}

#[tokio::test]
async fn a_client_without_stream_management_is_probed_with_a_ping() {
    let host = TestHost::new();
    let mut session = host.session();
    assert_eq!(session.liveness_probe(Instant::now()), None, "not bound");
    session.full_jid = Some("alice@example.test/phone".to_owned());
    let probe = session.liveness_probe(Instant::now()).unwrap();
    let document = roxmltree::Document::parse(&probe).unwrap();
    let iq = document.root_element();
    assert_eq!(iq.attribute("type"), Some("get"));
    assert_eq!(iq.attribute("to"), Some("alice@example.test/phone"));
    assert!(iq.attribute("id").is_some_and(|id| id.len() > 5));
    assert!(iq
        .children()
        .any(|child| child.has_tag_name(("urn:xmpp:ping", "ping"))));
}
