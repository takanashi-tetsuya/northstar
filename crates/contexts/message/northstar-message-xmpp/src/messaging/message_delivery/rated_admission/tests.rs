use super::{abuse_stanza_error, apply_decision, MessageAdmissionStart};
use crate::test_support::{Event, Session, State, ACTOR, SENDER, TARGET};
use northstar_abuse_policy::admission_execution::BeginRequest;
use northstar_abuse_policy::{GuardError, WorkRequirement};
use northstar_stream::transport::Action;
use roxmltree::Document;
use std::cell::Cell;

#[test]
fn rated_refusals_drop_errors_without_changing_non_error_pow_replies() {
    let requirement = WorkRequirement {
        action: "message".into(),
        step: 1,
        work_factor: 100,
        max_work_factor: 100,
        hard_wait_seconds: 0,
        retry_after_seconds: 5,
        cooldown_seconds: 5,
        approximate_max_device_seconds: 1,
        notice: "test".into(),
    };
    for kind in ["error", "chat"] {
        let error = if kind == "error" {
            "<error type='cancel'><service-unavailable xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
        } else {
            ""
        };
        let raw = format!(
            "<message xmlns='jabber:client' from='alice@example.test/phone' to='bob@example.test' type='{kind}' id='test'><body>rated</body>{error}</message>"
        );
        let document = Document::parse(&raw).unwrap();
        let root = document.root_element();
        for decision in [
            MessageAdmissionStart::InProgress {
                requirement: requirement.clone(),
            },
            MessageAdmissionStart::Denied(GuardError::Required(requirement.clone())),
        ] {
            let limited = Cell::new(false);
            let mut lease = None;
            let action = apply_decision(root, decision, &mut lease, || limited.set(true));
            assert!(limited.get());
            assert!(lease.is_none());
            match (kind, action) {
                ("error", Some(Action::None)) => {}
                ("chat", Some(Action::Send(reply))) => {
                    assert_eq!(reply, abuse_stanza_error(root, &requirement));
                }
                _ => panic!("unexpected rated refusal for {kind}"),
            }
        }
    }
}

const RECEIPT: &str = "<received xmlns='urn:xmpp:receipts' id='earlier'/>";
const UNKNOWN: &str = "<unknown xmlns='urn:example:unknown'/>";

/// The admission that the handler asked for, and its answer.
async fn admission(
    refused: bool,
    kind: &str,
    to: &str,
    payload: &str,
) -> (BeginRequest, Vec<Event>, Action) {
    let session = Session::new(
        State {
            admission_conflict: refused,
            ..State::default()
        },
        true,
    );
    let client = format!(
        "<message xmlns='jabber:client' to='{to}' type='{kind}' id='one'>{payload}<origin-id xmlns='urn:xmpp:sid:0' id='origin'/></message>"
    );
    let routed = northstar_xml_builder::rewrite::set_from(&client, SENDER);
    let document = Document::parse(&routed).unwrap();
    let action = crate::messaging::message(&session, document.root_element(), &routed, &client)
        .await
        .unwrap();
    let mut events = session.host.state.events();
    let begin = events
        .iter()
        .position(|event| matches!(event, Event::Begin(..)))
        .unwrap_or_else(|| panic!("no admission for {client}"));
    let Event::Begin(request, _) = events.remove(begin) else {
        unreachable!()
    };
    (request, events, action)
}

#[tokio::test]
async fn a_message_without_an_admission_has_no_effect() {
    let error = "<error type='cancel'><service-unavailable xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>";
    for (kind, to, payload) in [
        ("chat", TARGET, UNKNOWN),
        ("chat", TARGET, ""),
        ("chat", TARGET, RECEIPT),
        ("normal", TARGET, "<store xmlns='urn:xmpp:hints'/>"),
        ("headline", TARGET, UNKNOWN),
        ("error", TARGET, error),
        ("chat", "carol@remote.test/phone", UNKNOWN),
        ("normal", "pubsub.example.test", UNKNOWN),
    ] {
        let (_, events, action) = admission(true, kind, to, payload).await;
        assert!(
            events.iter().all(|event| matches!(event, Event::Stage(_))),
            "{kind} to {to}: {events:?}"
        );
        match action {
            Action::None => assert_eq!(kind, "error"),
            Action::Send(reply) => assert!(reply.contains("<conflict "), "{reply}"),
            _ => panic!("unexpected action for {kind} to {to}"),
        }
    }
}

#[tokio::test]
async fn receipts_do_not_use_up_the_budget_for_writing() {
    let marker = "<received xmlns='urn:xmpp:chat-markers:0' id='earlier'/>";
    let written = [format!("user:{ACTOR}"), format!("behavior:{ACTOR}")];
    let receipts = [format!("receipts:{ACTOR}")];
    for (payload, receipt) in [
        (RECEIPT.to_owned(), true),
        (marker.to_owned(), true),
        (format!("{RECEIPT}{UNKNOWN}"), false),
        (format!("{RECEIPT}<body>text</body>"), false),
        (
            "<displayed xmlns='urn:xmpp:chat-markers:0' id='earlier'/>".to_owned(),
            false,
        ),
        (UNKNOWN.to_owned(), false),
    ] {
        let (request, _, action) = admission(false, "chat", TARGET, &payload).await;
        assert!(matches!(action, Action::None), "{payload}");
        assert_eq!(request.actors[0], "ip:192.0.2.1");
        let expected: &[String] = if receipt { &receipts } else { &written };
        assert_eq!(&request.actors[1..], expected, "{payload}");
        // A receipt leaves no record that would be kept for hours.
        let origin = (!receipt).then_some("origin");
        assert_eq!(request.origin_id.as_deref(), origin, "{payload}");
    }
}
