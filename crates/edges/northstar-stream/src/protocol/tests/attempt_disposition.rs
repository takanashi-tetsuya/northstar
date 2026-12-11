//! One stream-identity check and one abuse charge rule for every SASL profile
//! and FAST (C8-05, C8-18).

use super::*;
use base64::Engine;
use std::sync::Arc;

const DEVICE: &str = "67e55044-10b1-426f-9247-bb680e5fe0c8";

fn encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn plain_response(username: &str) -> String {
    encode(format!("\0{username}\0correct-horse-battery").as_bytes())
}

fn fast_response(username: &str) -> String {
    let mut response = format!("{username}\0").into_bytes();
    response.extend_from_slice(&[0x42; 32]);
    encode(&response)
}

fn session_from(host: &Arc<TestHost>, from: Option<&str>) -> ProtocolSession<TestHost> {
    let mut session = host.session();
    session.negotiation.open(from.map(str::to_owned), None);
    session
}

fn events(host: &TestHost) -> Vec<&'static str> {
    host.events.lock().unwrap().clone()
}

fn reply(action: Action) -> String {
    let Action::Send(reply) = action else {
        panic!("an authentication attempt must answer with one element");
    };
    reply
}

async fn legacy_plain(from: Option<&str>) -> (Arc<TestHost>, ProtocolSession<TestHost>, String) {
    let host = TestHost::recording_authentication();
    let mut session = session_from(&host, from);
    let xml = format!(
        "<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>{}</auth>",
        plain_response("fixture")
    );
    let document = roxmltree::Document::parse(&xml).unwrap();
    let action = session.authenticate(document.root_element()).await.unwrap();
    (host, session, reply(action))
}

async fn sasl2(
    host: &Arc<TestHost>,
    from: &str,
    mechanism: &str,
    response: String,
    fast: bool,
) -> (ProtocolSession<TestHost>, String) {
    let mut session = session_from(host, Some(from));
    let fast = if fast {
        "<fast xmlns='urn:xmpp:fast:0' count='1'/>"
    } else {
        ""
    };
    let xml = format!(
        "<authenticate xmlns='urn:xmpp:sasl:2' mechanism='{mechanism}'><initial-response>{response}</initial-response><user-agent id='{DEVICE}'/>{fast}</authenticate>"
    );
    let document = roxmltree::Document::parse(&xml).unwrap();
    let action = session
        .authenticate2(document.root_element())
        .await
        .unwrap();
    (session, reply(action))
}

#[tokio::test]
async fn legacy_sasl_authenticates_a_matching_or_absent_stream_identity() {
    for from in [None, Some("fixture")] {
        let (host, session, reply) = legacy_plain(from).await;
        assert!(reply.starts_with("<success"), "{from:?}: {reply}");
        assert!(session.authenticated.is_some(), "{from:?}");
        assert_eq!(
            events(&host),
            ["advance_requirement", "authenticate_plain"],
            "{from:?}"
        );
    }
}

#[tokio::test]
async fn legacy_sasl_refuses_a_mismatched_identity_before_its_credential_command() {
    let (host, session, reply) = legacy_plain(Some("mallory")).await;
    assert!(
        reply.contains("urn:ietf:params:xml:ns:xmpp-sasl") && reply.contains("<not-authorized"),
        "{reply}"
    );
    assert!(session.authenticated.is_none());
    assert!(session.sasl_state.is_none());
    // The password never reached the credential command, which would have
    // recorded a login or upgraded the stored verifier, and the attempt was
    // charged exactly once.
    assert_eq!(events(&host), ["advance_requirement", "record_failure"]);
}

#[tokio::test]
async fn sasl2_refuses_a_mismatched_identity_before_its_credential_command() {
    let host = TestHost::recording_authentication();
    let (session, reply) = sasl2(&host, "mallory", "PLAIN", plain_response("fixture"), false).await;
    assert_eq!(
        reply,
        crate::wire::sasl2::failure_xml("not-authorized", None)
    );
    assert!(session.authenticated.is_none());
    assert!(session.sasl2_state.is_none());
    assert!(session.user_agent_id.is_none());
    assert_eq!(
        events(&host),
        [
            "authentication timer",
            "advance_requirement",
            "record_failure"
        ]
    );
}

#[tokio::test]
async fn fast_charges_a_mismatched_identity_without_consulting_the_token() {
    let host = TestHost::recording_authentication();
    let (session, reply) = sasl2(
        &host,
        "mallory",
        "HT-SHA-256-NONE",
        fast_response("fixture"),
        true,
    )
    .await;
    assert_eq!(
        reply,
        crate::wire::sasl2::failure_xml("not-authorized", None)
    );
    assert!(session.authenticated.is_none());
    assert_eq!(
        events(&host),
        [
            "authentication timer",
            "advance_requirement",
            "record_failure"
        ]
    );
}

#[tokio::test]
async fn a_fast_proof_without_a_live_token_asks_for_the_password_and_is_charged() {
    let host = TestHost::recording_authentication();
    let (session, reply) = sasl2(
        &host,
        "fixture",
        "HT-SHA-256-NONE",
        fast_response("fixture"),
        true,
    )
    .await;
    assert_eq!(
        reply,
        crate::wire::sasl2::failure_xml("credentials-expired", None)
    );
    assert!(session.authenticated.is_none());
    // An unknown account reads the same, so the refusal must cost the same.
    assert_eq!(
        events(&host),
        [
            "authentication timer",
            "advance_requirement",
            "authenticate_fast",
            "record_failure"
        ]
    );
}

#[tokio::test]
async fn a_fast_proof_without_a_count_is_refused_before_any_port_call() {
    let host = TestHost::recording_authentication();
    let mut session = session_from(&host, Some("fixture"));
    let xml = format!(
        "<authenticate xmlns='urn:xmpp:sasl:2' mechanism='HT-SHA-256-NONE'><initial-response>{}</initial-response><user-agent id='{DEVICE}'/><fast xmlns='urn:xmpp:fast:0'/></authenticate>",
        fast_response("fixture")
    );
    let document = roxmltree::Document::parse(&xml).unwrap();
    let action = session
        .authenticate2(document.root_element())
        .await
        .unwrap();
    assert_eq!(
        reply(action),
        crate::wire::sasl2::failure_xml("malformed-request", None)
    );
    assert!(session.authenticated.is_none());
    assert!(session.sasl2_state.is_none());
    assert_eq!(events(&host), ["authentication timer"]);
}
