//! A SASL2 attempt that fails for a reason other than its credential, such as
//! the login rate limit, a backend outage or an integrity failure, answers in
//! the SASL2 namespace and leaves no exchange state behind, so the client's
//! next `<authenticate/>` starts a fresh attempt.

use super::repository::AuthFault;
use super::*;
use base64::Engine;
use std::sync::Arc;

const DEVICE: &str = "67e55044-10b1-426f-9247-bb680e5fe0c8";

fn encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn fast_authenticate() -> String {
    let mut response = b"fixture\0".to_vec();
    response.extend_from_slice(&[0x42; 32]);
    format!(
        "<authenticate xmlns='urn:xmpp:sasl:2' mechanism='HT-SHA-256-NONE'><initial-response>{}</initial-response><user-agent id='{DEVICE}'/><fast xmlns='urn:xmpp:fast:0' count='1'/></authenticate>",
        encode(&response)
    )
}

fn plain_authenticate() -> String {
    format!(
        "<authenticate xmlns='urn:xmpp:sasl:2' mechanism='PLAIN'><initial-response>{}</initial-response><user-agent id='{DEVICE}'/></authenticate>",
        encode(b"\0fixture\0correct-horse-battery")
    )
}

fn host_with(fault: AuthFault) -> Arc<TestHost> {
    let host = TestHost::recording_authentication();
    *host.repository.auth_fault.lock().unwrap() = fault;
    host
}

async fn attempt(session: &mut ProtocolSession<TestHost>, xml: &str) -> String {
    let document = roxmltree::Document::parse(xml).unwrap();
    let Action::Send(reply) = session
        .authenticate2(document.root_element())
        .await
        .unwrap()
    else {
        panic!("a SASL2 attempt must answer with one element");
    };
    reply
}

/// The attempt failed in the SASL2 namespace with `condition`, nothing of
/// the exchange survived, and a second attempt is not refused as a
/// malformed overlapping exchange.
async fn assert_clean_sasl2_failure(
    host: &Arc<TestHost>,
    xml: &str,
    condition: &str,
    text: Option<&str>,
) {
    let mut session = host.session();
    session.negotiation.open(Some("fixture".to_owned()), None);
    let reply = attempt(&mut session, xml).await;
    assert_eq!(
        reply,
        crate::wire::sasl2::failure_xml(condition, text),
        "{xml}"
    );
    assert!(
        !reply.contains("urn:ietf:params:xml:ns:xmpp-sasl'><"),
        "{reply}"
    );
    assert!(session.authenticated.is_none());
    assert!(session.sasl_state.is_none());
    assert!(session.sasl2_state.is_none());
    assert!(session.sasl_scram_fence.is_none());

    let retry = attempt(&mut session, xml).await;
    assert_ne!(
        retry,
        crate::wire::sasl2::failure_xml("malformed-request", None),
        "a failed SASL2 attempt left its exchange open"
    );
    assert_eq!(retry, reply);
}

#[tokio::test]
async fn a_rate_limited_fast_attempt_fails_in_the_sasl2_namespace() {
    let host = host_with(AuthFault::RateLimited);
    assert_clean_sasl2_failure(
        &host,
        &fast_authenticate(),
        "temporary-auth-failure",
        Some("login rate limit active; retry after cooldown"),
    )
    .await;
}

#[tokio::test]
async fn a_fast_attempt_whose_abuse_state_is_unavailable_fails_in_the_sasl2_namespace() {
    let host = host_with(AuthFault::AbuseBackend);
    assert_clean_sasl2_failure(&host, &fast_authenticate(), "temporary-auth-failure", None).await;
}

#[tokio::test]
async fn a_rate_limited_sasl2_password_attempt_fails_in_the_sasl2_namespace() {
    let host = host_with(AuthFault::RateLimited);
    assert_clean_sasl2_failure(
        &host,
        &plain_authenticate(),
        "temporary-auth-failure",
        Some("login rate limit active; retry after cooldown"),
    )
    .await;
}

#[tokio::test]
async fn a_sasl2_password_attempt_whose_abuse_state_is_unavailable_fails_in_the_sasl2_namespace() {
    let host = host_with(AuthFault::AbuseBackend);
    assert_clean_sasl2_failure(&host, &plain_authenticate(), "temporary-auth-failure", None).await;
}

#[tokio::test]
async fn a_sasl2_credential_integrity_failure_clears_the_exchange() {
    let host = host_with(AuthFault::CredentialIntegrity);
    assert_clean_sasl2_failure(&host, &plain_authenticate(), "temporary-auth-failure", None).await;
}

#[tokio::test]
async fn a_legacy_credential_integrity_failure_keeps_the_rfc_6120_namespace() {
    let host = host_with(AuthFault::CredentialIntegrity);
    let mut session = host.session();
    session.negotiation.open(Some("fixture".to_owned()), None);
    let xml = format!(
        "<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>{}</auth>",
        encode(b"\0fixture\0correct-horse-battery")
    );
    let document = roxmltree::Document::parse(&xml).unwrap();
    let Action::Send(reply) = session.authenticate(document.root_element()).await.unwrap() else {
        panic!("a SASL attempt must answer with one element");
    };
    assert!(
        reply.starts_with("<failure xmlns='urn:ietf:params:xml:ns:xmpp-sasl'")
            || reply.starts_with("<failure xmlns=\"urn:ietf:params:xml:ns:xmpp-sasl\""),
        "{reply}"
    );
    assert!(reply.contains("temporary-auth-failure"), "{reply}");
    assert!(session.sasl_state.is_none());
    assert!(session.sasl2_state.is_none());
}
