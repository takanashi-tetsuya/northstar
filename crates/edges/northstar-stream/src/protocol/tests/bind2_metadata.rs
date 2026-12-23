//! Bind2 MAM metadata comes from a snapshot taken after the binding commits
//! (C8-13).

use super::*;
use std::sync::atomic::Ordering;
use std::sync::Arc;

fn events(host: &TestHost) -> Vec<&'static str> {
    host.events.lock().unwrap().clone()
}

#[tokio::test]
async fn a_failed_metadata_read_after_the_binding_commits_closes_the_stream() {
    let host = TestHost::new();
    host.repository.archive_fault.store(true, Ordering::SeqCst);
    let mut session = host.session();
    let user = prepare_inline_bind2(&mut session);

    let action = session.complete_sasl2(user, None, false).await.unwrap();

    // The binding's credential effects persist, so no SASL failure is sent.
    assert!(matches!(action, Action::Close));
    assert_eq!(
        events(&host),
        ["bind reserved", "bind finalized", "archive boundaries"]
    );
    assert!(session.sasl_state.is_none());
    assert!(!session.bind2_mam_catchup);
    session.finalize().await;
}

#[tokio::test]
async fn an_inline_resume_never_reads_the_metadata_of_its_unused_bind2() {
    use crate::wire::sasl2::{parse_authenticate, Sasl2Context};
    let mut host = TestHost::new();
    Arc::get_mut(&mut host).unwrap().resume_success = true;
    // A metadata read would fail; the resume must not depend on it.
    host.repository.archive_fault.store(true, Ordering::SeqCst);
    let mut session = host.session();
    let document = roxmltree::Document::parse(concat!(
        "<authenticate xmlns='urn:xmpp:sasl:2' mechanism='PLAIN'>",
        "<resume xmlns='urn:xmpp:sm:3' previd='AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8' h='3'/>",
        "<bind xmlns='urn:xmpp:bind:0'><tag>captured</tag></bind>",
        "</authenticate>"
    ))
    .unwrap();
    session.sasl2_state = Some(Sasl2Context {
        request: parse_authenticate(document.root_element()).unwrap(),
        fast_should_rotate: false,
        awaiting_initial_response: false,
        fast_token: None,
        fast_invalidate: false,
        authenticated_generation: Some(2),
        inherited_fast_chain: None,
    });
    let user = northstar_auth_application::authentication::AuthenticatedAccount {
        id: Uuid::from_u128(303),
        username: "fixture".to_owned(),
        auth_generation: 2,
    };

    let action = session.complete_sasl2(user, None, false).await.unwrap();

    let Action::Resume(payload) = action else {
        panic!("the inline resume must succeed without Bind2 metadata");
    };
    assert_eq!(
        roxmltree::Document::parse(payload.control())
            .unwrap()
            .root_element()
            .tag_name()
            .name(),
        "success"
    );
    assert_eq!(
        host.repository
            .archive_boundary_calls
            .load(Ordering::SeqCst),
        0
    );
    assert!(!events(&host).contains(&"archive boundaries"));

    // The roster catches up from the version the old stream had received.
    // Until it did, a live push waits instead of closing the connection.
    assert_eq!(
        *host.resumed_rosters.lock().unwrap(),
        [(Some(41), Some("fixture@example.test/captured".to_owned()))]
    );
    let annotations = std::sync::atomic::AtomicBool::new(false);
    assert_eq!(
        session.roster_sync.route(
            &session.roster_requested,
            &annotations,
            43,
            "<iq/>".to_owned(),
            None,
            |_| panic!("a push must not overtake the missed changes"),
        ),
        northstar_roster_core::RosterPushDisposition::Buffered
    );
}
