//! A password change and an account removal revoke the stream that asked for them, including its
//! durable XEP-0198 session. The client still receives the result.

use super::*;
use northstar_auth_application::account_teardown::FinalizeAccountDeletion;

/// The replies to one request on a stream with a durable session. A checkpoint of that session
/// fails in `TestHost`.
async fn replies(host: &Arc<TestHost>, payload: &str) -> Vec<String> {
    let mut session = host.session();
    session.authenticated = Some(
        northstar_auth_application::authentication::AuthenticatedAccount {
            id: Uuid::from_u128(303),
            username: "fixture".to_owned(),
            auth_generation: 2,
        },
    );
    session.full_jid = Some("fixture@example.test/captured".to_owned());
    session.registered_key = session.full_jid.clone();
    session.sm.enabled = true;
    session.sm.db_id = Some(Uuid::from_u128(304));
    let xml = format!("<query xmlns='jabber:iq:register'>{payload}</query>");
    let document = roxmltree::Document::parse(&xml).unwrap();
    let action = session
        .change_password("change", document.root_element())
        .await
        .unwrap();
    let Action::SendManyAndClose(replies) = session.count_handled_stanza(action).await.unwrap()
    else {
        panic!("the stream stays open")
    };
    assert_eq!(session.sm.inbound_h, 1);
    replies
}

#[tokio::test]
async fn a_password_change_is_confirmed_before_its_stream_ends() {
    let host = TestHost::new();
    let replies = replies(&host, "<password>correct-horse-battery</password>").await;
    assert_eq!(replies.len(), 1);
    assert!(replies[0].contains("type='result'") && replies[0].contains("id='change'"));
    assert_eq!(
        host.events.lock().unwrap().as_slice(),
        ["password changed", "older sessions revoked"]
    );
}

#[tokio::test]
async fn an_account_removal_is_answered_before_its_stream_ends() {
    for (outcome, answer) in [
        (FinalizeAccountDeletion::Deleted, "type='result'"),
        (FinalizeAccountDeletion::Pending, "type='result'"),
        (
            FinalizeAccountDeletion::CapacityBusy,
            "<resource-constraint",
        ),
    ] {
        let host = TestHost::new();
        *host.deletion.lock().unwrap() = outcome;
        let replies = replies(&host, "<remove/>").await;
        assert_eq!(replies.len(), 2);
        assert!(replies[0].contains(answer), "{outcome:?}: {}", replies[0]);
        assert!(replies[1].contains("<not-authorized"));
        assert_eq!(
            host.events.lock().unwrap().as_slice(),
            ["account quiesced", "deletion finalized"]
        );
    }
}
