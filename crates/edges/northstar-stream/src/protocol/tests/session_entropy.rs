//! A session's connection id and the resource the server assigns come from
//! the host's `SessionEntropy` (C10-05).

use super::*;
use std::sync::Arc;

/// Fills every requested byte with one value.
struct Constant(u8);

impl northstar_auth_core::CredentialEntropy for Constant {
    fn fill(&self, bytes: &mut [u8]) {
        bytes.fill(self.0);
    }
}

/// A host whose session entropy repeats `0x5a`, and which has MAM off so a
/// Bind2 success needs no archive metadata.
fn constant_host() -> Arc<TestHost> {
    let mut host = TestHost::with_auth_profile(false, false);
    Arc::get_mut(&mut host).unwrap().entropy =
        northstar_session_core::SessionEntropy::new(Arc::new(Constant(0x5a)));
    host
}

#[test]
fn a_new_session_takes_its_connection_id_from_the_host() {
    let host = constant_host();
    let (sender, _receiver) = tokio::sync::mpsc::channel(4);
    let session = ProtocolSession::new(
        Arc::clone(&host),
        crate::outbound::OutboundSender::new(sender),
        true,
        ClientTransport::Bosh,
        None,
        "192.0.2.8".parse().unwrap(),
    );
    // Sixteen 0x5a bytes with the version 4 and RFC 4122 variant bits set.
    assert_eq!(
        session.connection_id.to_string(),
        "5a5a5a5a-5a5a-4a5a-9a5a-5a5a5a5a5a5a"
    );
}

#[tokio::test]
async fn bind2_appends_the_drawn_resource_to_the_client_tag() {
    let host = constant_host();
    let mut session = host.session();
    let user = prepare_inline_bind2(&mut session);
    let action = session.complete_sasl2(user, None, false).await.unwrap();
    let Action::SendManyThenActivate(replies) = action else {
        panic!("Bind 2 must return a sealed success");
    };
    assert_eq!(
        session.full_jid.as_deref(),
        Some("fixture@example.test/captured/5a5a5a5a5a5a4a5a9a5a5a5a5a5a5a5a")
    );
    let (bytes, holder) = replies.into_parts();
    holder.recording().unwrap();
    let owner = holder
        .write(bytes[0].clone(), |_| async { Ok(()) })
        .await
        .unwrap();
    assert!(
        session
            .publish_committed_authentication_and_route(owner)
            .await
    );
    session.finalize().await;
}
