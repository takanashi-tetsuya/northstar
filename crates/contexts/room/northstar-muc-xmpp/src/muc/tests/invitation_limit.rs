use super::*;
use crate::muc::message::{handle_muc_invitation, MAX_INVITATIONS_PER_MESSAGE};

/// Every invitation has an address that cannot be parsed, so that a message
/// which is not refused for their number fails at the first one instead.
fn message(from: &str, invitations: usize) -> String {
    format!(
        "<message from='{from}' to='{ROOM_JID}'>\
         <x xmlns='http://jabber.org/protocol/muc#user'>{}</x>\
         <x xmlns='http://jabber.org/protocol/muc#user'><invite to='@'/></x></message>",
        "<invite to='@'/>".repeat(invitations - 1)
    )
}

fn error_of(reply: &str) -> (String, String) {
    let document = roxmltree::Document::parse(reply).unwrap();
    let error = document
        .root_element()
        .children()
        .find(|node| node.tag_name().name() == "error")
        .unwrap();
    (
        error.attribute("type").unwrap().to_owned(),
        error
            .first_element_child()
            .unwrap()
            .tag_name()
            .name()
            .to_owned(),
    )
}

#[test]
fn a_message_with_too_many_invitations_is_refused_as_a_whole() {
    for (invitations, condition) in [
        (MAX_INVITATIONS_PER_MESSAGE, "jid-malformed"),
        (MAX_INVITATIONS_PER_MESSAGE + 1, "not-acceptable"),
    ] {
        let expected = ("modify".to_owned(), condition.to_owned());

        let session = Session::new(Admission::Stored, false);
        let raw = message(SENDER, invitations);
        let document = roxmltree::Document::parse(&raw).unwrap();
        let facts = session.host.muc_time_sources().prepare_request();
        let action = ready(handle_muc_invitation(
            &session,
            document.root_element(),
            &raw,
            SENDER,
            ROOM_JID.to_owned(),
            &occupant("Alice", SENDER),
            facts,
        ))
        .unwrap();
        let MucAction::Send(reply) = action else {
            panic!("{invitations} local invitations were not answered");
        };
        assert_eq!(error_of(&reply), expected, "{invitations} local");

        let mut session = Session::new(Admission::Stored, false);
        session.host.federated = true;
        session
            .host
            .state
            .remote_actor
            .store(true, Ordering::Relaxed);
        let raw = message(REMOTE_SENDER, invitations);
        let document = roxmltree::Document::parse(&raw).unwrap();
        let reply = ready(crate::federated_muc::federated_muc_message(
            &session.host,
            "remote.test",
            CONNECTION_ID,
            document.root_element(),
            &raw,
        ))
        .unwrap()
        .unwrap_or_else(|| panic!("{invitations} federated invitations were not answered"));
        assert_eq!(error_of(&reply), expected, "{invitations} federated");
        assert!(!session
            .host
            .state
            .events()
            .iter()
            .any(|event| matches!(event, Event::Deliver(..) | Event::Wake(_))));
    }
}
