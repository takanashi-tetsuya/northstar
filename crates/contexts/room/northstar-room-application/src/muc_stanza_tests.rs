use crate::muc_service::SerializableMucOccupant;
use northstar_room_core::stanza::{
    add_muc_sender, add_muc_user_status, muc_occupant_id, muc_occupant_key,
    muc_presence_stanza_with_status, prepare_muc_nick, set_muc_occupant_id, valid_muc_nick,
};
use roxmltree::Document;

#[test]
fn occupant_ids_are_stable_and_scoped_to_a_room_secret() {
    let first = muc_occupant_id(&[7_u8; 32], "Alice@Example.test/phone");
    assert_eq!(
        first,
        muc_occupant_id(&[7_u8; 32], "alice@example.test/laptop")
    );
    assert_ne!(first, muc_occupant_id(&[8_u8; 32], "alice@example.test"));
    assert_eq!(first.len(), 64);
}

#[test]
fn authoritative_occupant_id_replaces_client_spoofing() {
    let stanza = set_muc_occupant_id(
        "<message><body>hello</body><occupant-id xmlns='urn:xmpp:occupant-id:0' id='spoofed'/></message>",
        "authoritative",
    );
    assert!(!stanza.contains("spoofed"));
    assert!(stanza.contains("id='authoritative'"));
    assert_eq!(stanza.matches("urn:xmpp:occupant-id:0").count(), 1);
}

#[test]
fn room_history_names_only_the_author_the_room_recorded() {
    // Rows from before the room removed the element on arrival can hold it.
    let stored = "<message><s:x xmlns:s='urn:northstar:muc:sender:0' jid='forged@example.test'/><body>hello</body></message>";
    let hidden = set_muc_occupant_id(stored, "authoritative");
    assert!(!hidden.contains("urn:northstar:muc:sender:0"), "{hidden}");
    let disclosed = add_muc_sender(&hidden, "alice@example.test/phone");
    assert!(!disclosed.contains("forged"));
    assert_eq!(disclosed.matches("urn:northstar:muc:sender:0").count(), 1);
    assert!(disclosed.contains("jid='alice@example.test'"));
}

#[test]
fn muc_removal_presence_carries_self_kick_and_occupant_identity() {
    let occupant = SerializableMucOccupant {
        full_jid: "alice@example.test/phone".to_owned(),
        room_jid: "room@conference.example.test".to_owned(),
        nick: "alice".to_owned(),
        affiliation: "member".to_owned(),
        role: "none".to_owned(),
        room_non_anonymous: false,
        occupant_id: "opaque-id".to_owned(),
        cluster_epoch: uuid::Uuid::new_v4(),
        connection_id: uuid::Uuid::new_v4(),
        federated_domain: None,
        sm_session_id: None,
        payload: String::new(),
    };
    let stanza = muc_presence_stanza_with_status(
        &occupant,
        &occupant.full_jid,
        true,
        true,
        false,
        Some("leave-1"),
        true,
        Some(307),
        Some("moderator"),
        Some("flooding"),
    );
    assert!(stanza.contains("<status code='110'/><status code='307'/>"));
    assert!(stanza.contains("<actor nick='moderator'/><reason>flooding</reason>"));
    assert!(stanza.contains("id='opaque-id'"));
}

#[test]
fn muc_status_insertion_handles_prefixed_self_closing_extensions() {
    let input = "<c:presence xmlns:c='jabber:client'><m:x xmlns:m='http://jabber.org/protocol/muc#user'/></c:presence>";
    let stanza = add_muc_user_status(input, 170);
    let document = Document::parse(&stanza).unwrap();
    let status = document
        .descendants()
        .find(|node| node.is_element() && node.tag_name().name() == "status")
        .unwrap();
    assert_eq!(
        status.tag_name().namespace(),
        Some("http://jabber.org/protocol/muc#user")
    );
    assert_eq!(status.attribute("code"), Some("170"));
    assert_eq!(
        document
            .descendants()
            .filter(|node| node.is_element() && node.tag_name().name() == "status")
            .count(),
        1
    );
}

#[test]
fn muc_occupant_keys_compare_with_the_precis_nickname_profile() {
    let upper = muc_occupant_key("ROOM@Conference.Example.test", "Nick");
    let lower = muc_occupant_key("room@conference.example.test", "nick");
    let spaced = muc_occupant_key("room@conference.example.test", "Nick ");
    let wide = muc_occupant_key(
        "room@conference.example.test",
        "\u{ff2e}\u{ff49}\u{ff43}\u{ff4b}",
    );
    assert_eq!(upper, "room@conference.example.test/nick");
    assert_eq!(lower, upper);
    assert_eq!(spaced, upper);
    assert_eq!(wide, upper);
    assert_ne!(
        muc_occupant_key("room@conference.example.test", "Nico"),
        upper
    );
}

#[test]
fn muc_nickname_preparation_normalizes_without_trimming_or_case_mapping() {
    assert_eq!(prepare_muc_nick("A\u{30a}").unwrap(), "\u{c5}");
    assert_eq!(prepare_muc_nick(" Nick ").unwrap(), " Nick ");
    assert_ne!(
        prepare_muc_nick("Nick").unwrap(),
        prepare_muc_nick("nick").unwrap()
    );
    assert!(!valid_muc_nick(""));
    assert!(!valid_muc_nick("bad\u{0007}nick"));
}
