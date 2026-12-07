//! The rules that need no database.

use super::*;

#[test]
fn durable_message_retries_keep_one_authoritative_identity() {
    let outbox_id = Uuid::from_u128(0x1234);
    let input = "<message from='Alice@Example.COM/Phone' to='bob@remote.test'><stanza-id xmlns='urn:xmpp:sid:0' by='alice@example.com' id='forged'/><stanza-id xmlns='urn:xmpp:sid:0' by='mallory@example.com' id='same-domain-forged'/><stanza-id xmlns='urn:xmpp:sid:0' by='remote.test' id='peer-id'/><body>hello</body></message>";

    let first =
        durable_federation_stanza(input, outbox_id, FederationStanzaIdentity::ServerAssigned)
            .unwrap();
    let retry =
        durable_federation_stanza(input, outbox_id, FederationStanzaIdentity::ServerAssigned)
            .unwrap();
    assert_eq!(first, retry, "the same outbox row must retry identically");

    let document = roxmltree::Document::parse(&first).unwrap();
    let ids = document
        .root_element()
        .children()
        .filter(|child| {
            child.is_element()
                && child.tag_name().namespace() == Some("urn:xmpp:sid:0")
                && child.tag_name().name() == "stanza-id"
        })
        .map(|child| {
            (
                child.attribute("by").unwrap().to_owned(),
                child.attribute("id").unwrap().to_owned(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&("remote.test".to_owned(), "peer-id".to_owned())));
    assert!(ids.contains(&("alice@example.com".to_owned(), outbox_id.to_string())));
    assert!(!first.contains("forged"));
    assert!(!first.contains("same-domain-forged"));
}

fn stanza_ids(stanza: &str) -> Vec<(String, String)> {
    let document = roxmltree::Document::parse(stanza).unwrap();
    document
        .root_element()
        .children()
        .filter(|child| {
            child.is_element()
                && child.tag_name().namespace() == Some("urn:xmpp:sid:0")
                && child.tag_name().name() == "stanza-id"
        })
        .map(|child| {
            (
                child.attribute("by").unwrap().to_owned(),
                child.attribute("id").unwrap().to_owned(),
            )
        })
        .collect()
}

#[test]
fn room_copies_keep_their_archive_identity() {
    let outbox_id = Uuid::from_u128(0x99);
    let groupchat = "<message from='room@muc.local.test/nick' to='peer@remote.test' type='groupchat'><stanza-id xmlns='urn:xmpp:sid:0' by='other@muc.local.test' id='forged'/><stanza-id xmlns='urn:xmpp:sid:0' by='room@muc.local.test' id='archive-7'/><body>hi</body></message>";
    let admitted =
        durable_federation_stanza(groupchat, outbox_id, FederationStanzaIdentity::Preassigned)
            .unwrap();
    assert_eq!(
        stanza_ids(&admitted),
        [("room@muc.local.test".to_owned(), "archive-7".to_owned())]
    );

    // A copy that lost its archive id still gets exactly one identity.
    let bare = "<message from='room@muc.local.test/nick' to='peer@remote.test' type='groupchat'><body>hi</body></message>";
    let admitted =
        durable_federation_stanza(bare, outbox_id, FederationStanzaIdentity::Preassigned).unwrap();
    assert_eq!(
        stanza_ids(&admitted),
        [("room@muc.local.test".to_owned(), outbox_id.to_string())]
    );
}

#[test]
fn error_replies_gain_no_identity() {
    let error = "<message from='alice@local.test' to='bob@remote.test' type='error'><stanza-id xmlns='urn:xmpp:sid:0' by='alice@local.test' id='forged'/><stanza-id xmlns='urn:xmpp:sid:0' by='remote.test' id='peer'/><error type='cancel'><service-unavailable xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></message>";
    let admitted = durable_federation_stanza(
        error,
        Uuid::from_u128(5),
        FederationStanzaIdentity::Unstamped,
    )
    .unwrap();
    assert_eq!(
        stanza_ids(&admitted),
        [("remote.test".to_owned(), "peer".to_owned())]
    );
}

#[test]
fn invalid_admissions_are_typed() {
    for stanza in ["<message", "<message><body>no sender</body></message>"] {
        let error = durable_federation_stanza(
            stanza,
            Uuid::nil(),
            FederationStanzaIdentity::ServerAssigned,
        )
        .unwrap_err();
        assert!(error.is::<S2sOutboxInvalidAdmission>(), "{error:#}");
    }
}

#[test]
fn non_message_outbox_stanzas_are_not_rewritten() {
    let iq = "<iq from='alice@example.com' to='remote.test' type='get' id='one'/>";
    assert_eq!(
        durable_federation_stanza(iq, Uuid::from_u128(7), FederationStanzaIdentity::Unstamped)
            .unwrap(),
        iq
    );
}

#[test]
fn durable_messages_require_an_identity_authority() {
    let error = durable_federation_stanza(
        "<message><body>hello</body></message>",
        Uuid::nil(),
        FederationStanzaIdentity::ServerAssigned,
    )
    .unwrap_err();
    assert!(error.to_string().contains("missing its from address"));
}

#[test]
fn retry_delay_is_bounded_exponential_with_jitter() {
    let id = Uuid::from_u128(0x1234);
    let one = retry_delay_seconds(1, 5, 3600, id);
    let two = retry_delay_seconds(2, 5, 3600, id);
    let ten = retry_delay_seconds(20, 5, 3600, id);
    assert!((5..=6).contains(&one));
    assert!((10..=12).contains(&two));
    assert!(two > one);
    assert_eq!(ten, 3600);
}

#[test]
fn utf8_error_truncation_does_not_split_a_character() {
    let error = "x".repeat(2047) + "界";
    let truncated = truncate_utf8(&error, 2048);
    assert_eq!(truncated.len(), 2047);
    assert!(std::str::from_utf8(truncated.as_bytes()).is_ok());
}
