//! Hostile-input regressions for the parse-based start-tag rewrites.

use super::{
    element_for_context, remove_default_namespace_declarations, stanza_without_stream,
    stanza_without_stream_len,
};
use roxmltree::Document;

const NS: &str = "http://jabber.org/protocol/pubsub";

fn strip_root(raw: &str) -> String {
    let document = Document::parse(raw).unwrap();
    let output =
        remove_default_namespace_declarations(raw, &[document.root_element()], NS).unwrap();
    Document::parse(&output).expect("rewrite must stay well-formed");
    output
}

#[test]
fn removes_only_the_root_declaration_not_text_attributes_or_children() {
    let raw = concat!(
        "<item xmlns='http://jabber.org/protocol/pubsub' id=\" xmlns='http://jabber.org/protocol/pubsub'\">",
        " xmlns='http://jabber.org/protocol/pubsub'",
        "<child xmlns='http://jabber.org/protocol/pubsub' note=\" xmlns='http://jabber.org/protocol/pubsub'\"/>",
        "<![CDATA[ xmlns='http://jabber.org/protocol/pubsub']]>",
        "<!-- xmlns='http://jabber.org/protocol/pubsub' -->",
        "</item>"
    );
    assert_eq!(
        strip_root(raw),
        concat!(
            "<item id=\" xmlns='http://jabber.org/protocol/pubsub'\">",
            " xmlns='http://jabber.org/protocol/pubsub'",
            "<child xmlns='http://jabber.org/protocol/pubsub' note=\" xmlns='http://jabber.org/protocol/pubsub'\"/>",
            "<![CDATA[ xmlns='http://jabber.org/protocol/pubsub']]>",
            "<!-- xmlns='http://jabber.org/protocol/pubsub' -->",
            "</item>"
        )
    );
}

#[test]
fn a_declaration_after_an_attribute_value_holding_a_greater_than_sign_is_found() {
    assert_eq!(
        strip_root("<item id='a>b' xmlns='http://jabber.org/protocol/pubsub'><x/></item>"),
        "<item id='a>b'><x/></item>"
    );
}

#[test]
fn self_closing_double_quoted_and_entity_encoded_declarations_are_removed() {
    assert_eq!(
        strip_root("<item xmlns='http://jabber.org/protocol/pubsub' id='one'/>"),
        "<item id='one'/>"
    );
    assert_eq!(
        strip_root("<item id='one' xmlns=\"http://jabber.org/protocol/pubsub\"/>"),
        "<item id='one'/>"
    );
    assert_eq!(
        strip_root("<item\n\txmlns='http://jabber.org/protocol/&#x70;ubsub'\n/>"),
        "<item\n/>"
    );
}

#[test]
fn other_namespaces_and_prefixed_declarations_are_kept() {
    for raw in [
        "<item xmlns='http://jabber.org/protocol/pubsub#event'/>",
        "<item xmlns:ps='http://jabber.org/protocol/pubsub'/>",
        "<item/>",
        "<ps:item xmlns:ps='http://jabber.org/protocol/pubsub'><x xmlns='http://jabber.org/protocol/pubsub'/></ps:item>",
    ] {
        assert_eq!(strip_root(raw), raw);
    }
}

#[test]
fn only_listed_elements_are_rewritten() {
    let raw = "<root><item xmlns='http://jabber.org/protocol/pubsub'/><other xmlns='http://jabber.org/protocol/pubsub'/></root>";
    let document = Document::parse(raw).unwrap();
    let items = document
        .root_element()
        .children()
        .filter(|node| node.has_tag_name("item"))
        .collect::<Vec<_>>();
    let repeated = [items[0], items[0]];
    assert_eq!(
        remove_default_namespace_declarations(raw, &repeated, NS).unwrap(),
        "<root><item/><other xmlns='http://jabber.org/protocol/pubsub'/></root>"
    );
    let not_element = Document::parse("<a>text</a>").unwrap();
    let text_node = not_element.root_element().first_child().unwrap();
    assert!(remove_default_namespace_declarations("<a>text</a>", &[text_node], NS).is_none());
}

/// roxmltree reports a name reset by `xmlns=''` as the empty namespace.
fn namespace(namespace: Option<&str>) -> Option<&str> {
    namespace.filter(|uri| !uri.is_empty())
}

fn moved(source: &str, destination: &str) -> String {
    let source_document = Document::parse(source).unwrap();
    let element = source_document
        .descendants()
        .find(|node| node.has_tag_name("extensions"))
        .unwrap();
    let destination_document = Document::parse(destination).unwrap();
    let fragment =
        element_for_context(source, element, destination_document.root_element()).unwrap();
    let combined = format!(
        "{}{fragment}</c>",
        destination.strip_suffix("</c>").unwrap()
    );
    let parsed = Document::parse(&combined).expect("moved element must stay well-formed");
    let moved = parsed
        .descendants()
        .find(|node| node.has_tag_name("extensions"))
        .unwrap();
    assert_eq!(
        namespace(moved.tag_name().namespace()),
        namespace(element.tag_name().namespace()),
        "{fragment}"
    );
    for (before, after) in element.descendants().zip(moved.descendants()) {
        assert_eq!(
            namespace(before.tag_name().namespace()),
            namespace(after.tag_name().namespace())
        );
        for (left, right) in before.attributes().zip(after.attributes()) {
            assert_eq!(left.namespace(), right.namespace());
            assert_eq!(left.value(), right.value());
        }
    }
    fragment
}

#[test]
fn moved_element_declares_ancestor_bindings_it_uses() {
    let fragment = moved(
        "<item xmlns:x='urn:x' xmlns='urn:b'><c><extensions><x:state x:on='1'/></extensions></c></item>",
        "<c xmlns='urn:b'></c>",
    );
    assert_eq!(
        fragment,
        "<extensions xmlns:x='urn:x'><x:state x:on='1'/></extensions>"
    );
}

#[test]
fn moved_element_rebinds_a_different_or_missing_default_namespace() {
    assert_eq!(
        moved(
            "<c xmlns='urn:b'><extensions/></c>",
            "<c xmlns='urn:other'></c>"
        ),
        "<extensions xmlns='urn:b'/>"
    );
    assert_eq!(
        moved("<c><extensions/></c>", "<c xmlns='urn:other'></c>"),
        "<extensions xmlns=''/>"
    );
}

#[test]
fn moved_element_keeps_its_own_declarations_and_copies_contents_verbatim() {
    let fragment = moved(
        "<c xmlns='urn:b' xmlns:x='urn:x'><extensions xmlns:x='urn:y' note='&lt;/c&gt; a>b'><x:s><![CDATA[</c></extensions>]]></x:s><!-- </c> --></extensions></c>",
        "<c xmlns='urn:b'></c>",
    );
    assert_eq!(
        fragment,
        "<extensions xmlns:x='urn:y' note='&lt;/c&gt; a>b'><x:s><![CDATA[</c></extensions>]]></x:s><!-- </c> --></extensions>"
    );
}

#[test]
fn moved_element_escapes_declared_uris() {
    let fragment = moved(
        "<c xmlns:x=\"urn:a'b&amp;c\"><extensions><x:y/></extensions></c>",
        "<c></c>",
    );
    assert_eq!(
        fragment,
        "<extensions xmlns:x='urn:a&apos;b&amp;c'><x:y/></extensions>"
    );
}

#[test]
fn a_stanza_without_its_stream_declares_the_client_namespace_once() {
    for (raw, sent) in [
        ("<presence/>", "<presence xmlns='jabber:client'/>"),
        (
            "<message from='room@muc.example' note=\"a>b xmlns='x'\"><x xmlns='urn:x'/></message>",
            "<message from='room@muc.example' note=\"a>b xmlns='x'\" xmlns='jabber:client'><x xmlns='urn:x'/></message>",
        ),
        (
            "<iq type='result' xmlns:a='urn:a'/>",
            "<iq type='result' xmlns:a='urn:a' xmlns='jabber:client'/>",
        ),
    ] {
        assert_eq!(stanza_without_stream(raw), sent);
        assert_eq!(stanza_without_stream_len(raw), sent.len());
        assert_eq!(
            Document::parse(sent).unwrap().root_element().tag_name().namespace(),
            Some("jabber:client")
        );
        // A second transport boundary changes nothing.
        assert_eq!(stanza_without_stream(sent), sent);
    }
}

#[test]
fn stream_elements_and_declared_namespaces_are_sent_unchanged() {
    for raw in [
        "<message xmlns='jabber:client'/>",
        "<message xmlns=''/>",
        "<c:message xmlns:c='jabber:client'/>",
        "<r xmlns='urn:xmpp:sm:3'/>",
        "<messages/>",
        "<iqs/>",
        " ",
        "",
        "text",
        "<message",
    ] {
        assert_eq!(stanza_without_stream(raw), raw);
        assert_eq!(stanza_without_stream_len(raw), raw.len());
    }
}
