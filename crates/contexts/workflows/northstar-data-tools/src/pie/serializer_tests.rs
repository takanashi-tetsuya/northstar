//! Invariants of the PIE serializers under hostile input.
//!
//! The export writer builds every element with `XmlElement` and embeds
//! stored payloads only as validated fragments; the importer's
//! `node_to_xml` is a reviewed special-purpose serializer. Both must produce
//! one well-formed element whose names, namespaces and values are exactly
//! the input's, so no value can add an element or an attribute.

use super::export_data::{
    blocklist_element, mam_result_element, pep_item_element, roster_item_element, scram_element,
    server_data_open, stored_fragment, user_element,
};
use super::*;
use northstar_xml_builder::stream::XML_DECLARATION_UTF8;

fn hostile_values() -> Vec<String> {
    let mut values = vec![
        "' injected='1".to_owned(),
        "\" injected=\"1".to_owned(),
        "'/><user name='mallory'><x a='".to_owned(),
        "</host><host jid='evil.test'>".to_owned(),
        "]]>".to_owned(),
        "<![CDATA[x]]>".to_owned(),
        "&amp; &lt; &#x0; &bogus;".to_owned(),
        "<?pi x?><!-- comment -->".to_owned(),
        "tab\tline\nreturn\r\n".to_owned(),
        "\u{0}\u{1}\u{B}\u{1F}\u{FFFE}\u{FFFF}".to_owned(),
        String::from_utf16_lossy(&[0xD800, 0x61, 0xDC00]),
        "\u{10FFFF}\u{E000}".to_owned(),
    ];
    values.push("<&'\"".repeat(256 * 1024));
    values
}

/// What a conforming parser reports for a value after the escape round trip:
/// characters XML 1.0 forbids are written as U+FFFD.
fn expected(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if matches!(character, '\t' | '\n' | '\r')
                || ('\u{20}'..='\u{D7FF}').contains(&character)
                || ('\u{E000}'..='\u{FFFD}').contains(&character)
                || character >= '\u{10000}'
            {
                character
            } else {
                '\u{FFFD}'
            }
        })
        .collect()
}

type Attributes = Vec<(Option<String>, String, String)>;

fn attributes(node: Node<'_, '_>) -> Attributes {
    let mut attributes: Attributes = node
        .attributes()
        .map(|attribute| {
            (
                attribute.namespace().map(str::to_owned),
                attribute.name().to_owned(),
                attribute.value().to_owned(),
            )
        })
        .collect();
    attributes.sort();
    attributes
}

/// Element names, namespaces, attributes and text, compared recursively.
fn assert_same_tree(left: Node<'_, '_>, right: Node<'_, '_>) {
    assert_eq!(left.tag_name().name(), right.tag_name().name());
    assert_eq!(
        left.tag_name().namespace(),
        right.tag_name().namespace(),
        "namespace of {}",
        left.tag_name().name()
    );
    assert_eq!(attributes(left), attributes(right));
    let left_children: Vec<_> = left
        .children()
        .filter(|child| child.is_element() || child.is_text())
        .collect();
    let right_children: Vec<_> = right
        .children()
        .filter(|child| child.is_element() || child.is_text())
        .collect();
    assert_eq!(left_children.len(), right_children.len());
    for (left, right) in left_children.into_iter().zip(right_children) {
        if left.is_text() {
            assert!(right.is_text());
            assert_eq!(left.text(), right.text());
        } else {
            assert_same_tree(left, right);
        }
    }
}

fn round_trip(xml: &str) {
    let input = Document::parse(xml).unwrap();
    let serialized = node_to_xml(input.root_element());
    let output =
        Document::parse(&serialized).unwrap_or_else(|error| panic!("{error}: {serialized:.200}"));
    assert_eq!(
        output
            .root()
            .children()
            .filter(|node| node.is_element())
            .count(),
        1
    );
    assert_same_tree(input.root_element(), output.root_element());
}

#[test]
fn node_serializer_preserves_hostile_values_exactly() {
    round_trip(
        "<a xmlns='urn:x' v='&apos;&quot;&lt;&gt;&amp;&#9;&#10;&#13;]]&gt;'>t &amp; ]]&gt; &#13;\
         <b v=\"'/&gt;&lt;evil/&gt;\"/><![CDATA[<evil a='1'/>]]><!-- dropped --><?dropped?></a>",
    );
    round_trip(&format!(
        "<a>{}</a>",
        "&lt;&amp;&apos;&quot;".repeat(256 * 1024)
    ));
    round_trip(&format!("<a>{}</a>", "<b x='&#x10FFFF;'/>".repeat(50_000)));
}

#[test]
fn node_serializer_keeps_unprefixed_children_out_of_the_parent_namespace() {
    // An undeclared default namespace must stay undeclared, or the child
    // would move into the parent's namespace.
    round_trip("<a xmlns='urn:x'><b xmlns=''><c/></b><d/></a>");
    round_trip("<a xmlns='urn:x'><p:b xmlns:p='urn:p'><c xmlns=''/></p:b></a>");
}

#[test]
fn node_serializer_preserves_whitespace_attributes_and_prefixed_attributes() {
    // Before the fix a literal tab, newline or carriage return was written
    // into the attribute and normalized to a space when read back.
    round_trip("<a v='&#9;x&#10;y&#13;z'/>");
    round_trip(
        "<a xmlns='urn:x' xmlns:p='urn:p' xmlns:q='urn:q' xml:lang='en' p:one='1' q:two='&apos;'>\
         <b p:three='3' xmlns:p='urn:other'/></a>",
    );
}

fn assembled_export(user: &str, children: &[String]) -> String {
    let (server_data, host) = server_data_open(user);
    let user_element = user_element(user);
    let mut xml = format!(
        "{XML_DECLARATION_UTF8}\n{}{}{}",
        server_data.open(),
        host.open(),
        user_element.open()
    );
    for child in children {
        xml.push_str(child);
    }
    xml.push_str(&user_element.close());
    xml.push_str(&host.close());
    xml.push_str(&server_data.close());
    xml
}

#[test]
fn export_elements_keep_hostile_database_values_inside_their_attributes_and_text() {
    for value in hostile_values() {
        let groups = vec![value.clone(), "plain".to_owned()];
        let children = vec![
            scram_element(4096, value.as_bytes(), &[1; 32], &[2; 32]).finish(),
            roster_item_element(&value, &value, Some(&value), Some(&value), true, &groups).finish(),
            blocklist_element(std::slice::from_ref(&value)).finish(),
            pep_node_form("open", 10, true, &value, false, &groups, &groups).finish(),
        ];
        let xml = assembled_export(&value, &children);
        validate_xml_document(&xml, "hostile export").unwrap();
        let document = Document::parse(&xml).unwrap();
        let root = document.root_element();
        assert_eq!(root.tag_name().namespace(), Some(PIE_NS));
        let hosts: Vec<_> = root.children().filter(Node::is_element).collect();
        assert_eq!(hosts.len(), 1);
        let value = expected(&value);
        assert_eq!(hosts[0].attribute("jid"), Some(value.as_str()));
        let users: Vec<_> = hosts[0].children().filter(Node::is_element).collect();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].attribute("name"), Some(value.as_str()));
        let names: Vec<_> = users[0]
            .children()
            .filter(Node::is_element)
            .map(|node| node.tag_name().name())
            .collect();
        assert_eq!(names, ["scram-credentials", "item", "query", "x"]);
        let item = users[0].children().filter(Node::is_element).nth(1).unwrap();
        assert_eq!(
            attributes(item)
                .iter()
                .map(|(_, name, _)| name.as_str())
                .collect::<Vec<_>>(),
            ["approved", "ask", "jid", "name", "subscription"]
        );
        assert!(item
            .attributes()
            .all(|attribute| attribute.name() == "approved" || attribute.value() == value));
        let group_texts: Vec<_> = item
            .children()
            .filter(Node::is_element)
            .map(|group| group.text().unwrap_or_default().to_owned())
            .collect();
        assert_eq!(group_texts, [value.clone(), "plain".to_owned()]);
        let element_count = users[0].descendants().filter(Node::is_element).count();
        // user, scram (+4 children), item (+2 groups), query (+default,
        // list, 2 items), x (+6 fixed fields, 2 multi-value fields,
        // 6 + 2 + 2 values).
        assert_eq!(element_count, 1 + 5 + 3 + 5 + 1 + 8 + 10);
    }
}

#[test]
fn stored_payloads_are_embedded_only_as_single_validated_elements() {
    for (payload, label) in [
        ("<a/><b/>", "two roots"),
        ("</items><item id='evil'/>", "closing injection"),
        ("<a><!-- hidden --></a>", "comment"),
        ("<a><?pi x?></a>", "processing instruction"),
        ("<!DOCTYPE a [<!ENTITY e 'x'>]><a>&e;</a>", "DTD"),
        ("text only", "text"),
        ("", "empty"),
        ("<a>\u{1}</a>", "forbidden character"),
    ] {
        assert!(stored_fragment(payload, "payload").is_err(), "{label}");
        assert!(pep_item_element("1", payload).is_err(), "{label}");
    }
    let oversized = format!("<a>{}</a>", "x".repeat(MAX_STANZA_BYTES));
    assert!(stored_fragment(&oversized, "payload").is_err());

    let payload =
        "<geoloc xmlns='http://jabber.org/protocol/geoloc'><text>]]&gt;&lt;x/&gt;</text></geoloc>";
    let item = pep_item_element("' id='evil", payload).unwrap().finish();
    let document = Document::parse(&item).unwrap();
    let root = document.root_element();
    assert_eq!(root.attribute("id"), Some("' id='evil"));
    assert_eq!(root.attributes().count(), 1);
    assert_eq!(root.children().filter(Node::is_element).count(), 1);
    assert!(item.contains(payload));
}

#[test]
fn archived_stanzas_must_be_client_messages_before_export() {
    let stanza = "<message xmlns='jabber:client' id='m1'><body>&lt;hi&gt;</body></message>";
    let result = mam_result_element(Uuid::nil(), "2026-01-01T00:00:00+00:00", stanza)
        .unwrap()
        .finish();
    let document = Document::parse(&result).unwrap();
    let forwarded = document.root_element().first_element_child().unwrap();
    let names: Vec<_> = forwarded
        .children()
        .filter(Node::is_element)
        .map(|node| (node.tag_name().name(), node.tag_name().namespace()))
        .collect();
    assert_eq!(
        names,
        [
            ("delay", Some("urn:xmpp:delay")),
            ("message", Some("jabber:client"))
        ]
    );
    for stanza in [
        "<presence xmlns='jabber:client'/>",
        "<message xmlns='jabber:client' onclick='x'/>",
        "<message xmlns='jabber:client'/><message xmlns='jabber:client'/>",
        "<message/>",
    ] {
        assert!(
            mam_result_element(Uuid::nil(), "2026-01-01T00:00:00+00:00", stanza).is_err(),
            "{stanza}"
        );
    }
}
