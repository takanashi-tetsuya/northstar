//! Hostile-input regressions for removing the PubSub namespace declaration
//! from stored item payloads (`ARCH-XML`).

use super::strip_pubsub_item_root_namespaces;
use crate::pubsub::event_item_xml;

const DECLARATION: &str = " xmlns='http://jabber.org/protocol/pubsub'";

#[test]
fn event_item_keeps_the_declaration_in_text_and_attribute_values() {
    let stored = format!(
        "<item id=\"{DECLARATION}\"><entry xmlns='urn:test' title=\"{DECLARATION}\">{DECLARATION}<![CDATA[{DECLARATION}]]></entry></item>"
    );
    // The root declares no namespace of its own, so nothing is removed:
    // the old text rewrite deleted the first occurrence in the id attribute.
    assert_eq!(event_item_xml(&stored).unwrap(), stored);

    let stored = format!(
        "<item{DECLARATION} id=\"{DECLARATION}\"><entry xmlns='urn:test'>{DECLARATION}</entry></item>"
    );
    assert_eq!(
        event_item_xml(&stored).unwrap(),
        format!("<item id=\"{DECLARATION}\"><entry xmlns='urn:test'>{DECLARATION}</entry></item>")
    );
}

#[test]
fn event_item_keeps_a_child_declaring_the_same_namespace() {
    let stored = format!("<item id='one'><payload{DECLARATION}/></item>");
    assert_eq!(event_item_xml(&stored).unwrap(), stored);

    let stored = format!("<item{DECLARATION} id='one'><payload{DECLARATION}/></item>");
    assert_eq!(
        event_item_xml(&stored).unwrap(),
        format!("<item id='one'><payload{DECLARATION}/></item>")
    );
}

#[test]
fn event_item_handles_self_closing_double_quoted_and_reordered_roots() {
    assert_eq!(
        event_item_xml(&format!("<item{DECLARATION} id='one'/>")).unwrap(),
        "<item id='one'/>"
    );
    assert_eq!(
        event_item_xml("<item id='a>b' xmlns=\"http://jabber.org/protocol/pubsub\"/>").unwrap(),
        "<item id='a>b'/>"
    );
    assert_eq!(
        event_item_xml("<item xmlns='http://jabber.org/protocol/pubsub#event' id='one'/>").unwrap(),
        "<item xmlns='http://jabber.org/protocol/pubsub#event' id='one'/>"
    );
}

#[test]
fn event_item_rejects_malformed_payloads_instead_of_rewriting_text() {
    assert!(event_item_xml(&format!("<item{DECLARATION}>")).is_err());
    assert!(event_item_xml(&format!("<item{DECLARATION}><!-- c --></item>")).is_err());
}

#[test]
fn pep_item_stripping_reads_the_start_tag_from_the_parse() {
    // The old scan ended the start tag at the first `>`, which may sit in an
    // attribute value, and then replaced matching text inside it.
    let payload = format!(
        "<item id='a>b' note=\"{DECLARATION}\"{DECLARATION}><p{DECLARATION}/></item><other{DECLARATION}/>"
    );
    assert_eq!(
        strip_pubsub_item_root_namespaces(&payload).unwrap(),
        format!(
            "<item id='a>b' note=\"{DECLARATION}\"><p{DECLARATION}/></item><other{DECLARATION}/>"
        )
    );
    let payload =
        format!("<item{DECLARATION} id='1'/><item id='2'{DECLARATION}>text{DECLARATION}</item>");
    assert_eq!(
        strip_pubsub_item_root_namespaces(&payload).unwrap(),
        format!("<item id='1'/><item id='2'>text{DECLARATION}</item>")
    );
}
