//! Hostile-input invariants of this crate's private XML builder and escape
//! helpers: output is one well-formed element, names stay the literals the
//! code chose, values round-trip, and no value adds an element or attribute.

use crate::xml::{escape_xml_attr, escape_xml_text, XmlElement};
use roxmltree::Document;

fn hostile_values() -> Vec<String> {
    let mut values = vec![
        "' injected='1".to_owned(),
        "\" injected=\"1".to_owned(),
        "'/><evil/><x a='".to_owned(),
        "</a><b>".to_owned(),
        "]]>".to_owned(),
        "<![CDATA[x]]>".to_owned(),
        "&amp; &#x0; &bogus;".to_owned(),
        "<?pi x?><!-- c -->".to_owned(),
        "tab\tline\nreturn\r\n".to_owned(),
        "\u{0}\u{1}\u{B}\u{1F}\u{FFFE}\u{FFFF}".to_owned(),
        String::from_utf16_lossy(&[0xD800, 0x61, 0xDC00]),
        "\u{10FFFF}\u{E000}".to_owned(),
    ];
    values.push("<&>".repeat(300_000));
    values
}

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

fn check(xml: &str, value: &str) {
    let document = Document::parse(xml).unwrap_or_else(|error| panic!("{error}: {xml:.120}"));
    let root = document.root_element();
    assert_eq!(root.tag_name().name(), "probe");
    assert!(root.descendants().skip(1).all(|node| !node.is_element()));
    assert_eq!(root.attributes().count(), 1);
    let expected = expected(value);
    assert_eq!(root.attribute("value"), Some(expected.as_str()));
    assert_eq!(root.text().unwrap_or_default(), expected);
}

#[test]
fn escape_helpers_keep_hostile_values_inside_text_and_both_quote_styles() {
    for value in hostile_values() {
        let attribute = attr(&value);
        let text = text(&value);
        check(
            &format!("<probe value='{attribute}'>{text}</probe>"),
            &value,
        );
        check(
            &format!("<probe value=\"{attribute}\">{text}</probe>"),
            &value,
        );
    }
}

#[test]
fn builder_output_is_one_element_with_the_chosen_names() {
    for value in hostile_values() {
        check(&build(&value), &value);
    }
}

#[test]
fn builder_rejects_names_that_are_not_qnames() {
    for name in ["a b", "a>b", "a'b", "a=b", "a:b:c", ":a", "1a", ""] {
        assert!(
            std::panic::catch_unwind(|| bad_name(name)).is_err(),
            "{name:?}"
        );
    }
}

fn text(value: &str) -> String {
    let mut output = String::new();
    escape_xml_text(&mut output, value);
    output
}

fn attr(value: &str) -> String {
    let mut output = String::new();
    escape_xml_attr(&mut output, value);
    output
}

fn build(value: &str) -> String {
    XmlElement::new("probe")
        .attr("value", value)
        .text(value)
        .finish()
}

fn bad_name(name: &str) {
    let name = name.to_owned();
    let _ = XmlElement::new("probe").attr(name, "x").finish();
}

#[test]
fn stored_item_serializer_keeps_hostile_values_and_names_exact() {
    let input = "<item xmlns='http://jabber.org/protocol/pubsub' id='orig'>\
        <x xmlns='urn:x' xmlns:p='urn:p' a='&apos;&quot;&lt;&#9;&#10;&#13;]]&gt;' p:b='1'>\
        t &amp; ]]&gt; &#13;<y xmlns=''/><![CDATA[<evil a='1'/>]]></x></item>";
    let document = Document::parse(input).unwrap();
    for item_id in ["plain", "' injected='1", "]]>&<\"", "\u{1}"] {
        let stored = crate::serialize_pubsub_item(document.root_element(), item_id).unwrap();
        let wrapped =
            format!("<pubsub xmlns='http://jabber.org/protocol/pubsub'>{stored}</pubsub>");
        let output = Document::parse(&wrapped).unwrap_or_else(|error| panic!("{error}: {stored}"));
        let item = output.root_element().first_element_child().unwrap();
        assert_eq!(
            output
                .root_element()
                .children()
                .filter(|n| n.is_element())
                .count(),
            1
        );
        assert_eq!(item.tag_name().name(), "item");
        assert_eq!(
            item.tag_name().namespace(),
            Some("http://jabber.org/protocol/pubsub")
        );
        assert_eq!(item.attributes().count(), 1);
        assert_eq!(item.attribute("id"), Some(expected(item_id).as_str()));
        let x = item.first_element_child().unwrap();
        assert_eq!(x.tag_name().namespace(), Some("urn:x"));
        assert_eq!(x.attribute("a"), Some("'\"<\t\n\r]]>"));
        assert_eq!(x.attribute(("urn:p", "b")), Some("1"));
        assert_eq!(x.attributes().count(), 2);
        let y = x.first_element_child().unwrap();
        assert_eq!(y.tag_name().name(), "y");
        let input_y = document
            .descendants()
            .find(|node| node.has_tag_name("y"))
            .unwrap();
        assert_eq!(y.tag_name().namespace(), input_y.tag_name().namespace());
        let text: String = x
            .children()
            .filter(|node| node.is_text())
            .filter_map(|node| node.text())
            .collect();
        assert_eq!(text, "t & ]]> \r<evil a='1'/>");
        assert_eq!(
            item.descendants().filter(|node| node.is_element()).count(),
            3
        );
    }
}
