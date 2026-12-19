//! Invariants of the structured boundary under hostile input: every output is
//! one well-formed element, names stay the ones the caller chose, and no
//! value can add an element or an attribute.

use super::escape::{attr_escape, xml_escape};
use super::{ValidatedXmlFragment, XmlElement};
use roxmltree::Document;

/// Values that try to close an attribute or element, open CDATA, smuggle
/// markup, or carry characters that XML 1.0 forbids.
pub(crate) fn hostile_values() -> Vec<String> {
    let mut values = vec![
        "' injected='1".to_owned(),
        "\" injected=\"1".to_owned(),
        "'/><evil/><x a='".to_owned(),
        "</message><message to='victim'>".to_owned(),
        "]]>".to_owned(),
        "<![CDATA[x]]>".to_owned(),
        "&amp; &lt; &#x0; &#xD800; &bogus;".to_owned(),
        "<?pi x?><!-- comment -->".to_owned(),
        "tab\tline\nreturn\r\n".to_owned(),
        "\u{0}\u{1}\u{8}\u{B}\u{C}\u{E}\u{1F}\u{7F}\u{FFFE}\u{FFFF}".to_owned(),
        // Unpaired UTF-16 surrogates cannot exist in a Rust string; a lossy
        // decode, the only way such input reaches the boundary, yields U+FFFD.
        String::from_utf16_lossy(&[0xD800, 0x61, 0xDC00]),
        "\u{10FFFF}\u{E000}\u{D7FF}".to_owned(),
    ];
    values.push("<".repeat(1024 * 1024));
    values.push("'&\"".repeat(200_000));
    values
}

/// The value a conforming parser must report after the escape round trip.
pub(crate) fn expected_round_trip(value: &str) -> String {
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

fn assert_single_element(xml: &str, name: &str, attributes: &[&str]) -> String {
    let document = Document::parse(xml).unwrap_or_else(|error| panic!("{error}: {xml:.200}"));
    let root = document.root_element();
    assert_eq!(root.tag_name().name(), name);
    assert_eq!(
        document
            .root()
            .children()
            .filter(|node| node.is_element())
            .count(),
        1
    );
    assert!(
        root.descendants().skip(1).all(|node| !node.is_element()),
        "hostile value created an element"
    );
    let names: Vec<_> = root
        .attributes()
        .map(|attribute| attribute.name())
        .collect();
    assert_eq!(names, attributes, "hostile value changed the attribute set");
    root.text().unwrap_or_default().to_owned()
}

#[test]
fn element_attributes_and_text_stay_values() {
    for value in hostile_values() {
        let xml = XmlElement::new("probe")
            .attr("value", &value)
            .text(value.clone())
            .finish();
        let text = assert_single_element(&xml, "probe", &["value"]);
        let document = Document::parse(&xml).unwrap();
        let expected = expected_round_trip(&value);
        assert_eq!(
            document.root_element().attribute("value"),
            Some(expected.as_str())
        );
        assert_eq!(text, expected);
    }
}

#[test]
fn escape_helpers_are_safe_in_text_and_both_attribute_quotes() {
    for value in hostile_values() {
        let expected = expected_round_trip(&value);
        for xml in [
            format!(
                "<probe value='{}'>{}</probe>",
                attr_escape(&value),
                xml_escape(&value)
            ),
            format!(
                "<probe value=\"{}\">{}</probe>",
                attr_escape(&value),
                xml_escape(&value)
            ),
        ] {
            let text = assert_single_element(&xml, "probe", &["value"]);
            let document = Document::parse(&xml).unwrap();
            assert_eq!(
                document.root_element().attribute("value"),
                Some(expected.as_str())
            );
            assert_eq!(text, expected);
        }
    }
}

#[test]
fn hostile_names_never_reach_the_output() {
    for name in [
        "a b",
        "a>b",
        "a'b",
        "a/b",
        "a=b",
        "a:b:c",
        ":a",
        "a:",
        "-a",
        "1a",
        "xml ns",
        "message><evil",
        "",
    ] {
        assert!(XmlElement::dynamic(name).is_err(), "{name:?}");
    }
}

#[test]
fn validated_fragments_cannot_escape_their_parent() {
    for fragment in [
        "</parent><evil/>",
        "<a>",
        "</a>",
        "<a/><!-- c -->",
        "<?pi?>",
        "<!DOCTYPE a>",
        "<a b='1' b='2'/>",
        "<p:a/>",
        "\u{1}",
    ] {
        assert!(
            ValidatedXmlFragment::parse(fragment).is_err(),
            "{fragment:?}"
        );
    }
    for fragment in ["<a>]]&gt;</a>", "<a/><b/>text", "<a xmlns='urn:x'><b/></a>"] {
        let parent = XmlElement::new("parent")
            .validated_fragment(fragment)
            .unwrap()
            .finish();
        let document = Document::parse(&parent).unwrap();
        assert_eq!(document.root_element().tag_name().name(), "parent");
        assert_eq!(
            document
                .root()
                .children()
                .filter(|node| node.is_element())
                .count(),
            1
        );
    }
}
