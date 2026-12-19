//! Escaping of text for XML that is assembled outside `XmlElement`.
//!
//! Both helpers produce output that is safe in text and in single- or
//! double-quoted attribute values, and both map characters that XML 1.0
//! forbids (C0 controls other than tab, newline and carriage return, U+FFFE
//! and U+FFFF) to U+FFFD, exactly as `XmlElement` does. `attr_escape` also
//! writes tab, newline and carriage return as character references so that
//! attribute-value normalization cannot change them.

pub fn xml_escape(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            '\'' => output.push_str("&apos;"),
            '\r' => output.push_str("&#xD;"),
            _ if crate::xml_10_character(character) => output.push(character),
            _ => output.push('\u{FFFD}'),
        }
    }
    output
}

pub fn attr_escape(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\t' => output.push_str("&#x9;"),
            '\n' => output.push_str("&#xA;"),
            _ => output.push_str(&xml_escape(character.encode_utf8(&mut [0; 4]))),
        }
    }
    output
}
