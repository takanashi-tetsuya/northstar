//! Safe XML building, fragment validation, and text escaping primitives.

use roxmltree::Node;

/// Escape XML text content (`&`, `<`, `>`, carriage return); characters XML 1.0 forbids become U+FFFD.
pub fn escape_xml_text(output: &mut String, value: &str) {
    for character in value.chars() {
        match character {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '\r' => output.push_str("&#xD;"),
            other if xml_10_character(other) => output.push(other),
            _ => output.push('\u{FFFD}'),
        }
    }
}

/// Escape an XML attribute value for either quote style; tab, newline and carriage return become
/// character references so attribute-value normalization keeps them, and characters XML 1.0
/// forbids become U+FFFD.
pub fn escape_xml_attr(output: &mut String, value: &str) {
    for character in value.chars() {
        match character {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '\'' => output.push_str("&apos;"),
            '"' => output.push_str("&quot;"),
            '\t' => output.push_str("&#x9;"),
            '\n' => output.push_str("&#xA;"),
            '\r' => output.push_str("&#xD;"),
            other if xml_10_character(other) => output.push(other),
            _ => output.push('\u{FFFD}'),
        }
    }
}

/// Helper returning an owned escaped XML text string.
pub fn xml_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    escape_xml_text(&mut out, value);
    out
}

/// Helper returning an owned escaped XML attribute string.
pub fn attr_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    escape_xml_attr(&mut out, value);
    out
}

/// Validate that an XML element QName matches NCName or Prefix:NCName production.
pub fn validate_qname(name: &str) -> Result<(), &'static str> {
    if name.is_empty() || name.len() > 256 {
        return Err("invalid-qname-length");
    }
    let is_valid_start_char = |c: char| {
        matches!(
            c,
            'a'..='z'
                | 'A'..='Z'
                | '_'
                | '\u{C0}'..='\u{D6}'
                | '\u{D8}'..='\u{F6}'
                | '\u{F8}'..='\u{2FF}'
                | '\u{370}'..='\u{37D}'
                | '\u{37F}'..='\u{1FFF}'
                | '\u{200C}'..='\u{200D}'
                | '\u{2070}'..='\u{218F}'
                | '\u{2C00}'..='\u{2FEF}'
                | '\u{3001}'..='\u{D7FF}'
                | '\u{F900}'..='\u{FDCF}'
                | '\u{FDF0}'..='\u{FFFD}'
        )
    };
    let is_valid_char =
        |c: char| is_valid_start_char(c) || matches!(c, '-' | '.' | '0'..='9' | '\u{B7}');

    let mut parts = name.split(':');
    let first = parts.next().ok_or("empty-qname")?;
    let mut chars = first.chars();
    let first_char = chars.next().ok_or("empty-prefix")?;
    if !is_valid_start_char(first_char) || !chars.all(is_valid_char) {
        return Err("invalid-qname-char");
    }

    if let Some(second) = parts.next() {
        if parts.next().is_some() {
            return Err("multiple-colons-in-qname");
        }
        let mut chars = second.chars();
        let first_char = chars.next().ok_or("empty-local-name")?;
        if !is_valid_start_char(first_char) || !chars.all(is_valid_char) {
            return Err("invalid-qname-char");
        }
    }

    Ok(())
}

/// A lightweight, allocation-conscious XML element builder.
#[derive(Clone, Debug)]
pub struct XmlElement {
    name: String,
    attributes: Vec<(String, String)>,
    children: Vec<XmlElementContent>,
}

#[derive(Clone, Debug)]
enum XmlElementContent {
    Element(XmlElement),
    Text(String),
    Raw(String),
}

impl XmlElement {
    pub fn new(name: impl Into<String>) -> Self {
        let name = name.into();
        assert!(valid_xml_name(&name), "invalid XML element name");
        Self {
            name,
            attributes: Vec::new(),
            children: Vec::new(),
        }
    }

    pub fn namespaced(name: impl Into<String>, namespace: &str) -> Self {
        let mut element = Self::new(name);
        element
            .attributes
            .push(("xmlns".to_owned(), namespace.to_owned()));
        element
    }

    pub fn dynamic(name: &str) -> Result<Self, &'static str> {
        validate_qname(name)?;
        Ok(Self::new(name.to_owned()))
    }

    pub fn attr(mut self, name: impl Into<String>, value: impl ToString) -> Self {
        let name = name.into();
        assert!(valid_xml_name(&name), "invalid XML attribute name");
        self.attributes.push((name, value.to_string()));
        self
    }

    pub fn optional_attr(mut self, name: impl Into<String>, value: Option<impl ToString>) -> Self {
        if let Some(value) = value {
            let name = name.into();
            assert!(valid_xml_name(&name), "invalid XML attribute name");
            self.attributes.push((name, value.to_string()));
        }
        self
    }

    pub fn child(mut self, child: XmlElement) -> Self {
        self.children.push(XmlElementContent::Element(child));
        self
    }

    pub fn push_child(&mut self, child: XmlElement) {
        self.children.push(XmlElementContent::Element(child));
    }

    pub fn text(mut self, text: impl ToString) -> Self {
        self.children
            .push(XmlElementContent::Text(text.to_string()));
        self
    }

    pub fn raw_fragment(mut self, fragment: impl ToString) -> Self {
        self.children
            .push(XmlElementContent::Raw(fragment.to_string()));
        self
    }

    pub fn push_raw_fragment(&mut self, fragment: impl ToString) {
        self.children
            .push(XmlElementContent::Raw(fragment.to_string()));
    }

    /// Append an XML fragment string after validating its well-formedness with roxmltree.
    pub fn validated_fragment(mut self, fragment: &str) -> Result<Self, &'static str> {
        self.push_validated_fragment(fragment)?;
        Ok(self)
    }

    /// Append an XML fragment string after validating its well-formedness with roxmltree.
    pub fn push_validated_fragment(&mut self, fragment: &str) -> Result<(), &'static str> {
        if fragment.trim().is_empty() {
            return Ok(());
        }
        let wrapped = format!("<_root_>{fragment}</_root_>");
        roxmltree::Document::parse(&wrapped).map_err(|_| "malformed-fragment")?;
        self.push_raw_fragment(fragment);
        Ok(())
    }

    /// Render element to an XML string.
    pub fn finish(self) -> String {
        let mut out = String::new();
        self.write_to(&mut out);
        out
    }

    /// Render only the element's children (inner XML).
    pub fn finish_children(self) -> String {
        let mut out = String::new();
        for child in self.children {
            match child {
                XmlElementContent::Element(el) => el.write_to(&mut out),
                XmlElementContent::Text(t) => escape_xml_text(&mut out, &t),
                XmlElementContent::Raw(r) => out.push_str(&r),
            }
        }
        out
    }

    fn write_to(self, out: &mut String) {
        out.push('<');
        out.push_str(&self.name);
        for (k, v) in self.attributes {
            out.push(' ');
            out.push_str(&k);
            out.push_str("='");
            escape_xml_attr(out, &v);
            out.push('\'');
        }

        if self.children.is_empty() {
            out.push_str("/>");
        } else {
            out.push('>');
            for child in self.children {
                match child {
                    XmlElementContent::Element(el) => el.write_to(out),
                    XmlElementContent::Text(t) => escape_xml_text(out, &t),
                    XmlElementContent::Raw(r) => out.push_str(&r),
                }
            }
            out.push_str("</");
            out.push_str(&self.name);
            out.push('>');
        }
    }
}

/// Helper checking that node attributes are strictly within the allowed name list.
pub fn attributes_are(node: Node<'_, '_>, allowed: &[&str]) -> bool {
    node.attributes().all(|attribute| {
        attribute.namespace().is_none()
            && allowed.iter().any(|allowed| attribute.name() == *allowed)
    })
}

/// Helper checking that node text children contain only whitespace.
pub fn structural_text_is_empty(node: Node<'_, '_>) -> bool {
    node.children()
        .filter(|child| child.is_text())
        .all(|child| child.text().unwrap_or_default().trim().is_empty())
}

/// Helper checking that node text content has only whitespace.
pub fn has_only_whitespace_text(node: Node<'_, '_>) -> bool {
    node.children()
        .filter(|child| child.is_text())
        .all(|child| child.text().is_none_or(|text| text.trim().is_empty()))
}

/// Whether `name` is an ASCII `NCName` or `Prefix:NCName`. Builder names are
/// protocol literals, so an invalid one is a programming error.
fn valid_xml_name(name: &str) -> bool {
    let ncname = |part: &str| {
        part.as_bytes()
            .first()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    };
    let mut parts = name.split(':');
    parts.next().is_some_and(ncname) && parts.next().is_none_or(ncname) && parts.next().is_none()
}

/// Whether XML 1.0 (section 2.2) allows `character` in a document.
fn xml_10_character(character: char) -> bool {
    matches!(character, '\t' | '\n' | '\r')
        || ('\u{20}'..='\u{D7FF}').contains(&character)
        || ('\u{E000}'..='\u{FFFD}').contains(&character)
        || ('\u{10000}'..='\u{10FFFF}').contains(&character)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_text_and_attributes() {
        assert_eq!(
            xml_escape("a & b < c > d ' e \" f"),
            "a &amp; b &lt; c &gt; d ' e \" f"
        );
        assert_eq!(
            attr_escape("a & b < c > d ' e \" f"),
            "a &amp; b &lt; c &gt; d &apos; e &quot; f"
        );
    }

    #[test]
    fn validates_element_names() {
        assert!(validate_qname("query").is_ok());
        assert!(validate_qname("x:data").is_ok());
        assert!(validate_qname("").is_err());
        assert!(validate_qname("123bad").is_err());
        assert!(validate_qname("a:b:c").is_err());
    }

    #[test]
    fn builds_xml_elements() {
        let el =
            XmlElement::namespaced("query", "urn:xmpp:mam:2").child(XmlElement::new("flip-page"));
        assert_eq!(
            el.finish(),
            "<query xmlns='urn:xmpp:mam:2'><flip-page/></query>"
        );
    }
}
