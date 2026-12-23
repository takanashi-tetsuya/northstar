//! Preserves serialized XML while rewriting a stanza's root attributes and namespace or appending children.

use crate::escape::attr_escape;
use crate::{ValidatedXmlFragment, XmlElement};
use roxmltree::{Document, Node};
use std::borrow::Cow;

mod presence_avatar;
pub use presence_avatar::project_presence_avatar;

#[cfg(test)]
mod scoped_tests;

pub fn remove_root_attribute(raw: &str, name: &str) -> String {
    if Document::parse(raw).is_err() {
        return raw.to_owned();
    }
    let Some(opening) = parse_root_opening(raw) else {
        return raw.to_owned();
    };
    let mut rewritten = raw.to_owned();
    let mut removals = opening
        .attributes
        .iter()
        .filter(|attribute| attribute.name == name)
        .map(|attribute| attribute.removal_start..attribute.end)
        .collect::<Vec<_>>();
    removals.sort_by_key(|range| std::cmp::Reverse(range.start));
    for range in removals {
        rewritten.replace_range(range, "");
    }
    rewritten
}

pub fn set_from(raw: &str, from: &str) -> String {
    rewrite_root_attribute(raw, "from", from, true)
}

pub fn set_to(raw: &str, to: &str) -> String {
    rewrite_root_attribute(raw, "to", to, false)
}

/// Rebinds the root element's namespace prefix (or default namespace) to the
/// client stanza namespace while preserving the serialized payload. This is
/// used at the authenticated S2S-to-C2S boundary, where forwarding an
/// explicit `jabber:server` root would make the stanza foreign to clients.
pub fn set_client_namespace(raw: &str) -> String {
    let Ok(document) = Document::parse(raw) else {
        return raw.to_owned();
    };
    let root = document.root_element();
    if root.tag_name().namespace() == Some("jabber:client") {
        return raw.to_owned();
    }
    let Some(opening) = parse_root_opening(raw) else {
        return raw.to_owned();
    };
    let namespace_attribute = opening.element_name.split_once(':').map_or_else(
        || "xmlns".to_owned(),
        |(prefix, _)| format!("xmlns:{prefix}"),
    );
    let mut rewritten = raw.to_owned();
    let mut removals = opening
        .attributes
        .iter()
        .filter(|attribute| attribute.name == namespace_attribute)
        .map(|attribute| attribute.removal_start..attribute.end)
        .collect::<Vec<_>>();
    removals.sort_by_key(|range| std::cmp::Reverse(range.start));
    for range in removals {
        rewritten.replace_range(range, "");
    }
    let Some(opening) = parse_root_opening(&rewritten) else {
        return raw.to_owned();
    };
    rewritten.insert_str(
        opening.insertion,
        &format!(" {namespace_attribute}='jabber:client'"),
    );
    rewritten
}

const CLIENT_NAMESPACE_DECLARATION: &str = " xmlns='jabber:client'";

/// Where a stanza that relies on the default namespace of its TCP stream has
/// to declare it. `None` when it is no stanza, has a prefix or declares its
/// own default namespace.
fn inherited_client_namespace(raw: &str) -> Option<usize> {
    let opening = parse_root_opening(raw)?;
    let inherits = matches!(opening.element_name.as_str(), "message" | "presence" | "iq")
        && !opening
            .attributes
            .iter()
            .any(|attribute| attribute.name == "xmlns");
    inherits.then_some(opening.insertion)
}

/// A stanza as it is sent where no stream element declares `jabber:client`
/// for it: every WebSocket message is a document of its own (RFC 7395
/// section 3.3.3), and the `<body/>` of BOSH declares its own namespace
/// (XEP-0206 section 4). Anything else is returned unchanged.
pub fn stanza_without_stream(raw: &str) -> Cow<'_, str> {
    match inherited_client_namespace(raw) {
        Some(position) => {
            let mut declared =
                String::with_capacity(raw.len() + CLIENT_NAMESPACE_DECLARATION.len());
            declared.push_str(&raw[..position]);
            declared.push_str(CLIENT_NAMESPACE_DECLARATION);
            declared.push_str(&raw[position..]);
            Cow::Owned(declared)
        }
        None => Cow::Borrowed(raw),
    }
}

/// The number of bytes [`stanza_without_stream`] takes for `raw`.
pub fn stanza_without_stream_len(raw: &str) -> usize {
    let declaration =
        inherited_client_namespace(raw).map_or(0, |_| CLIENT_NAMESPACE_DECLARATION.len());
    raw.len().saturating_add(declaration)
}

/// Removes the default namespace declaration (`xmlns='…'`) from the start
/// tags of `elements` when that declaration binds `namespace`.
///
/// `elements` must be element nodes of a document parsed from exactly `raw`.
/// Each start tag is read by [`parse_root_opening`] over the element's parsed
/// range, so text, CDATA, comments, attribute values and descendants that
/// contain the same characters are never edited, and a `>` inside an
/// attribute value cannot end the start tag early. A default declaration that
/// binds another namespace and prefixed declarations are kept. Returns `None`
/// when a node is not an element or its start tag cannot be read.
pub fn remove_default_namespace_declarations(
    raw: &str,
    elements: &[Node<'_, '_>],
    namespace: &str,
) -> Option<String> {
    let mut removals = Vec::with_capacity(elements.len());
    for element in elements {
        if !element.is_element() {
            return None;
        }
        let range = element.range();
        let opening = parse_root_opening(raw.get(range.clone())?)?;
        let Some(declaration) = opening
            .attributes
            .iter()
            .find(|attribute| attribute.name == "xmlns")
        else {
            continue;
        };
        // The element declares its own default namespace, so the parser's
        // resolved default namespace for it is exactly this declaration
        // (with entity references already decoded).
        if element.default_namespace() != Some(namespace) {
            continue;
        }
        removals.push(range.start + declaration.removal_start..range.start + declaration.end);
    }
    removals.sort_unstable_by_key(|range| std::cmp::Reverse(range.start));
    removals.dedup();
    let mut rewritten = raw.to_owned();
    for range in removals {
        rewritten.replace_range(range, "");
    }
    Some(rewritten)
}

/// Returns `element`'s serialized bytes, taken from `raw`, with the namespace
/// declarations it needs to keep its meaning once it is inserted as a child
/// of `destination` (an element of another parsed document).
///
/// Every binding in scope at `element` that its own start tag does not
/// declare and that `destination` does not already provide with the same URI
/// is declared on the start tag. When `element` has no default namespace but
/// `destination` has one, the default is reset with an empty declaration.
/// The contents are copied as parsed, never searched as text. Returns `None`
/// when the start tag cannot be read.
pub fn element_for_context(
    raw: &str,
    element: Node<'_, '_>,
    destination: Node<'_, '_>,
) -> Option<String> {
    if !element.is_element() {
        return None;
    }
    let source = raw.get(element.range())?;
    let opening = parse_root_opening(source)?;
    let declares = |name: &str| {
        opening
            .attributes
            .iter()
            .any(|attribute| attribute.name == name)
    };
    let mut declarations = String::new();
    for binding in element.namespaces() {
        if binding.uri().is_empty() {
            continue;
        }
        let attribute = match binding.name() {
            Some(prefix) => format!("xmlns:{prefix}"),
            None => "xmlns".to_owned(),
        };
        if declares(&attribute)
            || destination.lookup_namespace_uri(binding.name()) == Some(binding.uri())
        {
            continue;
        }
        declarations.push_str(&format!(" {attribute}='{}'", attr_escape(binding.uri())));
    }
    let has_default =
        |node: Node<'_, '_>| node.default_namespace().is_some_and(|uri| !uri.is_empty());
    if !has_default(element) && has_default(destination) && !declares("xmlns") {
        declarations.push_str(" xmlns=''");
    }
    let mut output = String::with_capacity(source.len() + declarations.len());
    output.push_str(&source[..opening.insertion]);
    output.push_str(&declarations);
    output.push_str(&source[opening.insertion..]);
    Some(output)
}

#[derive(Debug)]
pub struct RootOpeningAttribute {
    pub name: String,
    pub value: String,
    /// Includes the XML whitespace immediately preceding this attribute so
    /// removing it cannot concatenate the neighbouring attributes.
    pub removal_start: usize,
    pub end: usize,
}

#[derive(Debug)]
pub struct RootOpening {
    pub element_name: String,
    pub insertion: usize,
    pub attributes: Vec<RootOpeningAttribute>,
}

pub fn rewrite_root_attribute(
    raw: &str,
    name: &str,
    value: &str,
    ensure_client_namespace: bool,
) -> String {
    let Ok(document) = Document::parse(raw) else {
        return raw.to_owned();
    };
    let root = document.root_element();
    let Some(opening) = parse_root_opening(raw) else {
        return raw.to_owned();
    };

    let mut rewritten = raw.to_owned();
    let mut removals = opening
        .attributes
        .iter()
        .filter(|attribute| attribute.name == name)
        .map(|attribute| attribute.removal_start..attribute.end)
        .collect::<Vec<_>>();
    removals.sort_by_key(|range| std::cmp::Reverse(range.start));
    for range in removals {
        rewritten.replace_range(range, "");
    }

    // Attribute removal changes byte offsets, so locate the safe insertion
    // point again. The document was already validated and only complete
    // attributes were removed above.
    let Some(opening) = parse_root_opening(&rewritten) else {
        return raw.to_owned();
    };
    let namespace = if ensure_client_namespace && root.lookup_namespace_uri(None).is_none() {
        " xmlns='jabber:client'"
    } else {
        ""
    };
    rewritten.insert_str(
        opening.insertion,
        &format!("{namespace} {name}='{}'", attr_escape(value)),
    );
    rewritten
}

pub fn set_root_attribute(raw: &str, name: &str, value: &str) -> String {
    rewrite_root_attribute(raw, name, value, false)
}

pub fn append_root_element(raw: &str, child: &XmlElement) -> Option<String> {
    append_root_validated_fragment(raw, &child.finish())
}

pub fn append_root_validated_fragment(raw: &str, child: &str) -> Option<String> {
    // `raw` is commonly a stanza restored from durable storage. Validate it
    // under the same size/depth/node/attribute and restricted-XML policy as
    // the child before performing the lexical-preservation splice.
    ValidatedXmlFragment::parse(raw).ok()?;
    let child = ValidatedXmlFragment::parse(child).ok()?;
    let document = Document::parse(raw).ok()?;
    append_validated_child_to_range(raw, document.root_element().range(), child.as_str())
}

pub fn append_element_child(
    raw: &str,
    element_range: std::ops::Range<usize>,
    child: &XmlElement,
) -> Option<String> {
    ValidatedXmlFragment::parse(raw).ok()?;
    let child = ValidatedXmlFragment::parse(&child.finish()).ok()?;
    append_validated_child_to_range(raw, element_range, child.as_str())
}

pub fn append_validated_child_to_range(
    raw: &str,
    element_range: std::ops::Range<usize>,
    child: &str,
) -> Option<String> {
    let element = raw.get(element_range.clone())?;
    let opening = parse_root_opening(element)?;
    let mut rewritten = raw.to_owned();
    if element.as_bytes().get(opening.insertion) == Some(&b'/') {
        let closing = XmlElement::dynamic(&opening.element_name).ok()?.close();
        let insertion = element_range.start.checked_add(opening.insertion)?;
        rewritten.replace_range(insertion..insertion + 2, &format!(">{child}{closing}"));
        return Some(rewritten);
    }
    let closing = element.rfind("</")?;
    rewritten.insert_str(element_range.start.checked_add(closing)?, child);
    Some(rewritten)
}

/// Locate only attributes on the document's root start tag. This is a lexical
/// preservation pass performed after a real XML parse; it deliberately never
/// searches payload text or nested elements.
pub fn parse_root_opening(raw: &str) -> Option<RootOpening> {
    let bytes = raw.as_bytes();
    let mut cursor = raw.len() - raw.trim_start().len();
    if bytes.get(cursor) != Some(&b'<') {
        return None;
    }
    cursor += 1;
    if matches!(bytes.get(cursor), Some(b'!' | b'?' | b'/')) {
        return None;
    }
    let element_start = cursor;
    while let Some(byte) = bytes.get(cursor) {
        if byte.is_ascii_whitespace() || matches!(byte, b'>' | b'/') {
            break;
        }
        cursor += 1;
    }
    let element_name = raw.get(element_start..cursor)?.to_owned();

    let mut attributes = Vec::new();
    loop {
        let whitespace_start = cursor;
        while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
            cursor += 1;
        }
        match bytes.get(cursor) {
            Some(b'>') => {
                return Some(RootOpening {
                    element_name,
                    insertion: cursor,
                    attributes,
                });
            }
            Some(b'/') if bytes.get(cursor + 1) == Some(&b'>') => {
                return Some(RootOpening {
                    element_name,
                    insertion: cursor,
                    attributes,
                });
            }
            None => return None,
            _ => {}
        }

        let name_start = cursor;
        while let Some(byte) = bytes.get(cursor) {
            if byte.is_ascii_whitespace() || matches!(byte, b'=' | b'>' | b'/') {
                break;
            }
            cursor += 1;
        }
        let attribute_name = raw.get(name_start..cursor)?.to_owned();
        while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
            cursor += 1;
        }
        if bytes.get(cursor) != Some(&b'=') {
            return None;
        }
        cursor += 1;
        while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
            cursor += 1;
        }
        let quote = *bytes.get(cursor)?;
        if quote != b'\'' && quote != b'"' {
            return None;
        }
        cursor += 1;
        let value_start = cursor;
        while bytes.get(cursor).copied() != Some(quote) {
            cursor += 1;
            if cursor >= bytes.len() {
                return None;
            }
        }
        cursor += 1;
        attributes.push(RootOpeningAttribute {
            name: attribute_name,
            value: raw.get(value_start..cursor - 1)?.to_owned(),
            removal_start: whitespace_start,
            end: cursor,
        });
    }
}

/// A TCP stanza with no namespace declaration inherits `jabber:client` from
/// the surrounding stream. An explicit empty default namespace is different:
/// it resets that inherited namespace and therefore cannot be a core stanza.
pub fn root_resets_default_namespace(raw: &str) -> bool {
    parse_root_opening(raw).is_some_and(|opening| {
        opening
            .attributes
            .iter()
            .any(|attribute| attribute.name == "xmlns" && attribute.value.is_empty())
    })
}
