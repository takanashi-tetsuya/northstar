//! PEP event rendering shared by the PEP and vCard handlers.

use anyhow::{Context, Result};
use northstar_xml_builder::rewrite::remove_default_namespace_declarations;
use northstar_xml_builder::XmlElement;

const NS_PUBSUB: &str = "http://jabber.org/protocol/pubsub";

/// Removes only an `<item>` root's inherited PubSub namespace before the
/// item is embedded below `pubsub#event`. Nested payload namespace
/// declarations are deliberately preserved.
pub fn strip_pubsub_item_root_namespaces(payload: &str) -> Result<String> {
    strip_top_level_pubsub_namespaces(payload, |element| element.tag_name().name() == "item")
}

/// Removes the PubSub default namespace declaration from the top-level
/// elements of `payload` that `select` accepts. The payload is parsed inside
/// a synthetic wrapper and each start tag is rewritten from its parsed range
/// (`remove_default_namespace_declarations`), so the same characters in text,
/// CDATA, comments, attribute values or nested elements are never edited.
pub(crate) fn strip_top_level_pubsub_namespaces(
    payload: &str,
    select: impl Fn(roxmltree::Node<'_, '_>) -> bool,
) -> Result<String> {
    let root = XmlElement::new("root");
    let prefix_len = root.open().len();
    let suffix_len = root.close().len();
    let wrapped = root.validated_fragment(payload)?.finish();
    if wrapped.len() < prefix_len + suffix_len {
        // An empty payload finishes as a self-closing wrapper.
        return Ok(payload.to_owned());
    }
    let document = roxmltree::Document::parse(&wrapped)?;
    let elements = document
        .root_element()
        .children()
        .filter(|child| child.is_element() && select(*child))
        .collect::<Vec<_>>();
    let rewritten = remove_default_namespace_declarations(&wrapped, &elements, NS_PUBSUB)
        .context("PubSub item start tag could not be read")?;
    rewritten
        .get(prefix_len..rewritten.len() - suffix_len)
        .map(ToOwned::to_owned)
        .context("PubSub item wrapper was not preserved")
}

/// Renders the `<items/>` event of one profile item published on `node`.
pub fn profile_item_event(node: &str, payload: &str) -> Result<String> {
    let payload = strip_pubsub_item_root_namespaces(payload)?;
    let mut event = XmlElement::new("items").attr("node", node);
    event.push_validated_fragment(&payload)?;
    Ok(event.finish())
}

#[cfg(test)]
mod hostile_input_tests;
