//! Safe XML fragment builders for XEP-0359 elements.

use crate::error::SidError;
use crate::wire::validate_id;
use northstar_xml_builder::XmlElement;
use northstar_xmpp_types::jid::CanonicalJid;

const SID_NS: &str = "urn:xmpp:sid:0";

pub fn build_origin_id(id: &str) -> Result<String, SidError> {
    validate_id(id)?;
    Ok(XmlElement::namespaced("origin-id", SID_NS)
        .attr("id", id)
        .finish())
}

pub fn build_stanza_id(id: &str, by: &CanonicalJid) -> Result<String, SidError> {
    validate_id(id)?;
    Ok(XmlElement::namespaced("stanza-id", SID_NS)
        .attr("id", id)
        .attr("by", by)
        .finish())
}

pub fn build_referenced_stanza(id: &str, by: Option<&CanonicalJid>) -> Result<String, SidError> {
    validate_id(id)?;
    Ok(XmlElement::namespaced("referenced-stanza", SID_NS)
        .attr("id", id)
        .optional_attr("by", by)
        .finish())
}
