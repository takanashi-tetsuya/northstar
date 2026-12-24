//! Stream openings, stream errors and stanza namespaces of the S2S wire.

use anyhow::{Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
/// The typed stanza error vocabulary every federation error builder takes.
pub use northstar_xml_builder::stanza::{StanzaErrorCondition, StanzaErrorType};
use northstar_xml_builder::stream::StreamErrorCondition;
use northstar_xml_builder::XmlElement;
use northstar_xmpp_types::jid::prepare_domainpart;

/// Whether two S2S domains are the same after domainpart preparation; an invalid domain matches nothing.
pub fn same_s2s_domain(left: &str, right: &str) -> bool {
    matches!(
        (prepare_domainpart(left), prepare_domainpart(right)),
        (Ok(left), Ok(right)) if left == right
    )
}

/// The element for a stream condition name; an undefined name becomes
/// `undefined-condition`.
pub fn stream_error_element(condition: &str) -> &'static str {
    StreamErrorCondition::from_name(condition)
        .unwrap_or(StreamErrorCondition::UndefinedCondition)
        .as_str()
}

pub fn peer_stream_error_condition(raw: &str) -> Option<String> {
    let trimmed = raw.trim_start();
    if !trimmed.starts_with("<stream:error") {
        return None;
    }
    let parseable = if trimmed.contains("xmlns:stream=") {
        trimmed.to_owned()
    } else {
        trimmed.replacen(
            "<stream:error",
            "<stream:error xmlns:stream='http://etherx.jabber.org/streams'",
            1,
        )
    };
    let document = roxmltree::Document::parse(&parseable).ok()?;
    let root = document.root_element();
    if root.tag_name().name() != "error"
        || root.tag_name().namespace() != Some("http://etherx.jabber.org/streams")
    {
        return None;
    }
    root.children()
        .find(|child| {
            child.is_element()
                && child.tag_name().namespace() == Some("urn:ietf:params:xml:ns:xmpp-streams")
        })
        .map(|child| child.tag_name().name().to_owned())
        .or_else(|| Some("undefined-condition".to_owned()))
}

pub fn stream_attribute(xml: &str, name: &str) -> Option<String> {
    if !matches!(name, "from" | "to" | "id" | "version") {
        return None;
    }
    let complete = format!("{xml}</stream:stream>");
    let document = roxmltree::Document::parse(&complete).ok()?;
    let root = document.root_element();
    if root.tag_name().name() != "stream"
        || root.tag_name().namespace() != Some("http://etherx.jabber.org/streams")
        || root.lookup_namespace_uri(None) != Some("jabber:server")
        || !root
            .attribute("version")
            .is_some_and(supported_stream_version)
        || root.children().any(|child| {
            child.is_element() || child.text().is_some_and(|text| !text.trim().is_empty())
        })
        || root
            .attributes()
            .any(|attribute| match attribute.namespace() {
                None => !matches!(attribute.name(), "from" | "to" | "id" | "version"),
                Some("http://www.w3.org/XML/1998/namespace") => {
                    attribute.name() != "lang"
                        || !northstar_xmpp_types::text::valid_language_tag(attribute.value())
                }
                Some(_) => false,
            })
    {
        return None;
    }
    let value = root.attribute(name)?;
    if value.is_empty() || value.len() > 1_024 || value.chars().any(char::is_control) {
        return None;
    }
    match name {
        "from" | "to" => northstar_xmpp_types::jid::prepare_domainpart(value).ok(),
        // Stream IDs are opaque and case-sensitive. The previous textual
        // scanner lowercased every attribute, breaking Dialback correlation
        // against peers that use uppercase or mixed-case IDs.
        _ => Some(value.to_owned()),
    }
}

fn supported_stream_version(version: &str) -> bool {
    let Some((major, minor)) = version.split_once('.') else {
        return false;
    };
    !major.is_empty()
        && !minor.is_empty()
        && major.bytes().all(|byte| byte.is_ascii_digit())
        && minor.bytes().all(|byte| byte.is_ascii_digit())
        && major.trim_start_matches('0') == "1"
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct S2sStreamOpening {
    pub from: String,
    pub to: String,
}

pub fn parse_s2s_stream_opening(xml: &str) -> std::result::Result<S2sStreamOpening, &'static str> {
    let qname = xml
        .strip_prefix('<')
        .and_then(|remainder| {
            let end = remainder
                .find(|character: char| {
                    character.is_ascii_whitespace() || matches!(character, '>' | '/')
                })
                .unwrap_or(remainder.len());
            (end != 0).then_some(&remainder[..end])
        })
        .ok_or("not-well-formed")?;
    if qname.rsplit_once(':').map_or(qname, |(_, local)| local) == "stream"
        && qname != "stream:stream"
    {
        return Err("bad-namespace-prefix");
    }
    let complete = format!("{xml}</stream:stream>");
    let document = roxmltree::Document::parse(&complete).map_err(|_| "not-well-formed")?;
    let root = document.root_element();
    if root.tag_name().name() != "stream"
        || root.tag_name().namespace() != Some("http://etherx.jabber.org/streams")
        || root.lookup_namespace_uri(None) != Some("jabber:server")
    {
        return Err("invalid-namespace");
    }
    if !root
        .attribute("version")
        .is_some_and(supported_stream_version)
    {
        return Err("unsupported-version");
    }
    if root
        .children()
        .any(|child| child.is_element() || child.text().is_some_and(|text| !text.trim().is_empty()))
    {
        return Err("not-well-formed");
    }
    for attribute in root.attributes() {
        let allowed = match attribute.namespace() {
            None => matches!(attribute.name(), "from" | "to" | "id" | "version"),
            Some("http://www.w3.org/XML/1998/namespace") => {
                attribute.name() == "lang"
                    && northstar_xmpp_types::text::valid_language_tag(attribute.value())
            }
            // RFC 6120 permits stream-header extension attributes only when
            // they are namespace-qualified, preventing collisions with core
            // attributes added by later protocol versions.
            Some(_) => true,
        };
        if !allowed {
            return Err("bad-format");
        }
    }
    let parse_domain = |name| {
        root.attribute(name)
            .filter(|value| {
                !value.is_empty() && value.len() <= 1_024 && !value.chars().any(char::is_control)
            })
            .and_then(|value| northstar_xmpp_types::jid::prepare_domainpart(value).ok())
            .ok_or("improper-addressing")
    };
    let from = parse_domain("from")?;
    let to = parse_domain("to")?;
    // RFC 6120 §4.7.3 requires receivers to ignore an initiator's stream id,
    // including an empty one.
    Ok(S2sStreamOpening { from, to })
}

/// Recover only a syntactically safe initiating domain for the `to` attribute
/// of an initial stream-error response.  RFC 6120 requires that response to be
/// a complete receiving-stream header even when another opening attribute (for
/// example the stream namespace or version) is invalid.
pub fn stream_opening_remote_domain(xml: &str) -> Option<String> {
    let complete = format!("{xml}</stream:stream>");
    let document = roxmltree::Document::parse(&complete).ok()?;
    let root = document.root_element();
    if root.tag_name().name() != "stream" || root.children().any(|child| child.is_element()) {
        return None;
    }
    root.attribute("from")
        .filter(|value| {
            !value.is_empty() && value.len() <= 1_024 && !value.chars().any(char::is_control)
        })
        .and_then(|value| northstar_xmpp_types::jid::prepare_domainpart(value).ok())
}

pub fn client_open(from: &str, to: &str) -> String {
    XmlElement::new("stream:stream")
        .attr("xmlns", "jabber:server")
        .attr("xmlns:stream", "http://etherx.jabber.org/streams")
        .attr("xmlns:db", "jabber:server:dialback")
        .attr("from", from)
        .attr("to", to)
        .attr("version", "1.0")
        .attr("xml:lang", "en")
        .open()
}

pub fn server_open(from: &str, to: &str, id: &str) -> String {
    XmlElement::new("stream:stream")
        .attr("xmlns", "jabber:server")
        .attr("xmlns:stream", "http://etherx.jabber.org/streams")
        .attr("xmlns:db", "jabber:server:dialback")
        .attr("from", from)
        .attr("to", to)
        .attr("id", id)
        .attr("version", "1.0")
        .attr("xml:lang", "en")
        .open()
}

pub fn client_namespace(raw: &str) -> String {
    stanza_namespace(raw, "jabber:server", "jabber:client")
}

pub fn server_namespace(raw: &str) -> String {
    stanza_namespace(raw, "jabber:client", "jabber:server")
}

/// Moves a stanza from the namespace of one kind of stream to that of another.
/// The body, the subject, the error and whatever else belongs to the stanza
/// itself may declare the namespace once more; they move with it. Anything
/// deeper is opaque: a forwarded stanza keeps the namespace it was sent in.
pub fn stanza_namespace(raw: &str, source: &str, target: &str) -> String {
    let Ok(document) = roxmltree::Document::parse(raw) else {
        return raw.to_owned();
    };
    let root = document.root_element();
    let namespace = root.lookup_namespace_uri(None);
    if namespace != Some(source) && namespace.is_some() {
        return raw.to_owned();
    }

    let Some((name_end, default_namespace)) = root_opening_namespace(raw) else {
        return raw.to_owned();
    };
    let mut namespaced = raw.to_owned();
    let declarations = root
        .children()
        .filter(|child| child.is_element() && child.tag_name().namespace() == Some(source))
        .filter_map(|child| {
            let start = child.range().start;
            let (_, declared) = root_opening_namespace(raw.get(child.range())?)?;
            declared.map(|(value_start, value_end)| start + value_start..start + value_end)
        })
        .filter(|declared| raw.get(declared.clone()) == Some(source))
        .collect::<Vec<_>>();
    for declared in declarations.into_iter().rev() {
        namespaced.replace_range(declared, target);
    }
    if namespace == Some(source) {
        let Some((value_start, value_end)) = default_namespace else {
            return raw.to_owned();
        };
        namespaced.replace_range(value_start..value_end, target);
        return namespaced;
    }

    namespaced.insert_str(name_end, &format!(" xmlns='{target}'"));
    namespaced
}

/// Return the end of the root element name and the byte range of its default
/// namespace value. XML has already been validated by `roxmltree`; this small
/// lexical pass exists only so conversion preserves the stanza byte-for-byte
/// apart from the namespace declarations it changes.
fn root_opening_namespace(raw: &str) -> Option<(usize, Option<(usize, usize)>)> {
    let bytes = raw.as_bytes();
    let mut cursor = raw.len() - raw.trim_start().len();
    if bytes.get(cursor) != Some(&b'<') {
        return None;
    }
    cursor += 1;
    if matches!(bytes.get(cursor), Some(b'!' | b'?' | b'/')) {
        return None;
    }

    while let Some(byte) = bytes.get(cursor) {
        if byte.is_ascii_whitespace() || matches!(byte, b'>' | b'/') {
            break;
        }
        cursor += 1;
    }
    let name_end = cursor;

    loop {
        while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
            cursor += 1;
        }
        if matches!(bytes.get(cursor), None | Some(b'>' | b'/')) {
            return Some((name_end, None));
        }

        let attribute_start = cursor;
        while let Some(byte) = bytes.get(cursor) {
            if byte.is_ascii_whitespace() || matches!(byte, b'=' | b'>' | b'/') {
                break;
            }
            cursor += 1;
        }
        let attribute_name = raw.get(attribute_start..cursor)?;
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
        let value_end = cursor;
        cursor += 1;
        if attribute_name == "xmlns" {
            return Some((name_end, Some((value_start, value_end))));
        }
    }
}

pub fn decode_external(value: &str) -> Result<String> {
    if value.is_empty() || value == "=" {
        return Ok(String::new());
    }
    String::from_utf8(STANDARD.decode(value)?).context("SASL EXTERNAL identity is not UTF-8")
}

/// Largest S2S error reply that still reflects the original payload. RFC 6120
/// section 8.3.1 makes the payload optional; a peer must not be able to make
/// us queue (and retain in the durable outbox) a copy of every large stanza
/// it sends us.
pub const S2S_REFLECTED_ERROR_MAX_BYTES: usize = 4 * 1024;

pub fn s2s_stanza_error(
    root: roxmltree::Node<'_, '_>,
    error_type: StanzaErrorType,
    condition: StanzaErrorCondition,
) -> String {
    // The error is in the namespace of the stanza, whichever that is.
    let error = XmlElement::new("error")
        .attr("type", error_type.as_str())
        .child(
            XmlElement::new(condition.as_str())
                .attr("xmlns", "urn:ietf:params:xml:ns:xmpp-stanzas"),
        );
    let reflected =
        northstar_xml_builder::stanza::reflected_stanza_error(root, &error.clone().finish());
    if reflected.len() <= S2S_REFLECTED_ERROR_MAX_BYTES {
        return reflected;
    }
    let name = match root.tag_name().name() {
        "message" => "message",
        "presence" => "presence",
        "iq" => "iq",
        _ => return reflected,
    };
    let mut minimal = XmlElement::new(name)
        .attr("xmlns", "jabber:server")
        .attr("type", "error");
    if let Some(id) = root.attribute("id") {
        minimal = minimal.attr("id", id);
    }
    if let Some(from) = root.attribute("to") {
        minimal = minimal.attr("from", from);
    }
    if let Some(to) = root.attribute("from") {
        minimal = minimal.attr("to", to);
    }
    minimal.child(error).finish()
}

pub fn s2s_iq_result(id: &str, from: &str, to: &str, payload: &str) -> String {
    XmlElement::new("iq")
        .attr("xmlns", "jabber:server")
        .attr("type", "result")
        .attr("id", id)
        .attr("from", from)
        .attr("to", to)
        .validated_fragment(payload)
        .expect("server-generated S2S IQ payload must be valid XML")
        .finish()
}

/// An IQ error reply with the RFC 6120 recommended type for `condition`.
pub fn s2s_iq_error(id: &str, from: &str, to: &str, condition: StanzaErrorCondition) -> String {
    XmlElement::new("iq")
        .attr("xmlns", "jabber:server")
        .attr("type", "error")
        .attr("id", id)
        .attr("from", from)
        .attr("to", to)
        .child(
            XmlElement::new("error")
                .attr("type", condition.default_type().as_str())
                .child(
                    XmlElement::new(condition.as_str())
                        .attr("xmlns", "urn:ietf:params:xml:ns:xmpp-stanzas"),
                ),
        )
        .finish()
}

#[cfg(test)]
mod reflected_error_tests {
    use super::*;

    #[test]
    fn large_s2s_stanza_errors_do_not_reflect_the_payload() {
        let body = "x".repeat(512 * 1024);
        let raw = format!(
            "<message xmlns='jabber:server' type='bogus' id='m1' from='a@evil.example' to='b@local.example'><body>{body}</body></message>"
        );
        let document = roxmltree::Document::parse(&raw).unwrap();
        let reply = s2s_stanza_error(
            document.root_element(),
            StanzaErrorType::Modify,
            StanzaErrorCondition::BadRequest,
        );
        assert!(
            reply.len() <= S2S_REFLECTED_ERROR_MAX_BYTES,
            "{}",
            reply.len()
        );
        let reply = roxmltree::Document::parse(&reply).unwrap();
        let root = reply.root_element();
        assert_eq!(root.tag_name().name(), "message");
        assert_eq!(root.attribute("type"), Some("error"));
        assert_eq!(root.attribute("id"), Some("m1"));
        assert_eq!(root.attribute("from"), Some("b@local.example"));
        assert_eq!(root.attribute("to"), Some("a@evil.example"));
        assert!(root
            .descendants()
            .any(|node| node.tag_name().name() == "bad-request"));
    }

    #[test]
    fn small_s2s_stanza_errors_still_reflect_the_payload() {
        let raw = "<message xmlns='jabber:server' type='bogus' id='m1' from='a@r.example' to='b@l.example'><body>hi</body></message>";
        let document = roxmltree::Document::parse(raw).unwrap();
        let reply = s2s_stanza_error(
            document.root_element(),
            StanzaErrorType::Modify,
            StanzaErrorCondition::BadRequest,
        );
        assert!(reply.contains("<body>hi</body>"), "{reply}");
    }
}

#[test]
fn per_domain_byte_budget_is_the_row_share_of_the_global_budget() {
    let policy = crate::S2sOutboxPolicy::new(60, 100_000, 1 << 30, 10_000);
    assert_eq!(policy.max_bytes_per_domain(), (1_i64 << 30) / 10);
    let policy = crate::S2sOutboxPolicy::new(60, 10, 1000, 10);
    assert_eq!(policy.max_bytes_per_domain(), 1000);
}

#[cfg(test)]
mod stream_open_tests {
    use super::{
        client_open, parse_s2s_stream_opening, peer_stream_error_condition, server_open,
        stream_attribute, stream_opening_remote_domain, supported_stream_version,
    };

    #[test]
    fn s2s_streams_advertise_the_dialback_prefix() {
        assert!(client_open("a.example", "b.example").contains("xmlns:db='jabber:server:dialback'"));
        assert!(server_open("b.example", "a.example", "id")
            .contains("xmlns:db='jabber:server:dialback'"));
    }

    #[test]
    fn parses_stream_attributes_as_xml_and_preserves_opaque_ids() {
        let opening = "<stream:stream\n xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:server'\n from = 'EXAMPLE.test.' to=\"B\u{fc}CHER.example\" id = 'AbC-123' version='1.0'>";
        assert_eq!(
            stream_attribute(opening, "from").as_deref(),
            Some("example.test")
        );
        assert_eq!(
            stream_attribute(opening, "to").as_deref(),
            Some("bücher.example")
        );
        assert_eq!(stream_attribute(opening, "id").as_deref(), Some("AbC-123"));
        assert_eq!(stream_attribute(opening, "version").as_deref(), Some("1.0"));
    }

    #[test]
    fn rejects_substring_spoofing_wrong_namespaces_and_duplicate_attributes() {
        for opening in [
            "<stream:stream xmlns:stream='urn:wrong' data-from='evil.test' to='local.test'>",
            "<stream:stream xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:server' version='1.0' from='a.test' from='b.test' to='local.test'>",
            "<stream:stream xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:server' version='1.0' from='bad domain' to='local.test'>",
            "<stream:stream xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:client' version='1.0' from='a.test' to='local.test'>",
            "<stream:stream xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:server' version='0.9' from='a.test' to='local.test'>",
        ] {
            assert!(stream_attribute(opening, "from").is_none(), "accepted {opening}");
        }
    }

    #[test]
    fn validates_complete_s2s_stream_opening_semantics() {
        let opening = parse_s2s_stream_opening(
            "<stream:stream xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:server' from='REMOTE.test.' to='B\u{fc}cher.example' id='Opaque-ID' version='1.0'>",
        )
        .unwrap();
        assert_eq!(opening.from, "remote.test");
        assert_eq!(opening.to, "bücher.example");
        assert_eq!(
            parse_s2s_stream_opening(
                "<stream:stream xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:server' from='a.test' to='b.test' id='' version='1.0'>"
            )
            .unwrap()
            .from,
            "a.test"
        );
        for (invalid, condition) in [
            (
                "<s:stream xmlns:s='http://etherx.jabber.org/streams' xmlns='jabber:server' from='a.test' to='b.test' version='1.0'>",
                "bad-namespace-prefix",
            ),
            (
                "<stream:stream xmlns:stream='urn:wrong' xmlns='jabber:server' from='a.test' to='b.test' version='1.0'>",
                "invalid-namespace",
            ),
            (
                "<stream:stream xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:client' from='a.test' to='b.test' version='1.0'>",
                "invalid-namespace",
            ),
            (
                "<stream:stream xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:server' from='a.test' to='b.test' version='0.9'>",
                "unsupported-version",
            ),
            (
                "<stream:stream xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:server' to='b.test' version='1.0'>",
                "improper-addressing",
            ),
        ] {
            assert_eq!(parse_s2s_stream_opening(invalid), Err(condition));
        }
    }

    #[test]
    fn s2s_stream_versions_accept_supported_one_x_minors_only() {
        for version in ["1.0", "1.1", "1.999"] {
            assert!(supported_stream_version(version), "rejected {version}");
        }
        for version in ["", "1", "1.", ".0", "0.9", "2.0", "1.x", "1.0.1"] {
            assert!(!supported_stream_version(version), "accepted {version}");
        }
        let opening = parse_s2s_stream_opening(
            "<stream:stream xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:server' from='remote.test' to='local.test' version='1.7' xml:lang='en-US' ext:trace='ok' xmlns:ext='urn:example:trace'>",
        )
        .unwrap();
        assert_eq!(opening.from, "remote.test");
    }

    #[test]
    fn s2s_stream_opening_rejects_unknown_core_attributes_and_bad_language() {
        for invalid in [
            "<stream:stream xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:server' from='remote.test' to='local.test' version='1.0' bogus='x'>",
            "<stream:stream xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:server' from='remote.test' to='local.test' version='1.0' xml:lang='en--US'>",
        ] {
            assert_eq!(parse_s2s_stream_opening(invalid), Err("bad-format"));
        }
    }

    #[test]
    fn recovers_only_a_safe_domain_for_initial_error_addressing() {
        assert_eq!(
            stream_opening_remote_domain(
                "<stream:stream xmlns='jabber:server' xmlns:stream='urn:wrong' from='REMOTE.example' to='local.example' version='99'>"
            ),
            Some("remote.example".to_owned())
        );
        assert_eq!(
            stream_opening_remote_domain(
                "<stream:stream xmlns='jabber:server' xmlns:stream='urn:wrong' from='user@remote.example' to='local.example'>"
            ),
            None
        );
    }

    #[test]
    fn extracts_peer_stream_errors_without_requiring_repeated_prefix_binding() {
        assert_eq!(
            peer_stream_error_condition(
                "<stream:error><policy-violation xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></stream:error>"
            )
            .as_deref(),
            Some("policy-violation")
        );
        assert!(peer_stream_error_condition("<message/>").is_none());
    }
}

#[cfg(test)]
mod stanza_namespace_tests {
    use super::{
        client_namespace, s2s_stanza_error, server_namespace, StanzaErrorCondition, StanzaErrorType,
    };
    use roxmltree::Document;

    #[test]
    fn only_converts_the_root_default_namespace() {
        let stanza = "<message xmlns = \"jabber:server\" note=\"xmlns='jabber:server'\"><forwarded xmlns='urn:xmpp:forward:0'><message xmlns='jabber:server'><body>xmlns='jabber:server'</body></message></forwarded></message>";
        assert_eq!(
            client_namespace(stanza),
            "<message xmlns = \"jabber:client\" note=\"xmlns='jabber:server'\"><forwarded xmlns='urn:xmpp:forward:0'><message xmlns='jabber:server'><body>xmlns='jabber:server'</body></message></forwarded></message>"
        );
    }

    #[test]
    fn the_parts_of_a_stanza_move_with_it() {
        // Servers may write the namespace on every element.
        assert_eq!(
            client_namespace(
                "<message xmlns='jabber:server'><body xmlns='jabber:server'>a</body><thread>t</thread><error xmlns=\"jabber:server\"/></message>"
            ),
            "<message xmlns='jabber:client'><body xmlns='jabber:client'>a</body><thread>t</thread><error xmlns=\"jabber:client\"/></message>"
        );
        assert_eq!(
            server_namespace("<message><body xmlns='jabber:client'>a</body></message>"),
            "<message xmlns='jabber:server'><body xmlns='jabber:server'>a</body></message>"
        );
        assert_eq!(
            client_namespace(
                "<message xmlns='jabber:server'><x xmlns='jabber:x:data'><body xmlns='jabber:server'/></x></message>"
            ),
            "<message xmlns='jabber:client'><x xmlns='jabber:x:data'><body xmlns='jabber:server'/></x></message>"
        );
    }

    /// The error of another Northstar was dropped as malformed, and the sender
    /// of a refused message never learned about it.
    #[test]
    fn a_federation_error_is_an_error_for_the_other_server_too() {
        let long = "x".repeat(super::S2S_REFLECTED_ERROR_MAX_BYTES);
        for body in ["hello", &long] {
            let request = format!("<message xmlns='jabber:client' type='chat' id='1' from='alice@remote.test/a' to='bob@local.test'><body>{body}</body></message>");
            let document = Document::parse(&request).unwrap();
            let error = s2s_stanza_error(
                document.root_element(),
                StanzaErrorType::Wait,
                StanzaErrorCondition::ResourceConstraint,
            );
            let received = client_namespace(&server_namespace(&error));
            let document = Document::parse(&received).unwrap();
            assert_eq!(
                northstar_xml_builder::stanza_validation::validate_client_stanza(
                    document.root_element()
                ),
                Ok(()),
                "{received}"
            );
        }
    }

    #[test]
    fn adds_only_a_missing_root_namespace_and_preserves_other_namespaces() {
        assert_eq!(
            server_namespace("<presence><show>away</show></presence>"),
            "<presence xmlns='jabber:server'><show>away</show></presence>"
        );
        assert_eq!(
            server_namespace("<query xmlns='jabber:iq:roster'/>"),
            "<query xmlns='jabber:iq:roster'/>"
        );
    }

    #[test]
    fn malformed_xml_is_not_rewritten() {
        let malformed = "<message xmlns='jabber:server'><body>";
        assert_eq!(client_namespace(malformed), malformed);
    }

    #[test]
    fn federation_errors_swap_addresses_and_preserve_original_payload() {
        let document = Document::parse(
            "<message xmlns='jabber:server' from='alice@remote.test/a' to='bob@local.test'><body>hello</body></message>",
        )
        .unwrap();
        let error = s2s_stanza_error(
            document.root_element(),
            StanzaErrorType::Cancel,
            StanzaErrorCondition::ServiceUnavailable,
        );
        let document = Document::parse(&error).unwrap();
        let root = document.root_element();
        assert_eq!(root.attribute("from"), Some("bob@local.test"));
        assert_eq!(root.attribute("to"), Some("alice@remote.test/a"));
        assert!(root.children().any(|child| {
            child.is_element() && child.tag_name().name() == "body" && child.text() == Some("hello")
        }));
        assert!(root.children().any(|child| {
            child.is_element()
                && child.tag_name().name() == "error"
                && child.tag_name().namespace() == Some("jabber:server")
        }));
    }
}
