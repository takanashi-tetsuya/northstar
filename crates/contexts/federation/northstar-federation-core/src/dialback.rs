use crate::sm;
use crate::wire::same_s2s_domain;
use crate::{
    AdvertisedStreamLimits, DialbackOutcome, DIALBACK_NS, IO_TIMEOUT, MAX_S2S_NEGOTIATION_BYTES,
    MAX_S2S_STANZA_BYTES, S2S_AUTHENTICATED_IDLE_TIMEOUT, STREAM_LIMITS_NS,
};
use anyhow::{Context, Result};
use northstar_xml_builder::XmlElement;
use roxmltree::Document;
use std::borrow::Cow;
use std::time::Duration;

pub fn stream_limits_feature() -> String {
    stream_limits(MAX_S2S_STANZA_BYTES, S2S_AUTHENTICATED_IDLE_TIMEOUT)
}

/// The limits of a stream before authentication.
pub fn negotiation_stream_limits_feature() -> String {
    stream_limits(MAX_S2S_NEGOTIATION_BYTES, IO_TIMEOUT)
}

fn stream_limits(max_bytes: usize, idle_timeout: Duration) -> String {
    XmlElement::new("limits")
        .attr("xmlns", STREAM_LIMITS_NS)
        .child(XmlElement::new("max-bytes").text(max_bytes.to_string()))
        .child(XmlElement::new("idle-seconds").text(idle_timeout.as_secs().to_string()))
        .finish()
}

/// The configured S2S stream features: SASL EXTERNAL, dialback and
/// bidirectional streams (XEP-0288, offered whenever federation is enabled).
#[derive(Clone, Copy)]
pub struct S2sFeaturePolicy {
    pub sasl_external: bool,
    pub dialback: bool,
    pub bidi: bool,
}

pub fn features(policy: S2sFeaturePolicy, external_available: bool) -> String {
    // RFC 6120 section 6.3.4 ties an EXTERNAL offer to a certificate which
    // can actually authorize the asserted peer identity.  Advertising it to
    // every TLS peer makes a legitimate Dialback-only peer select a
    // mechanism that this server must then reject.
    let mut features = XmlElement::new("stream:features");
    if policy.sasl_external && external_available {
        features = features.child(
            XmlElement::new("mechanisms")
                .attr("xmlns", "urn:ietf:params:xml:ns:xmpp-sasl")
                .child(XmlElement::new("mechanism").text("EXTERNAL")),
        );
    }
    if policy.dialback {
        features = features.child(
            XmlElement::new("dialback")
                .attr("xmlns", "urn:xmpp:features:dialback")
                .child(XmlElement::new("errors")),
        );
    }
    if policy.bidi {
        features = features.child(XmlElement::new("bidi").attr("xmlns", "urn:xmpp:features:bidi"));
    }
    // SASL restarts the stream, and the features of the new stream carry the
    // limits of an authenticated peer. Dialback does not: a peer that uses it
    // keeps to these limits for good, and would refuse to send any stanza
    // larger than the negotiation limit.
    let limits = if policy.dialback {
        stream_limits(MAX_S2S_STANZA_BYTES, IO_TIMEOUT)
    } else {
        negotiation_stream_limits_feature()
    };
    features
        .validated_fragment(&sm::feature())
        .expect("static stream management feature is valid XML")
        .validated_fragment(&limits)
        .expect("server-generated stream limits must be valid XML")
        .finish()
}

pub fn parse_stream_limits_element(
    limits: roxmltree::Node<'_, '_>,
) -> Option<AdvertisedStreamLimits> {
    if limits.tag_name().name() != "limits"
        || limits.tag_name().namespace() != Some(STREAM_LIMITS_NS)
        || limits.attributes().len() != 0
        || limits.children().any(|child| {
            child.is_text() && child.text().is_some_and(|text| !text.trim().is_empty())
        })
    {
        return None;
    }

    let mut parsed = AdvertisedStreamLimits::default();
    let mut saw_idle = false;
    for child in limits.children().filter(|child| child.is_element()) {
        if child.tag_name().namespace() != Some(STREAM_LIMITS_NS)
            || child.attributes().len() != 0
            || child.children().any(|nested| !nested.is_text())
        {
            return None;
        }
        let value = child.text()?.trim().parse::<u32>().ok()?;
        match child.tag_name().name() {
            "max-bytes" if parsed.max_bytes.is_none() && !saw_idle => {
                parsed.max_bytes = usize::try_from(value).ok();
                parsed.max_bytes?;
            }
            "idle-seconds" if parsed.idle_seconds.is_none() => {
                parsed.idle_seconds = Some(value);
                saw_idle = true;
            }
            _ => return None,
        }
    }
    Some(parsed)
}

/// Returns the peer's advertised limits only when the XEP-0478 element is
/// structurally unambiguous. Invalid or absent limits are ignored for
/// compatibility; our own inbound hard limits remain enforced independently.
pub fn advertised_stream_limits(feature_xml: &str) -> Option<AdvertisedStreamLimits> {
    let repaired;
    let parseable =
        if feature_xml.starts_with("<stream:features") && !feature_xml.contains("xmlns:stream=") {
            repaired = feature_xml.replacen(
                "<stream:features",
                "<stream:features xmlns:stream='http://etherx.jabber.org/streams'",
                1,
            );
            repaired.as_str()
        } else {
            feature_xml
        };
    let document = Document::parse(parseable).ok()?;
    let root = document.root_element();
    let limits = if root.tag_name().name() == "limits"
        && root.tag_name().namespace() == Some(STREAM_LIMITS_NS)
    {
        root
    } else {
        let mut candidates = root.children().filter(|child| {
            child.is_element()
                && child.tag_name().name() == "limits"
                && child.tag_name().namespace() == Some(STREAM_LIMITS_NS)
        });
        let limits = candidates.next()?;
        if candidates.next().is_some() {
            return None;
        }
        limits
    };
    parse_stream_limits_element(limits)
}

pub fn keepalive_interval_for_peer(limits: AdvertisedStreamLimits) -> Duration {
    let peer_half = limits
        .idle_seconds
        .map(|seconds| Duration::from_secs(u64::from(seconds).max(2) / 2))
        .unwrap_or(Duration::from_secs(45));
    peer_half.min(Duration::from_secs(45))
}

pub fn bidi_advertised(feature_xml: &str) -> bool {
    let repaired;
    let parseable =
        if feature_xml.starts_with("<stream:features") && !feature_xml.contains("xmlns:stream=") {
            repaired = feature_xml.replacen(
                "<stream:features",
                "<stream:features xmlns:stream='http://etherx.jabber.org/streams'",
                1,
            );
            repaired.as_str()
        } else {
            feature_xml
        };
    Document::parse(parseable).is_ok_and(|document| {
        let root = document.root_element();
        root.tag_name().name() == "features"
            && root.tag_name().namespace() == Some("http://etherx.jabber.org/streams")
            && root.children().any(|child| {
                child.is_element()
                    && child.tag_name().name() == "bidi"
                    && child.tag_name().namespace() == Some("urn:xmpp:features:bidi")
            })
    })
}

pub fn advertised(feature_xml: &str) -> bool {
    let repaired;
    let parseable =
        if feature_xml.starts_with("<stream:features") && !feature_xml.contains("xmlns:stream=") {
            repaired = feature_xml.replacen(
                "<stream:features",
                "<stream:features xmlns:stream='http://etherx.jabber.org/streams'",
                1,
            );
            repaired.as_str()
        } else {
            feature_xml
        };
    Document::parse(parseable).is_ok_and(|document| {
        let root = document.root_element();
        root.tag_name().name() == "features"
            && root.tag_name().namespace() == Some("http://etherx.jabber.org/streams")
            && root.children().any(|child| {
                child.is_element()
                    && child.tag_name().name() == "dialback"
                    && child.tag_name().namespace() == Some("urn:xmpp:features:dialback")
            })
    })
}

pub fn result_request(from: &str, to: &str, value: &str) -> String {
    XmlElement::new("db:result")
        .attr("xmlns:db", DIALBACK_NS)
        .attr("from", from)
        .attr("to", to)
        .text(value)
        .finish()
}

pub fn result_response(from: &str, to: &str, valid: bool) -> String {
    XmlElement::new("db:result")
        .attr("xmlns:db", DIALBACK_NS)
        .attr("from", from)
        .attr("to", to)
        .attr("type", if valid { "valid" } else { "invalid" })
        .finish()
}

pub fn result_error(from: &str, to: &str, condition: &'static str) -> String {
    dialback_error_element("result", from, to, None, condition)
}

pub fn verify_request(from: &str, to: &str, id: &str, value: &str) -> String {
    XmlElement::new("db:verify")
        .attr("xmlns:db", DIALBACK_NS)
        .attr("from", from)
        .attr("to", to)
        .attr("id", id)
        .text(value)
        .finish()
}

pub fn verify_response(from: &str, to: &str, id: &str, valid: bool) -> String {
    XmlElement::new("db:verify")
        .attr("xmlns:db", DIALBACK_NS)
        .attr("from", from)
        .attr("to", to)
        .attr("id", id)
        .attr("type", if valid { "valid" } else { "invalid" })
        .finish()
}

pub fn verify_error(from: &str, to: &str, id: &str, condition: &'static str) -> String {
    dialback_error_element("verify", from, to, Some(id), condition)
}

fn dialback_error_element(
    name: &'static str,
    from: &str,
    to: &str,
    id: Option<&str>,
    condition: &'static str,
) -> String {
    debug_assert!(matches!(name, "result" | "verify"));
    debug_assert!(is_stanza_error_condition(condition));
    XmlElement::new(match name {
        "result" => "db:result",
        _ => "db:verify",
    })
    .attr("xmlns:db", DIALBACK_NS)
    .attr("from", from)
    .attr("to", to)
    .optional_attr("id", id)
    .attr("type", "error")
    .child(
        XmlElement::new("error")
            .attr("xmlns", "jabber:server")
            .attr("type", stanza_error_type(condition))
            .child(XmlElement::new(condition).attr("xmlns", "urn:ietf:params:xml:ns:xmpp-stanzas")),
    )
    .finish()
}

pub fn parse_result_response(
    raw: &str,
    expected_from: &str,
    expected_to: &str,
) -> Result<DialbackOutcome> {
    parse_dialback_response(raw, "result", expected_from, expected_to, None)
}

pub fn parse_verify_response(
    raw: &str,
    expected_from: &str,
    expected_to: &str,
    expected_id: &str,
) -> Result<DialbackOutcome> {
    parse_dialback_response(raw, "verify", expected_from, expected_to, Some(expected_id))
}

/// Declares the `db` prefix on a dialback element whose stream header declared
/// it. Most servers declare it once on `<stream:stream>`, and frames are
/// parsed one by one. An explicit declaration remains untouched.
pub fn restore_inherited_namespace(raw: &str) -> Cow<'_, str> {
    let trimmed = raw.trim_start();
    let Some(name) = ["result", "verify"]
        .into_iter()
        .find(|name| trimmed.starts_with(&format!("<db:{name}")))
    else {
        return Cow::Borrowed(raw);
    };
    let opening_end = trimmed.find('>').unwrap_or(trimmed.len());
    if trimmed[..opening_end].contains("xmlns:db=") {
        return Cow::Borrowed(raw);
    }
    Cow::Owned(raw.replacen(
        &format!("<db:{name}"),
        &format!("<db:{name} xmlns:db='{DIALBACK_NS}'"),
        1,
    ))
}

fn parse_dialback_response(
    raw: &str,
    expected_name: &str,
    expected_from: &str,
    expected_to: &str,
    expected_id: Option<&str>,
) -> Result<DialbackOutcome> {
    let complete = restore_inherited_namespace(raw);
    let document = Document::parse(&complete).context("invalid authoritative dialback response")?;
    let root = document.root_element();
    if root.tag_name().name() != expected_name
        || root.tag_name().namespace() != Some(DIALBACK_NS)
        || root
            .attribute("from")
            .is_none_or(|domain| !same_s2s_domain(domain, expected_from))
        || root
            .attribute("to")
            .is_none_or(|domain| !same_s2s_domain(domain, expected_to))
        || expected_id.is_some_and(|id| root.attribute("id") != Some(id))
    {
        anyhow::bail!("unsolicited or mismatched authoritative dialback response");
    }
    match root.attribute("type") {
        Some("valid") => Ok(DialbackOutcome::Valid),
        Some("invalid") => Ok(DialbackOutcome::Invalid),
        Some("error") => Ok(DialbackOutcome::Error(parse_error_condition(root)?)),
        _ => anyhow::bail!("authoritative dialback response omitted a valid result type"),
    }
}

fn parse_error_condition(root: roxmltree::Node<'_, '_>) -> Result<String> {
    let mut errors = root.children().filter(|child| {
        child.is_element()
            && child.tag_name().name() == "error"
            // The stream's `jabber:server` default namespace is not present
            // in the standalone frame handed to roxmltree, so namespace-less
            // `error` is equivalent here to an inherited jabber:server node.
            && matches!(child.tag_name().namespace(), None | Some("jabber:server"))
    });
    let error = errors
        .next()
        .context("dialback error response omitted its stanza error")?;
    if errors.next().is_some() {
        anyhow::bail!("dialback response contained multiple stanza errors");
    }
    let mut conditions = error.children().filter(|child| {
        child.is_element()
            && child.tag_name().namespace() == Some("urn:ietf:params:xml:ns:xmpp-stanzas")
            && child.tag_name().name() != "text"
    });
    let condition = conditions
        .next()
        .map(|condition| condition.tag_name().name())
        .filter(|condition| is_stanza_error_condition(condition))
        .context("dialback response contained no recognized stanza error condition")?;
    if conditions.next().is_some() {
        anyhow::bail!("dialback response contained multiple stanza error conditions");
    }
    Ok(condition.to_owned())
}

fn is_stanza_error_condition(condition: &str) -> bool {
    matches!(
        condition,
        "bad-request"
            | "conflict"
            | "feature-not-implemented"
            | "forbidden"
            | "gone"
            // Not a stanza error of RFC 6120, but peers use it for a stream
            // domain they do not serve.
            | "host-unknown"
            | "internal-server-error"
            | "item-not-found"
            | "jid-malformed"
            | "not-acceptable"
            | "not-allowed"
            | "not-authorized"
            | "policy-violation"
            | "recipient-unavailable"
            | "redirect"
            | "registration-required"
            | "remote-connection-failed"
            | "remote-server-not-found"
            | "remote-server-timeout"
            | "resource-constraint"
            | "service-unavailable"
            | "subscription-required"
            | "undefined-condition"
            | "unexpected-request"
    )
}

fn stanza_error_type(condition: &str) -> &'static str {
    match condition {
        "forbidden" | "not-authorized" => "auth",
        "bad-request" | "jid-malformed" | "not-acceptable" => "modify",
        "internal-server-error"
        | "remote-connection-failed"
        | "remote-server-timeout"
        | "resource-constraint" => "wait",
        _ => "cancel",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{compute_dialback_key, is_valid_dialback_key, matches_dialback_key};

    #[test]
    fn xep_0185_key_is_stable_and_compared_in_constant_time() {
        let first = compute_dialback_key(
            b"correct horse battery staple",
            "example.org",
            "example.net",
            "abc",
        );
        let second = compute_dialback_key(
            b"correct horse battery staple",
            "example.org",
            "example.net",
            "abc",
        );
        assert_eq!(first.len(), 64);
        assert!(matches_dialback_key(&first, &second));
        assert!(!matches_dialback_key(&first, &"0".repeat(64)));
        assert!(!is_valid_dialback_key("not-a-key"));

        // Published XEP-0185 section 3 test vector.
        assert_eq!(
            compute_dialback_key(
                b"s3cr3tf0rd14lb4ck",
                "xmpp.example.com",
                "example.org",
                "D60000229F",
            ),
            "37c69b1cf07a3f67c04a5ef5902fa5114f2c76fe4a2686482ba5b89323075643"
        );
    }

    #[test]
    fn bidi_feature_detection_requires_the_exact_namespace() {
        assert!(bidi_advertised(
            "<stream:features><bidi xmlns='urn:xmpp:features:bidi'/></stream:features>"
        ));
        assert!(!bidi_advertised(
            "<stream:features><bidi xmlns='urn:xmpp:bidi'/></stream:features>"
        ));
        assert!(!bidi_advertised(
            "<stream:features><feature var='urn:xmpp:features:bidi'/></stream:features>"
        ));
        assert!(!bidi_advertised(
            "<message xmlns='jabber:server'><bidi xmlns='urn:xmpp:features:bidi'/></message>"
        ));
        assert!(!bidi_advertised("<stream:features/>"));
    }

    #[test]
    fn dialback_feature_detection_does_not_trust_substrings() {
        assert!(advertised(
            "<stream:features><dialback xmlns='urn:xmpp:features:dialback'><errors/></dialback></stream:features>"
        ));
        for invalid in [
            "<stream:features><feature var='urn:xmpp:features:dialback'/></stream:features>",
            "<stream:features><dialback xmlns='urn:wrong'>urn:xmpp:features:dialback</dialback></stream:features>",
            "<message xmlns='jabber:server'><dialback xmlns='urn:xmpp:features:dialback'/></message>",
        ] {
            assert!(!advertised(invalid), "accepted {invalid}");
        }
    }

    #[test]
    fn stream_limit_advertisement_matches_the_enforced_frame_limit() {
        let feature = stream_limits_feature();
        assert_eq!(
            advertised_stream_limits(&feature),
            Some(AdvertisedStreamLimits {
                max_bytes: Some(MAX_S2S_STANZA_BYTES),
                idle_seconds: Some(300),
            })
        );
        assert_eq!(
            advertised_stream_limits(&negotiation_stream_limits_feature()),
            Some(AdvertisedStreamLimits {
                max_bytes: Some(MAX_S2S_NEGOTIATION_BYTES),
                idle_seconds: Some(IO_TIMEOUT.as_secs() as u32),
            })
        );
        // A Dialback peer never receives other features than the first ones.
        for (dialback, max_bytes) in [
            (true, MAX_S2S_STANZA_BYTES),
            (false, MAX_S2S_NEGOTIATION_BYTES),
        ] {
            let policy = S2sFeaturePolicy {
                sasl_external: true,
                dialback,
                bidi: true,
            };
            assert_eq!(
                advertised_stream_limits(&features(policy, true))
                    .and_then(|limits| limits.max_bytes),
                Some(max_bytes)
            );
        }
        assert_eq!(
            advertised_stream_limits(
                "<stream:features><limits xmlns='urn:xmpp:stream-limits:0'><max-bytes>4096</max-bytes><idle-seconds>20</idle-seconds></limits></stream:features>"
            ),
            Some(AdvertisedStreamLimits {
                max_bytes: Some(4096),
                idle_seconds: Some(20),
            })
        );
        assert_eq!(
            advertised_stream_limits(
                "<stream:features><limits xmlns='urn:xmpp:stream-limits:0'><max-bytes>0</max-bytes></limits></stream:features>"
            ),
            Some(AdvertisedStreamLimits {
                max_bytes: Some(0),
                idle_seconds: None,
            })
        );
        for invalid in [
            "<stream:features><limits xmlns='urn:example:wrong'><max-bytes>1</max-bytes></limits></stream:features>",
            "<stream:features><limits xmlns='urn:xmpp:stream-limits:0'><idle-seconds>10</idle-seconds><max-bytes>1</max-bytes></limits></stream:features>",
            "<stream:features><limits xmlns='urn:xmpp:stream-limits:0'><max-bytes>1</max-bytes><max-bytes>2</max-bytes></limits></stream:features>",
            "<stream:features><limits xmlns='urn:xmpp:stream-limits:0'><unknown>1</unknown></limits></stream:features>",
            "<stream:features><limits xmlns='urn:xmpp:stream-limits:0'/><limits xmlns='urn:xmpp:stream-limits:0'/></stream:features>",
        ] {
            assert_eq!(advertised_stream_limits(invalid), None, "accepted {invalid}");
        }
        assert_eq!(
            keepalive_interval_for_peer(AdvertisedStreamLimits {
                max_bytes: None,
                idle_seconds: Some(20),
            }),
            Duration::from_secs(10)
        );
    }

    #[test]
    fn graceful_dialback_responses_are_correlated_and_parsed() {
        assert_eq!(
            parse_result_response(
                "<db:result xmlns:db='jabber:server:dialback' from='remote.test' to='local.test' type='valid'/>",
                "REMOTE.test.",
                "LOCAL.test"
            )
            .unwrap(),
            DialbackOutcome::Valid
        );
        assert_eq!(
            parse_result_response(
                "<db:result xmlns:db='jabber:server:dialback' from='remote.test' to='local.test' type='invalid'/>",
                "remote.test",
                "local.test"
            )
            .unwrap(),
            DialbackOutcome::Invalid
        );
        let error = result_error("remote.test", "local.test", "remote-server-timeout");
        assert_eq!(
            parse_result_response(&error, "remote.test", "local.test").unwrap(),
            DialbackOutcome::Error("remote-server-timeout".to_owned())
        );
        assert!(parse_result_response(&error, "attacker.test", "local.test").is_err());

        let verification = verify_error(
            "remote.test",
            "local.test",
            "CaseSensitive-ID",
            "item-not-found",
        );
        assert_eq!(
            parse_verify_response(
                &verification,
                "remote.test",
                "local.test",
                "CaseSensitive-ID"
            )
            .unwrap(),
            DialbackOutcome::Error("item-not-found".to_owned())
        );
        assert!(parse_verify_response(
            &verification,
            "remote.test",
            "local.test",
            "casesensitive-id"
        )
        .is_err());
    }

    #[test]
    fn responses_inherit_the_prefix_that_the_stream_header_declared() {
        // Prosody and ejabberd declare `db` on `<stream:stream>` only, and
        // Prosody repeats the key in its answer.
        assert_eq!(
            parse_verify_response(
                "<db:verify id='1' from='remote.test' type='valid' to='local.test'>00ff</db:verify>",
                "remote.test",
                "local.test",
                "1"
            )
            .unwrap(),
            DialbackOutcome::Valid
        );
        assert_eq!(
            parse_result_response(
                "<db:result from='remote.test' to='local.test' type='invalid'/>",
                "remote.test",
                "local.test"
            )
            .unwrap(),
            DialbackOutcome::Invalid
        );
        let other =
            "<db:result xmlns:db='urn:wrong' from='remote.test' to='local.test' type='valid'/>";
        assert!(matches!(
            restore_inherited_namespace(other),
            Cow::Borrowed(_)
        ));
        assert!(parse_result_response(other, "remote.test", "local.test").is_err());
    }

    #[test]
    fn graceful_dialback_error_parser_rejects_ambiguous_conditions() {
        for malformed in [
            "<db:result xmlns:db='jabber:server:dialback' from='remote.test' to='local.test' type='error'/>",
            "<db:result xmlns:db='jabber:server:dialback' from='remote.test' to='local.test' type='error'><error xmlns='jabber:server' type='cancel'><invented xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></db:result>",
            "<db:result xmlns:db='jabber:server:dialback' from='remote.test' to='local.test' type='error'><error xmlns='jabber:server' type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/><remote-server-timeout xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></db:result>",
        ] {
            assert!(parse_result_response(malformed, "remote.test", "local.test").is_err());
        }
    }
}
