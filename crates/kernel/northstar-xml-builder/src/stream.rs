//! Stream-level elements of RFC 6120 and SASL failures.

use crate::XmlElement;

pub fn is_counted_stanza(stanza: &str) -> bool {
    let stanza = stanza.trim_start();
    stanza.starts_with("<iq") || stanza.starts_with("<message") || stanza.starts_with("<presence")
}

pub fn stream_id() -> u128 {
    // RFC 6120 requires every stream identifier to be unique, including the
    // new stream opened after STARTTLS. Wall-clock timestamps can repeat when
    // connections open within one clock tick or the system clock is adjusted;
    // a CSPRNG-backed UUID avoids both failure modes.
    uuid::Uuid::new_v4().as_u128()
}

pub fn failure(ns: &str, condition: &str) -> String {
    XmlElement::new("failure")
        .attr("xmlns", ns)
        .child(XmlElement::new(sasl_failure_condition_name(condition)))
        .finish()
}

/// A defined stream error condition of RFC 6120 section 4.9.3.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum StreamErrorCondition {
    BadFormat,
    BadNamespacePrefix,
    Conflict,
    ConnectionTimeout,
    HostGone,
    HostUnknown,
    ImproperAddressing,
    InternalServerError,
    InvalidFrom,
    InvalidNamespace,
    InvalidXml,
    NotAuthorized,
    NotWellFormed,
    PolicyViolation,
    RemoteConnectionFailed,
    Reset,
    ResourceConstraint,
    RestrictedXml,
    SeeOtherHost,
    SystemShutdown,
    UndefinedCondition,
    UnsupportedEncoding,
    UnsupportedFeature,
    UnsupportedStanzaType,
    UnsupportedVersion,
}

impl StreamErrorCondition {
    pub const ALL: [Self; 25] = [
        Self::BadFormat,
        Self::BadNamespacePrefix,
        Self::Conflict,
        Self::ConnectionTimeout,
        Self::HostGone,
        Self::HostUnknown,
        Self::ImproperAddressing,
        Self::InternalServerError,
        Self::InvalidFrom,
        Self::InvalidNamespace,
        Self::InvalidXml,
        Self::NotAuthorized,
        Self::NotWellFormed,
        Self::PolicyViolation,
        Self::RemoteConnectionFailed,
        Self::Reset,
        Self::ResourceConstraint,
        Self::RestrictedXml,
        Self::SeeOtherHost,
        Self::SystemShutdown,
        Self::UndefinedCondition,
        Self::UnsupportedEncoding,
        Self::UnsupportedFeature,
        Self::UnsupportedStanzaType,
        Self::UnsupportedVersion,
    ];

    /// The element name in the `urn:ietf:params:xml:ns:xmpp-streams`
    /// namespace.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadFormat => "bad-format",
            Self::BadNamespacePrefix => "bad-namespace-prefix",
            Self::Conflict => "conflict",
            Self::ConnectionTimeout => "connection-timeout",
            Self::HostGone => "host-gone",
            Self::HostUnknown => "host-unknown",
            Self::ImproperAddressing => "improper-addressing",
            Self::InternalServerError => "internal-server-error",
            Self::InvalidFrom => "invalid-from",
            Self::InvalidNamespace => "invalid-namespace",
            Self::InvalidXml => "invalid-xml",
            Self::NotAuthorized => "not-authorized",
            Self::NotWellFormed => "not-well-formed",
            Self::PolicyViolation => "policy-violation",
            Self::RemoteConnectionFailed => "remote-connection-failed",
            Self::Reset => "reset",
            Self::ResourceConstraint => "resource-constraint",
            Self::RestrictedXml => "restricted-xml",
            Self::SeeOtherHost => "see-other-host",
            Self::SystemShutdown => "system-shutdown",
            Self::UndefinedCondition => "undefined-condition",
            Self::UnsupportedEncoding => "unsupported-encoding",
            Self::UnsupportedFeature => "unsupported-feature",
            Self::UnsupportedStanzaType => "unsupported-stanza-type",
            Self::UnsupportedVersion => "unsupported-version",
        }
    }

    /// The defined condition with this element name, if there is one.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|condition| condition.as_str() == name)
    }
}

impl std::fmt::Display for StreamErrorCondition {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The condition that ends a stream whose XML could not be framed.
pub fn framing_error_condition(error: &anyhow::Error) -> StreamErrorCondition {
    use northstar_xml_framing::XmlFramingError;
    match error.downcast_ref::<XmlFramingError>() {
        Some(XmlFramingError::Restricted(_)) => StreamErrorCondition::RestrictedXml,
        Some(XmlFramingError::UnsupportedEncoding) => StreamErrorCondition::UnsupportedEncoding,
        Some(XmlFramingError::ResourceLimit(_)) => StreamErrorCondition::PolicyViolation,
        None => StreamErrorCondition::NotWellFormed,
    }
}

pub fn stream_error(condition: StreamErrorCondition) -> String {
    XmlElement::new("stream:error")
        .attr("xmlns:stream", "http://etherx.jabber.org/streams")
        .child(
            XmlElement::new(condition.as_str())
                .attr("xmlns", "urn:ietf:params:xml:ns:xmpp-streams"),
        )
        .finish()
}

fn sasl_failure_condition_name(condition: &str) -> &'static str {
    match condition {
        "aborted" => "aborted",
        "account-disabled" => "account-disabled",
        "credentials-expired" => "credentials-expired",
        "encryption-required" => "encryption-required",
        "incorrect-encoding" => "incorrect-encoding",
        "invalid-authzid" => "invalid-authzid",
        "invalid-mechanism" => "invalid-mechanism",
        "malformed-request" => "malformed-request",
        "mechanism-too-weak" => "mechanism-too-weak",
        "not-authorized" => "not-authorized",
        "temporary-auth-failure" => "temporary-auth-failure",
        _ => "temporary-auth-failure",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_defined_stream_condition_round_trips_by_name() {
        for condition in StreamErrorCondition::ALL {
            assert_eq!(
                StreamErrorCondition::from_name(condition.as_str()),
                Some(condition)
            );
            let error = stream_error(condition);
            let document = roxmltree::Document::parse(&error).unwrap();
            let element = document.root_element().first_element_child().unwrap();
            assert_eq!(element.tag_name().name(), condition.as_str());
            assert_eq!(
                element.tag_name().namespace(),
                Some("urn:ietf:params:xml:ns:xmpp-streams")
            );
        }
        // Stanza error conditions are not stream conditions.
        for name in ["unexpected-request", "bad-request", "policy-violation/><x"] {
            assert_eq!(StreamErrorCondition::from_name(name), None, "{name}");
        }
    }
    #[test]
    fn framing_failures_map_to_their_stream_conditions() {
        use northstar_xml_framing::{resource_limit, restricted, unsupported_encoding};
        for (error, condition) in [
            (restricted("comment"), StreamErrorCondition::RestrictedXml),
            (
                unsupported_encoding(),
                StreamErrorCondition::UnsupportedEncoding,
            ),
            (
                resource_limit("depth"),
                StreamErrorCondition::PolicyViolation,
            ),
            (
                anyhow::anyhow!("mismatched end tag"),
                StreamErrorCondition::NotWellFormed,
            ),
        ] {
            assert_eq!(framing_error_condition(&error), condition, "{error}");
        }
    }
}
