//! RFC 6120 IQ replies and stanza error conditions. An unknown condition becomes
//! `undefined-condition`; a payload that is not a well-formed fragment becomes an
//! `internal-server-error` reply instead of malformed output.

use crate::rewrite::{append_root_validated_fragment, remove_root_attribute, set_root_attribute};
use crate::XmlElement;
use roxmltree::{Document, Node};

pub fn is_encrypted(root: Node<'_, '_>) -> bool {
    root.children().any(is_encryption_node)
}

pub fn is_encryption_node(node: Node<'_, '_>) -> bool {
    node.is_element()
        && matches!(
            node.tag_name().namespace(),
            Some(
                "eu.siacs.conversations.axolotl"
                    | "urn:xmpp:omemo:1"
                    | "urn:xmpp:omemo:2"
                    | "urn:xmpp:openpgp:0"
                    | "jabber:x:encrypted"
            )
        )
}

pub fn iq_result(id: &str, payload: &str) -> String {
    let result = XmlElement::namespaced("iq", "jabber:client")
        .attr("type", "result")
        .attr("id", id);
    match result.validated_fragment(payload) {
        Ok(result) => result.finish(),
        Err(error) => {
            tracing::error!(?error, "refused to emit malformed IQ result payload");
            iq_error(id, "internal-server-error")
        }
    }
}

pub fn iq_result_from(id: &str, from: &str, payload: &str) -> String {
    let result = XmlElement::namespaced("iq", "jabber:client")
        .attr("type", "result")
        .attr("from", from)
        .attr("id", id);
    match result.validated_fragment(payload) {
        Ok(result) => result.finish(),
        Err(error) => {
            tracing::error!(
                ?error,
                "refused to emit malformed addressed IQ result payload"
            );
            iq_error_from(id, from, "internal-server-error")
        }
    }
}

pub fn iq_result_to(id: &str, from: &str, to: &str, payload: &str) -> String {
    let mut result = XmlElement::namespaced("iq", "jabber:client")
        .attr("type", "result")
        .attr("from", from)
        .attr("to", to)
        .attr("id", id);
    if result.push_validated_fragment(payload).is_err() {
        return iq_error_to(id, from, to, "wait", "internal-server-error");
    }
    result.finish()
}

pub fn iq_error(id: &str, condition: &str) -> String {
    XmlElement::namespaced("iq", "jabber:client")
        .attr("type", "error")
        .attr("id", id)
        .child(
            XmlElement::new("error")
                .attr("type", stanza_error_type(condition))
                .child(stanza_condition_element(condition)),
        )
        .finish()
}

pub fn iq_error_from(id: &str, from: &str, condition: &str) -> String {
    XmlElement::namespaced("iq", "jabber:client")
        .attr("type", "error")
        .attr("from", from)
        .attr("id", id)
        .child(
            XmlElement::new("error")
                .attr("type", stanza_error_type(condition))
                .child(stanza_condition_element(condition)),
        )
        .finish()
}

pub fn iq_error_to(id: &str, from: &str, to: &str, error_type: &str, condition: &str) -> String {
    let condition = XmlElement::dynamic(condition)
        .unwrap_or_else(|_| XmlElement::new("undefined-condition"))
        .attr("xmlns", "urn:ietf:params:xml:ns:xmpp-stanzas");
    XmlElement::namespaced("iq", "jabber:client")
        .attr("type", "error")
        .attr("from", from)
        .attr("to", to)
        .attr("id", id)
        .child(
            XmlElement::new("error")
                .attr("type", error_type)
                .child(condition),
        )
        .finish()
}

/// RFC 6120 section 8.3.2 stanza error types.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum StanzaErrorType {
    Auth,
    Cancel,
    Continue,
    Modify,
    Wait,
}

impl StanzaErrorType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auth => "auth",
            Self::Cancel => "cancel",
            Self::Continue => "continue",
            Self::Modify => "modify",
            Self::Wait => "wait",
        }
    }
}

/// RFC 6120 section 8.3.3 defined stanza error conditions. Builders that take
/// this type cannot emit an element name a peer or a caller chose.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum StanzaErrorCondition {
    BadRequest,
    Conflict,
    FeatureNotImplemented,
    Forbidden,
    Gone,
    InternalServerError,
    ItemNotFound,
    JidMalformed,
    NotAcceptable,
    NotAllowed,
    NotAuthorized,
    PolicyViolation,
    RecipientUnavailable,
    Redirect,
    RegistrationRequired,
    RemoteServerNotFound,
    RemoteServerTimeout,
    ResourceConstraint,
    ServiceUnavailable,
    SubscriptionRequired,
    UndefinedCondition,
    UnexpectedRequest,
}

impl StanzaErrorCondition {
    pub const ALL: [Self; 22] = [
        Self::BadRequest,
        Self::Conflict,
        Self::FeatureNotImplemented,
        Self::Forbidden,
        Self::Gone,
        Self::InternalServerError,
        Self::ItemNotFound,
        Self::JidMalformed,
        Self::NotAcceptable,
        Self::NotAllowed,
        Self::NotAuthorized,
        Self::PolicyViolation,
        Self::RecipientUnavailable,
        Self::Redirect,
        Self::RegistrationRequired,
        Self::RemoteServerNotFound,
        Self::RemoteServerTimeout,
        Self::ResourceConstraint,
        Self::ServiceUnavailable,
        Self::SubscriptionRequired,
        Self::UndefinedCondition,
        Self::UnexpectedRequest,
    ];

    /// The condition element name, e.g. `bad-request`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadRequest => "bad-request",
            Self::Conflict => "conflict",
            Self::FeatureNotImplemented => "feature-not-implemented",
            Self::Forbidden => "forbidden",
            Self::Gone => "gone",
            Self::InternalServerError => "internal-server-error",
            Self::ItemNotFound => "item-not-found",
            Self::JidMalformed => "jid-malformed",
            Self::NotAcceptable => "not-acceptable",
            Self::NotAllowed => "not-allowed",
            Self::NotAuthorized => "not-authorized",
            Self::PolicyViolation => "policy-violation",
            Self::RecipientUnavailable => "recipient-unavailable",
            Self::Redirect => "redirect",
            Self::RegistrationRequired => "registration-required",
            Self::RemoteServerNotFound => "remote-server-not-found",
            Self::RemoteServerTimeout => "remote-server-timeout",
            Self::ResourceConstraint => "resource-constraint",
            Self::ServiceUnavailable => "service-unavailable",
            Self::SubscriptionRequired => "subscription-required",
            Self::UndefinedCondition => "undefined-condition",
            Self::UnexpectedRequest => "unexpected-request",
        }
    }

    /// The error type RFC 6120 recommends for this condition.
    pub const fn default_type(self) -> StanzaErrorType {
        match self {
            Self::Forbidden
            | Self::NotAuthorized
            | Self::RegistrationRequired
            | Self::SubscriptionRequired => StanzaErrorType::Auth,
            Self::BadRequest
            | Self::JidMalformed
            | Self::NotAcceptable
            | Self::PolicyViolation
            | Self::Redirect => StanzaErrorType::Modify,
            Self::InternalServerError
            | Self::RecipientUnavailable
            | Self::RemoteServerTimeout
            | Self::ResourceConstraint
            | Self::UnexpectedRequest => StanzaErrorType::Wait,
            Self::Conflict
            | Self::FeatureNotImplemented
            | Self::Gone
            | Self::ItemNotFound
            | Self::NotAllowed
            | Self::RemoteServerNotFound
            | Self::ServiceUnavailable
            | Self::UndefinedCondition => StanzaErrorType::Cancel,
        }
    }

    /// The defined condition named `value`, if any.
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|condition| condition.as_str() == value)
    }

    /// For conditions that still arrive as names from shared validators: an
    /// undefined name becomes `undefined-condition`.
    pub fn from_name_or_undefined(value: &str) -> Self {
        Self::parse(value).unwrap_or(Self::UndefinedCondition)
    }
}

pub fn stanza_condition_element(condition: &str) -> XmlElement {
    XmlElement::new(StanzaErrorCondition::from_name_or_undefined(condition).as_str())
        .attr("xmlns", "urn:ietf:params:xml:ns:xmpp-stanzas")
}

pub fn stanza_error_type(condition: &str) -> &'static str {
    StanzaErrorCondition::parse(condition)
        .map_or(StanzaErrorType::Cancel, StanzaErrorCondition::default_type)
        .as_str()
}

/// The text of the first child `name` of `node`, in the namespace of `node`.
pub fn child_text<'a, 'input>(node: Node<'a, 'input>, name: &str) -> Option<&'a str> {
    let parent_namespace = node.tag_name().namespace();
    node.children()
        .find(|n| {
            n.is_element()
                && n.tag_name().name() == name
                && (n.tag_name().namespace() == parent_namespace
                    // TCP stanzas are parsed without their surrounding
                    // `jabber:client` stream declaration. Treat a redundant
                    // explicit declaration as the inherited core namespace,
                    // while never confusing an extension with a core field.
                    || (parent_namespace.is_none()
                        && n.tag_name().namespace() == Some("jabber:client")))
        })
        .and_then(|n| n.text())
}

/// The RFC 6120 error reply to `root`, with the given type and condition.
pub fn stanza_error(root: Node<'_, '_>, error_type: &str, condition: &str) -> String {
    let error = XmlElement::namespaced("error", "jabber:client")
        .attr("type", error_type)
        .child(stanza_condition_element(condition))
        .finish();
    reflected_stanza_error(root, &error)
}

/// The XEP-0191 error reply to a stanza addressed to a blocked entity.
pub fn blocked_stanza_error(root: Node<'_, '_>) -> String {
    let error = XmlElement::namespaced("error", "jabber:client")
        .attr("type", "cancel")
        .child(stanza_condition_element("not-acceptable"))
        .child(XmlElement::namespaced(
            "blocked",
            "urn:xmpp:blocking:errors",
        ))
        .finish();
    reflected_stanza_error(root, &error)
}

/// `root` turned back to its sender with the `error` element, without any credential it carried.
pub fn reflected_stanza_error(root: Node<'_, '_>, error: &str) -> String {
    let document = root.document();
    let input = document.input_text();
    let range = root.range();
    let Some(raw) = input.get(range.clone()) else {
        return String::new();
    };
    let original_from = root.attribute("from").map(str::to_owned);
    let original_to = root.attribute("to").map(str::to_owned);
    let mut reflected = raw.to_owned();
    let mut old_errors = root
        .children()
        .filter(|child| {
            child.is_element()
                && child.tag_name().name() == "error"
                && child.tag_name().namespace() == root.tag_name().namespace()
        })
        .map(|child| {
            let child = child.range();
            child.start - range.start..child.end - range.start
        })
        .collect::<Vec<_>>();
    old_errors.sort_by_key(|child| std::cmp::Reverse(child.start));
    for old_error in old_errors {
        reflected.replace_range(old_error, "");
    }
    // XEP-0077 explicitly discourages reflecting password-change payloads in
    // errors. Apply the same defensive rule to data-form secrets (including
    // invitation tokens and administrator password forms) so the generic RFC
    // error reflector cannot echo credentials into client/UI diagnostic logs.
    let mut sensitive = root
        .descendants()
        .filter_map(|node| {
            if !node.is_element() {
                return None;
            }
            let replacement = if node.tag_name().name() == "password"
                && node.tag_name().namespace() == Some("jabber:iq:register")
            {
                Some(XmlElement::namespaced("password", "jabber:iq:register").finish())
            } else if node.tag_name().name() == "field"
                && node.tag_name().namespace() == Some("jabber:x:data")
                && (node.attribute("type") == Some("text-private")
                    || node.attribute("var").is_some_and(|variable| {
                        matches!(
                            variable,
                            "password"
                                | "password-verify"
                                | "old_password"
                                | "urn:northstar:invite:token"
                                | "muc#roomconfig_roomsecret"
                        )
                    }))
            {
                Some(emptied_form_field(node))
            } else {
                None
            }?;
            let child = node.range();
            Some((
                child.start - range.start..child.end - range.start,
                replacement,
            ))
        })
        .collect::<Vec<_>>();
    sensitive.sort_by_key(|(child, _)| std::cmp::Reverse(child.start));
    for (child, replacement) in sensitive {
        reflected.replace_range(child, &replacement);
    }
    reflected = remove_root_attribute(&reflected, "type");
    reflected = remove_root_attribute(&reflected, "from");
    reflected = remove_root_attribute(&reflected, "to");
    reflected = set_root_attribute(&reflected, "type", "error");
    if let Some(from) = original_to {
        reflected = set_root_attribute(&reflected, "from", &from);
    }
    if let Some(to) = original_from {
        reflected = set_root_attribute(&reflected, "to", &to);
    }
    append_root_validated_fragment(&reflected, error).unwrap_or(reflected)
}

/// A data form field without its value. The rest stays: clients show the form
/// in the error again, and a password field that lost its type would show what
/// the user types.
fn emptied_form_field(field: Node<'_, '_>) -> String {
    let required = field.children().any(|child| {
        child.is_element()
            && child.tag_name().name() == "required"
            && child.tag_name().namespace() == Some("jabber:x:data")
    });
    let mut emptied = XmlElement::namespaced("field", "jabber:x:data")
        .optional_attr("var", field.attribute("var"))
        .optional_attr("type", field.attribute("type"))
        .optional_attr("label", field.attribute("label"));
    if required {
        emptied.push_child(XmlElement::new("required"));
    }
    emptied.finish()
}

/// Turn a handler-generated IQ error into the RFC 6120 reflected form. This
/// preserves the original request payload and swaps its addressing while
/// retaining any standard or application-specific error extensions.
pub fn reflect_iq_error_response(request: Node<'_, '_>, response: &str) -> Option<String> {
    let document = Document::parse(response).ok()?;
    let response_root = document.root_element();
    if response_root.tag_name().name() != "iq" || response_root.attribute("type") != Some("error") {
        return None;
    }
    let error = response_root.children().find(|child| {
        child.is_element()
            && child.tag_name().name() == "error"
            && child.tag_name().namespace() == response_root.tag_name().namespace()
    })?;
    let error = document.input_text().get(error.range())?;
    let mut reflected = reflected_stanza_error(request, error);
    // A handler can be the authoritative service entity for an implicitly
    // addressed IQ (Carbons controls are answered by the account bare JID,
    // for example). Preserve those explicit server-selected addresses while
    // still reflecting the request payload and error extension. Responses
    // without explicit addressing retain the ordinary RFC swap above.
    if let Some(from) = response_root.attribute("from") {
        reflected = remove_root_attribute(&reflected, "from");
        reflected = set_root_attribute(&reflected, "from", from);
    }
    if let Some(to) = response_root.attribute("to") {
        reflected = remove_root_attribute(&reflected, "to");
        reflected = set_root_attribute(&reflected, "to", to);
    }
    Some(reflected)
}

#[cfg(test)]
mod stanza_error_condition_tests {
    use super::*;

    #[test]
    fn every_condition_round_trips_through_its_name() {
        for condition in StanzaErrorCondition::ALL {
            assert_eq!(
                StanzaErrorCondition::parse(condition.as_str()),
                Some(condition)
            );
            assert_eq!(
                stanza_error_type(condition.as_str()),
                condition.default_type().as_str()
            );
        }
        assert_eq!(StanzaErrorCondition::parse("x"), None);
        assert_eq!(
            StanzaErrorCondition::from_name_or_undefined("x"),
            StanzaErrorCondition::UndefinedCondition
        );
        assert_eq!(stanza_error_type("x"), "cancel");
    }

    #[test]
    fn default_types_follow_rfc_6120() {
        use StanzaErrorCondition as C;
        use StanzaErrorType as T;
        for (condition, expected) in [
            (C::Forbidden, T::Auth),
            (C::NotAuthorized, T::Auth),
            (C::RegistrationRequired, T::Auth),
            (C::SubscriptionRequired, T::Auth),
            (C::BadRequest, T::Modify),
            (C::JidMalformed, T::Modify),
            (C::NotAcceptable, T::Modify),
            (C::PolicyViolation, T::Modify),
            (C::Redirect, T::Modify),
            (C::InternalServerError, T::Wait),
            (C::RecipientUnavailable, T::Wait),
            (C::RemoteServerTimeout, T::Wait),
            (C::ResourceConstraint, T::Wait),
            (C::UnexpectedRequest, T::Wait),
            (C::Conflict, T::Cancel),
            (C::FeatureNotImplemented, T::Cancel),
            (C::Gone, T::Cancel),
            (C::ItemNotFound, T::Cancel),
            (C::NotAllowed, T::Cancel),
            (C::RemoteServerNotFound, T::Cancel),
            (C::ServiceUnavailable, T::Cancel),
            (C::UndefinedCondition, T::Cancel),
        ] {
            assert_eq!(condition.default_type(), expected, "{condition:?}");
        }
    }
}
