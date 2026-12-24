//! Authorize and validate inbound component and federation traffic before protocol dispatch.

use super::*;

pub async fn route_inbound_component<H: InboundHost>(
    state: &Arc<H>,
    authenticated_domain: &str,
    connection_id: uuid::Uuid,
    raw: &str,
) -> Result<Option<String>> {
    if !valid_inbound_wire_namespace(raw) {
        return Ok(None);
    }
    let client_raw = client_namespace(raw);
    if let MixDispatch::Handled(reply) = route_inbound_mix(
        state,
        authenticated_domain,
        connection_id,
        &client_raw,
        false,
    )
    .await?
    {
        return Ok(reply);
    }
    route_inbound_scoped(
        state.as_ref(),
        authenticated_domain,
        InboundRouteAuthority::Component { connection_id },
        raw,
    )
    .await
}

pub async fn route_inbound_for_connection<H: InboundHost>(
    state: &Arc<H>,
    authenticated_domain: &str,
    local_domain: &str,
    connection_id: uuid::Uuid,
    raw: &str,
) -> Result<InboundFederationRoute> {
    if state.island_mode_enabled() {
        return Ok(InboundFederationRoute::Reply(None));
    }
    if invalid_inbound_core_namespace(raw) {
        return Ok(InboundFederationRoute::StreamError("invalid-namespace"));
    }
    if !valid_inbound_wire_namespace(raw) {
        return Ok(InboundFederationRoute::Reply(None));
    }
    let address_error =
        s2s_stream_address_error(raw, authenticated_domain, local_domain).filter(|condition| {
            !allows_configured_component_target(raw, condition, |domain| {
                state.s2s_component_domain_configured(domain)
            })
        });
    if let Some(condition) = address_error {
        return Ok(InboundFederationRoute::StreamError(condition));
    }
    let client_raw = client_namespace(raw);
    if let MixDispatch::Handled(reply) = route_inbound_mix(
        state,
        authenticated_domain,
        connection_id,
        &client_raw,
        true,
    )
    .await?
    {
        return Ok(InboundFederationRoute::Reply(reply));
    }
    Ok(InboundFederationRoute::Reply(
        route_inbound_scoped(
            state.as_ref(),
            authenticated_domain,
            InboundRouteAuthority::Federation { connection_id },
            raw,
        )
        .await?,
    ))
}

/// Enforce the hop-by-hop S2S address authorization rules before any stanza
/// reaches an application handler. RFC 6120 sections 8.1.1.2 and 8.1.2.2
/// require these failures to terminate the stream, rather than being reflected
/// as ordinary stanza errors.
pub(super) fn s2s_stream_address_error(
    raw: &str,
    authenticated_domain: &str,
    local_domain: &str,
) -> Option<&'static str> {
    let document = Document::parse(raw).ok()?;
    let root = document.root_element();
    let from = root
        .attribute("from")
        .and_then(|value| CanonicalJid::parse(value).ok());
    let to = root
        .attribute("to")
        .and_then(|value| CanonicalJid::parse(value).ok());
    let (Some(from), Some(to)) = (from, to) else {
        return Some("improper-addressing");
    };
    if !same_s2s_domain(from.domainpart(), authenticated_domain) {
        return Some("invalid-from");
    }
    if !same_s2s_domain(to.domainpart(), local_domain) {
        return Some("host-unknown");
    }
    None
}

fn allows_configured_component_target(
    raw: &str,
    address_error: &str,
    configured: impl FnOnce(&str) -> bool,
) -> bool {
    address_error == "host-unknown"
        && Document::parse(raw).is_ok_and(|document| {
            let root = document.root_element();
            root.tag_name().name() == "message"
                && root
                    .attribute("to")
                    .and_then(|target| CanonicalJid::parse(target).ok())
                    .is_some_and(|target| configured(target.domainpart()))
        })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum InboundRouteAuthority {
    /// A stanza a peer sent over an authenticated S2S stream.
    Federation { connection_id: uuid::Uuid },
    /// A stanza an external component sent.
    Component { connection_id: uuid::Uuid },
    /// The error for a stanza the outbox gave up on, built locally. It is
    /// not peer traffic, so island mode and the entity policy do not apply.
    OutboxBounce,
}

impl InboundRouteAuthority {
    fn connection_id(self) -> Option<uuid::Uuid> {
        match self {
            Self::Federation { connection_id } | Self::Component { connection_id } => {
                Some(connection_id)
            }
            Self::OutboxBounce => None,
        }
    }

    fn message_origin(self) -> InboundMessageOrigin {
        match self {
            Self::Federation { .. } => InboundMessageOrigin::Peer,
            Self::Component { .. } | Self::OutboxBounce => InboundMessageOrigin::Own,
        }
    }
}

/// Route the error for a stanza the outbox gave up on (`error`, in the
/// client namespace) to its local sender through the ordinary inbound
/// router, as an error from `target_domain`: local users through their
/// exact, cluster and offline routes, components through their own route.
/// Rooms, channels and other services are not told: a MUC or MIX sender
/// learns of an unreachable occupant through its own expiry. Whatever the
/// router answers is dropped, since a bounce is never answered.
pub async fn route_outbox_bounce<H: InboundHost>(
    state: &Arc<H>,
    target_domain: &str,
    error: &str,
) -> Result<()> {
    let wire = stanza_namespace(error, "jabber:client", "jabber:server");
    let document = Document::parse(&wire).context("invalid outbox bounce")?;
    let root = document.root_element();
    anyhow::ensure!(
        root.attribute("type") == Some("error"),
        "an outbox bounce must be a stanza error"
    );
    let Some(recipient) = root
        .attribute("to")
        .and_then(|to| CanonicalJid::parse(to).ok())
    else {
        return Ok(());
    };
    let recipient_domain = recipient.domainpart();
    if !same_s2s_domain(recipient_domain, state.local_domain())
        && !state.s2s_component_domain_configured(recipient_domain)
    {
        return Ok(());
    }
    drop(document);
    if let Some(reply) = route_inbound_scoped(
        state.as_ref(),
        target_domain,
        InboundRouteAuthority::OutboxBounce,
        &wire,
    )
    .await?
    {
        tracing::debug!(
            %target_domain,
            reply_bytes = reply.len(),
            "dropped the inbound router's answer to an outbox bounce"
        );
    }
    Ok(())
}

pub(super) enum MixDispatch {
    NotMix,
    Handled(Option<String>),
}

pub(super) async fn route_inbound_mix<H: InboundHost>(
    state: &Arc<H>,
    authenticated_domain: &str,
    connection_id: uuid::Uuid,
    client_raw: &str,
    enforce_federation_policy: bool,
) -> Result<MixDispatch> {
    let document = Document::parse(client_raw).context("invalid federated stanza")?;
    let root = document.root_element();
    match validate_inbound_core_stanza(root) {
        InboundCoreValidation::Valid => {}
        InboundCoreValidation::Drop => return Ok(MixDispatch::Handled(None)),
        InboundCoreValidation::Error(condition) => {
            return Ok(MixDispatch::Handled(Some(s2s_stanza_error(
                root,
                StanzaErrorType::Modify,
                condition,
            ))));
        }
    }
    let from = root.attribute("from").unwrap_or_default();
    if enforce_federation_policy && !state.federation_entity_allowed(from) {
        return Ok(MixDispatch::Handled(Some(s2s_stanza_error(
            root,
            StanzaErrorType::Auth,
            StanzaErrorCondition::NotAuthorized,
        ))));
    }
    if let Some(dispatch) = unbound_mix_dispatch(root, authenticated_domain, state.local_domain()) {
        return Ok(dispatch);
    }
    if !authenticated_s2s_sender(from, authenticated_domain) {
        return Ok(MixDispatch::Handled(Some(s2s_stanza_error(
            root,
            StanzaErrorType::Auth,
            StanzaErrorCondition::NotAuthorized,
        ))));
    }
    let stanza_name = root.tag_name().name().to_owned();
    let passes_on = passes_on_to_account(root, state.local_domain());
    let unsupported_error = s2s_stanza_error(
        root,
        StanzaErrorType::Cancel,
        StanzaErrorCondition::UndefinedCondition,
    );
    drop(document);
    let consumed = match stanza_name.as_str() {
        "iq" => {
            federated_mix_iq_owned(
                Arc::clone(state),
                authenticated_domain.to_owned(),
                connection_id,
                client_raw.to_owned(),
            )
            .await?
        }
        "message" => {
            federated_mix_message_owned(
                Arc::clone(state),
                authenticated_domain.to_owned(),
                connection_id,
                client_raw.to_owned(),
            )
            .await?
        }
        "presence" => {
            federated_mix_presence_owned(
                Arc::clone(state),
                authenticated_domain.to_owned(),
                client_raw.to_owned(),
            )
            .await?
        }
        _ => false,
    };
    if !consumed && passes_on {
        return Ok(MixDispatch::NotMix);
    }
    Ok(MixDispatch::Handled(
        (!consumed).then_some(unsupported_error),
    ))
}

/// Whether a stanza that is not part of the traffic of a channel goes to the
/// local account like that of any other service. A client gets answers to what
/// it asked a MIX service itself, pages of the archive of a channel, private
/// messages of participants and errors this way.
pub(super) fn passes_on_to_account(root: roxmltree::Node<'_, '_>, local_domain: &str) -> bool {
    let carries_something_for_a_client = match root.tag_name().name() {
        "iq" => matches!(root.attribute("type"), Some("result" | "error")),
        "message" => true,
        _ => false,
    };
    carries_something_for_a_client
        && CanonicalJid::parse(root.attribute("to").unwrap_or_default())
            .is_ok_and(|to| same_s2s_domain(to.domainpart(), local_domain))
}

pub(super) fn unbound_mix_dispatch(
    root: roxmltree::Node<'_, '_>,
    authenticated_domain: &str,
    local_domain: &str,
) -> Option<MixDispatch> {
    let to = CanonicalJid::parse(root.attribute("to").unwrap_or_default()).ok();
    let target_is_mix = to.as_ref().is_some_and(|jid| {
        classify_hosted_domain(local_domain, jid.domainpart()) == Some(HostedDomain::Mix)
    });
    let source_is_mix = prepare_domainpart(authenticated_domain).is_ok_and(|domain| {
        domain.strip_prefix("mix.").is_some()
            && CanonicalJid::parse(root.attribute("from").unwrap_or_default())
                .is_ok_and(|jid| same_s2s_domain(jid.domainpart(), &domain))
    });
    if target_is_mix || source_is_mix {
        return None;
    }
    if root.tag_name().name() == "message"
        && root.attribute("type") == Some("groupchat")
        && to.is_some_and(|jid| same_s2s_domain(jid.domainpart(), local_domain))
        && root
            .children()
            .any(|node| node.is_element() && node.has_tag_name(("urn:xmpp:mix:misc:0", "retract")))
    {
        return Some(MixDispatch::Handled(None));
    }
    Some(MixDispatch::NotMix)
}

pub(super) async fn federated_mix_iq_owned<H: InboundHost>(
    state: Arc<H>,
    authenticated_domain: String,
    connection_id: uuid::Uuid,
    raw: String,
) -> Result<bool> {
    state
        .federated_mix_iq(&authenticated_domain, connection_id, raw)
        .await
}

pub(super) async fn federated_mix_message_owned<H: InboundHost>(
    state: Arc<H>,
    authenticated_domain: String,
    connection_id: uuid::Uuid,
    raw: String,
) -> Result<bool> {
    state
        .federated_mix_message(&authenticated_domain, connection_id, raw)
        .await
}

pub(super) async fn federated_mix_presence_owned<H: InboundHost>(
    state: Arc<H>,
    authenticated_domain: String,
    raw: String,
) -> Result<bool> {
    state
        .federated_mix_presence(&authenticated_domain, raw)
        .await
}

pub(super) async fn route_inbound_scoped<H: InboundHost>(
    state: &H,
    authenticated_domain: &str,
    authority: InboundRouteAuthority,
    raw: &str,
) -> Result<Option<String>> {
    if matches!(authority, InboundRouteAuthority::Federation { .. }) && state.island_mode_enabled()
    {
        return Ok(None);
    }
    if !valid_inbound_wire_namespace(raw) {
        return Ok(None);
    }
    let client_raw = client_namespace(raw);
    let document = Document::parse(&client_raw).context("invalid federated stanza")?;
    let root = document.root_element();
    match validate_inbound_core_stanza(root) {
        InboundCoreValidation::Valid => {}
        InboundCoreValidation::Drop => return Ok(None),
        InboundCoreValidation::Error(condition) => {
            return Ok(Some(s2s_stanza_error(
                root,
                StanzaErrorType::Modify,
                condition,
            )));
        }
    }
    let raw_from = root.attribute("from").unwrap_or_default();
    let raw_to = root.attribute("to").unwrap_or_default();
    let (Ok(from_jid), Ok(to_jid)) = (CanonicalJid::parse(raw_from), CanonicalJid::parse(raw_to))
    else {
        return Ok(Some(s2s_stanza_error(
            root,
            StanzaErrorType::Modify,
            StanzaErrorCondition::JidMalformed,
        )));
    };
    let from = from_jid.to_string();
    let to = to_jid.to_string();
    if matches!(authority, InboundRouteAuthority::Federation { .. })
        && !state.federation_entity_allowed(&from)
    {
        return Ok(Some(s2s_stanza_error(
            root,
            StanzaErrorType::Auth,
            StanzaErrorCondition::NotAuthorized,
        )));
    }
    let from_is_authenticated = authenticated_s2s_sender(&from, authenticated_domain);
    let to_domain = to_jid.domainpart();
    let to_hosted = classify_hosted_domain(state.local_domain(), to_domain);
    if matches!(authority, InboundRouteAuthority::Component { .. })
        && (!from_is_authenticated || !component_local_target(state, to_domain))
    {
        return Ok(Some(s2s_stanza_error(
            root,
            StanzaErrorType::Auth,
            StanzaErrorCondition::NotAuthorized,
        )));
    }
    let to_is_muc_service = to_hosted == Some(HostedDomain::Conference);
    if to_is_muc_service {
        if !from_is_authenticated {
            return Ok(Some(s2s_stanza_error(
                root,
                StanzaErrorType::Auth,
                StanzaErrorCondition::NotAuthorized,
            )));
        }
        // A room learns of an unreachable occupant through its own expiry,
        // never from an outbox bounce.
        let Some(connection_id) = authority.connection_id() else {
            return Ok(None);
        };
        return match root.tag_name().name() {
            "presence" => {
                state
                    .federated_muc_presence(authenticated_domain, connection_id, root, &client_raw)
                    .await
            }
            "message" => {
                state
                    .federated_muc_message(authenticated_domain, connection_id, root, &client_raw)
                    .await
            }
            "iq" => {
                state
                    .federated_muc_iq(authenticated_domain, connection_id, root, &client_raw)
                    .await
            }
            _ => Ok(Some(s2s_stanza_error(
                root,
                StanzaErrorType::Cancel,
                StanzaErrorCondition::UndefinedCondition,
            ))),
        };
    }
    let to_is_upload_service = to_jid.localpart().is_none()
        && to_jid.resourcepart().is_none()
        && to_hosted == Some(HostedDomain::Upload);
    if matches!(authority, InboundRouteAuthority::Component { .. }) && to_is_upload_service {
        // Upload reservations are owned and quota-accounted by a local user
        // row. An external component domain is authenticated, but is not a
        // local user and must never be converted into one implicitly.
        return Ok(Some(s2s_stanza_error(
            root,
            StanzaErrorType::Auth,
            StanzaErrorCondition::NotAuthorized,
        )));
    }
    let to_is_local_domain = to_hosted == Some(HostedDomain::Primary);
    let to_is_pubsub_service = matches!(root.tag_name().name(), "iq" | "message")
        && to_jid.localpart().is_none()
        && to_hosted == Some(HostedDomain::PubSub);
    let to_is_component = from_is_authenticated && state.s2s_component_domain_configured(to_domain);
    if from_is_authenticated
        && (to_is_component || to_is_pubsub_service)
        && root.tag_name().name() == "message"
        && matches!(
            northstar_message_core::retraction::personal_retraction_command(root),
            Err(northstar_message_core::retraction::InvalidPersonalRetraction::NoStore)
        )
    {
        return Ok((root.attribute("type") != Some("error")).then(|| {
            s2s_stanza_error(
                root,
                StanzaErrorType::Wait,
                StanzaErrorCondition::ServiceUnavailable,
            )
        }));
    }
    if to_is_component {
        if root.has_tag_name(("jabber:client", "message")) {
            return state
                .route_inbound_message(
                    root,
                    &client_raw,
                    &from,
                    &to,
                    authenticated_domain,
                    authority.message_origin(),
                )
                .await;
        }
        return if state.send_to_component(to_domain, client_raw.clone()).await {
            Ok(None)
        } else {
            Ok(Some(s2s_stanza_error(
                root,
                StanzaErrorType::Cancel,
                StanzaErrorCondition::ServiceUnavailable,
            )))
        };
    }
    if !from_is_authenticated || (!to_is_local_domain && !to_is_pubsub_service) {
        return Ok(Some(s2s_stanza_error(
            root,
            StanzaErrorType::Auth,
            StanzaErrorCondition::NotAuthorized,
        )));
    }
    // Only an outbox bounce has no connection. Only the presence branch
    // reads the id, for its caps observer, and a bounce is a stanza error,
    // which never reaches that observer.
    let connection_id = authority.connection_id().unwrap_or_else(uuid::Uuid::nil);
    match root.tag_name().name() {
        "message" if to_is_pubsub_service => {
            state
                .handle_pubsub_authorization_response(&from, root)
                .await?;
            Ok(None)
        }
        "message" => {
            state
                .route_inbound_message(
                    root,
                    &client_raw,
                    &from,
                    &to,
                    authenticated_domain,
                    authority.message_origin(),
                )
                .await
        }
        "iq" => route_inbound_iq(state, root, &client_raw, &from, &to, connection_id).await,
        "presence" => {
            state
                .route_inbound_presence(
                    root,
                    &client_raw,
                    &from,
                    &to,
                    connection_id,
                    authenticated_domain,
                )
                .await
        }
        _ => Ok(Some(s2s_stanza_error(
            root,
            StanzaErrorType::Cancel,
            StanzaErrorCondition::UndefinedCondition,
        ))),
    }
}

pub(super) fn component_local_target(state: &impl InboundHost, domain: &str) -> bool {
    locally_hosted_identity_domain(state.local_domain(), domain)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum InboundCoreValidation {
    Valid,
    /// Unknown/wrong-namespace top-level elements and malformed error stanzas
    /// are ignored. Reflecting them would either create an error loop or emit
    /// another non-stanza element on an authenticated stream.
    Drop,
    Error(StanzaErrorCondition),
}

pub(super) fn valid_inbound_wire_namespace(raw: &str) -> bool {
    Document::parse(raw).is_ok_and(|document| {
        let root = document.root_element();
        matches!(root.tag_name().name(), "iq" | "message" | "presence")
            // A child which inherited the stream's `jabber:server` default
            // namespace appears unqualified when parsed as a standalone
            // frame. An explicit client namespace on an S2S stream is never
            // accepted and must not be normalized into a valid stanza.
            && matches!(root.tag_name().namespace(), None | Some("jabber:server"))
    })
}

pub(super) fn invalid_inbound_core_namespace(raw: &str) -> bool {
    Document::parse(raw).is_ok_and(|document| {
        let root = document.root_element();
        matches!(root.tag_name().name(), "iq" | "message" | "presence")
            && !matches!(root.tag_name().namespace(), None | Some("jabber:server"))
    })
}

pub(super) fn validate_inbound_core_stanza(root: roxmltree::Node<'_, '_>) -> InboundCoreValidation {
    if root.tag_name().namespace() != Some("jabber:client")
        || !matches!(root.tag_name().name(), "iq" | "message" | "presence")
    {
        return InboundCoreValidation::Drop;
    }
    if root
        .attribute("from")
        .and_then(|value| CanonicalJid::parse(value).ok())
        .is_none()
    {
        // There is no trustworthy return address for a stanza error.
        return InboundCoreValidation::Drop;
    }
    if root
        .attribute("to")
        .and_then(|value| CanonicalJid::parse(value).ok())
        .is_none()
    {
        return if root.attribute("type") == Some("error") {
            InboundCoreValidation::Drop
        } else {
            InboundCoreValidation::Error(StanzaErrorCondition::JidMalformed)
        };
    }
    if root.tag_name().name() == "iq" && root.attribute("id").is_none() {
        // An IQ error cannot be correlated without the request ID.
        return InboundCoreValidation::Drop;
    }
    match northstar_xml_builder::stanza_validation::validate_client_stanza(root) {
        Ok(()) => InboundCoreValidation::Valid,
        Err(_) if root.attribute("type") == Some("error") => InboundCoreValidation::Drop,
        Err(condition) => {
            InboundCoreValidation::Error(StanzaErrorCondition::from_name_or_undefined(condition))
        }
    }
}

#[cfg(test)]
mod processing_policy_tests;
