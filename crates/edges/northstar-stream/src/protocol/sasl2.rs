use crate::wire::sasl2::*;
use anyhow::{Context, Result};
use northstar_auth_core as auth;
use northstar_xml_builder::{stream::StreamErrorCondition, XmlElement};
use northstar_xmpp_types::text::valid_language_tag;
use roxmltree::{Document, Node};
use zeroize::Zeroizing;

use super::{Action, ProtocolSession, SessionHost};

mod authentication;
mod parsing;

pub(crate) use self::authentication::authentication_feature_xml;
pub(crate) use self::parsing::is_tcp_stream_opening;
#[cfg(test)]
use self::parsing::{parse_stream_open, ParsedStreamOpen, StreamOpenError};

/// roxmltree requires a complete document. TCP XMPP supplies only the inbound
/// opening tag at this point, so synthesize a closing tag exclusively for the
/// local parser input. This string is never written to any transport.
fn complete_inbound_stream_opening_for_parser(xml: &str) -> String {
    let closing = "</stream:stream>";
    let mut parser_input = String::with_capacity(xml.len() + closing.len());
    parser_input.push_str(xml);
    parser_input.push_str(closing);
    parser_input
}

impl<H: SessionHost> ProtocolSession<H> {
    pub(crate) async fn authenticate2(&mut self, root: Node<'_, '_>) -> Result<Action> {
        let _authentication_timer = self.host.sasl2_authentication_timer();
        if !self.secure_transport {
            return Ok(Action::Send(failure_xml("encryption-required", None)));
        }
        if self.authenticated.is_some() {
            return Ok(Action::Send(northstar_xml_builder::stream::stream_error(
                StreamErrorCondition::NotAuthorized,
            )));
        }
        if self.sasl_state.is_some() || self.sasl2_state.is_some() {
            return Ok(Action::Send(failure_xml("malformed-request", None)));
        }
        self.sasl_scram_fence = None;
        let mut request = match parse_authenticate(root) {
            Ok(request) => request,
            Err(condition) => return Ok(Action::Send(failure_xml(condition, None))),
        };
        if (request.resume.is_some() || request.bind.as_ref().is_some_and(|bind| bind.sm.is_some()))
            && !self.host.xmpp_extension_enabled(northstar_xep_0198::XEP_ID)
        {
            return Ok(Action::Send(failure_xml("malformed-request", None)));
        }
        if request
            .bind
            .as_ref()
            .is_some_and(|bind| bind.csi_active.is_some())
            && !self.host.xmpp_extension_enabled(northstar_xep_0352::XEP_ID)
        {
            return Ok(Action::Send(failure_xml("malformed-request", None)));
        }
        if request.request_token.is_some() && request.user_agent_id.is_none() {
            return Ok(Action::Send(failure_xml("malformed-request", None)));
        }
        if request
            .request_token
            .is_some_and(|mechanism| !self.fast_mechanism_available(mechanism))
        {
            return Ok(Action::Send(failure_xml("invalid-mechanism", None)));
        }
        if let Some(mechanism) = auth::FastMechanism::parse(&request.mechanism) {
            if !self.fast_mechanism_available(mechanism) {
                return Ok(Action::Send(failure_xml("invalid-mechanism", None)));
            }
            if request
                .request_token
                .is_some_and(|requested| requested != mechanism)
            {
                return Ok(Action::Send(failure_xml("invalid-mechanism", None)));
            }
            return self.authenticate_fast(request, mechanism).await;
        }
        if request.fast.is_some() {
            return Ok(Action::Send(failure_xml("malformed-request", None)));
        }

        let mut mechanism: Box<dyn auth::SaslMechanism> = match request.mechanism.as_str() {
            "EXTERNAL" if !self.client_certificate_identities.is_empty() => Box::new(
                auth::ExternalMechanism::new(self.client_certificate_identities.clone()),
            ),
            "PLAIN" => Box::new(auth::PlainMechanism::new(
                self.host.local_domain().to_owned(),
            )),
            "SCRAM-SHA-256" => {
                if self.channel_bindings.is_some() {
                    Box::new(
                        auth::ScramSha256Mechanism::new_with_channel_binding_support(
                            self.host.local_domain().to_owned(),
                        ),
                    )
                } else {
                    Box::new(auth::ScramSha256Mechanism::new(
                        self.host.local_domain().to_owned(),
                    ))
                }
            }
            "SCRAM-SHA-256-PLUS" => {
                let Some(bindings) = self.channel_bindings.clone() else {
                    return Ok(Action::Send(failure_xml("invalid-mechanism", None)));
                };
                Box::new(auth::ScramSha256Mechanism::new_plus(
                    self.host.local_domain().to_owned(),
                    bindings,
                ))
            }
            "SCRAM-SHA-1" if self.host.c2s_scram_sha1_enabled() => {
                if self.channel_bindings.is_some() {
                    Box::new(
                        auth::ScramSha256Mechanism::new_sha1_with_channel_binding_support(
                            self.host.local_domain().to_owned(),
                        ),
                    )
                } else {
                    Box::new(auth::ScramSha256Mechanism::new_sha1(
                        self.host.local_domain().to_owned(),
                    ))
                }
            }
            "SCRAM-SHA-1-PLUS" if self.host.c2s_scram_sha1_enabled() => {
                let Some(bindings) = self.channel_bindings.clone() else {
                    return Ok(Action::Send(failure_xml("invalid-mechanism", None)));
                };
                Box::new(auth::ScramSha256Mechanism::new_sha1_plus(
                    self.host.local_domain().to_owned(),
                    bindings,
                ))
            }
            _ => return Ok(Action::Send(failure_xml("invalid-mechanism", None))),
        };
        let awaiting_initial_response = request.initial_response.is_none();
        let initial_response = request.initial_response.take();
        let step = initial_response
            .as_deref()
            .map(|payload| mechanism.initial_response(payload))
            .unwrap_or_else(|| auth::SaslStep::Challenge(String::new()));
        self.sasl2_state = Some(Sasl2Context {
            request,
            fast_should_rotate: false,
            awaiting_initial_response,
            fast_token: None,
            fast_invalidate: false,
            authenticated_generation: None,
            inherited_fast_chain: None,
        });
        self.process_sasl_step(mechanism, step).await
    }

    pub(crate) async fn sasl2_response(&mut self, root: Node<'_, '_>) -> Result<Action> {
        let _authentication_timer = self.host.sasl2_authentication_timer();
        if root.tag_name().namespace() != Some(SASL2_NS)
            || root.tag_name().name() != "response"
            || !attr_is(root, &[])
            || root.children().any(|child| child.is_element())
        {
            return Ok(self.fail_sasl2_exchange("malformed-request"));
        }
        if self.sasl2_state.is_none() {
            return Ok(self.fail_sasl2_exchange("not-authorized"));
        }
        let payload = direct_text(root);
        if payload.len() > 64 * 1024 {
            return Ok(self.fail_sasl2_exchange("malformed-request"));
        }
        let payload = match normalize_sasl2_base64_payload(payload) {
            Ok(payload) => Zeroizing::new(payload),
            Err(condition) => return Ok(self.fail_sasl2_exchange(condition)),
        };
        let Some(mut mechanism) = self.sasl_state.take() else {
            return Ok(self.fail_sasl2_exchange("not-authorized"));
        };
        let awaiting_initial = self
            .sasl2_state
            .as_mut()
            .map(|context| std::mem::take(&mut context.awaiting_initial_response))
            .unwrap_or(false);
        let step = if awaiting_initial {
            mechanism.initial_response(&payload)
        } else {
            mechanism.response(&payload)
        };
        self.process_sasl_step(mechanism, step).await
    }
}

impl<H: SessionHost> ProtocolSession<H> {
    pub(crate) fn sasl2_abort(&mut self, root: Node<'_, '_>) -> Action {
        let _authentication_timer = self.host.sasl2_authentication_timer();
        if root.tag_name().namespace() != Some(SASL2_NS)
            || !attr_is(root, &[])
            || !structural_text_is_empty(root)
        {
            return self.fail_sasl2_exchange("malformed-request");
        }
        if self.sasl2_state.is_none() {
            return self.fail_sasl2_exchange("not-authorized");
        }
        let mut text_seen = false;
        for child in root.children().filter(|child| child.is_element()) {
            if child.tag_name().namespace() == Some(SASL2_NS) && child.tag_name().name() == "text" {
                if text_seen || singleton_text(child, 1024).is_err() {
                    return self.fail_sasl2_exchange("malformed-request");
                }
                text_seen = true;
            }
            // Unknown extension elements are deliberately ignored: abort is
            // extensible and has no state-changing inline operations.
        }
        self.sasl_state = None;
        self.sasl_scram_fence = None;
        self.sasl2_state = None;
        Action::Send(failure_xml("aborted", None))
    }

    fn fail_sasl2_exchange(&mut self, condition: &str) -> Action {
        self.sasl_state = None;
        self.sasl_scram_fence = None;
        self.sasl2_state = None;
        Action::Send(failure_xml(condition, None))
    }
}

impl<H: SessionHost> ProtocolSession<H> {
    pub(crate) async fn complete_sasl2(
        &mut self,
        user: northstar_auth_application::authentication::AuthenticatedAccount,
        sasl_data: Option<Zeroizing<Vec<u8>>>,
        authenticated_with_external: bool,
    ) -> Result<Action> {
        let Some(context) = self.sasl2_state.take() else {
            return Ok(Action::Send(failure_xml("temporary-auth-failure", None)));
        };
        let expected_auth_generation = context
            .authenticated_generation
            .unwrap_or(user.auth_generation);
        if expected_auth_generation != user.auth_generation {
            self.sasl_state = None;
            return Ok(Action::Send(failure_xml("credentials-expired", None)));
        }
        match self
            .host
            .authentication_service()
            .revalidate_generation(user.id, expected_auth_generation)
            .await
        {
            northstar_auth_application::authentication::AuthenticationResult::Authenticated(()) => {}
            northstar_auth_application::authentication::AuthenticationResult::Disabled
            | northstar_auth_application::authentication::AuthenticationResult::StaleGeneration
            | northstar_auth_application::authentication::AuthenticationResult::ExpiredCredentials
            | northstar_auth_application::authentication::AuthenticationResult::ReplayedCredentials => {
                self.sasl_state = None;
                return Ok(Action::Send(failure_xml("credentials-expired", None)));
            }
            northstar_auth_application::authentication::AuthenticationResult::UnknownCredentials => {
                self.sasl_state = None;
                return Ok(Action::Send(failure_xml("not-authorized", None)));
            }
            northstar_auth_application::authentication::AuthenticationResult::IntegrityFailure => {
                self.host
                    .sasl2_authentication_telemetry()
                    .integrity_failed();
                tracing::error!(user_id = %user.id, "credential integrity failure during SASL2 revalidation");
                self.sasl_state = None;
                return Ok(Action::Send(failure_xml("temporary-auth-failure", None)));
            }
            northstar_auth_application::authentication::AuthenticationResult::BackendFailure(error) => {
                self.host.sasl2_authentication_telemetry().backend_failed();
                tracing::error!(?error, user_id = %user.id, "could not revalidate SASL2 credentials");
                self.sasl_state = None;
                return Ok(Action::Send(failure_xml("temporary-auth-failure", None)));
            }
        }
        self.user_agent_id = context.request.user_agent_id;
        // Every mechanism refuses a mismatched stream identity before its
        // credential command (C8-05); this stays as a fail-closed guard.
        if self
            .negotiation
            .stream_from()
            .is_some_and(|from| from != user.username)
        {
            self.sasl_state = None;
            self.user_agent_id = None;
            return Ok(Action::Send(failure_xml("not-authorized", None)));
        }
        let mam_enabled = self.host.mam_enabled();
        let bind_plan = if let Some(bind) = context.request.bind.clone() {
            let tag = match bind.tag.as_deref() {
                Some(tag) if !tag.is_empty() => {
                    match northstar_xmpp_types::jid::prepare_resourcepart(tag) {
                        Ok(tag) => Some(tag),
                        Err(_) => {
                            self.user_agent_id = None;
                            return Ok(Action::Send(failure_xml("malformed-request", None)));
                        }
                    }
                }
                _ => None,
            };
            let generated = self
                .host
                .session_entropy()
                .assigned_resource()
                .simple()
                .to_string();
            let resource = tag
                .map(|tag| format!("{tag}/{generated}"))
                .unwrap_or(generated);
            Some((bind, resource))
        } else {
            None
        };
        let fast_plan = self.sasl2_fast_commit_plan(&context);
        let mut unbound_state_committed = false;
        let mut token_xml = if bind_plan.is_none() && context.request.resume.is_none() {
            match self
                .commit_sasl2_unbound_state(&fast_plan, &user, expected_auth_generation)
                .await?
            {
                Ok((token_xml, receipt, credential_attempt)) => {
                    unbound_state_committed = true;
                    self.retain_credential_commit(receipt, credential_attempt)?;
                    token_xml
                }
                Err(condition) => {
                    self.sasl_state = None;
                    self.user_agent_id = None;
                    return Ok(Action::Send(failure_xml(condition, None)));
                }
            }
        } else {
            String::new()
        };
        // Keep the guard provisional until the entire SASL2 outcome (including
        // inline resume/bind) is known.  It is already present in the live CRL
        // registry before either inline operation begins, but automatically
        // unregisters if a later fallible step turns the exchange into a SASL
        // failure.  A subsequent password/FAST retry can therefore never
        // inherit an EXTERNAL-only drain registration.
        let mut certificate_session =
            if authenticated_with_external && self._certificate_session.is_none() {
                Some(self.external_certificate_session()?)
            } else {
                None
            };
        if self.disconnect.is_cancelled() {
            self.sasl_state = None;
            self.user_agent_id = None;
            return Ok(Action::Close);
        }
        self.authenticated = Some(user.clone());
        self.authenticated_at = Some(crate::transport_clock::Instant::now());
        let mut resume_xml = String::new();
        if let Some(resume) = context.request.resume.as_ref() {
            match self
                .resume_values_with_fast(&resume.previd, resume.h, Some(&fast_plan), true)
                .await
            {
                Ok((Action::Resume(mut payload), issued)) => {
                    if let Some(issued) = issued {
                        token_xml = fast_token_xml(&issued);
                    }
                    let authorization_identifier = self
                        .full_jid
                        .as_deref()
                        .unwrap_or_else(|| {
                            self.authenticated = None;
                            ""
                        })
                        .to_owned();
                    if authorization_identifier.is_empty() {
                        self.sasl_state = None;
                        return Ok(Action::Send(failure_xml("temporary-auth-failure", None)));
                    }
                    let features = self.features();
                    let envelope_reservation = inline_resume_envelope_reservation_bytes(
                        sasl_data.as_ref().map(|data| data.as_slice()),
                        &authorization_identifier,
                        payload.control(),
                        &token_xml,
                        &features,
                    )
                    .context("SASL2 inline resume envelope allocation overflow")?;
                    let envelope_capacity = self
                        .host
                        .sm_memory_governor()
                        .try_reserve_transient(envelope_reservation)
                        .context("SASL2 inline resume transport memory capacity reached")?;
                    let success = sasl2_success_xml(
                        sasl_data.as_ref().map(|data| data.as_slice()),
                        &authorization_identifier,
                        &[payload.control(), &token_xml],
                    )?;
                    let post_control = vec![features];
                    payload.replace_envelope(
                        success,
                        post_control,
                        envelope_reservation,
                        envelope_capacity,
                    )?;
                    if self.disconnect.is_cancelled() {
                        self.sm.resume_allowed = false;
                        self.sasl_state = None;
                        return Ok(Action::Close);
                    }
                    if let Some(guard) = certificate_session.take() {
                        self._certificate_session = Some(guard);
                    }
                    self.sasl_state = None;
                    // XEP-0388 requires fresh stream features immediately
                    // after every SASL2 success, including an inline SM
                    // resumption which skips Bind2. Reframing preserves the
                    // original replay reservation and adds the envelope lease.
                    payload.activate_route = true;
                    self.seal_resume_authentication(&mut payload)?;
                    return Ok(Action::Resume(payload));
                }
                Ok((Action::Send(failed), _)) => resume_xml = failed,
                Ok((Action::Close, _)) if self.pending_credential_commit.is_some() => {
                    self.sasl_state = None;
                    return Ok(Action::Close);
                }
                Ok(_) => resume_xml = northstar_xep_0198::build_failed_str("undefined-condition"),
                Err(error)
                    if self.pending_credential_commit.is_some()
                        || crate::auth_publication::credential_handoff_failed(&error) =>
                {
                    // An actual receipt was retained or its same-attempt
                    // ownership handoff failed. Neither that contradiction nor
                    // a compensation or post-commit staging failure can be
                    // converted into an ordinary inline-resume failure and
                    // must never fall through to the unbound FAST commit.
                    tracing::error!(
                        ?error,
                        user_id = %user.id,
                        "inline SM resumption failed with retained receipt or invalid ownership handoff; closing"
                    );
                    self.sm.resume_allowed = false;
                    self.sasl_state = None;
                    return Ok(Action::Close);
                }
                Err(error) => {
                    tracing::error!(?error, user_id = %user.id, "inline SM resumption backend failed");
                    resume_xml = northstar_xep_0198::build_failed_str("internal-server-error");
                }
            }
        }
        if bind_plan.is_none() && !unbound_state_committed {
            token_xml = match self
                .commit_sasl2_unbound_state(&fast_plan, &user, expected_auth_generation)
                .await?
            {
                Ok((token_xml, receipt, credential_attempt)) => {
                    self.retain_credential_commit(receipt, credential_attempt)?;
                    token_xml
                }
                Err(condition) => {
                    self.authenticated = None;
                    self.sasl_state = None;
                    self.user_agent_id = None;
                    return Ok(Action::Send(failure_xml(condition, None)));
                }
            };
        }
        if bind_plan.is_some() {
            self.user_agent_epoch = None;
        }
        let mut bound_inner = String::new();
        let mut bound_xml = String::new();
        let authorization_identifier = if let Some((bind, resource)) = bind_plan {
            let jid = match self
                .bind_resource_sasl2_internal(
                    &user,
                    resource,
                    Some(&fast_plan),
                    self.user_agent_id,
                    mam_enabled,
                )
                .await
            {
                Ok(Ok((jid, issued))) => {
                    if let Some(issued) = issued {
                        token_xml = fast_token_xml(&issued);
                    }
                    jid
                }
                Ok(Err(super::misc::ResourceBindingFailure::CommittedRouteLost))
                    if self.pending_credential_commit.is_some() =>
                {
                    self.sasl_state = None;
                    return Ok(Action::Close);
                }
                Ok(Err(failure)) => {
                    tracing::warn!(
                        user_id = %user.id,
                        ?failure,
                        "Bind2 resource publication was rejected before credential commit"
                    );
                    self.authenticated = None;
                    self.sasl_state = None;
                    self.user_agent_id = None;
                    return Ok(Action::Send(failure_xml(failure.sasl_condition(), None)));
                }
                Err(error) => {
                    tracing::error!(?error, user_id = %user.id, "Bind 2 resource registration failed");
                    self.authenticated = None;
                    self.sasl_state = None;
                    self.user_agent_id = None;
                    return Ok(Action::Send(failure_xml("temporary-auth-failure", None)));
                }
            };
            // The archive is sampled only after the binding committed, in a
            // snapshot that rechecks the account fence, so `<bound>` never
            // describes an archive older than the binding it reports. An
            // inline resume that succeeded never samples it (C8-13).
            let (archive_start, archive_end) = if mam_enabled {
                let Some(boundaries) = self
                    .bind2_archive_metadata(&user, expected_auth_generation)
                    .await
                else {
                    self.sasl_state = None;
                    return Ok(Action::Close);
                };
                boundaries
            } else {
                (None, None)
            };
            if archive_start.is_some() || archive_end.is_some() {
                let mut metadata = XmlElement::namespaced("metadata", "urn:xmpp:mam:2");
                if let Some(boundary) = archive_start {
                    metadata.push_child(
                        XmlElement::new("start").attr("id", boundary.id).attr(
                            "timestamp",
                            boundary
                                .created_at
                                .to_rfc3339_opts(northstar_time::SecondsFormat::Millis, true),
                        ),
                    );
                }
                if let Some(boundary) = archive_end {
                    metadata.push_child(
                        XmlElement::new("end").attr("id", boundary.id).attr(
                            "timestamp",
                            boundary
                                .created_at
                                .to_rfc3339_opts(northstar_time::SecondsFormat::Millis, true),
                        ),
                    );
                }
                bound_inner.push_str(&metadata.finish());
            }
            if bind.carbons {
                self.carbons
                    .store(true, std::sync::atomic::Ordering::Release);
            }
            if let Some(active) = bind.csi_active {
                self.set_csi_active(active);
            }
            if let Some(sm) = bind.sm {
                match self.enable_sm_inline(sm.resume, sm.max).await {
                    Ok(enabled) => bound_inner.push_str(&enabled),
                    Err(condition) => bound_inner.push_str(
                        &XmlElement::namespaced("failed", "urn:xmpp:sm:3")
                            .child(
                                XmlElement::dynamic(condition)
                                    .expect("SM failure condition must be a valid QName")
                                    .attr("xmlns", "urn:ietf:params:xml:ns:xmpp-stanzas"),
                            )
                            .finish(),
                    ),
                }
            }
            self.bind2_mam_catchup = mam_enabled;
            if mam_enabled {
                // This queue only duplicates MAM for Bind 2. Defer its deletion
                // until the resource is successfully active, and never convert a
                // post-acceptance cleanup outage into a false SASL failure.
                let replay_service = self.host.replay_service().clone();
                let outbound = self.outbound.clone();
                let replay_target = crate::replay::ReplayTarget::for_session(self, &user, &jid);
                self.defer_after_transport("bind2-offline-replay", async move {
                    crate::replay::replay_bind2_offline(replay_service, outbound, replay_target)
                        .await;
                })?;
            }
            bound_xml = XmlElement::namespaced("bound", BIND2_NS)
                .validated_fragment(&bound_inner)?
                .finish();
            jid
        } else {
            format!("{}@{}", user.username, self.host.local_domain())
        };

        let success = sasl2_success_xml(
            sasl_data.as_ref().map(|data| data.as_slice()),
            &authorization_identifier,
            &[&resume_xml, &bound_xml, &token_xml],
        )?;
        if self.disconnect.is_cancelled() {
            self.sm.resume_allowed = false;
            self.sasl_state = None;
            return Ok(Action::Close);
        }
        if let Some(guard) = certificate_session.take() {
            self._certificate_session = Some(guard);
        }
        self.sasl_state = None;
        // The local/cluster route was reserved before the PostgreSQL commit,
        // but stanza delivery stays gated until the SASL2 success outcome is
        // fully constructed and no remaining inline operation can fail it.
        if self.registered_key.is_some() || self.pending_credential_commit.is_some() {
            self.auth_replies(vec![success, self.features()])
        } else {
            Ok(Action::SendMany(vec![success, self.features()]))
        }
    }
}

impl<H: SessionHost> ProtocolSession<H> {
    /// The account's archive boundaries for a committed Bind2 binding, read
    /// under the account fence, or `None` when they cannot be. The binding's
    /// credential effects already persist, so the caller closes the stream
    /// rather than reporting a SASL failure.
    async fn bind2_archive_metadata(
        &self,
        user: &northstar_auth_application::authentication::AuthenticatedAccount,
        expected_auth_generation: i64,
    ) -> Option<(
        Option<northstar_auth_application::authentication::ArchiveBoundary>,
        Option<northstar_auth_application::authentication::ArchiveBoundary>,
    )> {
        use northstar_auth_application::authentication::AuthenticationResult;
        match self
            .host
            .authentication_service()
            .bind2_archive_boundaries(user.id, expected_auth_generation)
            .await
        {
            AuthenticationResult::Authenticated(boundaries) => Some(boundaries),
            AuthenticationResult::IntegrityFailure => {
                self.host
                    .sasl2_authentication_telemetry()
                    .integrity_failed();
                tracing::error!(user_id = %user.id, "credential integrity failure while reading Bind2 MAM metadata");
                None
            }
            AuthenticationResult::BackendFailure(error) => {
                self.host.sasl2_authentication_telemetry().backend_failed();
                tracing::error!(?error, user_id = %user.id, "could not read Bind2 MAM metadata after the binding committed");
                None
            }
            AuthenticationResult::UnknownCredentials
            | AuthenticationResult::Disabled
            | AuthenticationResult::StaleGeneration
            | AuthenticationResult::ExpiredCredentials
            | AuthenticationResult::ReplayedCredentials => {
                tracing::info!(user_id = %user.id, "account credentials changed after its Bind2 binding committed");
                None
            }
        }
    }

    async fn commit_sasl2_unbound_state(
        &self,
        plan: &northstar_auth_application::authentication::FastCommitPlan,
        user: &northstar_auth_application::authentication::AuthenticatedAccount,
        expected_auth_generation: i64,
    ) -> Result<
        std::result::Result<
            (
                String,
                northstar_auth_application::authentication::CredentialCommitReceipt,
                crate::auth_publication::CredentialAttempt,
            ),
            &'static str,
        >,
    > {
        let credential_attempt = self.prepare_credential_attempt(
            northstar_auth_application::authentication::publication::CredentialKind::UnboundFast,
        )?;
        match self
            .host
            .authentication_service()
            .commit_fast_with_login_epoch_observed(
                user.id,
                expected_auth_generation,
                plan,
                // Without Bind2 there is no live installation session yet.
                // Allocate its replacement epoch later, in the RFC resource-bind
                // transaction, so a client that authenticates but never binds
                // cannot evict an established device session.
                None,
                self.connection_id,
                credential_attempt.prepared(),
            )
            .await
        {
            northstar_auth_application::authentication::AuthenticationResult::Authenticated(mut receipt) => {
                let token_xml = receipt
                    .take_issued_fast()
                    .as_ref()
                    .map(fast_token_xml)
                    .unwrap_or_default();
                Ok(Ok((token_xml, receipt, credential_attempt)))
            }
            northstar_auth_application::authentication::AuthenticationResult::Disabled
            | northstar_auth_application::authentication::AuthenticationResult::StaleGeneration
            | northstar_auth_application::authentication::AuthenticationResult::ExpiredCredentials
            | northstar_auth_application::authentication::AuthenticationResult::ReplayedCredentials => {
                Ok(Err("credentials-expired"))
            }
            northstar_auth_application::authentication::AuthenticationResult::UnknownCredentials => {
                Ok(Err("not-authorized"))
            }
            northstar_auth_application::authentication::AuthenticationResult::IntegrityFailure => {
                self.host
                    .sasl2_authentication_telemetry()
                    .integrity_failed();
                tracing::error!(
                    user_id = %user.id,
                    "SASL2 credential commit integrity failure"
                );
                Ok(Err("temporary-auth-failure"))
            }
            northstar_auth_application::authentication::AuthenticationResult::BackendFailure(error) => {
                self.host.sasl2_authentication_telemetry().backend_failed();
                tracing::error!(?error, "atomic SASL2 credential/session commit failed");
                Ok(Err("temporary-auth-failure"))
            }
        }
    }
}

#[cfg(test)]
mod tests;
