//! Run legacy SASL authentication, certificate admission, abuse handling and authentication replies.

use super::*;
use crate::protocol::SessionHost;
use crate::wire::sasl2::{legacy_sasl_auth, legacy_sasl_payload};
use northstar_abuse_application::login::{LoginAdmission, LoginCredential};
use northstar_abuse_policy::LoginActors;
use northstar_auth_application::attempt_disposition::AttemptDisposition;
use northstar_auth_application::login_log::RefusedLogin;

/// The SASL profile an authentication attempt runs under, which decides the
/// namespace of its failure. A SASL2 attempt (including FAST, which keeps no
/// SASL2 context until its proof verifies) must never be answered in the
/// RFC 6120 namespace: the client would not recognise the failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SaslProfile {
    Legacy,
    Sasl2,
}

impl<H: SessionHost> ProtocolSession<H> {
    pub(crate) fn auth_replies(&mut self, replies: Vec<String>) -> Result<Action> {
        let control = replies
            .first()
            .context("auth action has no terminal control")?;
        let holder = self.seal_auth_control(control, false)?;
        Ok(Action::SendManyThenActivate(
            crate::auth_publication::AuthReplies { replies, holder },
        ))
    }

    pub(crate) fn seal_resume_authentication(&mut self, payload: &mut ResumePayload) -> Result<()> {
        anyhow::ensure!(
            payload.activate_route && payload.auth_publication.is_none(),
            "resume authentication seal is not pending"
        );
        payload.auth_publication = Some(self.seal_auth_control(&payload.control, true)?);
        Ok(())
    }

    pub(super) fn external_certificate_session(
        &self,
    ) -> Result<northstar_security::tls::CertificateSessionGuard> {
        self.host.tls_context().register_certificate_session(
            self.connection_id,
            northstar_security::tls::CertificateSessionKind::C2s,
            self.client_certificate_chain.clone(),
            self.tls_generation,
            self.disconnect.clone(),
        )
    }

    pub(super) fn register_external_certificate_session(&mut self) -> Result<()> {
        if self._certificate_session.is_none() {
            self._certificate_session = Some(self.external_certificate_session()?);
        }
        Ok(())
    }

    pub(crate) fn begin_sasl_attempt(&mut self) -> Option<Action> {
        if !self
            .negotiation
            .reserve_sasl_attempt(MAX_SASL_ATTEMPTS_PER_STREAM)
        {
            self.sasl_state = None;
            self.sasl_scram_fence = None;
            self.legacy_sasl_awaiting_initial_response = false;
            self.sasl2_state = None;
            return Some(Action::CloseWith(stream_error(
                StreamErrorCondition::PolicyViolation,
            )));
        }
        None
    }
}

impl<H: SessionHost> ProtocolSession<H> {
    pub(crate) async fn authenticate(&mut self, root: Node<'_, '_>) -> Result<Action> {
        if !self.secure_transport {
            return Ok(Action::Send(failure(
                "urn:ietf:params:xml:ns:xmpp-sasl",
                "encryption-required",
            )));
        }

        if self.authenticated.is_some() || self.sasl_state.is_some() || self.sasl2_state.is_some() {
            return Ok(Action::Send(failure(
                "urn:ietf:params:xml:ns:xmpp-sasl",
                "malformed-request",
            )));
        }
        self.sasl_scram_fence = None;
        let (mechanism, payload) = match legacy_sasl_auth(root) {
            Some(request) => request,
            None => {
                return Ok(Action::Send(failure(
                    "urn:ietf:params:xml:ns:xmpp-sasl",
                    "malformed-request",
                )));
            }
        };

        let mut sasl_mech: Box<dyn northstar_auth_core::SaslMechanism> = match mechanism.as_str() {
            "EXTERNAL" if !self.client_certificate_identities.is_empty() => {
                Box::new(northstar_auth_core::ExternalMechanism::new(
                    self.client_certificate_identities.clone(),
                ))
            }
            "PLAIN" => Box::new(northstar_auth_core::PlainMechanism::new(
                self.host.local_domain().to_owned(),
            )),
            "SCRAM-SHA-256" => {
                if self.channel_bindings.is_some() {
                    Box::new(
                        northstar_auth_core::ScramSha256Mechanism::new_with_channel_binding_support(
                            self.host.local_domain().to_owned(),
                        ),
                    )
                } else {
                    Box::new(northstar_auth_core::ScramSha256Mechanism::new(
                        self.host.local_domain().to_owned(),
                    ))
                }
            }
            "SCRAM-SHA-256-PLUS" => {
                let Some(bindings) = self.channel_bindings.clone() else {
                    return Ok(Action::Send(failure(
                        "urn:ietf:params:xml:ns:xmpp-sasl",
                        "invalid-mechanism",
                    )));
                };
                Box::new(northstar_auth_core::ScramSha256Mechanism::new_plus(
                    self.host.local_domain().to_owned(),
                    bindings,
                ))
            }
            "SCRAM-SHA-1" if self.host.c2s_scram_sha1_enabled() => {
                if self.channel_bindings.is_some() {
                    Box::new(
                        northstar_auth_core::ScramSha256Mechanism::new_sha1_with_channel_binding_support(
                            self.host.local_domain().to_owned(),
                        ),
                    )
                } else {
                    Box::new(northstar_auth_core::ScramSha256Mechanism::new_sha1(
                        self.host.local_domain().to_owned(),
                    ))
                }
            }
            "SCRAM-SHA-1-PLUS" if self.host.c2s_scram_sha1_enabled() => {
                let Some(bindings) = self.channel_bindings.clone() else {
                    return Ok(Action::Send(failure(
                        "urn:ietf:params:xml:ns:xmpp-sasl",
                        "invalid-mechanism",
                    )));
                };
                Box::new(northstar_auth_core::ScramSha256Mechanism::new_sha1_plus(
                    self.host.local_domain().to_owned(),
                    bindings,
                ))
            }
            _ => {
                return Ok(Action::Send(failure(
                    "urn:ietf:params:xml:ns:xmpp-sasl",
                    "invalid-mechanism",
                )));
            }
        };
        self.legacy_sasl_awaiting_initial_response = false;

        let Some(payload) = payload else {
            self.legacy_sasl_awaiting_initial_response = true;
            return self
                .process_sasl_step(
                    sasl_mech,
                    northstar_auth_core::SaslStep::Challenge(String::new()),
                )
                .await;
        };
        let payload = match crate::wire::sasl2::normalize_base64_payload(payload) {
            Ok(payload) => payload,
            Err(condition) => {
                return Ok(Action::Send(failure(
                    "urn:ietf:params:xml:ns:xmpp-sasl",
                    condition,
                )));
            }
        };
        let step = sasl_mech.initial_response(&payload);
        self.process_sasl_step(sasl_mech, step).await
    }

    pub(crate) async fn sasl_response(&mut self, root: Node<'_, '_>) -> Result<Action> {
        let Some(payload) = legacy_sasl_payload(root) else {
            self.sasl_state = None;
            self.sasl_scram_fence = None;
            self.legacy_sasl_awaiting_initial_response = false;
            return Ok(Action::Send(failure(
                "urn:ietf:params:xml:ns:xmpp-sasl",
                "malformed-request",
            )));
        };

        if self.sasl_state.is_none() {
            return Ok(Action::Send(failure(
                "urn:ietf:params:xml:ns:xmpp-sasl",
                "not-authorized",
            )));
        }
        let payload = match crate::wire::sasl2::normalize_base64_payload(payload) {
            Ok(payload) => payload,
            Err(condition) => {
                self.sasl_state = None;
                self.sasl_scram_fence = None;
                self.legacy_sasl_awaiting_initial_response = false;
                return Ok(Action::Send(failure(
                    "urn:ietf:params:xml:ns:xmpp-sasl",
                    condition,
                )));
            }
        };
        let mut sasl_mech = self
            .sasl_state
            .take()
            .expect("SASL exchange presence checked above");

        let step = if std::mem::take(&mut self.legacy_sasl_awaiting_initial_response) {
            sasl_mech.initial_response(&payload)
        } else {
            sasl_mech.response(&payload)
        };
        self.process_sasl_step(sasl_mech, step).await
    }
}

impl<H: SessionHost> ProtocolSession<H> {
    pub(crate) fn sasl_abort(&mut self, root: Node<'_, '_>) -> Action {
        if !legacy_sasl_payload(root).is_some_and(|payload| payload.trim().is_empty())
            || self.sasl_state.is_none()
            || self.sasl2_state.is_some()
        {
            self.sasl_state = None;
            self.sasl_scram_fence = None;
            self.legacy_sasl_awaiting_initial_response = false;
            return Action::Send(failure(
                "urn:ietf:params:xml:ns:xmpp-sasl",
                "malformed-request",
            ));
        }
        self.sasl_state = None;
        self.sasl_scram_fence = None;
        self.legacy_sasl_awaiting_initial_response = false;
        Action::Send(failure("urn:ietf:params:xml:ns:xmpp-sasl", "aborted"))
    }
}

impl<H: SessionHost> ProtocolSession<H> {
    pub(super) async fn process_sasl_step(
        &mut self,
        mut sasl_mech: Box<dyn northstar_auth_core::SaslMechanism>,
        mut step: northstar_auth_core::SaslStep,
    ) -> Result<Action> {
        if let northstar_auth_core::SaslStep::NeedsCredentials(ref username) = step {
            let algorithm = sasl_mech
                .scram_algorithm()
                .expect("only SCRAM mechanisms request stored credentials");
            match self
                .admit_sasl_login(username, LoginCredential::Password)
                .await
            {
                Ok(LoginAdmission::Limited) => {
                    self.sasl_state = None;
                    return Ok(self.sasl_rate_limit_failure(
                        self.sasl_exchange_profile(),
                        sasl_mech.name(),
                        Some(username),
                    ));
                }
                Ok(LoginAdmission::Admitted) => {}
                Err(error) => {
                    return Ok(self.authentication_backend_failure(
                        self.sasl_exchange_profile(),
                        sasl_mech.name(),
                        username,
                        "load login abuse state",
                        &error,
                    ));
                }
            }
            match self
                .host
                .authentication_service()
                .scram_credentials(username, algorithm)
                .await
            {
                northstar_auth_application::authentication::AuthenticationResult::Authenticated(creds) => {
                    let (fence, salt, iterations, stored_key, server_key) =
                        creds.into_mechanism_parts();
                    self.sasl_scram_fence = Some(Some(fence));
                    step = sasl_mech.provide_credentials(salt, iterations, stored_key, server_key);
                }
                northstar_auth_application::authentication::AuthenticationResult::UnknownCredentials
                | northstar_auth_application::authentication::AuthenticationResult::Disabled
                | northstar_auth_application::authentication::AuthenticationResult::StaleGeneration
                | northstar_auth_application::authentication::AuthenticationResult::ExpiredCredentials
                | northstar_auth_application::authentication::AuthenticationResult::ReplayedCredentials => {
                    self.sasl_scram_fence = Some(None);
                    let (salt, iterations, stored_key, server_key) = self
                        .host
                        .authentication_service()
                        .dummy_scram_credentials(username, algorithm);
                    step = sasl_mech.provide_credentials(salt, iterations, stored_key, server_key);
                }
                northstar_auth_application::authentication::AuthenticationResult::IntegrityFailure => {
                    self.host.c2s_authentication_telemetry().integrity_failed();
                    tracing::error!("credential integrity failure while loading SCRAM verifier");
                    let profile = self.sasl_exchange_profile();
                    return Ok(self.terminate_sasl_attempt(
                        profile,
                        "temporary-auth-failure",
                        None,
                    ));
                }
                northstar_auth_application::authentication::AuthenticationResult::BackendFailure(error) => {
                    return Ok(self.authentication_backend_failure(
                        self.sasl_exchange_profile(),
                        sasl_mech.name(),
                        username,
                        "load SCRAM verifier",
                        &error,
                    ));
                }
            }
        }

        match step {
            northstar_auth_core::SaslStep::Success(username, mut data_opt) => {
                let authenticated_with_external = sasl_mech.name() == "EXTERNAL";
                self.legacy_sasl_awaiting_initial_response = false;
                match self
                    .admit_sasl_login(&username, LoginCredential::Password)
                    .await
                {
                    Ok(LoginAdmission::Limited) => {
                        if let Some(password) =
                            data_opt.as_mut().filter(|_| sasl_mech.name() == "PLAIN")
                        {
                            password.zeroize();
                        }
                        self.sasl_state = None;
                        return Ok(self.sasl_rate_limit_failure(
                            self.sasl_exchange_profile(),
                            sasl_mech.name(),
                            Some(&username),
                        ));
                    }
                    Ok(LoginAdmission::Admitted) => {}
                    Err(error) => {
                        if let Some(password) = data_opt.as_mut() {
                            password.zeroize();
                        }
                        return Ok(self.authentication_backend_failure(
                            self.sasl_exchange_profile(),
                            sasl_mech.name(),
                            &username,
                            "load login abuse state",
                            &error,
                        ));
                    }
                }
                // C8-05: on either SASL profile, a credential exchange for an
                // identity other than the one the stream asserted never
                // reaches the authoritative credential command, which may
                // record a login or upgrade the stored verifier.
                let stream_identity_mismatch = self
                    .negotiation
                    .stream_from()
                    .is_some_and(|stream_from| stream_from != username);
                if stream_identity_mismatch {
                    if let Some(secret) = data_opt.as_mut() {
                        secret.zeroize();
                    }
                    return self
                        .refuse_sasl_attempt(
                            sasl_mech.name(),
                            &username,
                            AttemptDisposition::IdentityMismatch,
                        )
                        .await;
                }
                let user_result = if sasl_mech.name() == "PLAIN" {
                    let password = data_opt.take();
                    if let Some(password) = password.as_deref() {
                        self.host
                            .authentication_service()
                            .authenticate_plain(&username, password)
                            .await
                    } else {
                        northstar_auth_application::authentication::AuthenticationResult::UnknownCredentials
                    }
                } else if sasl_mech.name().starts_with("SCRAM-") {
                    let fence = self.sasl_scram_fence.take().flatten();
                    self.host
                        .authentication_service()
                        .complete_scram(&username, fence)
                        .await
                } else {
                    self.host
                        .authentication_service()
                        .authenticate_external(&username)
                        .await
                };
                let disposition = AttemptDisposition::of_password(&user_result);
                let user = match user_result {
                    northstar_auth_application::authentication::AuthenticationResult::Authenticated(user) => {
                        Some(user)
                    }
                    northstar_auth_application::authentication::AuthenticationResult::UnknownCredentials => {
                        None
                    }
                    northstar_auth_application::authentication::AuthenticationResult::Disabled => {
                        tracing::debug!(%username, mechanism = sasl_mech.name(), "authentication rejected for a disabled account");
                        None
                    }
                    northstar_auth_application::authentication::AuthenticationResult::StaleGeneration
                    | northstar_auth_application::authentication::AuthenticationResult::ExpiredCredentials
                    | northstar_auth_application::authentication::AuthenticationResult::ReplayedCredentials => {
                        tracing::debug!(%username, mechanism = sasl_mech.name(), "authentication rejected by a stale credential fence");
                        None
                    }
                    northstar_auth_application::authentication::AuthenticationResult::IntegrityFailure => {
                        self.host.c2s_authentication_telemetry().integrity_failed();
                        tracing::error!(
                            "credential integrity failure while completing authentication"
                        );
                        let profile = self.sasl_exchange_profile();
                        return Ok(self.terminate_sasl_attempt(
                            profile,
                            "temporary-auth-failure",
                            None,
                        ));
                    }
                    northstar_auth_application::authentication::AuthenticationResult::BackendFailure(
                        error,
                    ) => {
                        return Ok(self.authentication_backend_failure(
                        self.sasl_exchange_profile(),
                            sasl_mech.name(),
                            &username,
                            "complete authentication",
                            &error,
                        ));
                    }
                };

                // A password is checked in one step, so several guesses can be
                // admitted before the first of them is charged. The right one
                // among them must not get through once the budget is spent.
                // SCRAM passed the admission above after its proof.
                if user.is_some() && sasl_mech.name() == "PLAIN" {
                    match self
                        .admit_sasl_login(&username, LoginCredential::Password)
                        .await
                    {
                        Ok(LoginAdmission::Limited) => {
                            return Ok(self.sasl_rate_limit_failure(
                                self.sasl_exchange_profile(),
                                sasl_mech.name(),
                                Some(&username),
                            ));
                        }
                        Ok(LoginAdmission::Admitted) => {}
                        Err(error) => {
                            return Ok(self.authentication_backend_failure(
                                self.sasl_exchange_profile(),
                                sasl_mech.name(),
                                &username,
                                "recheck login abuse state",
                                &error,
                            ));
                        }
                    }
                }

                match user {
                    Some(user) => {
                        self.sasl_scram_fence = None;
                        self.remember_login_source(&username).await;
                        tracing::info!(username = %user.username, "XMPP authentication succeeded");
                        if self.sasl2_state.is_some() {
                            let additional_data = if sasl_mech.name().starts_with("SCRAM-") {
                                data_opt.map(|value| Zeroizing::new(value.as_bytes().to_vec()))
                            } else {
                                None
                            };
                            return self
                                .complete_sasl2(user, additional_data, authenticated_with_external)
                                .await;
                        }
                        if authenticated_with_external {
                            self.register_external_certificate_session()?;
                            if self.disconnect.is_cancelled() {
                                self.sasl_state = None;
                                return Ok(Action::Close);
                            }
                        }
                        self.authenticated = Some(user);
                        self.authenticated_at = Some(crate::transport_clock::Instant::now());
                        // RFC 6120 legacy SASL success resets the stream. Bind
                        // and all other post-authentication traffic must wait
                        // for a fresh client stream opening. SASL2 is handled
                        // above and deliberately keeps the stream open.
                        self.negotiation.require_new_stream();
                        let mut success =
                            XmlElement::namespaced("success", "urn:ietf:params:xml:ns:xmpp-sasl");
                        if sasl_mech.name().starts_with("SCRAM-") {
                            if let Some(server_final) = data_opt {
                                use base64::Engine;
                                success = success.text(
                                    base64::engine::general_purpose::STANDARD
                                        .encode(server_final.as_bytes()),
                                );
                            }
                        }
                        let success_xml = success.finish();
                        Ok(Action::Send(success_xml))
                    }
                    None => {
                        self.refuse_sasl_attempt(sasl_mech.name(), &username, disposition)
                            .await
                    }
                }
            }
            northstar_auth_core::SaslStep::Challenge(challenge_data) => {
                use base64::Engine;
                let b64 = base64::engine::general_purpose::STANDARD.encode(challenge_data);
                self.sasl_state = Some(sasl_mech);
                let namespace = if self.sasl2_state.is_some() {
                    crate::wire::sasl2::SASL2_NS
                } else {
                    "urn:ietf:params:xml:ns:xmpp-sasl"
                };
                Ok(Action::Send(
                    XmlElement::new("challenge")
                        .attr("xmlns", namespace)
                        .text(b64)
                        .finish(),
                ))
            }
            northstar_auth_core::SaslStep::Failure(err) => {
                tracing::debug!(diagnostic = %err, "SASL exchange failed");
                let condition = err.condition();
                let attempted_username = sasl_mech.attempted_username().map(str::to_owned);
                match self
                    .record_sasl_failure(attempted_username.as_deref(), LoginCredential::Password)
                    .await
                {
                    Ok(LoginAdmission::Admitted) => {}
                    Ok(LoginAdmission::Limited) => {
                        return Ok(self.sasl_rate_limit_failure(
                            self.sasl_exchange_profile(),
                            sasl_mech.name(),
                            attempted_username.as_deref(),
                        ));
                    }
                    Err(error) => {
                        return Ok(self.authentication_backend_failure(
                            self.sasl_exchange_profile(),
                            sasl_mech.name(),
                            attempted_username.as_deref().unwrap_or("[unparsed]"),
                            "record malformed login",
                            &error,
                        ));
                    }
                }
                self.log_refused_login(sasl_mech.name(), attempted_username.as_deref(), condition);
                self.sasl_state = None;
                self.sasl_scram_fence = None;
                self.legacy_sasl_awaiting_initial_response = false;
                self.host
                    .c2s_authentication_telemetry()
                    .authentication_failed();
                if self.sasl2_state.take().is_some() {
                    Ok(Action::Send(crate::wire::sasl2::failure_xml(
                        condition, None,
                    )))
                } else {
                    Ok(Action::Send(failure(
                        "urn:ietf:params:xml:ns:xmpp-sasl",
                        condition,
                    )))
                }
            }
            northstar_auth_core::SaslStep::NeedsCredentials(_) => {
                unreachable!("NeedsCredentials should be handled above")
            }
        }
    }
}

impl<H: SessionHost> ProtocolSession<H> {
    fn login_actors(&self, username: Option<&str>) -> LoginActors {
        northstar_auth_application::abuse_identity::login_actors(
            self.peer_ip,
            username.unwrap_or_default(),
        )
    }

    /// Admit one credential attempt for `username`. Admission advances the
    /// persistent abuse state, so each attempt calls it exactly once, and a
    /// PLAIN attempt once more after its password proved right.
    pub(super) async fn admit_sasl_login(
        &self,
        username: &str,
        credential: LoginCredential,
    ) -> Result<LoginAdmission> {
        let actors = self.login_actors(Some(username));
        self.host
            .sasl_login_abuse_service()
            .admit(&actors, credential)
            .await
    }

    /// Charge one failed attempt. `Limited` means the budget was spent before
    /// this failure arrived; the answer then says so instead of telling the
    /// client that its credential was wrong.
    pub(super) async fn record_sasl_failure(
        &self,
        username: Option<&str>,
        credential: LoginCredential,
    ) -> Result<LoginAdmission> {
        let actors = self.login_actors(username);
        self.host
            .sasl_login_abuse_service()
            .record_failure(&actors, credential)
            .await
    }

    /// Remember the address of a login that succeeded. The login stands
    /// whether or not this works.
    pub(super) async fn remember_login_source(&self, username: &str) {
        let actors = self.login_actors(Some(username));
        if let Err(error) = self
            .host
            .sasl_login_abuse_service()
            .remember_source(&actors)
            .await
        {
            tracing::warn!(?error, "could not remember the address of a login");
        }
    }

    pub(super) fn log_refused_login(&self, mechanism: &str, username: Option<&str>, reason: &str) {
        RefusedLogin {
            address: self.peer_ip,
            username,
            mechanism,
            reason,
        }
        .log();
    }

    /// Refuse a completed SASL exchange that did not authenticate. The
    /// attempt is charged to the abuse budget only when its disposition says
    /// so, whichever path refused it (C8-18).
    async fn refuse_sasl_attempt(
        &mut self,
        mechanism: &str,
        username: &str,
        disposition: AttemptDisposition,
    ) -> Result<Action> {
        self.sasl_scram_fence = None;
        if disposition == AttemptDisposition::IdentityMismatch {
            tracing::debug!(%username, mechanism, "SASL identity does not match the stream's from address");
        }
        if disposition.charges_login_failure() {
            match self
                .record_sasl_failure(Some(username), LoginCredential::Password)
                .await
            {
                Ok(LoginAdmission::Admitted) => {}
                Ok(LoginAdmission::Limited) => {
                    return Ok(self.sasl_rate_limit_failure(
                        self.sasl_exchange_profile(),
                        mechanism,
                        Some(username),
                    ));
                }
                Err(error) => {
                    return Ok(self.authentication_backend_failure(
                        self.sasl_exchange_profile(),
                        mechanism,
                        username,
                        "record failed login",
                        &error,
                    ));
                }
            }
        }
        self.log_refused_login(mechanism, Some(username), "not-authorized");
        self.host
            .c2s_authentication_telemetry()
            .authentication_failed();
        self.sasl_state = None;
        self.legacy_sasl_awaiting_initial_response = false;
        if self.sasl2_state.take().is_some() {
            Ok(Action::Send(crate::wire::sasl2::failure_xml(
                "not-authorized",
                None,
            )))
        } else {
            Ok(Action::Send(failure(
                "urn:ietf:params:xml:ns:xmpp-sasl",
                "not-authorized",
            )))
        }
    }

    /// The profile of the exchange in progress. A SASL1 or non-FAST SASL2
    /// exchange reaches the shared step machine with its profile recorded:
    /// SASL2 holds its context for the whole exchange.
    pub(super) fn sasl_exchange_profile(&self) -> SaslProfile {
        if self.sasl2_state.is_some() {
            SaslProfile::Sasl2
        } else {
            SaslProfile::Legacy
        }
    }

    /// End an authentication attempt with a failure in its profile's
    /// namespace. Every piece of exchange state is cleared, so the client may
    /// start a fresh attempt of either profile.
    pub(super) fn terminate_sasl_attempt(
        &mut self,
        profile: SaslProfile,
        condition: &str,
        text: Option<&str>,
    ) -> Action {
        self.sasl_state = None;
        self.sasl_scram_fence = None;
        self.legacy_sasl_awaiting_initial_response = false;
        self.sasl2_state = None;
        match profile {
            SaslProfile::Sasl2 => Action::Send(crate::wire::sasl2::failure_xml(condition, text)),
            SaslProfile::Legacy => {
                Action::Send(failure("urn:ietf:params:xml:ns:xmpp-sasl", condition))
            }
        }
    }

    pub(super) fn sasl_rate_limit_failure(
        &mut self,
        profile: SaslProfile,
        mechanism: &str,
        username: Option<&str>,
    ) -> Action {
        self.host.c2s_authentication_telemetry().rate_limited();
        self.log_refused_login(mechanism, username, "rate-limited");
        // RFC 6120 failures carry no text here; SASL2 explains the cooldown.
        let text = match profile {
            SaslProfile::Sasl2 => Some("login rate limit active; retry after cooldown"),
            SaslProfile::Legacy => None,
        };
        self.terminate_sasl_attempt(profile, "temporary-auth-failure", text)
    }

    pub(super) fn authentication_backend_failure(
        &mut self,
        profile: SaslProfile,
        mechanism: &str,
        username: &str,
        operation: &str,
        error: &anyhow::Error,
    ) -> Action {
        self.host.c2s_authentication_telemetry().backend_failed();
        tracing::error!(
            %mechanism,
            %username,
            %operation,
            integrity_failure = northstar_auth_core::is_password_verifier_integrity_error(error),
            ?error,
            "XMPP authentication backend failed"
        );
        self.terminate_sasl_attempt(profile, "temporary-auth-failure", None)
    }
}
