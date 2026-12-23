//! Render authentication features and handle FAST proofs, rotation planning, and mechanism availability.

use super::*;
use crate::protocol::legacy_auth::SaslProfile;
use crate::protocol::SessionHost;
use northstar_abuse_application::login::{LoginAdmission, LoginCredential};
use northstar_auth_application::attempt_disposition::AttemptDisposition;

pub(crate) fn authentication_feature_xml<H: SessionHost>(session: &ProtocolSession<H>) -> String {
    let fast_policy = session.host.sasl2_fast_token_policy();
    let mut mechanism_names = Vec::with_capacity(6);
    if !session.client_certificate_identities.is_empty() {
        mechanism_names.push("EXTERNAL");
    }
    if session.channel_bindings.is_some() {
        mechanism_names.push("SCRAM-SHA-256-PLUS");
    }
    mechanism_names.push("SCRAM-SHA-256");
    if session.host.c2s_scram_sha1_enabled() {
        if session.channel_bindings.is_some() {
            mechanism_names.push("SCRAM-SHA-1-PLUS");
        }
        mechanism_names.push("SCRAM-SHA-1");
    }
    mechanism_names.push("PLAIN");

    // Listed in the server's preference order, as SASL mechanisms are: only
    // the exporter binds a proof to its own connection, so a client that can
    // use it should (C8-14). Endpoint and unbound tokens stay available for
    // compatibility.
    let mut fast_mechanism_names = Vec::with_capacity(3);
    if fast_policy.enabled {
        if let Some(bindings) = session.channel_bindings.as_ref() {
            if bindings.get("tls-exporter").is_some() {
                fast_mechanism_names.push("HT-SHA-256-EXPR");
            }
            if bindings.get("tls-server-end-point").is_some() {
                fast_mechanism_names.push("HT-SHA-256-ENDP");
            }
        }
        fast_mechanism_names.push("HT-SHA-256-NONE");
    }

    let mut authentication = XmlElement::namespaced("authentication", SASL2_NS);
    for mechanism in mechanism_names {
        authentication.push_child(XmlElement::new("mechanism").text(mechanism));
    }
    let mut bind_inline = XmlElement::new("inline")
        .child(XmlElement::new("feature").attr("var", "urn:xmpp:carbons:2"));
    if session
        .host
        .xmpp_extension_enabled(northstar_xep_0352::XEP_ID)
    {
        bind_inline
            .push_child(XmlElement::new("feature").attr("var", northstar_xep_0352::NAMESPACE));
    }
    if session
        .host
        .xmpp_extension_enabled(northstar_xep_0198::XEP_ID)
    {
        bind_inline
            .push_child(XmlElement::new("feature").attr("var", northstar_xep_0198::NAMESPACE));
    }
    let mut inline = XmlElement::new("inline");
    if session
        .host
        .xmpp_extension_enabled(northstar_xep_0198::XEP_ID)
    {
        inline.push_child(XmlElement::namespaced("sm", northstar_xep_0198::NAMESPACE));
    }
    inline.push_child(XmlElement::namespaced("bind", BIND2_NS).child(bind_inline));
    if fast_policy.enabled {
        let mut fast = XmlElement::namespaced("fast", FAST_NS);
        for mechanism in fast_mechanism_names {
            fast.push_child(XmlElement::new("mechanism").text(mechanism));
        }
        inline.push_child(fast);
    }
    authentication.child(inline).finish()
}

impl<H: SessionHost> ProtocolSession<H> {
    pub(super) async fn authenticate_fast(
        &mut self,
        mut request: Sasl2Request,
        mechanism: auth::FastMechanism,
    ) -> Result<Action> {
        use base64::Engine;
        let Some(fast) = request.fast.clone() else {
            return Ok(Action::Send(failure_xml("malformed-request", None)));
        };
        // Northstar requires the XEP-0484 count on every FAST authentication,
        // so a client resending its own proof is refused. The count is not
        // part of the proof, though: without tls-exporter binding, a proof
        // captured off the wire still verifies with a higher count.
        if fast.count.is_none() {
            return Ok(Action::Send(failure_xml("malformed-request", None)));
        }
        let Some(user_agent_id) = request.user_agent_id else {
            return Ok(Action::Send(failure_xml("malformed-request", None)));
        };
        let Some(stream_username) = self.negotiation.stream_from() else {
            return Ok(Action::Send(failure_xml("not-authorized", None)));
        };
        let Some(initial_response) = request.initial_response.as_deref() else {
            return Ok(Action::Send(failure_xml("malformed-request", None)));
        };
        let decoded = match base64::engine::general_purpose::STANDARD.decode(initial_response) {
            Ok(decoded) => Zeroizing::new(decoded),
            Err(_) => return Ok(Action::Send(failure_xml("incorrect-encoding", None))),
        };
        let Some(separator) = decoded.iter().position(|byte| *byte == 0) else {
            return Ok(Action::Send(failure_xml("malformed-request", None)));
        };
        if decoded[separator + 1..].len() != 32 {
            return Ok(Action::Send(failure_xml("malformed-request", None)));
        }
        let Some(authcid) = std::str::from_utf8(&decoded[..separator])
            .ok()
            .and_then(|value| auth::normalize_username(value).ok())
        else {
            return Ok(Action::Send(failure_xml("not-authorized", None)));
        };
        let stream_identity_mismatch = authcid != stream_username;
        match self
            .admit_sasl_login(&authcid, LoginCredential::Token)
            .await
        {
            Ok(LoginAdmission::Limited) => {
                return Ok(self.sasl_rate_limit_failure(
                    SaslProfile::Sasl2,
                    &request.mechanism,
                    Some(&authcid),
                ))
            }
            Ok(LoginAdmission::Admitted) => {}
            Err(error) => {
                return Ok(self.authentication_backend_failure(
                    SaslProfile::Sasl2,
                    &request.mechanism,
                    &authcid,
                    "load FAST login abuse state",
                    &error,
                ));
            }
        }
        if stream_identity_mismatch {
            // C8-05/C8-18: a FAST proof for an identity other than the one
            // the stream asserted is a charged refusal, exactly like the
            // password mechanisms; the token is never consulted.
            return Ok(self
                .refuse_fast_attempt(
                    &request.mechanism,
                    &authcid,
                    AttemptDisposition::IdentityMismatch,
                )
                .await);
        }
        let channel_binding: &[u8] = match mechanism {
            auth::FastMechanism::HtSha256None => &[],
            bound => match self
                .channel_bindings
                .as_ref()
                .and_then(|bindings| bindings.for_fast_mechanism(bound))
            {
                Some(binding) => binding,
                None => return Ok(Action::Send(failure_xml("invalid-mechanism", None))),
            },
        };
        let verified = self
            .host
            .authentication_service()
            .authenticate_fast(
                northstar_auth_application::authentication::FastProofRequest {
                    username: &authcid,
                    device_id: user_agent_id,
                    mechanism,
                    counter: fast.count,
                    initiator_proof: &decoded[separator + 1..],
                    channel_binding,
                    invalidate: fast.invalidate,
                    rotate_within_days: self.host.sasl2_fast_token_policy().rotation_days,
                },
            )
            .await;
        let (
            user,
            responder,
            should_rotate,
            fast_token,
            authenticated_generation,
            strong_auth_at,
            chain_expires_at,
        ) = match verified {
            northstar_auth_application::authentication::AuthenticationResult::Authenticated(verified) => {
                verified.into_parts()
            }
            refused @ (northstar_auth_application::authentication::AuthenticationResult::UnknownCredentials
            | northstar_auth_application::authentication::AuthenticationResult::Disabled
            | northstar_auth_application::authentication::AuthenticationResult::ReplayedCredentials
            | northstar_auth_application::authentication::AuthenticationResult::StaleGeneration
            | northstar_auth_application::authentication::AuthenticationResult::ExpiredCredentials) => {
                return Ok(self
                    .refuse_fast_attempt(
                        &request.mechanism,
                        &authcid,
                        AttemptDisposition::of_fast(&refused),
                    )
                    .await);
            }
            northstar_auth_application::authentication::AuthenticationResult::BackendFailure(error) => {
                return Ok(self.authentication_backend_failure(
                    SaslProfile::Sasl2,
                    &request.mechanism,
                    &authcid,
                    "verify FAST token",
                    &error,
                ));
            }
            northstar_auth_application::authentication::AuthenticationResult::IntegrityFailure => {
                self.host
                    .sasl2_authentication_telemetry()
                    .integrity_failed();
                tracing::error!(
                    device_id = %user_agent_id,
                    mechanism = %request.mechanism,
                    "FAST credential derivation integrity failure"
                );
                return Ok(Action::Send(failure_xml("temporary-auth-failure", None)));
            }
        };
        self.remember_login_source(&authcid).await;
        request.initial_response = None;
        self.sasl2_state = Some(Sasl2Context {
            request,
            fast_should_rotate: should_rotate,
            awaiting_initial_response: false,
            fast_token: Some(fast_token),
            fast_invalidate: fast.invalidate,
            authenticated_generation: Some(authenticated_generation),
            inherited_fast_chain: Some((strong_auth_at, chain_expires_at)),
        });
        self.complete_sasl2(user, Some(responder), false).await
    }
}

impl<H: SessionHost> ProtocolSession<H> {
    /// Refuse a FAST proof. Only the disposition decides the abuse charge and
    /// the wire condition (C8-18): a proof that matched no live token, for an
    /// account that may or may not exist, asks the client to fall back to its
    /// password and is not charged, so every such refusal reads the same.
    async fn refuse_fast_attempt(
        &mut self,
        mechanism: &str,
        authcid: &str,
        disposition: AttemptDisposition,
    ) -> Action {
        if disposition.charges_login_failure() {
            match self
                .record_sasl_failure(Some(authcid), LoginCredential::Token)
                .await
            {
                Ok(LoginAdmission::Admitted) => {}
                Ok(LoginAdmission::Limited) => {
                    return self.sasl_rate_limit_failure(
                        SaslProfile::Sasl2,
                        mechanism,
                        Some(authcid),
                    );
                }
                Err(error) => {
                    return self.authentication_backend_failure(
                        SaslProfile::Sasl2,
                        mechanism,
                        authcid,
                        "record invalid FAST login",
                        &error,
                    );
                }
            }
        }
        let condition = match disposition {
            AttemptDisposition::CredentialsExpired => "credentials-expired",
            _ => "not-authorized",
        };
        self.log_refused_login(mechanism, Some(authcid), condition);
        Action::Send(failure_xml(condition, None))
    }
}

impl<H: SessionHost> ProtocolSession<H> {
    /// Commit FAST rotation/invalidation and any mandatory replacement token
    /// before Bind 2 publishes a routable resource. The proof counter is
    /// consumed during verification; every other credential side effect is
    /// staged here while authentication is still externally invisible.
    pub(super) fn sasl2_fast_commit_plan(
        &self,
        context: &Sasl2Context,
    ) -> northstar_auth_application::authentication::FastCommitPlan {
        let fast_policy = self.host.sasl2_fast_token_policy();
        let mechanism = if context.fast_should_rotate {
            context
                .request
                .request_token
                .or_else(|| auth::FastMechanism::parse(&context.request.mechanism))
        } else {
            context.request.request_token
        };
        let issue = mechanism
            .filter(|mechanism| self.fast_mechanism_available(*mechanism))
            .zip(context.request.user_agent_id)
            .map(|(mechanism, device_id)| {
                northstar_auth_application::authentication::FastTokenIssue {
                    device_id,
                    mechanism,
                    ttl_days: fast_policy.ttl_days,
                    strong_reauth_max_days: fast_policy.strong_reauth_max_days,
                    inherited_chain: context.inherited_fast_chain,
                }
            });
        northstar_auth_application::authentication::FastCommitPlan {
            token: context.fast_token,
            invalidate: context.fast_invalidate,
            issue,
        }
    }

    pub(super) fn fast_mechanism_available(&self, mechanism: auth::FastMechanism) -> bool {
        if !self.host.sasl2_fast_token_policy().enabled {
            return false;
        }
        match mechanism {
            auth::FastMechanism::HtSha256None => true,
            bound => self
                .channel_bindings
                .as_ref()
                .and_then(|bindings| bindings.for_fast_mechanism(bound))
                .is_some(),
        }
    }
}
