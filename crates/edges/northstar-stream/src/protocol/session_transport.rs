//! Define transport-facing actions, connection handling, stream rendering, observations and deadlines.

use super::*;
use crate::protocol::SessionHost;

/// How long a person may take over a registration form.
const REGISTRATION_FORM_TIME: std::time::Duration = std::time::Duration::from_secs(300);

pub(super) fn stream_features_element() -> XmlElement {
    XmlElement::new("stream:features").attr("xmlns:stream", "http://etherx.jabber.org/streams")
}

pub(super) fn push_generated_feature(parent: &mut XmlElement, feature: &str, label: &'static str) {
    if feature.is_empty() {
        return;
    }
    if let Err(error) = parent.push_validated_fragment(feature) {
        // Every current producer uses XmlElement itself. Keep this validation
        // boundary because feature providers live in separate protocol
        // modules and may later carry data restored from durable storage.
        tracing::error!(
            ?error,
            feature = label,
            "refused malformed generated stream feature"
        );
    }
}

pub(crate) fn client_stream_limits_feature(
    limits: Option<StreamLimits>,
    authenticated: bool,
) -> String {
    let Some(limits) = limits else {
        return String::new();
    };
    let max_bytes = limits
        .max_bytes
        .min(crate::max_xmpp_frame_bytes(authenticated));
    XmlElement::namespaced("limits", "urn:xmpp:stream-limits:0")
        .child(XmlElement::new("max-bytes").text(max_bytes.to_string()))
        .child(
            XmlElement::new("idle-seconds")
                .text(limits.idle_timeout(authenticated).as_secs().to_string()),
        )
        .finish()
}

impl<H: SessionHost> ProtocolSession<H> {
    pub fn enter_frame_stage(&self, stage: crate::frame_execution::Stage) {
        self.frame_executions.enter(stage);
    }

    pub fn message_operation(
        &self,
    ) -> Option<northstar_message_application::message_admission::witness::DirectOperationHandle>
    {
        self.frame_executions.direct_operation()
    }

    pub(crate) fn local_domain(&self) -> &str {
        self.host.local_domain()
    }

    pub(crate) fn record_bosh_session_closed(&self) {
        self.host.record_bosh_session_closed();
    }

    pub(crate) fn record_backpressure_disconnect(&self) {
        self.host.record_c2s_backpressure_disconnect();
    }

    pub(crate) fn activate_tls(&mut self, evidence: TlsSessionEvidence) {
        self.channel_bindings = evidence.channel_bindings;
        self.client_certificate_identities = evidence.client_certificate_identities;
        self.client_certificate_chain = evidence.client_certificate_chain;
        self.tls_generation = evidence.generation;
        self.secure_transport = true;
    }

    /// Transport adapters may inspect stream state, but only protocol handling
    /// may change the negotiation lifecycle.
    pub(crate) fn is_stream_open(&self) -> bool {
        self.negotiation.is_open()
    }

    /// Transport deadlines and response fences need only this fact, not the
    /// authenticated account or a mutable authentication capability.
    pub(crate) fn is_authenticated(&self) -> bool {
        self.authenticated.is_some()
    }

    pub(crate) fn termination_signals(&self) -> SessionTerminationSignals {
        SessionTerminationSignals::new(
            self.disconnect.clone(),
            self.outbound.backpressure_disconnect(),
        )
        .with_cause(self.termination.clone())
    }

    /// The authentication clock belongs to the session. Transports keep
    /// their own polling cadence and decide how to close an expired stream.
    pub(crate) fn unauthenticated_timed_out(&self, now: crate::transport_clock::Instant) -> bool {
        unauthenticated_timed_out_for(
            self.is_authenticated(),
            self.connected_at,
            self.host.unauthenticated_timeout(),
            self.registration_deadline,
            now,
        )
    }

    /// Until when the transport keeps a silent stream open for the person who
    /// fills in its registration form.
    pub(crate) fn registration_deadline(&self) -> Option<crate::transport_clock::Instant> {
        self.registration_deadline
            .filter(|_| !self.is_authenticated())
    }

    /// The other limits before authentication are made for programs. Somebody
    /// who has to think of a name and a password needs more than seconds.
    pub(crate) fn allow_time_for_registration(&mut self) {
        self.registration_deadline
            .get_or_insert_with(|| crate::transport_clock::Instant::now() + REGISTRATION_FORM_TIME);
    }

    pub(crate) fn uses_websocket_framing(&self) -> bool {
        self.transport == ClientTransport::WebSocket
    }
}

impl<H: SessionHost> ProtocolSession<H> {
    pub fn new(
        state: Arc<H>,
        outbound: crate::outbound::OutboundSender,
        secure_transport: bool,
        transport: ClientTransport,
        stream_limits: Option<StreamLimits>,
        peer_ip: IpAddr,
    ) -> Self {
        let sm_runtime_policy = SmRuntimePolicy::from_state(&*state);
        let connection_id = state.session_entropy().connection_id();
        Self {
            host: state,
            sm_runtime_policy,
            outbound,
            secure_transport,
            transport,
            frame_executions: crate::frame_execution::SessionExecutions::default(),
            checkpoint_reply: None,
            stream_limits,
            peer_ip,
            connected_at: crate::transport_clock::Instant::now(),
            registration_deadline: None,
            last_activity: Arc::new(std::sync::RwLock::new(std::time::Instant::now())),
            negotiation: northstar_session_core::StreamNegotiation::default(),
            authenticated: None,
            authenticated_at: None,
            full_jid: None,
            registered_key: None,
            available: None,
            presence: PresenceSubstate::default(),
            carbons: Arc::new(AtomicBool::new(false)),
            priority: Arc::new(AtomicI16::new(0)),
            show: Arc::new(AtomicU8::new(0)),
            blocklist_requested: Arc::new(AtomicBool::new(false)),
            roster_requested: Arc::new(AtomicBool::new(false)),
            roster_sync: Arc::new(northstar_roster_core::RosterSyncGate::default()),
            mix_roster_annotations: Arc::new(AtomicBool::new(false)),
            privacy_active: Arc::new(std::sync::RwLock::new(None)),
            privacy_requested: Arc::new(AtomicBool::new(false)),
            directed_presence: Arc::new(DashSet::new()),
            stream_credential: stream_credential::StreamCredentialSlot::default(),
            last_presence: Arc::new(std::sync::RwLock::new(None)),
            joined_rooms: Arc::new(dashmap::DashMap::new()),
            csi: csi::CsiSubstate::default(),
            bind2_mam_catchup: false,
            sm: SmSubstate::default(),
            sasl_state: None,
            sasl_scram_fence: None,
            legacy_sasl_awaiting_initial_response: false,
            sasl2_state: None,
            ibr_flow: None,
            ibr_pow_enabled: false,
            user_agent_id: None,
            user_agent_epoch: None,
            pending_credential_commit: None,
            channel_bindings: None,
            client_certificate_identities: Vec::new(),
            client_certificate_chain: Vec::new(),
            tls_generation: 0,
            _certificate_session: None,
            disconnect: tokio_util::sync::CancellationToken::new(),
            termination: crate::transport::TerminationCause::default(),
            connection_id,
            live_session_ownership: LiveSessionOwnership::default(),
            route_lifecycle: Arc::new(AtomicU8::new(0)),
            local_quiesced: false,
            post_actions: PostActionHandle::default(),
        }
    }
}

impl<H: SessionHost> ProtocolSession<H> {
    pub(crate) fn resource_bind_deadline(&self) -> Option<crate::transport_clock::Instant> {
        resource_bind_deadline_for(
            self.authenticated.is_some(),
            self.full_jid.is_some(),
            self.authenticated_at,
            self.host.c2s_resource_bind_timeout_seconds(),
        )
    }
}

impl<H: SessionHost> ProtocolSession<H> {
    pub(crate) fn open_stream(&self) -> String {
        let to = self
            .negotiation
            .stream_from()
            .map(|username| format!("{}@{}", username, self.host.local_domain()));
        if self.uses_websocket_framing() {
            let _ = self.outbound.try_send(self.features());
            XmlElement::namespaced("open", "urn:ietf:params:xml:ns:xmpp-framing")
                .attr("from", self.host.local_domain())
                .optional_attr("to", to.as_deref())
                .attr("id", stream_id())
                .attr("version", "1.0")
                .attr("xml:lang", "en")
                .finish()
        } else {
            let mut opening = XmlElement::new("stream:stream")
                .attr("from", self.host.local_domain())
                .optional_attr("to", to.as_deref())
                .attr("id", stream_id())
                .attr("version", "1.0")
                .attr("xml:lang", "en")
                .attr("xmlns", "jabber:client")
                .attr("xmlns:stream", "http://etherx.jabber.org/streams")
                .open();
            opening.push_str(&self.features());
            opening
        }
    }

    pub(crate) fn features(&self) -> String {
        let limits = client_stream_limits_feature(self.stream_limits, self.authenticated.is_some());
        if self.authenticated.is_some() {
            let mut features = stream_features_element();
            if self.full_jid.is_none() {
                features.push_child(XmlElement::namespaced(
                    "bind",
                    "urn:ietf:params:xml:ns:xmpp-bind",
                ));
                features.push_child(
                    XmlElement::namespaced("session", "urn:ietf:params:xml:ns:xmpp-session")
                        .child(XmlElement::new("optional")),
                );
            }
            features.push_child(XmlElement::namespaced("ver", "urn:xmpp:features:rosterver"));
            if !self.sm.enabled && self.host.xmpp_extension_enabled(northstar_xep_0198::XEP_ID) {
                features.push_child(XmlElement::namespaced("sm", northstar_xep_0198::NAMESPACE));
            }
            if self.host.xmpp_extension_enabled(northstar_xep_0352::XEP_ID) {
                features.push_child(XmlElement::namespaced("csi", northstar_xep_0352::NAMESPACE));
            }
            push_generated_feature(&mut features, &limits, "stream limits");
            return features.finish();
        }
        if !self.secure_transport {
            return stream_features_element()
                .child(
                    XmlElement::namespaced("starttls", "urn:ietf:params:xml:ns:xmpp-tls")
                        .child(XmlElement::new("required")),
                )
                .finish();
        }
        let mut register = String::new();
        if !self.host.registration_is_closed() {
            // XEP-0077 explicitly supports required extension fields through
            // XEP-0004 data forms, including an invitation token. Legacy
            // element-only submissions remain accepted only when they satisfy
            // the configured registration policy.
            register.push_str(
                &XmlElement::namespaced("register", "http://jabber.org/features/iq-register")
                    .finish(),
            );
            register.push_str(&crate::wire::ibr::ibr_stream_feature());
        }
        let mut features = stream_features_element();
        if let Some(bindings) = self.channel_bindings.as_ref() {
            push_generated_feature(&mut features, &bindings.feature_xml(), "channel bindings");
        }
        let mut mechanisms =
            XmlElement::namespaced("mechanisms", "urn:ietf:params:xml:ns:xmpp-sasl");
        if !self.client_certificate_identities.is_empty() {
            mechanisms.push_child(XmlElement::new("mechanism").text("EXTERNAL"));
        }
        if self.channel_bindings.is_some() {
            mechanisms.push_child(XmlElement::new("mechanism").text("SCRAM-SHA-256-PLUS"));
        }
        mechanisms.push_child(XmlElement::new("mechanism").text("SCRAM-SHA-256"));
        if self.host.c2s_scram_sha1_enabled() {
            if self.channel_bindings.is_some() {
                mechanisms.push_child(XmlElement::new("mechanism").text("SCRAM-SHA-1-PLUS"));
            }
            mechanisms.push_child(XmlElement::new("mechanism").text("SCRAM-SHA-1"));
        }
        mechanisms.push_child(XmlElement::new("mechanism").text("PLAIN"));
        features.push_child(mechanisms);
        let sasl2 = sasl2::authentication_feature_xml(self);
        push_generated_feature(&mut features, &sasl2, "SASL2 authentication");
        push_generated_feature(&mut features, &register, "in-band registration");
        push_generated_feature(&mut features, &limits, "stream limits");
        features.finish()
    }
}

pub(crate) fn unauthenticated_timed_out_for(
    authenticated: bool,
    connected_at: crate::transport_clock::Instant,
    timeout: std::time::Duration,
    registration_deadline: Option<crate::transport_clock::Instant>,
    now: crate::transport_clock::Instant,
) -> bool {
    !authenticated
        && now.saturating_duration_since(connected_at) >= timeout
        && registration_deadline.is_none_or(|deadline| now >= deadline)
}

pub(crate) fn resource_bind_deadline_for(
    authenticated: bool,
    bound: bool,
    authenticated_at: Option<crate::transport_clock::Instant>,
    timeout_seconds: u64,
) -> Option<crate::transport_clock::Instant> {
    if authenticated && !bound {
        authenticated_at.map(|instant| instant + std::time::Duration::from_secs(timeout_seconds))
    } else {
        None
    }
}
