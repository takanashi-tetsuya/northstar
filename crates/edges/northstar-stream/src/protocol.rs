//! The client protocol session: stream negotiation, authentication and binding, stream management, the
//! client dispatch and the [`SessionHost`] port through which the session reaches the node it runs in.

pub mod caps;
pub mod csi;
pub mod discovery;
pub mod dispatch;
pub mod ibr;
pub mod iq_routes;
pub mod iq_visibility;
pub mod misc;
pub mod sasl2;
pub mod sm;
pub mod sm_owner;
pub mod stream_credential;

use crate::resume::ResumePayload;
use crate::session_cleanup::SessionCleanup as _;
use crate::transport::{
    Action, ClientTransport, SessionTerminationSignals, StreamLimits, TlsSessionEvidence,
};
use anyhow::{Context, Result};
use dashmap::DashSet;
use northstar_session_application::post_actions::PostActionHandle;
use northstar_session_application::sm::{SmBufferLimits, SmSessionPolicy};
use northstar_xml_builder::stream::{
    failure, is_counted_stanza, stream_error, stream_id, StreamErrorCondition,
};
use northstar_xml_builder::XmlElement;

use roxmltree::Node;
use std::{
    collections::VecDeque,
    future::Future,
    net::IpAddr,
    sync::{
        atomic::AtomicBool, atomic::AtomicI16, atomic::AtomicU64, atomic::AtomicU8,
        atomic::Ordering, Arc,
    },
};
use zeroize::{Zeroize, Zeroizing};

pub mod host;
pub(crate) mod legacy_auth;
pub(crate) mod session_sm;
pub(crate) mod session_transport;
pub(crate) mod stream_session;

pub use self::host::{
    SessionAccountHost, SessionCapsHost, SessionDispatchHost, SessionHost, SessionIdentityHost,
    SessionLifecycleHost, SessionMessageEffectsHost, SessionMixAckHost, SessionMucHost,
    SessionPresencePolicyHost, SessionPubSubEffectsHost, SessionRoutesHost, SessionSmHost,
    SessionTelemetryHost,
};
use self::session_sm::durable_delivery_managed_by_sm;
#[cfg(test)]
use self::session_transport::{
    client_stream_limits_feature, resource_bind_deadline_for, unauthenticated_timed_out_for,
};
#[cfg(test)]
use crate::wire::sasl2::{legacy_sasl_auth, legacy_sasl_payload};

const MAX_SASL_ATTEMPTS_PER_STREAM: u8 = 5;
/// Ownership evidence survives a failed or cancelled database reply.
#[derive(Default)]
struct LiveSessionOwnership {
    attempted: bool,
}

impl LiveSessionOwnership {
    async fn attempt<T>(&mut self, operation: impl std::future::Future<Output = T>) -> T {
        self.attempted = true;
        operation.await
    }

    fn may_own(&self) -> bool {
        self.attempted
    }
}

/// Transport-independent XEP-0198 state owned by one protocol session.
/// Keeping the counters, durable identity and capacity lease together makes
/// replacement and finalization update the same session substate.
#[derive(Default)]
pub struct SmSubstate {
    pub enabled: bool,
    pub db_id: Option<uuid::Uuid>,
    pub session_id_shared: Arc<std::sync::RwLock<Option<uuid::Uuid>>>,
    pub resume_allowed: bool,
    pub resume_timeout_seconds: u64,
    pub inbound_h: u32,
    pub outbound_h: u32,
    pub acked_h: u32,
    pub unacked: VecDeque<crate::outbound::SmUnackedStanza>,
    ack_request: sm::ack_request::SmAckRequest,
    /// Process-local bytes retained for a resumable XEP-0198 epoch.
    pub capacity: Option<northstar_session_application::sm_capacity::SmCapacityLease>,
    /// One replaceable observation; retained old handles keep their own facts.
    current_operation: Option<northstar_delivery_core::sm_ownership::Observation>,
}

/// Presence epochs stay with the protocol session across transport changes.
/// The shared gate and generation counters are also published to the live
/// route, so an SM replacement must inherit the exact same instances.
#[derive(Default)]
pub struct PresenceSubstate {
    /// Serializes MIX presence changes with exact-route replacement and cleanup.
    pub mix_presence_gate: Arc<tokio::sync::Mutex<()>>,
    /// Prevents an older caps job from recreating a retracted directed item.
    pub mix_presence_fallback_suppressed: Arc<DashSet<String>>,
    /// Advances on each local XEP-0115 observation, independently of availability.
    caps_observation_generation: Arc<AtomicU64>,
    /// Broadcast presence restored only after the resumed route is active.
    resumed_caps_presence: Option<String>,
    /// Cancels replay work from an older available/unavailable transition.
    pub availability_generation: Arc<AtomicU64>,
    pub available_since: crate::local_routes::session::AvailableSince,
    pub route_presence_seq: u64,
    /// Process-ordered epoch of the last committed broadcast presence.
    pub broadcast_presence_epoch: Option<u64>,
}

/// Fixed SM admission and replay limits for this connection. ServerNode owns
/// immutable configuration; durable ownership still belongs to the SM service.
pub struct SmRuntimePolicy {
    pub session: SmSessionPolicy,
    pub buffer: SmBufferLimits,
}

impl SmRuntimePolicy {
    fn from_state<H: SessionSmHost>(state: &H) -> Self {
        Self {
            session: state.sm_session_policy(),
            buffer: state.sm_buffer_limits(),
        }
    }
}

pub struct ProtocolSession<H: SessionHost> {
    host: Arc<H>,
    sm_runtime_policy: SmRuntimePolicy,
    pub outbound: crate::outbound::OutboundSender,
    /// What the transport had not read from its queue when it ended.
    unsent: Vec<crate::outbound::OutboundItem>,
    /// Authoritative transport-security decision. Native TLS and trusted
    /// HTTPS-proxied WebSocket/BOSH transports set this flag; framing type is
    /// never used as an authentication bypass.
    secure_transport: bool,
    transport: ClientTransport,
    pub frame_executions: crate::frame_execution::SessionExecutions,
    /// The reply of a counted stanza while its SM checkpoint is written. A
    /// frame that times out there leaves it for the transport (C11-05).
    checkpoint_reply: Option<Action>,
    stream_limits: Option<StreamLimits>,
    pub peer_ip: IpAddr,
    connected_at: crate::transport_clock::Instant,
    /// Until when somebody may fill in the registration form this stream was
    /// given. Fixed by the first form, so asking again does not extend it.
    registration_deadline: Option<crate::transport_clock::Instant>,
    pub(crate) last_activity: Arc<std::sync::RwLock<std::time::Instant>>,
    /// Whether this transport has a currently open XML stream. STARTTLS and
    /// legacy SASL both invalidate it and require a fresh opening tag before
    /// any further negotiation or application stanza is accepted.
    negotiation: northstar_session_core::StreamNegotiation,
    pub authenticated: Option<northstar_auth_application::authentication::AuthenticatedAccount>,
    pub(crate) authenticated_at: Option<crate::transport_clock::Instant>,
    pub full_jid: Option<String>,
    pub(crate) registered_key: Option<String>,
    pub available: Option<Arc<AtomicBool>>,
    pub presence: PresenceSubstate,
    pub(crate) carbons: Arc<AtomicBool>,
    pub priority: Arc<AtomicI16>,
    pub show: Arc<AtomicU8>,
    pub blocklist_requested: Arc<AtomicBool>,
    pub roster_requested: Arc<AtomicBool>,
    pub roster_sync: Arc<northstar_roster_core::RosterSyncGate>,
    pub mix_roster_annotations: Arc<AtomicBool>,
    /// XEP-0016 active list is scoped to this resource/session. `None` means
    /// the account default applies. Sharing it with `OnlineSession` lets
    /// inbound fanout make the same decision as this protocol actor.
    pub privacy_active: Arc<std::sync::RwLock<Option<String>>>,
    pub privacy_requested: Arc<AtomicBool>,
    pub directed_presence: Arc<DashSet<String>>,
    pub last_presence: Arc<std::sync::RwLock<Option<String>>>,
    pub joined_rooms: Arc<dashmap::DashMap<String, northstar_session_core::JoinedMucMembership>>,
    csi: csi::CsiSubstate,
    pub sm: SmSubstate,
    pub(crate) sasl_state: Option<Box<dyn northstar_auth_core::SaslMechanism>>,
    /// Exact account incarnation which supplied the verifier for the current
    /// SCRAM exchange. `Some(None)` records a dummy verifier for an unknown or
    /// disabled identity, preventing delete/recreate between challenge and
    /// final proof from authenticating a different account.
    pub(crate) sasl_scram_fence:
        Option<Option<northstar_auth_application::authentication::AuthenticationFence>>,
    pub(crate) legacy_sasl_awaiting_initial_response: bool,
    pub(crate) sasl2_state: Option<crate::wire::sasl2::Sasl2Context>,
    /// Active XEP-0389 challenge transport. A response is accepted only after
    /// this connection selected an advertised flow and received a challenge.
    pub(crate) ibr_flow: Option<crate::wire::ibr::IbrFlowTransport>,
    pub(crate) ibr_pow_enabled: bool,
    /// One unauthenticated transport may bootstrap at most one account. After
    /// a successful XEP-0077/XEP-0389 registration only SASL is expected.
    pub(crate) user_agent_id: Option<uuid::Uuid>,
    pub(crate) user_agent_epoch: Option<i64>,
    /// Proof that credential-side effects already committed. It is retained
    /// until the transport confirms the first terminal success/resumed frame;
    /// failure paths must close rather than manufacture a contradictory SASL
    /// failure or execute the commit a second time.
    pub(crate) pending_credential_commit: Option<crate::auth_publication::KnownCredentialOwner>,
    channel_bindings: Option<northstar_auth_core::ChannelBindings>,
    /// Bare JIDs authenticated by the optional C2S client-certificate PKIX
    /// verifier and id-on-xmppAddr SAN parser for this exact TLS connection.
    client_certificate_identities: Vec<String>,
    /// Exact DER chain and TLS snapshot which authenticated this transport.
    /// They remain inert until SASL EXTERNAL succeeds; password/SCRAM/FAST
    /// sessions are never registered for CRL-triggered draining merely
    /// because the client happened to present a certificate.
    client_certificate_chain: Vec<tokio_rustls::rustls::pki_types::CertificateDer<'static>>,
    tls_generation: u64,
    _certificate_session: Option<northstar_security::tls::CertificateSessionGuard>,
    pub disconnect: tokio_util::sync::CancellationToken,
    /// Why `disconnect` was cancelled, recorded by whoever revoked the session.
    pub termination: crate::transport::TerminationCause,
    /// Stable owner of the durable stream row.  A resumed transport gets a
    /// fresh value so a late checkpoint from the old connection cannot win.
    pub connection_id: uuid::Uuid,
    /// The stream credential the authentication pool issued for the current
    /// binding (migration 0240), with the session key and generation it was
    /// issued for.
    pub(crate) stream_credential: stream_credential::StreamCredentialSlot,
    /// Monotonic evidence that this connection attempted durable capacity
    /// ownership. Set before the first database await: an error or cancelled
    /// response does not prove that its exact lease was never committed.
    live_session_ownership: LiveSessionOwnership,
    /// 0 active, 1 owned by explicit/fallback cleanup, 2 atomically superseded
    /// by the exact XEP-0198 claimant.
    pub(crate) route_lifecycle: Arc<AtomicU8>,
    /// Set only after exact process-local route/MUC ownership has been
    /// synchronously quiesced. A cancelled finalizer which claimed lifecycle
    /// state 1 but never reached that point must still trigger Drop fallback.
    local_quiesced: bool,
    /// Work that writes to `outbound` must not run while `handle()` still owns
    /// the only receiver task. Transports start these futures only after the
    /// action/control frame has been accepted.
    // Deferred futures are `Send` but intentionally not `Sync`. Keep the
    // queue behind a real synchronization boundary so read-only async session
    // methods do not inherit a false `ProtocolSession: !Sync` requirement.
    // Every mutation still uses `&mut ProtocolSession` and `get_mut()`, so no
    // mutex guard is ever held across an await.
    post_actions: PostActionHandle,
}

struct SessionAuthPublication<'a, H: SessionHost> {
    session: &'a mut ProtocolSession<H>,
}
impl<H: SessionHost> crate::auth_publication::PublicationPort for SessionAuthPublication<'_, H> {
    fn connection(&self) -> uuid::Uuid {
        self.session.connection_id
    }
    async fn publish(
        &mut self,
        invocation: &northstar_auth_application::authentication::publication::Invocation<'_>,
    ) -> northstar_auth_application::authentication::AuthenticationResult<Option<i64>> {
        self.session
            .host
            .authentication_service()
            .publish_credential_commit_observed(invocation)
            .await
    }
    fn epoch_and_mapping(
        &mut self,
        route: &crate::auth_publication::BoundRoute,
        epoch: Option<i64>,
    ) -> bool {
        if self.session.registered_key.as_deref() != Some(route.key.as_str())
            || self.session.authenticated.as_ref().is_none_or(|user| {
                user.id != route.user || user.auth_generation != route.generation
            })
            || !Arc::ptr_eq(&self.session.route_lifecycle, &route.lifecycle)
        {
            return false;
        }
        if let (Some(epoch), Some(device), Some(user)) = (
            epoch,
            self.session.user_agent_id,
            self.session.authenticated.as_ref(),
        ) {
            use crate::auth_publication::supersession::{superseded_locally, LocalDeviceRoute};
            let account = format!("{}@{}", user.username, self.session.host.local_domain());
            let entries = self.session.host.session_entries_for(&account);
            let routes = entries.iter().map(|(key, session)| LocalDeviceRoute {
                key,
                user: session.user_id,
                device: session.user_agent_id,
                epoch: session.user_agent_epoch,
            });
            if superseded_locally(routes, &route.key, route.user, device, epoch) {
                return false;
            }
        }
        let current = self.session.host.publish_user_agent_epoch_if_current(
            &route.key,
            route.connection,
            route.user,
            route.generation,
            &route.lifecycle,
            epoch,
        );
        if current {
            self.session.user_agent_epoch = epoch;
        }
        current
    }
    fn activate(&mut self, route: &crate::auth_publication::BoundRoute) -> bool {
        self.session.host.activate_session_if_current(
            &route.key,
            route.connection,
            route.user,
            route.generation,
            &route.lifecycle,
            &route.disconnect,
        )
    }
    async fn caps(&mut self, intent: Option<crate::auth_publication::CapsIntent>) {
        self.session.rebind_captured_caps_observation(intent).await;
    }
    fn notify_local(&mut self, intent: &crate::auth_publication::NotificationIntent, epoch: i64) {
        for (other_key, session) in self.session.host.session_entries_for(&intent.account) {
            if other_key != intent.excluded_key
                && session.user_id == intent.user
                && session.user_agent_id == Some(intent.device)
                && session.user_agent_epoch.is_some_and(|value| value < epoch)
            {
                session
                    .termination
                    .record(crate::transport::TerminationReason::Replaced);
                session.disconnect.cancel();
            }
        }
    }
    async fn notify_remote(
        &mut self,
        intent: &crate::auth_publication::NotificationIntent,
        epoch: i64,
    ) -> Result<()> {
        self.session
            .host
            .notify_remote_user_agent_replacement(
                &intent.account,
                intent.user,
                intent.device,
                epoch,
            )
            .await
    }
    fn rejected(
        &mut self,
        result: crate::frame_execution::PublicationResult,
        error: Option<&anyhow::Error>,
    ) {
        use crate::frame_execution::PublicationResult;
        match result {
            PublicationResult::BackendFailure => {
                self.session
                    .host
                    .c2s_authentication_telemetry()
                    .backend_failed();
                tracing::error!(?error, connection_id = %self.session.connection_id, "could not publish transport-confirmed authentication epoch");
            }
            PublicationResult::IntegrityRejected => {
                self.session
                    .host
                    .c2s_authentication_telemetry()
                    .integrity_failed();
                tracing::error!(connection_id = %self.session.connection_id, "authentication publication integrity failure");
            }
            PublicationResult::CredentialRejected => {
                tracing::warn!(connection_id = %self.session.connection_id, "transport-confirmed authentication publication fence was lost");
            }
            _ => {}
        }
        self.session.sm.resume_allowed = false;
    }
    fn notification_deferred(&mut self, error: &anyhow::Error) {
        tracing::warn!(
            ?error,
            "cross-node user-agent replacement was not acknowledged; maintenance will retry"
        );
    }
}

impl<H: SessionHost> ProtocolSession<H> {
    /// The session's host, read-only: the context crates' port impls and the root's glue reach it here, and
    /// nothing outside the session can swap it.
    pub fn host(&self) -> &Arc<H> {
        &self.host
    }

    /// The production entry point shared by TCP, WebSocket and BOSH. Tests
    /// can still exercise `handle` directly without a transport budget.
    pub(crate) async fn process_frame(
        &mut self,
        frame: &str,
    ) -> std::result::Result<Action, crate::frame_execution::FrameFailure> {
        self.checkpoint_reply = None;
        let execution = self.frame_executions.begin(self.transport, frame);
        execution.run(self.handle(frame)).await
    }

    /// The reply of the stanza whose frame ended in
    /// `FrameFailure::CheckpointTimedOut`.
    pub(crate) fn take_checkpoint_reply(&mut self) -> Option<Action> {
        self.checkpoint_reply.take()
    }
}

impl<H: SessionHost> ProtocolSession<H> {
    pub fn muc_discussion_operation(
        &self,
        prepared: &northstar_room_application::muc_service::discussion::PreparedDiscussion,
    ) -> Result<
        Option<northstar_room_application::muc_service::discussion::Observation>,
        northstar_room_application::muc_service::discussion::Rejected,
    > {
        self.frame_executions.muc_discussion(prepared)
    }

    pub fn defer_after_transport<F>(&mut self, name: &'static str, task: F) -> Result<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.post_actions
            .defer(name, task, &self.host.c2s_post_action_telemetry())
    }

    pub(crate) fn start_post_action_tasks(&mut self) {
        self.post_actions
            .start(&self.host.c2s_post_action_telemetry());
    }

    pub(super) fn prepare_credential_attempt(
        &self,
        kind: northstar_auth_application::authentication::publication::CredentialKind,
    ) -> Result<crate::auth_publication::CredentialAttempt> {
        crate::auth_publication::CredentialAttempt::new(
            self.frame_executions.auth_origin(),
            self.connection_id,
            kind,
        )
    }

    pub(super) fn retain_credential_commit(
        &mut self,
        receipt: northstar_auth_application::authentication::CredentialCommitReceipt,
        attempt: crate::auth_publication::CredentialAttempt,
    ) -> Result<()> {
        let owner = attempt.into_owner(receipt)?;
        anyhow::ensure!(
            self.pending_credential_commit.is_none(),
            "unsealed credential receipt already pending"
        );
        if let Some(origin) = owner.origin() {
            origin.retain_auth_receipt(owner.observation().clone())?;
        }
        self.pending_credential_commit = Some(owner);
        Ok(())
    }

    fn seal_auth_control(
        &mut self,
        control: &str,
        resumed: bool,
    ) -> Result<crate::auth_publication::AuthControlHolder> {
        use crate::auth_publication::{
            BoundRoute, CapsIntent, CapturedEffects, NotificationIntent, RouteIntent,
        };
        let (route, caps, notification) = if let Some(key) = self.registered_key.clone() {
            let user = self
                .authenticated
                .as_ref()
                .context("bound auth control has no principal")?;
            let route = RouteIntent::Bound(BoundRoute {
                key: key.clone(),
                user: user.id,
                generation: user.auth_generation,
                connection: self.connection_id,
                lifecycle: self.route_lifecycle.clone(),
                disconnect: self.disconnect.clone(),
            });
            let caps = if resumed {
                self.presence
                    .resumed_caps_presence
                    .take()
                    .map(|presence| CapsIntent {
                        presence,
                        key: key.clone(),
                        connection: self.connection_id,
                        gate: self.presence.mix_presence_gate.clone(),
                        generation: self.presence.caps_observation_generation.clone(),
                    })
            } else {
                None
            };
            let notification = self.user_agent_id.map(|device| NotificationIntent {
                account: format!("{}@{}", user.username, self.host.local_domain()),
                user: user.id,
                device,
                excluded_key: key,
            });
            (route, caps, notification)
        } else {
            (RouteIntent::Unbound, None, None)
        };
        let owner = self
            .pending_credential_commit
            .take()
            .context("auth control has no returned credential receipt")?;
        owner.seal(
            control,
            CapturedEffects {
                route,
                caps,
                notification,
            },
        )
    }
}

impl<H: SessionHost> ProtocolSession<H> {
    /// The transport supplies the exact consumed control owner; no latest
    /// session receipt/frame slot is consulted after successful transport.
    pub(crate) async fn publish_committed_authentication_and_route(
        &mut self,
        owner: crate::auth_publication::OwnedPublication,
    ) -> bool {
        let origin = owner.origin();
        let mut port = SessionAuthPublication { session: self };
        let future = owner.publish(&mut port);
        if let Some(execution) = origin {
            execution.observe_publication(future).await
        } else {
            // Explicit compatibility for handle()-only callers: its missing
            // frame origin was captured at receipt return, never guessed now.
            future.await.transport_succeeded()
        }
    }
}

impl<H: SessionHost> ProtocolSession<H> {
    /// Record one transport item before it crosses the socket boundary.
    /// Returns `true` when XEP-0198 owns the durable fence and the transport
    /// must therefore wait for a client `<a/>` instead of deleting the spool
    /// row after `write()`.
    pub async fn record_outbound_item(
        &mut self,
        item: &crate::outbound::OutboundItem,
    ) -> Result<bool> {
        let mut turn = self.sm_transport_turn();
        let observation = turn.start(northstar_delivery_core::sm_ownership::Purpose::Record);
        sm_owner::SmTurnRunner::new(observation.clone(), async move {
            let result = turn.record_item(item, &observation).await;
            if result.is_err() {
                observation.returned_error();
            }
            result
        })
        .await
    }

    async fn record_outbound_with_source(
        &mut self,
        stanza: &str,
        durable_source: Option<crate::outbound::TransportOwnershipSource>,
    ) -> Result<()> {
        let mut turn = self.sm_transport_turn();
        let observation = turn.start(northstar_delivery_core::sm_ownership::Purpose::Record);
        sm_owner::SmTurnRunner::new(observation.clone(), async move {
            let result = turn
                .record_source(stanza, durable_source, &observation)
                .await;
            if result.is_err() {
                observation.returned_error();
            }
            result
        })
        .await
    }

    pub(crate) async fn checkpoint_sm(&mut self) -> Result<()> {
        let mut turn = self.sm_transport_turn();
        let observation = turn.start(northstar_delivery_core::sm_ownership::Purpose::Checkpoint);
        sm_owner::SmTurnRunner::new(observation.clone(), async move {
            let result = turn.checkpoint_in_turn(&observation).await;
            if result.is_err() {
                observation.returned_error();
            }
            result
        })
        .await
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SessionCleanupOwnership {
    Acquired,
    AlreadyFinalizing,
    SupersededBySm,
}

fn drop_requires_local_quiesce(local_quiesced: bool, lifecycle_state: u8) -> bool {
    !local_quiesced && lifecycle_state != 2
}

fn claim_session_cleanup(lifecycle: &AtomicU8) -> SessionCleanupOwnership {
    match lifecycle.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => SessionCleanupOwnership::Acquired,
        Err(2) => SessionCleanupOwnership::SupersededBySm,
        Err(_) => SessionCleanupOwnership::AlreadyFinalizing,
    }
}

fn begin_owned_session_cleanup(
    disconnect: &tokio_util::sync::CancellationToken,
    termination: &crate::transport::TerminationCause,
    resume_allowed: bool,
) -> bool {
    // Cleanup also cancels this token. Preserve whether the connection had
    // already been revoked; ordinary transport loss must remain resumable,
    // and so must a stream that its client resumes on another connection.
    let may_resume = resume_allowed
        && (!disconnect.is_cancelled()
            || termination.reason() == crate::transport::TerminationReason::Resumed);
    disconnect.cancel();
    may_resume
}

#[derive(Debug)]
pub(crate) enum SessionFinalizationOutcome {
    Completed(crate::session_cleanup::CleanupReport),
    AlreadyFinalized,
    SupersededBySm(crate::session_cleanup::CleanupReport),
}

impl SessionFinalizationOutcome {
    /// Observe bounded cleanup failures even when the transport no longer has
    /// a useful response channel. Returning the original typed outcome keeps
    /// finalization ownership visible to tests and future transport policy.
    fn observed(self) -> Self {
        let (kind, report) = match &self {
            Self::Completed(report) => ("completed", Some(report)),
            Self::SupersededBySm(report) => ("superseded-by-sm", Some(report)),
            Self::AlreadyFinalized => ("already-finalized", None),
        };
        if let Some(report) = report.filter(|report| !report.is_clean()) {
            tracing::warn!(
                finalization = kind,
                failures = ?report.failures,
                "session finalization completed with recoverable cleanup failures"
            );
        }
        self
    }
}

impl<H: SessionHost> ProtocolSession<H> {
    fn cleanup_account(&self) -> Option<northstar_session_application::SessionCleanupAccount> {
        self.authenticated.as_ref().map(|user| {
            northstar_session_application::SessionCleanupAccount {
                user_id: user.id,
                address: northstar_session_application::AccountAddress::new(
                    &user.username,
                    self.host.local_domain(),
                ),
                auth_generation: user.auth_generation.into(),
            }
        })
    }
}

impl<H: SessionHost> ProtocolSession<H> {
    /// Deterministically retire one C2S protocol actor.
    ///
    /// The local route/MUC ownership fence is taken synchronously before any
    /// await. Post-transport workers are then aborted and joined, after which
    /// the bounded cleanup service completes every independent durable or
    /// network side effect. A STARTTLS upgrade does not call this method: the
    /// same actor remains live until the upgraded transport actually exits.
    pub(crate) async fn finalize(&mut self) -> SessionFinalizationOutcome {
        let account = self.cleanup_account();
        let service = Arc::clone(&self.host).session_cleanup();
        match claim_session_cleanup(&self.route_lifecycle) {
            SessionCleanupOwnership::AlreadyFinalizing => {
                return SessionFinalizationOutcome::AlreadyFinalized.observed();
            }
            SessionCleanupOwnership::SupersededBySm => {
                self.disconnect.cancel();
                self.joined_rooms.clear();
                self.registered_key = None;
                self.full_jid = None;
                self.available = None;
                self.sm.db_id = None;
                self.sm.capacity = None;
                self._certificate_session = None;
                self.local_quiesced = true;
                let telemetry = self.host.c2s_post_action_telemetry();
                self.post_actions
                    .take_for_shutdown()
                    .abort_and_drain(&telemetry)
                    .await;
                let report = service
                    .clear_transferred_privacy(account.as_ref(), self.connection_id)
                    .await;
                return SessionFinalizationOutcome::SupersededBySm(report).observed();
            }
            SessionCleanupOwnership::Acquired => {}
        }

        // The old SM owner took the other branch above. This branch must
        // sample external revocation before it cancels its own workers.
        let resume_allowed = begin_owned_session_cleanup(
            &self.disconnect,
            &self.termination,
            self.sm.resume_allowed,
        );
        let active_privacy_list = self
            .privacy_active
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let directed_presence = self
            .directed_presence
            .iter()
            .map(|target| target.key().clone())
            .collect::<Vec<_>>();

        let sm_session_id = self.sm.db_id.take();
        let resumable = self.sm.enabled
            && resume_allowed
            && self.registered_key.is_some()
            && sm_session_id.is_some()
            && account.is_some()
            && self.sm.capacity.is_some()
            && self.flush_unsent_into_sm();
        let sm = if resumable {
            let snapshot = self.take_sm_snapshot();
            crate::session_cleanup::SessionSmCleanup::Suspend {
                session_id: sm_session_id.expect("resumable session has an SM id"),
                snapshot: Box::new(snapshot),
                ttl_seconds: self.sm.resume_timeout_seconds.max(1),
                capacity: self
                    .sm
                    .capacity
                    .take()
                    .expect("resumable session owns its SM capacity lease"),
            }
        } else if let Some(session_id) = sm_session_id {
            crate::session_cleanup::SessionSmCleanup::Revoke { session_id }
        } else {
            crate::session_cleanup::SessionSmCleanup::None
        };
        // The snapshot holds it: the resumed stream still has to tell the
        // rooms on other servers when it ends.
        self.directed_presence.clear();
        self.sm.resume_allowed = false;
        if !resumable {
            self.sm.capacity = None;
        }

        let plan = crate::session_cleanup::SessionCleanupPlan {
            connection_id: self.connection_id,
            may_own_live_session: self.live_session_ownership.may_own(),
            mix_presence_gate: Arc::clone(&self.presence.mix_presence_gate),
            account,
            registered_key: self.registered_key.take(),
            full_jid: self.full_jid.take(),
            seen: self.has_been_available(),
            available: self.available.take(),
            active_privacy_list,
            directed_presence,
            joined_rooms: Arc::clone(&self.joined_rooms),
            sm,
        };
        let work = service.quiesce(plan);
        // There must be no cancellation point between the lifecycle claim and
        // this marker. Drop can now safely avoid repeating local quiescing.
        self.local_quiesced = true;
        let telemetry = self.host.c2s_post_action_telemetry();
        self.post_actions
            .take_for_shutdown()
            .abort_and_drain(&telemetry)
            .await;
        self._certificate_session = None;
        SessionFinalizationOutcome::Completed(service.finish(work).await).observed()
    }
}

impl<H: SessionHost> ProtocolSession<H> {
    /// Also after `unavailable`, which may not have reached everybody.
    fn has_been_available(&self) -> bool {
        self.presence
            .availability_generation
            .load(Ordering::Acquire)
            > 0
            || self
                .available
                .as_ref()
                .is_some_and(|available| available.load(Ordering::Acquire))
    }

    /// Panic/cancellation fallback. This deliberately performs only
    /// process-local, exact-identity quiescing: no database access, network
    /// call or detached task is legal from Drop.
    fn synchronous_drop_fallback(&mut self) {
        self.local_quiesced = true;
        self.host.session_drop_fallback_telemetry().started();
        self.host.worker_registry().observer_error(
            "session-cleanup",
            "ProtocolSession dropped before awaited cleanup",
        );
        self.disconnect.cancel();
        self.post_actions
            .abort_now(&self.host.c2s_post_action_telemetry());
        if let Some(key) = self.registered_key.take() {
            let _ = self
                .host
                .remove_session_if_connection(&key, self.connection_id);
        }
        if let Some(available) = self.available.take() {
            available.store(false, Ordering::Release);
        }
        let full_jid = self.full_jid.take().unwrap_or_default();
        let memberships = self
            .joined_rooms
            .iter()
            .map(|membership| (membership.key().clone(), membership.value().clone()))
            .collect::<Vec<_>>();
        for (room_jid, membership) in memberships {
            self.joined_rooms
                .remove_if(&room_jid, |_, current| current == &membership);
            self.host.remove_local_muc_occupant_exact(
                northstar_room_application::muc_service::LocalMucOccupantIdentity {
                    room_jid: &room_jid,
                    nick: &membership.nick,
                    full_jid: &full_jid,
                    connection_id: self.connection_id,
                    cluster_epoch: membership.cluster_epoch,
                },
            );
        }
        self.directed_presence.clear();
        *self
            .privacy_active
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        self.sm.db_id = None;
        tracing::error!(
            connection_id = %self.connection_id,
            "ProtocolSession reached Drop without awaited finalization; local ownership was quiesced and durable leases must recover by expiry/reconciliation"
        );
    }
}

impl<H: SessionHost> Drop for ProtocolSession<H> {
    fn drop(&mut self) {
        H::drop_session(self);
    }
}

impl<H: SessionHost> ProtocolSession<H> {
    /// Aborts the post actions of a session another owner superseded, or runs the synchronous cleanup fallback.
    pub fn drop_on_node(&mut self) {
        if !drop_requires_local_quiesce(
            self.local_quiesced,
            self.route_lifecycle.load(Ordering::Acquire),
        ) {
            self.post_actions
                .abort_now(&self.host.c2s_post_action_telemetry());
            return;
        }
        match claim_session_cleanup(&self.route_lifecycle) {
            SessionCleanupOwnership::Acquired | SessionCleanupOwnership::AlreadyFinalizing => {
                // AlreadyFinalizing with local_quiesced=false is the exact
                // cancellation window after a 0→1 claim and before quiesce.
                self.synchronous_drop_fallback()
            }
            SessionCleanupOwnership::SupersededBySm => {
                self.post_actions
                    .abort_now(&self.host.c2s_post_action_telemetry());
                self.joined_rooms.clear();
                self.registered_key = None;
                self.full_jid = None;
                self.sm.db_id = None;
            }
        }
    }
}

#[cfg(test)]
mod legacy_sasl_wire_tests;

#[cfg(test)]
mod tests;
