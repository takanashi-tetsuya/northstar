//! The values a transport hands a protocol session, or reads back from it: which transport carries the
//! stream, the limits it enforces, the TLS evidence it observed and the session's exit signals.

use northstar_xml_builder::stream::StreamErrorCondition;
use std::sync::{
    atomic::{AtomicU8, Ordering},
    Arc,
};
use tokio_util::sync::CancellationToken;

/// What a protocol session asks its transport to do with one processed frame.
pub enum Action {
    Send(String),
    SendMany(Vec<String>),
    /// Ordered outbound items deferred by CSI. Unlike ordinary protocol
    /// replies these may carry a durable-delivery fence which the transport
    /// must complete only at its negotiated recovery boundary (SM h, BOSH
    /// response ack, or the explicit non-SM socket-write fallback).
    SendManyItems(Vec<crate::outbound::OutboundItem>),
    /// The first frame is the terminal authentication success. Publish the
    /// staged login epoch and already-committed route only after that frame
    /// reaches the transport.
    SendManyThenActivate(crate::auth_publication::AuthReplies),
    /// Send each terminal payload in order and then close the XML stream.
    /// Unlike ordinary outbound stanzas these frames are not added to an SM
    /// resume queue: the operation producing them has already revoked the
    /// authenticated session and resumption must be impossible.
    SendManyAndClose(Vec<String>),
    Resume(crate::resume::ResumePayload),
    StartTls,
    CloseWith(String),
    Close,
    None,
}

/// The transport carrying a client stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientTransport {
    Tcp,
    WebSocket,
    Bosh,
}

/// Limits the owning transport can actually enforce on a native XML stream.
/// HTTP binding leaves this absent because its request and inactivity limits
/// are negotiated independently by XEP-0124.
#[derive(Clone, Copy, Debug)]
pub struct StreamLimits {
    pub max_bytes: usize,
    pub negotiation_idle: std::time::Duration,
    pub authenticated_idle: std::time::Duration,
}

impl StreamLimits {
    pub fn idle_timeout(self, authenticated: bool) -> std::time::Duration {
        if authenticated {
            self.authenticated_idle
        } else {
            self.negotiation_idle
        }
    }
}

/// What a TLS transport observed about its peer when the handshake completed.
pub struct TlsSessionEvidence {
    pub channel_bindings: Option<northstar_auth_core::ChannelBindings>,
    pub client_certificate_identities: Vec<String>,
    pub client_certificate_chain: Vec<tokio_rustls::rustls::pki_types::CertificateDer<'static>>,
    pub generation: u64,
}

/// Why application authority ended a session, so that each transport closes it with the
/// matching condition (RFC 6120 section 4.9.3, XEP-0124 section 17).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum TerminationReason {
    /// Another connection of the account took over the session.
    Replaced = 1,
    /// The account's credentials or authorization generation changed.
    CredentialRevoked = 2,
    /// The account was removed or disabled.
    AccountRemoved = 3,
    /// A policy ended the session: an administrator, a privacy or blocking rule, or a stale
    /// delivery fence. A cancellation that records no reason reads as this one.
    PolicyRevoked = 4,
    /// The server closed the stream on its own account: the process is shutting down, or the
    /// node fenced the route because it could no longer vouch for it (the revocation authority
    /// is unreachable or the capacity lease was lost). Only a process shutdown leaves the SM
    /// session resumable; a fence is a revocation and forbids resumption.
    Shutdown = 5,
    /// The client resumes this session on another connection, before the server has noticed
    /// that this one is dead. The session must stay resumable: the other connection waits for it.
    Resumed = 6,
}

impl TerminationReason {
    /// The RFC 6120 stream error that tells the client why its stream ended.
    pub fn stream_condition(self) -> StreamErrorCondition {
        match self {
            Self::Replaced | Self::Resumed => StreamErrorCondition::Conflict,
            Self::CredentialRevoked | Self::AccountRemoved => StreamErrorCondition::NotAuthorized,
            Self::PolicyRevoked => StreamErrorCondition::PolicyViolation,
            Self::Shutdown => StreamErrorCondition::SystemShutdown,
        }
    }

    fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Replaced),
            2 => Some(Self::CredentialRevoked),
            3 => Some(Self::AccountRemoved),
            4 => Some(Self::PolicyRevoked),
            5 => Some(Self::Shutdown),
            6 => Some(Self::Resumed),
            _ => None,
        }
    }
}

/// The reason recorded for a session's revocation, shared by the session, its local route and
/// its transport. A revoker records the reason before it cancels the session's disconnect token;
/// the first recorded reason wins.
#[derive(Clone, Debug, Default)]
pub struct TerminationCause(Arc<AtomicU8>);

impl TerminationCause {
    /// Records `reason` unless an earlier revocation already recorded one.
    ///
    /// [`TerminationReason::Resumed`] is no revocation, so a later one replaces it.
    pub fn record(&self, reason: TerminationReason) {
        let swap = |current| {
            self.0
                .compare_exchange(current, reason as u8, Ordering::AcqRel, Ordering::Acquire)
        };
        if swap(0) == Err(TerminationReason::Resumed as u8) {
            let _ = swap(TerminationReason::Resumed as u8);
        }
    }

    /// The recorded reason, or [`TerminationReason::PolicyRevoked`] when none was recorded.
    pub fn reason(&self) -> TerminationReason {
        TerminationReason::from_raw(self.0.load(Ordering::Acquire))
            .unwrap_or(TerminationReason::PolicyRevoked)
    }
}

/// Read-only transport observation of the two independent session exit
/// signals. The transport owns process shutdown separately; only protocol and
/// application authority may cancel a session or its outbound queue.
#[derive(Clone)]
pub struct SessionTerminationSignals {
    policy_revoke: CancellationToken,
    backpressure: CancellationToken,
    cause: TerminationCause,
}

impl SessionTerminationSignals {
    /// Observes the session's policy revocation and its outbound backpressure disconnect.
    pub fn new(policy_revoke: CancellationToken, backpressure: CancellationToken) -> Self {
        Self {
            policy_revoke,
            backpressure,
            cause: TerminationCause::default(),
        }
    }

    /// Reads the revocation's reason from `cause`.
    pub fn with_cause(mut self, cause: TerminationCause) -> Self {
        self.cause = cause;
        self
    }

    /// Why the session was revoked; meaningful once [`Self::is_revoked`] holds.
    pub fn revocation_reason(&self) -> TerminationReason {
        self.cause.reason()
    }

    pub async fn revoked(&self) {
        self.policy_revoke.cancelled().await;
    }

    pub async fn backpressured(&self) {
        self.backpressure.cancelled().await;
    }

    pub fn is_revoked(&self) -> bool {
        self.policy_revoke.is_cancelled()
    }

    /// Whether the session was ended for good, and not for its own next connection.
    pub fn forbids_resumption(&self) -> bool {
        self.is_revoked() && self.cause.reason() != TerminationReason::Resumed
    }

    pub fn is_backpressured(&self) -> bool {
        self.backpressure.is_cancelled()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn termination_signals_keep_revocation_and_backpressure_distinct() {
        let policy_revoke = tokio_util::sync::CancellationToken::new();
        let backpressure = tokio_util::sync::CancellationToken::new();
        let signals = SessionTerminationSignals::new(policy_revoke.clone(), backpressure.clone());
        assert!(!signals.is_revoked());
        assert!(!signals.is_backpressured());

        backpressure.cancel();
        signals.backpressured().await;
        assert!(signals.is_backpressured());
        assert!(!signals.is_revoked());

        policy_revoke.cancel();
        signals.revoked().await;
        assert!(signals.is_revoked());
        assert!(signals.is_backpressured());
    }

    #[test]
    fn the_first_recorded_reason_wins_and_none_reads_as_a_policy_revocation() {
        let cause = TerminationCause::default();
        let signals =
            SessionTerminationSignals::new(CancellationToken::new(), CancellationToken::new())
                .with_cause(cause.clone());
        assert_eq!(
            signals.revocation_reason(),
            TerminationReason::PolicyRevoked
        );
        cause.record(TerminationReason::Replaced);
        cause.record(TerminationReason::Shutdown);
        assert_eq!(signals.revocation_reason(), TerminationReason::Replaced);

        let resumed = TerminationCause::default();
        let revoked = CancellationToken::new();
        let signals = SessionTerminationSignals::new(revoked.clone(), CancellationToken::new())
            .with_cause(resumed.clone());
        resumed.record(TerminationReason::Resumed);
        assert!(!signals.forbids_resumption());
        revoked.cancel();
        assert!(signals.is_revoked() && !signals.forbids_resumption());
        resumed.record(TerminationReason::CredentialRevoked);
        resumed.record(TerminationReason::Resumed);
        assert!(signals.forbids_resumption());
    }

    #[test]
    fn each_reason_names_its_stream_error() {
        for (reason, condition) in [
            (TerminationReason::Replaced, StreamErrorCondition::Conflict),
            (TerminationReason::Resumed, StreamErrorCondition::Conflict),
            (
                TerminationReason::CredentialRevoked,
                StreamErrorCondition::NotAuthorized,
            ),
            (
                TerminationReason::AccountRemoved,
                StreamErrorCondition::NotAuthorized,
            ),
            (
                TerminationReason::PolicyRevoked,
                StreamErrorCondition::PolicyViolation,
            ),
            (
                TerminationReason::Shutdown,
                StreamErrorCondition::SystemShutdown,
            ),
        ] {
            assert_eq!(reason.stream_condition(), condition, "{reason:?}");
            assert_eq!(TerminationReason::from_raw(reason as u8), Some(reason));
        }
    }
}
