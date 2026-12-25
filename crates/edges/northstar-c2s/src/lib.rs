//! Native client-to-server transports of Northstar: XMPP over TCP with STARTTLS, direct TLS (XEP-0368) and
//! WebSocket (RFC 7395). Each connection is admitted through its [`host::C2sHost`], opens one protocol session and
//! drives it through `northstar_stream`'s `StreamSession`: framing, keepalives, idle and authentication deadlines,
//! ordered writes under native write ownership ([`direct_delivery`]) and the closing sequence. The node and its
//! `ProtocolSession` stay in the composition root, which implements the host and the session's write port.

#![forbid(unsafe_code)]

#[cfg(test)]
mod auth_publication_write_tests;
pub mod direct_delivery;
pub mod host;
mod limits;
mod native;
mod protocol_session;
mod tcp_action;
mod websocket;
mod websocket_action;
pub mod websocket_upgrade;

use futures::FutureExt;
use host::C2sHost;
use northstar_stream::session::StreamSession;
use northstar_stream::transport::{SessionTerminationSignals, StreamLimits, TerminationReason};
use northstar_stream::transport_clock::Instant;
use northstar_stream::MAX_XMPP_FRAME_BYTES;
use northstar_telemetry::metrics::C2sBackpressureTelemetry;
use std::{panic::AssertUnwindSafe, time::Duration};

const XMPP_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a client may leave an XEP-0198 `<r/>` unanswered without sending anything else. Its connection is then
/// dead: the stream closes resumable, so stored messages reach another device or a push service instead of waiting.
const SM_ACK_TIMEOUT: Duration = Duration::from_secs(60);
/// How long queued stanzas may wait in memory because the client owes too many XEP-0198 acknowledgements, whatever else
/// it sends: as long as a client may be silent by default. A slow mobile network needs less for the half of the
/// unacknowledged queue that is on the way then.
const SM_WINDOW_TIMEOUT: Duration = TransportLimits::DEFAULT.authenticated_idle;
/// Pause of a client listener after `accept` ran out of descriptors, buffers or memory.
const CLIENT_ACCEPT_RESOURCE_BACKOFF: Duration = Duration::from_secs(1);
const WEBSOCKET_TERMINAL_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

fn native_stream_limits(limits: &TransportLimits) -> StreamLimits {
    StreamLimits {
        max_bytes: MAX_XMPP_FRAME_BYTES,
        negotiation_idle: limits.negotiation_idle,
        authenticated_idle: limits.authenticated_idle,
    }
}

#[derive(Debug)]
struct PeerIdleTracker {
    limits: StreamLimits,
    authenticated: bool,
    deadline: Instant,
    last_traffic: Instant,
    probed: bool,
    /// Since when queued stanzas wait because the client owes too many acknowledgements (XEP-0198).
    window_closed_at: Option<Instant>,
}

impl PeerIdleTracker {
    fn new(limits: StreamLimits, authenticated: bool, now: Instant) -> Self {
        Self {
            limits,
            authenticated,
            deadline: now + limits.idle_timeout(authenticated),
            last_traffic: now,
            probed: false,
            window_closed_at: None,
        }
    }

    fn synchronize_authentication(&mut self, authenticated: bool, now: Instant) {
        if self.authenticated != authenticated {
            self.authenticated = authenticated;
            self.deadline = now + self.limits.idle_timeout(authenticated);
        }
    }

    fn note_peer_traffic(&mut self, authenticated: bool, now: Instant) {
        self.authenticated = authenticated;
        self.deadline = now + self.limits.idle_timeout(authenticated);
        self.last_traffic = now;
        self.probed = false;
    }

    /// When to ask a silent client whether it is still there: halfway to the idle limit, once per silence.
    fn probe_at(&self) -> Option<Instant> {
        (self.authenticated && !self.probed)
            .then(|| self.last_traffic + self.limits.idle_timeout(true) / 2)
    }

    fn probe_sent(&mut self) {
        self.probed = true;
    }

    fn synchronize_sm_window(&mut self, open: bool, now: Instant) {
        if open {
            self.window_closed_at = None;
        } else {
            self.window_closed_at.get_or_insert(now);
        }
    }

    /// When an `<r/>` that is still unanswered proves the connection dead. Any byte from the client counts as life,
    /// because its `<a/>` can stand behind a large upload or a slow download. But neither other traffic nor an `<a/>`
    /// that covers too little moves the end of a window that stays closed.
    fn ack_overdue_at(&self, requested_at: Option<Instant>) -> Option<Instant> {
        let unanswered =
            requested_at.map(|requested| requested.max(self.last_traffic) + SM_ACK_TIMEOUT);
        let stalled = self
            .window_closed_at
            .map(|closed| closed + SM_WINDOW_TIMEOUT);
        unanswered.into_iter().chain(stalled).min()
    }

    /// When the silence of the client ends the stream. Somebody who fills in
    /// a registration form may take until `registration_deadline`.
    fn close_at(&self, registration_deadline: Option<Instant>) -> Instant {
        registration_deadline.map_or(self.deadline, |deadline| deadline.max(self.deadline))
    }
}

#[cfg(test)]
use self::{native::*, websocket::*};
pub use limits::TransportLimits;
pub use native::{send, serve_tcp, serve_xmpps_tcp};
pub use websocket::websocket_connection;

/// What stops a live write on either transport before it completes: process shutdown, session revocation or
/// backpressure. Terminal close sequences are bounded by their own deadlines instead.
struct LiveWriteCancellation<'a> {
    actor_shutdown: &'a tokio_util::sync::CancellationToken,
    signals: &'a SessionTerminationSignals,
}

impl LiveWriteCancellation<'_> {
    /// Resolves once any of the three has fired.
    async fn cancelled(&self) {
        tokio::select! {
            biased;
            _ = self.actor_shutdown.cancelled() => {}
            _ = self.signals.revoked() => {}
            _ = self.signals.backpressured() => {}
        }
    }

    /// Why the stream ends, once a revocation or shutdown has fired. A
    /// revocation names its own reason and wins over a concurrent shutdown,
    /// as it also forbids the SM resumption that a shutdown keeps.
    fn termination(&self) -> Option<TerminationReason> {
        if self.signals.is_revoked() {
            Some(self.signals.revocation_reason())
        } else if self.actor_shutdown.is_cancelled() {
            Some(TerminationReason::Shutdown)
        } else {
            None
        }
    }
}

struct BackpressureDisconnectMetric {
    telemetry: C2sBackpressureTelemetry,
    signals: SessionTerminationSignals,
}

struct NativeTransportPolicy {
    limits: TransportLimits,
    sm_lease_poll_interval: Duration,
    backpressure_telemetry: C2sBackpressureTelemetry,
}

impl NativeTransportPolicy {
    fn from_host(host: &impl C2sHost) -> Self {
        Self {
            limits: host.transport_limits(),
            sm_lease_poll_interval: sm_lease_poll_interval(host.sm_live_lease_seconds()),
            backpressure_telemetry: host.c2s_backpressure_telemetry(),
        }
    }
}

fn sm_lease_poll_interval(live_lease_seconds: u64) -> Duration {
    Duration::from_secs((live_lease_seconds / 3).max(1))
}

async fn finish_protocol_session<T, P: StreamSession>(
    session: &mut P,
    queue: &mut tokio::sync::mpsc::Receiver<northstar_stream::outbound::OutboundItem>,
    transport: std::thread::Result<T>,
) -> T {
    session.keep_unsent(queue).await;
    let finalized = AssertUnwindSafe(session.finalize()).catch_unwind().await;
    match transport {
        Ok(value) => match finalized {
            Ok(_) => value,
            Err(panic) => std::panic::resume_unwind(panic),
        },
        Err(panic) => {
            match finalized {
                Ok(_) => {}
                Err(_) => tracing::error!(
                    peer_ip = %session.peer_ip(),
                    "XMPP session finalizer also panicked while unwinding a transport panic"
                ),
            }
            std::panic::resume_unwind(panic)
        }
    }
}

impl Drop for BackpressureDisconnectMetric {
    fn drop(&mut self) {
        if self.signals.is_backpressured() {
            self.telemetry.record_disconnect();
        }
    }
}

#[cfg(test)]
mod sm_record_tests;
#[cfg(test)]
mod tests;
