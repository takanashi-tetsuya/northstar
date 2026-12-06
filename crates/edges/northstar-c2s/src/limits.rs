//! The time limits an operator sets for the native client transports (C11-08).
//!
//! `C2S_TLS_HANDSHAKE_TIMEOUT_SECONDS`, `C2S_NEGOTIATION_IDLE_TIMEOUT_SECONDS`
//! and `C2S_IDLE_TIMEOUT_SECONDS` set them; their defaults are the values the
//! transports used before. The idle limits are also what a stream advertises
//! as its XEP-0478 `idle-seconds`.
//!
//! Other bounds stay fixed because they protect the server's own ordering
//! rather than describe a client: the 10-second write deadline (Stage 4
//! harnesses write through the same `send`), the 2-second WebSocket terminal
//! write, the frame execution budgets and the BOSH backend operation budget.

use std::time::Duration;

/// How long a TCP, Direct TLS or WebSocket client may take at each stage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransportLimits {
    /// One TLS handshake, direct or after STARTTLS.
    pub tls_handshake: Duration,
    /// Silence allowed between bytes from the client before it authenticates.
    pub negotiation_idle: Duration,
    /// Silence allowed between bytes from the client after it authenticates.
    pub authenticated_idle: Duration,
}

impl TransportLimits {
    pub const DEFAULT: Self = Self {
        tls_handshake: Duration::from_secs(15),
        negotiation_idle: Duration::from_secs(15),
        authenticated_idle: Duration::from_secs(300),
    };
}

impl Default for TransportLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}
