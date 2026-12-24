//! Capability-free XMPP S2S federation and outbox domain models and cryptographic algorithms.

#![forbid(unsafe_code)]

use hmac::{Hmac, Mac};
use northstar_time::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub mod admission;
pub mod dialback;
pub mod policy;
pub mod sm;
pub mod wire;

pub use admission::{
    FederationAdmission, FederationAdmissionOutcome, FederationAdmissionRejection,
    FederationStanzaIdentity, OutboxBudget, S2sOutboxInvalidAdmission,
};

/// What became of a durable outbox row whose delivery attempt failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutboxFailureDisposition {
    /// The row is unlocked and due again after its backoff.
    RetryScheduled,
    /// The row outlived its expiry and was deleted.
    Expired,
    /// The failure was permanent or the attempts are exhausted; the row was
    /// deleted.
    Dropped,
    /// Another dispatcher owns the row now; nothing changed.
    LeaseLost,
}

/// Where a message that enters the inbound router comes from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InboundMessageOrigin {
    /// Another server, over an authenticated stream.
    Peer,
    /// A component of this server, or this server itself: the error for a
    /// stanza that it could not deliver.
    Own,
}

pub const DIALBACK_NS: &str = "jabber:server:dialback";
pub const STREAM_LIMITS_NS: &str = "urn:xmpp:stream-limits:0";
/// The hard stanza-size boundary enforced by every S2S reader.  Keep the
/// XEP-0478 advertisement and the actual framing limit tied to one constant.
pub const MAX_S2S_STANZA_BYTES: usize = 1024 * 1024;
/// The same boundary for a peer that has not authenticated yet: anybody can
/// open a stream, and negotiation needs no large element.
pub const MAX_S2S_NEGOTIATION_BYTES: usize = 64 * 1024;
pub const S2S_AUTHENTICATED_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);
pub const IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// The one operation MIX needs while it owns its database admission permit.
/// It cannot read the federation repository or wake a dispatcher prematurely.
pub trait FederationOutboxAdmission: Send + Sync {
    fn admit(
        &self,
        admission: FederationAdmission,
    ) -> impl std::future::Future<Output = FederationAdmissionOutcome> + Send + '_;
}

/// The durable outbox and the direct federation route, as other contexts
/// see them. Every federated stanza crosses `admit`.
pub trait FederationRoute: FederationOutboxAdmission + 'static {
    fn outbox_policy(&self) -> S2sOutboxPolicy;

    /// Call only after a caller-owned outbox transaction commits.
    fn wake_outbox(&self);
}

/// Lifetime of a queued reply to a peer's stanza; see
/// [`S2sOutboxPolicy::for_peer_replies`].
pub const PEER_REPLY_TTL_SECONDS: u64 = 600;

/// Capacity and lifetime policy applied whenever a stanza crosses the durable
/// federation-admission boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct S2sOutboxPolicy {
    pub ttl_seconds: u64,
    pub max_rows: i64,
    pub max_bytes: i64,
    pub max_per_domain: i64,
}

impl S2sOutboxPolicy {
    pub fn new(ttl_seconds: u64, max_rows: i64, max_bytes: i64, max_per_domain: i64) -> Self {
        Self {
            ttl_seconds,
            max_rows,
            max_bytes,
            max_per_domain,
        }
    }

    /// The part of this policy that a stanza of `budget` may use.
    pub fn within(&self, budget: OutboxBudget) -> Self {
        match budget {
            OutboxBudget::Local => *self,
            OutboxBudget::PeerDelivery => self.for_peer_deliveries(),
            OutboxBudget::PeerReply => self.for_peer_replies(),
        }
    }

    /// Policy for replies to a peer's stanzas on a unidirectional inbound
    /// stream. Those rows exist because the peer asked for them, and nothing
    /// limits how many remote domains can ask: ten domains at their own
    /// per-domain share would otherwise fill the global budget and stop all
    /// locally originated federation. Replies are therefore admitted only
    /// while the outbox is below half of its global row and byte budgets,
    /// which leaves the other half to local senders, and they expire after
    /// ten minutes instead of the configured TTL.
    pub fn for_peer_replies(&self) -> Self {
        Self {
            ttl_seconds: self.ttl_seconds.min(PEER_REPLY_TTL_SECONDS),
            max_rows: self.max_rows / 2,
            max_bytes: self.max_bytes / 2,
            max_per_domain: self.max_per_domain.min(self.max_rows / 2),
        }
    }

    /// Policy for deliveries to others that a peer's stanza caused, such as a
    /// room message or an invitation: one stanza can become a row for each of
    /// many recipients. They leave the same half to local senders as replies
    /// do, but keep the configured TTL, because a room message has to survive
    /// the outage of a member's server.
    pub fn for_peer_deliveries(&self) -> Self {
        Self {
            ttl_seconds: self.ttl_seconds,
            ..self.for_peer_replies()
        }
    }

    /// Byte budget of one remote domain: the same share of `max_bytes` that
    /// `max_per_domain` is of `max_rows`. Without it one peer could fill the
    /// global byte budget with a few large stanzas (for example reflected
    /// errors) and block federation to every other domain.
    pub fn max_bytes_per_domain(&self) -> i64 {
        if self.max_rows <= 0 {
            return self.max_bytes;
        }
        let share = (i128::from(self.max_bytes) * i128::from(self.max_per_domain))
            / i128::from(self.max_rows);
        i64::try_from(share)
            .unwrap_or(self.max_bytes)
            .clamp(1, self.max_bytes.max(1))
    }
}

/// A capacity rejection leaves the caller free to roll back its whole batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum S2sOutboxCapacityExceeded {
    Global,
    PerDomain,
}

impl std::fmt::Display for S2sOutboxCapacityExceeded {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let scope = match self {
            Self::Global => "global",
            Self::PerDomain => "per-domain",
        };
        write!(
            formatter,
            "durable federation outbox reached its {scope} capacity"
        )
    }
}

impl std::error::Error for S2sOutboxCapacityExceeded {}

/// Durable S2S outbox queue entry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct S2sOutboxItem {
    pub id: Uuid,
    pub target_domain: String,
    pub bounce_to: Option<String>,
    pub stanza: String,
    pub attempt_count: i32,
    pub lock_token: Uuid,
}

/// An expired S2S outbox item ready for notification or deletion.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExpiredS2sOutboxItem {
    pub id: Uuid,
    pub target_domain: String,
    pub bounce_to: Option<String>,
    pub stanza: String,
    pub attempt_count: i32,
    pub created_at: DateTime<Utc>,
}

/// Mode of federation transport delivery.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
pub enum FederationDeliveryMode {
    DurableOutbox,
    Volatile,
}

/// XEP-0478 advertised stream limits for S2S.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AdvertisedStreamLimits {
    pub max_bytes: Option<usize>,
    pub idle_seconds: Option<u32>,
}

/// Outcome of a dialback verification request.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DialbackOutcome {
    Valid,
    Invalid,
    Error(String),
}

/// Helper to render bytes as lowercase hex.
pub fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

/// Helper to decode a hex string.
pub fn hex_decode(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        return None;
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = (pair[0] as char).to_digit(16)?;
            let low = (pair[1] as char).to_digit(16)?;
            Some(((high << 4) | low) as u8)
        })
        .collect()
}

/// XEP-0185 generation for XEP-0220: HMAC-SHA256(SHA256(secret),
/// receiving-domain SP originating-domain SP stream-id).
pub fn compute_dialback_key(
    secret: &[u8],
    receiving_domain: &str,
    originating_domain: &str,
    stream_id: &str,
) -> String {
    let derived = hex_encode(&Sha256::digest(secret));
    let mut mac =
        Hmac::<Sha256>::new_from_slice(derived.as_bytes()).expect("SHA-256 accepts any key length");
    mac.update(receiving_domain.as_bytes());
    mac.update(b" ");
    mac.update(originating_domain.as_bytes());
    mac.update(b" ");
    mac.update(stream_id.as_bytes());
    hex_encode(&mac.finalize().into_bytes())
}

/// Pure validation that a dialback key is 64 hex characters.
pub fn is_valid_dialback_key(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Constant-time comparison between expected and supplied dialback keys.
pub fn matches_dialback_key(expected: &str, supplied: &str) -> bool {
    let (Some(expected), Some(supplied)) = (hex_decode(expected), hex_decode(supplied)) else {
        return false;
    };
    let Ok(mut supplied_mac) = Hmac::<Sha256>::new_from_slice(b"northstar-dialback-compare") else {
        return false;
    };
    supplied_mac.update(&supplied);
    let supplied_tag = supplied_mac.finalize().into_bytes();
    let Ok(mut expected_mac) = Hmac::<Sha256>::new_from_slice(b"northstar-dialback-compare") else {
        return false;
    };
    expected_mac.update(&expected);
    expected_mac.verify_slice(&supplied_tag).is_ok()
}

/// A domain hosted by this server rather than a federated peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedDomain {
    Primary,
    PubSub,
    Conference,
    Mix,
    Upload,
}

impl HostedDomain {
    /// Upload is a hosted identity, but it does not accept an S2S stream.
    pub const fn accepts_s2s_stream_target(self) -> bool {
        matches!(
            self,
            Self::Primary | Self::PubSub | Self::Conference | Self::Mix
        )
    }
}

/// Classify a candidate against the server's own service domains.
pub fn classify_hosted_domain(local_domain: &str, candidate: &str) -> Option<HostedDomain> {
    [
        (local_domain.to_owned(), HostedDomain::Primary),
        (format!("pubsub.{local_domain}"), HostedDomain::PubSub),
        (
            format!("conference.{local_domain}"),
            HostedDomain::Conference,
        ),
        (format!("mix.{local_domain}"), HostedDomain::Mix),
        (format!("upload.{local_domain}"), HostedDomain::Upload),
    ]
    .into_iter()
    .find_map(|(domain, hosted)| wire::same_s2s_domain(candidate, &domain).then_some(hosted))
}

/// Check if a stanza is within the maximum allowed S2S bytes.
pub fn validate_s2s_stanza_size(size: usize, max_allowed: usize) -> bool {
    size > 0 && size <= max_allowed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_replies_leave_half_of_the_outbox_to_local_senders() {
        let policy = S2sOutboxPolicy::new(7 * 24 * 3600, 100_000, 1 << 30, 10_000);
        let replies = policy.for_peer_replies();
        assert_eq!(replies.ttl_seconds, PEER_REPLY_TTL_SECONDS);
        assert_eq!(replies.max_rows, 50_000);
        assert_eq!(replies.max_bytes, 1 << 29);
        assert_eq!(replies.max_per_domain, 10_000);
        // The per-domain byte share stays what it was for every sender.
        assert_eq!(
            replies.max_bytes_per_domain(),
            policy.max_bytes_per_domain()
        );
        // However many peer domains reply, local senders keep half the rows.
        assert_eq!(policy.max_rows - replies.max_rows, 50_000);

        let short = S2sOutboxPolicy::new(60, 10, 1_000, 10);
        let short_replies = short.for_peer_replies();
        assert_eq!(short_replies.ttl_seconds, 60);
        assert_eq!(short_replies.max_per_domain, 5);
    }

    #[test]
    fn peer_deliveries_use_half_of_the_outbox_for_the_full_lifetime() {
        let policy = S2sOutboxPolicy::new(7 * 24 * 3600, 100_000, 1 << 30, 10_000);
        let deliveries = policy.within(OutboxBudget::PeerDelivery);
        assert_eq!(
            deliveries,
            S2sOutboxPolicy::new(7 * 24 * 3600, 50_000, 1 << 29, 10_000)
        );
        assert_eq!(
            policy.within(OutboxBudget::PeerReply),
            policy.for_peer_replies()
        );
        assert_eq!(policy.within(OutboxBudget::Local), policy);
    }

    #[test]
    fn only_senders_of_this_server_have_the_local_budget() {
        for (sender, budget) in [
            ("alice@example.test/phone", OutboxBudget::Local),
            ("Alice@EXAMPLE.test", OutboxBudget::Local),
            ("alice@remote.test/phone", OutboxBudget::PeerDelivery),
            ("alice@sub.example.test", OutboxBudget::PeerDelivery),
            ("", OutboxBudget::PeerDelivery),
        ] {
            assert_eq!(
                OutboxBudget::for_sender(sender, "example.test"),
                budget,
                "{sender}"
            );
        }
    }

    #[test]
    fn hosted_domains_have_distinct_stream_and_identity_boundaries() {
        for (candidate, expected) in [
            ("EXAMPLE.TEST.", HostedDomain::Primary),
            ("PUBSUB.Example.Test.", HostedDomain::PubSub),
            ("conference.example.test", HostedDomain::Conference),
            ("mix.example.test", HostedDomain::Mix),
            ("upload.example.test", HostedDomain::Upload),
        ] {
            assert_eq!(
                classify_hosted_domain("example.test", candidate),
                Some(expected)
            );
        }
        assert!(!HostedDomain::Upload.accepts_s2s_stream_target());
        for domain in [
            HostedDomain::Primary,
            HostedDomain::PubSub,
            HostedDomain::Conference,
            HostedDomain::Mix,
        ] {
            assert!(domain.accepts_s2s_stream_target());
        }
        for candidate in ["remote.example.test", "bad domain", ""] {
            assert_eq!(classify_hosted_domain("example.test", candidate), None);
        }
    }

    #[test]
    fn dialback_key_generation_and_matching() {
        let secret = b"super-secret-key-material";
        let key1 = compute_dialback_key(secret, "example.org", "example.com", "stream-12345");
        assert!(is_valid_dialback_key(&key1));

        let key2 = compute_dialback_key(secret, "example.org", "example.com", "stream-12345");
        assert_eq!(key1, key2);
        assert!(matches_dialback_key(&key1, &key2));

        let key3 = compute_dialback_key(secret, "example.net", "example.com", "stream-12345");
        assert!(!matches_dialback_key(&key1, &key3));
        assert!(!matches_dialback_key(&key1, "invalid_hex"));
    }

    #[test]
    fn dialback_domain_matching() {
        use crate::wire::same_s2s_domain;
        assert!(same_s2s_domain("EXAMPLE.COM", "example.com"));
        assert!(same_s2s_domain("chat.example.org", "CHAT.EXAMPLE.ORG"));
        assert!(!same_s2s_domain("example.com", "other.com"));
    }

    #[test]
    fn stanza_size_validation() {
        assert!(validate_s2s_stanza_size(100, 1024));
        assert!(validate_s2s_stanza_size(1024, 1024));
        assert!(!validate_s2s_stanza_size(0, 1024));
        assert!(!validate_s2s_stanza_size(1025, 1024));
    }
}
