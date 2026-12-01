use anyhow::Result;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use uuid::Uuid;

pub const FAST_MECHANISMS: [&str; 3] = ["HT-SHA-256-ENDP", "HT-SHA-256-EXPR", "HT-SHA-256-NONE"];

/// One of the XEP-0484 hash-token mechanisms this server offers (C8-16).
///
/// The wire and the `fast_tokens.mechanism` column keep the registered
/// names; parsing happens once where a name enters, so the ports carry only
/// a mechanism the server supports.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum FastMechanism {
    /// `HT-SHA-256-ENDP`, bound to `tls-server-end-point`.
    HtSha256Endp,
    /// `HT-SHA-256-EXPR`, bound to `tls-exporter`.
    HtSha256Expr,
    /// `HT-SHA-256-NONE`, without channel binding.
    HtSha256None,
}

impl FastMechanism {
    pub const ALL: [Self; 3] = [Self::HtSha256Endp, Self::HtSha256Expr, Self::HtSha256None];

    /// The mechanism with this registered name, if the server offers it.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|mechanism| mechanism.as_str() == name)
    }

    /// The registered name, as sent on the wire and stored.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HtSha256Endp => "HT-SHA-256-ENDP",
            Self::HtSha256Expr => "HT-SHA-256-EXPR",
            Self::HtSha256None => "HT-SHA-256-NONE",
        }
    }

    /// The channel-binding type stored with a token for this mechanism;
    /// `none` for `HT-SHA-256-NONE`.
    pub fn channel_binding_name(self) -> &'static str {
        match self {
            Self::HtSha256Endp => "tls-server-end-point",
            Self::HtSha256Expr => "tls-exporter",
            Self::HtSha256None => "none",
        }
    }
}

impl std::fmt::Display for FastMechanism {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The slot a FAST token occupied when its proof verified (C8-16): the
/// `fast_tokens.slot` values `current` and `new`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum FastTokenSlot {
    /// The device's established token.
    Current,
    /// A replacement the client has not yet proven it holds.
    New,
}

impl FastTokenSlot {
    /// The slot a stored `slot` value names; `None` for any other value.
    pub fn from_stored(slot: &str) -> Option<Self> {
        match slot {
            "current" => Some(Self::Current),
            "new" => Some(Self::New),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::New => "new",
        }
    }
}

pub fn is_fast_mechanism(mechanism: &str) -> bool {
    FastMechanism::parse(mechanism).is_some()
}

pub fn fast_channel_binding_name(mechanism: &str) -> Option<&'static str> {
    FastMechanism::parse(mechanism).map(FastMechanism::channel_binding_name)
}

/// Derive a FAST bearer token without storing it in PostgreSQL. `nonce` is
/// public per-row diversification; secrecy comes exclusively from the
/// deployment master key. Every identity/binding field is length-delimited
/// to avoid ambiguous concatenations.
pub fn derive_fast_token(
    master_key: &[u8],
    token_id: Uuid,
    user_id: Uuid,
    device_id: Uuid,
    mechanism: &str,
    nonce: &[u8],
) -> Result<String> {
    if master_key.len() < 32 || nonce.len() != 32 || !is_fast_mechanism(mechanism) {
        anyhow::bail!("invalid FAST token derivation input");
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(master_key)
        .map_err(|_| anyhow::anyhow!("invalid FAST master key"))?;
    mac.update(b"northstar/xmpp-fast-token/v1\0");
    mac.update(token_id.as_bytes());
    mac.update(user_id.as_bytes());
    mac.update(device_id.as_bytes());
    mac.update(&(mechanism.len() as u32).to_be_bytes());
    mac.update(mechanism.as_bytes());
    mac.update(nonce);
    let secret = mac.finalize().into_bytes();
    Ok(URL_SAFE_NO_PAD.encode(secret))
}

pub fn fast_proof(token: &str, responder: bool, channel_binding: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(token.as_bytes())
        .expect("HMAC accepts arbitrary token sizes");
    mac.update(if responder {
        b"Responder"
    } else {
        b"Initiator"
    });
    mac.update(channel_binding);
    mac.finalize().into_bytes().to_vec()
}

/// HMAC verification is constant-time for equal-length candidate tags.
pub fn verify_fast_proof(
    token: &str,
    responder: bool,
    channel_binding: &[u8],
    candidate: &[u8],
) -> bool {
    let mut mac = Hmac::<Sha256>::new_from_slice(token.as_bytes())
        .expect("HMAC accepts arbitrary token sizes");
    mac.update(if responder {
        b"Responder"
    } else {
        b"Initiator"
    });
    mac.update(channel_binding);
    mac.verify_slice(candidate).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_mechanism_checks_and_channel_bindings() {
        assert!(is_fast_mechanism("HT-SHA-256-ENDP"));
        assert!(is_fast_mechanism("HT-SHA-256-EXPR"));
        assert!(is_fast_mechanism("HT-SHA-256-NONE"));
        assert!(!is_fast_mechanism("PLAIN"));
        assert!(!is_fast_mechanism("SCRAM-SHA-256"));

        assert_eq!(
            fast_channel_binding_name("HT-SHA-256-ENDP"),
            Some("tls-server-end-point")
        );
        assert_eq!(
            fast_channel_binding_name("HT-SHA-256-EXPR"),
            Some("tls-exporter")
        );
        assert_eq!(fast_channel_binding_name("HT-SHA-256-NONE"), Some("none"));
        assert_eq!(fast_channel_binding_name("OTHER"), None);
    }

    #[test]
    fn fast_mechanism_names_round_trip_and_match_the_offered_list() {
        assert_eq!(
            FastMechanism::ALL.map(FastMechanism::as_str),
            FAST_MECHANISMS
        );
        for mechanism in FastMechanism::ALL {
            assert_eq!(FastMechanism::parse(mechanism.as_str()), Some(mechanism));
            assert_eq!(mechanism.to_string(), mechanism.as_str());
            assert_eq!(
                fast_channel_binding_name(mechanism.as_str()),
                Some(mechanism.channel_binding_name())
            );
        }
        for name in ["", "PLAIN", "ht-sha-256-endp", "HT-SHA-256-ENDP "] {
            assert_eq!(FastMechanism::parse(name), None);
        }
    }

    #[test]
    fn fast_token_slots_round_trip_their_stored_values() {
        for slot in [FastTokenSlot::Current, FastTokenSlot::New] {
            assert_eq!(FastTokenSlot::from_stored(slot.as_str()), Some(slot));
        }
        assert_eq!(FastTokenSlot::from_stored("old"), None);
        assert_eq!(FastTokenSlot::from_stored("New"), None);
    }

    #[test]
    fn fast_ht_proofs_are_directional_and_binding_specific() {
        let token = "opaque-fast-token";
        let endpoint = [0x11_u8; 32];
        let exporter = [0x22_u8; 32];
        let initiator = fast_proof(token, false, &endpoint);
        let responder = fast_proof(token, true, &endpoint);
        assert_ne!(initiator, responder);
        assert!(verify_fast_proof(token, false, &endpoint, &initiator));
        assert!(!verify_fast_proof(token, true, &endpoint, &initiator));
        assert!(!verify_fast_proof(token, false, &exporter, &initiator));
        assert!(!verify_fast_proof(
            "other-token",
            false,
            &endpoint,
            &initiator
        ));
    }

    #[test]
    fn fast_tokens_are_bound_to_every_identity_dimension() {
        let key = [0x33_u8; 32];
        let id = Uuid::from_u128(1);
        let user = Uuid::from_u128(2);
        let device = Uuid::from_u128(3);
        let nonce = [0x44_u8; 32];
        let original =
            derive_fast_token(&key, id, user, device, "HT-SHA-256-ENDP", &nonce).unwrap();
        assert_ne!(
            original,
            derive_fast_token(
                &key,
                id,
                user,
                Uuid::from_u128(4),
                "HT-SHA-256-ENDP",
                &nonce,
            )
            .unwrap()
        );
        assert_ne!(
            original,
            derive_fast_token(&key, id, user, device, "HT-SHA-256-NONE", &nonce,).unwrap()
        );
    }
}
