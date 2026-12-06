//! The identifiers and bearer secrets a client session allocates (C10-05).
//!
//! A stream's connection id, the resource the server assigns, the XEP-0198
//! resume bearer and the tokens of durable SM rows, claims and teardown
//! leases are drawn from one [`SessionEntropy`]. Production uses
//! [`OsEntropy`], the operating system CSPRNG; an owner test passes a fixed
//! source to fix what an adapter stores. Formats and distributions do not
//! depend on the source. Session deadlines are measured on Tokio's clock,
//! which a paused test runtime controls; deadlines that SQL owns stay in SQL.
//!
//! The lease token a MIX delivery receives when an SM queue takes it over
//! stays with the MIX delivery lease protocol, which draws that column's
//! other tokens too.

use northstar_auth_core::entropy::random_uuid;
use northstar_auth_core::{CredentialEntropy, OsEntropy};
use std::fmt;
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroizing;

/// The source of a session's identifiers and resume bearers.
///
/// Each method names one purpose and takes fresh bytes from the source.
#[derive(Clone)]
pub struct SessionEntropy {
    source: Arc<dyn CredentialEntropy>,
}

impl SessionEntropy {
    pub fn new(source: Arc<dyn CredentialEntropy>) -> Self {
        Self { source }
    }

    /// The id of one client connection.
    pub fn connection_id(&self) -> Uuid {
        random_uuid(self.source.as_ref())
    }

    /// The resource the server assigns when a client binds without one
    /// (RFC 6120 resource binding and XEP-0386 Bind2).
    pub fn assigned_resource(&self) -> Uuid {
        random_uuid(self.source.as_ref())
    }

    /// The 32 random bytes of an XEP-0198 resume bearer. The client receives
    /// their base64url text; only its hash is stored.
    pub fn resume_bearer(&self) -> Zeroizing<[u8; 32]> {
        let mut bearer = Zeroizing::new([0_u8; 32]);
        self.source.fill(bearer.as_mut_slice());
        bearer
    }

    /// The row id of a durable SM session.
    pub fn sm_session_id(&self) -> Uuid {
        random_uuid(self.source.as_ref())
    }

    /// The token of one SM resume claim.
    pub fn claim_token(&self) -> Uuid {
        random_uuid(self.source.as_ref())
    }

    /// The token of one SM teardown lease batch.
    pub fn teardown_token(&self) -> Uuid {
        random_uuid(self.source.as_ref())
    }
}

impl Default for SessionEntropy {
    fn default() -> Self {
        Self::new(Arc::new(OsEntropy))
    }
}

impl fmt::Debug for SessionEntropy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SessionEntropy")
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Yields consecutive byte values, wrapping at 256, from `start`.
    struct Counting(Mutex<u8>);

    impl CredentialEntropy for Counting {
        fn fill(&self, bytes: &mut [u8]) {
            let mut next = self.0.lock().unwrap();
            for byte in bytes {
                *byte = *next;
                *next = next.wrapping_add(1);
            }
        }
    }

    fn counting(start: u8) -> SessionEntropy {
        SessionEntropy::new(Arc::new(Counting(Mutex::new(start))))
    }

    #[test]
    fn identifiers_are_version_4_uuids_drawn_in_order_from_the_source() {
        let entropy = counting(0);
        let first = entropy.sm_session_id();
        let second = entropy.claim_token();
        assert_eq!(first.get_version_num(), 4);
        assert_eq!(second.get_version_num(), 4);
        // Bytes 0..16, then 16..32, with the version and variant bits set.
        let mut expected = [0_u8; 16];
        for (index, byte) in expected.iter_mut().enumerate() {
            *byte = index as u8;
        }
        assert_eq!(
            first,
            uuid::Builder::from_random_bytes(expected).into_uuid()
        );
        for byte in &mut expected {
            *byte += 16;
        }
        assert_eq!(
            second,
            uuid::Builder::from_random_bytes(expected).into_uuid()
        );
    }

    #[test]
    fn the_resume_bearer_is_the_next_32_bytes_of_the_source() {
        let entropy = counting(7);
        let bearer = entropy.resume_bearer();
        let expected: Vec<u8> = (7_u8..39).collect();
        assert_eq!(bearer.as_slice(), expected.as_slice());
        // The next draw continues after the bearer.
        let next = entropy.teardown_token();
        assert_eq!(next.as_bytes()[0], 39);
    }

    #[test]
    fn the_default_source_draws_distinct_identifiers_and_debug_shows_none() {
        let entropy = SessionEntropy::default();
        assert_ne!(entropy.connection_id(), entropy.connection_id());
        assert_ne!(*entropy.resume_bearer(), *entropy.resume_bearer());
        assert_eq!(format!("{entropy:?}"), "SessionEntropy { .. }");
    }
}
