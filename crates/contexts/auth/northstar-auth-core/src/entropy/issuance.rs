//! Identifiers and bearer secrets authentication issues (C8-17).

use super::{random_uuid, CredentialEntropy, OsEntropy};
use std::fmt;
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroizing;

/// The source of the identifiers and bearer secrets that a successful
/// authentication issues: FAST tokens, REST API sessions and the operation
/// id of a staged login epoch.
///
/// Each method names one purpose, so an owner test can fix what an adapter
/// stores without reaching into its SQL. Every draw takes fresh bytes from
/// the source. The default source is [`OsEntropy`], the only production
/// source; deadlines and sequences that SQL owns stay in SQL.
#[derive(Clone)]
pub struct IssuanceEntropy {
    source: Arc<dyn CredentialEntropy>,
}

impl IssuanceEntropy {
    pub fn new(source: Arc<dyn CredentialEntropy>) -> Self {
        Self { source }
    }

    /// A FAST token's row id, then the nonce its secret is derived from.
    pub fn fast_token(&self) -> NewFastToken {
        let id = random_uuid(self.source.as_ref());
        let mut nonce = Zeroizing::new([0_u8; 32]);
        self.source.fill(nonce.as_mut_slice());
        NewFastToken { id, nonce }
    }

    /// A REST API session: its id, then its bearer token, in the format of
    /// [`crate::new_session_token`].
    pub fn api_session(&self) -> NewApiSession {
        let id = random_uuid(self.source.as_ref());
        let token = crate::password::new_session_token_with(self.source.as_ref());
        NewApiSession { id, token }
    }

    /// The operation id naming one staged login epoch.
    pub fn epoch_stage(&self) -> Uuid {
        random_uuid(self.source.as_ref())
    }
}

impl Default for IssuanceEntropy {
    fn default() -> Self {
        Self::new(Arc::new(OsEntropy))
    }
}

impl fmt::Debug for IssuanceEntropy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IssuanceEntropy")
            .finish_non_exhaustive()
    }
}

/// The random parts of a FAST token before it is stored. The token itself
/// is derived from them under the server's FAST secret; only its hash is
/// kept.
pub struct NewFastToken {
    pub id: Uuid,
    pub nonce: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for NewFastToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NewFastToken")
            .field("id", &self.id)
            .field("nonce", &"<redacted>")
            .finish()
    }
}

/// A REST API session before it is stored. The token is returned to the
/// client once; only its hash is kept.
pub struct NewApiSession {
    pub id: Uuid,
    pub token: String,
}

impl fmt::Debug for NewApiSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NewApiSession")
            .field("id", &self.id)
            .field("token", &"<redacted>")
            .finish()
    }
}
