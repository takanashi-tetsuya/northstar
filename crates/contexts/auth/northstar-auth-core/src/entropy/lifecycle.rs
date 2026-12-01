//! Identifiers and bearer secrets the account lifecycle allocates (C9-17).

use super::{random_uuid, CredentialEntropy, OsEntropy};
use std::fmt;
use std::sync::Arc;
use uuid::Uuid;

/// The source of the identifiers and bearer secrets the account lifecycle
/// allocates: new account ids, registration invitations and the nonces that
/// name a deletion finalizer's lease.
///
/// Each method names one purpose, so an owner test can fix what a repository
/// writes without reaching into its SQL. Every draw takes fresh bytes from
/// the source. The default source is [`OsEntropy`], the only production
/// source; identifiers, sequences and deadlines that SQL owns stay in SQL.
#[derive(Clone)]
pub struct LifecycleEntropy {
    source: Arc<dyn CredentialEntropy>,
}

impl LifecycleEntropy {
    pub fn new(source: Arc<dyn CredentialEntropy>) -> Self {
        Self { source }
    }

    /// The id of an account about to be registered.
    pub fn account_id(&self) -> Uuid {
        random_uuid(self.source.as_ref())
    }

    /// A new registration invitation: its id, then its bearer token, in the
    /// format of [`crate::new_session_token`].
    pub fn invitation(&self) -> NewInvitation {
        let id = random_uuid(self.source.as_ref());
        let token = crate::password::new_session_token_with(self.source.as_ref());
        NewInvitation { id, token }
    }

    /// The nonce naming one finalizer's lease on a deletion request.
    pub fn deletion_claim(&self) -> Uuid {
        random_uuid(self.source.as_ref())
    }
}

impl Default for LifecycleEntropy {
    fn default() -> Self {
        Self::new(Arc::new(OsEntropy))
    }
}

impl fmt::Debug for LifecycleEntropy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LifecycleEntropy")
            .finish_non_exhaustive()
    }
}

/// A registration invitation before it is stored. The token is shown to the
/// administrator once; only its hash is kept.
pub struct NewInvitation {
    pub id: Uuid,
    pub token: String,
}

impl fmt::Debug for NewInvitation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NewInvitation")
            .field("id", &self.id)
            .field("token", &"<redacted>")
            .finish()
    }
}
