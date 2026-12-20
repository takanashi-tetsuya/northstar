//! The stream credential of a bound session (migration 0240).
//!
//! After resource binding or an XEP-0198 resume, the authentication pool
//! records the digest of a fresh credential for the stream's live-session
//! lease. The credential itself stays here, in the connection's memory, and
//! is presented where the database must check that a live stream of the
//! acting account asked for an operation (today: XEP-0133 command sessions).

use super::{ProtocolSession, SessionHost};
use anyhow::Result;
use std::sync::{Arc, Mutex, PoisonError};

/// A credential as the connection holds it; cleared from memory on drop.
pub type StreamCredential = zeroize::Zeroizing<String>;

struct Issued {
    session_key: String,
    auth_generation: i64,
    credential: StreamCredential,
}

/// The credential issued for one binding, if any.
#[derive(Clone, Default)]
pub struct StreamCredentialSlot(Arc<Mutex<Option<Issued>>>);

impl StreamCredentialSlot {
    fn current(&self, session_key: &str, auth_generation: i64) -> Option<StreamCredential> {
        let slot = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        slot.as_ref()
            .filter(|issued| {
                issued.session_key == session_key && issued.auth_generation == auth_generation
            })
            .map(|issued| issued.credential.clone())
    }

    fn store(&self, session_key: &str, auth_generation: i64, credential: &StreamCredential) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(Issued {
            session_key: session_key.to_owned(),
            auth_generation,
            credential: credential.clone(),
        });
    }

    fn clear(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

impl std::fmt::Debug for StreamCredentialSlot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("StreamCredentialSlot(..)")
    }
}

impl<H: SessionHost> ProtocolSession<H> {
    /// The credential of the current binding, issued on first use when the
    /// binding has none yet. `None` when the stream is not bound or the
    /// authentication pool refused (for example, a replacement binding whose
    /// lease has not moved to this connection yet).
    pub async fn stream_credential(&self) -> Result<Option<StreamCredential>> {
        let (Some(account), Some(session_key)) =
            (self.authenticated.as_ref(), self.registered_key.as_deref())
        else {
            return Ok(None);
        };
        if let Some(credential) = self
            .stream_credential
            .current(session_key, account.auth_generation)
        {
            return Ok(Some(credential));
        }
        let issued = self
            .host
            .issue_stream_credential(
                self.connection_id,
                account.id,
                session_key,
                account.auth_generation,
            )
            .await?;
        match &issued {
            Some(credential) => {
                self.stream_credential
                    .store(session_key, account.auth_generation, credential);
            }
            None => self.stream_credential.clear(),
        }
        Ok(issued)
    }

    /// Ask for the credential right after a binding or resume commits. A
    /// failure only defers issuance to the first use.
    pub(crate) async fn issue_stream_credential_after_binding(&self) {
        self.stream_credential.clear();
        if let Err(error) = self.stream_credential().await {
            tracing::warn!(
                ?error,
                connection_id = %self.connection_id,
                "stream credential issuance failed; the next use retries"
            );
        }
    }
}
