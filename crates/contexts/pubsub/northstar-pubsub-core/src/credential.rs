//! The stream credential that proves a PEP or PubSub actor.

/// The stream credential (migration 0240) of a local actor's own stream,
/// presented with a PEP or PubSub change so PostgreSQL can check that a live
/// stream of that account asked for it (migration 0244). It never appears in
/// `Debug` output, serialized data or logs, and is cleared from memory on
/// drop.
#[derive(Clone)]
pub struct PubSubActorCredential(std::sync::Arc<zeroize::Zeroizing<String>>);

impl PubSubActorCredential {
    pub fn new(credential: zeroize::Zeroizing<String>) -> Self {
        Self(std::sync::Arc::new(credential))
    }

    /// Takes ownership of a credential string, which is cleared on drop.
    pub fn from_secret(credential: String) -> Self {
        Self::new(zeroize::Zeroizing::new(credential))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl std::fmt::Debug for PubSubActorCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PubSubActorCredential(..)")
    }
}

impl PartialEq for PubSubActorCredential {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for PubSubActorCredential {}

/// The credential to present for an optional credential, as a SQL argument.
pub fn presented_credential(credential: Option<&PubSubActorCredential>) -> Option<&str> {
    credential.map(PubSubActorCredential::as_str)
}
