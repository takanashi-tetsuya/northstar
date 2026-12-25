//! The durable federation admission contract: what a caller asks the outbox to
//! accept, and the typed answer it gets back.

/// How the outbox treats a durable message's XEP-0359 identity. Only
/// `<message/>` stanzas are ever stamped; IQ and presence pass unchanged
/// whatever the identity says.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FederationStanzaIdentity {
    /// The outbox row id becomes the sender authority's `stanza-id`, and any
    /// other id claiming the sender's domain is removed. Personal messages and
    /// everything without an archive of its own.
    ServerAssigned,
    /// The sender authority (a room or channel) already assigned its archive
    /// id: keep that `stanza-id`, remove other ids claiming its domain, and
    /// stamp the row id only when the authority's id is missing.
    Preassigned,
    /// Error replies and bounces: remove ids claiming the sender's domain and
    /// add none.
    Unstamped,
}

/// Whose demand a stanza answers, which decides how much of the outbox it may
/// use; see [`crate::S2sOutboxPolicy::within`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum OutboxBudget {
    /// A local user or this server itself.
    #[default]
    Local,
    /// A delivery to others that somebody on another server caused, such as a
    /// room message or an invitation.
    PeerDelivery,
    /// An answer to a peer, or a question that its stanza raised.
    PeerReply,
}

impl OutboxBudget {
    /// The budget of a delivery that `sender` caused.
    pub fn for_sender(sender: &str, local_domain: &str) -> Self {
        let is_local = northstar_xmpp_types::jid::CanonicalJid::parse(sender)
            .is_ok_and(|sender| sender.domainpart() == local_domain);
        if is_local {
            Self::Local
        } else {
            Self::PeerDelivery
        }
    }
}

/// One stanza a caller asks the durable federation outbox to accept.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FederationAdmission {
    pub target_domain: String,
    pub stanza: String,
    /// The local entity a delivery failure is reflected to, if any.
    pub bounce_to: Option<String>,
    pub identity: FederationStanzaIdentity,
    pub budget: OutboxBudget,
}

impl FederationAdmission {
    /// A stanza whose message identity, if any, the outbox assigns.
    pub fn server_assigned(target_domain: impl Into<String>, stanza: String) -> Self {
        Self::with_identity(
            target_domain,
            stanza,
            FederationStanzaIdentity::ServerAssigned,
        )
    }

    /// A room or channel copy that already carries its archive identity.
    pub fn preassigned(target_domain: impl Into<String>, stanza: String) -> Self {
        Self::with_identity(target_domain, stanza, FederationStanzaIdentity::Preassigned)
    }

    /// An error reply or bounce, which never gains an identity.
    pub fn unstamped(target_domain: impl Into<String>, stanza: String) -> Self {
        Self::with_identity(target_domain, stanza, FederationStanzaIdentity::Unstamped)
    }

    fn with_identity(
        target_domain: impl Into<String>,
        stanza: String,
        identity: FederationStanzaIdentity,
    ) -> Self {
        Self {
            target_domain: target_domain.into(),
            stanza,
            bounce_to: None,
            identity,
            budget: OutboxBudget::Local,
        }
    }

    /// Reflect a delivery failure to `bounce_to`.
    pub fn bounce_to(mut self, bounce_to: impl Into<String>) -> Self {
        self.bounce_to = Some(bounce_to.into());
        self
    }

    /// Admit the stanza within `budget` instead of that of a local sender.
    pub fn budget(mut self, budget: OutboxBudget) -> Self {
        self.budget = budget;
        self
    }
}

/// Why the outbox refused a stanza.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FederationAdmissionRejection {
    /// The outbox as a whole has no room; retrying later may work.
    QuotaExceeded,
    /// The queue to the target domain has no room, for example because nobody
    /// answers there. Other domains are not affected.
    DomainQuotaExceeded,
    /// The stanza, its target or its bounce address can never be admitted.
    Invalid,
    /// The outbox could not be reached.
    Unavailable,
}

impl std::fmt::Display for FederationAdmissionRejection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::QuotaExceeded => "federation outbox capacity exhausted",
            Self::DomainQuotaExceeded => "federation outbox capacity of the domain exhausted",
            Self::Invalid => "federation stanza cannot be admitted",
            Self::Unavailable => "federation outbox unavailable",
        })
    }
}

impl FederationAdmissionRejection {
    /// Classify an enqueue error: capacity and content errors are typed, and
    /// anything else means the outbox was unreachable.
    pub fn classify(error: &anyhow::Error) -> Self {
        if let Some(capacity) = error.downcast_ref::<crate::S2sOutboxCapacityExceeded>() {
            match capacity {
                crate::S2sOutboxCapacityExceeded::Global => Self::QuotaExceeded,
                crate::S2sOutboxCapacityExceeded::PerDomain => Self::DomainQuotaExceeded,
            }
        } else if error.is::<S2sOutboxInvalidAdmission>() {
            Self::Invalid
        } else {
            Self::Unavailable
        }
    }
}

/// The outcome of one admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum FederationAdmissionOutcome {
    Admitted,
    Rejected(FederationAdmissionRejection),
}

impl FederationAdmissionOutcome {
    pub const fn is_admitted(self) -> bool {
        matches!(self, Self::Admitted)
    }
}

/// An admission refused because of its own content; never retried.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct S2sOutboxInvalidAdmission(pub &'static str);

impl std::fmt::Display for S2sOutboxInvalidAdmission {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for S2sOutboxInvalidAdmission {}
