//! What a credential commit leaves behind for the frame that requested it.

use northstar_time::{DateTime, Utc};
use uuid::Uuid;
use zeroize::Zeroizing;

pub struct IssuedFastToken {
    pub token: Zeroizing<String>,
    pub expires_at: DateTime<Utc>,
}

impl std::fmt::Debug for IssuedFastToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IssuedFastToken")
            .field("token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// The exact account incarnation an authentication was admitted under.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthenticationFence {
    pub user_id: Uuid,
    pub auth_generation: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct StagedLoginEpoch {
    pub operation_id: Uuid,
    pub connection_id: Uuid,
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub auth_generation: i64,
    pub epoch: i64,
}

impl std::fmt::Debug for StagedLoginEpoch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StagedLoginEpoch")
            .field("operation_id", &self.operation_id)
            .field("connection_id", &self.connection_id)
            .field("user_id", &self.user_id)
            .field("device_id", &self.device_id)
            .field("auth_generation", &self.auth_generation)
            .field("epoch", &self.epoch)
            .finish()
    }
}

/// Durable proof that FAST side effects committed. The issued bearer can be
/// consumed exactly once for the SASL2 success XML; the staged login epoch is
/// published only by the transport-success callback.
///
/// A bound continuation carries the account incarnation phase two admitted,
/// in its binding or, for an inline resume, as `resumed_authority`, so the
/// transport-success publication rechecks it even without a device stage
/// (C8-02). Only an unbound continuation publishes without SQL.
pub struct CredentialCommitReceipt {
    publication_identity: Uuid,
    issued_fast: Option<IssuedFastToken>,
    staged_login_epoch: Option<StagedLoginEpoch>,
    binding_publication: Option<BindingPublication>,
    resumed_authority: Option<AuthenticationFence>,
}

#[derive(Clone, Eq, PartialEq)]
pub struct BindingPublication {
    pub connection_id: Uuid,
    pub user_id: Uuid,
    /// The account generation phase two finalized the binding under.
    pub auth_generation: i64,
    pub full_jid: String,
    pub lease_seconds: u64,
}

impl BindingPublication {
    pub fn fence(&self) -> AuthenticationFence {
        AuthenticationFence {
            user_id: self.user_id,
            auth_generation: self.auth_generation,
        }
    }
}

impl std::fmt::Debug for BindingPublication {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BindingPublication")
            .field("connection_id", &self.connection_id)
            .field("user_id", &self.user_id)
            .field("auth_generation", &self.auth_generation)
            .field("full_jid", &self.full_jid)
            .field("lease_seconds", &self.lease_seconds)
            .finish()
    }
}

impl std::fmt::Debug for CredentialCommitReceipt {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CredentialCommitReceipt")
            .field(
                "issued_fast",
                &self.issued_fast.as_ref().map(|_| "[REDACTED]"),
            )
            .field("staged_login_epoch", &self.staged_login_epoch)
            .field("binding_publication", &self.binding_publication)
            .field("resumed_authority", &self.resumed_authority)
            .finish()
    }
}

impl CredentialCommitReceipt {
    pub fn publication_identity(&self) -> Uuid {
        self.publication_identity
    }
    pub fn staged_login_epoch(&self) -> Option<StagedLoginEpoch> {
        self.staged_login_epoch
    }
    pub fn binding_publication(&self) -> Option<&BindingPublication> {
        self.binding_publication.as_ref()
    }
    pub fn resumed_authority(&self) -> Option<AuthenticationFence> {
        self.resumed_authority
    }
    /// The account incarnation a bound continuation must still match when
    /// it publishes, if the receipt carries no device stage that checks it.
    pub fn bound_authority(&self) -> Option<AuthenticationFence> {
        self.binding_publication
            .as_ref()
            .map(BindingPublication::fence)
            .or(self.resumed_authority)
    }
    /// Whether transport-success publication needs a database transaction.
    pub fn requires_publication(&self) -> bool {
        self.staged_login_epoch.is_some()
            || self.binding_publication.is_some()
            || self.resumed_authority.is_some()
    }

    pub fn new(
        issued_fast: Option<IssuedFastToken>,
        staged_login_epoch: Option<StagedLoginEpoch>,
        binding_publication: Option<BindingPublication>,
    ) -> Self {
        Self {
            publication_identity: Uuid::new_v4(),
            issued_fast,
            staged_login_epoch,
            binding_publication,
            resumed_authority: None,
        }
    }

    /// The receipt of an inline stream-management resume admitted under
    /// `authority`.
    pub fn resumed(
        issued_fast: Option<IssuedFastToken>,
        staged_login_epoch: Option<StagedLoginEpoch>,
        authority: AuthenticationFence,
    ) -> Self {
        Self {
            resumed_authority: Some(authority),
            ..Self::new(issued_fast, staged_login_epoch, None)
        }
    }

    pub fn take_issued_fast(&mut self) -> Option<IssuedFastToken> {
        self.issued_fast.take()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FastTokenIssue {
    pub device_id: Uuid,
    pub mechanism: crate::fast::FastMechanism,
    pub ttl_days: i64,
    pub strong_reauth_max_days: i64,
    pub inherited_chain: Option<(DateTime<Utc>, DateTime<Utc>)>,
}

/// The FAST token one verified proof selected (C8-03): the exact row its
/// finalization may promote or revoke, and the device whose FAST gate
/// serializes that finalization with the device's other FAST writers.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct VerifiedFastToken {
    pub id: Uuid,
    pub device_id: Uuid,
    /// The slot the token occupied when its proof verified.
    pub slot: crate::fast::FastTokenSlot,
}

impl std::fmt::Debug for VerifiedFastToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VerifiedFastToken")
            .field("id", &"[REDACTED]")
            .field("device_id", &self.device_id)
            .field("slot", &self.slot)
            .finish()
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FastCommitPlan {
    pub token: Option<VerifiedFastToken>,
    pub invalidate: bool,
    pub issue: Option<FastTokenIssue>,
}

#[derive(Debug)]
pub enum AuthenticationResult<T> {
    Authenticated(T),
    UnknownCredentials,
    Disabled,
    StaleGeneration,
    ExpiredCredentials,
    ReplayedCredentials,
    IntegrityFailure,
    BackendFailure(anyhow::Error),
}

#[cfg(test)]
mod tests;
