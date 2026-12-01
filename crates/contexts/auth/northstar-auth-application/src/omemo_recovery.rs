//! One-time OMEMO transfer lifecycle and source completion capabilities.
use anyhow::Result;
use northstar_time::{DateTime, Utc};
use uuid::Uuid;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OmemoRecoveryTransfer {
    pub id: Uuid,
    pub user_id: Uuid,
    pub generation: i64,
    pub source_device_id: i64,
    pub package_sha256: Option<[u8; 32]>,
    pub state: String,
    pub consumer_commitment: Option<[u8; 32]>,
    pub consumed_auth_generation: Option<i64>,
    pub created_at: DateTime<Utc>,
    pub prepared_at: Option<DateTime<Utc>>,
    pub consumed_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub expired: bool,
}

impl OmemoRecoveryTransfer {
    /// The state reported for this row, judged at the database time the row
    /// was read (`expired`).
    pub fn observed_state(&self) -> &str {
        observed_recovery_state(&self.state, self.expired, self.revoked_at, self.expires_at)
    }
}

/// The state a client observes for a stored recovery transfer (C9-13, C9-14).
///
/// `expired` is the transfer deadline judged at one database time sampled by
/// the read. An active row past its deadline reads `expired`. A revocation
/// committed at or after the deadline also reads `expired`: the expiry sweep,
/// the inline expiry of a mutation and an explicit revocation of an
/// unswept expired row all store `revoked` at or after the deadline, so the
/// reported state does not depend on whether or by whom the row was swept.
/// Only a revocation before the deadline reads `revoked`.
pub fn observed_recovery_state(
    stored: &str,
    expired: bool,
    revoked_at: Option<DateTime<Utc>>,
    expires_at: DateTime<Utc>,
) -> &str {
    match stored {
        "preparing" | "prepared" if expired => "expired",
        "revoked" if revoked_at.is_some_and(|revoked_at| revoked_at >= expires_at) => "expired",
        other => other,
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OmemoRecoveryAuthority {
    pub next_generation: i64,
    pub latest_consumed_generation: i64,
    pub latest_consumed_transfer_id: Option<Uuid>,
    pub latest_consumer_commitment: Option<[u8; 32]>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OmemoRecoveryPollStatus {
    pub generation: i64,
    pub state: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PrepareOmemoRecovery {
    Prepared(OmemoRecoveryTransfer),
    Replay(OmemoRecoveryTransfer),
    Conflict,
    Unauthorized,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SealOmemoRecovery {
    Sealed(OmemoRecoveryTransfer),
    Replay(OmemoRecoveryTransfer),
    Missing,
    Expired,
    Conflict,
    Unauthorized,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConsumeOmemoRecovery {
    Consumed(OmemoRecoveryTransfer),
    /// The historical receipt of an exact earlier consume (C9-15). It is
    /// returned even after a newer generation was consumed, allocates
    /// nothing and revokes nothing, and does not assert that this transfer
    /// is current: callers wanting current state read the recovery
    /// authority.
    Replay(OmemoRecoveryTransfer),
    Missing,
    Expired,
    Conflict,
    Unauthorized,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevokeOmemoRecovery {
    Revoked,
    Replay,
    Missing,
    Conflict,
    Unauthorized,
}

pub struct PrepareOmemoRecoveryRequest<'a> {
    pub user_id: Uuid,
    pub canonical_account: &'a str,
    pub expected_auth_generation: i64,
    pub presented_session: &'a str,
    pub transfer_id: Uuid,
    pub source_device_id: i64,
    pub poll_secret: &'a [u8; 32],
}

pub struct ConsumeOmemoRecoveryRequest<'a> {
    pub user_id: Uuid,
    pub canonical_account: &'a str,
    pub expected_auth_generation: i64,
    pub presented_session: &'a str,
    pub transfer_id: Uuid,
    pub consumer_secret: &'a [u8; 32],
    pub package_sha256: &'a [u8; 32],
}

pub struct OmemoRecoveryActor<'a> {
    pub user_id: Uuid,
    pub auth_generation: i64,
    pub session_token: &'a str,
}

pub enum OmemoRecoveryRead<T> {
    Authorized(T),
    Unauthorized,
}

pub trait OmemoRecoveryRepository: Send + Sync {
    fn prepare(
        &self,
        request: PrepareOmemoRecoveryRequest<'_>,
    ) -> impl std::future::Future<Output = Result<PrepareOmemoRecovery>> + Send;
    fn seal(
        &self,
        actor: OmemoRecoveryActor<'_>,
        transfer_id: Uuid,
        digest: &[u8; 32],
    ) -> impl std::future::Future<Output = Result<SealOmemoRecovery>> + Send;
    fn consume(
        &self,
        request: ConsumeOmemoRecoveryRequest<'_>,
    ) -> impl std::future::Future<Output = Result<ConsumeOmemoRecovery>> + Send;
    fn revoke(
        &self,
        actor: OmemoRecoveryActor<'_>,
        transfer_id: Uuid,
    ) -> impl std::future::Future<Output = Result<RevokeOmemoRecovery>> + Send;
    fn transfer(
        &self,
        actor: OmemoRecoveryActor<'_>,
        transfer_id: Uuid,
    ) -> impl std::future::Future<Output = Result<OmemoRecoveryRead<Option<OmemoRecoveryTransfer>>>> + Send;
    fn authority(
        &self,
        actor: OmemoRecoveryActor<'_>,
    ) -> impl std::future::Future<Output = Result<OmemoRecoveryRead<OmemoRecoveryAuthority>>> + Send;
}

#[derive(Clone)]
pub struct OmemoRecoveryService<R> {
    repository: R,
}
impl<R: OmemoRecoveryRepository> OmemoRecoveryService<R> {
    pub fn new(repository: R) -> Self {
        Self { repository }
    }
    pub async fn prepare(
        &self,
        request: PrepareOmemoRecoveryRequest<'_>,
    ) -> Result<PrepareOmemoRecovery> {
        self.repository.prepare(request).await
    }
    pub async fn seal(
        &self,
        actor: OmemoRecoveryActor<'_>,
        transfer_id: Uuid,
        digest: &[u8; 32],
    ) -> Result<SealOmemoRecovery> {
        self.repository.seal(actor, transfer_id, digest).await
    }
    pub async fn consume(
        &self,
        request: ConsumeOmemoRecoveryRequest<'_>,
    ) -> Result<ConsumeOmemoRecovery> {
        self.repository.consume(request).await
    }
    pub async fn revoke(
        &self,
        actor: OmemoRecoveryActor<'_>,
        transfer_id: Uuid,
    ) -> Result<RevokeOmemoRecovery> {
        self.repository.revoke(actor, transfer_id).await
    }
    pub async fn transfer(
        &self,
        actor: OmemoRecoveryActor<'_>,
        transfer_id: Uuid,
    ) -> Result<OmemoRecoveryRead<Option<OmemoRecoveryTransfer>>> {
        self.repository.transfer(actor, transfer_id).await
    }
    pub async fn authority(
        &self,
        actor: OmemoRecoveryActor<'_>,
    ) -> Result<OmemoRecoveryRead<OmemoRecoveryAuthority>> {
        self.repository.authority(actor).await
    }
}

pub trait OmemoRecoveryPollRepository: Send + Sync {
    fn poll(
        &self,
        domain: &str,
        transfer_id: Uuid,
        poll_secret: &[u8; 32],
    ) -> impl std::future::Future<Output = Result<Option<OmemoRecoveryPollStatus>>> + Send;
}
#[derive(Clone)]
pub struct OmemoRecoveryPollService<R> {
    repository: R,
}
impl<R: OmemoRecoveryPollRepository> OmemoRecoveryPollService<R> {
    pub fn new(repository: R) -> Self {
        Self { repository }
    }
    pub async fn poll(
        &self,
        domain: &str,
        transfer_id: Uuid,
        poll_secret: &[u8; 32],
    ) -> Result<Option<OmemoRecoveryPollStatus>> {
        self.repository.poll(domain, transfer_id, poll_secret).await
    }
}

#[cfg(test)]
mod tests;
