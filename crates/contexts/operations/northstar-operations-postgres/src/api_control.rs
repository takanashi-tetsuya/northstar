use anyhow::{Context, Result};
use hmac::{Hmac, Mac};
#[cfg(any(test, feature = "test-support"))]
pub use northstar_operations_core::api_mutations::{api_request_fingerprint, ApiPrincipalKind};
pub use northstar_operations_core::api_mutations::{IdempotencyRequest, IdempotentResponse};
use northstar_time::{DateTime, Utc};
use rand::RngCore;
use ring::aead;
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Row, Transaction};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroize;

mod acquire;
mod codec;
mod lease;

pub use acquire::{
    acquire_idempotency_in_tx, lookup_password_change_replay_in_tx, reserve_idempotency_in_tx,
    IDEMPOTENCY_RESERVATION_LEASE_SECONDS,
};
use codec::{
    decode_replay_envelope, encode_replay_envelope, open_replay, replay_aad, seal_replay,
    validate_request,
};
pub use lease::{
    abandon_idempotency_lease, abandon_idempotency_lease_fence_in_tx,
    abandon_idempotency_lease_in_tx, bind_idempotency_actor_in_tx, bind_idempotency_session_in_tx,
    cleanup_expired_idempotency, complete_idempotency_in_tx,
    complete_idempotency_with_resource_in_tx, mark_idempotency_guard_verified_fence_in_tx,
    mark_idempotency_guard_verified_in_tx, resume_idempotency_lease_fence_in_tx,
    resume_idempotency_lease_in_tx, resume_reserved_idempotency_lease_in_tx,
    yield_idempotency_lease, yield_idempotency_lease_in_tx,
};

type HmacSha256 = Hmac<Sha256>;

const MAX_IDEMPOTENCY_KEY_BYTES: usize = 200;
const MAX_REPLAY_BODY_BYTES: usize = 1024 * 1024;
const MAX_REPLAY_HEADERS_BYTES: usize = 8 * 1024;
pub const MAX_STARTED_PER_PRINCIPAL: i64 = 32;
pub const MAX_RECORDS_PER_PRINCIPAL: i64 = 128;
pub const MAX_GLOBAL_RECORDS: i64 = 100_000;
const STARTED_TTL_SECONDS: i64 = 5 * 60;
const ALLOWED_REPLAY_HEADERS: &[&str] = &[
    "cache-control",
    "content-type",
    "etag",
    "location",
    "retry-after",
    "www-authenticate",
];

struct ApiControlKey {
    id: String,
    scope_hmac: [u8; 32],
    fingerprint_hmac: [u8; 32],
    replay_aead: [u8; 32],
}

impl Drop for ApiControlKey {
    fn drop(&mut self) {
        self.scope_hmac.zeroize();
        self.fingerprint_hmac.zeroize();
        self.replay_aead.zeroize();
    }
}

/// Process keyring for REST idempotency scope digests and encrypted response
/// replay. Only opaque key identifiers and HMAC outputs reach PostgreSQL.
pub struct ApiControlKeyring {
    current: ApiControlKey,
    previous: Option<ApiControlKey>,
}

/// Keyed request identity passed to a purpose-bound REST command capability.
/// The HMAC keys and raw Idempotency-Key never reach PostgreSQL.
pub struct AdminCommandHashes {
    pub current_scope: [u8; 32],
    pub previous_scope: Option<[u8; 32]>,
    pub current_principal: [u8; 32],
    pub previous_principal: Option<[u8; 32]>,
    pub current_fingerprint: [u8; 32],
    pub previous_fingerprint: Option<[u8; 32]>,
    pub current_key_id: String,
}

pub struct SealedAdminReplay {
    pub key_id: String,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

pub struct AdminCommandReplayRecord<'a> {
    pub record_id: Uuid,
    pub request_id: Uuid,
    pub scope_hash: &'a [u8],
    pub fingerprint: &'a [u8],
    pub status: i16,
    pub key_id: &'a str,
    pub nonce: &'a [u8],
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, Copy)]
pub enum AdminCommandRoute {
    TlsReload,
    PanicDisconnect,
    Registration,
}

impl AdminCommandRoute {
    pub fn path(self) -> &'static str {
        match self {
            Self::TlsReload => "/api/v1/admin/tls/reload",
            Self::PanicDisconnect => "/api/v1/admin/panic_disconnect",
            Self::Registration => "/api/v1/admin/registration",
        }
    }

    pub fn target_scope(self) -> &'static [u8] {
        match self {
            Self::Registration => b"registration_closed",
            Self::TlsReload | Self::PanicDisconnect => b"",
        }
    }

    pub fn response_status(self) -> u16 {
        match self {
            Self::Registration => 200,
            Self::TlsReload | Self::PanicDisconnect => 202,
        }
    }
}

impl ApiControlKeyring {
    pub fn new(current: &[u8], previous: Option<&[u8]>) -> Result<Self> {
        anyhow::ensure!(
            (32..=4096).contains(&current.len()) && !current.contains(&0),
            "API control secret must contain 32 to 4096 bytes without NUL"
        );
        let current = ApiControlKey::derive(current)?;
        let previous = previous
            .map(|secret| {
                anyhow::ensure!(
                    (32..=4096).contains(&secret.len()) && !secret.contains(&0),
                    "previous API control secret must contain 32 to 4096 bytes without NUL"
                );
                ApiControlKey::derive(secret)
            })
            .transpose()?;
        if previous
            .as_ref()
            .is_some_and(|previous| previous.id == current.id)
        {
            anyhow::bail!("current and previous API control secrets must differ");
        }
        Ok(Self { current, previous })
    }

    fn scope_hashes(&self, request: &IdempotencyRequest<'_>) -> ([u8; 32], Option<[u8; 32]>) {
        (
            self.current.scope_hash(request),
            self.previous.as_ref().map(|key| key.scope_hash(request)),
        )
    }

    fn principal_hashes(&self, request: &IdempotencyRequest<'_>) -> ([u8; 32], Option<[u8; 32]>) {
        (
            self.current.principal_hash(request),
            self.previous
                .as_ref()
                .map(|key| key.principal_hash(request)),
        )
    }

    fn request_fingerprints(
        &self,
        request: &IdempotencyRequest<'_>,
    ) -> ([u8; 32], Option<[u8; 32]>) {
        (
            self.current.request_fingerprint(request),
            self.previous
                .as_ref()
                .map(|key| key.request_fingerprint(request)),
        )
    }

    fn key(&self, id: &str) -> Option<&ApiControlKey> {
        if self.current.id == id {
            Some(&self.current)
        } else {
            self.previous.as_ref().filter(|key| key.id == id)
        }
    }

    pub fn admin_command_hashes(
        &self,
        request: &IdempotencyRequest<'_>,
        route: AdminCommandRoute,
    ) -> Result<AdminCommandHashes> {
        validate_request(request)?;
        anyhow::ensure!(
            request.actor_id.is_some_and(|actor| {
                request.principal_scope == actor.as_bytes()
                    && request.capacity_scope == actor.as_bytes()
            }) && request.principal_kind.as_str() == "admin"
                && request.method == "POST"
                && request.route == route.path()
                && request.target_scope == route.target_scope(),
            "administrator command idempotency request has an invalid identity"
        );
        let (current_scope, previous_scope) = self.scope_hashes(request);
        let (current_principal, previous_principal) = self.principal_hashes(request);
        let (current_fingerprint, previous_fingerprint) = self.request_fingerprints(request);
        Ok(AdminCommandHashes {
            current_scope,
            previous_scope,
            current_principal,
            previous_principal,
            current_fingerprint,
            previous_fingerprint,
            current_key_id: self.current.id.clone(),
        })
    }

    pub fn open_admin_command_replay(
        &self,
        route: AdminCommandRoute,
        record: AdminCommandReplayRecord<'_>,
    ) -> Result<IdempotentResponse> {
        anyhow::ensure!(
            u16::try_from(record.status).ok() == Some(route.response_status()),
            "stored command status is invalid"
        );
        let scope_hash: &[u8; 32] = record
            .scope_hash
            .try_into()
            .context("stored command scope hash has invalid length")?;
        let fingerprint: &[u8; 32] = record
            .fingerprint
            .try_into()
            .context("stored command fingerprint has invalid length")?;
        let nonce: [u8; 12] = record
            .nonce
            .try_into()
            .context("stored command replay nonce has invalid length")?;
        let key = self
            .key(record.key_id)
            .context("command replay key is no longer configured")?;
        let mut ciphertext = record.ciphertext;
        open_replay(
            key,
            nonce,
            replay_aad(
                record.record_id,
                scope_hash,
                fingerprint,
                route.response_status(),
            ),
            &mut ciphertext,
        )?;
        let (headers, body) = decode_replay_envelope(&ciphertext)?;
        Ok(IdempotentResponse {
            request_id: record.request_id,
            status: route.response_status(),
            headers,
            body,
        })
    }

    pub fn seal_admin_command_response(
        &self,
        route: AdminCommandRoute,
        record_id: Uuid,
        scope_hash: &[u8; 32],
        fingerprint: &[u8; 32],
        headers: &BTreeMap<String, String>,
        body: &[u8],
    ) -> Result<SealedAdminReplay> {
        anyhow::ensure!(
            body.len() <= MAX_REPLAY_BODY_BYTES,
            "command replay body exceeds the database bound"
        );
        let mut nonce = [0_u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce);
        let mut ciphertext = encode_replay_envelope(headers, body)?;
        seal_replay(
            &self.current,
            nonce,
            replay_aad(record_id, scope_hash, fingerprint, route.response_status()),
            &mut ciphertext,
        )?;
        Ok(SealedAdminReplay {
            key_id: self.current.id.clone(),
            nonce,
            ciphertext,
        })
    }
}

impl ApiControlKey {
    fn derive(secret: &[u8]) -> Result<Self> {
        let scope_hmac = derive_subkey(secret, b"northstar/api-control/scope-hmac/v1")?;
        let fingerprint_hmac =
            derive_subkey(secret, b"northstar/api-control/request-fingerprint/v1")?;
        let replay_aead = derive_subkey(secret, b"northstar/api-control/replay-aead/v1")?;
        let digest = Sha256::digest(
            [
                b"northstar/api-control/key-id/v1\0".as_slice(),
                scope_hmac.as_slice(),
            ]
            .concat(),
        );
        let mut id = String::with_capacity(16);
        for byte in &digest[..8] {
            write!(&mut id, "{byte:02x}").expect("writing to String cannot fail");
        }
        Ok(Self {
            id,
            scope_hmac,
            fingerprint_hmac,
            replay_aead,
        })
    }

    fn scope_hash(&self, request: &IdempotencyRequest<'_>) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(&self.scope_hmac)
            .expect("HMAC-SHA-256 accepts a 32-byte key");
        for field in [
            request.principal_kind.as_str().as_bytes(),
            request.principal_scope,
            request.method.as_bytes(),
            request.route.as_bytes(),
            request.idempotency_key.as_bytes(),
        ] {
            mac.update(&(field.len() as u64).to_be_bytes());
            mac.update(field);
        }
        mac.finalize().into_bytes().into()
    }

    fn principal_hash(&self, request: &IdempotencyRequest<'_>) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(&self.scope_hmac)
            .expect("HMAC-SHA-256 accepts a 32-byte key");
        for field in [
            b"principal-capacity-v1".as_slice(),
            request.principal_kind.as_str().as_bytes(),
            request.capacity_scope,
        ] {
            mac.update(&(field.len() as u64).to_be_bytes());
            mac.update(field);
        }
        mac.finalize().into_bytes().into()
    }

    fn request_fingerprint(&self, request: &IdempotencyRequest<'_>) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(&self.fingerprint_hmac)
            .expect("HMAC-SHA-256 accepts a 32-byte key");
        for field in [
            b"request-fingerprint-v1".as_slice(),
            request.route.as_bytes(),
            request.target_scope,
            request.request_fingerprint.as_slice(),
        ] {
            mac.update(&(field.len() as u64).to_be_bytes());
            mac.update(field);
        }
        mac.finalize().into_bytes().into()
    }
}

fn derive_subkey(secret: &[u8], label: &[u8]) -> Result<[u8; 32]> {
    let mut mac = HmacSha256::new_from_slice(secret).context("invalid API control HMAC key")?;
    mac.update(label);
    Ok(mac.finalize().into_bytes().into())
}

#[derive(Debug)]
pub struct IdempotencyLease {
    pub record_id: Uuid,
    pub request_id: Uuid,
    /// True only when the exact request fingerprint previously satisfied its
    /// anti-abuse gate. This survives a worker crash so a consumed PoW nonce
    /// is not demanded a second time, while a merely reserved request can
    /// never bypass the gate after its lease is recovered.
    pub guard_verified: bool,
    completion_ttl_seconds: i64,
    lease_token: Uuid,
    scope_hash: [u8; 32],
    request_fingerprint: [u8; 32],
}

impl IdempotencyLease {
    pub fn lease_token(&self) -> Uuid {
        self.lease_token
    }
}

#[derive(Debug)]
pub enum IdempotencyAcquire {
    Acquired(IdempotencyLease),
    Replay(IdempotentResponse),
    FingerprintConflict,
    RotationConflict,
    ReplayInvalidated,
    Busy { retry_after_seconds: u64 },
    CapacityLimited { retry_after_seconds: u64 },
    InProgress { retry_after_seconds: u64 },
}

#[derive(Debug)]
pub enum IdempotencyReplayLookup {
    Miss,
    Replay(IdempotentResponse),
    FingerprintConflict,
    RotationConflict,
}

#[cfg(any(test, feature = "test-support"))]
impl ApiControlKeyring {
    /// The current key's opaque identifier, which database integration tests compare with stored rows.
    pub fn current_key_id(&self) -> &str {
        &self.current.id
    }

    /// The current key's fingerprint of a request, compared the same way.
    pub fn current_request_fingerprint(&self, request: &IdempotencyRequest<'_>) -> [u8; 32] {
        self.request_fingerprints(request).0
    }
}

#[cfg(test)]
#[path = "api_control_tests.rs"]
mod tests;
