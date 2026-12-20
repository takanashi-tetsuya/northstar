//! One-time issuance grants from the authentication login (migration 0239).
//!
//! The runtime login cannot store an API session, a FAST token or new SCRAM
//! verifiers on its own: each capability consumes a grant that only the
//! separate `northstar_auth` login can issue, bound to the purpose, the
//! account, its generation and the SHA-256 digest of the exact material.

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// What a grant allows its consumer to write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrantPurpose {
    ApiSession,
    FastToken,
    ScramUpgrade,
    /// Migration 0242: one registration of a new account id and username.
    Registration,
}

impl GrantPurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ApiSession => "api_session",
            Self::FastToken => "fast_token",
            Self::ScramUpgrade => "scram_upgrade",
            Self::Registration => "registration",
        }
    }
}

/// Where issuance grants come from.
///
/// Production holds the dedicated `northstar_auth` pool. The loopback
/// development mode and the database tests, where one login executes every
/// capability partition, issue the grant on the caller's own connection.
/// The runtime login cannot execute the issuing capability, so a production
/// process that was handed [`AuthIssuer::same_connection`] fails closed.
#[derive(Clone, Default)]
pub struct AuthIssuer {
    pool: Option<PgPool>,
}

impl AuthIssuer {
    pub fn dedicated(pool: PgPool) -> Self {
        Self { pool: Some(pool) }
    }

    pub fn same_connection() -> Self {
        Self { pool: None }
    }

    /// Issue one grant, or `None` when the authentication login refused it
    /// (unknown, disabled or stale account, or too many live grants).
    ///
    /// The dedicated pool issues on its own connection while `tx` stays
    /// open. The capability takes no lock that `tx` could hold, so the two
    /// connections never wait for each other.
    pub async fn grant_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        purpose: GrantPurpose,
        user_id: Uuid,
        expected_auth_generation: i64,
        material_digest: &[u8],
    ) -> Result<Option<Uuid>> {
        let query =
            sqlx::query_scalar::<_, Option<Uuid>>("SELECT northstar_auth_grant_issue($1,$2,$3,$4)")
                .bind(purpose.as_str())
                .bind(user_id)
                .bind(expected_auth_generation)
                .bind(material_digest);
        let issued = match &self.pool {
            Some(pool) => query.fetch_one(pool).await,
            None => query.fetch_one(&mut **tx).await,
        };
        issued.with_context(|| format!("authentication grant for {} failed", purpose.as_str()))
    }

    /// Issue a registration grant for this new account id and username
    /// (migration 0242), or `None` when the authentication login refused it:
    /// the id or username is taken, registration is closed, or too many
    /// registrations are in flight. Like [`AuthIssuer::grant_in_tx`], the
    /// dedicated pool never waits for a lock `tx` holds.
    pub async fn registration_grant_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        account_id: Uuid,
        username: &str,
        material_digest: &[u8],
    ) -> Result<Option<Uuid>> {
        let query = sqlx::query_scalar::<_, Option<Uuid>>(
            "SELECT northstar_auth_registration_grant_issue($1,$2,$3)",
        )
        .bind(account_id)
        .bind(username)
        .bind(material_digest);
        let issued = match &self.pool {
            Some(pool) => query.fetch_one(pool).await,
            None => query.fetch_one(&mut **tx).await,
        };
        issued.context("authentication grant for registration failed")
    }

    /// Set the deployment's registration policy (migration 0242): whether an
    /// invitation is required and the hourly public registration limit. Only
    /// the authentication login may change it, so each node applies its
    /// configuration here at startup. Returns whether the stored policy
    /// changed. `fallback` runs the call where there is no dedicated pool
    /// (explicit unsafe development and the database tests).
    pub async fn apply_registration_policy(
        &self,
        fallback: &PgPool,
        invitation_required: bool,
        rate_per_hour: u32,
    ) -> Result<bool> {
        let rate_per_hour =
            i32::try_from(rate_per_hour).context("registration rate per hour is out of range")?;
        let query = sqlx::query_scalar::<_, Option<bool>>(
            "SELECT northstar_registration_policy_apply($1,$2)",
        )
        .bind(invitation_required)
        .bind(rate_per_hour);
        let applied = match &self.pool {
            Some(pool) => query.fetch_one(pool).await,
            None => query.fetch_one(fallback).await,
        }
        .context("registration policy could not be applied")?;
        applied.context("registration policy was refused as invalid")
    }
}

/// Stream credentials (migration 0240): the authentication login records the
/// digest of a fresh credential for a stream's live-session lease, and the
/// runtime may only forget the credential of a stream that disconnected.
#[derive(Clone)]
pub struct StreamCredentialAuthority {
    issuer: AuthIssuer,
    runtime: PgPool,
}

impl StreamCredentialAuthority {
    /// `runtime` is the primary pool. It issues only in explicit unsafe
    /// development, where the issuer has no pool of its own.
    pub fn new(issuer: AuthIssuer, runtime: PgPool) -> Self {
        Self { issuer, runtime }
    }

    /// Issue a credential for the live lease of exactly this connection,
    /// account and full JID, or `None` when the authentication login refused
    /// (no live lease, a stale generation or a disabled account). `full_jid`
    /// is the stream's canonical session key, as the lease stores it. The
    /// credential is returned once; only its digest is stored.
    pub async fn issue(
        &self,
        connection_id: Uuid,
        user_id: Uuid,
        full_jid: &str,
        expected_auth_generation: i64,
    ) -> Result<Option<zeroize::Zeroizing<String>>> {
        let credential = zeroize::Zeroizing::new(northstar_auth_core::new_session_token());
        let digest = northstar_auth_core::token_hash(credential.as_str());
        let query = sqlx::query_scalar::<_, bool>(
            "SELECT northstar_stream_credential_issue($1,$2,$3,$4,$5)",
        )
        .bind(connection_id)
        .bind(user_id)
        .bind(full_jid)
        .bind(expected_auth_generation)
        .bind(&digest[..]);
        let issued = match &self.issuer.pool {
            Some(pool) => query.fetch_one(pool).await,
            None => query.fetch_one(&self.runtime).await,
        }
        .context("stream credential issuance failed")?;
        Ok(issued.then_some(credential))
    }

    /// Forget the credential of a stream that disconnected.
    pub async fn revoke(&self, connection_id: Uuid) -> Result<bool> {
        sqlx::query_scalar("SELECT northstar_stream_credential_revoke($1)")
            .bind(connection_id)
            .fetch_one(&self.runtime)
            .await
            .context("stream credential revocation failed")
    }
}

impl std::fmt::Debug for StreamCredentialAuthority {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StreamCredentialAuthority")
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for AuthIssuer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthIssuer")
            .field("dedicated", &self.pool.is_some())
            .finish()
    }
}

/// One SCRAM verifier: salt, iteration count, stored key and server key.
pub type ScramVerifierParts<'a> = (&'a [u8], i32, &'a [u8], &'a [u8]);

/// The SCRAM verifier set a `scram_upgrade` grant is bound to: the same
/// bytes `northstar_user_apply_login` (migration 0239) hashes in the database.
pub fn scram_verifier_digest(
    sha256: ScramVerifierParts<'_>,
    sha1: Option<ScramVerifierParts<'_>>,
) -> [u8; 32] {
    fn field(hasher: &mut Sha256, value: &[u8]) {
        let length = i32::try_from(value.len()).unwrap_or(i32::MAX);
        hasher.update(length.to_be_bytes());
        hasher.update(value);
    }
    let mut hasher = Sha256::new();
    hasher.update(b"northstar/scram-verifiers/v1");
    let (salt, iterations, stored_key, server_key) = sha256;
    field(&mut hasher, salt);
    hasher.update(iterations.to_be_bytes());
    field(&mut hasher, stored_key);
    field(&mut hasher, server_key);
    match sha1 {
        None => hasher.update([0_u8]),
        Some((salt, iterations, stored_key, server_key)) => {
            hasher.update([1_u8]);
            field(&mut hasher, salt);
            hasher.update(iterations.to_be_bytes());
            field(&mut hasher, stored_key);
            field(&mut hasher, server_key);
        }
    }
    hasher.finalize().into()
}

/// The material a `registration` grant is bound to: the username, the
/// password hash and the SCRAM verifier digest above, each variable field
/// with its length. `northstar_registration_material_digest` (migration 0242)
/// computes the same bytes in the database.
pub fn registration_digest(
    username: &str,
    password_hash: &str,
    sha256: ScramVerifierParts<'_>,
    sha1: Option<ScramVerifierParts<'_>>,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"northstar/registration/v1");
    for field in [username.as_bytes(), password_hash.as_bytes()] {
        let length = i32::try_from(field.len()).unwrap_or(i32::MAX);
        hasher.update(length.to_be_bytes());
        hasher.update(field);
    }
    hasher.update(scram_verifier_digest(sha256, sha1));
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_registration_digest_binds_the_username_and_the_password_hash() {
        let verifiers = (&[1_u8; 16][..], 4096, &[2_u8; 32][..], &[3_u8; 32][..]);
        let base = registration_digest("alice", "$argon2id$a", verifiers, None);
        assert_ne!(
            base,
            registration_digest("alicf", "$argon2id$a", verifiers, None)
        );
        assert_ne!(
            base,
            registration_digest("alice", "$argon2id$b", verifiers, None)
        );
        // The length prefix keeps the boundary between the two fields.
        assert_ne!(
            base,
            registration_digest("alice$", "argon2id$a", verifiers, None)
        );
        assert_ne!(
            base,
            registration_digest(
                "alice",
                "$argon2id$a",
                (&[1_u8; 16][..], 4097, &[2_u8; 32][..], &[3_u8; 32][..]),
                None
            )
        );
    }

    #[test]
    fn the_optional_sha1_set_changes_the_digest() {
        let base = scram_verifier_digest((&[1; 16], 4096, &[2; 32], &[3; 32]), None);
        let with_sha1 = scram_verifier_digest(
            (&[1; 16], 4096, &[2; 32], &[3; 32]),
            Some((&[4; 16], 4096, &[5; 20], &[6; 20])),
        );
        assert_ne!(base, with_sha1);
        assert_ne!(
            base,
            scram_verifier_digest((&[1; 16], 4097, &[2; 32], &[3; 32]), None)
        );
    }

    #[test]
    fn debug_output_names_only_the_mode() {
        assert_eq!(
            format!("{:?}", AuthIssuer::same_connection()),
            "AuthIssuer { dedicated: false }"
        );
    }
}
