//! The REST bearer session as other contexts see it.

use sha2::{Digest, Sha256};
use std::fmt;
use uuid::Uuid;

/// Verifier-free identity/status projection for REST bearer authorization.
/// Password and SCRAM material is structurally absent, so ordinary API
/// requests cannot accidentally retain reusable credential verifiers.
#[derive(Clone, Debug)]
pub struct ApiPrincipal {
    pub id: Uuid,
    pub username: String,
    pub display_name: Option<String>,
    pub is_admin: bool,
    pub auth_generation: i64,
}

pub struct ApiReadAuthority<'a> {
    pub user_id: Uuid,
    pub auth_generation: i64,
    pub session_token: &'a str,
}

/// The SHA-256 digest of a presented bearer token: the fixed-width form in
/// which the database keeps and compares bearer tokens (C8-16). `Debug`
/// hides the bytes, since the digest is what finds the session.
#[derive(Clone, Copy)]
pub struct BearerDigest([u8; 32]);

impl BearerDigest {
    pub fn of(token: &str) -> Self {
        Self(Sha256::digest(token.as_bytes()).into())
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for BearerDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BearerDigest(<redacted>)")
    }
}

#[cfg(test)]
mod tests;
