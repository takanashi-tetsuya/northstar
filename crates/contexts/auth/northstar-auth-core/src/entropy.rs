//! The entropy credential operations consume (C8-17).
//!
//! Salts, SCRAM nonces and bearer tokens are drawn from a
//! [`CredentialEntropy`] the caller passes to a `*_with` function. Production
//! uses [`OsEntropy`], the operating system CSPRNG, which the functions
//! without a source still draw from; tests pass a fixed source to make the
//! derived material reproducible. Wire formats and distributions are the
//! same for every source: only where the bytes come from changes.
//! [`LifecycleEntropy`] names the identifiers and bearer secrets the account
//! lifecycle allocates from such a source (C9-17), and [`IssuanceEntropy`]
//! the ones a successful authentication issues (C8-17).

use rand::RngCore;
use uuid::Uuid;
use zeroize::Zeroize;

mod issuance;
mod lifecycle;

pub use issuance::{IssuanceEntropy, NewApiSession, NewFastToken};
pub use lifecycle::{LifecycleEntropy, NewInvitation};

/// A source of uniformly random bytes for credential material.
pub trait CredentialEntropy: Send + Sync {
    /// Fill `bytes` with uniformly random bytes.
    fn fill(&self, bytes: &mut [u8]);
}

/// The operating system CSPRNG, the only production source.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsEntropy;

impl CredentialEntropy for OsEntropy {
    fn fill(&self, bytes: &mut [u8]) {
        rand::rngs::OsRng.fill_bytes(bytes);
    }
}

const ALPHANUMERIC: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// Bytes at or above this bound (4 x 62) are rejected, so every character
/// of [`alphanumeric`] is equally likely.
const ALPHANUMERIC_BOUND: u8 = 248;

/// `len` characters drawn uniformly from ASCII letters and digits.
///
/// A source must eventually yield bytes below 248; the operating system
/// source does so with overwhelming probability on every draw.
pub fn alphanumeric(entropy: &dyn CredentialEntropy, len: usize) -> String {
    let mut out = String::with_capacity(len);
    let mut block = [0_u8; 64];
    while out.len() < len {
        entropy.fill(&mut block);
        for &byte in block.iter().filter(|byte| **byte < ALPHANUMERIC_BOUND) {
            if out.len() == len {
                break;
            }
            out.push(char::from(ALPHANUMERIC[usize::from(byte % 62)]));
        }
    }
    block.zeroize();
    out
}

/// A random (version 4) UUID drawn from `entropy`.
pub fn random_uuid(entropy: &dyn CredentialEntropy) -> Uuid {
    let mut bytes = [0_u8; 16];
    entropy.fill(&mut bytes);
    uuid::Builder::from_random_bytes(bytes).into_uuid()
}

#[cfg(test)]
mod tests;
