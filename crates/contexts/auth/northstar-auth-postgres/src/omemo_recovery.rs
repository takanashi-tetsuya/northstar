pub use northstar_auth_application::omemo_recovery::{
    ConsumeOmemoRecovery, ConsumeOmemoRecoveryRequest, OmemoRecoveryAuthority,
    OmemoRecoveryPollStatus, OmemoRecoveryTransfer, PrepareOmemoRecovery,
    PrepareOmemoRecoveryRequest, RevokeOmemoRecovery, SealOmemoRecovery,
};

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Row, Transaction};
use subtle::ConstantTimeEq;
use uuid::Uuid;

mod cleanup;
mod read;
mod terminal;
mod write;

pub use cleanup::cleanup_omemo_recovery_transfers;
#[cfg(test)]
pub use read::omemo_recovery_authority;
pub use read::poll_omemo_recovery_transfer;
pub(crate) use read::{omemo_recovery_authority_in_tx, omemo_recovery_transfer_in_tx};
pub use terminal::{consume_omemo_recovery_transfer, revoke_omemo_recovery_transfer};
pub use write::{prepare_omemo_recovery_transfer, seal_omemo_recovery_transfer};

const CONSUMER_COMMITMENT_DOMAIN: &[u8] = b"Northstar OMEMO recovery consumer v1\0";
const SOURCE_POLL_DOMAIN: &[u8] = b"Northstar OMEMO recovery source poll v1\0";

fn recovery_secret_digest(
    purpose: &[u8],
    canonical_account: &str,
    transfer_id: Uuid,
    secret: &[u8; 32],
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(purpose);
    digest.update(canonical_account.as_bytes());
    digest.update([0]);
    digest.update(transfer_id.as_bytes());
    digest.update(secret);
    digest.finalize().into()
}

pub fn omemo_recovery_consumer_commitment(
    canonical_account: &str,
    transfer_id: Uuid,
    consumer_secret: &[u8; 32],
) -> [u8; 32] {
    recovery_secret_digest(
        CONSUMER_COMMITMENT_DOMAIN,
        canonical_account,
        transfer_id,
        consumer_secret,
    )
}

fn omemo_recovery_poll_secret_hash(
    canonical_account: &str,
    transfer_id: Uuid,
    poll_secret: &[u8; 32],
) -> [u8; 32] {
    recovery_secret_digest(
        SOURCE_POLL_DOMAIN,
        canonical_account,
        transfer_id,
        poll_secret,
    )
}

fn secret_digest_matches(stored: &[u8], expected: &[u8; 32]) -> bool {
    stored.len() == 32 && bool::from(stored.ct_eq(expected.as_slice()))
}

fn transfer_from_row(row: &sqlx::postgres::PgRow) -> Result<OmemoRecoveryTransfer> {
    let digest = row
        .try_get::<Option<Vec<u8>>, _>("package_sha256")?
        .map(|value| {
            value
                .try_into()
                .map_err(|_| anyhow::anyhow!("stored OMEMO recovery digest has invalid length"))
        })
        .transpose()?;
    let consumer_commitment = row
        .try_get::<Option<Vec<u8>>, _>("consumer_commitment")?
        .map(|value| {
            value.try_into().map_err(|_| {
                anyhow::anyhow!("stored OMEMO recovery consumer commitment has invalid length")
            })
        })
        .transpose()?;
    Ok(OmemoRecoveryTransfer {
        id: row.try_get("id")?,
        user_id: row.try_get("user_id")?,
        generation: row.try_get("generation")?,
        source_device_id: row.try_get("source_device_id")?,
        package_sha256: digest,
        state: row.try_get("state")?,
        consumer_commitment,
        consumed_auth_generation: row.try_get("consumed_auth_generation")?,
        created_at: row.try_get("created_at")?,
        prepared_at: row.try_get("prepared_at")?,
        consumed_at: row.try_get("consumed_at")?,
        revoked_at: row.try_get("revoked_at")?,
        expires_at: row.try_get("expires_at")?,
        expired: row.try_get("expired")?,
    })
}

const TRANSFER_COLUMNS: &str =
    "id,user_id,generation,source_device_id,package_sha256,state,consumer_commitment,\
     consumed_auth_generation,\
     created_at,prepared_at,consumed_at,revoked_at,expires_at,\
     (expires_at<=clock_timestamp()) AS expired";

/// Read back the transfer a recovery capability just decided on. The
/// capability locked the transfer, or the account counter that orders every
/// change to it, so the row is the one it decided on.
async fn decided_transfer(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    transfer_id: Uuid,
) -> Result<OmemoRecoveryTransfer> {
    omemo_recovery_transfer_in_tx(tx, user_id, transfer_id)
        .await?
        .context("OMEMO recovery capability decided on a transfer it cannot read back")
}

/// The digest a recovery capability matches against the presented session.
fn session_digest(presented_session: &str) -> Vec<u8> {
    northstar_auth_core::token_hash(presented_session)
}

/// Revalidate and exclusively serialize an authenticated recovery mutation at
/// its database commit boundary.  A handler-level bearer lookup is not enough:
/// logout or a password/authorization rotation may commit while the request is
/// waiting for another recovery row lock.
async fn authorize_recovery_mutation(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    expected_auth_generation: i64,
    presented_session: &str,
) -> Result<bool> {
    if expected_auth_generation < 0
        || presented_session.len() != 64
        || !presented_session
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric())
    {
        return Ok(false);
    }
    // Lock the actor and then the session, the order of the former joined
    // FOR UPDATE OF actor,session. The runtime role has no UPDATE on users or
    // api_sessions, so both locks use reviewed capabilities and the actor
    // predicates are applied to the locked row version.
    let actor_current = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(
             SELECT 1 FROM northstar_lock_user_rows_update(ARRAY[$1::uuid]) actor
              WHERE actor.auth_generation=$2 AND NOT actor.is_disabled
         )",
    )
    .bind(user_id)
    .bind(expected_auth_generation)
    .fetch_one(&mut **tx)
    .await?;
    if !actor_current {
        return Ok(false);
    }
    crate::users::hold_api_session(tx, user_id, &session_digest(presented_session), true).await
}

#[cfg(test)]
mod tests;
