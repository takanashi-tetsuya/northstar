pub use northstar_auth_application::omemo_recovery::{
    ConsumeOmemoRecovery, ConsumeOmemoRecoveryRequest, OmemoRecoveryAuthority,
    OmemoRecoveryPollStatus, OmemoRecoveryTransfer, PrepareOmemoRecovery,
    PrepareOmemoRecoveryRequest, RevokeOmemoRecovery, SealOmemoRecovery,
};

use anyhow::{Context, Result};
use northstar_time::{DateTime, Utc};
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

async fn transfer_for_update(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    transfer_id: Uuid,
) -> Result<Option<OmemoRecoveryTransfer>> {
    let query = format!(
        "SELECT {TRANSFER_COLUMNS} FROM omemo_recovery_transfers \
         WHERE id=$1 AND user_id=$2 FOR UPDATE"
    );
    sqlx::query(sqlx::AssertSqlSafe(query.as_str()))
        .bind(transfer_id)
        .bind(user_id)
        .fetch_optional(&mut **tx)
        .await?
        .map(|row| transfer_from_row(&row))
        .transpose()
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
    // FOR UPDATE OF actor,session. The runtime role has no UPDATE on users, so
    // the actor lock uses the reviewed row-lock capability and its predicates
    // are applied to the locked row version.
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
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT TRUE
         FROM api_sessions AS session
         WHERE session.user_id=$1
           AND session.token_hash=$2
           AND session.expires_at > clock_timestamp()
         FOR UPDATE OF session",
    )
    .bind(user_id)
    .bind(northstar_auth_core::token_hash(presented_session))
    .fetch_optional(&mut **tx)
    .await?
    .is_some())
}

async fn audit_transfer_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    transfer_id: Uuid,
    action: &str,
    details: serde_json::Value,
) -> Result<()> {
    sqlx::query("INSERT INTO audit_log(actor_id,action,target,details) VALUES($1,$2,$3,$4)")
        .bind(user_id)
        .bind(action)
        .bind(transfer_id.to_string())
        .bind(details)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn revoke_expired_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    transfer_id: Uuid,
    user_id: Uuid,
) -> Result<()> {
    sqlx::query(
        "UPDATE omemo_recovery_transfers SET state='revoked',\
                revoked_at=clock_timestamp() \
         WHERE id=$1 AND user_id=$2 AND state IN ('preparing','prepared') \
           AND expires_at<=clock_timestamp()",
    )
    .bind(transfer_id)
    .bind(user_id)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "UPDATE omemo_recovery_poll_capabilities \
         SET expires_at=LEAST(expires_at,clock_timestamp()+INTERVAL '24 hours') \
         WHERE transfer_id=$1 AND user_id=$2",
    )
    .bind(transfer_id)
    .bind(user_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests;
