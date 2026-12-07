//! Durable finalization leases for XEP-0077 account removal.
//!
//! The account row remains the deletion authority. This table records that a
//! client-authorized quiesce has committed and gives one finalizer at a time
//! a bounded lease to finish teardown and deletion: the client path leases
//! its own request, and the recovery worker leases requests after a crash.
//! The final deletion transaction requires the lease
//! (`northstar_workflows::account_lifecycle::delete_user_with_roster_audited`).

use anyhow::{Context, Result};
use northstar_auth_application::account::DeletionClaim;
use northstar_auth_core::LifecycleEntropy;
use sqlx::{PgPool, Row};
use uuid::Uuid;

pub use northstar_auth_application::account::DeletionRecoveryJob as AccountDeletionJob;

fn ensure_lease_seconds(lease_seconds: i64) -> Result<()> {
    anyhow::ensure!(
        (30..=3_600).contains(&lease_seconds),
        "invalid deletion claim lease"
    );
    Ok(())
}

/// Lease one account's committed deletion request for the client path,
/// unless another finalizer holds an unexpired lease on it. The request row
/// is locked before it is judged, so a finalizer committing the deletion
/// makes this claim observe the request as missing.
pub async fn claim_account_deletion_job(
    pool: &PgPool,
    user_id: Uuid,
    lease_seconds: i64,
) -> Result<DeletionClaim> {
    claim_account_deletion_job_with(pool, &LifecycleEntropy::default(), user_id, lease_seconds)
        .await
}

/// [`claim_account_deletion_job`] with the lease nonce drawn from `entropy`
/// (C9-17).
pub async fn claim_account_deletion_job_with(
    pool: &PgPool,
    entropy: &LifecycleEntropy,
    user_id: Uuid,
    lease_seconds: i64,
) -> Result<DeletionClaim> {
    ensure_lease_seconds(lease_seconds)?;
    let claim_token = entropy.deletion_claim();
    let row = sqlx::query(
        "WITH target AS (
             SELECT request.user_id,
                    (request.claim_until IS NULL
                     OR request.claim_until <= clock_timestamp()) AS claimable
               FROM account_deletion_requests AS request
              WHERE request.user_id=$1
              FOR UPDATE
         ), claimed AS (
             UPDATE account_deletion_requests AS request
                SET claim_token=$2,
                    claim_until=clock_timestamp() + $3 * INTERVAL '1 second',
                    attempts=request.attempts+1
               FROM target
              WHERE request.user_id=target.user_id AND target.claimable
          RETURNING request.attempts
         )
         SELECT users.username,target.claimable,claimed.attempts
           FROM target
           JOIN users ON users.id=target.user_id
           LEFT JOIN claimed ON TRUE",
    )
    .bind(user_id)
    .bind(claim_token)
    .bind(lease_seconds)
    .fetch_optional(pool)
    .await
    .context("could not lease the account-deletion request")?;
    let Some(row) = row else {
        return Ok(DeletionClaim::Missing);
    };
    Ok(match row.get::<Option<i32>, _>("attempts") {
        Some(attempts) if row.get::<bool, _>("claimable") => DeletionClaim::Claimed(
            AccountDeletionJob::from_lease(user_id, row.get("username"), claim_token, attempts),
        ),
        _ => DeletionClaim::Held,
    })
}

/// Extend a finalizer's lease while it is still current. An expired lease is
/// never revived: another finalizer may already have claimed the request.
pub async fn renew_account_deletion_job(
    pool: &PgPool,
    job: &AccountDeletionJob,
    lease_seconds: i64,
) -> Result<bool> {
    ensure_lease_seconds(lease_seconds)?;
    Ok(sqlx::query(
        "UPDATE account_deletion_requests
            SET claim_until=clock_timestamp() + $3 * INTERVAL '1 second'
          WHERE user_id=$1 AND claim_token=$2 AND claim_until > clock_timestamp()",
    )
    .bind(job.user_id)
    .bind(job.claim_token())
    .bind(lease_seconds)
    .execute(pool)
    .await
    .context("could not renew the account-deletion lease")?
    .rows_affected()
        == 1)
}

pub async fn claim_account_deletion_jobs(
    pool: &PgPool,
    limit: i64,
    lease_seconds: i64,
) -> Result<Vec<AccountDeletionJob>> {
    claim_account_deletion_jobs_with(pool, &LifecycleEntropy::default(), limit, lease_seconds).await
}

/// [`claim_account_deletion_jobs`] with the batch's lease nonce drawn from
/// `entropy` (C9-17).
pub async fn claim_account_deletion_jobs_with(
    pool: &PgPool,
    entropy: &LifecycleEntropy,
    limit: i64,
    lease_seconds: i64,
) -> Result<Vec<AccountDeletionJob>> {
    anyhow::ensure!((1..=128).contains(&limit), "invalid deletion claim limit");
    ensure_lease_seconds(lease_seconds)?;
    let claim_token = entropy.deletion_claim();
    let rows = sqlx::query(
        "WITH candidates AS (
             SELECT request.user_id
               FROM account_deletion_requests AS request
              WHERE request.recovery_after <= clock_timestamp()
                AND (request.claim_until IS NULL OR request.claim_until <= clock_timestamp())
              ORDER BY request.recovery_after,request.requested_at,request.user_id
              LIMIT $1
              FOR UPDATE SKIP LOCKED
         )
         UPDATE account_deletion_requests AS request
            SET claim_token=$2,
                claim_until=clock_timestamp() + $3 * INTERVAL '1 second',
                attempts=request.attempts+1
           FROM candidates,users
          WHERE request.user_id=candidates.user_id
            AND users.id=request.user_id
         RETURNING request.user_id,users.username,request.attempts",
    )
    .bind(limit)
    .bind(claim_token)
    .bind(lease_seconds)
    .fetch_all(pool)
    .await
    .context("could not claim durable account-deletion recovery jobs")?;
    Ok(rows
        .into_iter()
        .map(|row| {
            AccountDeletionJob::from_lease(
                row.get("user_id"),
                row.get("username"),
                claim_token,
                row.get("attempts"),
            )
        })
        .collect())
}

pub async fn release_account_deletion_job(
    pool: &PgPool,
    job: &AccountDeletionJob,
    error_code: &str,
) -> Result<bool> {
    anyhow::ensure!(
        !error_code.is_empty()
            && error_code.len() <= 128
            && !error_code.chars().any(char::is_control),
        "invalid account-deletion recovery error code"
    );
    // A bounded exponential retry keeps a broken storage or SM dependency from
    // becoming a tight database loop. The durable row remains visible to
    // operators while another process may claim it after this delay.
    let exponent = u32::try_from(job.attempts().clamp(1, 10)).unwrap_or(10);
    let retry_seconds = 2_i64.saturating_pow(exponent).clamp(2, 3_600);
    Ok(sqlx::query(
        "UPDATE account_deletion_requests
            SET claim_token=NULL,
                claim_until=NULL,
                recovery_after=clock_timestamp() + $3 * INTERVAL '1 second',
                last_error_code=$4
          WHERE user_id=$1 AND claim_token=$2",
    )
    .bind(job.user_id)
    .bind(job.claim_token())
    .bind(retry_seconds)
    .bind(error_code)
    .execute(pool)
    .await
    .context("could not release durable account-deletion recovery job")?
    .rows_affected()
        == 1)
}
