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

/// Validate a lease length; migration 0176's capabilities refuse the same
/// bounds, so this only turns a caller bug into an error instead of a no-op.
fn lease_seconds_arg(lease_seconds: i64) -> Result<i32> {
    anyhow::ensure!(
        (30..=3_600).contains(&lease_seconds),
        "invalid deletion claim lease"
    );
    i32::try_from(lease_seconds).context("invalid deletion claim lease")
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
    let lease_seconds = lease_seconds_arg(lease_seconds)?;
    let claim_token = entropy.deletion_claim();
    // Migration 0176: the capability locks the request row, leases it only
    // when no unexpired lease is held, and counts the attempt.
    let row = sqlx::query(
        "SELECT claimed,username,attempts FROM northstar_account_deletion_claim($1,$2,$3)",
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
        Some(attempts) if row.get::<bool, _>("claimed") => DeletionClaim::Claimed(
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
    let lease_seconds = lease_seconds_arg(lease_seconds)?;
    sqlx::query_scalar::<_, bool>("SELECT northstar_account_deletion_renew($1,$2,$3)")
        .bind(job.user_id)
        .bind(job.claim_token())
        .bind(lease_seconds)
        .fetch_one(pool)
        .await
        .context("could not renew the account-deletion lease")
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
    let limit = i32::try_from(limit).context("invalid deletion claim limit")?;
    let lease_seconds = lease_seconds_arg(lease_seconds)?;
    let claim_token = entropy.deletion_claim();
    // Migration 0176: the capability skips requests another finalizer is
    // judging and leases due, unleased requests under one batch token.
    let rows = sqlx::query(
        "SELECT user_id,username,attempts FROM northstar_account_deletion_claim_due($1,$2,$3)",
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
    // operators while another process may claim it after this delay, which
    // migration 0176's capability derives from the row's own attempt count
    // (2^attempts seconds, clamped to 2..1024).
    sqlx::query_scalar::<_, bool>("SELECT northstar_account_deletion_release($1,$2,$3)")
        .bind(job.user_id)
        .bind(job.claim_token())
        .bind(error_code)
        .fetch_one(pool)
        .await
        .context("could not release durable account-deletion recovery job")
}
