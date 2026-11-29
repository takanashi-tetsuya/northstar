//! Guarded account-deletion quiesce: the proof and the durable deletion
//! boundary commit in one transaction.

use super::*;

/// Consume the exact v2 account-removal proof and establish the durable
/// deletion boundary in the same transaction.  A crash before commit restores
/// the one-use proof; a committed proof always has a disabled account and
/// revoked API/FAST credentials to recover from.
#[allow(clippy::too_many_arguments)]
pub async fn begin_account_deletion_quiesce_guarded_v2(
    pool: &PgPool,
    abuse: &AbuseGuard,
    subject: &str,
    actors: &[String],
    proof: Option<&PowProof>,
    intent: &northstar_abuse_policy::PowIntent,
    user_id: Uuid,
    expected_auth_generation: i64,
) -> Result<std::result::Result<bool, GuardError>> {
    let mut transaction = pool.begin().await?;
    match northstar_abuse_postgres::transaction::verify_in_tx(
        &mut transaction,
        abuse,
        AbuseAction::PasswordChange,
        subject,
        actors,
        proof,
        Some(intent),
    )
    .await?
    {
        TransactionalGuardOutcome::Allowed => {
            let found: bool = sqlx::query_scalar("SELECT northstar_user_quiesce_deletion($1,$2)")
                .bind(user_id)
                .bind(expected_auth_generation)
                .fetch_one(&mut *transaction)
                .await?;
            if !found {
                // No protected mutation exists, so do not burn a valid proof.
                transaction.rollback().await?;
                return Ok(Ok(false));
            }
            transaction.commit().await?;
            Ok(Ok(true))
        }
        TransactionalGuardOutcome::DeniedNeedsCommit(error) => {
            // A rejected one-use proof and its penalty are intentional durable
            // denial state; no account mutation was performed.
            transaction.commit().await?;
            Ok(Err(error))
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
async fn begin_account_deletion_quiesce_in_tx(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
) -> Result<bool> {
    let disabled =
        sqlx::query_scalar::<_, bool>("SELECT is_disabled FROM users WHERE id=$1 FOR UPDATE")
            .bind(user_id)
            .fetch_optional(&mut **transaction)
            .await?;
    let Some(disabled) = disabled else {
        return Ok(false);
    };
    if !disabled {
        sqlx::query(
            "UPDATE users SET is_disabled=TRUE, auth_generation=auth_generation+1 WHERE id=$1",
        )
        .bind(user_id)
        .execute(&mut **transaction)
        .await?;
    }
    sqlx::query("DELETE FROM api_sessions WHERE user_id=$1")
        .bind(user_id)
        .execute(&mut **transaction)
        .await?;
    sqlx::query(
        "UPDATE fast_tokens SET revoked_at=COALESCE(revoked_at,clock_timestamp()) WHERE user_id=$1",
    )
    .bind(user_id)
    .execute(&mut **transaction)
    .await?;
    sqlx::query(
        "INSERT INTO account_deletion_requests (user_id)
         VALUES ($1)
         ON CONFLICT (user_id) DO NOTHING",
    )
    .bind(user_id)
    .execute(&mut **transaction)
    .await?;
    Ok(true)
}

/// Test-only seam used by durable-SM recovery fixtures. Production callers
/// cannot bypass the guarded v2 proof/quiesce transaction above.
#[cfg(any(test, feature = "test-support"))]
pub async fn begin_account_deletion_quiesce(pool: &PgPool, user_id: Uuid) -> Result<bool> {
    let mut transaction = pool.begin().await?;
    let found = begin_account_deletion_quiesce_in_tx(&mut transaction, user_id).await?;
    if !found {
        transaction.rollback().await?;
        return Ok(false);
    }
    transaction.commit().await?;
    Ok(true)
}
