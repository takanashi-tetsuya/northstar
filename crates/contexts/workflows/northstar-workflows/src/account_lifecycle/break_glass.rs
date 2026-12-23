//! Operator break-glass: restore an administrator without one.
//!
//! The last enabled administrator can neither demote, disable nor delete
//! itself, but an installation can still lose every usable administrator
//! (a forgotten password, a departed operator). The operator then resets a
//! password or promotes an existing enabled account with the migrator
//! credentials, which already own the schema. Both take the administrator
//! gate before the account row like every administrator mutation, bump the
//! authentication generation, revoke the account's API, FAST and resumable
//! sessions, and are audited with no actor.

use super::*;

/// The outcome of a break-glass promotion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BreakGlassPromotion {
    /// The account is now an enabled administrator; its sessions were
    /// revoked, so it signs in again with the new role.
    Promoted,
    /// The account is already an administrator; nothing changed.
    AlreadyAdministrator,
    /// The account is disabled; enable it before promoting it.
    Disabled,
    /// The account is being deleted and can no longer be restored.
    PendingDeletion,
    /// No account has this username.
    Missing,
}

/// Promote `username` to administrator with the migrator pool.
pub async fn promote_administrator_break_glass(
    pool: &PgPool,
    username: &str,
) -> Result<BreakGlassPromotion> {
    let mut transaction = pool.begin().await?;
    let account = lock_account_in_tx(&mut transaction, username).await?;
    let outcome = match &account {
        None => BreakGlassPromotion::Missing,
        Some(row) if row.get::<bool, _>("pending_deletion") => BreakGlassPromotion::PendingDeletion,
        Some(row) if row.get::<bool, _>("is_disabled") => BreakGlassPromotion::Disabled,
        Some(row) if row.get::<bool, _>("is_admin") => BreakGlassPromotion::AlreadyAdministrator,
        Some(_) => BreakGlassPromotion::Promoted,
    };
    let Some(account) = account.filter(|_| outcome == BreakGlassPromotion::Promoted) else {
        transaction.rollback().await?;
        return Ok(outcome);
    };
    let user_id: Uuid = account.get("id");
    sqlx::query("UPDATE users SET is_admin=TRUE, auth_generation=auth_generation+1 WHERE id=$1")
        .bind(user_id)
        .execute(&mut *transaction)
        .await?;
    end_sessions_in_tx(&mut transaction, user_id).await?;
    audit_operator_in_tx(&mut transaction, "operator.user.promote", user_id, username).await?;
    transaction.commit().await?;
    Ok(BreakGlassPromotion::Promoted)
}

/// The outcome of a break-glass password reset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BreakGlassPasswordReset {
    /// The account has the new password; its sessions were revoked. A
    /// disabled account stays disabled.
    Applied { disabled: bool },
    /// The account is being deleted and can no longer be restored.
    PendingDeletion,
    /// No account has this username.
    Missing,
}

/// Replace the password of `username` with the migrator pool.
pub async fn reset_password_break_glass(
    pool: &PgPool,
    username: &str,
    credentials: &auth::PasswordCredentials,
) -> Result<BreakGlassPasswordReset> {
    let mut transaction = pool.begin().await?;
    let Some(account) = lock_account_in_tx(&mut transaction, username).await? else {
        transaction.rollback().await?;
        return Ok(BreakGlassPasswordReset::Missing);
    };
    if account.get("pending_deletion") {
        transaction.rollback().await?;
        return Ok(BreakGlassPasswordReset::PendingDeletion);
    }
    let user_id: Uuid = account.get("id");
    let iterations = i32::try_from(credentials.scram_iterations)?;
    sqlx::query(
        "UPDATE users SET
             password_hash=$2, scram_sha256_salt=$3, scram_sha256_iterations=$4,
             scram_sha256_stored_key=$5, scram_sha256_server_key=$6,
             scram_sha1_salt=$7, scram_sha1_iterations=$8,
             scram_sha1_stored_key=$9, scram_sha1_server_key=$10,
             auth_generation=auth_generation+1
          WHERE id=$1",
    )
    .bind(user_id)
    .bind(&credentials.hash)
    .bind(&credentials.scram_salt)
    .bind(iterations)
    .bind(&credentials.scram_stored_key)
    .bind(&credentials.scram_server_key)
    .bind(&credentials.scram_sha1_salt)
    .bind(
        credentials
            .scram_sha1_stored_key
            .as_ref()
            .map(|_| iterations),
    )
    .bind(&credentials.scram_sha1_stored_key)
    .bind(&credentials.scram_sha1_server_key)
    .execute(&mut *transaction)
    .await?;
    end_sessions_in_tx(&mut transaction, user_id).await?;
    audit_operator_in_tx(
        &mut transaction,
        "operator.user.password.reset",
        user_id,
        username,
    )
    .await?;
    transaction.commit().await?;
    Ok(BreakGlassPasswordReset::Applied {
        disabled: account.get("is_disabled"),
    })
}

/// Take the account-authority gate, then the account row.
async fn lock_account_in_tx(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    username: &str,
) -> Result<Option<sqlx::postgres::PgRow>> {
    lock_account_authority_gate_in_tx(transaction).await?;
    Ok(sqlx::query(
        "SELECT account.id, account.is_admin, account.is_disabled,
                EXISTS(SELECT 1 FROM account_deletion_requests request
                        WHERE request.user_id=account.id) AS pending_deletion
           FROM users account
          WHERE account.username=$1
          FOR UPDATE OF account",
    )
    .bind(username)
    .fetch_optional(&mut **transaction)
    .await?)
}

/// Revoke the account's API, FAST and resumable sessions. A running server
/// disconnects its live streams when it next compares their generation.
async fn end_sessions_in_tx(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
) -> Result<()> {
    sqlx::query(
        "UPDATE fast_tokens SET revoked_at=clock_timestamp()
          WHERE user_id=$1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(&mut **transaction)
    .await?;
    sqlx::query("DELETE FROM api_sessions WHERE user_id=$1")
        .bind(user_id)
        .execute(&mut **transaction)
        .await?;
    sqlx::query(
        "UPDATE sm_resume_sessions
            SET resumable=FALSE, live_lease_until=clock_timestamp(),
                expires_at=clock_timestamp(), updated_at=clock_timestamp()
          WHERE user_id=$1",
    )
    .bind(user_id)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

/// Record an operator action, which has no actor account.
async fn audit_operator_in_tx(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    action: &str,
    user_id: Uuid,
    username: &str,
) -> Result<()> {
    sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_audit_log_append(NULL,$1,$2,$3,NULL,NULL)",
    )
    .bind(action)
    .bind(user_id.to_string())
    .bind(serde_json::json!({"username": username, "source": "break-glass"}))
    .fetch_one(&mut **transaction)
    .await
    .and_then(northstar_postgres::audit_log_appended)?;
    Ok(())
}
