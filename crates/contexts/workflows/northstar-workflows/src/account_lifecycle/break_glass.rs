//! Operator break-glass: restore an administrator without one.
//!
//! The last enabled administrator can neither demote, disable nor delete
//! itself, but an installation can still lose every usable administrator
//! (a forgotten password, a departed operator). The operator then promotes
//! an existing enabled account with the migrator credentials, which already
//! own the schema. The promotion takes the administrator gate before the
//! account row like every administrator mutation, bumps the authentication
//! generation, revokes the account's API, FAST and resumable sessions, and is
//! audited with no actor.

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
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock(5645368709120101)")
        .execute(&mut *transaction)
        .await?;
    let account = sqlx::query(
        "SELECT account.id, account.is_admin, account.is_disabled,
                EXISTS(SELECT 1 FROM account_deletion_requests request
                        WHERE request.user_id=account.id) AS pending_deletion
           FROM users account
          WHERE account.username=$1
          FOR UPDATE OF account",
    )
    .bind(username)
    .fetch_optional(&mut *transaction)
    .await?;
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
    sqlx::query(
        "UPDATE fast_tokens SET revoked_at=clock_timestamp()
          WHERE user_id=$1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(&mut *transaction)
    .await?;
    sqlx::query("DELETE FROM api_sessions WHERE user_id=$1")
        .bind(user_id)
        .execute(&mut *transaction)
        .await?;
    sqlx::query(
        "UPDATE sm_resume_sessions
            SET resumable=FALSE, live_lease_until=clock_timestamp(),
                expires_at=clock_timestamp(), updated_at=clock_timestamp()
          WHERE user_id=$1",
    )
    .bind(user_id)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO audit_log(actor_id, action, target, details)
         VALUES(NULL, 'operator.user.promote', $1, $2)",
    )
    .bind(user_id.to_string())
    .bind(serde_json::json!({"username": username, "source": "break-glass"}))
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(BreakGlassPromotion::Promoted)
}
