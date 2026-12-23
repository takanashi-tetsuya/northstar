use anyhow::{Context, Result};
use northstar_abuse_application::guard::{AbuseGuard, TransactionalGuardOutcome};
use northstar_abuse_policy::{AbuseAction, GuardError, PowProof};
use northstar_auth_core as auth;
use northstar_auth_postgres::users::*;
use northstar_roster_postgres::RosterTransactionEffects;
use sqlx::{PgPool, Row};
use std::collections::HashMap;
use uuid::Uuid;
use zeroize::Zeroizing;

mod break_glass;
mod delete_federation;
mod delete_projection;
mod epoch_publication;
mod password;
mod quiesce;
mod registration;

pub use break_glass::{
    promote_administrator_break_glass, reset_password_break_glass, BreakGlassPasswordReset,
    BreakGlassPromotion,
};
pub use delete_federation::AccountDeletionFederation;
#[cfg(any(test, feature = "test-support"))]
pub use delete_projection::delete_user_with_roster;
#[cfg(any(test, feature = "test-support"))]
pub use delete_projection::delete_user_with_roster_outcome;
pub use delete_projection::{
    delete_user_with_roster_audited, delete_user_with_roster_locked_in_transaction,
    AdminDeletionFence, LeasedDeletion, RemovedAccount, RemovedRosterItem,
};
pub use epoch_publication::publish_user_agent_login_epoch_in_transaction;
pub use password::change_password_guarded_v2;
#[cfg(any(test, feature = "test-support"))]
pub use quiesce::begin_account_deletion_quiesce;
pub use quiesce::{begin_account_deletion_quiesce_guarded_v2, GuardedQuiesce};
pub use registration::{
    create_user_with_invitation_guarded_in_tx_bound, create_user_with_invitation_guarded_in_tx_v2,
    GuardedRegistrationOutcome,
};

/// Make every durable SM bearer for an authorization-mutated account
/// immediately ineligible for resumption while retaining its presence/MUC
/// snapshot.  The post-commit disconnect path or the expiry maintenance
/// worker can then lease that row and complete unavailable/occupant teardown;
/// deleting it here would irreversibly lose those side effects on a crash.
#[cfg(any(test, feature = "test-support"))]
pub async fn expire_user_sm_sessions_in_transaction(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
) -> Result<()> {
    sqlx::query(
        "UPDATE sm_resume_sessions
         SET resumable=FALSE, live_lease_until=clock_timestamp(),
             expires_at=clock_timestamp(), updated_at=clock_timestamp()
         WHERE user_id=$1",
    )
    .bind(user_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
pub async fn set_user_status(
    pool: &PgPool,
    actor_id: Uuid,
    id: Uuid,
    disabled: Option<bool>,
    admin: Option<bool>,
) -> std::result::Result<(), UserStatusError> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|error| UserStatusError::Internal(error.into()))?;
    // All administrator-role mutations share this transaction lock. It closes
    // the two-admin race where both requests could otherwise demote the other
    // after independently observing an enabled administrator.
    lock_account_authority_gate_in_tx(&mut tx)
        .await
        .map_err(UserStatusError::Internal)?;
    set_user_status_in_tx(&mut tx, actor_id, id, disabled, admin, false).await?;
    tx.commit()
        .await
        .map_err(|error| UserStatusError::Internal(error.into()))?;
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
pub async fn set_user_status_api(
    pool: &PgPool,
    actor_id: Uuid,
    actor_generation: i64,
    presented_session: &str,
    id: Uuid,
    disabled: Option<bool>,
    admin: Option<bool>,
) -> std::result::Result<(), UserStatusError> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|error| UserStatusError::Internal(error.into()))?;
    lock_account_authority_gate_in_tx(&mut tx)
        .await
        .map_err(UserStatusError::Internal)?;
    if !authorize_admin_in_tx(&mut tx, actor_id, actor_generation, presented_session)
        .await
        .map_err(UserStatusError::Internal)?
    {
        tx.rollback()
            .await
            .map_err(|error| UserStatusError::Internal(error.into()))?;
        return Err(UserStatusError::Unauthorized);
    }
    set_user_status_in_tx(&mut tx, actor_id, id, disabled, admin, true).await?;
    tx.commit()
        .await
        .map_err(|error| UserStatusError::Internal(error.into()))?;
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
async fn set_user_status_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor_id: Uuid,
    id: Uuid,
    disabled: Option<bool>,
    admin: Option<bool>,
    enforce_api_self_rule: bool,
) -> std::result::Result<(), UserStatusError> {
    if enforce_api_self_rule && actor_id == id && (disabled == Some(true) || admin == Some(false)) {
        return Err(UserStatusError::SelfMutation);
    }
    let target = sqlx::query("SELECT is_admin, is_disabled FROM users WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|error| UserStatusError::Internal(error.into()))?
        .ok_or(UserStatusError::NotFound)?;
    if target.get::<bool, _>("is_disabled") && disabled == Some(false) {
        let pending: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM account_deletion_requests WHERE user_id=$1)",
        )
        .bind(id)
        .fetch_one(&mut **tx)
        .await
        .map_err(|error| UserStatusError::Internal(error.into()))?;
        if pending {
            return Err(UserStatusError::PendingDeletion);
        }
    }
    let was_enabled_admin =
        target.get::<bool, _>("is_admin") && !target.get::<bool, _>("is_disabled");
    let will_be_enabled_admin = admin.unwrap_or_else(|| target.get("is_admin"))
        && !disabled.unwrap_or_else(|| target.get("is_disabled"));
    if was_enabled_admin && !will_be_enabled_admin {
        let enabled_admins: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE is_admin AND NOT is_disabled")
                .fetch_one(&mut **tx)
                .await
                .map_err(|error| UserStatusError::Internal(error.into()))?;
        if enabled_admins <= 1 {
            return Err(UserStatusError::LastAdministrator);
        }
    }
    let result = sqlx::query(
        "UPDATE users
         SET is_disabled=COALESCE($2,is_disabled),
             is_admin=COALESCE($3,is_admin),
             auth_generation=auth_generation + CASE
               WHEN is_disabled IS DISTINCT FROM COALESCE($2,is_disabled)
                 OR is_admin IS DISTINCT FROM COALESCE($3,is_admin)
               THEN 1 ELSE 0 END
         WHERE id=$1",
    )
    .bind(id)
    .bind(disabled)
    .bind(admin)
    .execute(&mut **tx)
    .await
    .map_err(|error| UserStatusError::Internal(error.into()))?;
    let changed = target.get::<bool, _>("is_disabled")
        != disabled.unwrap_or_else(|| target.get("is_disabled"))
        || target.get::<bool, _>("is_admin") != admin.unwrap_or_else(|| target.get("is_admin"));
    if changed {
        expire_user_sm_sessions_in_transaction(tx, id)
            .await
            .map_err(UserStatusError::Internal)?;
        sqlx::query(
            "UPDATE fast_tokens SET revoked_at=NOW() WHERE user_id=$1 AND revoked_at IS NULL",
        )
        .bind(id)
        .execute(&mut **tx)
        .await
        .map_err(|error| UserStatusError::Internal(error.into()))?;
        // A disabled account must not regain old bearer sessions when an
        // administrator later re-enables it.
        sqlx::query("DELETE FROM api_sessions WHERE user_id = $1")
            .bind(id)
            .execute(&mut **tx)
            .await
            .map_err(|error| UserStatusError::Internal(error.into()))?;
    }
    if result.rows_affected() != 1 {
        return Err(UserStatusError::NotFound);
    }
    sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_audit_log_append($1,'admin.user.update',$2,$3,NULL,NULL)",
    )
    .bind(actor_id)
    .bind(id.to_string())
    .bind(serde_json::json!({"disabled": disabled, "admin": admin}))
    .fetch_one(&mut **tx)
    .await
    .and_then(northstar_postgres::audit_log_appended)
    .map_err(|error| UserStatusError::Internal(error.into()))?;
    Ok(())
}

/// Replace the complete service-administrator set as one audited mutation.
/// The executing administrator must remain enabled and present in the new
/// set, which prevents both accidental lockout and a stale command session
/// from revoking its own authority mid-transaction.
#[cfg(any(test, feature = "test-support"))]
pub async fn replace_admins(pool: &PgPool, actor_id: Uuid, admin_ids: &[Uuid]) -> Result<()> {
    anyhow::ensure!(!admin_ids.is_empty(), "administrator list cannot be empty");
    let mut ids = admin_ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    anyhow::ensure!(
        ids.contains(&actor_id),
        "executing administrator must remain listed"
    );

    let mut tx = pool.begin().await?;
    lock_account_authority_gate_in_tx(&mut tx).await?;
    let eligible: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE id=ANY($1) AND NOT is_disabled")
            .bind(&ids)
            .fetch_one(&mut *tx)
            .await?;
    anyhow::ensure!(
        eligible == ids.len() as i64,
        "administrator list contains an unavailable account"
    );
    let actor_authorized = sqlx::query_scalar::<_, bool>(
        "SELECT TRUE FROM users WHERE id=$1 AND is_admin AND NOT is_disabled FOR SHARE",
    )
    .bind(actor_id)
    .fetch_optional(&mut *tx)
    .await?;
    anyhow::ensure!(
        actor_authorized.is_some(),
        "administrator authorization changed"
    );

    let changed = sqlx::query_scalar::<_, Uuid>(
        "UPDATE users
         SET is_admin=(id=ANY($1)),
             auth_generation=auth_generation+1
         WHERE is_admin IS DISTINCT FROM (id=ANY($1))
         RETURNING id",
    )
    .bind(&ids)
    .fetch_all(&mut *tx)
    .await?;
    if !changed.is_empty() {
        sqlx::query("DELETE FROM api_sessions WHERE user_id=ANY($1)")
            .bind(&changed)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE sm_resume_sessions
             SET resumable=FALSE, live_lease_until=clock_timestamp(),
                 expires_at=clock_timestamp(), updated_at=clock_timestamp()
             WHERE user_id=ANY($1)",
        )
        .bind(&changed)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_audit_log_append($1,'admin.list.replace',NULL,$2,NULL,NULL)",
    )
    .bind(actor_id)
    .bind(serde_json::json!({"admin_ids":ids,"changed_ids":changed}))
    .fetch_one(&mut *tx)
    .await
    .and_then(northstar_postgres::audit_log_appended)?;
    tx.commit().await?;
    Ok(())
}

/// Terminate every current XMPP login while preserving the account and its
/// password.  Advancing the credential epoch makes the operation safe across
/// nodes and against delayed cluster controls; future password authentication
/// immediately observes the new epoch and may log in again.
#[cfg(any(test, feature = "test-support"))]
pub async fn end_user_sessions(pool: &PgPool, actor_id: Uuid, user_id: Uuid) -> Result<bool> {
    let mut tx = pool.begin().await?;
    let changed = sqlx::query_scalar::<_, i64>(
        "UPDATE users SET auth_generation=auth_generation+1 WHERE id=$1 RETURNING auth_generation",
    )
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?;
    if changed.is_none() {
        tx.rollback().await?;
        return Ok(false);
    }
    expire_user_sm_sessions_in_transaction(&mut tx, user_id).await?;
    sqlx::query("UPDATE fast_tokens SET revoked_at=clock_timestamp() WHERE user_id=$1 AND revoked_at IS NULL")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_audit_log_append($1,'admin.user.sessions.end',$2,'{}'::jsonb,NULL,NULL)",
    )
    .bind(actor_id)
    .bind(user_id.to_string())
    .fetch_one(&mut *tx)
    .await
    .and_then(northstar_postgres::audit_log_appended)?;
    tx.commit().await?;
    Ok(true)
}

pub async fn counts_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<(i64, i64, i64)> {
    let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&mut **tx)
        .await?;
    let archived: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM message_archive")
        .fetch_one(&mut **tx)
        .await?;
    let offline: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM offline_messages")
        .fetch_one(&mut **tx)
        .await?;
    Ok((users, archived, offline))
}

pub async fn operational_counts_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<(i64, i64, i64)> {
    let rooms = sqlx::query_scalar("SELECT COUNT(*) FROM muc_rooms WHERE destroyed_at IS NULL")
        .fetch_one(&mut **tx)
        .await?;
    let uploads = sqlx::query_scalar("SELECT northstar_upload_public_slot_count()")
        .fetch_one(&mut **tx)
        .await?;
    let push_subscriptions = sqlx::query_scalar("SELECT COUNT(*) FROM push_subscriptions")
        .fetch_one(&mut **tx)
        .await?;
    Ok((rooms, uploads, push_subscriptions))
}
