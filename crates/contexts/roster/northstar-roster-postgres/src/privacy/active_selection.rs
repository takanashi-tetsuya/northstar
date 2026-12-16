use super::LOCK_OWNER_FOR_SHARE_SQL;
use anyhow::Result;
use sqlx::{PgExecutor, PgPool, Postgres, Transaction};
use uuid::Uuid;

pub async fn set_active_privacy_list(
    pool: &PgPool,
    owner_id: Uuid,
    connection_id: Uuid,
    name: Option<&str>,
) -> Result<bool> {
    let mut tx = pool.begin().await?;
    let updated =
        set_active_privacy_list_in_transaction(&mut tx, owner_id, connection_id, name).await?;
    if !updated {
        tx.rollback().await?;
        return Ok(false);
    }
    tx.commit().await?;
    Ok(true)
}

/// Persist a connection's XEP-0016 selection inside a wider session
/// activation transaction. Callers already holding the authentication row
/// lock can therefore commit SM ownership, FAST state and privacy selection as
/// one unit instead of exposing a successfully resumed route before this write.
pub async fn set_active_privacy_list_in_transaction(
    tx: &mut Transaction<'_, Postgres>,
    owner_id: Uuid,
    connection_id: Uuid,
    name: Option<&str>,
) -> Result<bool> {
    // SM finalization already holds this shared authorization lock. Upgrading
    // it would deadlock concurrent resumes for different account resources.
    // List deletion takes the exclusive lock before checking active selections.
    let owner = sqlx::query_scalar::<_, Uuid>(LOCK_OWNER_FOR_SHARE_SQL)
        .bind(owner_id)
        .fetch_optional(&mut **tx)
        .await?;
    if owner.is_none() {
        return Ok(false);
    }
    if let Some(name) = name {
        // Migration 0219: the capability retakes the owner's users row FOR
        // SHARE, checks the list and writes the 24-hour selection.
        let selected: Option<bool> =
            sqlx::query_scalar("SELECT northstar_privacy_active_session_select($1,$2,$3)")
                .bind(owner_id)
                .bind(connection_id)
                .bind(name)
                .fetch_one(&mut **tx)
                .await?;
        if selected != Some(true) {
            return Ok(false);
        }
    } else {
        clear_active_privacy_session(&mut **tx, owner_id, connection_id).await?;
    }
    Ok(true)
}

pub async fn clear_active_privacy_session<'e>(
    executor: impl PgExecutor<'e>,
    owner_id: Uuid,
    connection_id: Uuid,
) -> Result<()> {
    sqlx::query("SELECT northstar_privacy_active_session_clear($1,$2)")
        .bind(owner_id)
        .bind(connection_id)
        .execute(executor)
        .await?;
    Ok(())
}

/// Compatibility hook for callers moving to read-only policy queries. Only capacity maintenance renews leases.
pub async fn refresh_active_privacy_session(_: &PgPool, _: Uuid, _: Uuid) -> Result<()> {
    Ok(())
}

/// Renew existing, unexpired selections for connections that own live leases.
pub async fn renew_active_privacy_selection<'e>(
    executor: impl PgExecutor<'e>,
    connection_ids: &[Uuid],
) -> Result<()> {
    // Migration 0219: only unexpired selections are renewed.
    sqlx::query("SELECT northstar_privacy_active_sessions_renew($1)")
        .bind(connection_ids)
        .execute(executor)
        .await?;
    Ok(())
}

/// Expired rows confer no authority, even if their connection is still live.
pub async fn reap_expired_active_privacy_selections(pool: &PgPool, limit: i64) -> Result<u64> {
    let removed: Option<i64> =
        sqlx::query_scalar("SELECT northstar_privacy_active_sessions_reap($1)")
            .bind(limit.clamp(1, 10_000))
            .fetch_one(pool)
            .await?;
    Ok(u64::try_from(removed.unwrap_or(0)).unwrap_or(0))
}
