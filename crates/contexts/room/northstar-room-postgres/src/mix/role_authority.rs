//! Account-incarnation binding of hosted MIX channel roles (C9-03).
//!
//! A role held by a local address references the exact account
//! (`mix_channel_roles.local_user_id`, cascading on account deletion), so a
//! recreated account at the same address starts without its predecessor's
//! roles. Federated principals keep address-scoped roles. A channel whose
//! last owner is removed by an account deletion is frozen until a server
//! administrator assigns owners through the channel configuration form.

use super::*;

/// Grant `role` to the canonical bare `jid` on a channel the caller has
/// locked. A local address binds the account that currently holds it;
/// `false` means the address is local but no account holds it, and nothing
/// was written.
pub(crate) async fn grant_mix_channel_role_tx(
    transaction: &mut Transaction<'_, Postgres>,
    channel_id: Uuid,
    jid: &str,
    role: &str,
) -> Result<bool> {
    anyhow::ensure!(
        matches!(role, "owner" | "administrator"),
        "unknown MIX channel role"
    );
    let granted = sqlx::query_scalar::<_, bool>(
        "WITH target AS (
             SELECT c.service_domain = 'mix.' || split_part($2, '@', 2) AS local,
                    (SELECT account.id FROM users account
                      WHERE account.username = split_part($2, '@', 1)) AS account_id
               FROM mix_channels c WHERE c.id = $1
         )
         INSERT INTO mix_channel_roles (channel_id, jid, role, local_user_id)
         SELECT $1, $2, $3, CASE WHEN target.local THEN target.account_id END
           FROM target
          WHERE NOT target.local OR target.account_id IS NOT NULL
         ON CONFLICT (channel_id, jid) DO UPDATE
            SET role = EXCLUDED.role,
                local_user_id = EXCLUDED.local_user_id,
                updated_at = NOW()
         RETURNING TRUE",
    )
    .bind(channel_id)
    .bind(jid)
    .bind(role)
    .fetch_optional(&mut **transaction)
    .await?;
    Ok(granted.is_some())
}

/// Whether a locked `mix_channels` row is frozen awaiting new owners.
pub(crate) fn mix_channel_owner_frozen(channel_row: &sqlx::postgres::PgRow) -> bool {
    channel_row
        .get::<Option<DateTime<Utc>>, _>("owner_frozen_at")
        .is_some()
}

/// Whether `actor` is an enabled server administrator local to the channel's
/// service; only such an account may assign owners to a frozen channel.
pub(crate) async fn mix_actor_is_server_administrator_tx(
    transaction: &mut Transaction<'_, Postgres>,
    channel_id: Uuid,
    actor: &str,
) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1 FROM mix_channels c JOIN users account
               ON c.service_domain = 'mix.' || split_part($2, '@', 2)
              AND account.username = split_part($2, '@', 1)
              AND account.is_admin AND NOT account.is_disabled
              AND NOT EXISTS (SELECT 1 FROM account_deletion_requests request
                               WHERE request.user_id = account.id)
            WHERE c.id = $1)",
    )
    .bind(channel_id)
    .bind(actor)
    .fetch_one(&mut **transaction)
    .await?)
}

/// Freeze every hosted channel whose only owners are roles of `user_id`,
/// inside the SERIALIZABLE account-deletion transaction and before the
/// account row is deleted (its roles then cascade away). Every owner change
/// also updates its channel row, so locking the channels first turns an owner
/// change committed after this transaction's snapshot into a serialization
/// failure instead of a stale remaining-owner check.
pub async fn freeze_mix_channels_owned_by_account_in_tx(
    transaction: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
) -> Result<u64> {
    let channel_ids = sqlx::query_scalar::<_, Uuid>(
        "SELECT c.id FROM mix_channels c
          WHERE c.id IN (SELECT channel_id FROM mix_channel_roles
                          WHERE local_user_id = $1 AND role = 'owner')
          ORDER BY c.id
          FOR UPDATE OF c",
    )
    .bind(user_id)
    .fetch_all(&mut **transaction)
    .await?;
    if channel_ids.is_empty() {
        return Ok(0);
    }
    Ok(sqlx::query(
        "UPDATE mix_channels c
            SET owner_frozen_at = COALESCE(c.owner_frozen_at, NOW())
          WHERE c.id = ANY($2)
            AND EXISTS (SELECT 1 FROM mix_channel_roles r
                         WHERE r.channel_id = c.id AND r.role = 'owner'
                           AND r.local_user_id = $1)
            AND NOT EXISTS (SELECT 1 FROM mix_channel_roles r
                             WHERE r.channel_id = c.id AND r.role = 'owner'
                               AND r.local_user_id IS DISTINCT FROM $1)",
    )
    .bind(user_id)
    .bind(&channel_ids)
    .execute(&mut **transaction)
    .await?
    .rows_affected())
}
