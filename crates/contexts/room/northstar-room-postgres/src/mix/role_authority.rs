//! Account-incarnation binding of hosted MIX channel roles (C9-03).
//!
//! A role held by a local address references the exact account
//! (`mix_channel_roles.local_user_id`, cascading on account deletion), so a
//! recreated account at the same address starts without its predecessor's
//! roles. Federated principals keep address-scoped roles. A channel whose
//! last owner is removed by an account deletion is frozen until a server
//! administrator assigns owners through the channel configuration form.

use super::*;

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

/// The administrator claim behind an audited account deletion, as checked by
/// migration 0187's personal admission release.
#[derive(Clone, Copy, Debug)]
pub struct MixAccountDeletionClaim<'a> {
    pub claim_token: &'a str,
    pub actor_id: Uuid,
    pub actor_username: &'a str,
    pub actor_generation: i64,
    pub target_digest: &'a [u8],
}

/// Freeze every hosted channel whose only owners are roles of `user_id`,
/// inside the SERIALIZABLE account-deletion transaction and before the
/// account row is deleted (its roles then cascade away). Migration 0211's
/// capability repeats the deletion authority check of migration 0187: the
/// account is quiesced for self-service deletion, or `claim` is the live
/// delete-user claim that issued this account's cleanup. It locks the
/// channels before checking the remaining owners, so an owner change
/// committed after this transaction's snapshot becomes a serialization
/// failure instead of a stale check.
pub async fn freeze_mix_channels_owned_by_account_in_tx(
    transaction: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    account: &str,
    claim: Option<MixAccountDeletionClaim<'_>>,
) -> Result<u64> {
    let frozen: Option<i64> = sqlx::query_scalar(
        "SELECT northstar_mix_channels_freeze_for_account_deletion($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(user_id)
    .bind(account)
    .bind(claim.map(|claim| claim.claim_token))
    .bind(claim.map(|claim| claim.actor_id))
    .bind(claim.map(|claim| claim.actor_username))
    .bind(claim.map(|claim| claim.actor_generation))
    .bind(claim.map(|claim| claim.target_digest))
    .fetch_one(&mut **transaction)
    .await?;
    let frozen = frozen.context("account deletion authority refused the MIX channel freeze")?;
    Ok(u64::try_from(frozen)?)
}

/// The unaudited test deletion path, which has no deletion authority for the
/// capability to check; it runs only against a test database owner.
#[cfg(any(test, feature = "test-support"))]
pub async fn freeze_mix_channels_owned_by_account_unaudited_in_tx(
    transaction: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
) -> Result<u64> {
    Ok(sqlx::query(
        "UPDATE mix_channels c
            SET owner_frozen_at = COALESCE(c.owner_frozen_at, NOW())
          WHERE EXISTS (SELECT 1 FROM mix_channel_roles r
                         WHERE r.channel_id = c.id AND r.role = 'owner'
                           AND r.local_user_id = $1)
            AND NOT EXISTS (SELECT 1 FROM mix_channel_roles r
                             WHERE r.channel_id = c.id AND r.role = 'owner'
                               AND r.local_user_id IS DISTINCT FROM $1)",
    )
    .bind(user_id)
    .execute(&mut **transaction)
    .await?
    .rows_affected())
}
