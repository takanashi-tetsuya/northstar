//! Locks and removes durable pending subscription requests through their
//! capabilities. The runtime role keeps only SELECT on
//! `pending_presence_subscriptions` and `federated_presence_pending`.

use super::*;

fn decided(outcome: Option<bool>, capability: &str) -> Result<bool> {
    outcome.ok_or_else(|| anyhow::anyhow!("{capability} refused its arguments"))
}

/// Locks the local request from `requester` to `recipient`, returning
/// whether it is pending.
pub(crate) async fn lock_pending_presence(
    transaction: &mut Transaction<'_, Postgres>,
    requester: Uuid,
    recipient: Uuid,
) -> Result<bool> {
    let outcome = sqlx::query_scalar("SELECT northstar_pending_presence_lock($1,$2)")
        .bind(requester)
        .bind(recipient)
        .fetch_one(&mut **transaction)
        .await?;
    decided(outcome, "northstar_pending_presence_lock")
}

/// Removes the local request from `requester` to `recipient`, returning
/// whether one was pending.
pub(crate) async fn delete_pending_presence(
    transaction: &mut Transaction<'_, Postgres>,
    requester: Uuid,
    recipient: Uuid,
) -> Result<bool> {
    let outcome = sqlx::query_scalar("SELECT northstar_pending_presence_delete($1,$2)")
        .bind(requester)
        .bind(recipient)
        .fetch_one(&mut **transaction)
        .await?;
    decided(outcome, "northstar_pending_presence_delete")
}

/// Locks the federated request from `from_jid` to `recipient`, returning
/// whether it is pending.
pub(crate) async fn lock_federated_presence(
    transaction: &mut Transaction<'_, Postgres>,
    recipient: Uuid,
    from_jid: &str,
) -> Result<bool> {
    let outcome = sqlx::query_scalar("SELECT northstar_federated_presence_lock($1,$2)")
        .bind(recipient)
        .bind(from_jid)
        .fetch_one(&mut **transaction)
        .await?;
    decided(outcome, "northstar_federated_presence_lock")
}

/// Removes the federated request from `from_jid` to `recipient`, returning
/// whether one was pending.
pub(crate) async fn delete_federated_presence(
    transaction: &mut Transaction<'_, Postgres>,
    recipient: Uuid,
    from_jid: &str,
) -> Result<bool> {
    let outcome = sqlx::query_scalar("SELECT northstar_federated_presence_delete($1,$2)")
        .bind(recipient)
        .bind(from_jid)
        .fetch_one(&mut **transaction)
        .await?;
    decided(outcome, "northstar_federated_presence_delete")
}

/// Locks the roster items named by `(owner, contact)` pairs FOR UPDATE, in
/// owner then contact order.
pub(crate) async fn lock_roster_items(
    transaction: &mut Transaction<'_, Postgres>,
    pairs: &[(Uuid, &str)],
) -> Result<()> {
    let (owners, contacts): (Vec<Uuid>, Vec<&str>) = pairs.iter().copied().unzip();
    sqlx::query("SELECT owner_id FROM northstar_roster_items_lock($1,$2,TRUE)")
        .bind(&owners)
        .bind(&contacts)
        .fetch_all(&mut **transaction)
        .await?;
    Ok(())
}

/// Locks one roster item FOR UPDATE and returns its subscription, ask and
/// pre-approval.
pub(crate) async fn lock_roster_item(
    transaction: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    contact: &str,
) -> Result<Option<sqlx::postgres::PgRow>> {
    Ok(sqlx::query(
        "SELECT subscription,ask,approved
           FROM northstar_roster_items_lock(ARRAY[$1::uuid],ARRAY[$2::text],TRUE)",
    )
    .bind(owner)
    .bind(contact)
    .fetch_optional(&mut **transaction)
    .await?)
}
