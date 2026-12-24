//! PEP projections shared by standalone queries and read-only snapshots.

use super::pep::{PepNodeConfig, PepSubscription, PEP_MAX_ITEMS};
use anyhow::Result;
use sqlx::{Executor, PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

pub async fn begin_pep_snapshot(pool: &PgPool) -> Result<Transaction<'_, Postgres>> {
    let mut transaction = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *transaction)
        .await?;
    Ok(transaction)
}

pub async fn pep_node<'e>(
    executor: impl Executor<'e, Database = Postgres>,
    owner_id: Uuid,
    node: &str,
) -> Result<Option<PepNodeConfig>> {
    let row = sqlx::query(
        "SELECT access_model, max_items, persist_items, send_last_published_item, deliver_notifications, roster_groups_allowed, access_whitelist FROM pep_nodes WHERE owner_id = $1 AND node = $2",
    )
    .bind(owner_id)
    .bind(node)
    .fetch_optional(executor)
    .await?;
    Ok(row.map(|row| PepNodeConfig {
        access_model: row.get("access_model"),
        max_items: row.get("max_items"),
        persist_items: row.get("persist_items"),
        send_last_published_item: row.get("send_last_published_item"),
        deliver_notifications: row.get("deliver_notifications"),
        roster_groups_allowed: row.get("roster_groups_allowed"),
        access_whitelist: row.get("access_whitelist"),
    }))
}

pub async fn pep_nodes<'e>(
    executor: impl Executor<'e, Database = Postgres>,
    owner_id: Uuid,
) -> Result<Vec<String>> {
    let rows = sqlx::query("SELECT node FROM pep_nodes WHERE owner_id = $1 ORDER BY node")
        .bind(owner_id)
        .fetch_all(executor)
        .await?;
    Ok(rows.iter().map(|row| row.get("node")).collect())
}

/// The newest items of a node, or the one with this ID.
pub async fn pep_items<'e>(
    executor: impl Executor<'e, Database = Postgres>,
    owner_id: Uuid,
    node: &str,
    item_id: Option<&str>,
    limit: i64,
) -> Result<Vec<(String, String)>> {
    let item_ids = item_id.map(|id| vec![id.to_owned()]);
    newest_items(executor, owner_id, node, item_ids.as_deref(), limit).await
}

pub async fn pep_items_by_ids<'e>(
    executor: impl Executor<'e, Database = Postgres>,
    owner_id: Uuid,
    node: &str,
    item_ids: &[String],
    limit: i64,
) -> Result<Vec<(String, String)>> {
    newest_items(executor, owner_id, node, Some(item_ids), limit).await
}

/// The newest of the selected items that fit the byte limit of an item reply,
/// one at least. PostgreSQL knows the size of a payload without reading it, so
/// it loads no more than that.
async fn newest_items<'e>(
    executor: impl Executor<'e, Database = Postgres>,
    owner_id: Uuid,
    node: &str,
    item_ids: Option<&[String]>,
    limit: i64,
) -> Result<Vec<(String, String)>> {
    let rows = sqlx::query(
        "SELECT item_id, payload FROM (
             SELECT selected.*, ROW_NUMBER() OVER newest AS item_rank,
                    SUM(octet_length(payload)::BIGINT) OVER newest AS cumulative_bytes
               FROM (SELECT item_id, payload, updated_at FROM pep_items
                      WHERE owner_id=$1 AND node=$2 AND ($3::TEXT[] IS NULL OR item_id=ANY($3))
                      ORDER BY updated_at DESC, item_id DESC LIMIT $4) AS selected
             WINDOW newest AS (ORDER BY updated_at DESC, item_id DESC ROWS UNBOUNDED PRECEDING)
         ) AS bounded
          WHERE item_rank=1 OR cumulative_bytes<=$5
          ORDER BY updated_at DESC, item_id DESC",
    )
    .bind(owner_id)
    .bind(node)
    .bind(item_ids)
    .bind(limit.clamp(1, i64::from(PEP_MAX_ITEMS)))
    .bind(northstar_xep_0060::MAX_PUBLISH_XML_BYTES as i64)
    .fetch_all(executor)
    .await?;
    Ok(rows
        .iter()
        .map(|row| (row.get("item_id"), row.get("payload")))
        .collect())
}

/// Current explicit subscribers of a PEP node. A subscription of an earlier
/// account at a local address is not returned (see `pep_incarnation`).
pub async fn pep_subscribers<'e>(
    executor: impl Executor<'e, Database = Postgres>,
    owner_id: Uuid,
    node: &str,
    local_domain: &str,
) -> Result<Vec<PepSubscription>> {
    let rows = sqlx::query(concat!(
        "SELECT p.subscriber_jid, p.subid FROM pep_subscriptions p WHERE p.owner_id=$1 AND p.node=$2 AND p.state='subscribed' AND ",
        crate::pep_subscription_is_current!("p", "$3"),
        " ORDER BY p.subscriber_jid LIMIT 10000",
    ))
        .bind(owner_id)
        .bind(node)
        .bind(local_domain)
        .fetch_all(executor)
        .await?;
    Ok(rows
        .iter()
        .map(|row| PepSubscription {
            jid: row.get("subscriber_jid"),
            subid: row.get("subid"),
        })
        .collect())
}
