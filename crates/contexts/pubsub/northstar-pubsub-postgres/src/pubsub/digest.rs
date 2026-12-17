//! PubSub digest queue persistence.

use super::*;
use northstar_pubsub_core::{ReplayDigestIntent, ReplayDigestOutcome};

#[derive(Debug)]
pub struct DuePubSubDigest {
    pub ids: Vec<Uuid>,
    pub subscription_node_id: Uuid,
    pub subscriber_jid: String,
    pub event_xml: Vec<String>,
    /// `Some` is an immutable event-time subscription snapshot produced by
    /// the notification outbox. `None` denotes a legacy queue row which still
    /// requires the compatibility live-subscription lookup.
    pub show_values: Option<Vec<String>>,
}

pub async fn enqueue_pubsub_digest_snapshot(
    pool: &PgPool,
    source_delivery_id: Uuid,
    node_id: Uuid,
    subscriber_jid: &str,
    event_xml: &str,
    frequency_ms: i32,
    show_values: &[String],
) -> Result<()> {
    if event_xml.is_empty() || event_xml.len() > 4_000_000 {
        anyhow::bail!("PubSub digest event violates the durable queue size bound");
    }
    if show_values.is_empty() || show_values.len() > 8 {
        anyhow::bail!("PubSub digest event has an invalid show-value snapshot");
    }
    let subscriber_jid = northstar_xmpp_types::jid::canonicalize(subscriber_jid)?;
    let mut transaction = begin_bounded_pubsub_mutation(pool).await?;
    // The capability resolves a retried, already projected delivery before
    // it applies the queue limits under the recipient's digest lock, so a
    // full queue cannot turn an accepted delivery into an endless retry.
    let enqueued: Option<bool> =
        sqlx::query_scalar("SELECT northstar_pubsub_digest_snapshot_enqueue($1,$2,$3,$4,$5,$6)")
            .bind(source_delivery_id)
            .bind(node_id)
            .bind(&subscriber_jid)
            .bind(event_xml)
            .bind(frequency_ms)
            .bind(show_values)
            .fetch_one(&mut *transaction)
            .await?;
    match enqueued {
        Some(true) => {
            transaction.commit().await?;
            Ok(())
        }
        Some(false) => {
            transaction.rollback().await?;
            anyhow::bail!("PubSub digest queue limit exceeded")
        }
        None => {
            transaction.rollback().await?;
            anyhow::bail!("PubSub digest snapshot violates the durable queue bounds")
        }
    }
}

pub async fn enqueue_pubsub_digest(
    pool: &PgPool,
    node_id: Uuid,
    subscriber_jid: &str,
    event_xml: &str,
    frequency_ms: i32,
) -> Result<bool> {
    if event_xml.is_empty() || event_xml.len() > 4_000_000 {
        anyhow::bail!("PubSub digest event violates the durable queue size bound");
    }
    let subscriber_jid = northstar_xmpp_types::jid::canonicalize(subscriber_jid)?;
    let mut transaction = begin_bounded_pubsub_mutation(pool).await?;
    // One subscriber can have many digest-enabled nodes; the capability caps
    // the aggregate and each node under the recipient's digest lock. The
    // notification plan is captured before the publication commits, so it
    // also re-checks the live subscription: a cancelled or stale plan is
    // consumed without queueing, since direct delivery would violate both
    // cancellation and digest timing.
    let enqueued: Option<bool> =
        sqlx::query_scalar("SELECT northstar_pubsub_digest_enqueue($1,$2,$3,$4)")
            .bind(node_id)
            .bind(&subscriber_jid)
            .bind(event_xml)
            .bind(frequency_ms)
            .fetch_one(&mut *transaction)
            .await?;
    if enqueued != Some(true) {
        transaction.rollback().await?;
        anyhow::bail!("PubSub digest queue limit exceeded");
    }
    transaction.commit().await?;
    Ok(true)
}

pub async fn enqueue_replay_digest(
    pool: &PgPool,
    intent: &ReplayDigestIntent,
) -> Result<ReplayDigestOutcome> {
    if intent.children.is_empty() || intent.children.len() > 4_000_000 {
        anyhow::bail!("PubSub digest event violates the durable queue size bound");
    }
    let subscriber_jid = intent.subscriber_jid.to_string();
    let mut transaction = begin_bounded_pubsub_mutation(pool).await?;
    let outcome: Option<String> =
        sqlx::query_scalar("SELECT northstar_pubsub_digest_replay_enqueue($1,$2,$3,$4,$5,$6)")
            .bind(intent.node_id)
            .bind(&subscriber_jid)
            .bind(&intent.subid)
            .bind(intent.digest_frequency)
            .bind(&intent.item_id)
            .bind(&intent.children)
            .fetch_one(&mut *transaction)
            .await?;
    let outcome = match outcome.as_deref() {
        Some("enqueued") => ReplayDigestOutcome::Enqueued,
        Some("stale") => ReplayDigestOutcome::Stale,
        Some("not_digest") => ReplayDigestOutcome::NotDigest,
        Some("limit_exceeded") => {
            transaction.rollback().await?;
            anyhow::bail!("PubSub digest queue limit exceeded");
        }
        _ => {
            transaction.rollback().await?;
            anyhow::bail!("PubSub replay digest violates the durable queue bounds");
        }
    };
    transaction.commit().await?;
    Ok(outcome)
}

pub async fn claim_due_pubsub_digests(pool: &PgPool, limit: i64) -> Result<Vec<DuePubSubDigest>> {
    // Empty queues do not need a mutation transaction on every one-second
    // worker tick. This is only a scheduling hint: a positive result still
    // enters the original bounded transaction and claims with SKIP LOCKED.
    // Do not cache a negative result; newly due rows are seen next tick.
    // Keep UPDATE revocation and read-only mode visible even without work.
    let (may_update, writable, has_due): (bool, bool, bool) = tokio::time::timeout(
        PUBSUB_POOL_ACQUIRE_TIMEOUT,
        sqlx::query_as(
            "SELECT has_function_privilege('northstar_pubsub_digests_claim(integer)', 'EXECUTE'),
                    current_setting('transaction_read_only') = 'off',
                    EXISTS(SELECT 1 FROM pubsub_digest_queue
                            WHERE deliver_after <= NOW()
                              AND (claimed_until IS NULL OR claimed_until <= NOW()))",
        )
        .fetch_one(pool),
    )
    .await
    .map_err(|_| PubSubMutationBusy)??;
    anyhow::ensure!(
        may_update,
        "PubSub digest queue claim authority is unavailable"
    );
    anyhow::ensure!(
        writable,
        "PubSub digest queue requires a writable transaction"
    );
    if !has_due {
        return Ok(Vec::new());
    }
    let mut transaction = begin_bounded_pubsub_mutation(pool).await?;
    let rows = sqlx::query(
        "SELECT digest_id AS id, digest_node_id AS subscription_node_id,
                digest_subscriber_jid AS subscriber_jid, digest_event_xml AS event_xml,
                digest_show_values AS show_values
           FROM northstar_pubsub_digests_claim($1)",
    )
    .bind(limit.clamp(1, 1000) as i32)
    .fetch_all(&mut *transaction)
    .await?;
    let mut grouped = std::collections::BTreeMap::<
        (Uuid, String, Option<Vec<String>>),
        (Vec<Uuid>, Vec<String>),
    >::new();
    for row in &rows {
        let entry = grouped
            .entry((
                row.get("subscription_node_id"),
                row.get("subscriber_jid"),
                row.get("show_values"),
            ))
            .or_default();
        entry.0.push(row.get("id"));
        entry.1.push(row.get("event_xml"));
    }
    transaction.commit().await?;
    Ok(grouped
        .into_iter()
        .map(
            |((subscription_node_id, subscriber_jid, show_values), (ids, event_xml))| {
                DuePubSubDigest {
                    ids,
                    subscription_node_id,
                    subscriber_jid,
                    event_xml,
                    show_values,
                }
            },
        )
        .collect())
}

pub async fn release_pubsub_digests(pool: &PgPool, ids: &[Uuid]) -> Result<()> {
    for chunk in ids.chunks(1000) {
        sqlx::query("SELECT northstar_pubsub_digests_release($1)")
            .bind(chunk)
            .execute(pool)
            .await?;
    }
    Ok(())
}

pub async fn acknowledge_pubsub_digests(pool: &PgPool, ids: &[Uuid]) -> Result<()> {
    for chunk in ids.chunks(1000) {
        sqlx::query("SELECT northstar_pubsub_digests_acknowledge($1)")
            .bind(chunk)
            .execute(pool)
            .await?;
    }
    Ok(())
}
