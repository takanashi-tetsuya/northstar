use anyhow::{bail, Context, Result};
use northstar_message_application::push::PushBatch;
pub use northstar_message_application::push::{
    PushDelivery, PushEnableOutcome, PushResponseKind, PushResponseOutcome,
};
use northstar_message_core::ActorGenerationFence;
use sqlx::{PgPool, Row};
use uuid::Uuid;

/// The registration quota that `northstar_push_enable` (migration 0179)
/// enforces; the capability is the authority, this mirrors it for callers.
pub const MAX_PUSH_SUBSCRIPTIONS_PER_USER: i64 = 16;
const EXPIRED_ATTEMPT_BATCH_SIZE: i32 = 128;

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug)]
pub struct PushTarget {
    pub service_jid: String,
    pub node: String,
}

pub async fn enable_push_subscription(
    pool: &PgPool,
    actor: ActorGenerationFence,
    service_jid: &str,
    node: &str,
    options: Option<&str>,
) -> Result<PushEnableOutcome> {
    let service_jid = northstar_xmpp_types::jid::canonicalize_bare(service_jid)?;
    // One autocommitted statement, so a refused attempt still counts against
    // the per-minute limit.
    let outcome: Option<String> =
        sqlx::query_scalar("SELECT northstar_push_enable($1,$2,$3,$4,$5)")
            .bind(actor.account_id)
            .bind(actor.auth_generation)
            .bind(&service_jid)
            .bind(node)
            .bind(options)
            .fetch_one(pool)
            .await?;
    Ok(match outcome.as_deref() {
        Some("enabled") => PushEnableOutcome::Enabled,
        Some("rate-limited") => PushEnableOutcome::RateLimited,
        Some("quota-exceeded") => PushEnableOutcome::QuotaExceeded,
        Some("account-unavailable") => PushEnableOutcome::AccountUnavailable,
        other => bail!("push enable capability returned {other:?}"),
    })
}

pub async fn disable_push_subscriptions(
    pool: &PgPool,
    user_id: Uuid,
    service_jid: &str,
    node: Option<&str>,
) -> Result<u64> {
    let service_jid = northstar_xmpp_types::jid::canonicalize_bare(service_jid)?;
    let removed: Option<i64> =
        sqlx::query_scalar("SELECT northstar_push_disable_for_account($1,$2,$3)")
            .bind(user_id)
            .bind(&service_jid)
            .bind(node)
            .fetch_one(pool)
            .await?;
    let removed = removed.context("push disable capability rejected its arguments")?;
    Ok(u64::try_from(removed)?)
}

pub async fn disable_owned_push_subscriptions(
    pool: &PgPool,
    actor: ActorGenerationFence,
    service_jid: &str,
    node: Option<&str>,
) -> Result<Option<u64>> {
    let service_jid = northstar_xmpp_types::jid::canonicalize_bare(service_jid)?;
    let removed: Option<i64> =
        sqlx::query_scalar("SELECT northstar_push_disable_owned($1,$2,$3,$4)")
            .bind(actor.account_id)
            .bind(actor.auth_generation)
            .bind(&service_jid)
            .bind(node)
            .fetch_one(pool)
            .await?;
    removed.map(u64::try_from).transpose().map_err(Into::into)
}

#[cfg(any(test, feature = "test-support"))]
pub async fn list_push_targets(pool: &PgPool, user_id: Uuid) -> Result<Vec<PushTarget>> {
    let rows = sqlx::query(
        "SELECT service_jid, node
         FROM push_subscriptions
         WHERE user_id = $1
         ORDER BY service_jid, node",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| PushTarget {
            service_jid: row.get("service_jid"),
            node: row.get("node"),
        })
        .collect())
}

/// Atomically coalesce bursts and reserve a durable correlation id before a
/// notification is handed to a local session, another cluster node, or S2S.
pub async fn claim_push_deliveries(pool: &PgPool, user_id: Uuid) -> Result<PushBatch> {
    // Expired correlations of any account are swept in their own statement,
    // so none is held while this account's lock is awaited.
    sqlx::query("SELECT northstar_push_expire_attempts($1)")
        .bind(EXPIRED_ATTEMPT_BATCH_SIZE)
        .execute(pool)
        .await?;

    // One statement claims every due registration atomically.
    let rows = sqlx::query(
        "SELECT pending_messages,pending_subscriptions,delivery_request,
                delivery_service,delivery_node,delivery_options
           FROM northstar_push_claim($1)",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    let snapshot = rows
        .first()
        .context("push claim capability returned no snapshot")?;
    let message_count = snapshot.get("pending_messages");
    let pending_subscription_count = snapshot.get("pending_subscriptions");
    let mut deliveries = Vec::with_capacity(rows.len());
    for row in &rows {
        let Some(request_id) = row.get::<Option<Uuid>, _>("delivery_request") else {
            continue;
        };
        deliveries.push(PushDelivery {
            request_id,
            service_jid: row.get("delivery_service"),
            node: row.get("delivery_node"),
            options: row.get("delivery_options"),
        });
    }
    Ok(PushBatch {
        message_count,
        pending_subscription_count,
        deliveries,
    })
}

pub async fn validate_push_handoff(
    pool: &PgPool,
    user_id: Uuid,
    delivery: &PushDelivery,
) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM push_delivery_attempts AS attempt
             JOIN push_subscriptions AS subscription USING (user_id, service_jid, node)
             WHERE attempt.request_id = $1 AND attempt.user_id = $2
               AND attempt.service_jid = $3 AND attempt.node = $4
               AND subscription.options IS NOT DISTINCT FROM $5
               AND attempt.expires_at > pg_catalog.now()
         )",
    )
    .bind(delivery.request_id)
    .bind(user_id)
    .bind(&delivery.service_jid)
    .bind(&delivery.node)
    .bind(delivery.options.as_deref())
    .fetch_one(pool)
    .await?)
}

pub async fn mark_push_unroutable(pool: &PgPool, request_id: Uuid) -> Result<()> {
    sqlx::query("SELECT northstar_push_mark_unroutable($1)")
        .bind(request_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn complete_push_response(
    pool: &PgPool,
    request_id: Uuid,
    sender_bare: &str,
    kind: PushResponseKind,
) -> Result<PushResponseOutcome> {
    let sender_bare = northstar_xmpp_types::jid::canonicalize_bare(sender_bare)?;
    let outcome: Option<String> = sqlx::query_scalar("SELECT northstar_push_complete($1,$2,$3)")
        .bind(request_id)
        .bind(&sender_bare)
        .bind(matches!(kind, PushResponseKind::Success))
        .fetch_one(pool)
        .await?;
    Ok(match outcome.as_deref() {
        Some("completed") => PushResponseOutcome::Completed,
        Some("subscription-disabled") => PushResponseOutcome::SubscriptionDisabled,
        Some("sender-mismatch") => PushResponseOutcome::SenderMismatch,
        Some("unknown") => PushResponseOutcome::Unknown,
        other => bail!("push completion capability returned {other:?}"),
    })
}
