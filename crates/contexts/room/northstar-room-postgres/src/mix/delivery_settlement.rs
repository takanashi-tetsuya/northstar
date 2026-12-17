//! MIX delivery settlement: lease renewal, dead-letter, retry, deferral, recipient wakes and dead-letter requeue.

use super::*;

pub async fn renew_mix_delivery_lease(
    pool: &PgPool,
    delivery_id: Uuid,
    lease_token: Uuid,
) -> Result<bool> {
    renew_mix_delivery_lease_inner(pool, delivery_id, lease_token, None).await
}

pub async fn renew_mix_delivery_lease_observed(
    pool: &PgPool,
    request: &northstar_delivery_core::mix_outbox::RenewalRequest,
) -> Result<bool> {
    let source = request.source();
    renew_mix_delivery_lease_inner(pool, source.delivery_id, source.lease_token, Some(request))
        .await
}

pub async fn renew_mix_delivery_lease_inner(
    pool: &PgPool,
    delivery_id: Uuid,
    lease_token: Uuid,
    observation: Option<&northstar_delivery_core::mix_outbox::RenewalRequest>,
) -> Result<bool> {
    let entered = observation
        .map(|request| request.enter_statement())
        .transpose()?;
    let renewed: bool = sqlx::query_scalar("SELECT northstar_mix_delivery_renew($1,$2,$3)")
        .bind(delivery_id)
        .bind(lease_token)
        .bind(MIX_DELIVERY_LEASE_SECONDS)
        .fetch_one(pool)
        .await?;
    if let Some(request) = observation {
        request.received(
            entered.expect("observed renewal entered its statement"),
            renewed,
        )?;
    }
    if !renewed {
        MIX_DELIVERY_LEASE_LOST_TOTAL.fetch_add(1, Ordering::Relaxed);
    }
    Ok(renewed)
}

pub async fn dead_letter_mix_delivery(
    pool: &PgPool,
    delivery_id: Uuid,
    lease_token: Uuid,
    terminal_reason: &str,
    error: &str,
) -> Result<bool> {
    dead_letter_mix_delivery_inner(pool, delivery_id, lease_token, terminal_reason, error, None)
        .await
}

pub async fn dead_letter_mix_delivery_worker_observed(
    pool: &PgPool,
    request: &northstar_delivery_core::mix_outbox::SettlementRequest,
) -> Result<bool> {
    let northstar_delivery_core::mix_outbox::SettlementCommand::DeadLetter { reason, error } =
        request.command()
    else {
        anyhow::bail!("MIX dead-letter request kind mismatch");
    };
    let source = request.source();
    dead_letter_mix_delivery_inner(
        pool,
        source.delivery_id,
        source.lease_token,
        reason,
        error,
        Some(request),
    )
    .await
}

pub async fn dead_letter_mix_delivery_inner(
    pool: &PgPool,
    delivery_id: Uuid,
    lease_token: Uuid,
    terminal_reason: &str,
    error: &str,
    observation: Option<&northstar_delivery_core::mix_outbox::SettlementRequest>,
) -> Result<bool> {
    let mut transaction = pool.begin().await?;
    let moved = move_mix_delivery_to_dead_letter_tx(
        &mut transaction,
        delivery_id,
        lease_token,
        terminal_reason,
        error,
    )
    .await?;
    commit_mix_worker_settlement(
        transaction,
        observation,
        northstar_delivery_core::mix_outbox::SettlementResult::DeadLetter(moved),
    )
    .await?;
    if !moved {
        MIX_DELIVERY_LEASE_LOST_TOTAL.fetch_add(1, Ordering::Relaxed);
    } else {
        MIX_DELIVERY_DEAD_LETTERS_TOTAL.fetch_add(1, Ordering::Relaxed);
    }
    Ok(moved)
}

pub async fn retry_mix_delivery(
    pool: &PgPool,
    delivery_id: Uuid,
    lease_token: Uuid,
    route_wake_generation: i64,
    error: &str,
) -> Result<MixDeliveryRetryOutcome> {
    retry_mix_delivery_inner(
        pool,
        delivery_id,
        lease_token,
        route_wake_generation,
        error,
        None,
    )
    .await
}

pub async fn retry_mix_delivery_worker_observed(
    pool: &PgPool,
    request: &northstar_delivery_core::mix_outbox::SettlementRequest,
) -> Result<MixDeliveryRetryOutcome> {
    let northstar_delivery_core::mix_outbox::SettlementCommand::Retry { error } = request.command()
    else {
        anyhow::bail!("MIX retry request kind mismatch");
    };
    let source = request.source();
    retry_mix_delivery_inner(
        pool,
        source.delivery_id,
        source.lease_token,
        request.route_wake_generation(),
        error,
        Some(request),
    )
    .await
}

pub async fn retry_mix_delivery_inner(
    pool: &PgPool,
    delivery_id: Uuid,
    lease_token: Uuid,
    route_wake_generation: i64,
    error: &str,
    observation: Option<&northstar_delivery_core::mix_outbox::SettlementRequest>,
) -> Result<MixDeliveryRetryOutcome> {
    // The worker's claimed attempt count is intentionally *not* an authority:
    // lease recovery or a route wake can race after claim.  Hold the exact
    // recipient row while reading both durable values and while choosing
    // between retry, route-woken release, and terminal deletion.  That makes
    // a wake committed before this lock observable before the terminal branch;
    // a wake that arrives later serializes after this completion and advances
    // the then-current ordered head instead.
    let mut transaction = pool.begin().await?;
    let row = sqlx::query(
        "SELECT attempt_count,route_wake_generation
           FROM northstar_mix_delivery_lock($1,$2)",
    )
    .bind(delivery_id)
    .bind(lease_token)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(row) = row else {
        commit_mix_worker_settlement(
            transaction,
            observation,
            northstar_delivery_core::mix_outbox::SettlementResult::Retry(
                MixDeliveryRetryOutcome::LeaseLost,
            ),
        )
        .await?;
        MIX_DELIVERY_LEASE_LOST_TOTAL.fetch_add(1, Ordering::Relaxed);
        return Ok(MixDeliveryRetryOutcome::LeaseLost);
    };

    let persisted_attempt_count: i32 = row.get("attempt_count");
    let persisted_route_wake_generation: i64 = row.get("route_wake_generation");
    let next_attempt = persisted_attempt_count.saturating_add(1);
    let outcome = if next_attempt >= 20 {
        if persisted_route_wake_generation != route_wake_generation {
            // Do not consume the terminal attempt merely because a routing
            // fact arrived after claim. Keeping the persisted count unchanged
            // grants the verified route exactly one new claimed delivery; a
            // subsequent failure without another wake follows the ordinary
            // terminal branch below.
            let released: bool =
                sqlx::query_scalar("SELECT northstar_mix_delivery_release($1,$2,$3)")
                    .bind(delivery_id)
                    .bind(lease_token)
                    .bind(error)
                    .fetch_one(&mut *transaction)
                    .await?;
            anyhow::ensure!(
                released,
                "MIX route-woken retry lost its locked delivery fence"
            );
            MixDeliveryRetryOutcome::RouteWokenAtAttemptLimit
        } else {
            anyhow::ensure!(
                move_mix_delivery_to_dead_letter_tx(
                    &mut transaction,
                    delivery_id,
                    lease_token,
                    "attempt-limit",
                    error,
                )
                .await?,
                "MIX terminal retry lost its locked delivery fence"
            );
            MixDeliveryRetryOutcome::DeadLettered
        }
    } else {
        let delay = 1_i64 << u32::try_from(next_attempt.clamp(0, 10)).unwrap_or(10);
        // A capacity/route wake can commit after this worker claimed the row
        // but before it releases the lease. The row lock above makes this
        // comparison the same durable observation used for terminal routing.
        let released: bool =
            sqlx::query_scalar("SELECT northstar_mix_delivery_retry($1,$2,$3,$4,$5,$6)")
                .bind(delivery_id)
                .bind(lease_token)
                .bind(next_attempt)
                .bind(route_wake_generation)
                .bind(delay)
                .bind(error)
                .fetch_one(&mut *transaction)
                .await?;
        anyhow::ensure!(
            released,
            "MIX non-terminal retry lost its locked delivery fence"
        );
        MixDeliveryRetryOutcome::Retried
    };
    commit_mix_worker_settlement(
        transaction,
        observation,
        northstar_delivery_core::mix_outbox::SettlementResult::Retry(outcome),
    )
    .await?;
    match outcome {
        MixDeliveryRetryOutcome::LeaseLost => unreachable!("handled before the transaction"),
        MixDeliveryRetryOutcome::Retried | MixDeliveryRetryOutcome::RouteWokenAtAttemptLimit => {
            MIX_DELIVERY_RETRIES_TOTAL.fetch_add(1, Ordering::Relaxed);
        }
        MixDeliveryRetryOutcome::DeadLettered => {
            MIX_DELIVERY_DEAD_LETTERS_TOTAL.fetch_add(1, Ordering::Relaxed);
        }
    }
    Ok(outcome)
}

pub async fn defer_mix_delivery(
    pool: &PgPool,
    delivery_id: Uuid,
    lease_token: Uuid,
    route_wake_generation: i64,
    delay_seconds: i64,
) -> Result<bool> {
    defer_mix_delivery_inner(
        pool,
        delivery_id,
        lease_token,
        route_wake_generation,
        delay_seconds,
        None,
    )
    .await
}

pub async fn defer_mix_delivery_worker_observed(
    pool: &PgPool,
    request: &northstar_delivery_core::mix_outbox::SettlementRequest,
) -> Result<bool> {
    let northstar_delivery_core::mix_outbox::SettlementCommand::Defer { delay_seconds } =
        request.command()
    else {
        anyhow::bail!("MIX defer request kind mismatch");
    };
    let source = request.source();
    defer_mix_delivery_inner(
        pool,
        source.delivery_id,
        source.lease_token,
        request.route_wake_generation(),
        *delay_seconds,
        Some(request),
    )
    .await
}

pub async fn defer_mix_delivery_inner(
    pool: &PgPool,
    delivery_id: Uuid,
    lease_token: Uuid,
    route_wake_generation: i64,
    delay_seconds: i64,
    observation: Option<&northstar_delivery_core::mix_outbox::SettlementRequest>,
) -> Result<bool> {
    // `route_wake_generation` is captured atomically with the lease. A
    // verified resource wake updates the same recipient row, so the UPDATE
    // below serializes with it: if the wake committed first we release for an
    // immediate re-claim; if it waits behind this UPDATE it advances the
    // unleased head to `clock_timestamp()` afterwards. Either order retains
    // the route wake across processes without weakening the fallback delay.
    let entered = observation
        .map(|request| request.enter_statement())
        .transpose()?;
    let updated: bool = sqlx::query_scalar("SELECT northstar_mix_delivery_defer($1,$2,$3,$4)")
        .bind(delivery_id)
        .bind(lease_token)
        .bind(route_wake_generation)
        .bind(delay_seconds.clamp(1, 30))
        .fetch_one(pool)
        .await?;
    if let Some(request) = observation {
        request.received(
            entered.expect("observed defer entered its statement"),
            northstar_delivery_core::mix_outbox::SettlementResult::Defer(updated),
        )?;
    }
    if !updated {
        MIX_DELIVERY_LEASE_LOST_TOTAL.fetch_add(1, Ordering::Relaxed);
    }
    Ok(updated)
}

pub async fn commit_mix_worker_settlement(
    transaction: Transaction<'_, Postgres>,
    observation: Option<&northstar_delivery_core::mix_outbox::SettlementRequest>,
    result: northstar_delivery_core::mix_outbox::SettlementResult,
) -> Result<()> {
    if let Some(request) = observation {
        northstar_delivery_core::mix_outbox::settlement_commit_observed(
            transaction.commit(),
            request,
            result,
        )
        .await
        .map_err(northstar_room_application::mix_service::outbox::commit_error)
    } else {
        transaction.commit().await.map_err(Into::into)
    }
}

/// Make the current ordered delivery head for one recipient eligible now.
///
/// Advance only the persisted head row, preserving per-recipient order.
/// Increment its wake epoch even while leased so the current owner cannot
/// overwrite the wake with a recovery delay. Delivery still requires a fenced claim.
pub async fn wake_mix_delivery_recipient(pool: &PgPool, recipient_jid: &str) -> Result<u64> {
    let updated: i64 = sqlx::query_scalar("SELECT northstar_mix_delivery_wake($1)")
        .bind(recipient_jid)
        .fetch_one(pool)
        .await?;
    u64::try_from(updated).context("MIX recipient wake count is negative")
}

pub async fn mix_delivery_dead_letters(
    pool: &PgPool,
    before: Option<(DateTime<Utc>, Uuid)>,
    limit: i64,
) -> Result<Vec<MixDeliveryDeadLetter>> {
    let rows = sqlx::query(
        "SELECT dead_letter_id,delivery_id,event_id,channel_id,channel_jid,recipient_jid,
                attempt_count,terminal_reason,last_error,failed_at
           FROM mix_delivery_dead_letters
          WHERE ($1::timestamptz IS NULL OR (failed_at,dead_letter_id)<($1,$2))
          ORDER BY failed_at DESC,dead_letter_id DESC LIMIT $3",
    )
    .bind(before.as_ref().map(|cursor| cursor.0))
    .bind(before.as_ref().map(|cursor| cursor.1))
    .bind(limit.clamp(1, 200))
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| MixDeliveryDeadLetter {
            dead_letter_id: row.get("dead_letter_id"),
            delivery_id: row.get("delivery_id"),
            event_id: row.get("event_id"),
            channel_id: row.get("channel_id"),
            channel_jid: row.get("channel_jid"),
            recipient_jid: row.get("recipient_jid"),
            attempt_count: row.get("attempt_count"),
            terminal_reason: row.get("terminal_reason"),
            last_error: row.get("last_error"),
            failed_at: row.get("failed_at"),
        })
        .collect())
}

/// Re-admit one terminal projection at the recipient's current queue tail.
///
/// A dead-letter records historical order; it is not a license to recreate a
/// lower sequence after later recipients have already been delivered. The
/// operator action is all-or-nothing with capacity accounting, so a recovery
/// cannot silently bypass the same queue limits as normal traffic.
pub async fn requeue_mix_delivery_dead_letter(pool: &PgPool, dead_letter_id: Uuid) -> Result<bool> {
    let (mut transaction, _delivery_fence) = begin_mix_delivery_admission(pool).await?;
    // The capability locks the dead letter and the event it names, checks
    // that a queued event with the same id has the same identity, charges
    // capacity before it writes anything, restores or renews the event,
    // allocates a fresh tail sequence, inserts the recipient and only then
    // removes the dead letter.
    let outcome: Option<String> =
        sqlx::query_scalar("SELECT northstar_mix_delivery_dead_letter_requeue($1)")
            .bind(dead_letter_id)
            .fetch_one(&mut *transaction)
            .await?;
    match outcome.as_deref() {
        Some("requeued") => {
            transaction.commit().await?;
            Ok(true)
        }
        Some("missing") => {
            transaction.rollback().await?;
            Ok(false)
        }
        Some("conflict") => {
            anyhow::bail!("MIX dead-letter event identity conflicts with queued event")
        }
        Some("capacity") => {
            MIX_DELIVERY_CAPACITY_REJECTIONS_TOTAL.fetch_add(1, Ordering::Relaxed);
            anyhow::bail!("MIX delivery outbox capacity exceeded")
        }
        _ => anyhow::bail!("invalid MIX dead-letter requeue"),
    }
}
