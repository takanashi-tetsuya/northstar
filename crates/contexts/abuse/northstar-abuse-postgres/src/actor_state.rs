//! PostgreSQL row locking and persistence for anti-abuse actor state.

use anyhow::Result;
use northstar_abuse_application::guard::records::DbActorState;
use northstar_abuse_policy::message_admission::AbuseStateBusy;
use northstar_time::{DateTime, Utc};
use sqlx::{PgPool, Postgres, Row, Transaction};

pub(crate) async fn lock_db_states(
    tx: &mut Transaction<'_, Postgres>,
    keys: &[String],
    now: DateTime<Utc>,
) -> Result<Vec<DbActorState>> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let mut keys = keys.to_vec();
    keys.sort();
    keys.dedup();

    // The capability try-locks every key's advisory gate (a hot account or
    // NAT address is busy, not a reason to wait) and locks the stored rows
    // with NOWAIT. A key without a row comes back as an empty state; the gate
    // keeps every other transaction from storing one meanwhile. Both kinds of
    // contention surface as SQLSTATE 55P03, a retryable busy outcome.
    let rows = sqlx::query(
        "SELECT state_key, event_times, penalty_level, last_activity, blocked_until, sequence
         FROM northstar_abuse_actor_states_lock($1, $2)",
    )
    .bind(&keys)
    .bind(now)
    .fetch_all(&mut **tx)
    .await
    .map_err(|error| {
        if error
            .as_database_error()
            .and_then(|database| database.code())
            .as_deref()
            == Some("55P03")
        {
            anyhow::Error::new(AbuseStateBusy)
        } else {
            anyhow::Error::new(error)
        }
    })?;
    let states = rows
        .into_iter()
        .map(|row| DbActorState {
            key: row.get("state_key"),
            events: row.get("event_times"),
            penalty_level: u32::try_from(row.get::<i32, _>("penalty_level")).unwrap_or(10),
            last_activity: row.get("last_activity"),
            blocked_until: row.get("blocked_until"),
            sequence: row.get("sequence"),
        })
        .collect::<Vec<_>>();
    anyhow::ensure!(
        states.len() == keys.len(),
        "anti-abuse actor state rows disappeared while they were being locked"
    );
    Ok(states)
}

pub(crate) async fn persist_db_states(
    tx: &mut Transaction<'_, Postgres>,
    states: &[DbActorState],
) -> Result<()> {
    if states.is_empty() {
        return Ok(());
    }
    let keys = states
        .iter()
        .map(|state| state.key.clone())
        .collect::<Vec<_>>();
    let events = states
        .iter()
        .flat_map(|state| state.events.iter().copied())
        .collect::<Vec<DateTime<Utc>>>();
    let event_counts = states
        .iter()
        .map(|state| i32::try_from(state.events.len()).unwrap_or(i32::MAX))
        .collect::<Vec<_>>();
    let penalty_levels = states
        .iter()
        .map(|state| i32::try_from(state.penalty_level).unwrap_or(10))
        .collect::<Vec<_>>();
    let last_activity = states
        .iter()
        .map(|state| state.last_activity)
        .collect::<Vec<_>>();
    let blocked_until = states
        .iter()
        .map(|state| state.blocked_until)
        .collect::<Vec<_>>();
    let sequences = states
        .iter()
        .map(|state| state.sequence)
        .collect::<Vec<_>>();
    // The capability writes only keys whose gate this transaction holds,
    // never winds a sequence back, and bounds every field. It stores a state
    // without a row only if something was charged to it.
    let persisted: Option<bool> =
        sqlx::query_scalar("SELECT northstar_abuse_actor_states_persist($1,$2,$3,$4,$5,$6,$7)")
            .bind(&keys)
            .bind(&events)
            .bind(&event_counts)
            .bind(&penalty_levels)
            .bind(&last_activity)
            .bind(&blocked_until)
            .bind(&sequences)
            .fetch_one(&mut **tx)
            .await?;
    match persisted {
        Some(true) => Ok(()),
        Some(false) => anyhow::bail!("anti-abuse actor states were not held by this transaction"),
        None => anyhow::bail!("anti-abuse actor states are outside the stored bounds"),
    }
}

/// Lock, apply an application decision, persist, and commit one update as a
/// unit. The callback is synchronous, so it cannot hold row locks across
/// unrelated I/O; all policy and key-rotation decisions stay in the caller.
pub(crate) async fn update_states(
    pool: &PgPool,
    keys: &[String],
    update: impl FnOnce(&mut [DbActorState], DateTime<Utc>),
) -> Result<()> {
    let mut tx = pool.begin().await?;
    apply_in_tx(&mut tx, keys, update).await?;
    tx.commit().await?;
    Ok(())
}

/// Whether one of the states is a mark that stays valid for longer than
/// `remaining_seconds`. A plain read: it takes no gate and creates no row.
pub(crate) async fn marked_beyond(
    pool: &PgPool,
    keys: &[String],
    remaining_seconds: i64,
) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM abuse_actor_states
                         WHERE state_key = ANY($1)
                           AND blocked_until > clock_timestamp() + $2 * INTERVAL '1 second')",
    )
    .bind(keys)
    .bind(remaining_seconds)
    .fetch_one(pool)
    .await?)
}

/// Advance actor states and persist them with their requirement under the
/// same actor-state locks. Decay and key-rotation policy remain in the
/// application callback.
pub(crate) async fn advance_requirement<R>(
    pool: &PgPool,
    keys: &[String],
    decide: impl FnOnce(&mut [DbActorState], DateTime<Utc>) -> R,
) -> Result<R> {
    let mut tx = pool.begin().await?;
    let requirement = apply_in_tx(&mut tx, keys, decide).await?;
    tx.commit().await?;
    Ok(requirement)
}

/// Apply a policy decision inside a larger business transaction. The actor
/// rows and the decision's persistence commit with that transaction.
pub(crate) async fn apply_in_tx<R>(
    tx: &mut Transaction<'_, Postgres>,
    keys: &[String],
    decide: impl FnOnce(&mut [DbActorState], DateTime<Utc>) -> R,
) -> Result<R> {
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut **tx)
        .await?;
    let mut states = lock_db_states(tx, keys, now).await?;
    let requirement = decide(&mut states, now);
    persist_db_states(tx, &states).await?;
    Ok(requirement)
}
