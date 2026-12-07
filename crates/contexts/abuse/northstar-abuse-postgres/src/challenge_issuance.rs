//! Atomic issuance-window, capacity, actor-state, and challenge persistence.

use crate::actor_state::{lock_db_states, persist_db_states};
use anyhow::Result;
use northstar_abuse_application::guard::records::{DbActorState, IssueRecord, IssueRequest};
use northstar_abuse_application::guard::ChallengeCapacityExceeded;
use northstar_abuse_policy::PowChallenge;
use northstar_time::{DateTime, Utc};
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::{
    collections::{BTreeMap, HashMap},
    time::Duration,
};

pub(crate) async fn issue(
    pool: &PgPool,
    request: IssueRequest,
    sign: impl FnOnce(&mut [DbActorState], DateTime<Utc>) -> Result<IssueRecord>,
) -> Result<PowChallenge> {
    let mut tx = pool.begin().await?;
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *tx)
        .await?;
    // This transaction-wide gate makes the global and per-actor active-row
    // checks exact across processes.
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(northstar_abuse_policy::CHALLENGE_CAPACITY_ADVISORY_LOCK)
        .execute(&mut *tx)
        .await?;

    let mut issue_keys = request
        .issue_groups
        .iter()
        .flat_map(|(keys, _)| keys.iter().cloned())
        .collect::<Vec<_>>();
    issue_keys.sort();
    issue_keys.dedup();
    insert_issue_windows(&mut tx, &issue_keys).await?;
    let mut issue_state = lock_issue_windows(&mut tx, &issue_keys).await?;
    if issue_state.len() < issue_keys.len() {
        // The bounded cleanup deletes stale windows without the capacity
        // lock. One that committed between the first-use insert and the
        // locking read removed a window; the final UPDATE would then drop
        // this issue event. A recreated window is fresh, so the cleanup
        // cannot select it again.
        let missing = issue_keys
            .iter()
            .filter(|key| !issue_state.contains_key(*key))
            .cloned()
            .collect::<Vec<_>>();
        insert_issue_windows(&mut tx, &missing).await?;
        issue_state.extend(lock_issue_windows(&mut tx, &missing).await?);
        anyhow::ensure!(
            issue_state.len() == issue_keys.len(),
            "challenge issue windows disappeared while they were being locked"
        );
    }
    let mut merged_issue_state = BTreeMap::new();
    for (group, limit) in request.issue_groups {
        let mut events = group
            .iter()
            .filter_map(|key| issue_state.get(key))
            .flatten()
            .copied()
            .collect::<Vec<_>>();
        events.sort();
        events.dedup();
        trim_issue_events(&mut events, now, request.window);
        if events.len() >= limit {
            let retry_after_seconds = events
                .first()
                .map(|oldest| retry_after_db(Some(*oldest + duration(request.window)), now))
                .unwrap_or(1);
            return Err(ChallengeCapacityExceeded {
                retry_after_seconds,
            }
            .into());
        }
        events.push(now);
        for key in group {
            merged_issue_state.insert(key, events.clone());
        }
    }
    for (key, events) in merged_issue_state {
        sqlx::query("UPDATE abuse_challenge_issue_windows SET event_times=$2, updated_at=$3 WHERE actor_key=$1")
            .bind(key).bind(events).bind(now).execute(&mut *tx).await?;
    }

    let capacity_actor_keys = request
        .capacity_groups
        .iter()
        .flat_map(|(keys, _)| keys.iter().cloned())
        .collect::<Vec<_>>();
    let (global_count, global_available_at): (i64, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT COUNT(*)::bigint,MIN(expires_at)
         FROM abuse_pow_challenges WHERE expires_at > $1",
    )
    .bind(now)
    .fetch_one(&mut *tx)
    .await?;
    if global_count
        >= i64::try_from(northstar_abuse_policy::MAX_ACTIVE_POW_CHALLENGES_GLOBAL)
            .unwrap_or(i64::MAX)
    {
        return Err(ChallengeCapacityExceeded {
            retry_after_seconds: retry_after_db(global_available_at, now),
        }
        .into());
    }
    for (group, limit) in &request.capacity_groups {
        let (count, available_at): (i64, Option<DateTime<Utc>>) = sqlx::query_as(
            "SELECT COUNT(*)::bigint,MIN(expires_at)
             FROM abuse_pow_challenges
             WHERE expires_at > $1 AND capacity_actor_keys && $2::text[]",
        )
        .bind(now)
        .bind(group)
        .fetch_one(&mut *tx)
        .await?;
        if count >= i64::try_from(*limit).unwrap_or(i64::MAX) {
            return Err(ChallengeCapacityExceeded {
                retry_after_seconds: retry_after_db(available_at, now),
            }
            .into());
        }
    }

    let mut states = lock_db_states(&mut tx, &request.actor_state_keys, now).await?;
    let record = sign(&mut states, now)?;
    persist_db_states(&mut tx, &states).await?;
    let challenge = record.challenge;
    sqlx::query(
        "INSERT INTO abuse_pow_challenges (id,action,subject_hash,key_id,prefix,work_factor,not_before,expires_at,actor_sequences,requirement,capacity_actor_keys,protocol_version,intent_method,intent_path,body_sha256,server_nonce,issued_at)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)",
    )
    .bind(challenge.challenge_id)
    .bind(record.action.as_str())
    .bind(record.subject_hash)
    .bind(&challenge.key_id)
    .bind(&challenge.prefix)
    .bind(i64::try_from(challenge.requirement.work_factor).unwrap_or(i64::MAX))
    .bind(now + duration(Duration::from_secs(challenge.requirement.hard_wait_seconds)))
    .bind(challenge.expires_at)
    .bind(record.actor_sequences)
    .bind(serde_json::to_value(&challenge.requirement)?)
    .bind(capacity_actor_keys)
    .bind(i16::try_from(challenge.version).unwrap_or(i16::MAX))
    .bind(record.intent_method)
    .bind(record.intent_path)
    .bind(record.body_sha256)
    .bind(&challenge.server_nonce)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(challenge)
}

async fn insert_issue_windows(tx: &mut Transaction<'_, Postgres>, keys: &[String]) -> Result<()> {
    sqlx::query(
        "INSERT INTO abuse_challenge_issue_windows (actor_key, updated_at)
         SELECT key, clock_timestamp() FROM UNNEST($1::text[]) AS key
         ON CONFLICT (actor_key) DO NOTHING",
    )
    .bind(keys)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn lock_issue_windows(
    tx: &mut Transaction<'_, Postgres>,
    keys: &[String],
) -> Result<HashMap<String, Vec<DateTime<Utc>>>> {
    let rows = sqlx::query(
        "SELECT actor_key,event_times FROM abuse_challenge_issue_windows
         WHERE actor_key=ANY($1) ORDER BY actor_key FOR UPDATE",
    )
    .bind(keys)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| {
            (
                row.get::<String, _>("actor_key"),
                row.get::<Vec<DateTime<Utc>>, _>("event_times"),
            )
        })
        .collect())
}

fn duration(value: Duration) -> northstar_time::Duration {
    northstar_time::Duration::seconds(i64::try_from(value.as_secs()).unwrap_or(i64::MAX))
}

fn trim_issue_events(events: &mut Vec<DateTime<Utc>>, now: DateTime<Utc>, window: Duration) {
    let cutoff = now - duration(window);
    events.retain(|event| *event >= cutoff && *event <= now);
    if events.len() > 4_096 {
        events.drain(..events.len() - 4_096);
    }
}

fn retry_after_db(available_at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> u64 {
    available_at
        .map(|available_at| {
            u64::try_from(
                available_at
                    .signed_duration_since(now)
                    .num_milliseconds()
                    .max(1)
                    .saturating_add(999)
                    / 1_000,
            )
            .unwrap_or(u64::MAX)
        })
        .unwrap_or(1)
        .max(1)
}
