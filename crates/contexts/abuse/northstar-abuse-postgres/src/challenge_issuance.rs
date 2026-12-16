//! Atomic issuance-window, capacity, actor-state, and challenge persistence.

use crate::actor_state::{lock_db_states, persist_db_states};
use anyhow::Result;
use northstar_abuse_application::guard::records::{DbActorState, IssueRecord, IssueRequest};
use northstar_abuse_application::guard::ChallengeCapacityExceeded;
use northstar_abuse_policy::PowChallenge;
use northstar_time::{DateTime, Utc};
use sqlx::PgPool;
use std::time::Duration;

pub(crate) async fn issue(
    pool: &PgPool,
    request: IssueRequest,
    sign: impl FnOnce(&mut [DbActorState], DateTime<Utc>) -> Result<IssueRecord>,
) -> Result<PowChallenge> {
    let mut tx = pool.begin().await?;
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *tx)
        .await?;

    let (issue_keys, issue_group_sizes, issue_limits) = flatten_groups(&request.issue_groups);
    let (capacity_keys, capacity_group_sizes, capacity_limits) =
        flatten_groups(&request.capacity_groups);
    // Migration 0218: under the challenge capacity advisory lock, the
    // capability checks every issue window and the global and per-actor
    // active-challenge limits, and records this issue in the windows only
    // when every check passed. The lock stays held until commit, so the
    // insert below sees the same counts.
    let retry_after_seconds: Option<i64> = sqlx::query_scalar(
        "SELECT northstar_abuse_challenge_issue_reserve($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(now)
    .bind(i64::try_from(request.window.as_secs()).unwrap_or(i64::MAX))
    .bind(&issue_keys)
    .bind(&issue_group_sizes)
    .bind(&issue_limits)
    .bind(&capacity_keys)
    .bind(&capacity_group_sizes)
    .bind(&capacity_limits)
    .fetch_one(&mut *tx)
    .await?;
    match retry_after_seconds {
        Some(0) => {}
        Some(retry_after_seconds) => {
            return Err(ChallengeCapacityExceeded {
                retry_after_seconds: u64::try_from(retry_after_seconds).unwrap_or(1).max(1),
            }
            .into());
        }
        None => anyhow::bail!("challenge issue request is outside the stored bounds"),
    }

    let mut states = lock_db_states(&mut tx, &request.actor_state_keys, now).await?;
    let record = sign(&mut states, now)?;
    persist_db_states(&mut tx, &states).await?;
    let challenge = record.challenge;
    let capacity_actor_keys = request
        .capacity_groups
        .iter()
        .flat_map(|(keys, _)| keys.iter().cloned())
        .collect::<Vec<_>>();
    let inserted: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_abuse_pow_challenge_insert($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)",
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
    .fetch_one(&mut *tx)
    .await?;
    match inserted {
        Some(true) => {}
        Some(false) => anyhow::bail!("proof-of-work challenge was not stored"),
        None => anyhow::bail!("proof-of-work challenge is outside the stored bounds"),
    }
    tx.commit().await?;
    Ok(challenge)
}

/// Flatten `(keys, limit)` groups into the key, group-size and limit arrays
/// the capability takes. Group order is kept: a key in several issue groups
/// keeps the events of the last one, as before.
fn flatten_groups(groups: &[(Vec<String>, usize)]) -> (Vec<String>, Vec<i32>, Vec<i32>) {
    let keys = groups
        .iter()
        .flat_map(|(keys, _)| keys.iter().cloned())
        .collect::<Vec<_>>();
    let sizes = groups
        .iter()
        .map(|(keys, _)| i32::try_from(keys.len()).unwrap_or(i32::MAX))
        .collect::<Vec<_>>();
    let limits = groups
        .iter()
        .map(|(_, limit)| i32::try_from(*limit).unwrap_or(i32::MAX))
        .collect::<Vec<_>>();
    (keys, sizes, limits)
}

fn duration(value: Duration) -> northstar_time::Duration {
    northstar_time::Duration::seconds(i64::try_from(value.as_secs()).unwrap_or(i64::MAX))
}
