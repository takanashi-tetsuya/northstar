//! The lease of an acquired record: resuming it, the anti-abuse marker,
//! releasing or yielding it, binding the session and actor, completing the
//! response, and cleaning up expired records.
use super::codec::validate_replay_headers;
use super::*;

/// Renew a reservation immediately before entering its mutation transaction.
/// The exact lease token fences a recovered worker from committing after a
/// retry has taken ownership.
pub async fn resume_idempotency_lease_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    lease: &IdempotencyLease,
    lease_seconds: i64,
) -> Result<bool> {
    resume_idempotency_lease_fence_in_tx(tx, lease.record_id, lease.lease_token, lease_seconds)
        .await
}

pub async fn resume_idempotency_lease_fence_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    record_id: Uuid,
    lease_token: Uuid,
    lease_seconds: i64,
) -> Result<bool> {
    anyhow::ensure!((5..=300).contains(&lease_seconds), "invalid lease duration");
    Ok(sqlx::query(
        "UPDATE api_idempotency_records
         SET lease_expires_at=clock_timestamp()+($3*INTERVAL '1 second'),
             updated_at=clock_timestamp()
         WHERE id=$1 AND state='started' AND lease_token=$2
           AND lease_expires_at > clock_timestamp()",
    )
    .bind(record_id)
    .bind(lease_token)
    .bind(lease_seconds)
    .execute(&mut **tx)
    .await?
    .rows_affected()
        == 1)
}

/// Renew a lease that [`reserve_idempotency_in_tx`] committed, as the first
/// write of the mutation transaction it reserved. The lease token alone
/// fences: a retry replaces it only after the short reservation lease expired
/// and under the record's row lock, and once this update holds that lock a
/// retry neither takes the record over nor waits for it. A reservation whose
/// short lease lapsed while its mutation waited for a pool connection is
/// therefore still resumed unless a retry has taken it over.
pub async fn resume_reserved_idempotency_lease_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    lease: &IdempotencyLease,
    lease_seconds: i64,
) -> Result<bool> {
    anyhow::ensure!((5..=300).contains(&lease_seconds), "invalid lease duration");
    Ok(sqlx::query(
        "UPDATE api_idempotency_records
         SET lease_expires_at=clock_timestamp()+($3*INTERVAL '1 second'),
             updated_at=clock_timestamp()
         WHERE id=$1 AND state='started' AND lease_token=$2",
    )
    .bind(lease.record_id)
    .bind(lease.lease_token)
    .bind(lease_seconds)
    .execute(&mut **tx)
    .await?
    .rows_affected()
        == 1)
}

/// Persist that the exact request body passed its anti-abuse gate. Persistent
/// one-use proof consumption and this marker must be in the same PostgreSQL
/// transaction as the protected mutation (or its durable replay response).
pub async fn mark_idempotency_guard_verified_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    lease: &IdempotencyLease,
) -> Result<bool> {
    mark_idempotency_guard_verified_fence_in_tx(tx, lease.record_id, lease.lease_token).await
}

pub async fn mark_idempotency_guard_verified_fence_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    record_id: Uuid,
    lease_token: Uuid,
) -> Result<bool> {
    Ok(sqlx::query(
        "UPDATE api_idempotency_records
         SET guard_verified_at=COALESCE(guard_verified_at,clock_timestamp()),
             updated_at=clock_timestamp()
         WHERE id=$1 AND state='started' AND lease_token=$2
           AND lease_expires_at > clock_timestamp()",
    )
    .bind(record_id)
    .bind(lease_token)
    .execute(&mut **tx)
    .await?
    .rows_affected()
        == 1)
}

/// Release an uncommitted reservation after a deterministic rejection. The
/// lease token prevents an old worker from deleting a recovered request.
pub async fn abandon_idempotency_lease(
    pool: &sqlx::PgPool,
    lease: &IdempotencyLease,
) -> Result<bool> {
    Ok(sqlx::query(
        "DELETE FROM api_idempotency_records
         WHERE id=$1 AND state='started' AND lease_token=$2",
    )
    .bind(lease.record_id)
    .bind(lease.lease_token)
    .execute(pool)
    .await?
    .rows_affected()
        == 1)
}

/// Yield an unfinished request lease without erasing a committed anti-abuse
/// marker. This is used when bounded expensive work is temporarily
/// unavailable after the exact request already consumed its one-use proof.
/// A retry can immediately take a fresh fenced lease, while the old worker's
/// token can no longer resume or commit the request.
pub async fn yield_idempotency_lease(
    pool: &sqlx::PgPool,
    lease: &IdempotencyLease,
) -> Result<bool> {
    Ok(sqlx::query(YIELD_IDEMPOTENCY_LEASE)
        .bind(lease.record_id)
        .bind(lease.lease_token)
        .execute(pool)
        .await?
        .rows_affected()
        == 1)
}

/// Transactional counterpart of [`yield_idempotency_lease`], used when the
/// request's refusal commits in the same transaction, so the refusal and the
/// yielded lease become visible together.
pub async fn yield_idempotency_lease_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    lease: &IdempotencyLease,
) -> Result<bool> {
    Ok(sqlx::query(YIELD_IDEMPOTENCY_LEASE)
        .bind(lease.record_id)
        .bind(lease.lease_token)
        .execute(&mut **tx)
        .await?
        .rows_affected()
        == 1)
}

const YIELD_IDEMPOTENCY_LEASE: &str = "UPDATE api_idempotency_records
     SET lease_expires_at=clock_timestamp(),updated_at=clock_timestamp()
     WHERE id=$1 AND state='started' AND lease_token=$2
       AND lease_expires_at > clock_timestamp()";

/// Transactional counterpart used when a deterministic anti-abuse denial has
/// already changed one-use challenge or penalty state. Deleting the lease and
/// committing the denial together makes an exact retry unambiguous; backend
/// failures roll both changes back.
pub async fn abandon_idempotency_lease_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    lease: &IdempotencyLease,
) -> Result<bool> {
    abandon_idempotency_lease_fence_in_tx(tx, lease.record_id, lease.lease_token).await
}

pub async fn abandon_idempotency_lease_fence_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    record_id: Uuid,
    lease_token: Uuid,
) -> Result<bool> {
    Ok(sqlx::query(
        "DELETE FROM api_idempotency_records
         WHERE id=$1 AND state='started' AND lease_token=$2",
    )
    .bind(record_id)
    .bind(lease_token)
    .execute(&mut **tx)
    .await?
    .rows_affected()
        == 1)
}

pub async fn bind_idempotency_session_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    lease: &IdempotencyLease,
    session_id: Uuid,
    token_hash: &[u8],
    auth_generation: i64,
    session_expires_at: DateTime<Utc>,
) -> Result<bool> {
    anyhow::ensure!(token_hash.len() == 32, "invalid session token digest");
    anyhow::ensure!(auth_generation >= 0, "invalid authentication generation");
    Ok(sqlx::query(
        "UPDATE api_idempotency_records
         SET replay_session_id=$3,replay_session_token_hash=$4,
             replay_auth_generation=$5,replay_session_expires_at=$6,
             expires_at=LEAST(expires_at,$6),updated_at=clock_timestamp()
         WHERE id=$1 AND state='started' AND lease_token=$2
           AND ownership_actor_id IS NOT NULL
           AND replay_session_id IS NULL",
    )
    .bind(lease.record_id)
    .bind(lease.lease_token)
    .bind(session_id)
    .bind(token_hash)
    .bind(auth_generation)
    .bind(session_expires_at)
    .execute(&mut **tx)
    .await?
    .rows_affected()
        == 1)
}

pub async fn complete_idempotency_in_tx(
    keyring: &ApiControlKeyring,
    tx: &mut Transaction<'_, Postgres>,
    lease: &IdempotencyLease,
    status: u16,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> Result<bool> {
    complete_idempotency_with_resource_in_tx(keyring, tx, lease, status, headers, body, None).await
}

pub async fn complete_idempotency_with_resource_in_tx(
    keyring: &ApiControlKeyring,
    tx: &mut Transaction<'_, Postgres>,
    lease: &IdempotencyLease,
    status: u16,
    headers: &BTreeMap<String, String>,
    body: &[u8],
    replay_resource_id: Option<Uuid>,
) -> Result<bool> {
    anyhow::ensure!(
        (100..=599).contains(&status),
        "invalid HTTP response status"
    );
    validate_replay_headers(headers)?;
    anyhow::ensure!(
        body.len() <= MAX_REPLAY_BODY_BYTES,
        "replay response exceeds the database bound"
    );
    let mut nonce = [0_u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let mut ciphertext = encode_replay_envelope(headers, body)?;
    seal_replay(
        &keyring.current,
        nonce,
        replay_aad(
            lease.record_id,
            &lease.scope_hash,
            &lease.request_fingerprint,
            status,
        ),
        &mut ciphertext,
    )?;
    let replay_ttl_seconds = if status >= 400 {
        lease.completion_ttl_seconds.min(STARTED_TTL_SECONDS)
    } else {
        lease.completion_ttl_seconds
    };
    let completed = sqlx::query(
        "UPDATE api_idempotency_records
         SET state='completed',lease_token=NULL,lease_expires_at=NULL,
             response_status=$3,response_key_id=$4,
             response_nonce=$5,response_ciphertext=$6,
             replay_resource_id=$8,
             expires_at=LEAST(
                 clock_timestamp()+($7*INTERVAL '1 second'),
                 COALESCE(replay_session_expires_at,'infinity'::timestamptz),
                 COALESCE(
                     (SELECT expires_at FROM invitation_tokens WHERE id=$8),
                     'infinity'::timestamptz
                 )
             ),
             completed_at=clock_timestamp(),updated_at=clock_timestamp()
         WHERE id=$1 AND state='started' AND lease_token=$2",
    )
    .bind(lease.record_id)
    .bind(lease.lease_token)
    .bind(i16::try_from(status).expect("HTTP status fits i16"))
    .bind(&keyring.current.id)
    .bind(nonce.as_slice())
    .bind(ciphertext)
    .bind(replay_ttl_seconds)
    .bind(replay_resource_id)
    .execute(&mut **tx)
    .await?
    .rows_affected()
        == 1;
    Ok(completed)
}

pub async fn bind_idempotency_actor_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    lease: &IdempotencyLease,
    actor_id: Uuid,
) -> Result<bool> {
    Ok(sqlx::query(
        "UPDATE api_idempotency_records SET ownership_actor_id=$3,updated_at=clock_timestamp()
         WHERE id=$1 AND state='started' AND lease_token=$2 AND ownership_actor_id IS NULL",
    )
    .bind(lease.record_id)
    .bind(lease.lease_token)
    .bind(actor_id)
    .execute(&mut **tx)
    .await?
    .rows_affected()
        == 1)
}

pub async fn cleanup_expired_idempotency(pool: &sqlx::PgPool, limit: i64) -> Result<u64> {
    anyhow::ensure!((1..=10_000).contains(&limit), "cleanup limit is invalid");
    let result = sqlx::query(
        "DELETE FROM api_idempotency_records WHERE id IN (
            SELECT id FROM api_idempotency_records
            WHERE expires_at <= clock_timestamp()
            ORDER BY expires_at,id LIMIT $1 FOR UPDATE SKIP LOCKED
         )",
    )
    .bind(limit)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}
