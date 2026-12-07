//! Acquiring an idempotency record: the read-only password-change replay
//! lookup, acquisition with the request's lease, the two-phase reservation
//! and the answer for a scope that already holds a record.
use super::*;

/// Read-only fast path for the password-change success response. A completed
/// response must remain replayable after that very operation revoked the
/// presented bearer. This query deliberately takes no row/global-capacity
/// lock and never inserts: on a miss, the handler starts a new transaction in
/// the global mutation order (user/session -> idempotency -> abuse).
pub async fn lookup_password_change_replay_in_tx(
    keyring: &ApiControlKeyring,
    tx: &mut Transaction<'_, Postgres>,
    request: &IdempotencyRequest<'_>,
) -> Result<IdempotencyReplayLookup> {
    validate_request(request)?;
    anyhow::ensure!(
        request.route == "/api/v1/me/password",
        "password replay lookup used for another route"
    );
    let (current_scope, previous_scope) = keyring.scope_hashes(request);
    let (current_fingerprint, previous_fingerprint) = keyring.request_fingerprints(request);
    let rows = sqlx::query(
        "SELECT * FROM api_idempotency_records
         WHERE state='completed'
           AND (scope_hash=$1 OR ($2::bytea IS NOT NULL AND scope_hash=$2))
         ORDER BY created_at,id",
    )
    .bind(current_scope.as_slice())
    .bind(previous_scope.as_ref().map(<[u8; 32]>::as_slice))
    .fetch_all(&mut **tx)
    .await?;
    if rows.is_empty() {
        return Ok(IdempotencyReplayLookup::Miss);
    }
    if rows.len() != 1 {
        return Ok(IdempotencyReplayLookup::RotationConflict);
    }
    let row = &rows[0];
    let stored_fingerprint: Vec<u8> = row.get("request_fingerprint");
    let matches = stored_fingerprint.len() == 32
        && (bool::from(
            stored_fingerprint
                .as_slice()
                .ct_eq(current_fingerprint.as_slice()),
        ) || previous_fingerprint.as_ref().is_some_and(|previous| {
            bool::from(stored_fingerprint.as_slice().ct_eq(previous.as_slice()))
        }));
    if !matches
        || row.get::<String, _>("method") != request.method
        || row.get::<String, _>("route") != request.route
        || row.get::<String, _>("principal_kind") != request.principal_kind.as_str()
        || row.get::<Option<Uuid>, _>("request_actor_id") != request.actor_id
    {
        return Ok(IdempotencyReplayLookup::FingerprintConflict);
    }
    let id: Uuid = row.get("id");
    let request_id: Uuid = row.get("request_id");
    let scope_hash: Vec<u8> = row.get("scope_hash");
    let scope_hash: [u8; 32] = scope_hash
        .as_slice()
        .try_into()
        .context("stored password replay scope hash has invalid length")?;
    let stored_fingerprint: [u8; 32] = stored_fingerprint
        .as_slice()
        .try_into()
        .context("stored password replay fingerprint has invalid length")?;
    let status = u16::try_from(row.get::<i16, _>("response_status"))
        .context("stored password replay response status is invalid")?;
    let key_id: String = row.get("response_key_id");
    let key = keyring
        .key(&key_id)
        .context("password replay key is no longer configured")?;
    let nonce: Vec<u8> = row.get("response_nonce");
    let nonce: [u8; 12] = nonce
        .as_slice()
        .try_into()
        .context("stored password replay nonce has invalid length")?;
    let mut envelope: Vec<u8> = row.get("response_ciphertext");
    open_replay(
        key,
        nonce,
        replay_aad(id, &scope_hash, &stored_fingerprint, status),
        &mut envelope,
    )?;
    let (headers, body) = decode_replay_envelope(&envelope)?;
    Ok(IdempotencyReplayLookup::Replay(IdempotentResponse {
        request_id,
        status,
        headers,
        body,
    }))
}

pub async fn acquire_idempotency_in_tx(
    keyring: &ApiControlKeyring,
    tx: &mut Transaction<'_, Postgres>,
    request: &IdempotencyRequest<'_>,
) -> Result<IdempotencyAcquire> {
    acquire_idempotency_with_lease_in_tx(keyring, tx, request, request.lease_seconds).await
}

/// The lease a two-phase reservation commits. The mutation transaction
/// renews it to the request's full lease with
/// [`resume_reserved_idempotency_lease_in_tx`], and a mutation that does not
/// commit a response releases the reservation (see
/// [`crate::idempotency_reservation::settle`]). So this only bounds how long
/// an exact retry waits after the process stopped between the two
/// transactions, or after that release failed.
pub const IDEMPOTENCY_RESERVATION_LEASE_SECONDS: i64 = 5;

/// Reserve the idempotency record of a mutation whose transaction does more
/// than a short write, such as verifying a proof, locking evidence or running
/// an administrator command. The caller commits this reservation on its own,
/// so the cluster-wide capacity row, which this call and the record insert
/// lock until commit, is never held through the mutation itself. The
/// mutation transaction then fences itself with
/// [`resume_reserved_idempotency_lease_in_tx`].
pub async fn reserve_idempotency_in_tx(
    keyring: &ApiControlKeyring,
    tx: &mut Transaction<'_, Postgres>,
    request: &IdempotencyRequest<'_>,
) -> Result<IdempotencyAcquire> {
    acquire_idempotency_with_lease_in_tx(
        keyring,
        tx,
        request,
        IDEMPOTENCY_RESERVATION_LEASE_SECONDS,
    )
    .await
}

async fn acquire_idempotency_with_lease_in_tx(
    keyring: &ApiControlKeyring,
    tx: &mut Transaction<'_, Postgres>,
    request: &IdempotencyRequest<'_>,
    lease_seconds: i64,
) -> Result<IdempotencyAcquire> {
    validate_request(request)?;
    anyhow::ensure!((5..=300).contains(&lease_seconds), "invalid lease duration");
    let (current_scope_hash_array, previous_scope_hash) = keyring.scope_hashes(request);
    let (current_principal_hash_array, previous_principal_hash) = keyring.principal_hashes(request);
    let (current_request_fingerprint, previous_request_fingerprint) =
        keyring.request_fingerprints(request);
    let current_scope_hash = current_scope_hash_array.to_vec();
    let previous_scope_hash = previous_scope_hash.map(|hash| hash.to_vec());
    let current_principal_hash = current_principal_hash_array.to_vec();
    let previous_principal_hash = previous_principal_hash.map(|hash| hash.to_vec());

    // This singleton row is the cross-process admission lock. Never wait for
    // it while holding a pooled connection: a burst of idempotent requests
    // must not fill the pool with lock waiters and starve unrelated work.
    // The caller rolls its reservation transaction back immediately on Busy.
    let capacity_lock: Option<i64> = sqlx::query_scalar(
        "SELECT active_records FROM api_idempotency_capacity
         WHERE singleton=TRUE FOR UPDATE SKIP LOCKED",
    )
    .fetch_optional(&mut **tx)
    .await?;
    if capacity_lock.is_none() {
        // A skipped row is ordinary contention, while a missing singleton is
        // loss of the trigger-maintained authority boundary and must fail
        // hard. This MVCC visibility probe does not wait for a row lock.
        let authority_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                 SELECT 1 FROM api_idempotency_capacity WHERE singleton=TRUE
             )",
        )
        .fetch_one(&mut **tx)
        .await?;
        anyhow::ensure!(
            authority_exists,
            "API idempotency capacity authority row is missing"
        );
        return Ok(IdempotencyAcquire::Busy {
            retry_after_seconds: 1,
        });
    }

    sqlx::query(
        "DELETE FROM api_idempotency_records
         WHERE expires_at <= clock_timestamp()
           AND (scope_hash=$1 OR ($2::bytea IS NOT NULL AND scope_hash=$2))",
    )
    .bind(&current_scope_hash)
    .bind(previous_scope_hash.as_deref())
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "DELETE FROM api_idempotency_records
         WHERE state='started' AND expires_at <= clock_timestamp()
           AND (principal_hash=$1 OR ($2::bytea IS NOT NULL AND principal_hash=$2))",
    )
    .bind(&current_principal_hash)
    .bind(previous_principal_hash.as_deref())
    .execute(&mut **tx)
    .await?;

    let Some(mut rows) =
        lock_existing_records(tx, &current_scope_hash, previous_scope_hash.as_deref()).await?
    else {
        return Ok(IdempotencyAcquire::InProgress {
            retry_after_seconds: 1,
        });
    };
    if rows.len() > 1 {
        return Ok(IdempotencyAcquire::RotationConflict);
    }
    let row = if let Some(row) = rows.pop() {
        row
    } else {
        let unfinished: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM api_idempotency_records
             WHERE state='started' AND expires_at > clock_timestamp()
               AND (principal_hash=$1 OR ($2::bytea IS NOT NULL AND principal_hash=$2))
               AND ($3::uuid IS NOT NULL OR ownership_actor_id IS NULL)",
        )
        .bind(&current_principal_hash)
        .bind(previous_principal_hash.as_deref())
        .bind(request.actor_id)
        .fetch_one(&mut **tx)
        .await?;
        if unfinished >= MAX_STARTED_PER_PRINCIPAL {
            return Ok(IdempotencyAcquire::CapacityLimited {
                retry_after_seconds: 30,
            });
        }
        let principal_records: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM api_idempotency_records
             WHERE expires_at > clock_timestamp()
               AND (principal_hash=$1 OR ($2::bytea IS NOT NULL AND principal_hash=$2))
               AND ($3::uuid IS NOT NULL OR ownership_actor_id IS NULL)",
        )
        .bind(&current_principal_hash)
        .bind(previous_principal_hash.as_deref())
        .bind(request.actor_id)
        .fetch_one(&mut **tx)
        .await?;
        let global_records: i64 = sqlx::query_scalar(
            "SELECT active_records FROM api_idempotency_capacity WHERE singleton=TRUE",
        )
        .fetch_one(&mut **tx)
        .await?;
        if principal_records >= MAX_RECORDS_PER_PRINCIPAL || global_records >= MAX_GLOBAL_RECORDS {
            return Ok(IdempotencyAcquire::CapacityLimited {
                retry_after_seconds: 60,
            });
        }
        let id = Uuid::new_v4();
        let request_id = request.request_id;
        let lease_token = Uuid::new_v4();
        let inserted = sqlx::query(
            "INSERT INTO api_idempotency_records
             (id,scope_hash,principal_hash,scope_key_id,request_actor_id,ownership_actor_id,principal_kind,method,route,
              request_fingerprint,request_id,state,lease_token,lease_expires_at,expires_at)
             VALUES($1,$2,$3,$4,$5,$5,$6,$7,$8,$9,$10,'started',$11,
                    clock_timestamp()+($12*INTERVAL '1 second'),
                    clock_timestamp()+(LEAST($13,$14)*INTERVAL '1 second'))
             ON CONFLICT(scope_hash) DO NOTHING
             RETURNING *",
        )
        .bind(id)
        .bind(&current_scope_hash)
        .bind(&current_principal_hash)
        .bind(&keyring.current.id)
        .bind(request.actor_id)
        .bind(request.principal_kind.as_str())
        .bind(request.method)
        .bind(request.route)
        .bind(current_request_fingerprint.as_slice())
        .bind(request_id)
        .bind(lease_token)
        .bind(lease_seconds)
        .bind(request.ttl_seconds)
        .bind(STARTED_TTL_SECONDS)
        .fetch_optional(&mut **tx)
        .await?;
        if inserted.is_some() {
            return Ok(IdempotencyAcquire::Acquired(IdempotencyLease {
                record_id: id,
                request_id,
                guard_verified: false,
                completion_ttl_seconds: request.ttl_seconds,
                lease_token,
                scope_hash: current_scope_hash_array,
                request_fingerprint: current_request_fingerprint,
            }));
        }
        let Some(mut rows) = lock_existing_records(tx, &current_scope_hash, None).await? else {
            return Ok(IdempotencyAcquire::InProgress {
                retry_after_seconds: 1,
            });
        };
        anyhow::ensure!(rows.len() == 1, "idempotency conflict row disappeared");
        rows.pop().expect("length checked")
    };

    existing_record_result(
        keyring,
        tx,
        request,
        ExistingRecordHashes {
            current_scope: &current_scope_hash_array,
            current_principal: &current_principal_hash_array,
            current_fingerprint: &current_request_fingerprint,
            previous_fingerprint: previous_request_fingerprint.as_ref(),
        },
        row,
        lease_seconds,
    )
    .await
}

/// Lock the records of an idempotency scope without waiting, or `None` when
/// another transaction holds one. A held record belongs to a request whose
/// mutation transaction is running, so the caller answers in progress; this
/// caller holds the cluster-wide capacity row, and waiting here would stall
/// every reservation for that whole transaction. The count is an MVCC probe
/// that takes no lock.
async fn lock_existing_records(
    tx: &mut Transaction<'_, Postgres>,
    current_scope_hash: &[u8],
    previous_scope_hash: Option<&[u8]>,
) -> Result<Option<Vec<sqlx::postgres::PgRow>>> {
    let rows = sqlx::query(
        "SELECT * FROM api_idempotency_records
         WHERE scope_hash=$1 OR ($2::bytea IS NOT NULL AND scope_hash=$2)
         ORDER BY created_at,id
         FOR UPDATE SKIP LOCKED",
    )
    .bind(current_scope_hash)
    .bind(previous_scope_hash)
    .fetch_all(&mut **tx)
    .await?;
    let visible: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM api_idempotency_records
         WHERE scope_hash=$1 OR ($2::bytea IS NOT NULL AND scope_hash=$2)",
    )
    .bind(current_scope_hash)
    .bind(previous_scope_hash)
    .fetch_one(&mut **tx)
    .await?;
    if usize::try_from(visible).unwrap_or(usize::MAX) > rows.len() {
        return Ok(None);
    }
    Ok(Some(rows))
}

struct ExistingRecordHashes<'a> {
    current_scope: &'a [u8; 32],
    current_principal: &'a [u8; 32],
    current_fingerprint: &'a [u8; 32],
    previous_fingerprint: Option<&'a [u8; 32]>,
}

async fn existing_record_result(
    keyring: &ApiControlKeyring,
    tx: &mut Transaction<'_, Postgres>,
    request: &IdempotencyRequest<'_>,
    hashes: ExistingRecordHashes<'_>,
    row: sqlx::postgres::PgRow,
    lease_seconds: i64,
) -> Result<IdempotencyAcquire> {
    let stored_fingerprint: Vec<u8> = row.get("request_fingerprint");
    let fingerprint_matches = stored_fingerprint.len() == 32
        && (bool::from(
            stored_fingerprint
                .as_slice()
                .ct_eq(hashes.current_fingerprint.as_slice()),
        ) || hashes.previous_fingerprint.is_some_and(|previous| {
            bool::from(stored_fingerprint.as_slice().ct_eq(previous.as_slice()))
        }));
    if !fingerprint_matches
        || row.get::<String, _>("method") != request.method
        || row.get::<String, _>("route") != request.route
        || row.get::<String, _>("principal_kind") != request.principal_kind.as_str()
        || row.get::<Option<Uuid>, _>("request_actor_id") != request.actor_id
    {
        return Ok(IdempotencyAcquire::FingerprintConflict);
    }
    let id: Uuid = row.get("id");
    let request_id: Uuid = row.get("request_id");
    let scope_hash: Vec<u8> = row.get("scope_hash");
    let scope_hash: [u8; 32] = scope_hash
        .as_slice()
        .try_into()
        .context("stored idempotency scope hash has invalid length")?;
    let stored_fingerprint: [u8; 32] = stored_fingerprint
        .as_slice()
        .try_into()
        .context("stored keyed request fingerprint has invalid length")?;
    let needs_rotation = !bool::from(scope_hash.ct_eq(hashes.current_scope))
        || !bool::from(stored_fingerprint.ct_eq(hashes.current_fingerprint));
    if row.get::<String, _>("state") == "completed" {
        let status = u16::try_from(row.get::<i16, _>("response_status"))
            .context("stored idempotency response status is invalid")?;
        if request.route == "/api/v1/admin/invitations" && request.method == "POST" {
            let invitation_id: Option<Uuid> = row.get("replay_resource_id");
            let replayable = if let Some(invitation_id) = invitation_id {
                sqlx::query_scalar::<_, bool>(
                    "SELECT TRUE FROM invitation_tokens
                     WHERE id=$1 AND revoked_at IS NULL
                       AND (expires_at IS NULL OR expires_at > clock_timestamp())
                       AND use_count < max_uses
                     FOR SHARE",
                )
                .bind(invitation_id)
                .fetch_optional(&mut **tx)
                .await?
                .is_some()
            } else {
                false
            };
            if !replayable {
                return Ok(IdempotencyAcquire::ReplayInvalidated);
            }
        }
        if row.get::<String, _>("route") == "/api/v1/login" && status == 200 {
            let replay_session_id: Option<Uuid> = row.get("replay_session_id");
            let replay_session_token_hash: Option<Vec<u8>> = row.get("replay_session_token_hash");
            let replay_auth_generation: Option<i64> = row.get("replay_auth_generation");
            let replay_session_expires_at: Option<DateTime<Utc>> =
                row.get("replay_session_expires_at");
            let valid = match (
                replay_session_id,
                replay_session_token_hash,
                replay_auth_generation,
                replay_session_expires_at,
            ) {
                (Some(session_id), Some(token_hash), Some(generation), Some(expires_at))
                    if token_hash.len() == 32 =>
                {
                    let ownership_actor_id: Option<Uuid> = row.get("ownership_actor_id");
                    sqlx::query_scalar::<_, bool>(
                        "SELECT EXISTS(
                            SELECT 1 FROM api_sessions AS session
                            JOIN users AS actor ON actor.id=session.user_id
                            WHERE session.id=$1 AND session.token_hash=$2
                              AND session.expires_at=$3
                              AND session.expires_at > clock_timestamp()
                              AND actor.id=$4 AND actor.auth_generation=$5
                              AND NOT actor.is_disabled
                         )",
                    )
                    .bind(session_id)
                    .bind(token_hash)
                    .bind(expires_at)
                    .bind(ownership_actor_id)
                    .bind(generation)
                    .fetch_one(&mut **tx)
                    .await?
                }
                _ => false,
            };
            if !valid {
                return Ok(IdempotencyAcquire::ReplayInvalidated);
            }
        }
        anyhow::ensure!(
            row.get::<String, _>("route") != "/api/v1/login" || matches!(status, 200 | 401),
            "stored login replay status is invalid"
        );
        let key_id: String = row.get("response_key_id");
        let key = keyring
            .key(&key_id)
            .context("idempotency replay key is no longer configured")?;
        let nonce: Vec<u8> = row.get("response_nonce");
        let nonce: [u8; 12] = nonce
            .as_slice()
            .try_into()
            .context("stored idempotency replay nonce has invalid length")?;
        let mut encrypted_envelope: Vec<u8> = row.get("response_ciphertext");
        open_replay(
            key,
            nonce,
            replay_aad(id, &scope_hash, &stored_fingerprint, status),
            &mut encrypted_envelope,
        )?;
        let (headers, body) = decode_replay_envelope(&encrypted_envelope)?;
        if needs_rotation {
            let mut replacement_nonce = [0_u8; 12];
            rand::thread_rng().fill_bytes(&mut replacement_nonce);
            let mut replacement_ciphertext = encrypted_envelope;
            seal_replay(
                &keyring.current,
                replacement_nonce,
                replay_aad(id, hashes.current_scope, hashes.current_fingerprint, status),
                &mut replacement_ciphertext,
            )?;
            let updated = sqlx::query(
                "UPDATE api_idempotency_records
                 SET scope_hash=$2,principal_hash=$3,request_fingerprint=$4,
                     scope_key_id=$5,response_key_id=$5,
                     response_nonce=$6,response_ciphertext=$7,updated_at=clock_timestamp()
                 WHERE id=$1 AND scope_hash=$8 AND request_fingerprint=$9
                   AND state='completed'",
            )
            .bind(id)
            .bind(hashes.current_scope.as_slice())
            .bind(hashes.current_principal.as_slice())
            .bind(hashes.current_fingerprint.as_slice())
            .bind(&keyring.current.id)
            .bind(replacement_nonce.as_slice())
            .bind(replacement_ciphertext)
            .bind(scope_hash.as_slice())
            .bind(stored_fingerprint.as_slice())
            .execute(&mut **tx)
            .await;
            match updated {
                Ok(result) if result.rows_affected() == 1 => {}
                Ok(_) => return Ok(IdempotencyAcquire::RotationConflict),
                Err(error)
                    if error
                        .as_database_error()
                        .is_some_and(|error| error.code().as_deref() == Some("23505")) =>
                {
                    return Ok(IdempotencyAcquire::RotationConflict)
                }
                Err(error) => return Err(error.into()),
            }
        }
        return Ok(IdempotencyAcquire::Replay(IdempotentResponse {
            request_id,
            status,
            headers,
            body,
        }));
    }

    let lease_expires_at: DateTime<Utc> = row.get("lease_expires_at");
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut **tx)
        .await?;
    if lease_expires_at > now {
        return Ok(IdempotencyAcquire::InProgress {
            retry_after_seconds: u64::try_from((lease_expires_at - now).num_seconds().max(1))
                .unwrap_or(1),
        });
    }
    let lease_token = Uuid::new_v4();
    let changed = sqlx::query(
        "UPDATE api_idempotency_records
         SET lease_token=$2,lease_expires_at=clock_timestamp()+($3*INTERVAL '1 second'),
             scope_hash=$4,principal_hash=$5,request_fingerprint=$6,scope_key_id=$7,
             attempts=attempts+1,updated_at=clock_timestamp()
         WHERE id=$1 AND state='started' AND lease_expires_at <= clock_timestamp()
           AND attempts < 1000",
    )
    .bind(id)
    .bind(lease_token)
    .bind(lease_seconds)
    .bind(hashes.current_scope.as_slice())
    .bind(hashes.current_principal.as_slice())
    .bind(hashes.current_fingerprint.as_slice())
    .bind(&keyring.current.id)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    anyhow::ensure!(changed == 1, "idempotency lease could not be recovered");
    Ok(IdempotencyAcquire::Acquired(IdempotencyLease {
        record_id: id,
        request_id,
        guard_verified: row
            .get::<Option<DateTime<Utc>>, _>("guard_verified_at")
            .is_some(),
        completion_ttl_seconds: request.ttl_seconds,
        lease_token,
        scope_hash: *hashes.current_scope,
        request_fingerprint: *hashes.current_fingerprint,
    }))
}
