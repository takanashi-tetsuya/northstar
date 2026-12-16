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

    // Migration 0213: admission runs in one capability. It takes the
    // cluster-wide capacity row FOR UPDATE SKIP LOCKED (never waiting while
    // this transaction holds a pooled connection), purges this scope's and
    // principal's expired records, locks the scope's records without
    // waiting, and counts and inserts under that same capacity lock. The
    // caller rolls its reservation transaction back immediately on Busy.
    let admission = sqlx::query(
        "SELECT outcome,record_id,lease_token,retry_after
         FROM northstar_api_idempotency_admit($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
    )
    .bind(&current_scope_hash)
    .bind(previous_scope_hash.as_deref())
    .bind(&current_principal_hash)
    .bind(previous_principal_hash.as_deref())
    .bind(current_request_fingerprint.as_slice())
    .bind(&keyring.current.id)
    .bind(request.actor_id)
    .bind(request.principal_kind.as_str())
    .bind(request.method)
    .bind(request.route)
    .bind(request.request_id)
    .bind(lease_seconds)
    .bind(request.ttl_seconds)
    .fetch_optional(&mut **tx)
    .await?
    .context("idempotency admission rejected its parameters")?;
    let retry_after = || {
        admission
            .get::<Option<i64>, _>("retry_after")
            .and_then(|seconds| u64::try_from(seconds).ok())
            .unwrap_or(1)
    };
    let record_id: Option<Uuid> = admission.get("record_id");
    let row = match admission.get::<String, _>("outcome").as_str() {
        "busy" => {
            return Ok(IdempotencyAcquire::Busy {
                retry_after_seconds: retry_after(),
            })
        }
        "authority_missing" => anyhow::bail!("API idempotency capacity authority row is missing"),
        "in_progress" => {
            return Ok(IdempotencyAcquire::InProgress {
                retry_after_seconds: retry_after(),
            })
        }
        "rotation_conflict" => return Ok(IdempotencyAcquire::RotationConflict),
        "capacity_limited" => {
            return Ok(IdempotencyAcquire::CapacityLimited {
                retry_after_seconds: retry_after(),
            })
        }
        "conflict_vanished" => anyhow::bail!("idempotency conflict row disappeared"),
        "acquired" => {
            let lease_token: Uuid = admission
                .get::<Option<Uuid>, _>("lease_token")
                .context("acquired idempotency record has no lease token")?;
            return Ok(IdempotencyAcquire::Acquired(IdempotencyLease {
                record_id: record_id.context("acquired idempotency record has no id")?,
                request_id: request.request_id,
                guard_verified: false,
                completion_ttl_seconds: request.ttl_seconds,
                lease_token,
                scope_hash: current_scope_hash_array,
                request_fingerprint: current_request_fingerprint,
            }));
        }
        "existing" => {
            // The capability locked this record for the transaction, so the
            // plain read sees exactly the row it locked.
            sqlx::query("SELECT * FROM api_idempotency_records WHERE id=$1")
                .bind(record_id.context("locked idempotency record has no id")?)
                .fetch_one(&mut **tx)
                .await?
        }
        other => anyhow::bail!("unknown idempotency admission outcome {other}"),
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
                // Migration 0177: share-lock the still-active invitation
                // through its capability; runtime cannot lock the row.
                sqlx::query_scalar::<_, bool>("SELECT northstar_invitation_hold_active($1)")
                    .bind(invitation_id)
                    .fetch_one(&mut **tx)
                    .await?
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
            // Migration 0213: the capability answers FALSE when the record
            // changed since it was read or the new scope is already taken.
            let rekeyed: Option<bool> = sqlx::query_scalar(
                "SELECT northstar_api_idempotency_replay_rekey($1,$2,$3,$4,$5,$6,$7,$8,$9)",
            )
            .bind(id)
            .bind(scope_hash.as_slice())
            .bind(stored_fingerprint.as_slice())
            .bind(hashes.current_scope.as_slice())
            .bind(hashes.current_principal.as_slice())
            .bind(hashes.current_fingerprint.as_slice())
            .bind(&keyring.current.id)
            .bind(replacement_nonce.as_slice())
            .bind(replacement_ciphertext)
            .fetch_one(&mut **tx)
            .await?;
            if rekeyed != Some(true) {
                return Ok(IdempotencyAcquire::RotationConflict);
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
    // Migration 0213: the capability re-checks state, expiry and the attempt
    // ceiling under the row lock and chooses the fresh lease token.
    let lease_token: Uuid = sqlx::query_scalar::<_, Option<Uuid>>(
        "SELECT northstar_api_idempotency_lease_recover($1,$2,$3,$4,$5,$6)",
    )
    .bind(id)
    .bind(lease_seconds)
    .bind(hashes.current_scope.as_slice())
    .bind(hashes.current_principal.as_slice())
    .bind(hashes.current_fingerprint.as_slice())
    .bind(&keyring.current.id)
    .fetch_one(&mut **tx)
    .await?
    .context("idempotency lease could not be recovered")?;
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
