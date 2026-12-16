-- Move API idempotency records and the admission capacity row behind
-- capabilities (database role split, API control slice one).
--
-- Runtime admitted, locked, renewed, completed and purged idempotency records,
-- and took the cluster-wide admission lock on api_idempotency_capacity, with
-- arbitrary SQL. A caller with arbitrary runtime SQL could insert records past
-- the per-principal and global limits without the admission lock, take over
-- or complete another request's lease, rewrite a stored replay, or delete
-- records that still fence a retry.
--
-- Every write and every row lock on api_idempotency_records and
-- api_idempotency_capacity now goes through one of the SECURITY DEFINER
-- capabilities below, owned by the migration role, with search_path pinned
-- and EXECUTE granted only to runtime by the capability manifest. Runtime
-- keeps SELECT on both tables and loses INSERT, UPDATE and DELETE. The
-- command capabilities of migrations 0153, 0154 and 0156 keep their own
-- admission and are unchanged.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an empty
-- set for a table result); a precondition failure returns FALSE (NULL for a
-- lease token, an empty set for a table result).
--
-- Invariants the capabilities keep from the statements they replace:
--   * admission takes the capacity singleton FOR UPDATE SKIP LOCKED first,
--     answers busy without waiting when another admission holds it, and keeps
--     it until the caller commits; the per-principal and global counts and
--     the insert all run inside the same capability under that lock, and the
--     limits (32 started and 128 live records per principal, 100000 records
--     in the cluster) are fixed here, not passed in;
--   * records of the requested scope are locked FOR UPDATE SKIP LOCKED, and a
--     record held by another transaction answers in progress, so admission
--     never waits on a row while it holds the cluster-wide lock;
--   * the lease token fences every later write: renewal, the anti-abuse
--     marker, yielding, abandoning, binding the session or actor, and
--     completion each touch only the started record holding that token;
--   * an expired lease is taken over at most 1000 times, with a fresh token
--     chosen here, never by the caller.
--
-- Runtime keeps, by design: the keyed hashes and fingerprints and the
-- encryption of replays (the keyring never enters the database); the
-- constant-time comparison of a stored fingerprint, method, route, principal
-- kind and actor with the request; the read-only replay lookup of a password
-- change; the replay checks of an invitation or a login; and the choice of
-- replay lifetime, which the capability bounds to 60..86400 seconds.

CREATE FUNCTION northstar_api_idempotency_admit(
    current_scope BYTEA,
    previous_scope BYTEA,
    current_principal BYTEA,
    previous_principal BYTEA,
    current_fingerprint BYTEA,
    current_key_id TEXT,
    requested_actor UUID,
    requested_principal_kind TEXT,
    requested_method TEXT,
    requested_route TEXT,
    proposed_request_id UUID,
    requested_lease_seconds BIGINT,
    requested_ttl_seconds BIGINT
) RETURNS TABLE(outcome TEXT, record_id UUID, lease_token UUID, retry_after BIGINT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_idempotency_admit$
DECLARE
    locked_record UUID;
    locked_count BIGINT := 0;
    visible_count BIGINT;
    active_count BIGINT;
    capacity_count BIGINT;
    candidate RECORD;
BEGIN
    IF current_scope IS NULL OR pg_catalog.octet_length(current_scope) <> 32
       OR current_principal IS NULL OR pg_catalog.octet_length(current_principal) <> 32
       OR current_fingerprint IS NULL OR pg_catalog.octet_length(current_fingerprint) <> 32
       OR (previous_scope IS NULL) <> (previous_principal IS NULL)
       OR (previous_scope IS NOT NULL AND (
           pg_catalog.octet_length(previous_scope) <> 32
           OR pg_catalog.octet_length(previous_principal) <> 32))
       OR current_key_id IS NULL
       OR pg_catalog.octet_length(current_key_id) NOT BETWEEN 8 AND 32
       OR requested_principal_kind IS NULL
       OR requested_principal_kind NOT IN ('anonymous','user','admin','upload')
       OR requested_method IS NULL
       OR requested_method NOT IN ('POST','PUT','PATCH','DELETE')
       OR requested_route IS NULL
       OR pg_catalog.octet_length(requested_route) NOT BETWEEN 1 AND 512
       OR proposed_request_id IS NULL
       OR requested_lease_seconds IS NULL OR requested_lease_seconds NOT BETWEEN 5 AND 300
       OR requested_ttl_seconds IS NULL OR requested_ttl_seconds NOT BETWEEN 60 AND 86400 THEN
        RETURN;
    END IF;

    -- The cross-process admission lock. Never wait for it: a burst of
    -- idempotent requests must not fill the pool with lock waiters.
    SELECT capacity.active_records INTO capacity_count
      FROM api_idempotency_capacity capacity
     WHERE capacity.singleton
     FOR UPDATE SKIP LOCKED;
    IF NOT FOUND THEN
        IF NOT EXISTS (SELECT 1 FROM api_idempotency_capacity WHERE singleton) THEN
            outcome := 'authority_missing'; RETURN NEXT; RETURN;
        END IF;
        outcome := 'busy'; retry_after := 1; RETURN NEXT; RETURN;
    END IF;

    DELETE FROM api_idempotency_records reservation
     WHERE reservation.expires_at <= pg_catalog.clock_timestamp()
       AND (reservation.scope_hash = current_scope
            OR (previous_scope IS NOT NULL AND reservation.scope_hash = previous_scope));
    DELETE FROM api_idempotency_records reservation
     WHERE reservation.state = 'started'
       AND reservation.expires_at <= pg_catalog.clock_timestamp()
       AND (reservation.principal_hash = current_principal
            OR (previous_principal IS NOT NULL
                AND reservation.principal_hash = previous_principal));

    FOR candidate IN
        SELECT reservation.id FROM api_idempotency_records reservation
         WHERE reservation.scope_hash = current_scope
            OR (previous_scope IS NOT NULL AND reservation.scope_hash = previous_scope)
         ORDER BY reservation.created_at, reservation.id
         FOR UPDATE SKIP LOCKED
    LOOP
        locked_count := locked_count + 1;
        IF locked_record IS NULL THEN
            locked_record := candidate.id;
        END IF;
    END LOOP;
    SELECT pg_catalog.count(*) INTO visible_count FROM api_idempotency_records reservation
     WHERE reservation.scope_hash = current_scope
        OR (previous_scope IS NOT NULL AND reservation.scope_hash = previous_scope);
    IF visible_count > locked_count THEN
        outcome := 'in_progress'; retry_after := 1; RETURN NEXT; RETURN;
    END IF;
    IF locked_count > 1 THEN
        outcome := 'rotation_conflict'; RETURN NEXT; RETURN;
    END IF;
    IF locked_count = 1 THEN
        outcome := 'existing'; record_id := locked_record; RETURN NEXT; RETURN;
    END IF;

    SELECT pg_catalog.count(*) INTO active_count FROM api_idempotency_records reservation
     WHERE reservation.state = 'started'
       AND reservation.expires_at > pg_catalog.clock_timestamp()
       AND (reservation.principal_hash = current_principal
            OR (previous_principal IS NOT NULL
                AND reservation.principal_hash = previous_principal))
       AND (requested_actor IS NOT NULL OR reservation.ownership_actor_id IS NULL);
    IF active_count >= 32 THEN
        outcome := 'capacity_limited'; retry_after := 30; RETURN NEXT; RETURN;
    END IF;
    SELECT pg_catalog.count(*) INTO active_count FROM api_idempotency_records reservation
     WHERE reservation.expires_at > pg_catalog.clock_timestamp()
       AND (reservation.principal_hash = current_principal
            OR (previous_principal IS NOT NULL
                AND reservation.principal_hash = previous_principal))
       AND (requested_actor IS NOT NULL OR reservation.ownership_actor_id IS NULL);
    SELECT capacity.active_records INTO capacity_count
      FROM api_idempotency_capacity capacity WHERE capacity.singleton;
    IF active_count >= 128 OR capacity_count >= 100000 THEN
        outcome := 'capacity_limited'; retry_after := 60; RETURN NEXT; RETURN;
    END IF;

    INSERT INTO api_idempotency_records AS reservation (
        id, scope_hash, principal_hash, scope_key_id, request_actor_id,
        ownership_actor_id, principal_kind, method, route, request_fingerprint,
        request_id, state, lease_token, lease_expires_at, expires_at
    ) VALUES (
        pg_catalog.gen_random_uuid(), current_scope, current_principal, current_key_id,
        requested_actor, requested_actor, requested_principal_kind, requested_method,
        requested_route, current_fingerprint, proposed_request_id, 'started',
        pg_catalog.gen_random_uuid(),
        pg_catalog.clock_timestamp() + requested_lease_seconds * INTERVAL '1 second',
        pg_catalog.clock_timestamp()
          + LEAST(requested_ttl_seconds, 300) * INTERVAL '1 second'
    )
    ON CONFLICT (scope_hash) DO NOTHING
    RETURNING reservation.id, reservation.lease_token INTO record_id, lease_token;
    IF FOUND THEN
        outcome := 'acquired'; RETURN NEXT; RETURN;
    END IF;

    locked_count := 0;
    locked_record := NULL;
    FOR candidate IN
        SELECT reservation.id FROM api_idempotency_records reservation
         WHERE reservation.scope_hash = current_scope
         FOR UPDATE SKIP LOCKED
    LOOP
        locked_count := locked_count + 1;
        locked_record := candidate.id;
    END LOOP;
    SELECT pg_catalog.count(*) INTO visible_count FROM api_idempotency_records reservation
     WHERE reservation.scope_hash = current_scope;
    IF visible_count > locked_count THEN
        outcome := 'in_progress'; retry_after := 1; RETURN NEXT; RETURN;
    END IF;
    IF locked_count <> 1 THEN
        outcome := 'conflict_vanished'; RETURN NEXT; RETURN;
    END IF;
    outcome := 'existing'; record_id := locked_record; RETURN NEXT;
END;
$northstar_api_idempotency_admit$;

-- Take over a started record whose lease expired. The caller locked the
-- record through northstar_api_idempotency_admit and compared its
-- fingerprint; the update re-checks state, expiry and the attempt ceiling
-- under the row lock and returns the fresh lease token, or NULL.
CREATE FUNCTION northstar_api_idempotency_lease_recover(
    requested_record UUID,
    requested_lease_seconds BIGINT,
    new_scope BYTEA,
    new_principal BYTEA,
    new_fingerprint BYTEA,
    new_key_id TEXT
) RETURNS UUID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_idempotency_lease_recover$
DECLARE
    recovered_token UUID;
BEGIN
    IF requested_record IS NULL
       OR requested_lease_seconds IS NULL OR requested_lease_seconds NOT BETWEEN 5 AND 300
       OR new_scope IS NULL OR pg_catalog.octet_length(new_scope) <> 32
       OR new_principal IS NULL OR pg_catalog.octet_length(new_principal) <> 32
       OR new_fingerprint IS NULL OR pg_catalog.octet_length(new_fingerprint) <> 32
       OR new_key_id IS NULL OR pg_catalog.octet_length(new_key_id) NOT BETWEEN 8 AND 32 THEN
        RETURN NULL;
    END IF;
    UPDATE api_idempotency_records reservation
       SET lease_token = pg_catalog.gen_random_uuid(),
           lease_expires_at = pg_catalog.clock_timestamp()
             + requested_lease_seconds * INTERVAL '1 second',
           scope_hash = new_scope, principal_hash = new_principal,
           request_fingerprint = new_fingerprint, scope_key_id = new_key_id,
           attempts = reservation.attempts + 1,
           updated_at = pg_catalog.clock_timestamp()
     WHERE reservation.id = requested_record
       AND reservation.state = 'started'
       AND reservation.lease_expires_at <= pg_catalog.clock_timestamp()
       AND reservation.attempts < 1000
     RETURNING reservation.lease_token INTO recovered_token;
    RETURN recovered_token;
END;
$northstar_api_idempotency_lease_recover$;

-- Re-key a completed replay to the current keyring key. FALSE when the
-- record no longer matches the hashes it was read with, or when the new
-- scope already belongs to another record.
CREATE FUNCTION northstar_api_idempotency_replay_rekey(
    requested_record UUID,
    old_scope BYTEA,
    old_fingerprint BYTEA,
    new_scope BYTEA,
    new_principal BYTEA,
    new_fingerprint BYTEA,
    new_key_id TEXT,
    new_nonce BYTEA,
    new_ciphertext BYTEA
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_idempotency_replay_rekey$
BEGIN
    IF requested_record IS NULL
       OR old_scope IS NULL OR pg_catalog.octet_length(old_scope) <> 32
       OR old_fingerprint IS NULL OR pg_catalog.octet_length(old_fingerprint) <> 32
       OR new_scope IS NULL OR pg_catalog.octet_length(new_scope) <> 32
       OR new_principal IS NULL OR pg_catalog.octet_length(new_principal) <> 32
       OR new_fingerprint IS NULL OR pg_catalog.octet_length(new_fingerprint) <> 32
       OR new_key_id IS NULL OR pg_catalog.octet_length(new_key_id) NOT BETWEEN 8 AND 32
       OR new_nonce IS NULL OR pg_catalog.octet_length(new_nonce) <> 12
       OR new_ciphertext IS NULL THEN
        RETURN NULL;
    END IF;
    BEGIN
        UPDATE api_idempotency_records reservation
           SET scope_hash = new_scope, principal_hash = new_principal,
               request_fingerprint = new_fingerprint,
               scope_key_id = new_key_id, response_key_id = new_key_id,
               response_nonce = new_nonce, response_ciphertext = new_ciphertext,
               updated_at = pg_catalog.clock_timestamp()
         WHERE reservation.id = requested_record
           AND reservation.scope_hash = old_scope
           AND reservation.request_fingerprint = old_fingerprint
           AND reservation.state = 'completed';
        RETURN FOUND;
    EXCEPTION WHEN unique_violation THEN
        RETURN FALSE;
    END;
END;
$northstar_api_idempotency_replay_rekey$;

-- Renew a live lease, fenced by its token.
CREATE FUNCTION northstar_api_idempotency_lease_renew(
    requested_record UUID,
    requested_token UUID,
    requested_lease_seconds BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_idempotency_lease_renew$
BEGIN
    IF requested_record IS NULL OR requested_token IS NULL
       OR requested_lease_seconds IS NULL
       OR requested_lease_seconds NOT BETWEEN 5 AND 300 THEN
        RETURN NULL;
    END IF;
    UPDATE api_idempotency_records reservation
       SET lease_expires_at = pg_catalog.clock_timestamp()
             + requested_lease_seconds * INTERVAL '1 second',
           updated_at = pg_catalog.clock_timestamp()
     WHERE reservation.id = requested_record
       AND reservation.state = 'started'
       AND reservation.lease_token = requested_token
       AND reservation.lease_expires_at > pg_catalog.clock_timestamp();
    RETURN FOUND;
END;
$northstar_api_idempotency_lease_renew$;

-- Resume a committed two-phase reservation as the first write of its
-- mutation transaction. The token alone fences: a retry replaces it only
-- after the short reservation lease expired and under the record's row lock.
CREATE FUNCTION northstar_api_idempotency_reservation_resume(
    requested_record UUID,
    requested_token UUID,
    requested_lease_seconds BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_idempotency_reservation_resume$
BEGIN
    IF requested_record IS NULL OR requested_token IS NULL
       OR requested_lease_seconds IS NULL
       OR requested_lease_seconds NOT BETWEEN 5 AND 300 THEN
        RETURN NULL;
    END IF;
    UPDATE api_idempotency_records reservation
       SET lease_expires_at = pg_catalog.clock_timestamp()
             + requested_lease_seconds * INTERVAL '1 second',
           updated_at = pg_catalog.clock_timestamp()
     WHERE reservation.id = requested_record
       AND reservation.state = 'started'
       AND reservation.lease_token = requested_token;
    RETURN FOUND;
END;
$northstar_api_idempotency_reservation_resume$;

-- Persist that the exact request passed its anti-abuse gate.
CREATE FUNCTION northstar_api_idempotency_guard_mark(
    requested_record UUID,
    requested_token UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_idempotency_guard_mark$
BEGIN
    IF requested_record IS NULL OR requested_token IS NULL THEN
        RETURN NULL;
    END IF;
    UPDATE api_idempotency_records reservation
       SET guard_verified_at = COALESCE(reservation.guard_verified_at,
                                        pg_catalog.clock_timestamp()),
           updated_at = pg_catalog.clock_timestamp()
     WHERE reservation.id = requested_record
       AND reservation.state = 'started'
       AND reservation.lease_token = requested_token
       AND reservation.lease_expires_at > pg_catalog.clock_timestamp();
    RETURN FOUND;
END;
$northstar_api_idempotency_guard_mark$;

-- Yield a live lease at once without erasing its anti-abuse marker.
CREATE FUNCTION northstar_api_idempotency_lease_yield(
    requested_record UUID,
    requested_token UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_idempotency_lease_yield$
BEGIN
    IF requested_record IS NULL OR requested_token IS NULL THEN
        RETURN NULL;
    END IF;
    UPDATE api_idempotency_records reservation
       SET lease_expires_at = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE reservation.id = requested_record
       AND reservation.state = 'started'
       AND reservation.lease_token = requested_token
       AND reservation.lease_expires_at > pg_catalog.clock_timestamp();
    RETURN FOUND;
END;
$northstar_api_idempotency_lease_yield$;

-- Release an uncommitted reservation, fenced by its token.
CREATE FUNCTION northstar_api_idempotency_lease_abandon(
    requested_record UUID,
    requested_token UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_idempotency_lease_abandon$
BEGIN
    IF requested_record IS NULL OR requested_token IS NULL THEN
        RETURN NULL;
    END IF;
    DELETE FROM api_idempotency_records reservation
     WHERE reservation.id = requested_record
       AND reservation.state = 'started'
       AND reservation.lease_token = requested_token;
    RETURN FOUND;
END;
$northstar_api_idempotency_lease_abandon$;

-- Bind the session a login replay creates, once, to an owned record.
CREATE FUNCTION northstar_api_idempotency_session_bind(
    requested_record UUID,
    requested_token UUID,
    requested_session UUID,
    requested_session_hash BYTEA,
    requested_generation BIGINT,
    requested_session_expires_at TIMESTAMPTZ
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_idempotency_session_bind$
BEGIN
    IF requested_record IS NULL OR requested_token IS NULL OR requested_session IS NULL
       OR requested_session_hash IS NULL
       OR pg_catalog.octet_length(requested_session_hash) <> 32
       OR requested_generation IS NULL OR requested_generation < 0
       OR requested_session_expires_at IS NULL THEN
        RETURN NULL;
    END IF;
    UPDATE api_idempotency_records reservation
       SET replay_session_id = requested_session,
           replay_session_token_hash = requested_session_hash,
           replay_auth_generation = requested_generation,
           replay_session_expires_at = requested_session_expires_at,
           expires_at = LEAST(reservation.expires_at, requested_session_expires_at),
           updated_at = pg_catalog.clock_timestamp()
     WHERE reservation.id = requested_record
       AND reservation.state = 'started'
       AND reservation.lease_token = requested_token
       AND reservation.ownership_actor_id IS NOT NULL
       AND reservation.replay_session_id IS NULL;
    RETURN FOUND;
END;
$northstar_api_idempotency_session_bind$;

-- Bind the actor an anonymous request created, once.
CREATE FUNCTION northstar_api_idempotency_actor_bind(
    requested_record UUID,
    requested_token UUID,
    requested_actor UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_idempotency_actor_bind$
BEGIN
    IF requested_record IS NULL OR requested_token IS NULL OR requested_actor IS NULL THEN
        RETURN NULL;
    END IF;
    UPDATE api_idempotency_records reservation
       SET ownership_actor_id = requested_actor,
           updated_at = pg_catalog.clock_timestamp()
     WHERE reservation.id = requested_record
       AND reservation.state = 'started'
       AND reservation.lease_token = requested_token
       AND reservation.ownership_actor_id IS NULL;
    RETURN FOUND;
END;
$northstar_api_idempotency_actor_bind$;

-- Store the encrypted response of the request holding the lease. The replay
-- never outlives a bound login session or the invitation it created.
CREATE FUNCTION northstar_api_idempotency_complete(
    requested_record UUID,
    requested_token UUID,
    requested_status INT2,
    requested_key_id TEXT,
    requested_nonce BYTEA,
    requested_ciphertext BYTEA,
    requested_ttl_seconds BIGINT,
    requested_resource UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_idempotency_complete$
BEGIN
    IF requested_record IS NULL OR requested_token IS NULL
       OR requested_status IS NULL OR requested_status NOT BETWEEN 100 AND 599
       OR requested_key_id IS NULL
       OR pg_catalog.octet_length(requested_key_id) NOT BETWEEN 8 AND 32
       OR requested_nonce IS NULL OR pg_catalog.octet_length(requested_nonce) <> 12
       OR requested_ciphertext IS NULL
       OR requested_ttl_seconds IS NULL
       OR requested_ttl_seconds NOT BETWEEN 60 AND 86400 THEN
        RETURN NULL;
    END IF;
    UPDATE api_idempotency_records reservation
       SET state = 'completed', lease_token = NULL, lease_expires_at = NULL,
           response_status = requested_status, response_key_id = requested_key_id,
           response_nonce = requested_nonce, response_ciphertext = requested_ciphertext,
           replay_resource_id = requested_resource,
           expires_at = LEAST(
               pg_catalog.clock_timestamp() + requested_ttl_seconds * INTERVAL '1 second',
               COALESCE(reservation.replay_session_expires_at, 'infinity'::TIMESTAMPTZ),
               COALESCE(
                   (SELECT invitation.expires_at FROM invitation_tokens invitation
                     WHERE invitation.id = requested_resource),
                   'infinity'::TIMESTAMPTZ
               )
           ),
           completed_at = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE reservation.id = requested_record
       AND reservation.state = 'started'
       AND reservation.lease_token = requested_token;
    RETURN FOUND;
END;
$northstar_api_idempotency_complete$;

-- Delete up to requested_limit expired records, skipping records another
-- transaction holds. Returns the number deleted.
CREATE FUNCTION northstar_api_idempotency_purge_expired(
    requested_limit BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_idempotency_purge_expired$
DECLARE
    deleted_count BIGINT;
BEGIN
    IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 10000 THEN
        RETURN NULL;
    END IF;
    DELETE FROM api_idempotency_records reservation
     WHERE reservation.id IN (
        SELECT expired.id FROM api_idempotency_records expired
         WHERE expired.expires_at <= pg_catalog.clock_timestamp()
         ORDER BY expired.expires_at, expired.id
         LIMIT requested_limit
         FOR UPDATE SKIP LOCKED
     );
    GET DIAGNOSTICS deleted_count = ROW_COUNT;
    RETURN deleted_count;
END;
$northstar_api_idempotency_purge_expired$;

DO $pin_api_idempotency_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'API idempotency capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_api_idempotency_admit(bytea,bytea,bytea,bytea,bytea,text,uuid,text,text,text,uuid,int8,int8)',
        'northstar_api_idempotency_lease_recover(uuid,int8,bytea,bytea,bytea,text)',
        'northstar_api_idempotency_replay_rekey(uuid,bytea,bytea,bytea,bytea,bytea,text,bytea,bytea)',
        'northstar_api_idempotency_lease_renew(uuid,uuid,int8)',
        'northstar_api_idempotency_reservation_resume(uuid,uuid,int8)',
        'northstar_api_idempotency_guard_mark(uuid,uuid)',
        'northstar_api_idempotency_lease_yield(uuid,uuid)',
        'northstar_api_idempotency_lease_abandon(uuid,uuid)',
        'northstar_api_idempotency_session_bind(uuid,uuid,uuid,bytea,int8,timestamptz)',
        'northstar_api_idempotency_actor_bind(uuid,uuid,uuid)',
        'northstar_api_idempotency_complete(uuid,uuid,int2,text,bytea,bytea,int8,uuid)',
        'northstar_api_idempotency_purge_expired(int8)'
    ] LOOP
        EXECUTE pg_catalog.format(
            'ALTER FUNCTION %I.%s RESET ALL', migration_schema, routine_signature
        );
        EXECUTE pg_catalog.format(
            'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp',
            migration_schema, routine_signature, migration_schema
        );
        EXECUTE pg_catalog.format(
            'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC', migration_schema, routine_signature
        );
    END LOOP;
END;
$pin_api_idempotency_capabilities$;
