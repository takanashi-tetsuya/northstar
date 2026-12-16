-- Move rated-message proof admissions behind capabilities (database role
-- split, anti-abuse and moderation slice three).
--
-- Runtime inserted, reclaimed, accepted and deleted abuse_message_admissions
-- rows, moved the per-shard counter in abuse_message_admission_capacity and
-- row-locked admissions with FOR UPDATE, all with arbitrary SQL. A caller
-- with arbitrary runtime SQL could reset a shard counter, admit past the
-- per-account or per-shard limit, steal another request's lease, flip a
-- pending admission to accepted without its lease token, or delete fresh
-- admissions so a delivered message could be replayed.
--
-- Every write and every row lock on those two tables now goes through one
-- of the SECURITY DEFINER capabilities below, owned by the migration role,
-- with search_path pinned and EXECUTE granted only to runtime by the
-- capability manifest. Runtime keeps SELECT on both tables and loses
-- INSERT, UPDATE and DELETE. northstar_abuse_message_admission_lock_held is
-- private.
--
-- Conventions, as in the earlier slices: invalid input returns NULL; an
-- authority or precondition failure (or a reached limit) returns FALSE.
--
-- Two-phase idempotency is unchanged. Begin takes each candidate key's
-- transaction advisory lock (the same lock id the runtime took: the first
-- eight key bytes as a big-endian bigint), drops expired candidate rows and
-- row-locks the rest; runtime decides conflict, replay, in-progress,
-- reclaim or a new reservation from those locked rows. Reclaim, reserve and
-- accept then re-check, under that same advisory lock and row lock, what
-- the runtime decided:
--   * reclaim needs an exact pending row of the same account and payload
--     whose lease has expired;
--   * reserve needs no row for the key, takes a per-account transaction
--     advisory lock before it counts the account's live admissions against
--     the limit of 4,096, and moves the shard counter with the same
--     conditional UPDATE (a row lock) the runtime used, against the limit of
--     32,768 per shard;
--   * accept needs a pending row with the same payload and lease token.
-- The lease (60 seconds), pending (30 minutes) and accepted (6 hours)
-- lifetimes are the runtime's constants, now set by the database.
--
-- The per-account count used to be serialized only by the account's
-- anti-abuse actor-state lock, whose key is a keyed digest the database
-- cannot compute. The reserve capability therefore takes its own
-- per-account advisory lock (seed below) before it counts, and holds it to
-- the end of the transaction. It is taken after the admission and actor
-- state locks and before the shard row lock, so it adds no new lock cycle.
--
-- Runtime still verifies the proof of work, advances the actor states and
-- chooses the candidate keys, payload digests and lease tokens.

-- Whether this transaction holds the admission advisory lock for a key.
CREATE FUNCTION northstar_abuse_message_admission_lock_held(requested_key BYTEA)
RETURNS BOOLEAN
LANGUAGE sql VOLATILE SECURITY DEFINER
AS $northstar_abuse_message_admission_lock_held$
    SELECT EXISTS (
        SELECT 1
          FROM pg_catalog.pg_locks held,
               (SELECT ('x' || pg_catalog.encode(pg_catalog.substr(requested_key, 1, 8), 'hex'))
                           ::pg_catalog.bit(64)::pg_catalog.int8 AS lock_key) wanted
         WHERE pg_catalog.octet_length(requested_key) = 32
           AND held.locktype = 'advisory'
           AND held.pid = pg_catalog.pg_backend_pid()
           AND held.granted
           AND held.mode = 'ExclusiveLock'
           AND held.database = (SELECT database.oid FROM pg_catalog.pg_database database
                                 WHERE database.datname = pg_catalog.current_database())
           AND held.objsubid = 1
           AND held.classid = ((wanted.lock_key >> 32) & 4294967295)::pg_catalog.oid
           AND held.objid = (wanted.lock_key & 4294967295)::pg_catalog.oid)
$northstar_abuse_message_admission_lock_held$;

-- Begin: lock every candidate key, drop its expired rows and row-lock the
-- rest. Returns the database time the expiry was judged at.
CREATE FUNCTION northstar_abuse_message_admissions_begin_lock(requested_keys BYTEA[])
RETURNS TIMESTAMPTZ
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_message_admissions_begin_lock$
DECLARE
    lock_id BIGINT;
    database_now TIMESTAMPTZ;
BEGIN
    IF requested_keys IS NULL OR pg_catalog.array_ndims(requested_keys) <> 1
       OR pg_catalog.cardinality(requested_keys) NOT BETWEEN 1 AND 16
       OR pg_catalog.array_position(requested_keys, NULL) IS NOT NULL
       OR EXISTS (SELECT 1 FROM pg_catalog.unnest(requested_keys) candidate
                   WHERE pg_catalog.octet_length(candidate) <> 32) THEN
        RETURN NULL;
    END IF;
    FOR lock_id IN
        SELECT DISTINCT ('x' || pg_catalog.encode(pg_catalog.substr(candidate, 1, 8), 'hex'))
                           ::pg_catalog.bit(64)::pg_catalog.int8
          FROM pg_catalog.unnest(requested_keys) candidate
         ORDER BY 1
    LOOP
        PERFORM pg_catalog.pg_advisory_xact_lock(lock_id);
    END LOOP;
    database_now := pg_catalog.clock_timestamp();
    DELETE FROM abuse_message_admissions admission
     WHERE admission.admission_key = ANY(requested_keys)
       AND admission.expires_at <= database_now;
    PERFORM 1
       FROM abuse_message_admissions admission
      WHERE admission.admission_key = ANY(requested_keys)
      ORDER BY admission.admission_key
        FOR UPDATE;
    RETURN database_now;
END;
$northstar_abuse_message_admissions_begin_lock$;

-- Finalize and reconcile: lock one key and its row without dropping it.
CREATE FUNCTION northstar_abuse_message_admission_lock(requested_key BYTEA)
RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_message_admission_lock$
BEGIN
    IF requested_key IS NULL OR pg_catalog.octet_length(requested_key) <> 32 THEN
        RETURN NULL;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        ('x' || pg_catalog.encode(pg_catalog.substr(requested_key, 1, 8), 'hex'))
            ::pg_catalog.bit(64)::pg_catalog.int8);
    PERFORM 1
       FROM abuse_message_admissions admission
      WHERE admission.admission_key = requested_key
        FOR UPDATE;
    RETURN TRUE;
END;
$northstar_abuse_message_admission_lock$;

-- Reclaim an exact pending admission whose lease has expired.
CREATE FUNCTION northstar_abuse_message_admission_reclaim(
    requested_key BYTEA,
    requested_actor UUID,
    requested_payload_mac BYTEA,
    requested_lease_token UUID,
    requested_now TIMESTAMPTZ
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_message_admission_reclaim$
DECLARE
    database_now TIMESTAMPTZ := pg_catalog.clock_timestamp();
    reclaimed INTEGER;
BEGIN
    IF requested_key IS NULL OR pg_catalog.octet_length(requested_key) <> 32
       OR requested_actor IS NULL
       OR requested_payload_mac IS NULL OR pg_catalog.octet_length(requested_payload_mac) <> 32
       OR requested_lease_token IS NULL
       OR requested_now IS NULL OR requested_now > database_now
       OR requested_now < database_now - INTERVAL '1 hour' THEN
        RETURN NULL;
    END IF;
    IF NOT northstar_abuse_message_admission_lock_held(requested_key) THEN
        RETURN FALSE;
    END IF;
    UPDATE abuse_message_admissions admission
       SET lease_token = requested_lease_token,
           lease_expires_at = requested_now + INTERVAL '60 seconds',
           updated_at = requested_now
     WHERE admission.admission_key = requested_key
       AND admission.actor_id = requested_actor
       AND admission.payload_mac = requested_payload_mac
       AND admission.state = 'pending'
       AND admission.lease_expires_at <= requested_now
       AND admission.expires_at > requested_now;
    GET DIAGNOSTICS reclaimed = ROW_COUNT;
    RETURN reclaimed = 1;
END;
$northstar_abuse_message_admission_reclaim$;

-- Reserve a new pending admission within the account and shard limits.
CREATE FUNCTION northstar_abuse_message_admission_reserve(
    requested_key BYTEA,
    requested_key_id TEXT,
    requested_actor UUID,
    requested_payload_mac BYTEA,
    requested_proof_challenge UUID,
    requested_lease_token UUID,
    requested_now TIMESTAMPTZ
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_message_admission_reserve$
DECLARE
    database_now TIMESTAMPTZ := pg_catalog.clock_timestamp();
    target_shard SMALLINT;
    active_for_actor BIGINT;
    reserved_records INTEGER;
BEGIN
    IF requested_key IS NULL OR pg_catalog.octet_length(requested_key) <> 32
       OR requested_key_id IS NULL OR requested_key_id = ''
       OR pg_catalog.char_length(requested_key_id) > 64
       OR requested_actor IS NULL
       OR requested_payload_mac IS NULL OR pg_catalog.octet_length(requested_payload_mac) <> 32
       OR requested_lease_token IS NULL
       OR requested_now IS NULL OR requested_now > database_now
       OR requested_now < database_now - INTERVAL '1 hour' THEN
        RETURN NULL;
    END IF;
    IF NOT northstar_abuse_message_admission_lock_held(requested_key) THEN
        RETURN FALSE;
    END IF;
    IF EXISTS (SELECT 1 FROM abuse_message_admissions admission
                WHERE admission.admission_key = requested_key) THEN
        RETURN FALSE;
    END IF;
    target_shard := (pg_catalog.get_byte(requested_key, 8) % 64)::SMALLINT;
    -- Serialize the per-account count. Held to the end of the transaction.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(requested_actor::pg_catalog.text, 6418170372940258117));
    -- Bound foreground cleanup when the periodic worker is delayed.
    WITH doomed AS (
        SELECT admission.admission_key
          FROM abuse_message_admissions admission
         WHERE admission.capacity_shard = target_shard
           AND admission.expires_at <= requested_now
         ORDER BY admission.expires_at, admission.admission_key
         LIMIT 128
           FOR UPDATE SKIP LOCKED
    )
    DELETE FROM abuse_message_admissions target
     USING doomed
     WHERE target.admission_key = doomed.admission_key;
    SELECT pg_catalog.count(*) INTO active_for_actor
      FROM abuse_message_admissions admission
     WHERE admission.actor_id = requested_actor
       AND admission.expires_at > requested_now;
    IF active_for_actor >= 4096 THEN
        RETURN FALSE;
    END IF;
    UPDATE abuse_message_admission_capacity capacity
       SET active_records = capacity.active_records + 1
     WHERE capacity.shard = target_shard
       AND capacity.active_records < 32768
    RETURNING capacity.active_records INTO reserved_records;
    IF reserved_records IS NULL THEN
        RETURN FALSE;
    END IF;
    INSERT INTO abuse_message_admissions
        (admission_key, key_id, actor_id, capacity_shard, payload_mac,
         proof_challenge_id, state, lease_token, lease_expires_at, expires_at)
    VALUES
        (requested_key, requested_key_id, requested_actor, target_shard,
         requested_payload_mac, requested_proof_challenge, 'pending',
         requested_lease_token, requested_now + INTERVAL '60 seconds',
         requested_now + INTERVAL '30 minutes');
    RETURN TRUE;
END;
$northstar_abuse_message_admission_reserve$;

-- Accept a pending admission that still carries this lease token.
CREATE FUNCTION northstar_abuse_message_admission_accept(
    requested_key BYTEA,
    requested_payload_mac BYTEA,
    requested_lease_token UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_message_admission_accept$
DECLARE
    database_now TIMESTAMPTZ;
    accepted INTEGER;
BEGIN
    IF requested_key IS NULL OR pg_catalog.octet_length(requested_key) <> 32
       OR requested_payload_mac IS NULL OR pg_catalog.octet_length(requested_payload_mac) <> 32
       OR requested_lease_token IS NULL THEN
        RETURN NULL;
    END IF;
    IF NOT northstar_abuse_message_admission_lock_held(requested_key) THEN
        RETURN FALSE;
    END IF;
    database_now := pg_catalog.clock_timestamp();
    UPDATE abuse_message_admissions admission
       SET state = 'accepted',
           accepted_at = database_now,
           updated_at = database_now,
           expires_at = database_now + INTERVAL '6 hours'
     WHERE admission.admission_key = requested_key
       AND admission.payload_mac = requested_payload_mac
       AND admission.state = 'pending'
       AND admission.lease_token = requested_lease_token;
    GET DIAGNOSTICS accepted = ROW_COUNT;
    RETURN accepted = 1;
END;
$northstar_abuse_message_admission_accept$;

-- Periodic cleanup of expired admissions; the delete trigger releases each
-- row's shard slot.
CREATE FUNCTION northstar_abuse_message_admissions_delete_expired(requested_batch BIGINT)
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_message_admissions_delete_expired$
DECLARE
    deleted BIGINT;
BEGIN
    IF requested_batch IS NULL OR requested_batch NOT BETWEEN 1 AND 10000 THEN
        RETURN NULL;
    END IF;
    WITH doomed AS (
        SELECT admission.admission_key
          FROM abuse_message_admissions admission
         WHERE admission.expires_at <= pg_catalog.clock_timestamp()
         ORDER BY admission.expires_at, admission.admission_key
         LIMIT requested_batch
           FOR UPDATE SKIP LOCKED
    )
    DELETE FROM abuse_message_admissions target
     USING doomed
     WHERE target.admission_key = doomed.admission_key;
    GET DIAGNOSTICS deleted = ROW_COUNT;
    RETURN deleted;
END;
$northstar_abuse_message_admissions_delete_expired$;

DO $pin_abuse_message_admission_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'abuse message admission capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_abuse_message_admission_lock_held(bytea)',
        'northstar_abuse_message_admissions_begin_lock(bytea[])',
        'northstar_abuse_message_admission_lock(bytea)',
        'northstar_abuse_message_admission_reclaim(bytea,uuid,bytea,uuid,timestamptz)',
        'northstar_abuse_message_admission_reserve(bytea,text,uuid,bytea,uuid,uuid,timestamptz)',
        'northstar_abuse_message_admission_accept(bytea,bytea,uuid)',
        'northstar_abuse_message_admissions_delete_expired(int8)'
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
$pin_abuse_message_admission_capabilities$;
