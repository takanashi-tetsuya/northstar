-- OMEMO device transfer recovery moves behind typed capabilities. Runtime
-- keeps SELECT on omemo_recovery_counters, omemo_recovery_transfers and
-- omemo_recovery_poll_capabilities for the authority read, the transfer read
-- and the source poll, and loses INSERT, UPDATE and DELETE: a transfer is
-- prepared, sealed, consumed and revoked, and expired rows are cleaned, only
-- through the functions below. The functions enforce, even against arbitrary
-- runtime SQL, that every mutation comes from the account's live API session
-- at the expected authorization generation, that a transfer moves only
-- preparing -> prepared -> consumed or revoked, that a consume is the one
-- terminal authorization boundary which, in the same transaction, advances
-- the account's authorization generation, revokes every FAST token and API
-- session, expires every older stream resumption and raises the durable
-- consumed high-water fence, that one account holds at most one active
-- transfer, that terminal history stays bounded, and that every mutation
-- writes its audit row in the same transaction. Only digests ever reach
-- these functions: the poll secret, the consumer secret and the package
-- itself stay outside PostgreSQL. A function cannot verify the bearer
-- string: the caller hashes it, and the function matches the digest.
--
-- Every mutation locks the account row and then its API session, the order
-- of the caller's authorization, which already holds both locks, so taking
-- them again is a no-op. Preparation then takes the transfer advisory lock,
-- the account's counter and the transfer, and consume takes the counter
-- before the transfer, so both follow one account -> session -> counter ->
-- transfer order.

CREATE FUNCTION northstar_omemo_recovery_prepare(
    requested_user UUID,
    expected_generation BIGINT,
    requested_session_hash BYTEA,
    requested_transfer UUID,
    requested_source_device BIGINT,
    requested_poll_hash BYTEA
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_omemo_recovery_prepare$
DECLARE
    allocated BIGINT;
    existing_user UUID;
    existing_device BIGINT;
    existing_state TEXT;
    existing_expired BOOLEAN;
    stored_poll_hash BYTEA;
    issued_at TIMESTAMPTZ;
BEGIN
    IF requested_user IS NULL OR expected_generation IS NULL
       OR expected_generation < 0
       OR requested_session_hash IS NULL
       OR pg_catalog.octet_length(requested_session_hash) <> 32
       OR requested_transfer IS NULL OR requested_source_device IS NULL
       OR requested_source_device NOT BETWEEN 1 AND 2147483647
       OR requested_poll_hash IS NULL
       OR pg_catalog.octet_length(requested_poll_hash) <> 32 THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM users AS account
     WHERE account.id=requested_user
       AND account.auth_generation=expected_generation
       AND NOT account.is_disabled
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM api_sessions AS session
     WHERE session.user_id=requested_user
       AND session.token_hash=requested_session_hash
       AND session.expires_at > pg_catalog.clock_timestamp()
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    -- Two uncertain retries with the same transfer UUID serialize here, by
    -- the transfer's first eight bytes read as a big-endian BIGINT, even
    -- across accounts.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        ('x' || pg_catalog.left(
            pg_catalog.replace(requested_transfer::TEXT, '-', ''), 16
        ))::BIT(64)::BIGINT
    );
    INSERT INTO omemo_recovery_counters AS counter (user_id, next_generation)
    VALUES (requested_user, 1)
    ON CONFLICT (user_id) DO NOTHING;
    SELECT counter.next_generation
      INTO allocated
      FROM omemo_recovery_counters AS counter
     WHERE counter.user_id=requested_user
     FOR UPDATE;

    -- Recheck after taking the account's generation lock: a retry never
    -- allocates twice.
    SELECT transfer.user_id, transfer.source_device_id, transfer.state,
           transfer.expires_at <= pg_catalog.clock_timestamp()
      INTO existing_user, existing_device, existing_state, existing_expired
      FROM omemo_recovery_transfers AS transfer
     WHERE transfer.id=requested_transfer;
    IF FOUND THEN
        IF existing_user=requested_user AND existing_expired
           AND existing_state IN ('preparing', 'prepared') THEN
            UPDATE omemo_recovery_transfers AS transfer
               SET state='revoked', revoked_at=pg_catalog.clock_timestamp()
             WHERE transfer.id=requested_transfer
               AND transfer.user_id=requested_user;
            UPDATE omemo_recovery_poll_capabilities AS capability
               SET expires_at=LEAST(capability.expires_at,
                                    pg_catalog.clock_timestamp() + INTERVAL '24 hours')
             WHERE capability.transfer_id=requested_transfer
               AND capability.user_id=requested_user;
            RETURN 'conflict';
        END IF;
        IF existing_user=requested_user
           AND existing_device=requested_source_device THEN
            SELECT capability.secret_hash
              INTO stored_poll_hash
              FROM omemo_recovery_poll_capabilities AS capability
             WHERE capability.transfer_id=requested_transfer
               AND capability.user_id=requested_user;
            IF FOUND AND stored_poll_hash=requested_poll_hash THEN
                RETURN 'replay';
            END IF;
        END IF;
        RETURN 'conflict';
    END IF;

    UPDATE omemo_recovery_transfers AS transfer
       SET state='revoked', revoked_at=pg_catalog.clock_timestamp()
     WHERE transfer.user_id=requested_user
       AND transfer.state IN ('preparing', 'prepared')
       AND transfer.expires_at <= pg_catalog.clock_timestamp();
    PERFORM 1 FROM omemo_recovery_transfers AS transfer
     WHERE transfer.user_id=requested_user
       AND transfer.state IN ('preparing', 'prepared');
    IF FOUND THEN
        RETURN 'conflict';
    END IF;
    IF allocated >= 9007199254740991 THEN
        RAISE EXCEPTION 'OMEMO recovery generation is exhausted';
    END IF;
    UPDATE omemo_recovery_counters AS counter
       SET next_generation=counter.next_generation + 1,
           updated_at=pg_catalog.clock_timestamp()
     WHERE counter.user_id=requested_user;
    -- The high-water fence lives in the counter, so old terminal rows may be
    -- compacted without allowing rollback. Keeping the newest 63 plus the new
    -- active row bounds storage per account even if a client repeatedly
    -- allocates and revokes transfers.
    DELETE FROM omemo_recovery_transfers AS transfer
     WHERE transfer.id IN (
         SELECT history.id
           FROM omemo_recovery_transfers AS history
          WHERE history.user_id=requested_user
            AND history.state IN ('consumed', 'revoked')
          ORDER BY history.generation DESC
         OFFSET 63
     );
    -- One database timestamp bounds both lifetimes, so the expiry never
    -- lands past the seven-day CHECK bound.
    issued_at := pg_catalog.clock_timestamp();
    INSERT INTO omemo_recovery_transfers AS transfer
        (id, user_id, generation, source_device_id, state, created_at, expires_at)
    VALUES (requested_transfer, requested_user, allocated,
            requested_source_device, 'preparing', issued_at,
            issued_at + INTERVAL '7 days');
    INSERT INTO omemo_recovery_poll_capabilities AS capability
        (transfer_id, user_id, secret_hash, expires_at)
    VALUES (requested_transfer, requested_user, requested_poll_hash,
            issued_at + INTERVAL '7 days' + INTERVAL '1 day');
    INSERT INTO audit_log(actor_id, action, target, details)
    VALUES (requested_user, 'user.omemo_recovery.prepare',
            requested_transfer::TEXT,
            pg_catalog.jsonb_build_object(
                'generation', allocated,
                'source_device_id', requested_source_device));
    RETURN 'prepared';
END;
$northstar_omemo_recovery_prepare$;

-- Seal a preparing transfer with its package digest: 'sealed', 'replay',
-- 'expired', 'conflict' or 'missing'. NULL means the arguments or the
-- authorization are invalid and nothing was written.
CREATE FUNCTION northstar_omemo_recovery_seal(
    requested_user UUID,
    expected_generation BIGINT,
    requested_session_hash BYTEA,
    requested_transfer UUID,
    requested_package_sha256 BYTEA
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_omemo_recovery_seal$
DECLARE
    transfer_generation BIGINT;
    transfer_state TEXT;
    transfer_package BYTEA;
    transfer_expired BOOLEAN;
BEGIN
    IF requested_user IS NULL OR expected_generation IS NULL
       OR expected_generation < 0
       OR requested_session_hash IS NULL
       OR pg_catalog.octet_length(requested_session_hash) <> 32
       OR requested_transfer IS NULL
       OR requested_package_sha256 IS NULL
       OR pg_catalog.octet_length(requested_package_sha256) <> 32 THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM users AS account
     WHERE account.id=requested_user
       AND account.auth_generation=expected_generation
       AND NOT account.is_disabled
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM api_sessions AS session
     WHERE session.user_id=requested_user
       AND session.token_hash=requested_session_hash
       AND session.expires_at > pg_catalog.clock_timestamp()
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    SELECT transfer.generation, transfer.state, transfer.package_sha256,
           transfer.expires_at <= pg_catalog.clock_timestamp()
      INTO transfer_generation, transfer_state, transfer_package,
           transfer_expired
      FROM omemo_recovery_transfers AS transfer
     WHERE transfer.id=requested_transfer
       AND transfer.user_id=requested_user
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'missing';
    END IF;
    IF transfer_expired AND transfer_state IN ('preparing', 'prepared') THEN
        UPDATE omemo_recovery_transfers AS transfer
           SET state='revoked', revoked_at=pg_catalog.clock_timestamp()
         WHERE transfer.id=requested_transfer
           AND transfer.user_id=requested_user;
        UPDATE omemo_recovery_poll_capabilities AS capability
           SET expires_at=LEAST(capability.expires_at,
                                pg_catalog.clock_timestamp() + INTERVAL '24 hours')
         WHERE capability.transfer_id=requested_transfer
           AND capability.user_id=requested_user;
        RETURN 'expired';
    END IF;
    IF transfer_state='prepared'
       AND transfer_package=requested_package_sha256 THEN
        RETURN 'replay';
    END IF;
    IF transfer_state <> 'preparing' OR transfer_package IS NOT NULL THEN
        RETURN 'conflict';
    END IF;
    UPDATE omemo_recovery_transfers AS transfer
       SET state='prepared', package_sha256=requested_package_sha256,
           prepared_at=pg_catalog.clock_timestamp()
     WHERE transfer.id=requested_transfer
       AND transfer.user_id=requested_user;
    INSERT INTO audit_log(actor_id, action, target, details)
    VALUES (requested_user, 'user.omemo_recovery.seal',
            requested_transfer::TEXT,
            pg_catalog.jsonb_build_object('generation', transfer_generation));
    RETURN 'sealed';
END;
$northstar_omemo_recovery_seal$;

-- Consume a sealed transfer: 'consumed', 'replay', 'expired', 'conflict' or
-- 'missing'. NULL means the arguments or the authorization are invalid and
-- nothing was written. An exact earlier consume replays as history before
-- the high-water check, so its retry still resolves after a newer
-- generation was consumed; it writes nothing and tears nothing down.
CREATE FUNCTION northstar_omemo_recovery_consume(
    requested_user UUID,
    expected_generation BIGINT,
    requested_session_hash BYTEA,
    requested_transfer UUID,
    requested_commitment BYTEA,
    requested_package_sha256 BYTEA
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_omemo_recovery_consume$
DECLARE
    counter_next BIGINT;
    counter_latest BIGINT;
    transfer_generation BIGINT;
    transfer_state TEXT;
    transfer_package BYTEA;
    transfer_commitment BYTEA;
    transfer_expired BOOLEAN;
    consumed_generation BIGINT;
    advanced BIGINT;
BEGIN
    IF requested_user IS NULL OR expected_generation IS NULL
       OR expected_generation NOT BETWEEN 0 AND 9223372036854775806
       OR requested_session_hash IS NULL
       OR pg_catalog.octet_length(requested_session_hash) <> 32
       OR requested_transfer IS NULL
       OR requested_commitment IS NULL
       OR pg_catalog.octet_length(requested_commitment) <> 32
       OR requested_package_sha256 IS NULL
       OR pg_catalog.octet_length(requested_package_sha256) <> 32 THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM users AS account
     WHERE account.id=requested_user
       AND account.auth_generation=expected_generation
       AND NOT account.is_disabled
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM api_sessions AS session
     WHERE session.user_id=requested_user
       AND session.token_hash=requested_session_hash
       AND session.expires_at > pg_catalog.clock_timestamp()
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    -- The account's authority is locked before any one transfer, the order
    -- of preparation, so a newer generation cannot race the fence.
    SELECT counter.next_generation, counter.latest_consumed_generation
      INTO counter_next, counter_latest
      FROM omemo_recovery_counters AS counter
     WHERE counter.user_id=requested_user
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'missing';
    END IF;
    SELECT transfer.generation, transfer.state, transfer.package_sha256,
           transfer.consumer_commitment,
           transfer.expires_at <= pg_catalog.clock_timestamp()
      INTO transfer_generation, transfer_state, transfer_package,
           transfer_commitment, transfer_expired
      FROM omemo_recovery_transfers AS transfer
     WHERE transfer.id=requested_transfer
       AND transfer.user_id=requested_user
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'missing';
    END IF;
    IF transfer_expired AND transfer_state IN ('preparing', 'prepared') THEN
        UPDATE omemo_recovery_transfers AS transfer
           SET state='revoked', revoked_at=pg_catalog.clock_timestamp()
         WHERE transfer.id=requested_transfer
           AND transfer.user_id=requested_user;
        UPDATE omemo_recovery_poll_capabilities AS capability
           SET expires_at=LEAST(capability.expires_at,
                                pg_catalog.clock_timestamp() + INTERVAL '24 hours')
         WHERE capability.transfer_id=requested_transfer
           AND capability.user_id=requested_user;
        RETURN 'expired';
    END IF;
    IF transfer_state='consumed'
       AND transfer_commitment=requested_commitment
       AND transfer_package=requested_package_sha256 THEN
        RETURN 'replay';
    END IF;
    IF transfer_state <> 'prepared'
       OR transfer_package IS DISTINCT FROM requested_package_sha256
       OR transfer_generation <= counter_latest
       OR transfer_generation >= counter_next THEN
        RETURN 'conflict';
    END IF;
    PERFORM 1 FROM omemo_recovery_transfers AS newer
     WHERE newer.user_id=requested_user
       AND newer.generation > transfer_generation;
    IF FOUND THEN
        RETURN 'conflict';
    END IF;
    consumed_generation := northstar_user_consume_recovery_generation(
        requested_user, expected_generation, requested_session_hash);
    IF consumed_generation IS NULL THEN
        RAISE EXCEPTION 'OMEMO recovery authorization changed after its locked validation';
    END IF;
    -- Transferring a live Double Ratchet state is an authorization
    -- boundary: every bearer authenticated before this commit becomes
    -- ineligible in the same transaction as the one-consumer fence. Rows are
    -- retained for post-commit presence and MUC teardown.
    PERFORM northstar_fast_revoke_account(requested_user);
    PERFORM northstar_api_session_revoke_account(requested_user);
    PERFORM northstar_sm_expire_before_generation(requested_user,
                                                  consumed_generation);
    UPDATE omemo_recovery_transfers AS transfer
       SET state='consumed', consumer_commitment=requested_commitment,
           consumed_auth_generation=consumed_generation,
           consumed_at=pg_catalog.clock_timestamp()
     WHERE transfer.id=requested_transfer
       AND transfer.user_id=requested_user;
    UPDATE omemo_recovery_counters AS counter
       SET latest_consumed_generation=transfer_generation,
           latest_consumed_transfer_id=requested_transfer,
           latest_consumer_commitment=requested_commitment,
           latest_consumed_auth_generation=consumed_generation,
           updated_at=pg_catalog.clock_timestamp()
     WHERE counter.user_id=requested_user
       AND counter.latest_consumed_generation < transfer_generation;
    GET DIAGNOSTICS advanced = ROW_COUNT;
    IF advanced <> 1 THEN
        RAISE EXCEPTION 'OMEMO recovery authority high-water fence did not advance';
    END IF;
    UPDATE omemo_recovery_poll_capabilities AS capability
       SET expires_at=LEAST(capability.expires_at,
                            pg_catalog.clock_timestamp() + INTERVAL '24 hours')
     WHERE capability.transfer_id=requested_transfer
       AND capability.user_id=requested_user;
    INSERT INTO audit_log(actor_id, action, target, details)
    VALUES (requested_user, 'user.omemo_recovery.consume',
            requested_transfer::TEXT,
            pg_catalog.jsonb_build_object(
                'generation', transfer_generation,
                'consumed_auth_generation', consumed_generation));
    RETURN 'consumed';
END;
$northstar_omemo_recovery_consume$;

-- Revoke an active transfer: 'revoked', 'replay', 'conflict' or 'missing'.
-- NULL means the arguments or the authorization are invalid and nothing was
-- written.
CREATE FUNCTION northstar_omemo_recovery_revoke(
    requested_user UUID,
    expected_generation BIGINT,
    requested_session_hash BYTEA,
    requested_transfer UUID
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_omemo_recovery_revoke$
DECLARE
    transfer_generation BIGINT;
    transfer_state TEXT;
BEGIN
    IF requested_user IS NULL OR expected_generation IS NULL
       OR expected_generation < 0
       OR requested_session_hash IS NULL
       OR pg_catalog.octet_length(requested_session_hash) <> 32
       OR requested_transfer IS NULL THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM users AS account
     WHERE account.id=requested_user
       AND account.auth_generation=expected_generation
       AND NOT account.is_disabled
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM api_sessions AS session
     WHERE session.user_id=requested_user
       AND session.token_hash=requested_session_hash
       AND session.expires_at > pg_catalog.clock_timestamp()
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    SELECT transfer.generation, transfer.state
      INTO transfer_generation, transfer_state
      FROM omemo_recovery_transfers AS transfer
     WHERE transfer.id=requested_transfer
       AND transfer.user_id=requested_user
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'missing';
    END IF;
    IF transfer_state='revoked' THEN
        RETURN 'replay';
    END IF;
    IF transfer_state NOT IN ('preparing', 'prepared') THEN
        RETURN 'conflict';
    END IF;
    UPDATE omemo_recovery_transfers AS transfer
       SET state='revoked', revoked_at=pg_catalog.clock_timestamp()
     WHERE transfer.id=requested_transfer
       AND transfer.user_id=requested_user;
    UPDATE omemo_recovery_poll_capabilities AS capability
       SET expires_at=LEAST(capability.expires_at,
                            pg_catalog.clock_timestamp() + INTERVAL '24 hours')
     WHERE capability.transfer_id=requested_transfer
       AND capability.user_id=requested_user;
    INSERT INTO audit_log(actor_id, action, target, details)
    VALUES (requested_user, 'user.omemo_recovery.revoke',
            requested_transfer::TEXT,
            pg_catalog.jsonb_build_object('generation', transfer_generation));
    RETURN 'revoked';
END;
$northstar_omemo_recovery_revoke$;

-- Clean at most batch_limit rows, in three phases sharing one budget:
-- expired poll capabilities are deleted, expired active transfers are
-- revoked, and terminal transfers older than 30 days are deleted. Rows that
-- a live request holds are skipped. Returns the rows changed in all.
CREATE FUNCTION northstar_omemo_recovery_cleanup(batch_limit INTEGER)
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_omemo_recovery_cleanup$
DECLARE
    deleted_capabilities BIGINT := 0;
    expired_transfers BIGINT := 0;
    deleted_transfers BIGINT := 0;
BEGIN
    IF batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 10000 THEN
        RETURN 0;
    END IF;
    DELETE FROM omemo_recovery_poll_capabilities AS capability
     WHERE capability.transfer_id IN (
         SELECT expired.transfer_id
           FROM omemo_recovery_poll_capabilities AS expired
          WHERE expired.expires_at <= pg_catalog.clock_timestamp()
          ORDER BY expired.expires_at, expired.transfer_id
            FOR UPDATE SKIP LOCKED
          LIMIT batch_limit
     );
    GET DIAGNOSTICS deleted_capabilities = ROW_COUNT;
    IF deleted_capabilities < batch_limit THEN
        WITH candidates AS (
            SELECT active.id
              FROM omemo_recovery_transfers AS active
             WHERE active.state IN ('preparing', 'prepared')
               AND active.expires_at <= pg_catalog.clock_timestamp()
             ORDER BY active.expires_at, active.id
               FOR UPDATE SKIP LOCKED
             LIMIT batch_limit - deleted_capabilities
        )
        UPDATE omemo_recovery_transfers AS transfer
           SET state='revoked', revoked_at=pg_catalog.clock_timestamp()
          FROM candidates
         WHERE transfer.id=candidates.id;
        GET DIAGNOSTICS expired_transfers = ROW_COUNT;
    END IF;
    IF deleted_capabilities + expired_transfers < batch_limit THEN
        DELETE FROM omemo_recovery_transfers AS transfer
         WHERE transfer.id IN (
             SELECT terminal.id
               FROM omemo_recovery_transfers AS terminal
              WHERE terminal.state IN ('consumed', 'revoked')
                AND COALESCE(terminal.consumed_at, terminal.revoked_at,
                             terminal.created_at)
                    < pg_catalog.clock_timestamp() - INTERVAL '30 days'
              ORDER BY COALESCE(terminal.consumed_at, terminal.revoked_at,
                                terminal.created_at),
                       terminal.id
                FOR UPDATE SKIP LOCKED
              LIMIT batch_limit - deleted_capabilities - expired_transfers
         );
        GET DIAGNOSTICS deleted_transfers = ROW_COUNT;
    END IF;
    RETURN deleted_capabilities + expired_transfers + deleted_transfers;
END;
$northstar_omemo_recovery_cleanup$;

DO $pin_omemo_recovery_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_omemo_recovery_prepare(uuid,int8,bytea,uuid,int8,bytea)',
        'northstar_omemo_recovery_seal(uuid,int8,bytea,uuid,bytea)',
        'northstar_omemo_recovery_consume(uuid,int8,bytea,uuid,bytea,bytea)',
        'northstar_omemo_recovery_revoke(uuid,int8,bytea,uuid)',
        'northstar_omemo_recovery_cleanup(int4)'
    ] LOOP
        EXECUTE pg_catalog.format(
            'ALTER FUNCTION %I.%s RESET ALL',migration_schema,routine_signature
        );
        EXECUTE pg_catalog.format(
            'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp',
            migration_schema,routine_signature,migration_schema
        );
        EXECUTE pg_catalog.format(
            'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC',migration_schema,routine_signature
        );
    END LOOP;
END;
$pin_omemo_recovery_capabilities$;
