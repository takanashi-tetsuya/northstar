-- Bind the account owner's own REST capabilities to the caller's API session
-- bearer (ARCH-DB-ROLE, owner slice).
--
-- Migrations 0236 and 0237 bound every REST administrator capability to the
-- administrator's own bearer. Ten capabilities that a REST request of the
-- account owner reaches still compared the SHA-256 digest of the bearer:
-- the API password change and the recovery generation it shares with OMEMO
-- recovery (baseline), the passkey registration challenge, registration and
-- removal (0145), the exact-bearer session hold every owner and
-- administrator mutation takes (0174), and the OMEMO recovery prepare, seal,
-- consume and revoke (0178). Runtime can read every session's digest from
-- api_sessions and every account's id and generation from users, so
-- arbitrary runtime SQL could act in any account's name while it had a live
-- session.
--
-- Each is dropped and recreated with the bearer in place of the digest. The
-- bearer must be 64 ASCII letters or digits, like every bearer 0174 issues,
-- and is hashed in the database (the same SHA-256 as BearerDigest); a
-- malformed bearer returns the capability's existing refusal (FALSE or
-- NULL). A passkey login challenge still takes no bearer, and a
-- registration challenge still stores the digest its consumer compares.
-- Apart from that the bodies, their row locks and their lock order are the
-- previous ones.
--
-- northstar_api_session_logout keeps the digest: it only ends a session,
-- and runtime can already end every session of an account with
-- northstar_api_session_revoke_account.

DROP FUNCTION northstar_user_change_password_api(UUID, TEXT, BIGINT, BYTEA, TEXT, BYTEA, INTEGER, BYTEA, BYTEA, BYTEA, INTEGER, BYTEA, BYTEA, UUID);
DROP FUNCTION northstar_omemo_recovery_consume(UUID, BIGINT, BYTEA, UUID, BYTEA, BYTEA);
DROP FUNCTION northstar_user_consume_recovery_generation(UUID, BIGINT, BYTEA);
DROP FUNCTION northstar_passkey_challenge(UUID, BIGINT, TEXT, BYTEA, JSONB);
DROP FUNCTION northstar_passkey_register(UUID, BIGINT, BYTEA, BYTEA, JSONB, TEXT);
DROP FUNCTION northstar_passkey_remove(UUID, BIGINT, BYTEA, UUID);
DROP FUNCTION northstar_api_session_hold(UUID, BYTEA, BOOLEAN);
DROP FUNCTION northstar_omemo_recovery_prepare(UUID, BIGINT, BYTEA, UUID, BIGINT, BYTEA);
DROP FUNCTION northstar_omemo_recovery_seal(UUID, BIGINT, BYTEA, UUID, BYTEA);
DROP FUNCTION northstar_omemo_recovery_revoke(UUID, BIGINT, BYTEA, UUID);

CREATE FUNCTION northstar_user_change_password_api(
    requested_id UUID,
    expected_password_hash TEXT,
    expected_auth_generation BIGINT,
    presented_bearer TEXT,
    requested_password_hash TEXT,
    requested_sha256_salt BYTEA,
    requested_iterations INTEGER,
    requested_sha256_stored_key BYTEA,
    requested_sha256_server_key BYTEA,
    requested_sha1_salt BYTEA,
    requested_sha1_iterations INTEGER,
    requested_sha1_stored_key BYTEA,
    requested_sha1_server_key BYTEA,
    requested_request_id UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_user_change_password_api$
BEGIN
    IF NOT northstar_user_credentials_valid(
             requested_password_hash,requested_sha256_salt,requested_iterations,
             requested_sha256_stored_key,requested_sha256_server_key,
             requested_sha1_salt,requested_sha1_iterations,
             requested_sha1_stored_key,requested_sha1_server_key
          ) THEN
        RAISE EXCEPTION 'invalid password-change command' USING ERRCODE='22023';
    END IF;
    -- Migration 0238: the caller presents its bearer, not the digest that
    -- runtime can read from api_sessions.
    IF presented_bearer IS NULL OR pg_catalog.octet_length(presented_bearer)<>64
       OR presented_bearer !~ '^[0-9A-Za-z]{64}$' THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM users account
      JOIN api_sessions session ON session.user_id=account.id
     WHERE account.id=requested_id
       AND account.password_hash=expected_password_hash
       AND account.auth_generation=expected_auth_generation
       AND NOT account.is_disabled
       AND session.token_hash=pg_catalog.sha256(pg_catalog.convert_to(presented_bearer,'UTF8'))
       AND session.expires_at>pg_catalog.clock_timestamp()
     FOR UPDATE OF account,session;
    IF NOT FOUND THEN RETURN FALSE; END IF;
    UPDATE users SET
        password_hash=requested_password_hash,
        scram_sha256_salt=requested_sha256_salt,
        scram_sha256_iterations=requested_iterations,
        scram_sha256_stored_key=requested_sha256_stored_key,
        scram_sha256_server_key=requested_sha256_server_key,
        scram_sha1_salt=requested_sha1_salt,
        scram_sha1_iterations=requested_sha1_iterations,
        scram_sha1_stored_key=requested_sha1_stored_key,
        scram_sha1_server_key=requested_sha1_server_key,
        auth_generation=auth_generation+1
      WHERE id=requested_id;
    UPDATE fast_tokens SET revoked_at=pg_catalog.clock_timestamp()
     WHERE user_id=requested_id AND revoked_at IS NULL;
    DELETE FROM api_sessions WHERE user_id=requested_id;
    UPDATE sm_resume_sessions
       SET resumable=FALSE,live_lease_until=pg_catalog.clock_timestamp(),
           expires_at=pg_catalog.clock_timestamp(),updated_at=pg_catalog.clock_timestamp()
     WHERE user_id=requested_id;
    INSERT INTO audit_log(actor_id,action,target,details,request_id)
    VALUES(requested_id,'user.password.change',requested_id::TEXT,
           pg_catalog.jsonb_build_object(
             'previous_auth_generation',expected_auth_generation,
             'new_auth_generation',expected_auth_generation+1
           ),requested_request_id);
    RETURN TRUE;
END;
$northstar_user_change_password_api$;

CREATE FUNCTION northstar_user_consume_recovery_generation(
    requested_id UUID, expected_auth_generation BIGINT,
    presented_bearer TEXT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_user_consume_recovery_generation$
DECLARE next_generation BIGINT;
BEGIN
    -- Migration 0238: the caller presents its bearer, not the digest that
    -- runtime can read from api_sessions.
    IF presented_bearer IS NULL OR pg_catalog.octet_length(presented_bearer)<>64
       OR presented_bearer !~ '^[0-9A-Za-z]{64}$' THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM users account JOIN api_sessions session ON session.user_id=account.id
      WHERE account.id=requested_id
        AND account.auth_generation=expected_auth_generation
        AND NOT account.is_disabled
        AND session.token_hash=pg_catalog.sha256(pg_catalog.convert_to(presented_bearer,'UTF8'))
        AND session.expires_at>pg_catalog.clock_timestamp()
      FOR UPDATE OF account,session;
    IF NOT FOUND THEN RETURN NULL; END IF;
    UPDATE users SET auth_generation=auth_generation+1 WHERE id=requested_id
      RETURNING auth_generation INTO next_generation;
    RETURN next_generation;
END;
$northstar_user_consume_recovery_generation$;

CREATE FUNCTION northstar_passkey_challenge(
    p_user UUID,p_generation BIGINT,p_kind TEXT,p_bearer TEXT,p_state JSONB
) RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER AS $northstar_passkey_challenge$
DECLARE challenge_id UUID; session_digest BYTEA;
BEGIN
    -- Migration 0238: a registration challenge is issued only to the
    -- caller's own bearer, which is hashed here; runtime can read the
    -- digest. The challenge still stores the digest for its consumer.
    IF p_bearer IS NOT NULL THEN
        IF pg_catalog.octet_length(p_bearer)<>64 OR p_bearer !~ '^[0-9A-Za-z]{64}$' THEN
            RETURN NULL;
        END IF;
        session_digest:=pg_catalog.sha256(pg_catalog.convert_to(p_bearer,'UTF8'));
    END IF;
    PERFORM 1 FROM users WHERE id=p_user AND auth_generation=p_generation
        AND NOT is_disabled FOR SHARE;
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF p_kind='register' THEN
        IF session_digest IS NULL THEN RETURN NULL; END IF;
        PERFORM 1 FROM api_sessions WHERE user_id=p_user AND token_hash=session_digest
            AND expires_at>clock_timestamp() FOR SHARE;
        IF NOT FOUND THEN RETURN NULL; END IF;
    END IF;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(5645368709120145) THEN RETURN NULL; END IF;
    DELETE FROM webauthn_challenges WHERE expires_at<=clock_timestamp();
    IF (SELECT count(*) FROM webauthn_challenges)>=4096
       OR (SELECT count(*) FROM webauthn_challenges WHERE user_id=p_user)>=4 THEN
        RETURN NULL;
    END IF;
    INSERT INTO webauthn_challenges(user_id,auth_generation,kind,session_hash,state)
        VALUES(p_user,p_generation,p_kind,session_digest,p_state) RETURNING id INTO challenge_id;
    RETURN challenge_id;
END;
$northstar_passkey_challenge$;

CREATE FUNCTION northstar_passkey_register(
    p_user UUID,p_generation BIGINT,p_bearer TEXT,p_credential_id BYTEA,
    p_credential JSONB,p_label TEXT
) RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER AS $northstar_passkey_register$
DECLARE registered UUID;
BEGIN
    -- Migration 0238: the caller presents its bearer, not the digest that
    -- runtime can read from api_sessions.
    IF p_bearer IS NULL OR pg_catalog.octet_length(p_bearer)<>64
       OR p_bearer !~ '^[0-9A-Za-z]{64}$' THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM users WHERE id=p_user AND auth_generation=p_generation
        AND NOT is_disabled FOR UPDATE;
    IF NOT FOUND THEN RETURN NULL; END IF;
    PERFORM 1 FROM api_sessions WHERE user_id=p_user
        AND token_hash=pg_catalog.sha256(pg_catalog.convert_to(p_bearer,'UTF8'))
        AND expires_at>clock_timestamp() FOR UPDATE;
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF (SELECT count(*) FROM webauthn_credentials WHERE user_id=p_user)>=10 THEN
        RETURN NULL;
    END IF;
    INSERT INTO webauthn_credentials(user_id,credential_id,credential,label)
        VALUES(p_user,p_credential_id,p_credential,p_label)
        ON CONFLICT (credential_id) DO NOTHING RETURNING id INTO registered;
    IF registered IS NOT NULL THEN
        INSERT INTO audit_log(actor_id,action,target) VALUES(p_user,'user.passkey.add',registered::TEXT);
    END IF;
    RETURN registered;
END;
$northstar_passkey_register$;

CREATE FUNCTION northstar_passkey_remove(p_user UUID,p_generation BIGINT,p_bearer TEXT,p_id UUID)
RETURNS BIGINT LANGUAGE plpgsql SECURITY DEFINER AS $northstar_passkey_remove$
DECLARE generation BIGINT;
BEGIN
    -- Migration 0238: the caller presents its bearer, not the digest that
    -- runtime can read from api_sessions.
    IF p_bearer IS NULL OR pg_catalog.octet_length(p_bearer)<>64
       OR p_bearer !~ '^[0-9A-Za-z]{64}$' THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM users WHERE id=p_user AND auth_generation=p_generation
        AND NOT is_disabled FOR UPDATE;
    IF NOT FOUND THEN RETURN NULL; END IF;
    PERFORM 1 FROM api_sessions WHERE user_id=p_user
        AND token_hash=pg_catalog.sha256(pg_catalog.convert_to(p_bearer,'UTF8'))
        AND expires_at>clock_timestamp() FOR UPDATE;
    IF NOT FOUND THEN RETURN NULL; END IF;
    DELETE FROM webauthn_credentials WHERE id=p_id AND user_id=p_user;
    IF NOT FOUND THEN RETURN NULL; END IF;
    UPDATE users SET auth_generation=auth_generation+1 WHERE id=p_user
        RETURNING auth_generation INTO generation;
    UPDATE fast_tokens SET revoked_at=clock_timestamp() WHERE user_id=p_user AND revoked_at IS NULL;
    DELETE FROM api_sessions WHERE user_id=p_user;
    DELETE FROM webauthn_challenges WHERE user_id=p_user;
    UPDATE sm_resume_sessions SET resumable=FALSE,live_lease_until=clock_timestamp(),
        expires_at=clock_timestamp(),updated_at=clock_timestamp() WHERE user_id=p_user;
    INSERT INTO audit_log(actor_id,action,target) VALUES(p_user,'user.passkey.remove',p_id::TEXT);
    RETURN generation;
END;
$northstar_passkey_remove$;

CREATE FUNCTION northstar_api_session_hold(
    requested_user UUID,
    presented_bearer TEXT,
    exclusive_hold BOOLEAN
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_session_hold$
BEGIN
    -- Migration 0238: the caller presents its bearer, not the digest that
    -- runtime can read from api_sessions.
    IF requested_user IS NULL OR exclusive_hold IS NULL
       OR presented_bearer IS NULL OR pg_catalog.octet_length(presented_bearer)<>64
       OR presented_bearer !~ '^[0-9A-Za-z]{64}$' THEN
        RETURN FALSE;
    END IF;
    IF exclusive_hold THEN
        PERFORM 1 FROM api_sessions AS session
         WHERE session.user_id=requested_user
           AND session.token_hash=pg_catalog.sha256(pg_catalog.convert_to(presented_bearer,'UTF8'))
           AND session.expires_at > pg_catalog.clock_timestamp()
         FOR UPDATE;
    ELSE
        PERFORM 1 FROM api_sessions AS session
         WHERE session.user_id=requested_user
           AND session.token_hash=pg_catalog.sha256(pg_catalog.convert_to(presented_bearer,'UTF8'))
           AND session.expires_at > pg_catalog.clock_timestamp()
         FOR SHARE;
    END IF;
    RETURN FOUND;
END;
$northstar_api_session_hold$;

CREATE FUNCTION northstar_omemo_recovery_prepare(
    requested_user UUID,
    expected_generation BIGINT,
    presented_bearer TEXT,
    requested_transfer UUID,
    requested_source_device BIGINT,
    requested_poll_hash BYTEA
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_omemo_recovery_prepare$
DECLARE
    requested_session_hash BYTEA;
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
       OR presented_bearer IS NULL
       OR pg_catalog.octet_length(presented_bearer) <> 64
       OR presented_bearer !~ '^[0-9A-Za-z]{64}$'
       OR requested_transfer IS NULL OR requested_source_device IS NULL
       OR requested_source_device NOT BETWEEN 1 AND 2147483647
       OR requested_poll_hash IS NULL
       OR pg_catalog.octet_length(requested_poll_hash) <> 32 THEN
        RETURN NULL;
    END IF;
    -- Migration 0238: the caller presents its bearer, not the digest that
    -- runtime can read from api_sessions.
    requested_session_hash:=pg_catalog.sha256(pg_catalog.convert_to(presented_bearer,'UTF8'));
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

CREATE FUNCTION northstar_omemo_recovery_seal(
    requested_user UUID,
    expected_generation BIGINT,
    presented_bearer TEXT,
    requested_transfer UUID,
    requested_package_sha256 BYTEA
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_omemo_recovery_seal$
DECLARE
    requested_session_hash BYTEA;
    transfer_generation BIGINT;
    transfer_state TEXT;
    transfer_package BYTEA;
    transfer_expired BOOLEAN;
BEGIN
    IF requested_user IS NULL OR expected_generation IS NULL
       OR expected_generation < 0
       OR presented_bearer IS NULL
       OR pg_catalog.octet_length(presented_bearer) <> 64
       OR presented_bearer !~ '^[0-9A-Za-z]{64}$'
       OR requested_transfer IS NULL
       OR requested_package_sha256 IS NULL
       OR pg_catalog.octet_length(requested_package_sha256) <> 32 THEN
        RETURN NULL;
    END IF;
    -- Migration 0238: the caller presents its bearer, not the digest that
    -- runtime can read from api_sessions.
    requested_session_hash:=pg_catalog.sha256(pg_catalog.convert_to(presented_bearer,'UTF8'));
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

CREATE FUNCTION northstar_omemo_recovery_consume(
    requested_user UUID,
    expected_generation BIGINT,
    presented_bearer TEXT,
    requested_transfer UUID,
    requested_commitment BYTEA,
    requested_package_sha256 BYTEA
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_omemo_recovery_consume$
DECLARE
    requested_session_hash BYTEA;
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
       OR presented_bearer IS NULL
       OR pg_catalog.octet_length(presented_bearer) <> 64
       OR presented_bearer !~ '^[0-9A-Za-z]{64}$'
       OR requested_transfer IS NULL
       OR requested_commitment IS NULL
       OR pg_catalog.octet_length(requested_commitment) <> 32
       OR requested_package_sha256 IS NULL
       OR pg_catalog.octet_length(requested_package_sha256) <> 32 THEN
        RETURN NULL;
    END IF;
    -- Migration 0238: the caller presents its bearer, not the digest that
    -- runtime can read from api_sessions.
    requested_session_hash:=pg_catalog.sha256(pg_catalog.convert_to(presented_bearer,'UTF8'));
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
        requested_user, expected_generation, presented_bearer);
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

CREATE FUNCTION northstar_omemo_recovery_revoke(
    requested_user UUID,
    expected_generation BIGINT,
    presented_bearer TEXT,
    requested_transfer UUID
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_omemo_recovery_revoke$
DECLARE
    requested_session_hash BYTEA;
    transfer_generation BIGINT;
    transfer_state TEXT;
BEGIN
    IF requested_user IS NULL OR expected_generation IS NULL
       OR expected_generation < 0
       OR presented_bearer IS NULL
       OR pg_catalog.octet_length(presented_bearer) <> 64
       OR presented_bearer !~ '^[0-9A-Za-z]{64}$'
       OR requested_transfer IS NULL THEN
        RETURN NULL;
    END IF;
    -- Migration 0238: the caller presents its bearer, not the digest that
    -- runtime can read from api_sessions.
    requested_session_hash:=pg_catalog.sha256(pg_catalog.convert_to(presented_bearer,'UTF8'));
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

DO $pin_owner_session_bearer_binding$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'owner session binding requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_user_change_password_api(uuid,text,int8,text,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,uuid)',
        'northstar_user_consume_recovery_generation(uuid,int8,text)',
        'northstar_passkey_challenge(uuid,int8,text,text,jsonb)',
        'northstar_passkey_register(uuid,int8,text,bytea,jsonb,text)',
        'northstar_passkey_remove(uuid,int8,text,uuid)',
        'northstar_api_session_hold(uuid,text,bool)',
        'northstar_omemo_recovery_prepare(uuid,int8,text,uuid,int8,bytea)',
        'northstar_omemo_recovery_seal(uuid,int8,text,uuid,bytea)',
        'northstar_omemo_recovery_consume(uuid,int8,text,uuid,bytea,bytea)',
        'northstar_omemo_recovery_revoke(uuid,int8,text,uuid)'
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
$pin_owner_session_bearer_binding$;
