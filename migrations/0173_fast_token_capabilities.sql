-- XEP-0484 FAST credentials move behind typed capabilities. Runtime keeps no
-- privilege on fast_tokens: every read it needs locks rows, and every write
-- goes through one of the functions below. They enforce, even against
-- arbitrary runtime SQL, that a token is written only for an enabled account
-- at the expected generation, that lifetimes stay within the configuration
-- bounds, that a replay counter only advances, that a revoked token never
-- returns, and that an inherited strong-authentication chain is copied from
-- an existing token of the same device and generation. A function cannot
-- verify the HMAC proof: the caller derives and checks it.
--
-- Every function that writes or locks one device's tokens first holds the
-- account row at SHARE strength, then the device gate, then the token rows,
-- the order password changes and disablement already use.

CREATE FUNCTION northstar_fast_issue(
    requested_id UUID,
    requested_user UUID,
    requested_device UUID,
    requested_mechanism TEXT,
    requested_nonce BYTEA,
    requested_token_hash BYTEA,
    expected_generation BIGINT,
    ttl_days INTEGER,
    strong_reauth_max_days INTEGER,
    inherited_strong_auth_at TIMESTAMPTZ,
    inherited_chain_expires_at TIMESTAMPTZ
) RETURNS TIMESTAMPTZ
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_fast_issue$
DECLARE
    issued_at TIMESTAMPTZ;
    binding TEXT;
    strong_at TIMESTAMPTZ;
    chain_until TIMESTAMPTZ;
    issued_until TIMESTAMPTZ;
BEGIN
    IF requested_id IS NULL OR requested_user IS NULL OR requested_device IS NULL
       OR expected_generation IS NULL OR ttl_days IS NULL
       OR strong_reauth_max_days IS NULL
       OR ttl_days NOT BETWEEN 1 AND 3650
       OR strong_reauth_max_days NOT BETWEEN 1 AND 3650
       OR (inherited_strong_auth_at IS NULL) <> (inherited_chain_expires_at IS NULL) THEN
        RETURN NULL;
    END IF;
    binding := CASE requested_mechanism
        WHEN 'HT-SHA-256-ENDP' THEN 'tls-server-end-point'
        WHEN 'HT-SHA-256-EXPR' THEN 'tls-exporter'
        WHEN 'HT-SHA-256-NONE' THEN 'none'
    END;
    IF binding IS NULL THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM users account
     WHERE account.id=requested_user
       AND account.auth_generation=expected_generation
       AND NOT account.is_disabled
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        'northstar.fast-device:' || requested_user::TEXT || ':'
            || requested_device::TEXT,
        0));
    issued_at := pg_catalog.clock_timestamp();
    IF inherited_strong_auth_at IS NULL THEN
        strong_at := issued_at;
        chain_until := issued_at
            + pg_catalog.make_interval(days => strong_reauth_max_days);
    ELSE
        PERFORM 1 FROM fast_tokens token
         WHERE token.user_id=requested_user
           AND token.device_id=requested_device
           AND token.auth_generation=expected_generation
           AND token.strong_auth_at=inherited_strong_auth_at
           AND token.chain_expires_at=inherited_chain_expires_at;
        IF NOT FOUND THEN
            RETURN NULL;
        END IF;
        strong_at := inherited_strong_auth_at;
        chain_until := inherited_chain_expires_at;
    END IF;
    IF strong_at > issued_at OR chain_until <= issued_at THEN
        RETURN NULL;
    END IF;
    INSERT INTO fast_tokens AS token
        (id, user_id, device_id, mechanism, channel_binding, slot,
         derivation_nonce, token_hash, last_counter, auth_generation,
         strong_auth_at, chain_expires_at, expires_at)
    VALUES (requested_id, requested_user, requested_device, requested_mechanism,
            binding, 'new', requested_nonce, requested_token_hash, -1,
            expected_generation, strong_at, chain_until,
            LEAST(chain_until,
                  issued_at + pg_catalog.make_interval(days => ttl_days)))
    ON CONFLICT (user_id, device_id, slot) DO UPDATE SET
        id = EXCLUDED.id,
        channel_binding = EXCLUDED.channel_binding,
        mechanism = EXCLUDED.mechanism,
        derivation_nonce = EXCLUDED.derivation_nonce,
        token_hash = EXCLUDED.token_hash,
        last_counter = -1,
        auth_generation = EXCLUDED.auth_generation,
        strong_auth_at = EXCLUDED.strong_auth_at,
        chain_expires_at = EXCLUDED.chain_expires_at,
        expires_at = EXCLUDED.expires_at,
        created_at = pg_catalog.clock_timestamp(),
        used_at = NULL,
        revoked_at = NULL
    RETURNING token.expires_at INTO issued_until;
    RETURN issued_until;
END;
$northstar_fast_issue$;

CREATE FUNCTION northstar_fast_candidates(
    requested_user UUID,
    requested_device UUID,
    requested_mechanism TEXT,
    expected_generation BIGINT,
    rotate_within_days INTEGER
) RETURNS TABLE(
    id UUID,
    user_id UUID,
    device_id UUID,
    mechanism TEXT,
    channel_binding TEXT,
    slot TEXT,
    derivation_nonce BYTEA,
    token_hash BYTEA,
    auth_generation BIGINT,
    strong_auth_at TIMESTAMPTZ,
    chain_expires_at TIMESTAMPTZ,
    should_rotate BOOLEAN
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_fast_candidates$
BEGIN
    IF requested_user IS NULL OR requested_device IS NULL
       OR requested_mechanism IS NULL OR expected_generation IS NULL
       OR rotate_within_days IS NULL
       OR rotate_within_days NOT BETWEEN 0 AND 3650 THEN
        RETURN;
    END IF;
    PERFORM 1 FROM users account
     WHERE account.id=requested_user
       AND account.auth_generation=expected_generation
       AND NOT account.is_disabled
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        'northstar.fast-device:' || requested_user::TEXT || ':'
            || requested_device::TEXT,
        0));
    RETURN QUERY
    SELECT token.id, token.user_id, token.device_id, token.mechanism,
           token.channel_binding, token.slot, token.derivation_nonce,
           token.token_hash, token.auth_generation, token.strong_auth_at,
           token.chain_expires_at,
           token.expires_at <= pg_catalog.clock_timestamp()
               + pg_catalog.make_interval(days => rotate_within_days)
      FROM fast_tokens token
     WHERE token.user_id=requested_user
       AND token.device_id=requested_device
       AND token.mechanism=requested_mechanism
       AND token.auth_generation=expected_generation
       AND token.chain_expires_at > pg_catalog.clock_timestamp()
       AND token.revoked_at IS NULL
       AND token.expires_at > pg_catalog.clock_timestamp()
     ORDER BY CASE token.slot WHEN 'new' THEN 0 ELSE 1 END
     FOR UPDATE OF token;
END;
$northstar_fast_candidates$;

CREATE FUNCTION northstar_fast_advance(
    requested_id UUID,
    requested_user UUID,
    requested_device UUID,
    expected_generation BIGINT,
    presented_counter BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_fast_advance$
BEGIN
    IF requested_id IS NULL OR requested_user IS NULL OR requested_device IS NULL
       OR expected_generation IS NULL OR presented_counter < 0 THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM users account
     WHERE account.id=requested_user
       AND account.auth_generation=expected_generation
       AND NOT account.is_disabled
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    UPDATE fast_tokens AS token
       SET last_counter = CASE
               WHEN presented_counter IS NULL THEN token.last_counter + 1
               ELSE presented_counter
           END,
           used_at = pg_catalog.clock_timestamp()
     WHERE token.id=requested_id
       AND token.user_id=requested_user
       AND token.device_id=requested_device
       AND token.auth_generation=expected_generation
       AND token.revoked_at IS NULL
       AND token.expires_at > pg_catalog.clock_timestamp()
       AND token.chain_expires_at > pg_catalog.clock_timestamp()
       AND ((presented_counter IS NULL
             AND token.last_counter < 9223372036854775807)
            OR (presented_counter IS NOT NULL
                AND token.last_counter < presented_counter));
    RETURN FOUND;
END;
$northstar_fast_advance$;

CREATE FUNCTION northstar_fast_finalize(
    requested_id UUID,
    requested_user UUID,
    requested_device UUID,
    expected_generation BIGINT,
    invalidate BOOLEAN
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_fast_finalize$
DECLARE
    token_slot TEXT;
BEGIN
    IF requested_id IS NULL OR requested_user IS NULL OR requested_device IS NULL
       OR expected_generation IS NULL OR invalidate IS NULL THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM users account
     WHERE account.id=requested_user
       AND account.auth_generation=expected_generation
       AND NOT account.is_disabled
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        'northstar.fast-device:' || requested_user::TEXT || ':'
            || requested_device::TEXT,
        0));
    SELECT token.slot INTO token_slot
      FROM fast_tokens token
     WHERE token.id=requested_id
       AND token.user_id=requested_user
       AND token.device_id=requested_device
       AND token.auth_generation=expected_generation
       AND token.revoked_at IS NULL
       AND token.expires_at > pg_catalog.clock_timestamp()
       AND token.chain_expires_at > pg_catalog.clock_timestamp()
     FOR UPDATE OF token;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    IF token_slot='new' THEN
        DELETE FROM fast_tokens AS token
         WHERE token.user_id=requested_user
           AND token.device_id=requested_device
           AND token.slot='current'
           AND token.id<>requested_id;
        UPDATE fast_tokens AS token SET slot='current'
         WHERE token.id=requested_id;
    END IF;
    IF invalidate THEN
        UPDATE fast_tokens AS token
           SET revoked_at=pg_catalog.clock_timestamp()
         WHERE token.id=requested_id;
    END IF;
    RETURN TRUE;
END;
$northstar_fast_finalize$;

-- Revocation only removes authority, so it needs no generation: a caller
-- that has already fenced the account ends every unrevoked token.
CREATE FUNCTION northstar_fast_revoke_account(requested_user UUID)
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_fast_revoke_account$
DECLARE
    revoked BIGINT;
BEGIN
    IF requested_user IS NULL THEN
        RETURN 0;
    END IF;
    UPDATE fast_tokens AS token
       SET revoked_at=pg_catalog.clock_timestamp()
     WHERE token.user_id=requested_user
       AND token.revoked_at IS NULL;
    GET DIAGNOSTICS revoked = ROW_COUNT;
    RETURN revoked;
END;
$northstar_fast_revoke_account$;

CREATE FUNCTION northstar_fast_cleanup(batch_limit INTEGER)
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_fast_cleanup$
DECLARE
    deleted BIGINT;
BEGIN
    IF batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 10000 THEN
        RETURN 0;
    END IF;
    DELETE FROM fast_tokens AS token
     WHERE token.id IN (
         SELECT expired.id FROM fast_tokens expired
          WHERE expired.expires_at <= pg_catalog.clock_timestamp()
             OR expired.chain_expires_at <= pg_catalog.clock_timestamp()
             OR expired.revoked_at
                  < pg_catalog.clock_timestamp() - INTERVAL '7 days'
          ORDER BY COALESCE(expired.revoked_at, expired.expires_at), expired.id
          LIMIT batch_limit
     );
    GET DIAGNOSTICS deleted = ROW_COUNT;
    RETURN deleted;
END;
$northstar_fast_cleanup$;

DO $pin_fast_token_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_fast_issue(uuid,uuid,uuid,text,bytea,bytea,int8,int4,int4,timestamptz,timestamptz)',
        'northstar_fast_candidates(uuid,uuid,text,int8,int4)',
        'northstar_fast_advance(uuid,uuid,uuid,int8,int8)',
        'northstar_fast_finalize(uuid,uuid,uuid,int8,bool)',
        'northstar_fast_revoke_account(uuid)',
        'northstar_fast_cleanup(int4)'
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
$pin_fast_token_capabilities$;
