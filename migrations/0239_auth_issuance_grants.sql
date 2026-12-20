-- One-time issuance grants from the northstar_auth login (ARCH-DB-ROLE,
-- authentication authority slice; design in
-- docs/architecture/auth-authority.zh-TW.md).
--
-- Under the arbitrary-runtime-SQL threat model the runtime could issue or
-- replace authentication material with no proof the database checks:
-- northstar_api_session_create stored any token digest the caller chose,
-- northstar_fast_issue stored any FAST token digest, and
-- northstar_user_apply_login replaced both SCRAM verifiers of any account
-- whose Argon2 hash and generation it could read. The bearer binding of
-- 0236-0238 therefore only added one audited step to impersonation.
--
-- These three writes happen inside larger runtime transactions (the REST
-- login with its idempotent replay, the SASL commit with its FAST rotation
-- and route lease), so the transactions stay on the runtime pool and only
-- the decision moves: the separate northstar_auth login, whose URL the
-- runtime login cannot use, issues a one-time grant bound to a purpose, an
-- account, its generation and a SHA-256 digest of the exact material, and
-- each capability now consumes a matching, unexpired grant before it writes
-- anything. The previous identities are dropped, so runtime loses EXECUTE
-- on them; runtime has no privilege on auth_issuance_grants and never sees
-- a grant id it did not receive from the authentication pool.
--
-- Issuance takes no row lock on users: the runtime transaction that asks
-- for a grant may already hold the account row FOR UPDATE, and a lock (or a
-- foreign key, which takes FOR KEY SHARE) would make the two connections
-- wait for each other without PostgreSQL seeing a deadlock. The consuming
-- capability rechecks the account under its own locks. Grants expire after
-- 60 seconds; issuance deletes expired grants with SKIP LOCKED so it never
-- waits for a runtime transaction that is consuming one, and refuses a 65th
-- live grant for one account.
--
-- northstar_user_change_password_stream has no production caller and moves
-- to the auth partition of the canonical manifest without a body change.

CREATE TABLE auth_issuance_grants (
    id UUID PRIMARY KEY,
    purpose TEXT NOT NULL
        CHECK (purpose IN ('api_session', 'fast_token', 'scram_upgrade')),
    user_id UUID NOT NULL,
    auth_generation BIGINT NOT NULL,
    material_digest BYTEA NOT NULL CHECK (octet_length(material_digest) = 32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL,
    CHECK (expires_at > created_at)
);
CREATE INDEX auth_issuance_grants_user_idx
    ON auth_issuance_grants(user_id, expires_at);
CREATE INDEX auth_issuance_grants_expiry_idx
    ON auth_issuance_grants(expires_at, id);
REVOKE ALL ON TABLE auth_issuance_grants FROM PUBLIC;

-- auth workload: issue one grant. NULL refuses (bad input, unknown,
-- disabled or stale account, or 64 live grants for the account).
CREATE FUNCTION northstar_auth_grant_issue(
    requested_purpose TEXT,
    requested_user UUID,
    expected_generation BIGINT,
    requested_digest BYTEA
) RETURNS UUID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_auth_grant_issue$
DECLARE
    issued UUID;
BEGIN
    IF requested_purpose IS NULL
       OR requested_purpose NOT IN ('api_session', 'fast_token', 'scram_upgrade')
       OR requested_user IS NULL OR expected_generation IS NULL
       OR requested_digest IS NULL
       OR pg_catalog.octet_length(requested_digest) <> 32 THEN
        RETURN NULL;
    END IF;
    -- A plain read: see the header for why this takes no row lock.
    PERFORM 1 FROM users AS account
     WHERE account.id = requested_user
       AND account.auth_generation = expected_generation
       AND NOT account.is_disabled;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        'northstar.auth-grant:' || requested_user::TEXT, 0));
    DELETE FROM auth_issuance_grants AS grant_row
     WHERE grant_row.id IN (
         SELECT stale.id FROM auth_issuance_grants AS stale
          WHERE stale.expires_at <= pg_catalog.clock_timestamp()
          ORDER BY stale.expires_at, stale.id
          LIMIT 128
          FOR UPDATE SKIP LOCKED
     );
    IF (SELECT pg_catalog.count(*) FROM auth_issuance_grants AS live
         WHERE live.user_id = requested_user
           AND live.expires_at > pg_catalog.clock_timestamp()) >= 64 THEN
        RETURN NULL;
    END IF;
    INSERT INTO auth_issuance_grants AS grant_row
        (id, purpose, user_id, auth_generation, material_digest, created_at, expires_at)
    VALUES (pg_catalog.gen_random_uuid(), requested_purpose, requested_user,
            expected_generation, requested_digest, pg_catalog.clock_timestamp(),
            pg_catalog.clock_timestamp() + INTERVAL '60 seconds')
    RETURNING grant_row.id INTO issued;
    RETURN issued;
END;
$northstar_auth_grant_issue$;

-- Private: consume one matching, unexpired grant. A concurrent second
-- consumer waits for the first and then finds nothing.
CREATE FUNCTION northstar_auth_grant_consume(
    requested_grant UUID,
    requested_purpose TEXT,
    requested_user UUID,
    expected_generation BIGINT,
    requested_digest BYTEA
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_auth_grant_consume$
BEGIN
    IF requested_grant IS NULL OR requested_purpose IS NULL
       OR requested_user IS NULL OR expected_generation IS NULL
       OR requested_digest IS NULL THEN
        RETURN FALSE;
    END IF;
    DELETE FROM auth_issuance_grants AS grant_row
     WHERE grant_row.id = requested_grant
       AND grant_row.purpose = requested_purpose
       AND grant_row.user_id = requested_user
       AND grant_row.auth_generation = expected_generation
       AND grant_row.material_digest = requested_digest
       AND grant_row.expires_at > pg_catalog.clock_timestamp();
    RETURN FOUND;
END;
$northstar_auth_grant_consume$;

DROP FUNCTION northstar_api_session_create(UUID, UUID, BIGINT, BYTEA, INTEGER, UUID);
DROP FUNCTION northstar_fast_issue(UUID, UUID, UUID, TEXT, BYTEA, BYTEA, BIGINT, INTEGER, INTEGER, TIMESTAMPTZ, TIMESTAMPTZ);
DROP FUNCTION northstar_user_apply_login(UUID, TEXT, BIGINT, BYTEA, INTEGER, BYTEA, BYTEA, BYTEA, INTEGER, BYTEA, BYTEA);

CREATE FUNCTION northstar_api_session_create(
    requested_id UUID,
    requested_user UUID,
    expected_generation BIGINT,
    requested_token_hash BYTEA,
    ttl_hours INTEGER,
    audit_request_id UUID,
    issuance_grant UUID
) RETURNS TIMESTAMPTZ
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_session_create$
DECLARE
    created_until TIMESTAMPTZ;
BEGIN
    IF requested_id IS NULL OR requested_user IS NULL
       OR expected_generation IS NULL OR requested_token_hash IS NULL
       OR pg_catalog.octet_length(requested_token_hash) <> 32
       OR ttl_hours IS NULL OR ttl_hours NOT BETWEEN 1 AND 8760 THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM users AS account
     WHERE account.id=requested_user
       AND account.auth_generation=expected_generation
       AND NOT account.is_disabled
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    -- Only a session whose bearer digest the authentication login granted
    -- for this account and generation may be stored.
    IF NOT northstar_auth_grant_consume(
           issuance_grant, 'api_session', requested_user,
           expected_generation, requested_token_hash) THEN
        RETURN NULL;
    END IF;
    -- Serialize creation per account so concurrent logins cannot race past
    -- the session bound.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(requested_user::TEXT, 0));
    DELETE FROM api_sessions AS session
     WHERE session.user_id=requested_user
       AND session.expires_at <= pg_catalog.clock_timestamp();
    -- Make room for the new session before inserting it, keeping the 31
    -- newest.
    DELETE FROM api_sessions AS session
     WHERE session.user_id=requested_user
       AND session.id NOT IN (
           SELECT kept.id FROM api_sessions AS kept
            WHERE kept.user_id=requested_user
            ORDER BY kept.created_at DESC, kept.id DESC
            LIMIT 31
       );
    INSERT INTO api_sessions AS session (id, user_id, token_hash, expires_at)
    VALUES (requested_id, requested_user, requested_token_hash,
            pg_catalog.clock_timestamp()
                + pg_catalog.make_interval(hours => ttl_hours))
    RETURNING session.expires_at INTO created_until;
    INSERT INTO audit_log(actor_id, action, target, details, request_id)
    VALUES (requested_user, 'user.session.login', requested_user::TEXT,
            '{}'::jsonb, audit_request_id);
    RETURN created_until;
END;
$northstar_api_session_create$;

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
    inherited_chain_expires_at TIMESTAMPTZ,
    issuance_grant UUID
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
    -- Only a token whose digest the authentication login granted for this
    -- account and generation may be stored.
    IF NOT northstar_auth_grant_consume(
           issuance_grant, 'fast_token', requested_user,
           expected_generation, requested_token_hash) THEN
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

CREATE FUNCTION northstar_user_apply_login(
    requested_id UUID,
    expected_password_hash TEXT,
    expected_auth_generation BIGINT,
    requested_sha256_salt BYTEA,
    requested_iterations INTEGER,
    requested_sha256_stored_key BYTEA,
    requested_sha256_server_key BYTEA,
    requested_sha1_salt BYTEA,
    requested_sha1_iterations INTEGER,
    requested_sha1_stored_key BYTEA,
    requested_sha1_server_key BYTEA,
    issuance_grant UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_user_apply_login$
DECLARE
    current_sha256_floor INTEGER;
    current_sha1_floor INTEGER;
BEGIN
    SELECT scram_sha256_iteration_floor,scram_sha1_iteration_floor
      INTO current_sha256_floor,current_sha1_floor
      FROM users
     WHERE id=requested_id AND password_hash=expected_password_hash
       AND auth_generation=expected_auth_generation AND NOT is_disabled
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    IF requested_sha256_salt IS NOT NULL THEN
        IF NOT northstar_user_credentials_valid(
             expected_password_hash,requested_sha256_salt,requested_iterations,
             requested_sha256_stored_key,requested_sha256_server_key,
             requested_sha1_salt,requested_sha1_iterations,
             requested_sha1_stored_key,requested_sha1_server_key
           )
           OR requested_iterations<current_sha256_floor
           OR (requested_sha1_salt IS NOT NULL
               AND requested_sha1_iterations<current_sha1_floor) THEN
            RAISE EXCEPTION 'invalid or downgraded SCRAM login upgrade'
              USING ERRCODE='22023';
        END IF;
        -- New SCRAM verifiers are written only when the authentication
        -- login granted exactly this verifier set for this account and
        -- generation.
        IF NOT northstar_auth_grant_consume(
               issuance_grant, 'scram_upgrade', requested_id,
               expected_auth_generation,
               -- Each variable field carries its length and the optional
               -- SHA-1 set a presence byte, so two different sets never share
               -- an encoding; northstar_auth_postgres::issuance::
               -- scram_verifier_digest computes the same bytes.
               pg_catalog.sha256(
                   pg_catalog.convert_to('northstar/scram-verifiers/v1', 'UTF8')
                   || pg_catalog.int4send(pg_catalog.octet_length(requested_sha256_salt))
                   || requested_sha256_salt
                   || pg_catalog.int4send(requested_iterations)
                   || pg_catalog.int4send(pg_catalog.octet_length(requested_sha256_stored_key))
                   || requested_sha256_stored_key
                   || pg_catalog.int4send(pg_catalog.octet_length(requested_sha256_server_key))
                   || requested_sha256_server_key
                   || CASE WHEN requested_sha1_salt IS NULL THEN '\x00'::BYTEA
                      ELSE '\x01'::BYTEA
                           || pg_catalog.int4send(pg_catalog.octet_length(requested_sha1_salt))
                           || requested_sha1_salt
                           || pg_catalog.int4send(requested_sha1_iterations)
                           || pg_catalog.int4send(pg_catalog.octet_length(requested_sha1_stored_key))
                           || requested_sha1_stored_key
                           || pg_catalog.int4send(pg_catalog.octet_length(requested_sha1_server_key))
                           || requested_sha1_server_key
                      END)) THEN
            RAISE EXCEPTION 'SCRAM login upgrade requires an authentication grant'
              USING ERRCODE='28000';
        END IF;
        UPDATE users
           SET scram_sha256_salt=requested_sha256_salt,
               scram_sha256_iterations=requested_iterations,
               scram_sha256_stored_key=requested_sha256_stored_key,
               scram_sha256_server_key=requested_sha256_server_key,
               scram_sha1_salt=requested_sha1_salt,
               scram_sha1_iterations=requested_sha1_iterations,
               scram_sha1_stored_key=requested_sha1_stored_key,
               scram_sha1_server_key=requested_sha1_server_key,
               last_login_at=pg_catalog.clock_timestamp()
         WHERE id=requested_id;
    ELSE
        IF requested_iterations IS NOT NULL
           OR requested_sha256_stored_key IS NOT NULL
           OR requested_sha256_server_key IS NOT NULL
           OR requested_sha1_salt IS NOT NULL
           OR requested_sha1_iterations IS NOT NULL
           OR requested_sha1_stored_key IS NOT NULL
           OR requested_sha1_server_key IS NOT NULL THEN
            RAISE EXCEPTION 'partial SCRAM login upgrade' USING ERRCODE='22023';
        END IF;
        UPDATE users SET last_login_at=pg_catalog.clock_timestamp()
         WHERE id=requested_id;
    END IF;
    RETURN TRUE;
END;
$northstar_user_apply_login$;

DO $pin_auth_issuance_grants$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'authentication issuance grants require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_auth_grant_issue(text,uuid,int8,bytea)',
        'northstar_auth_grant_consume(uuid,text,uuid,int8,bytea)',
        'northstar_api_session_create(uuid,uuid,int8,bytea,int4,uuid,uuid)',
        'northstar_fast_issue(uuid,uuid,uuid,text,bytea,bytea,int8,int4,int4,timestamptz,timestamptz,uuid)',
        'northstar_user_apply_login(uuid,text,int8,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,uuid)'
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
$pin_auth_issuance_grants$;
