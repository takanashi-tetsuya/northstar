-- Take the registration decision away from the runtime login (ARCH-DB-ROLE,
-- registration slice).
--
-- northstar_user_register (0108, 0125, 0169) already reads
-- admin_runtime_settings.registration_closed itself, but it took three
-- decisions from its caller: whether an invitation is required, the hourly
-- public registration limit, and the invitation as its SHA-256 digest, which
-- runtime can read from invitation_tokens. Arbitrary runtime SQL could
-- therefore register accounts on an invitation-only server, lift the hourly
-- limit, and redeem an invitation without knowing it. The verifiers needed no
-- proof either.
--
-- This migration:
--   * adds registration_policy, one row with the invitation requirement and
--     the hourly limit. It is seeded fail-closed (invitation required, 20 an
--     hour) and only the auth workload's northstar_registration_policy_apply
--     changes it; every node applies its configuration through the auth pool
--     at startup and an audit row records each change. Runtime keeps SELECT
--     for its early checks;
--   * adds the 'registration' purpose to auth_issuance_grants and the auth
--     workload's northstar_auth_registration_grant_issue, which grants one
--     registration of a new account id and username with the SHA-256 of its
--     exact username, password hash and SCRAM verifiers. Issuance refuses an
--     id or username already taken and a closed registration with plain reads
--     (no row lock, as in 0239) and keeps at most 256 live registration
--     grants under one advisory lock;
--   * drops the 15-argument northstar_user_register and recreates it without
--     the two policy arguments, with the invitation token itself (hashed here
--     as auth::token_hash does) in place of its digest and a trailing grant.
--     It reads the policy row FOR SHARE after registration_closed, and
--     consumes the grant (private northstar_auth_grant_consume, user id = the
--     new account, generation 0) once the closed, limit, username and
--     invitation checks have passed and before it takes account capacity; a
--     mismatch returns 'grant_rejected'. The rest of the body is 0169's.
--
-- The bootstrap administrator (northstar_user_create_bootstrap_admin) is
-- unchanged: it succeeds only while users is empty.

ALTER TABLE auth_issuance_grants DROP CONSTRAINT auth_issuance_grants_purpose_check;
ALTER TABLE auth_issuance_grants ADD CONSTRAINT auth_issuance_grants_purpose_check
    CHECK (purpose IN ('api_session', 'fast_token', 'scram_upgrade', 'registration'));

CREATE TABLE registration_policy (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    invitation_required BOOLEAN NOT NULL,
    rate_per_hour INTEGER NOT NULL CHECK (rate_per_hour BETWEEN 1 AND 1000000),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON TABLE registration_policy FROM PUBLIC;
INSERT INTO registration_policy (singleton, invitation_required, rate_per_hour)
VALUES (TRUE, TRUE, 20);

-- auth workload: set the deployment's registration policy. Returns TRUE when
-- the row changed, FALSE when it already held these values, NULL on bad input.
CREATE FUNCTION northstar_registration_policy_apply(
    requested_invitation_required BOOLEAN,
    requested_rate_per_hour INTEGER
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_registration_policy_apply$
DECLARE
    previous_invitation_required BOOLEAN;
    previous_rate_per_hour INTEGER;
BEGIN
    IF requested_invitation_required IS NULL OR requested_rate_per_hour IS NULL
       OR requested_rate_per_hour NOT BETWEEN 1 AND 1000000 THEN
        RETURN NULL;
    END IF;
    SELECT policy.invitation_required, policy.rate_per_hour
      INTO STRICT previous_invitation_required, previous_rate_per_hour
      FROM registration_policy policy
     WHERE policy.singleton
       FOR UPDATE;
    IF previous_invitation_required = requested_invitation_required
       AND previous_rate_per_hour = requested_rate_per_hour THEN
        RETURN FALSE;
    END IF;
    UPDATE registration_policy policy
       SET invitation_required = requested_invitation_required,
           rate_per_hour = requested_rate_per_hour,
           revision = policy.revision + 1,
           updated_at = pg_catalog.clock_timestamp()
     WHERE policy.singleton;
    INSERT INTO audit_log (actor_id, action, target, details)
    VALUES (NULL, 'registration.policy.apply', NULL,
            pg_catalog.jsonb_build_object(
                'invitation_required', requested_invitation_required,
                'rate_per_hour', requested_rate_per_hour,
                'previous_invitation_required', previous_invitation_required,
                'previous_rate_per_hour', previous_rate_per_hour));
    RETURN TRUE;
END;
$northstar_registration_policy_apply$;

-- Private: the digest a registration grant binds. Each variable field
-- carries its length; the SCRAM part is 0239's verifier digest, so
-- northstar_auth_postgres::issuance::registration_digest computes the same
-- bytes.
CREATE FUNCTION northstar_registration_material_digest(
    requested_username TEXT,
    requested_password_hash TEXT,
    requested_sha256_salt BYTEA,
    requested_iterations INTEGER,
    requested_sha256_stored_key BYTEA,
    requested_sha256_server_key BYTEA,
    requested_sha1_salt BYTEA,
    requested_sha1_iterations INTEGER,
    requested_sha1_stored_key BYTEA,
    requested_sha1_server_key BYTEA
) RETURNS BYTEA
LANGUAGE sql IMMUTABLE SECURITY DEFINER
AS $northstar_registration_material_digest$
    SELECT pg_catalog.sha256(
        pg_catalog.convert_to('northstar/registration/v1', 'UTF8')
        || pg_catalog.int4send(pg_catalog.octet_length(requested_username))
        || pg_catalog.convert_to(requested_username, 'UTF8')
        || pg_catalog.int4send(pg_catalog.octet_length(requested_password_hash))
        || pg_catalog.convert_to(requested_password_hash, 'UTF8')
        || pg_catalog.sha256(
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
                  END))
$northstar_registration_material_digest$;

-- auth workload: grant one registration of this new account id and
-- username. NULL refuses (bad input, id or username taken, registration
-- closed, or 256 live registration grants).
CREATE FUNCTION northstar_auth_registration_grant_issue(
    requested_account UUID,
    requested_username TEXT,
    requested_digest BYTEA
) RETURNS UUID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_auth_registration_grant_issue$
DECLARE
    issued UUID;
BEGIN
    IF requested_account IS NULL
       OR requested_account = '00000000-0000-0000-0000-000000000000'::UUID
       OR requested_username IS NULL
       OR pg_catalog.octet_length(requested_username) NOT BETWEEN 1 AND 64
       OR requested_digest IS NULL
       OR pg_catalog.octet_length(requested_digest) <> 32 THEN
        RETURN NULL;
    END IF;
    -- Plain reads, as in 0239: the runtime transaction may hold locks this
    -- connection must never wait for. northstar_user_register decides again
    -- under its own locks; these only refuse early.
    IF EXISTS (SELECT 1 FROM users account
                WHERE account.id = requested_account
                   OR account.username = requested_username)
       OR COALESCE((SELECT setting.enabled FROM admin_runtime_settings setting
                     WHERE setting.key = 'registration_closed'), TRUE) THEN
        RETURN NULL;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        'northstar.auth-grant:registration', 0));
    DELETE FROM auth_issuance_grants AS grant_row
     WHERE grant_row.id IN (
         SELECT stale.id FROM auth_issuance_grants AS stale
          WHERE stale.expires_at <= pg_catalog.clock_timestamp()
          ORDER BY stale.expires_at, stale.id
          LIMIT 128
          FOR UPDATE SKIP LOCKED
     );
    IF (SELECT pg_catalog.count(*) FROM auth_issuance_grants AS live
         WHERE live.purpose = 'registration'
           AND live.expires_at > pg_catalog.clock_timestamp()) >= 256 THEN
        RETURN NULL;
    END IF;
    INSERT INTO auth_issuance_grants AS grant_row
        (id, purpose, user_id, auth_generation, material_digest, created_at, expires_at)
    VALUES (pg_catalog.gen_random_uuid(), 'registration', requested_account, 0,
            requested_digest, pg_catalog.clock_timestamp(),
            pg_catalog.clock_timestamp() + INTERVAL '60 seconds')
    RETURNING grant_row.id INTO issued;
    RETURN issued;
END;
$northstar_auth_registration_grant_issue$;

DROP FUNCTION northstar_user_register(UUID, TEXT, TEXT, BYTEA, INTEGER, BYTEA, BYTEA, BYTEA, INTEGER, BYTEA, BYTEA, BYTEA, BOOLEAN, INTEGER, UUID);

CREATE FUNCTION northstar_user_register(
    requested_id UUID,
    requested_username TEXT,
    requested_password_hash TEXT,
    requested_sha256_salt BYTEA,
    requested_iterations INTEGER,
    requested_sha256_stored_key BYTEA,
    requested_sha256_server_key BYTEA,
    requested_sha1_salt BYTEA,
    requested_sha1_iterations INTEGER,
    requested_sha1_stored_key BYTEA,
    requested_sha1_server_key BYTEA,
    requested_invitation_token TEXT,
    requested_request_id UUID,
    issuance_grant UUID
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_user_register$
DECLARE
    invitation_consumed BOOLEAN := FALSE;
    registration_is_closed BOOLEAN;
    policy_invitation_required BOOLEAN;
    policy_rate_per_hour INTEGER;
    invitation_hash BYTEA;
    admission_time TIMESTAMPTZ;
    invitation_revoked_at TIMESTAMPTZ;
    invitation_expires_at TIMESTAMPTZ;
    invitation_use_count INTEGER;
    invitation_max_uses INTEGER;
BEGIN
    IF requested_id IS NULL
       OR requested_username IS NULL
       OR octet_length(requested_username) NOT BETWEEN 1 AND 64
       OR (requested_invitation_token IS NOT NULL
           AND pg_catalog.octet_length(requested_invitation_token) NOT BETWEEN 1 AND 512)
       OR NOT northstar_user_credentials_valid(
             requested_password_hash,requested_sha256_salt,requested_iterations,
             requested_sha256_stored_key,requested_sha256_server_key,
             requested_sha1_salt,requested_sha1_iterations,
             requested_sha1_stored_key,requested_sha1_server_key
          ) THEN
        RAISE EXCEPTION 'invalid registration command' USING ERRCODE='22023';
    END IF;
    SELECT setting.enabled INTO STRICT registration_is_closed
      FROM admin_runtime_settings setting
     WHERE setting.key='registration_closed'
     FOR SHARE;
    IF registration_is_closed THEN
        RETURN 'closed';
    END IF;
    -- The deployment's policy, not the caller's.
    SELECT policy.invitation_required, policy.rate_per_hour
      INTO STRICT policy_invitation_required, policy_rate_per_hour
      FROM registration_policy policy
     WHERE policy.singleton
     FOR SHARE;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('northstar:registration-hour',0)
    );
    -- The lock serializes admissions, so the window is judged when it is
    -- granted and every earlier admission has committed or rolled back.
    admission_time := pg_catalog.clock_timestamp();
    DELETE FROM public_registration_admissions admission
     WHERE admission.admitted_at<=admission_time-INTERVAL '1 hour';
    IF (SELECT pg_catalog.count(*) FROM public_registration_admissions)
       >= policy_rate_per_hour THEN
        RETURN 'rate_limited';
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(requested_username,0)
    );
    IF EXISTS(SELECT 1 FROM users WHERE username=requested_username) THEN
        RETURN 'username_taken';
    END IF;
    IF requested_invitation_token IS NOT NULL THEN
        -- The invitation itself, hashed here: runtime can read every digest.
        invitation_hash := pg_catalog.sha256(
            pg_catalog.convert_to(requested_invitation_token,'UTF8'));
        SELECT token.revoked_at,token.expires_at,token.use_count,token.max_uses
          INTO invitation_revoked_at,invitation_expires_at,
               invitation_use_count,invitation_max_uses
          FROM invitation_tokens token
         WHERE token.token_hash=invitation_hash
         FOR UPDATE;
        IF NOT FOUND THEN
            RETURN 'invitation_rejected';
        END IF;
        -- The deadline is judged once the row is held, not when the
        -- transaction began.
        admission_time := pg_catalog.clock_timestamp();
        IF invitation_revoked_at IS NOT NULL
           OR (invitation_expires_at IS NOT NULL
               AND invitation_expires_at<=admission_time)
           OR invitation_use_count>=invitation_max_uses THEN
            RETURN 'invitation_rejected';
        END IF;
    ELSIF policy_invitation_required THEN
        RETURN 'invitation_rejected';
    END IF;
    -- Only the authentication login grants a registration, and only for
    -- exactly this account id, username, password hash and verifiers.
    IF NOT northstar_auth_grant_consume(
           issuance_grant, 'registration', requested_id, 0,
           northstar_registration_material_digest(
               requested_username,requested_password_hash,
               requested_sha256_salt,requested_iterations,
               requested_sha256_stored_key,requested_sha256_server_key,
               requested_sha1_salt,requested_sha1_iterations,
               requested_sha1_stored_key,requested_sha1_server_key)) THEN
        RETURN 'grant_rejected';
    END IF;
    IF northstar_capacity_acquire('account',requested_id) IS NULL THEN
        RETURN 'capacity_exhausted';
    END IF;
    IF invitation_hash IS NOT NULL THEN
        UPDATE invitation_tokens
           SET use_count=use_count+1
         WHERE token_hash=invitation_hash;
        invitation_consumed := TRUE;
    END IF;
    INSERT INTO users(
        id,username,password_hash,is_admin,
        scram_sha256_salt,scram_sha256_iterations,
        scram_sha256_stored_key,scram_sha256_server_key,
        scram_sha1_salt,scram_sha1_iterations,
        scram_sha1_stored_key,scram_sha1_server_key
    ) VALUES (
        requested_id,requested_username,requested_password_hash,FALSE,
        requested_sha256_salt,requested_iterations,
        requested_sha256_stored_key,requested_sha256_server_key,
        requested_sha1_salt,requested_sha1_iterations,
        requested_sha1_stored_key,requested_sha1_server_key
    );
    INSERT INTO public_registration_admissions(account_id,admitted_at)
    VALUES(requested_id,admission_time);
    INSERT INTO audit_log(actor_id,action,target,details,request_id)
    VALUES(
        requested_id,'user.register',requested_username,
        pg_catalog.jsonb_build_object('invitation_consumed',invitation_consumed),
        requested_request_id
    );
    RETURN 'created';
END;
$northstar_user_register$;

DO $pin_registration_authority$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'registration authority requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_registration_policy_apply(bool,int4)',
        'northstar_registration_material_digest(text,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea)',
        'northstar_auth_registration_grant_issue(uuid,text,bytea)',
        'northstar_user_register(uuid,text,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,text,uuid,uuid)'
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
$pin_registration_authority$;
