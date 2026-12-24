-- Close three gaps in the passkey and registration capabilities.
--
-- 1. northstar_passkey_accept (0145) stored whatever credential the caller
--    passed, so runtime SQL could replace the public key of an account's
--    passkey and then sign in with its own key. It now writes only what a
--    WebAuthn assertion may change, the signature counter and the two backup
--    flags, into the stored credential, and refuses a credential that differs
--    from the stored one in anything else.
--
-- 2. northstar_passkey_challenge (0145, 0238) refused an account with four
--    live challenges, and anybody can start a sign-in for any name, so a
--    stranger could keep the owner from signing in with a passkey and from
--    adding one. A sign-in start now replaces the oldest sign-in challenges
--    instead of being refused, and takes no lock that another start could
--    hold. Challenges for adding a passkey are counted on their own, under a
--    lock of their account; only a live bearer of the account reaches it.
--
--    The newest 128 sign-in challenges of an account stay. The login limits
--    leave one address a handful of starts a minute for one account before
--    each further one costs a growing proof of work, so replacing the
--    owner's challenge within the seconds that the ceremony takes needs
--    dozens of addresses at once, and again for each attempt of the owner.
--    The newest 4,096 sign-in challenges of the deployment stay, as before.
--
-- 3. northstar_user_register (0242) looked at the username before the
--    invitation, so a server that requires an invitation told strangers which
--    accounts exist. The invitation is now judged first.
--
-- The callable identities, results, owners and grants are unchanged; the
-- hardening loop re-pins them because CREATE OR REPLACE resets their settings.

CREATE OR REPLACE FUNCTION northstar_passkey_accept(
    p_user UUID,p_generation BIGINT,p_id UUID,p_revision UUID,p_credential JSONB,p_count BIGINT
) RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER AS $northstar_passkey_accept$
DECLARE
    stored JSONB;
BEGIN
    PERFORM 1 FROM users WHERE id=p_user AND auth_generation=p_generation
        AND NOT is_disabled FOR SHARE;
    IF NOT FOUND THEN RETURN FALSE; END IF;
    SELECT passkey.credential INTO stored FROM webauthn_credentials passkey
        WHERE passkey.id=p_id AND passkey.user_id=p_user AND passkey.revision=p_revision
          AND ((passkey.sign_count=0 AND p_count=0) OR p_count>passkey.sign_count)
        FOR UPDATE;
    IF NOT FOUND THEN RETURN FALSE; END IF;
    -- The credential id, public key, algorithm and policy are what the owner
    -- registered. The counter never goes back, and a passkey that may be
    -- backed up stays one, as in webauthn-rs.
    IF p_credential IS NULL
       OR pg_catalog.jsonb_typeof(p_credential->'cred') IS DISTINCT FROM 'object'
       OR (p_credential #- '{cred,counter}' #- '{cred,backup_state}' #- '{cred,backup_eligible}')
          IS DISTINCT FROM
          (stored #- '{cred,counter}' #- '{cred,backup_state}' #- '{cred,backup_eligible}')
       OR (p_credential #> '{cred,counter}') IS DISTINCT FROM pg_catalog.to_jsonb(p_count)
       OR (p_credential #> '{cred,counter}') < (stored #> '{cred,counter}')
       OR pg_catalog.jsonb_typeof(p_credential #> '{cred,backup_state}') IS DISTINCT FROM 'boolean'
       OR pg_catalog.jsonb_typeof(p_credential #> '{cred,backup_eligible}') IS DISTINCT FROM 'boolean'
       OR (p_credential #> '{cred,backup_eligible}') < (stored #> '{cred,backup_eligible}') THEN
        RETURN FALSE;
    END IF;
    UPDATE webauthn_credentials SET
        credential=pg_catalog.jsonb_set(stored,'{cred}',(stored->'cred')
            || pg_catalog.jsonb_build_object(
                 'counter',p_count,
                 'backup_state',p_credential #> '{cred,backup_state}',
                 'backup_eligible',p_credential #> '{cred,backup_eligible}')),
        sign_count=p_count,
        revision=pg_catalog.gen_random_uuid(),last_used_at=pg_catalog.clock_timestamp()
        WHERE id=p_id;
    RETURN FOUND;
END;
$northstar_passkey_accept$;

CREATE OR REPLACE FUNCTION northstar_passkey_challenge(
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
        -- Behind the bearer: no stranger can hold this lock.
        PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
            'northstar:passkey-registration:'||p_user::TEXT,0));
    END IF;
    -- Every deletion skips rows that another transaction holds, so a start
    -- never waits for another start or for a ceremony that ends.
    DELETE FROM webauthn_challenges WHERE id IN (
        SELECT expired.id FROM webauthn_challenges expired
         WHERE expired.expires_at<=clock_timestamp()
         FOR UPDATE SKIP LOCKED);
    IF p_kind='register' THEN
        IF (SELECT count(*) FROM webauthn_challenges WHERE kind='register')>=4096
           OR (SELECT count(*) FROM webauthn_challenges
                WHERE user_id=p_user AND kind='register')>=4 THEN
            RETURN NULL;
        END IF;
    ELSE
        -- One place is for the new challenge. Starts that run at the same
        -- time do not see each other and can exceed a limit by their number;
        -- the next start removes the excess.
        DELETE FROM webauthn_challenges WHERE id IN (
            SELECT replaced.id FROM webauthn_challenges replaced
             WHERE replaced.id IN (
                 (SELECT own.id FROM webauthn_challenges own
                   WHERE own.user_id=p_user AND own.kind='login'
                   ORDER BY own.expires_at DESC,own.id OFFSET 127)
                 UNION ALL
                 (SELECT any_account.id FROM webauthn_challenges any_account
                   WHERE any_account.kind='login'
                   ORDER BY any_account.expires_at DESC,any_account.id OFFSET 4095))
             FOR UPDATE SKIP LOCKED);
    END IF;
    INSERT INTO webauthn_challenges(user_id,auth_generation,kind,session_hash,state)
        VALUES(p_user,p_generation,p_kind,session_digest,p_state) RETURNING id INTO challenge_id;
    RETURN challenge_id;
END;
$northstar_passkey_challenge$;

CREATE OR REPLACE FUNCTION northstar_user_register(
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
    -- Only after the invitation: without a valid one the answer must not tell
    -- whether the account exists. The invitation is counted further down, so
    -- a taken name does not use it up.
    IF EXISTS(SELECT 1 FROM users WHERE username=requested_username) THEN
        RETURN 'username_taken';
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

DO $pin_account_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'passkey and registration capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_passkey_accept(uuid,int8,uuid,uuid,jsonb,int8)',
        'northstar_passkey_challenge(uuid,int8,text,text,jsonb)',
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
$pin_account_capabilities$;
