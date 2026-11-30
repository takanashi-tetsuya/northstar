-- S52 public registration admission ledger and invitation deadline.
--
-- C9-11: the hourly registration limit counted accounts in users created in
-- the last hour. Deleting such an account gave its admission back, and
-- accounts created by an administrator used the public quota. Public
-- registrations now record their admission in public_registration_admissions
-- and the limit counts that table. Deleting the account leaves the row in
-- place; bootstrap and administrator-created accounts write none. The
-- capability deletes rows older than the window under the registration-hour
-- lock, so the table holds at most about one window of admissions. The rows
-- have no foreign key: an admission outlives its account by design.
--
-- C9-10: the invitation's expiry was tested against now(), the start of the
-- registering transaction, so an invitation could be redeemed after its
-- deadline when the transaction waited for the invitation row. The deadline
-- is now judged against one clock_timestamp() sampled once the row is locked,
-- and the same instant is the admission time.
--
-- The callable identity, owner and grants of northstar_user_register are
-- unchanged. Runtime may read the ledger for the HTTP pre-check; only the
-- capability writes it. The window is seeded from the registration audit
-- trail so this migration does not reopen it.

DO $northstar_public_registration_admissions_precondition$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    migration_namespace pg_catalog.oid;
    migration_owner pg_catalog.oid;
    routine_oid pg_catalog.oid;
BEGIN
    IF migration_schema IS NULL
       OR migration_schema IN ('pg_catalog','information_schema','pg_toast')
       OR migration_schema LIKE 'pg_temp_%'
       OR migration_schema LIKE 'pg_toast_temp_%' THEN
        RAISE EXCEPTION 'unsafe migration schema for the registration capability: %',
            migration_schema USING ERRCODE='3F000';
    END IF;
    SELECT namespace.oid,namespace.nspowner
      INTO migration_namespace,migration_owner
      FROM pg_catalog.pg_namespace namespace
     WHERE namespace.nspname=migration_schema;
    IF migration_namespace IS NULL
       OR migration_owner<>(
            SELECT role.oid FROM pg_catalog.pg_roles role
             WHERE role.rolname=CURRENT_USER
          ) THEN
        RAISE EXCEPTION 'registration schema must exist and be owned by the migration session'
            USING ERRCODE='42501';
    END IF;
    routine_oid:=pg_catalog.to_regprocedure(pg_catalog.format('%I.%s',migration_schema,
        'northstar_user_register(uuid,text,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,bytea,bool,int4,uuid)'));
    IF routine_oid IS NULL OR NOT EXISTS(
        SELECT 1 FROM pg_catalog.pg_proc routine
         WHERE routine.oid=routine_oid
           AND routine.pronamespace=migration_namespace
           AND routine.proowner=migration_owner
           AND routine.prokind='f'
    ) THEN
        RAISE EXCEPTION 'registration capability is absent, outside the installation schema, or has the wrong owner'
            USING ERRCODE='42883';
    END IF;
END;
$northstar_public_registration_admissions_precondition$;

CREATE TABLE public_registration_admissions (
    account_id UUID PRIMARY KEY,
    admitted_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX public_registration_admissions_admitted_at_idx
    ON public_registration_admissions (admitted_at);
REVOKE ALL ON TABLE public_registration_admissions FROM PUBLIC;

INSERT INTO public_registration_admissions(account_id,admitted_at)
SELECT COALESCE(entry.actor_id,pg_catalog.gen_random_uuid()),entry.created_at
  FROM audit_log entry
 WHERE entry.action='user.register'
   AND entry.created_at>pg_catalog.now()-INTERVAL '1 hour'
ON CONFLICT (account_id) DO NOTHING;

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
    requested_invitation_hash BYTEA,
    invitation_required BOOLEAN,
    registration_rate_per_hour INTEGER,
    requested_request_id UUID
) RETURNS TEXT
LANGUAGE plpgsql SECURITY DEFINER SET search_path FROM CURRENT
AS $$
DECLARE
    invitation_consumed BOOLEAN := FALSE;
    registration_is_closed BOOLEAN;
    admission_time TIMESTAMPTZ;
    invitation_revoked_at TIMESTAMPTZ;
    invitation_expires_at TIMESTAMPTZ;
    invitation_use_count INTEGER;
    invitation_max_uses INTEGER;
BEGIN
    IF requested_id IS NULL
       OR requested_username IS NULL
       OR octet_length(requested_username) NOT BETWEEN 1 AND 64
       OR registration_rate_per_hour NOT BETWEEN 1 AND 1000000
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
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('northstar:registration-hour',0)
    );
    -- The lock serializes admissions, so the window is judged when it is
    -- granted and every earlier admission has committed or rolled back.
    admission_time := pg_catalog.clock_timestamp();
    DELETE FROM public_registration_admissions admission
     WHERE admission.admitted_at<=admission_time-INTERVAL '1 hour';
    IF (SELECT pg_catalog.count(*) FROM public_registration_admissions)
       >= registration_rate_per_hour THEN
        RETURN 'rate_limited';
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(requested_username,0)
    );
    IF EXISTS(SELECT 1 FROM users WHERE username=requested_username) THEN
        RETURN 'username_taken';
    END IF;
    IF requested_invitation_hash IS NOT NULL THEN
        IF octet_length(requested_invitation_hash)<>32 THEN
            RETURN 'invitation_rejected';
        END IF;
        SELECT token.revoked_at,token.expires_at,token.use_count,token.max_uses
          INTO invitation_revoked_at,invitation_expires_at,
               invitation_use_count,invitation_max_uses
          FROM invitation_tokens token
         WHERE token.token_hash=requested_invitation_hash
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
    ELSIF invitation_required THEN
        RETURN 'invitation_rejected';
    END IF;
    IF northstar_capacity_acquire('account',requested_id) IS NULL THEN
        RETURN 'capacity_exhausted';
    END IF;
    IF requested_invitation_hash IS NOT NULL THEN
        UPDATE invitation_tokens
           SET use_count=use_count+1
         WHERE token_hash=requested_invitation_hash;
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
$$;

DO $northstar_public_registration_admissions_security$
DECLARE
    migration_schema TEXT:=pg_catalog.current_schema();
    routine_signature TEXT;
    routine_oid OID;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'registration migration requires a current schema'
          USING ERRCODE='3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
      'northstar_user_register(uuid,text,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,bytea,bool,int4,uuid)'
    ] LOOP
      routine_oid:=pg_catalog.to_regprocedure(
        pg_catalog.format('%I.%s',migration_schema,routine_signature));
      IF routine_oid IS NULL THEN
        RAISE EXCEPTION 'registration capability % is absent',routine_signature
          USING ERRCODE='42883';
      END IF;
      EXECUTE pg_catalog.format(
        'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp',
        migration_schema,routine_signature,migration_schema);
      EXECUTE pg_catalog.format(
        'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC',
        migration_schema,routine_signature);
      IF NOT EXISTS(
        SELECT 1 FROM pg_catalog.pg_proc routine
         WHERE routine.oid=routine_oid AND routine.prosecdef
           AND routine.prokind='f'
           AND routine.proowner=(SELECT namespace.nspowner
             FROM pg_catalog.pg_namespace namespace
            WHERE namespace.nspname=migration_schema)
           AND routine.proconfig=ARRAY[
             pg_catalog.format('search_path=pg_catalog, %I, pg_temp',migration_schema)
           ]::TEXT[]
      ) THEN
        RAISE EXCEPTION 'registration capability % has unsafe owner/security/search_path',
          routine_signature USING ERRCODE='55000';
      END IF;
      IF EXISTS(
        SELECT 1 FROM pg_catalog.pg_proc routine
        CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(
          routine.proacl,pg_catalog.acldefault('f',routine.proowner))) privilege
         WHERE routine.oid=routine_oid AND privilege.grantee=0
           AND privilege.privilege_type='EXECUTE'
      ) THEN
        RAISE EXCEPTION 'PUBLIC can execute registration capability %',routine_signature
          USING ERRCODE='42501';
      END IF;
    END LOOP;
END;
$northstar_public_registration_admissions_security$;
