-- S52 account lifecycle floors.
--
-- Deletion is irreversible once quiesced: a disabled account with a durable
-- deletion intent can no longer be re-enabled by either administrator
-- transport, so the deletion worker never drains or deletes an account an
-- administrator has handed back to its owner. REST status returns -5 and the
-- XEP-0133 lifecycle returns 'pending_deletion'; both roll back unchanged.
--
-- Self-service deletion keeps one enabled administrator. Quiesce now takes
-- the administrator gate before the account row, the same order as every
-- administrator mutation, and rejects the sole enabled administrator with
-- SQLSTATE 55000 and constraint northstar_last_enabled_administrator. The
-- caller's transaction, including its one-use proof, rolls back.
--
-- Callable identities, owners and grants are unchanged. Intents left behind
-- by accounts that were re-enabled before this migration are retired, so a
-- later disable cannot revive an abandoned deletion.

DO $northstar_account_lifecycle_floors_precondition$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    migration_namespace pg_catalog.oid;
    migration_owner pg_catalog.oid;
    routine_signature pg_catalog.text;
    routine_oid pg_catalog.oid;
BEGIN
    IF migration_schema IS NULL
       OR migration_schema IN ('pg_catalog','information_schema','pg_toast')
       OR migration_schema LIKE 'pg_temp_%'
       OR migration_schema LIKE 'pg_toast_temp_%' THEN
        RAISE EXCEPTION 'unsafe migration schema for account lifecycle capabilities: %',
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
        RAISE EXCEPTION 'account lifecycle schema must exist and be owned by the migration session'
            USING ERRCODE='42501';
    END IF;
    FOR routine_signature IN SELECT unnest(ARRAY[
        'northstar_user_set_status_api(uuid,int8,bytea,uuid,bool,bool)',
        'northstar_admin_user_lifecycle(uuid,text,int8,uuid,text,text)',
        'northstar_user_quiesce_deletion(uuid,int8)'
    ]::pg_catalog.text[]) LOOP
        routine_oid:=pg_catalog.to_regprocedure(
            pg_catalog.format('%I.%s',migration_schema,routine_signature));
        IF routine_oid IS NULL OR NOT EXISTS(
            SELECT 1 FROM pg_catalog.pg_proc routine
             WHERE routine.oid=routine_oid
               AND routine.pronamespace=migration_namespace
               AND routine.proowner=migration_owner
               AND routine.prokind='f'
        ) THEN
            RAISE EXCEPTION 'account lifecycle capability % is absent, outside the installation schema, or has the wrong owner',
                routine_signature USING ERRCODE='42883';
        END IF;
    END LOOP;
END;
$northstar_account_lifecycle_floors_precondition$;

DELETE FROM account_deletion_requests request
 USING users account
 WHERE account.id=request.user_id AND NOT account.is_disabled;

CREATE OR REPLACE FUNCTION northstar_user_set_status_api(
    requested_actor_id UUID,
    expected_actor_generation BIGINT,
    requested_session_hash BYTEA,
    requested_target_id UUID,
    requested_disabled BOOLEAN,
    requested_admin BOOLEAN
) RETURNS BIGINT
LANGUAGE plpgsql SECURITY DEFINER SET search_path FROM CURRENT
AS $$
DECLARE target_admin BOOLEAN; target_disabled BOOLEAN; previous_generation BIGINT;
BEGIN
    IF requested_disabled IS NULL AND requested_admin IS NULL THEN
        RAISE EXCEPTION 'empty account-status command' USING ERRCODE='22023';
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(5645368709120101);
    PERFORM id FROM users WHERE id=ANY(ARRAY[requested_actor_id,requested_target_id])
      ORDER BY id FOR UPDATE;
    PERFORM 1 FROM users actor JOIN api_sessions session ON session.user_id=actor.id
     WHERE actor.id=requested_actor_id
       AND actor.auth_generation=expected_actor_generation
       AND actor.is_admin AND NOT actor.is_disabled
       AND session.token_hash=requested_session_hash
       AND session.expires_at>pg_catalog.clock_timestamp()
     FOR UPDATE OF actor,session;
    IF NOT FOUND THEN RETURN -2; END IF;
    IF requested_actor_id=requested_target_id
       AND (requested_disabled IS TRUE OR requested_admin IS FALSE) THEN
        RETURN -3;
    END IF;
    SELECT is_admin,is_disabled,auth_generation
      INTO target_admin,target_disabled,previous_generation
      FROM users WHERE id=requested_target_id FOR UPDATE;
    IF NOT FOUND THEN RETURN -1; END IF;
    IF target_disabled AND requested_disabled IS FALSE
       AND EXISTS(SELECT 1 FROM account_deletion_requests
                   WHERE user_id=requested_target_id) THEN
        RETURN -5;
    END IF;
    IF target_admin AND NOT target_disabled
       AND (
         NOT COALESCE(requested_admin,target_admin)
         OR COALESCE(requested_disabled,target_disabled)
       ) THEN
        IF (SELECT pg_catalog.count(*) FROM users
             WHERE is_admin AND NOT is_disabled)<=1 THEN
            RETURN -4;
        END IF;
    END IF;
    UPDATE users SET
        is_disabled=COALESCE(requested_disabled,is_disabled),
        is_admin=COALESCE(requested_admin,is_admin),
        auth_generation=auth_generation+CASE
          WHEN is_disabled IS DISTINCT FROM COALESCE(requested_disabled,is_disabled)
            OR is_admin IS DISTINCT FROM COALESCE(requested_admin,is_admin)
          THEN 1 ELSE 0 END
      WHERE id=requested_target_id;
    IF target_disabled IS DISTINCT FROM COALESCE(requested_disabled,target_disabled)
       OR target_admin IS DISTINCT FROM COALESCE(requested_admin,target_admin) THEN
        UPDATE fast_tokens SET revoked_at=pg_catalog.clock_timestamp()
         WHERE user_id=requested_target_id AND revoked_at IS NULL;
        DELETE FROM api_sessions WHERE user_id=requested_target_id;
        UPDATE sm_resume_sessions
           SET resumable=FALSE,live_lease_until=pg_catalog.clock_timestamp(),
               expires_at=pg_catalog.clock_timestamp(),updated_at=pg_catalog.clock_timestamp()
         WHERE user_id=requested_target_id;
    END IF;
    INSERT INTO audit_log(actor_id,action,target,details)
    VALUES(requested_actor_id,'admin.user.update',requested_target_id::TEXT,
           pg_catalog.jsonb_build_object(
             'disabled',requested_disabled,'admin',requested_admin,'source','rest'
           ));
    RETURN previous_generation;
END;
$$;

CREATE OR REPLACE FUNCTION northstar_admin_user_lifecycle(
    requested_actor_id UUID, requested_actor_username TEXT,
    expected_actor_generation BIGINT, requested_target_id UUID,
    expected_target_username TEXT, requested_action TEXT
) RETURNS TEXT
LANGUAGE plpgsql SECURITY DEFINER SET search_path FROM CURRENT
AS $$
DECLARE target_admin BOOLEAN; target_disabled BOOLEAN; desired_disabled BOOLEAN;
BEGIN
    IF requested_action NOT IN ('disable','reenable','end_sessions') THEN
        RAISE EXCEPTION 'invalid administrative lifecycle action' USING ERRCODE='22023';
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(5645368709120101);
    PERFORM id FROM users
     WHERE id=ANY(ARRAY[requested_actor_id,requested_target_id]) ORDER BY id FOR UPDATE;
    PERFORM 1 FROM users WHERE id=requested_actor_id
      AND username=requested_actor_username
      AND auth_generation=expected_actor_generation
      AND is_admin AND NOT is_disabled;
    IF NOT FOUND THEN RETURN 'unauthorized'; END IF;
    SELECT is_admin,is_disabled INTO target_admin,target_disabled FROM users
      WHERE id=requested_target_id AND username=expected_target_username;
    IF NOT FOUND THEN RETURN 'target_changed'; END IF;
    IF requested_action='disable' AND requested_actor_id=requested_target_id THEN
        RETURN 'self_mutation';
    END IF;
    IF requested_action='disable' AND target_admin AND NOT target_disabled
       AND (SELECT pg_catalog.count(*) FROM users
             WHERE is_admin AND NOT is_disabled)<=1 THEN
        RETURN 'last_administrator';
    END IF;
    IF requested_action='reenable' AND target_disabled
       AND EXISTS(SELECT 1 FROM account_deletion_requests
                   WHERE user_id=requested_target_id) THEN
        RETURN 'pending_deletion';
    END IF;
    IF requested_action IN ('disable','reenable') THEN
        desired_disabled := requested_action='disable';
        UPDATE users SET is_disabled=desired_disabled,
          auth_generation=auth_generation+1
          WHERE id=requested_target_id
            AND is_disabled IS DISTINCT FROM desired_disabled;
    ELSE
        UPDATE users SET auth_generation=auth_generation+1
          WHERE id=requested_target_id;
    END IF;
    IF FOUND THEN
      UPDATE fast_tokens SET revoked_at=pg_catalog.clock_timestamp()
        WHERE user_id=requested_target_id AND revoked_at IS NULL;
      DELETE FROM api_sessions WHERE user_id=requested_target_id;
      UPDATE sm_resume_sessions SET
          resumable=FALSE,live_lease_until=pg_catalog.clock_timestamp(),
          expires_at=pg_catalog.clock_timestamp(),updated_at=pg_catalog.clock_timestamp()
        WHERE user_id=requested_target_id;
    END IF;
    INSERT INTO audit_log(actor_id,action,target,details)
    VALUES(requested_actor_id,
      CASE WHEN requested_action='end_sessions' THEN 'admin.user.sessions.end'
           ELSE 'admin.user.update' END,
      requested_target_id::TEXT,
      pg_catalog.jsonb_build_object(
        'username',expected_target_username,'source','xep-0133',
        'disabled',CASE WHEN requested_action='disable' THEN TRUE
                        WHEN requested_action='reenable' THEN FALSE ELSE NULL END
      ));
    RETURN 'applied';
END;
$$;

CREATE OR REPLACE FUNCTION northstar_user_quiesce_deletion(
    requested_id UUID, expected_auth_generation BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql SECURITY DEFINER SET search_path FROM CURRENT
AS $$
DECLARE disabled BOOLEAN; administrator BOOLEAN; current_generation BIGINT;
BEGIN
    -- Administrator mutations take this gate before any account row; the
    -- floor below is only race-free while it is held.
    PERFORM pg_catalog.pg_advisory_xact_lock(5645368709120101);
    SELECT is_disabled,is_admin,auth_generation
      INTO disabled,administrator,current_generation
      FROM users WHERE id=requested_id FOR UPDATE;
    IF NOT FOUND THEN RETURN FALSE; END IF;
    IF disabled THEN
        RETURN EXISTS(SELECT 1 FROM account_deletion_requests WHERE user_id=requested_id);
    END IF;
    IF current_generation<>expected_auth_generation THEN RETURN FALSE; END IF;
    IF administrator AND (SELECT pg_catalog.count(*) FROM users
                           WHERE is_admin AND NOT is_disabled)<=1 THEN
        RAISE EXCEPTION 'the last enabled administrator cannot delete its own account'
            USING ERRCODE='55000',CONSTRAINT='northstar_last_enabled_administrator';
    END IF;
    UPDATE users SET is_disabled=TRUE,auth_generation=auth_generation+1
      WHERE id=requested_id;
    DELETE FROM api_sessions WHERE user_id=requested_id;
    UPDATE fast_tokens SET revoked_at=COALESCE(revoked_at,pg_catalog.clock_timestamp())
      WHERE user_id=requested_id;
    UPDATE sm_resume_sessions SET
      resumable=FALSE,live_lease_until=pg_catalog.clock_timestamp(),
      expires_at=pg_catalog.clock_timestamp(),updated_at=pg_catalog.clock_timestamp()
      WHERE user_id=requested_id;
    INSERT INTO account_deletion_requests(user_id) VALUES(requested_id)
      ON CONFLICT(user_id) DO NOTHING;
    INSERT INTO audit_log(actor_id,action,target,details)
    VALUES(requested_id,'user.account.quiesce',requested_id::TEXT,'{}'::JSONB);
    RETURN TRUE;
END;
$$;

DO $northstar_account_lifecycle_floors_security$
DECLARE
    migration_schema TEXT:=pg_catalog.current_schema();
    routine_signature TEXT;
    routine_oid OID;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'account lifecycle migration requires a current schema'
          USING ERRCODE='3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
      'northstar_user_set_status_api(uuid,int8,bytea,uuid,bool,bool)',
      'northstar_admin_user_lifecycle(uuid,text,int8,uuid,text,text)',
      'northstar_user_quiesce_deletion(uuid,int8)'
    ] LOOP
      routine_oid:=pg_catalog.to_regprocedure(
        pg_catalog.format('%I.%s',migration_schema,routine_signature));
      IF routine_oid IS NULL THEN
        RAISE EXCEPTION 'account lifecycle capability % is absent',routine_signature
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
        RAISE EXCEPTION 'account lifecycle capability % has unsafe owner/security/search_path',
          routine_signature USING ERRCODE='55000';
      END IF;
      IF EXISTS(
        SELECT 1 FROM pg_catalog.pg_proc routine
        CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(
          routine.proacl,pg_catalog.acldefault('f',routine.proowner))) privilege
         WHERE routine.oid=routine_oid AND privilege.grantee=0
           AND privilege.privilege_type='EXECUTE'
      ) THEN
        RAISE EXCEPTION 'PUBLIC can execute account lifecycle capability %',routine_signature
          USING ERRCODE='42501';
      END IF;
    END LOOP;
END;
$northstar_account_lifecycle_floors_security$;
