-- Let an administrator reset a forgotten password through the REST API.
--
-- Until now only the XEP-0133 command could do it, and only from a client
-- that offers administrator commands. The capability is the REST form of
-- northstar_admin_reset_user_password (migration 0108). Like the other REST
-- administrator capabilities (migration 0237) it takes the administrator's
-- own bearer, locks the actor and the target in id order behind the
-- account-authority gate, and returns the credential generation before the
-- change, whose sessions the caller disconnects.
--
-- It refuses the account that authorizes the request: a stolen administrator
-- session must not replace the password it does not know. Passkeys and
-- unconsumed OMEMO transfers stay, as after every password change;
-- northstar_user_revoke_compromised_credentials_api removes them.

CREATE FUNCTION northstar_user_reset_password_api(
    requested_actor_id UUID,
    expected_actor_generation BIGINT,
    presented_bearer TEXT,
    requested_target_id UUID,
    requested_password_hash TEXT,
    requested_sha256_salt BYTEA,
    requested_iterations INTEGER,
    requested_sha256_stored_key BYTEA,
    requested_sha256_server_key BYTEA,
    requested_sha1_salt BYTEA,
    requested_sha1_iterations INTEGER,
    requested_sha1_stored_key BYTEA,
    requested_sha1_server_key BYTEA,
    audit_request_id UUID
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_user_reset_password_api$
DECLARE
    previous_generation BIGINT;
    target_username TEXT;
BEGIN
    IF NOT northstar_user_credentials_valid(
         requested_password_hash,requested_sha256_salt,requested_iterations,
         requested_sha256_stored_key,requested_sha256_server_key,
         requested_sha1_salt,requested_sha1_iterations,
         requested_sha1_stored_key,requested_sha1_server_key
       ) THEN
        RAISE EXCEPTION 'invalid administrative password reset' USING ERRCODE='22023';
    END IF;
    IF presented_bearer IS NULL OR pg_catalog.octet_length(presented_bearer)<>64
       OR presented_bearer !~ '^[0-9A-Za-z]{64}$' THEN
        RETURN -2;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(5645368709120101);
    PERFORM id FROM users WHERE id=ANY(ARRAY[requested_actor_id,requested_target_id])
      ORDER BY id FOR UPDATE;
    PERFORM 1 FROM users actor JOIN api_sessions session ON session.user_id=actor.id
     WHERE actor.id=requested_actor_id
       AND actor.auth_generation=expected_actor_generation
       AND actor.is_admin AND NOT actor.is_disabled
       AND session.token_hash=pg_catalog.sha256(pg_catalog.convert_to(presented_bearer,'UTF8'))
       AND session.expires_at>pg_catalog.clock_timestamp()
     FOR UPDATE OF actor,session;
    IF NOT FOUND THEN RETURN -2; END IF;
    IF requested_actor_id=requested_target_id THEN RETURN -3; END IF;
    SELECT auth_generation,username INTO previous_generation,target_username
      FROM users WHERE id=requested_target_id;
    IF NOT FOUND THEN RETURN -1; END IF;
    PERFORM 1 FROM account_deletion_requests WHERE user_id=requested_target_id;
    IF FOUND THEN RETURN -4; END IF;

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
     WHERE id=requested_target_id;
    UPDATE fast_tokens SET revoked_at=pg_catalog.clock_timestamp()
     WHERE user_id=requested_target_id AND revoked_at IS NULL;
    DELETE FROM api_sessions WHERE user_id=requested_target_id;
    UPDATE sm_resume_sessions
       SET resumable=FALSE,live_lease_until=pg_catalog.clock_timestamp(),
           expires_at=pg_catalog.clock_timestamp(),updated_at=pg_catalog.clock_timestamp()
     WHERE user_id=requested_target_id;

    INSERT INTO audit_log(actor_id,action,target,details,request_id)
    VALUES(requested_actor_id,'admin.user.password.change',requested_target_id::TEXT,
           pg_catalog.jsonb_build_object('username',target_username,'source','rest'),
           audit_request_id);
    RETURN previous_generation;
END;
$northstar_user_reset_password_api$;

DO $pin_admin_password_reset$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'administrator password reset requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_user_reset_password_api(uuid,int8,text,uuid,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,uuid)'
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
$pin_admin_password_reset$;
