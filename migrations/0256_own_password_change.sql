-- Let the runtime change an account's password for a live stream of that
-- account (XEP-0077 password change).
--
-- Migration 0239 moved northstar_user_change_password_stream (0108) to the
-- authentication login because it takes only an account id and a generation,
-- both readable by the runtime. The stream handler still called it with the
-- runtime login, so with separated roles every password change from an XMPP
-- client failed with 42501.
--
-- The capability below takes the stream credential of migration 0240 last, as
-- the C2S actor capabilities of 0243-0245 do, and raises 42501 unless it
-- proves a live stream of the account. The credential write, the end of every
-- session and token of the account and the audit record stay those of 0108,
-- which remains closed to the runtime.

CREATE FUNCTION northstar_user_change_own_password(
    requested_id UUID,
    expected_auth_generation BIGINT,
    requested_password_hash TEXT,
    requested_sha256_salt BYTEA,
    requested_iterations INTEGER,
    requested_sha256_stored_key BYTEA,
    requested_sha256_server_key BYTEA,
    requested_sha1_salt BYTEA,
    requested_sha1_iterations INTEGER,
    requested_sha1_stored_key BYTEA,
    requested_sha1_server_key BYTEA,
    presented_credential TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_user_change_own_password$
BEGIN
    PERFORM northstar_stream_account_require(requested_id, NULL, presented_credential);
    RETURN northstar_user_change_password_stream(
        requested_id, expected_auth_generation, requested_password_hash,
        requested_sha256_salt, requested_iterations, requested_sha256_stored_key,
        requested_sha256_server_key, requested_sha1_salt, requested_sha1_iterations,
        requested_sha1_stored_key, requested_sha1_server_key);
END;
$northstar_user_change_own_password$;

DO $pin_own_password_change$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'own password change requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_user_change_own_password(uuid,int8,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,text)'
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
$pin_own_password_change$;
