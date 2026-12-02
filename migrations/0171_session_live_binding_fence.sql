-- A runtime SELECT on deployment_session_leases cannot take a row lock, so a
-- caller that only needs the exact live binding to outlast its transaction
-- used the binding publication capability, which may transfer a lease. Keep
-- that fence read-only: the lease row is share-locked under the session's
-- advisory lock and never written.
CREATE FUNCTION northstar_session_check_live_binding(
    requested_connection UUID,
    requested_user UUID,
    requested_full_jid TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_session_check_live_binding$
BEGIN
    IF requested_connection IS NULL OR requested_user IS NULL
       OR requested_full_jid IS NULL THEN
        RETURN FALSE;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        1314079573,pg_catalog.hashtext(requested_full_jid));
    PERFORM 1 FROM deployment_session_leases
     WHERE full_jid=requested_full_jid
       AND connection_id=requested_connection
       AND user_id=requested_user
       AND lease_until>pg_catalog.clock_timestamp()
     FOR SHARE;
    RETURN FOUND;
END;
$northstar_session_check_live_binding$;

DO $pin_session_live_binding_fence$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_session_check_live_binding(uuid,uuid,text)'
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
$pin_session_live_binding_fence$;
