-- Move the audit log append behind a capability
-- (database role split, anti-abuse and moderation slice five).
--
-- Runtime inserted audit_log rows with arbitrary SQL from about twenty call
-- sites. A caller with arbitrary runtime SQL could therefore choose every
-- column of a new audit row, including its creation time, its source
-- address and an action name no code path ever writes, and could take a
-- ROW EXCLUSIVE lock on the table without writing anything. UPDATE and
-- DELETE were already refused by the immutability trigger and the role
-- manifest.
--
-- Every runtime write to audit_log now goes through the SECURITY DEFINER
-- capability below, owned by the migration role, with search_path pinned and
-- EXECUTE granted only to runtime by the capability manifest. Runtime keeps
-- SELECT and loses INSERT. Capabilities from earlier migrations that already
-- append audit rows are owned by the migration role and are unaffected.
--
-- Conventions, as in the earlier slices: invalid input returns NULL. There
-- is no authority or precondition to fail, so the capability otherwise
-- returns TRUE once the row is written.
--
-- The capability fixes what runtime used to be free to choose:
--   * the row id comes from the sequence and created_at from the column
--     default (the transaction start time), exactly as before;
--   * ip_address stays NULL, as no runtime path ever set it;
--   * the action must be a lowercase dotted name of at most 128 characters
--     (the column limit) and details must be a JSON object.
-- The INSERT takes the same ROW EXCLUSIVE table lock as the runtime INSERT,
-- so it still waits behind the SHARE barrier the first audit export page
-- takes (migration 0201) and still blocks that barrier until commit.
--
-- Runtime still decides which actor, action, target and details an event
-- records; the database cannot tell whether an event really happened.

CREATE FUNCTION northstar_audit_log_append(
    requested_actor UUID,
    requested_action TEXT,
    requested_target TEXT,
    requested_details JSONB,
    requested_request_id UUID,
    requested_operation_id UUID
)
RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_audit_log_append$
BEGIN
    IF requested_action IS NULL
       OR pg_catalog.char_length(requested_action) > 128
       OR requested_action !~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$'
       OR requested_details IS NULL
       OR pg_catalog.jsonb_typeof(requested_details) <> 'object' THEN
        RETURN NULL;
    END IF;
    INSERT INTO audit_log(actor_id, action, target, details, request_id, operation_id)
    VALUES (requested_actor, requested_action, requested_target, requested_details,
            requested_request_id, requested_operation_id);
    RETURN TRUE;
END;
$northstar_audit_log_append$;

DO $pin_audit_log_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'audit log capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_audit_log_append(uuid,text,text,jsonb,uuid,uuid)'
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
$pin_audit_log_capabilities$;
