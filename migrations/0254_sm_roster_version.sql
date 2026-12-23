-- Resumed streams and the roster: remember which roster version a stream
-- had received, so that a resumption delivers exactly the roster changes
-- the client missed (WP-1009).
--
-- A roster push goes only to live streams. While a stream is suspended its
-- account's roster can change, and after a resumption the server did not
-- know which version the client held: the first later change then closed
-- the connection to force a full roster fetch. The stream management
-- snapshot now records the version of the last push (or roster result)
-- that is part of the stream. The value is a lower bound: a client may see
-- a push twice, but never misses one. NULL means unknown, for sessions
-- created before this migration and for streams that never asked for the
-- roster.
--
-- The column gets no grant: runtime writes and reads it only through the
-- two pinned functions below, and only for the exact stream it owns or has
-- claimed. No other table or grant changes.

ALTER TABLE sm_resume_sessions
    ADD COLUMN roster_version BIGINT
        CONSTRAINT sm_resume_sessions_roster_version_range CHECK (roster_version >= 0);

CREATE FUNCTION northstar_sm_record_roster_version(
    requested_id UUID, requested_connection UUID, requested_version BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql SECURITY DEFINER
AS $northstar_sm_record_roster_version$
BEGIN
    IF requested_id IS NULL OR requested_connection IS NULL
       OR requested_version IS NULL OR requested_version < 0 THEN
        RETURN FALSE;
    END IF;
    -- The caller has just written the snapshot of this stream in the same
    -- transaction, so an unchanged version is the only reason to miss.
    UPDATE sm_resume_sessions stream
       SET roster_version = requested_version
     WHERE stream.id = requested_id
       AND stream.connection_id = requested_connection
       AND stream.claim_token IS NULL
       AND stream.roster_version IS DISTINCT FROM requested_version;
    RETURN TRUE;
END;
$northstar_sm_record_roster_version$;

CREATE FUNCTION northstar_sm_claimed_roster_version(
    requested_id UUID, requested_claim UUID
) RETURNS BIGINT
LANGUAGE sql STABLE SECURITY DEFINER
AS $northstar_sm_claimed_roster_version$
    SELECT stream.roster_version
      FROM sm_resume_sessions stream
     WHERE stream.id = requested_id
       AND stream.claim_token = requested_claim;
$northstar_sm_claimed_roster_version$;

DO $pin_sm_roster_version$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'stream roster versions require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_sm_record_roster_version(uuid,uuid,int8)',
        'northstar_sm_claimed_roster_version(uuid,uuid)'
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
$pin_sm_roster_version$;
