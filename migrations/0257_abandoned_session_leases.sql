-- Let users back in at once after the server stopped without closing their
-- sessions: a crash, a killed process or a power failure.
--
-- deployment_session_leases keeps one row per live session, and
-- sm_resume_sessions the live lease of a resumable stream. The process that
-- owns the connection renews both. A process that dies leaves its rows
-- behind, and until they expire (120 seconds by default) the server treats
-- those sessions as live: an XEP-0198 resumption waits for a connection
-- that no longer exists, and a login with the same resource is refused with
-- a conflict.
--
-- A core process without a cluster is the only owner of client sessions
-- and proves it with an advisory lock on its control connection. Having
-- that lock, it calls this function before it accepts connections. Every
-- lease, and every claim of a stream that the dead process was resuming or
-- closing, then ends now. The rows stay: the existing rules decide whether
-- a stream can still be resumed or its capacity is given back.
--
-- The second function does the same for the occupants of group chats whose
-- connection the dead process owned. Their rooms then report them as gone
-- instead of refusing their nicknames for another 90 seconds, and the server
-- can tell occupants of other servers that they have to join again. An
-- occupant whose stream can be resumed stays, so that it is still in the
-- room when its application comes back.
--
-- The third function gives back the stanzas for other servers that the dead
-- process was sending. Each is leased for 150 seconds, and later stanzas for
-- the same server wait behind it.
--
-- With a cluster the other nodes still own sessions, so the leases of a
-- failed node keep expiring by time. No table or grant changes.

CREATE FUNCTION northstar_session_end_abandoned_leases()
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_session_end_abandoned_leases$
DECLARE
    ended BIGINT;
BEGIN
    UPDATE deployment_session_leases lease
       SET lease_until = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE lease.lease_until > pg_catalog.clock_timestamp();
    GET DIAGNOSTICS ended = ROW_COUNT;
    UPDATE sm_resume_sessions stream
       SET live_lease_until = LEAST(stream.live_lease_until, pg_catalog.clock_timestamp()),
           claimed_until = CASE WHEN stream.claimed_until IS NOT NULL THEN
               LEAST(stream.claimed_until, pg_catalog.clock_timestamp()) END,
           updated_at = pg_catalog.clock_timestamp()
     WHERE stream.live_lease_until > pg_catalog.clock_timestamp()
        OR stream.claimed_until > pg_catalog.clock_timestamp();
    RETURN ended;
END;
$northstar_session_end_abandoned_leases$;

CREATE FUNCTION northstar_cluster_muc_occupancy_end_abandoned()
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_end_abandoned$
DECLARE
    ended BIGINT;
BEGIN
    UPDATE cluster_muc_occupancies occupancy
       SET lease_until = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE occupancy.state = 'active'
       AND occupancy.sm_session_id IS NULL
       AND occupancy.lease_until > pg_catalog.clock_timestamp();
    GET DIAGNOSTICS ended = ROW_COUNT;
    RETURN ended;
END;
$northstar_cluster_muc_occupancy_end_abandoned$;

CREATE FUNCTION northstar_s2s_outbox_end_abandoned_claims()
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_s2s_outbox_end_abandoned_claims$
DECLARE
    ended BIGINT;
BEGIN
    UPDATE s2s_outbox queued
       SET locked_until = pg_catalog.clock_timestamp()
     WHERE queued.locked_until > pg_catalog.clock_timestamp();
    GET DIAGNOSTICS ended = ROW_COUNT;
    RETURN ended;
END;
$northstar_s2s_outbox_end_abandoned_claims$;

DO $pin_session_end_abandoned_leases$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'abandoned session leases require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_session_end_abandoned_leases()',
        'northstar_cluster_muc_occupancy_end_abandoned()',
        'northstar_s2s_outbox_end_abandoned_claims()'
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
$pin_session_end_abandoned_leases$;
