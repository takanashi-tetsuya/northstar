-- Keep the messages of group chats for clients that lose their connection when
-- the server restarts and resume their stream (XEP-0198) afterwards.
--
-- An occupant whose stream is suspended belongs to the process that suspended
-- it. Without a cluster each process has a new node ID, so the next process
-- did not find those occupants among its own: it delivered nothing to them,
-- and did not renew their lease of 90 seconds. The client that resumed
-- believed that it had missed nothing.
--
-- A core process without a cluster is the only owner of client sessions and
-- proves it with an advisory lock on its control connection (0257). Having
-- that lock, it calls this function before it accepts connections, and takes
-- over the suspended occupants whose stream can still be resumed, also those
-- whose lease ended while no server ran. The others keep their lease and
-- leave the room when it ends.
--
-- With a cluster the occupants of a node that stopped stay as they are. No
-- table or grant changes.

CREATE FUNCTION northstar_cluster_muc_occupancy_adopt_suspended(
    requested_node TEXT,
    requested_lease_seconds INTEGER
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_adopt_suspended$
DECLARE
    adopted BIGINT;
BEGIN
    IF COALESCE(requested_node !~ '^[A-Za-z0-9._-]{1,128}$', TRUE)
       OR COALESCE(requested_lease_seconds NOT BETWEEN 15 AND 600, TRUE) THEN
        RETURN NULL;
    END IF;
    UPDATE cluster_muc_occupancies occupancy
       SET owner_node_id = requested_node,
           lease_until = pg_catalog.clock_timestamp()
               + pg_catalog.make_interval(secs => requested_lease_seconds),
           updated_at = pg_catalog.clock_timestamp()
      FROM sm_resume_sessions stream
     WHERE occupancy.state = 'suspended'
       AND occupancy.identity_kind = 'local'
       AND stream.id = occupancy.sm_session_id
       AND stream.user_id = occupancy.local_user_id
       AND stream.full_jid = occupancy.full_jid
       AND stream.resumable
       AND stream.expires_at > pg_catalog.clock_timestamp();
    GET DIAGNOSTICS adopted = ROW_COUNT;
    RETURN adopted;
END;
$northstar_cluster_muc_occupancy_adopt_suspended$;

DO $pin_suspended_room_occupants$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'The suspended occupants of 0269 require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_cluster_muc_occupancy_adopt_suspended(text,int4)'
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
$pin_suspended_room_occupants$;
