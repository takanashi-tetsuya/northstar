-- Ghost presence: let a node notice that a contact it last saw available
-- on another node no longer has a session, so a lost unavailable
-- broadcast converges (ARCH-CLU-VOLATILE; design in
-- docs/architecture/cluster-reliability.zh-TW.md, 4.6, slice 4).
--
-- Ordinary presence stays best-effort and is never stored. A node keeps,
-- per local resource, the full JIDs of contacts on other nodes whose
-- available presence it delivered last. Whether such a contact still has
-- a session is already durable: deployment_session_leases holds one row
-- per live or resumable session, keyed by full JID. The node's
-- presence-liveness worker asks, every 60 seconds and for at most 2,048
-- full JIDs per call, which of them still hold an unexpired lease, and
-- sends an unavailable presence for a contact missing twice in a row.
--
-- The function returns only the full JIDs that are alive; it reveals no
-- account, connection or time. No table or grant changes.

CREATE FUNCTION northstar_session_leases_alive(
    requested_jids TEXT[]
) RETURNS TABLE (full_jid TEXT)
LANGUAGE plpgsql STABLE SECURITY DEFINER
AS $northstar_session_leases_alive$
BEGIN
    IF requested_jids IS NULL
       OR pg_catalog.cardinality(requested_jids) > 2048 THEN
        RAISE EXCEPTION 'session liveness reads at most 2048 full JIDs'
            USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
    SELECT lease.full_jid
      FROM deployment_session_leases lease
     WHERE lease.full_jid = ANY (requested_jids)
       AND lease.lease_until > pg_catalog.statement_timestamp();
END;
$northstar_session_leases_alive$;

DO $pin_session_leases_alive$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'session liveness requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_session_leases_alive(text[])'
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
$pin_session_leases_alive$;
