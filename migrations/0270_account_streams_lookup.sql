-- Find the suspended streams of an account with many connections faster.
--
-- After each message, northstar_sm_account_streams (0268) looks for the streams
-- of an account that are not among its known connections. It compared every
-- stream with every known connection, which is a million comparisons for an
-- account with 1,000 connections. It now matches them by hash. Its answer,
-- signature and grants do not change.

-- 0268 body.
CREATE OR REPLACE FUNCTION northstar_sm_account_streams(
    requested_names TEXT[],
    known_connections UUID[],
    with_presence BOOLEAN
) RETURNS TABLE(
    id UUID, user_id UUID, auth_generation BIGINT, connection_id UUID,
    full_jid TEXT, suspended BOOLEAN, available BOOLEAN, priority SMALLINT,
    carbons BOOLEAN, blocklist_requested BOOLEAN, privacy_requested BOOLEAN,
    restricted BOOLEAN, joined_rooms JSONB, last_presence TEXT
)
LANGUAGE sql STABLE SECURITY DEFINER
AS $northstar_sm_account_streams$
    SELECT stream.id, stream.user_id, stream.auth_generation, stream.connection_id,
           stream.full_jid, stream.resumable, stream.available, stream.priority,
           stream.carbons, stream.blocklist_requested, stream.privacy_requested,
           stream.active_privacy_list IS NOT NULL, stream.joined_rooms,
           CASE WHEN with_presence THEN stream.last_presence END
      FROM users account
      JOIN sm_resume_sessions stream
        ON stream.user_id = account.id
       AND stream.auth_generation = account.auth_generation
     WHERE account.username = ANY(requested_names)
       AND NOT account.is_disabled
       AND NOT EXISTS (SELECT 1 FROM pg_catalog.unnest(known_connections) AS known(id)
                        WHERE known.id = stream.connection_id)
       AND stream.expires_at > pg_catalog.clock_timestamp()
       AND stream.claim_purpose IS DISTINCT FROM 'teardown'
       AND (stream.resumable
            OR stream.live_lease_until > pg_catalog.clock_timestamp())
     ORDER BY stream.full_jid, stream.updated_at DESC, stream.id
$northstar_sm_account_streams$;

DO $pin_account_streams_lookup$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'The stream lookup of 0270 requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_sm_account_streams(text[],uuid[],bool)'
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
$pin_account_streams_lookup$;
