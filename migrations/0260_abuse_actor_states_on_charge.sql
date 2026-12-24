-- Store an anti-abuse actor state only when something is charged to it.
--
-- northstar_abuse_actor_states_lock (0218) inserted a row for every actor it
-- was asked about, before the runtime had decided anything. A login names its
-- actors itself: each new account name created a row for the pair of address
-- and account and one for the account, even for a login that was only admitted
-- and never finished, so a stranger could grow abuse_actor_states without
-- being charged for it.
--
-- The lock now returns an empty state for an actor without a row and inserts
-- nothing. northstar_abuse_actor_states_persist inserts the row when the
-- state it is given has been charged, which its sequence shows, and ignores an
-- uncharged state without a row.
--
-- The advisory lock of each actor still serializes the two calls: the lock
-- takes it before it reads, persist refuses an actor whose lock this
-- transaction does not hold, and it is held until the transaction ends. Two
-- concurrent first failures of one actor therefore never both start from the
-- empty state. Signatures, bounds, the busy outcome (55P03), the rule that a
-- sequence never moves back, and the grants stay as they were.

-- Try-lock the requested actor states and row-lock the stored ones.
CREATE OR REPLACE FUNCTION northstar_abuse_actor_states_lock(
    requested_keys TEXT[],
    requested_now TIMESTAMPTZ
) RETURNS TABLE(
    state_key TEXT,
    event_times TIMESTAMPTZ[],
    penalty_level INTEGER,
    last_activity TIMESTAMPTZ,
    blocked_until TIMESTAMPTZ,
    sequence BIGINT
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_actor_states_lock$
#variable_conflict use_column
DECLARE
    database_now TIMESTAMPTZ := pg_catalog.clock_timestamp();
    sorted_keys TEXT[];
    actor_key TEXT;
BEGIN
    IF requested_keys IS NULL OR pg_catalog.array_ndims(requested_keys) <> 1
       OR pg_catalog.cardinality(requested_keys) NOT BETWEEN 1 AND 64
       OR pg_catalog.array_position(requested_keys, NULL) IS NOT NULL
       OR EXISTS (SELECT 1 FROM pg_catalog.unnest(requested_keys) candidate
                   WHERE candidate = '' OR pg_catalog.octet_length(candidate) > 512)
       OR requested_now IS NULL OR requested_now > database_now
       OR requested_now < database_now - INTERVAL '1 hour' THEN
        RETURN;
    END IF;
    sorted_keys := ARRAY(SELECT DISTINCT candidate COLLATE "C"
                           FROM pg_catalog.unnest(requested_keys) candidate
                          ORDER BY 1);
    -- A hot account or NAT address is busy, not a reason to wait.
    FOREACH actor_key IN ARRAY sorted_keys LOOP
        IF NOT pg_catalog.pg_try_advisory_xact_lock(
                   pg_catalog.hashtextextended(actor_key, 5841153820082015233)) THEN
            RAISE EXCEPTION 'anti-abuse actor state is busy' USING ERRCODE = '55P03';
        END IF;
    END LOOP;
    -- The bounded cleanup deletes stale rows without these advisory locks: a
    -- row it is deleting is busy, and one it has deleted is an empty state.
    PERFORM 1 FROM abuse_actor_states state
      WHERE state.state_key = ANY(sorted_keys)
      ORDER BY state.state_key COLLATE "C"
        FOR UPDATE NOWAIT;
    RETURN QUERY
    SELECT requested.state_key,
           COALESCE(state.event_times, '{}'::TIMESTAMPTZ[]),
           COALESCE(state.penalty_level, 0),
           COALESCE(state.last_activity, requested_now),
           COALESCE(state.blocked_until, requested_now),
           COALESCE(state.sequence, 0::BIGINT)
      FROM pg_catalog.unnest(sorted_keys) AS requested(state_key)
      LEFT JOIN abuse_actor_states state ON state.state_key = requested.state_key
     ORDER BY requested.state_key COLLATE "C";
END;
$northstar_abuse_actor_states_lock$;

-- Write the policy result for actor states this transaction holds. The
-- events of every state are passed flattened, with each state's count.
CREATE OR REPLACE FUNCTION northstar_abuse_actor_states_persist(
    requested_keys TEXT[],
    requested_event_times TIMESTAMPTZ[],
    requested_event_counts INTEGER[],
    requested_penalty_levels INTEGER[],
    requested_last_activity TIMESTAMPTZ[],
    requested_blocked_until TIMESTAMPTZ[],
    requested_sequences BIGINT[]
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_actor_states_persist$
DECLARE
    database_now TIMESTAMPTZ := pg_catalog.clock_timestamp();
    state_count INTEGER := pg_catalog.cardinality(requested_keys);
BEGIN
    IF requested_keys IS NULL OR requested_event_times IS NULL OR requested_event_counts IS NULL
       OR requested_penalty_levels IS NULL OR requested_last_activity IS NULL
       OR requested_blocked_until IS NULL OR requested_sequences IS NULL
       OR pg_catalog.array_ndims(requested_keys) <> 1
       OR state_count NOT BETWEEN 1 AND 64
       OR (pg_catalog.cardinality(requested_event_times) > 0
           AND pg_catalog.array_ndims(requested_event_times) <> 1)
       OR pg_catalog.array_ndims(requested_event_counts) <> 1
       OR pg_catalog.array_ndims(requested_penalty_levels) <> 1
       OR pg_catalog.array_ndims(requested_last_activity) <> 1
       OR pg_catalog.array_ndims(requested_blocked_until) <> 1
       OR pg_catalog.array_ndims(requested_sequences) <> 1
       OR pg_catalog.cardinality(requested_event_counts) <> state_count
       OR pg_catalog.cardinality(requested_penalty_levels) <> state_count
       OR pg_catalog.cardinality(requested_last_activity) <> state_count
       OR pg_catalog.cardinality(requested_blocked_until) <> state_count
       OR pg_catalog.cardinality(requested_sequences) <> state_count
       OR pg_catalog.array_position(requested_keys, NULL) IS NOT NULL
       OR pg_catalog.array_position(requested_event_times, NULL) IS NOT NULL
       OR pg_catalog.array_position(requested_event_counts, NULL) IS NOT NULL
       OR pg_catalog.array_position(requested_penalty_levels, NULL) IS NOT NULL
       OR pg_catalog.array_position(requested_last_activity, NULL) IS NOT NULL
       OR pg_catalog.array_position(requested_blocked_until, NULL) IS NOT NULL
       OR pg_catalog.array_position(requested_sequences, NULL) IS NOT NULL
       OR (SELECT pg_catalog.count(DISTINCT candidate) FROM pg_catalog.unnest(requested_keys) candidate)
          <> state_count
       OR EXISTS (SELECT 1 FROM pg_catalog.unnest(requested_keys) candidate
                   WHERE candidate = '' OR pg_catalog.octet_length(candidate) > 512)
       OR EXISTS (SELECT 1
                    FROM unnest(requested_event_counts, requested_penalty_levels,
                                           requested_last_activity, requested_blocked_until,
                                           requested_sequences)
                         AS incoming(event_count, penalty_level, last_activity, blocked_until, sequence)
                   WHERE incoming.event_count NOT BETWEEN 0 AND 4096
                      OR incoming.penalty_level NOT BETWEEN 0 AND 10
                      OR incoming.sequence < 0
                      OR incoming.last_activity > database_now
                      OR incoming.blocked_until > database_now + INTERVAL '366 days')
       OR (SELECT pg_catalog.sum(event_count) FROM pg_catalog.unnest(requested_event_counts) event_count)
          <> pg_catalog.cardinality(requested_event_times)
       OR EXISTS (SELECT 1 FROM pg_catalog.unnest(requested_event_times) event_time
                   WHERE event_time > database_now) THEN
        RETURN NULL;
    END IF;
    -- Only the transaction that holds every actor's gate writes its state.
    IF EXISTS (SELECT 1 FROM pg_catalog.unnest(requested_keys) candidate
                WHERE NOT northstar_abuse_actor_state_lock_held(candidate)) THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM abuse_actor_states state
      WHERE state.state_key = ANY(requested_keys)
      ORDER BY state.state_key COLLATE "C"
        FOR UPDATE NOWAIT;
    IF EXISTS (SELECT 1
                 FROM unnest(requested_keys, requested_sequences)
                      AS incoming(state_key, sequence)
                 JOIN abuse_actor_states state ON state.state_key = incoming.state_key
                WHERE incoming.sequence < state.sequence) THEN
        RETURN FALSE;
    END IF;
    WITH incoming AS (
        SELECT entry.*,
               COALESCE(pg_catalog.sum(entry.event_count) OVER (
                   ORDER BY entry.position ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING), 0)::INTEGER
                   AS event_offset
          FROM unnest(requested_keys, requested_event_counts, requested_penalty_levels,
                                 requested_last_activity, requested_blocked_until, requested_sequences)
               WITH ORDINALITY AS entry(state_key, event_count, penalty_level, last_activity,
                                        blocked_until, sequence, position)
    )
    INSERT INTO abuse_actor_states AS target(
        state_key, event_times, penalty_level, last_activity, blocked_until, sequence)
    SELECT incoming.state_key,
           CASE WHEN incoming.event_count = 0 THEN '{}'::TIMESTAMPTZ[]
                ELSE requested_event_times[incoming.event_offset + 1
                                           : incoming.event_offset + incoming.event_count]
           END,
           incoming.penalty_level, incoming.last_activity, incoming.blocked_until, incoming.sequence
      FROM incoming
     -- Every charge and every mark advances the sequence. A state at zero
     -- without a row is the empty state it was read as.
     WHERE incoming.sequence > 0
        OR EXISTS (SELECT 1 FROM abuse_actor_states stored
                    WHERE stored.state_key = incoming.state_key)
    ON CONFLICT (state_key) DO UPDATE
       SET event_times = EXCLUDED.event_times,
           penalty_level = EXCLUDED.penalty_level,
           last_activity = EXCLUDED.last_activity,
           blocked_until = EXCLUDED.blocked_until,
           sequence = EXCLUDED.sequence;
    RETURN TRUE;
END;
$northstar_abuse_actor_states_persist$;

DO $pin_abuse_actor_states_on_charge$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'abuse actor states require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_abuse_actor_states_lock(text[],timestamptz)',
        'northstar_abuse_actor_states_persist(text[],timestamptz[],int4[],int4[],timestamptz[],timestamptz[],int8[])'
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
$pin_abuse_actor_states_on_charge$;
