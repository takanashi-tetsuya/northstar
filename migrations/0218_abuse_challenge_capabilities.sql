-- Move anti-abuse actor states, proof-of-work challenges and challenge
-- issue windows behind capabilities (database role split, anti-abuse and
-- moderation slice two), and tighten the moderation purge of migration 0208.
--
-- Runtime wrote abuse_actor_states, abuse_pow_challenges and
-- abuse_challenge_issue_windows with arbitrary SQL and row-locked them with
-- FOR UPDATE and FOR UPDATE NOWAIT. A caller with arbitrary runtime SQL
-- could reset an actor's penalty or wind its sequence back without the
-- actor's lock, issue a challenge past the global or per-actor active limit
-- or the issue window, store a challenge whose expiry, wait or intent does
-- not hold together, or delete fresh windows and actor states.
--
-- Every write and every row lock on those tables now goes through one of
-- the SECURITY DEFINER capabilities below, owned by the migration role, with
-- search_path pinned and EXECUTE granted only to runtime by the capability
-- manifest. Runtime keeps SELECT on the three tables and loses INSERT,
-- UPDATE and DELETE. northstar_abuse_actor_state_lock_held is private.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an
-- empty set for a table result); an authority or precondition failure
-- returns FALSE (an empty set for a table result). A busy actor state is
-- neither: it raises SQLSTATE 55P03 (lock_not_available), exactly as the
-- runtime's FOR UPDATE NOWAIT did, and the runtime keeps reporting it as a
-- retryable busy outcome.
--
-- Invariants the capabilities add over the statements they replace:
--   * actor states are locked only after the transaction holds every key's
--     advisory try-lock (same seed as the runtime gate); a missing first-use
--     row is created, and one that a concurrent cleanup deleted between the
--     insert and the lock is created and locked again;
--   * actor states are written only for keys whose advisory lock this
--     transaction holds, never with a smaller sequence than the stored one,
--     with at most 4,096 events, a penalty of 0 to 10 and no time in the
--     future except blocked_until, which stays within 366 days;
--   * the issue-window, global and per-actor active-challenge checks and
--     the challenge insert all run under the challenge capacity advisory
--     lock the runtime took; the insert re-checks the global limit of
--     50,000 active challenges under it;
--   * a challenge's issue time is the database clock of this request, its
--     wait and expiry lie after it, and its intent fields match its version.
--
-- Runtime still decides the requirement, decay, penalties and key rotation
-- (it writes their result through the persist capability), and passes the
-- per-actor issue and capacity limits and the cleanup horizons from its
-- configuration.
--
-- Review fixes for migration 0208 (no identity or grant changes):
--   * northstar_abuse_moderation_purge_candidates filters on the report's
--     status and resolved_at before it calls the eligibility predicate, so
--     the planner can use abuse_reports_queue_idx instead of scanning every
--     report;
--   * northstar_abuse_moderation_purge_eligible reads clock_timestamp() and
--     is therefore VOLATILE, not STABLE;
--   * northstar_abuse_moderation_purge_candidates and
--     northstar_abuse_moderation_purge_delete accept a deployment ceiling of
--     0 (no ceiling) or 30 to 36500 days, the same floor as
--     user_retention_policies.moderation_evidence_days, so a runtime cannot
--     purge closed cases earlier than 30 days after resolution. The
--     ceiling itself still comes from runtime configuration.

CREATE FUNCTION northstar_abuse_actor_state_lock_held(requested_key TEXT)
RETURNS BOOLEAN
LANGUAGE sql VOLATILE SECURITY DEFINER
AS $northstar_abuse_actor_state_lock_held$
    SELECT EXISTS (
        SELECT 1
          FROM pg_catalog.pg_locks held,
               (SELECT pg_catalog.hashtextextended(requested_key, 5841153820082015233) AS lock_key) wanted
         WHERE held.locktype = 'advisory'
           AND held.pid = pg_catalog.pg_backend_pid()
           AND held.granted
           AND held.mode = 'ExclusiveLock'
           AND held.database = (SELECT database.oid FROM pg_catalog.pg_database database
                                 WHERE database.datname = pg_catalog.current_database())
           AND held.objsubid = 1
           AND held.classid = ((wanted.lock_key >> 32) & 4294967295)::pg_catalog.oid
           AND held.objid = (wanted.lock_key & 4294967295)::pg_catalog.oid)
$northstar_abuse_actor_state_lock_held$;

-- Try-lock, create on first use and row-lock the requested actor states.
CREATE FUNCTION northstar_abuse_actor_states_lock(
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
    locked_count INTEGER;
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
    FOR attempt IN 1..2 LOOP
        INSERT INTO abuse_actor_states AS state(state_key, last_activity, blocked_until)
        SELECT candidate, requested_now, requested_now
          FROM pg_catalog.unnest(sorted_keys) candidate
        ON CONFLICT (state_key) DO NOTHING;
        SELECT pg_catalog.count(*) INTO locked_count
          FROM (SELECT state.state_key FROM abuse_actor_states state
                 WHERE state.state_key = ANY(sorted_keys)
                 ORDER BY state.state_key COLLATE "C"
                   FOR UPDATE NOWAIT) locked;
        -- The bounded cleanup deletes stale rows without these advisory
        -- locks. A row it removed between the insert and the lock is
        -- recreated fresh and locked again.
        EXIT WHEN locked_count = pg_catalog.cardinality(sorted_keys);
    END LOOP;
    RETURN QUERY
    SELECT state.state_key, state.event_times, state.penalty_level,
           state.last_activity, state.blocked_until, state.sequence
      FROM abuse_actor_states state
     WHERE state.state_key = ANY(sorted_keys)
     ORDER BY state.state_key COLLATE "C";
END;
$northstar_abuse_actor_states_lock$;

-- Write the policy result for actor states this transaction holds. The
-- events of every state are passed flattened, with each state's count.
CREATE FUNCTION northstar_abuse_actor_states_persist(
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
    locked_count INTEGER;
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
    SELECT pg_catalog.count(*) INTO locked_count
      FROM (SELECT state.state_key FROM abuse_actor_states state
             WHERE state.state_key = ANY(requested_keys)
             ORDER BY state.state_key COLLATE "C"
               FOR UPDATE NOWAIT) locked;
    IF locked_count <> state_count
       OR EXISTS (SELECT 1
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
    UPDATE abuse_actor_states AS target
       SET event_times = CASE WHEN incoming.event_count = 0 THEN '{}'::TIMESTAMPTZ[]
                              ELSE requested_event_times[incoming.event_offset + 1
                                                         : incoming.event_offset + incoming.event_count]
                         END,
           penalty_level = incoming.penalty_level,
           last_activity = incoming.last_activity,
           blocked_until = incoming.blocked_until,
           sequence = incoming.sequence
      FROM incoming
     WHERE target.state_key = incoming.state_key;
    RETURN TRUE;
END;
$northstar_abuse_actor_states_persist$;

-- Check the issue windows and the active-challenge capacity under the
-- capacity lock and record this issue. Returns 0 when the challenge may be
-- issued, or the seconds to wait. Each group is passed flattened, with its
-- size and limit.
CREATE FUNCTION northstar_abuse_challenge_issue_reserve(
    requested_now TIMESTAMPTZ,
    requested_window_seconds BIGINT,
    requested_issue_keys TEXT[],
    requested_issue_group_sizes INTEGER[],
    requested_issue_limits INTEGER[],
    requested_capacity_keys TEXT[],
    requested_capacity_group_sizes INTEGER[],
    requested_capacity_limits INTEGER[]
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_challenge_issue_reserve$
DECLARE
    database_now TIMESTAMPTZ := pg_catalog.clock_timestamp();
    issue_window INTERVAL;
    issue_keys TEXT[];
    group_keys TEXT[];
    group_events TIMESTAMPTZ[];
    group_offset INTEGER;
    group_index INTEGER;
    locked_count INTEGER;
    active_count BIGINT;
    available_at TIMESTAMPTZ;
    merged_events JSONB;
BEGIN
    IF requested_now IS NULL OR requested_now > database_now
       OR requested_now < database_now - INTERVAL '1 hour'
       OR requested_window_seconds IS NULL OR requested_window_seconds NOT BETWEEN 1 AND 31622400
       OR requested_issue_keys IS NULL OR requested_issue_group_sizes IS NULL
       OR requested_issue_limits IS NULL OR requested_capacity_keys IS NULL
       OR requested_capacity_group_sizes IS NULL OR requested_capacity_limits IS NULL
       OR pg_catalog.array_ndims(requested_issue_keys) <> 1
       OR pg_catalog.array_ndims(requested_issue_group_sizes) <> 1
       OR pg_catalog.array_ndims(requested_issue_limits) <> 1
       OR pg_catalog.cardinality(requested_issue_group_sizes) > 16
       OR pg_catalog.cardinality(requested_issue_limits) <> pg_catalog.cardinality(requested_issue_group_sizes)
       OR (pg_catalog.cardinality(requested_capacity_keys) > 0
           AND pg_catalog.array_ndims(requested_capacity_keys) <> 1)
       OR (pg_catalog.cardinality(requested_capacity_group_sizes) > 0
           AND pg_catalog.array_ndims(requested_capacity_group_sizes) <> 1)
       OR (pg_catalog.cardinality(requested_capacity_limits) > 0
           AND pg_catalog.array_ndims(requested_capacity_limits) <> 1)
       OR pg_catalog.cardinality(requested_capacity_group_sizes) > 16
       OR pg_catalog.cardinality(requested_capacity_limits) <> pg_catalog.cardinality(requested_capacity_group_sizes)
       OR pg_catalog.array_position(requested_issue_keys, NULL) IS NOT NULL
       OR pg_catalog.array_position(requested_issue_group_sizes, NULL) IS NOT NULL
       OR pg_catalog.array_position(requested_issue_limits, NULL) IS NOT NULL
       OR pg_catalog.array_position(requested_capacity_keys, NULL) IS NOT NULL
       OR pg_catalog.array_position(requested_capacity_group_sizes, NULL) IS NOT NULL
       OR pg_catalog.array_position(requested_capacity_limits, NULL) IS NOT NULL
       OR EXISTS (SELECT 1 FROM pg_catalog.unnest(requested_issue_group_sizes || requested_capacity_group_sizes) size
                   WHERE size NOT BETWEEN 1 AND 16)
       OR EXISTS (SELECT 1 FROM pg_catalog.unnest(requested_issue_limits || requested_capacity_limits) group_limit
                   WHERE group_limit NOT BETWEEN 1 AND 500000)
       OR COALESCE((SELECT pg_catalog.sum(size) FROM pg_catalog.unnest(requested_issue_group_sizes) size), 0)
          <> pg_catalog.cardinality(requested_issue_keys)
       OR COALESCE((SELECT pg_catalog.sum(size) FROM pg_catalog.unnest(requested_capacity_group_sizes) size), 0)
          <> pg_catalog.cardinality(requested_capacity_keys)
       OR EXISTS (SELECT 1 FROM pg_catalog.unnest(requested_issue_keys || requested_capacity_keys) candidate
                   WHERE candidate = '' OR pg_catalog.octet_length(candidate) > 512) THEN
        RETURN NULL;
    END IF;
    issue_window := requested_window_seconds * INTERVAL '1 second';
    -- The same transaction-wide gate as the challenge insert makes the
    -- window, global and per-actor checks exact across processes.
    PERFORM pg_catalog.pg_advisory_xact_lock(5640963765310692929);
    issue_keys := ARRAY(SELECT DISTINCT candidate COLLATE "C"
                          FROM pg_catalog.unnest(requested_issue_keys) candidate
                         ORDER BY 1);
    FOR attempt IN 1..2 LOOP
        INSERT INTO abuse_challenge_issue_windows AS issue_window_row(actor_key, updated_at)
        SELECT candidate, pg_catalog.clock_timestamp()
          FROM pg_catalog.unnest(issue_keys) candidate
        ON CONFLICT (actor_key) DO NOTHING;
        SELECT pg_catalog.count(*) INTO locked_count
          FROM (SELECT issue_window_row.actor_key
                  FROM abuse_challenge_issue_windows issue_window_row
                 WHERE issue_window_row.actor_key = ANY(issue_keys)
                 ORDER BY issue_window_row.actor_key COLLATE "C"
                   FOR UPDATE) locked;
        -- The bounded cleanup deletes stale windows without the capacity
        -- lock; a window it removed in between is recreated and locked.
        EXIT WHEN locked_count = pg_catalog.cardinality(issue_keys);
    END LOOP;
    IF locked_count <> pg_catalog.cardinality(issue_keys) THEN
        RAISE EXCEPTION 'challenge issue windows disappeared while they were being locked';
    END IF;
    group_offset := 0;
    FOR group_index IN 1..pg_catalog.cardinality(requested_issue_group_sizes) LOOP
        group_keys := requested_issue_keys[group_offset + 1
                                           : group_offset + requested_issue_group_sizes[group_index]];
        group_offset := group_offset + requested_issue_group_sizes[group_index];
        group_events := ARRAY(
            SELECT recent.event_time FROM (
                SELECT DISTINCT event_time
                  FROM abuse_challenge_issue_windows issue_window_row,
                       pg_catalog.unnest(issue_window_row.event_times) event_time
                 WHERE issue_window_row.actor_key = ANY(group_keys)
                   AND event_time >= requested_now - issue_window
                   AND event_time <= requested_now
                 ORDER BY event_time DESC
                 LIMIT 4096) recent
             ORDER BY recent.event_time);
        IF pg_catalog.cardinality(group_events) >= requested_issue_limits[group_index] THEN
            RETURN GREATEST(1, (GREATEST(1, pg_catalog.trunc(EXTRACT(EPOCH FROM
                       (group_events[1] + issue_window - requested_now)) * 1000)::BIGINT) + 999) / 1000);
        END IF;
    END LOOP;
    SELECT pg_catalog.count(*), pg_catalog.min(challenge.expires_at)
      INTO active_count, available_at
      FROM abuse_pow_challenges challenge
     WHERE challenge.expires_at > requested_now;
    IF active_count >= 50000 THEN
        RETURN GREATEST(1, (GREATEST(1, pg_catalog.trunc(EXTRACT(EPOCH FROM
                   (available_at - requested_now)) * 1000)::BIGINT) + 999) / 1000);
    END IF;
    group_offset := 0;
    FOR group_index IN 1..pg_catalog.cardinality(requested_capacity_group_sizes) LOOP
        group_keys := requested_capacity_keys[group_offset + 1
                                              : group_offset + requested_capacity_group_sizes[group_index]];
        group_offset := group_offset + requested_capacity_group_sizes[group_index];
        SELECT pg_catalog.count(*), pg_catalog.min(challenge.expires_at)
          INTO active_count, available_at
          FROM abuse_pow_challenges challenge
         WHERE challenge.expires_at > requested_now
           AND challenge.capacity_actor_keys && group_keys;
        IF active_count >= requested_capacity_limits[group_index] THEN
            RETURN GREATEST(1, (GREATEST(1, pg_catalog.trunc(EXTRACT(EPOCH FROM
                       (available_at - requested_now)) * 1000)::BIGINT) + 999) / 1000);
        END IF;
    END LOOP;
    -- Every check passed: record this issue in each group's windows. Each
    -- group's events come from the windows as locked above; a key in several
    -- groups keeps the events of its last group.
    merged_events := '{}'::JSONB;
    group_offset := 0;
    FOR group_index IN 1..pg_catalog.cardinality(requested_issue_group_sizes) LOOP
        group_keys := requested_issue_keys[group_offset + 1
                                           : group_offset + requested_issue_group_sizes[group_index]];
        group_offset := group_offset + requested_issue_group_sizes[group_index];
        group_events := ARRAY(
            SELECT recent.event_time FROM (
                SELECT DISTINCT event_time
                  FROM abuse_challenge_issue_windows issue_window_row,
                       pg_catalog.unnest(issue_window_row.event_times) event_time
                 WHERE issue_window_row.actor_key = ANY(group_keys)
                   AND event_time >= requested_now - issue_window
                   AND event_time <= requested_now
                 ORDER BY event_time DESC
                 LIMIT 4096) recent
             ORDER BY recent.event_time) || requested_now;
        SELECT merged_events || pg_catalog.jsonb_object_agg(candidate, pg_catalog.to_jsonb(group_events))
          INTO merged_events
          FROM pg_catalog.unnest(group_keys) candidate;
    END LOOP;
    UPDATE abuse_challenge_issue_windows AS issue_window_row
       SET event_times = ARRAY(
               SELECT stored.event_time::TIMESTAMPTZ
                 FROM pg_catalog.jsonb_array_elements_text(merged_events -> issue_window_row.actor_key)
                      WITH ORDINALITY AS stored(event_time, position)
                ORDER BY stored.position),
           updated_at = requested_now
     WHERE issue_window_row.actor_key = ANY(issue_keys);
    RETURN 0;
END;
$northstar_abuse_challenge_issue_reserve$;

-- Store a signed challenge under the capacity lock.
CREATE FUNCTION northstar_abuse_pow_challenge_insert(
    requested_id UUID,
    requested_action TEXT,
    requested_subject_hash BYTEA,
    requested_key_id TEXT,
    requested_prefix TEXT,
    requested_work_factor BIGINT,
    requested_not_before TIMESTAMPTZ,
    requested_expires_at TIMESTAMPTZ,
    requested_actor_sequences JSONB,
    requested_requirement JSONB,
    requested_capacity_keys TEXT[],
    requested_protocol_version SMALLINT,
    requested_intent_method TEXT,
    requested_intent_path TEXT,
    requested_body_sha256 BYTEA,
    requested_server_nonce TEXT,
    requested_issued_at TIMESTAMPTZ
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_pow_challenge_insert$
DECLARE
    database_now TIMESTAMPTZ := pg_catalog.clock_timestamp();
    active_count BIGINT;
BEGIN
    IF requested_id IS NULL
       OR requested_action IS NULL
       OR requested_action NOT IN ('registration', 'message', 'report', 'appeal', 'login', 'password_change')
       OR requested_subject_hash IS NULL OR pg_catalog.octet_length(requested_subject_hash) <> 32
       OR requested_key_id IS NULL OR pg_catalog.octet_length(requested_key_id) NOT BETWEEN 8 AND 32
       OR requested_prefix IS NULL OR pg_catalog.octet_length(requested_prefix) NOT BETWEEN 1 AND 1024
       OR requested_work_factor IS NULL OR requested_work_factor < 1
       OR requested_issued_at IS NULL OR requested_issued_at > database_now
       OR requested_issued_at < database_now - INTERVAL '1 hour'
       OR requested_not_before IS NULL OR requested_expires_at IS NULL
       OR requested_not_before < requested_issued_at
       OR requested_expires_at <= requested_not_before
       OR requested_expires_at > requested_issued_at + INTERVAL '366 days'
       OR requested_actor_sequences IS NULL
       OR pg_catalog.jsonb_typeof(requested_actor_sequences) NOT IN ('object', 'array')
       OR requested_requirement IS NULL OR pg_catalog.jsonb_typeof(requested_requirement) <> 'object'
       OR requested_capacity_keys IS NULL
       OR (pg_catalog.cardinality(requested_capacity_keys) > 0
           AND pg_catalog.array_ndims(requested_capacity_keys) <> 1)
       OR pg_catalog.cardinality(requested_capacity_keys) > 16
       OR pg_catalog.array_position(requested_capacity_keys, NULL) IS NOT NULL
       OR EXISTS (SELECT 1 FROM pg_catalog.unnest(requested_capacity_keys) candidate
                   WHERE candidate = '' OR pg_catalog.octet_length(candidate) > 512)
       OR requested_protocol_version IS NULL
       OR NOT COALESCE(
           (requested_protocol_version = 1
            AND requested_intent_method IS NULL
            AND requested_intent_path IS NULL
            AND requested_body_sha256 IS NULL)
           OR
           (requested_protocol_version = 2
            AND requested_intent_method IN ('POST', 'PATCH', 'XMPP')
            AND pg_catalog.octet_length(requested_intent_path) BETWEEN 1 AND 512
            AND pg_catalog.left(requested_intent_path, 1) = '/'
            AND pg_catalog.octet_length(requested_body_sha256) = 32
            AND requested_server_nonce IS NOT NULL), FALSE)
       OR (requested_server_nonce IS NOT NULL
           AND (pg_catalog.octet_length(requested_server_nonce) NOT BETWEEN 16 AND 64
                OR requested_server_nonce ~ '[^A-Za-z0-9_-]')) THEN
        RETURN NULL;
    END IF;
    -- The same gate as the issue reservation; the global limit is checked
    -- again under it.
    PERFORM pg_catalog.pg_advisory_xact_lock(5640963765310692929);
    SELECT pg_catalog.count(*) INTO active_count
      FROM abuse_pow_challenges challenge
     WHERE challenge.expires_at > requested_issued_at;
    IF active_count >= 50000 THEN
        RETURN FALSE;
    END IF;
    INSERT INTO abuse_pow_challenges(
        id, action, subject_hash, key_id, prefix, work_factor, not_before, expires_at,
        actor_sequences, requirement, capacity_actor_keys, protocol_version, intent_method,
        intent_path, body_sha256, server_nonce, issued_at)
    VALUES (
        requested_id, requested_action, requested_subject_hash, requested_key_id, requested_prefix,
        requested_work_factor, requested_not_before, requested_expires_at, requested_actor_sequences,
        requested_requirement,
        ARRAY(SELECT DISTINCT candidate COLLATE "C"
                FROM pg_catalog.unnest(requested_capacity_keys) candidate
               ORDER BY 1),
        requested_protocol_version, requested_intent_method, requested_intent_path,
        requested_body_sha256, requested_server_nonce, requested_issued_at)
    ON CONFLICT (id) DO NOTHING;
    RETURN FOUND;
END;
$northstar_abuse_pow_challenge_insert$;

-- Consume a challenge once.
CREATE FUNCTION northstar_abuse_pow_challenge_consume(requested_id UUID)
RETURNS TABLE(
    action TEXT,
    subject_hash BYTEA,
    key_id TEXT,
    prefix TEXT,
    work_factor BIGINT,
    not_before TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    actor_sequences JSONB,
    requirement JSONB,
    protocol_version SMALLINT,
    intent_method TEXT,
    intent_path TEXT,
    body_sha256 BYTEA,
    server_nonce TEXT,
    issued_at TIMESTAMPTZ
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_pow_challenge_consume$
BEGIN
    IF requested_id IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    DELETE FROM abuse_pow_challenges challenge
     WHERE challenge.id = requested_id
    RETURNING challenge.action::TEXT, challenge.subject_hash, challenge.key_id::TEXT,
              challenge.prefix, challenge.work_factor, challenge.not_before,
              challenge.expires_at, challenge.actor_sequences, challenge.requirement,
              challenge.protocol_version, challenge.intent_method::TEXT,
              challenge.intent_path, challenge.body_sha256, challenge.server_nonce,
              challenge.issued_at;
END;
$northstar_abuse_pow_challenge_consume$;

-- Bounded cleanup, one batch per call, as the runtime's statements did.
CREATE FUNCTION northstar_abuse_pow_challenges_delete_expired()
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_pow_challenges_delete_expired$
DECLARE
    deleted BIGINT;
BEGIN
    WITH doomed AS (
        SELECT challenge.ctid AS row_id FROM abuse_pow_challenges challenge
         WHERE challenge.expires_at <= pg_catalog.clock_timestamp()
         ORDER BY challenge.expires_at
         LIMIT 1000
    )
    DELETE FROM abuse_pow_challenges AS target
     USING doomed WHERE target.ctid = doomed.row_id;
    GET DIAGNOSTICS deleted = ROW_COUNT;
    RETURN deleted;
END;
$northstar_abuse_pow_challenges_delete_expired$;

CREATE FUNCTION northstar_abuse_challenge_issue_windows_delete_stale(requested_window_seconds BIGINT)
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_challenge_issue_windows_delete_stale$
DECLARE
    deleted BIGINT;
BEGIN
    IF requested_window_seconds IS NULL OR requested_window_seconds NOT BETWEEN 1 AND 31622400 THEN
        RETURN NULL;
    END IF;
    WITH doomed AS (
        SELECT issue_window_row.ctid AS row_id FROM abuse_challenge_issue_windows issue_window_row
         WHERE issue_window_row.updated_at
               < pg_catalog.clock_timestamp() - requested_window_seconds * INTERVAL '1 second'
         ORDER BY issue_window_row.updated_at
         LIMIT 1000
    )
    DELETE FROM abuse_challenge_issue_windows AS target
     USING doomed WHERE target.ctid = doomed.row_id;
    GET DIAGNOSTICS deleted = ROW_COUNT;
    RETURN deleted;
END;
$northstar_abuse_challenge_issue_windows_delete_stale$;

CREATE FUNCTION northstar_abuse_actor_states_delete_stale(requested_stale_seconds BIGINT)
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_actor_states_delete_stale$
DECLARE
    deleted BIGINT;
BEGIN
    IF requested_stale_seconds IS NULL OR requested_stale_seconds NOT BETWEEN 1 AND 64699430400 THEN
        RETURN NULL;
    END IF;
    WITH doomed AS (
        SELECT state.ctid AS row_id FROM abuse_actor_states state
         WHERE GREATEST(state.last_activity, state.blocked_until)
               < pg_catalog.clock_timestamp() - requested_stale_seconds * INTERVAL '1 second'
         ORDER BY GREATEST(state.last_activity, state.blocked_until)
         LIMIT 1000
    )
    DELETE FROM abuse_actor_states AS target
     USING doomed WHERE target.ctid = doomed.row_id;
    GET DIAGNOSTICS deleted = ROW_COUNT;
    RETURN deleted;
END;
$northstar_abuse_actor_states_delete_stale$;

-- Review fixes for migration 0208.
ALTER FUNCTION northstar_abuse_moderation_purge_eligible(uuid, int8) VOLATILE;

CREATE OR REPLACE FUNCTION northstar_abuse_moderation_purge_candidates(
    retention_days BIGINT,
    batch_size BIGINT
) RETURNS TABLE(id UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_moderation_purge_candidates$
BEGIN
    IF retention_days IS NULL OR retention_days NOT BETWEEN 0 AND 36500
       OR retention_days BETWEEN 1 AND 29
       OR batch_size IS NULL OR batch_size NOT BETWEEN 1 AND 10000 THEN
        RETURN;
    END IF;
    -- The status and resolution filter lets the planner use
    -- abuse_reports_queue_idx; the predicate still checks everything.
    RETURN QUERY
    SELECT report.id
      FROM abuse_reports report
     WHERE report.status IN ('actioned', 'rejected', 'closed')
       AND report.resolved_at IS NOT NULL
       AND northstar_abuse_moderation_purge_eligible(report.id, retention_days)
     ORDER BY report.resolved_at, report.id
     LIMIT batch_size
       FOR UPDATE OF report SKIP LOCKED;
END;
$northstar_abuse_moderation_purge_candidates$;

-- Same two-statement purge as migration 0208, with the 30-day floor.
CREATE OR REPLACE FUNCTION northstar_abuse_moderation_purge_delete(
    retention_days BIGINT,
    requested_reports UUID[]
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_moderation_purge_delete$
DECLARE
    removed BIGINT;
BEGIN
    IF retention_days IS NULL OR retention_days NOT BETWEEN 0 AND 36500
       OR retention_days BETWEEN 1 AND 29
       OR requested_reports IS NULL OR pg_catalog.array_ndims(requested_reports) > 1
       OR pg_catalog.cardinality(requested_reports) > 10000
       OR pg_catalog.array_position(requested_reports, NULL) IS NOT NULL THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM abuse_reports report
      WHERE report.id = ANY(requested_reports)
      ORDER BY report.id
      FOR UPDATE;
    WITH deleted AS (
        DELETE FROM abuse_reports report
         WHERE report.id = ANY(requested_reports)
           AND northstar_abuse_moderation_purge_eligible(report.id, retention_days)
        RETURNING report.id
    ) SELECT pg_catalog.count(*) INTO removed FROM deleted;
    RETURN removed;
END;
$northstar_abuse_moderation_purge_delete$;

DO $pin_abuse_challenge_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'abuse challenge capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_abuse_actor_state_lock_held(text)',
        'northstar_abuse_actor_states_lock(text[],timestamptz)',
        'northstar_abuse_actor_states_persist(text[],timestamptz[],int4[],int4[],timestamptz[],timestamptz[],int8[])',
        'northstar_abuse_challenge_issue_reserve(timestamptz,int8,text[],int4[],int4[],text[],int4[],int4[])',
        'northstar_abuse_pow_challenge_insert(uuid,text,bytea,text,text,int8,timestamptz,timestamptz,jsonb,jsonb,text[],int2,text,text,bytea,text,timestamptz)',
        'northstar_abuse_pow_challenge_consume(uuid)',
        'northstar_abuse_pow_challenges_delete_expired()',
        'northstar_abuse_challenge_issue_windows_delete_stale(int8)',
        'northstar_abuse_actor_states_delete_stale(int8)',
        'northstar_abuse_moderation_purge_eligible(uuid,int8)',
        'northstar_abuse_moderation_purge_candidates(int8,int8)',
        'northstar_abuse_moderation_purge_delete(int8,uuid[])'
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
$pin_abuse_challenge_capabilities$;
