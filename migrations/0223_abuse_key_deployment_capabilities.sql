-- Move the anti-abuse key deployment authority behind capabilities
-- (database role split, anti-abuse and moderation slice four).
--
-- Runtime inserted and updated abuse_key_deployments rows and row-locked
-- them with FOR UPDATE, all with arbitrary SQL, and the history trigger
-- wrote abuse_key_deployment_history as the runtime. A caller with arbitrary
-- runtime SQL could jump the key epoch, swap the current or previous key ID,
-- skip the overlap, end the retirement before its deadline or while durable
-- rows still need the previous key, or write history rows of its own.
--
-- Every write and every row lock on those two tables now goes through one
-- of the SECURITY DEFINER capabilities below, owned by the migration role,
-- with search_path pinned and EXECUTE granted only to runtime by the
-- capability manifest. Runtime keeps SELECT on both tables and loses
-- INSERT, UPDATE and DELETE; the existing triggers still record history and
-- still refuse deletes, now as the migration role.
--
-- Conventions, as in the earlier slices: invalid input returns NULL; an
-- authority or precondition failure returns FALSE (or no row).
--
-- Each capability first takes the same transaction advisory lock the runtime
-- took for the whole reconciliation (4741070036074865761), so a capability
-- called on its own still serializes with every other reconciliation, and
-- then re-checks the one transition the runtime chose against the locked
-- row:
--   * initialize needs no row for the domain;
--   * begin overlap needs a stable row of the previous epoch whose current
--     key is the new previous key;
--   * begin retirement needs the overlap row of this epoch and these keys;
--   * finish overlap needs the retiring row of this epoch and current key,
--     its deadline to have passed, and no live durable row that still names
--     the previous key: the same six reference counts the runtime takes,
--     counted under that same advisory lock.
-- The timestamps are the database clock, as before.
--
-- Runtime still decides which transition a node's configured keys call for
-- and reports the reference counts in its error; readiness stays a plain
-- read.

-- Lock the deployment authority and return the domain's row, if any.
CREATE FUNCTION northstar_abuse_key_deployment_lock(requested_domain TEXT)
RETURNS TABLE (
    epoch BIGINT,
    phase TEXT,
    current_key_id TEXT,
    previous_key_id TEXT,
    retire_not_before TIMESTAMPTZ
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_key_deployment_lock$
BEGIN
    IF requested_domain IS NULL OR requested_domain = ''
       OR pg_catalog.char_length(requested_domain) > 1023 THEN
        RETURN;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(4741070036074865761);
    RETURN QUERY
        SELECT deployment.epoch, deployment.phase, deployment.current_key_id,
               deployment.previous_key_id, deployment.retire_not_before
          FROM abuse_key_deployments deployment
         WHERE deployment.xmpp_domain = requested_domain
           FOR UPDATE;
END;
$northstar_abuse_key_deployment_lock$;

-- Record the first authority row for a domain.
CREATE FUNCTION northstar_abuse_key_deployment_initialize(
    requested_domain TEXT,
    requested_epoch BIGINT,
    requested_current_key_id TEXT,
    requested_previous_key_id TEXT,
    requested_retire_previous BOOLEAN,
    requested_overlap_seconds BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_key_deployment_initialize$
DECLARE
    database_now TIMESTAMPTZ;
    initial_phase TEXT;
BEGIN
    IF requested_domain IS NULL OR requested_domain = ''
       OR pg_catalog.char_length(requested_domain) > 1023
       OR requested_epoch IS NULL OR requested_epoch < 1
       OR requested_current_key_id IS NULL
       OR requested_current_key_id !~ '^[A-Za-z0-9_-]{16}$'
       OR (requested_previous_key_id IS NOT NULL
           AND (requested_previous_key_id !~ '^[A-Za-z0-9_-]{16}$'
                OR requested_previous_key_id = requested_current_key_id))
       OR requested_retire_previous IS NULL
       OR (requested_retire_previous AND requested_previous_key_id IS NULL)
       OR requested_overlap_seconds IS NULL
       OR requested_overlap_seconds NOT BETWEEN 1 AND 3153600000 THEN
        RETURN NULL;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(4741070036074865761);
    IF EXISTS (SELECT 1 FROM abuse_key_deployments deployment
                WHERE deployment.xmpp_domain = requested_domain) THEN
        RETURN FALSE;
    END IF;
    database_now := pg_catalog.clock_timestamp();
    initial_phase := CASE
        WHEN requested_retire_previous THEN 'retiring'
        WHEN requested_previous_key_id IS NOT NULL THEN 'overlap'
        ELSE 'stable'
    END;
    INSERT INTO abuse_key_deployments
        (xmpp_domain, epoch, phase, current_key_id, previous_key_id,
         transition_started_at, retirement_started_at, retire_not_before,
         updated_at)
    VALUES
        (requested_domain, requested_epoch, initial_phase,
         requested_current_key_id, requested_previous_key_id,
         CASE WHEN initial_phase <> 'stable' THEN database_now END,
         CASE WHEN initial_phase = 'retiring' THEN database_now END,
         CASE WHEN initial_phase = 'retiring'
              THEN database_now + requested_overlap_seconds * INTERVAL '1 second' END,
         database_now);
    RETURN TRUE;
END;
$northstar_abuse_key_deployment_initialize$;

-- Begin the rolling overlap of the next epoch.
CREATE FUNCTION northstar_abuse_key_deployment_begin_overlap(
    requested_domain TEXT,
    requested_epoch BIGINT,
    requested_current_key_id TEXT,
    requested_previous_key_id TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_key_deployment_begin_overlap$
DECLARE
    database_now TIMESTAMPTZ;
    changed INTEGER;
BEGIN
    IF requested_domain IS NULL OR requested_domain = ''
       OR pg_catalog.char_length(requested_domain) > 1023
       OR requested_epoch IS NULL OR requested_epoch < 2
       OR requested_current_key_id IS NULL
       OR requested_current_key_id !~ '^[A-Za-z0-9_-]{16}$'
       OR requested_previous_key_id IS NULL
       OR requested_previous_key_id !~ '^[A-Za-z0-9_-]{16}$'
       OR requested_previous_key_id = requested_current_key_id THEN
        RETURN NULL;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(4741070036074865761);
    database_now := pg_catalog.clock_timestamp();
    UPDATE abuse_key_deployments deployment
       SET epoch = requested_epoch,
           phase = 'overlap',
           current_key_id = requested_current_key_id,
           previous_key_id = requested_previous_key_id,
           transition_started_at = database_now,
           retirement_started_at = NULL,
           retire_not_before = NULL,
           updated_at = database_now
     WHERE deployment.xmpp_domain = requested_domain
       AND deployment.phase = 'stable'
       AND deployment.epoch = requested_epoch - 1
       AND deployment.current_key_id = requested_previous_key_id;
    GET DIAGNOSTICS changed = ROW_COUNT;
    RETURN changed = 1;
END;
$northstar_abuse_key_deployment_begin_overlap$;

-- Seal the overlap: previous-generation nodes become unready and the
-- previous key may be retired after the minimum overlap.
CREATE FUNCTION northstar_abuse_key_deployment_begin_retirement(
    requested_domain TEXT,
    requested_epoch BIGINT,
    requested_current_key_id TEXT,
    requested_previous_key_id TEXT,
    requested_overlap_seconds BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_key_deployment_begin_retirement$
DECLARE
    database_now TIMESTAMPTZ;
    changed INTEGER;
BEGIN
    IF requested_domain IS NULL OR requested_domain = ''
       OR pg_catalog.char_length(requested_domain) > 1023
       OR requested_epoch IS NULL OR requested_epoch < 1
       OR requested_current_key_id IS NULL
       OR requested_current_key_id !~ '^[A-Za-z0-9_-]{16}$'
       OR requested_previous_key_id IS NULL
       OR requested_previous_key_id !~ '^[A-Za-z0-9_-]{16}$'
       OR requested_overlap_seconds IS NULL
       OR requested_overlap_seconds NOT BETWEEN 1 AND 3153600000 THEN
        RETURN NULL;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(4741070036074865761);
    database_now := pg_catalog.clock_timestamp();
    UPDATE abuse_key_deployments deployment
       SET phase = 'retiring',
           retirement_started_at = database_now,
           retire_not_before = database_now + requested_overlap_seconds * INTERVAL '1 second',
           updated_at = database_now
     WHERE deployment.xmpp_domain = requested_domain
       AND deployment.phase = 'overlap'
       AND deployment.epoch = requested_epoch
       AND deployment.current_key_id = requested_current_key_id
       AND deployment.previous_key_id = requested_previous_key_id;
    GET DIAGNOSTICS changed = ROW_COUNT;
    RETURN changed = 1;
END;
$northstar_abuse_key_deployment_begin_retirement$;

-- Retire the previous key once its deadline has passed and no live durable
-- row still needs it.
CREATE FUNCTION northstar_abuse_key_deployment_finish_overlap(
    requested_domain TEXT,
    requested_epoch BIGINT,
    requested_current_key_id TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_key_deployment_finish_overlap$
DECLARE
    database_now TIMESTAMPTZ;
    retiring abuse_key_deployments%ROWTYPE;
    references_left BIGINT;
BEGIN
    IF requested_domain IS NULL OR requested_domain = ''
       OR pg_catalog.char_length(requested_domain) > 1023
       OR requested_epoch IS NULL OR requested_epoch < 1
       OR requested_current_key_id IS NULL
       OR requested_current_key_id !~ '^[A-Za-z0-9_-]{16}$' THEN
        RETURN NULL;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(4741070036074865761);
    SELECT deployment.* INTO retiring
      FROM abuse_key_deployments deployment
     WHERE deployment.xmpp_domain = requested_domain
       FOR UPDATE;
    database_now := pg_catalog.clock_timestamp();
    IF NOT FOUND
       OR retiring.phase <> 'retiring'
       OR retiring.epoch <> requested_epoch
       OR retiring.current_key_id <> requested_current_key_id
       OR retiring.retire_not_before > database_now THEN
        RETURN FALSE;
    END IF;
    -- The runtime's reference fence, counted under the same advisory lock.
    SELECT (SELECT pg_catalog.count(*) FROM abuse_pow_challenges challenge
             WHERE challenge.key_id = retiring.previous_key_id
               AND challenge.expires_at > database_now)
         + (SELECT pg_catalog.count(*) FROM abuse_message_admissions admission
             WHERE admission.key_id = retiring.previous_key_id
               AND admission.expires_at > database_now)
         + (SELECT pg_catalog.count(*) FROM offline_message_admissions offline
             WHERE offline.payload_key_id = retiring.previous_key_id
               AND (offline.offline_message_id IS NOT NULL
                    OR offline.expires_at IS NULL OR offline.expires_at > database_now))
         + (SELECT pg_catalog.count(*) FROM personal_message_admissions personal
             WHERE personal.payload_key_id = retiring.previous_key_id)
         + (SELECT pg_catalog.count(*) FROM personal_retraction_intents retraction
             WHERE retraction.semantic_key_id = retiring.previous_key_id
                OR retraction.c2s_projection_key_id = retiring.previous_key_id
                OR retraction.owner_projection_key_id = retiring.previous_key_id)
         + (SELECT pg_catalog.count(*) FROM mix_business_intents business
             WHERE business.semantic_key_id = retiring.previous_key_id
               AND business.expires_at > database_now)
      INTO references_left;
    IF references_left <> 0 THEN
        RETURN FALSE;
    END IF;
    UPDATE abuse_key_deployments deployment
       SET phase = 'stable',
           previous_key_id = NULL,
           transition_started_at = NULL,
           retirement_started_at = NULL,
           retire_not_before = NULL,
           updated_at = database_now
     WHERE deployment.xmpp_domain = requested_domain;
    RETURN TRUE;
END;
$northstar_abuse_key_deployment_finish_overlap$;

DO $pin_abuse_key_deployment_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'abuse key deployment capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_abuse_key_deployment_lock(text)',
        'northstar_abuse_key_deployment_initialize(text,int8,text,text,bool,int8)',
        'northstar_abuse_key_deployment_begin_overlap(text,int8,text,text)',
        'northstar_abuse_key_deployment_begin_retirement(text,int8,text,text,int8)',
        'northstar_abuse_key_deployment_finish_overlap(text,int8,text)'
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
$pin_abuse_key_deployment_capabilities$;
