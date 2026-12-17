-- Move hosted MIX business-intent replay, federated MIX IQ results and MIX
-- source retraction facts behind capabilities (database role split, MIX
-- slice four, second part).
--
-- Runtime wrote mix_business_intents and mix_federated_iq_results with
-- arbitrary SQL, share-locked replay intents with FOR SHARE, and inserted
-- mix_source_retractions directly. A caller with arbitrary runtime SQL could
-- forge or delete a replay commitment so that a retried client message or
-- retraction executes twice or returns another outcome, forge or delete a
-- journaled federated IQ result so that a remote retry replays bytes that
-- were never computed or runs the mutation again, and record a source
-- retraction for a message without the exclusive source locks, racing the
-- primary-retraction choice.
--
-- Every write and every row lock on those three tables now goes through one
-- of the SECURITY DEFINER capabilities below, owned by the migration role,
-- with search_path pinned and EXECUTE granted only to runtime by the
-- capability manifest. Runtime keeps SELECT on the three tables and loses
-- INSERT, UPDATE and DELETE.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an
-- empty set for a table result); an authority or precondition failure
-- returns FALSE or an empty set.
--
-- Invariants the capabilities add over the statements they replace:
--   * a replay intent is admitted only for an existing channel, after the
--     expired intent of the same key is removed, and an existing live intent
--     is returned share-locked instead of being replaced;
--   * a federated IQ result key is always taken under the same transaction
--     advisory lock the runtime took, both when it is read for replay and
--     when the result is journaled, and an existing result is never
--     replaced;
--   * a source retraction is recorded only while this transaction holds the
--     exclusive source locks of both the target and the action, so the
--     first-for-target choice stays serialized.
--
-- Runtime still runs the same checks before it calls these capabilities, so
-- it can tell the caller which check failed.

-- Share-lock a live replay intent. Returns the intent, or an empty set when
-- there is none or the input is invalid.
CREATE FUNCTION northstar_mix_business_intent_lock(
    requested_channel UUID,
    requested_actor TEXT,
    requested_operation TEXT,
    requested_client TEXT
) RETURNS TABLE (
    authoritative_id UUID,
    semantic_key_id TEXT,
    semantic_mac BYTEA,
    target_id UUID
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_business_intent_lock$
#variable_conflict use_column
BEGIN
    IF requested_channel IS NULL OR requested_actor IS NULL
       OR requested_operation IS NULL
       OR requested_operation NOT IN ('message', 'retraction')
       OR requested_client IS NULL
       OR pg_catalog.octet_length(requested_client) NOT BETWEEN 1 AND 1024 THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT intent.authoritative_id, intent.semantic_key_id::TEXT,
           intent.semantic_mac, intent.target_id
      FROM mix_business_intents intent
     WHERE intent.channel_id = requested_channel
       AND intent.actor_jid = requested_actor
       AND intent.client_id = requested_client
       AND intent.operation = requested_operation
       AND intent.expires_at > pg_catalog.clock_timestamp()
       FOR SHARE OF intent;
END;
$northstar_mix_business_intent_lock$;

-- Admit a replay intent. Returns one row: admitted TRUE with the new intent,
-- or admitted FALSE with the existing intent of the same key, share-locked.
-- Returns an empty set for invalid input or an unknown channel.
CREATE FUNCTION northstar_mix_business_intent_admit(
    requested_channel UUID,
    requested_actor TEXT,
    requested_operation TEXT,
    requested_client TEXT,
    requested_key_id TEXT,
    requested_mac BYTEA,
    requested_authoritative UUID,
    requested_target UUID
) RETURNS TABLE (
    admitted BOOLEAN,
    authoritative_id UUID,
    semantic_key_id TEXT,
    semantic_mac BYTEA,
    target_id UUID
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_business_intent_admit$
#variable_conflict use_column
DECLARE
    created BIGINT;
BEGIN
    IF requested_channel IS NULL OR requested_actor IS NULL
       OR pg_catalog.octet_length(requested_actor) NOT BETWEEN 3 AND 3071
       OR requested_actor <> pg_catalog.lower(requested_actor)
       OR pg_catalog.strpos(requested_actor, '@') <= 1
       OR pg_catalog.strpos(requested_actor, '/') <> 0
       OR requested_operation IS NULL
       OR requested_operation NOT IN ('message', 'retraction')
       OR requested_client IS NULL
       OR pg_catalog.octet_length(requested_client) NOT BETWEEN 1 AND 1024
       OR requested_key_id IS NULL
       OR requested_key_id !~ '^[A-Za-z0-9_-]{16}$'
       OR requested_mac IS NULL OR pg_catalog.octet_length(requested_mac) <> 32
       OR requested_authoritative IS NULL
       OR (requested_operation = 'message') IS DISTINCT FROM (requested_target IS NULL) THEN
        RETURN;
    END IF;
    PERFORM 1 FROM mix_channels channel
      WHERE channel.id = requested_channel
        FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    DELETE FROM mix_business_intents intent
     WHERE intent.channel_id = requested_channel
       AND intent.actor_jid = requested_actor
       AND intent.client_id = requested_client
       AND intent.operation = requested_operation
       AND intent.expires_at <= pg_catalog.clock_timestamp();
    INSERT INTO mix_business_intents(
        channel_id, actor_jid, client_id, operation, semantic_key_id,
        semantic_mac, authoritative_id, target_id
    ) VALUES (
        requested_channel, requested_actor, requested_client, requested_operation,
        requested_key_id, requested_mac, requested_authoritative, requested_target
    )
    ON CONFLICT (channel_id, actor_jid, client_id, operation) DO NOTHING;
    GET DIAGNOSTICS created = ROW_COUNT;
    IF created = 1 THEN
        RETURN QUERY SELECT TRUE, requested_authoritative, requested_key_id,
                            requested_mac, requested_target;
        RETURN;
    END IF;
    RETURN QUERY
    SELECT FALSE, intent.authoritative_id, intent.semantic_key_id::TEXT,
           intent.semantic_mac, intent.target_id
      FROM mix_business_intents intent
     WHERE intent.channel_id = requested_channel
       AND intent.actor_jid = requested_actor
       AND intent.client_id = requested_client
       AND intent.operation = requested_operation
       FOR SHARE OF intent;
END;
$northstar_mix_business_intent_admit$;

-- Remove up to the given number of expired replay intents, skipping rows a
-- live admission holds. Returns the number removed, or NULL for a limit
-- outside 1..2,048.
CREATE FUNCTION northstar_mix_business_intents_prune(
    requested_limit BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_business_intents_prune$
DECLARE
    removed BIGINT;
BEGIN
    IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 2048 THEN
        RETURN NULL;
    END IF;
    WITH expired AS (
        SELECT intent.channel_id, intent.actor_jid, intent.client_id, intent.operation
          FROM mix_business_intents intent
         WHERE intent.expires_at <= pg_catalog.clock_timestamp()
         ORDER BY intent.expires_at, intent.channel_id, intent.actor_jid,
                  intent.client_id, intent.operation
         LIMIT requested_limit
           FOR UPDATE OF intent SKIP LOCKED
    )
    DELETE FROM mix_business_intents intent
     USING expired
     WHERE intent.channel_id = expired.channel_id
       AND intent.actor_jid = expired.actor_jid
       AND intent.client_id = expired.client_id
       AND intent.operation = expired.operation;
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END;
$northstar_mix_business_intents_prune$;

-- Take a federated IQ result key: the transaction advisory lock the runtime
-- took, then remove an expired result of that key. Returns one row: found
-- FALSE on a miss, or found TRUE with the journaled digest and response.
-- Returns an empty set for invalid input.
CREATE FUNCTION northstar_mix_federated_iq_result_lock(
    requested_domain TEXT,
    requested_actor TEXT,
    requested_id TEXT
) RETURNS TABLE (found BOOLEAN, request_digest BYTEA, response TEXT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_federated_iq_result_lock$
#variable_conflict use_column
BEGIN
    IF requested_domain IS NULL
       OR pg_catalog.octet_length(requested_domain) NOT BETWEEN 1 AND 1023
       OR requested_actor IS NULL
       OR pg_catalog.octet_length(requested_actor) NOT BETWEEN 3 AND 3071
       OR requested_id IS NULL
       OR pg_catalog.octet_length(requested_id) NOT BETWEEN 1 AND 1024 THEN
        RETURN;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            requested_domain || E'\n' || requested_actor || E'\n' || requested_id, 0));
    DELETE FROM mix_federated_iq_results result
     WHERE result.authenticated_domain = requested_domain
       AND result.actor_jid = requested_actor
       AND result.request_id = requested_id
       AND result.expires_at <= pg_catalog.clock_timestamp();
    RETURN QUERY
    SELECT TRUE, result.request_digest, result.response
      FROM mix_federated_iq_results result
     WHERE result.authenticated_domain = requested_domain
       AND result.actor_jid = requested_actor
       AND result.request_id = requested_id;
    IF NOT FOUND THEN
        RETURN QUERY SELECT FALSE, NULL::BYTEA, NULL::TEXT;
    END IF;
END;
$northstar_mix_federated_iq_result_lock$;

-- Journal a federated IQ result under its key lock (taken again here, so a
-- caller that skipped the read still serializes). Returns TRUE when the
-- result was stored, FALSE when the key already has a result, and NULL for
-- invalid input.
CREATE FUNCTION northstar_mix_federated_iq_result_insert(
    requested_domain TEXT,
    requested_actor TEXT,
    requested_id TEXT,
    requested_digest BYTEA,
    requested_response TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_federated_iq_result_insert$
DECLARE
    created BIGINT;
BEGIN
    IF requested_domain IS NULL
       OR pg_catalog.octet_length(requested_domain) NOT BETWEEN 1 AND 1023
       OR requested_domain <> pg_catalog.lower(requested_domain)
       OR pg_catalog.strpos(requested_domain, '@') <> 0
       OR pg_catalog.strpos(requested_domain, '/') <> 0
       OR requested_actor IS NULL
       OR pg_catalog.octet_length(requested_actor) NOT BETWEEN 3 AND 3071
       OR pg_catalog.strpos(requested_actor, '@') <= 1
       OR requested_id IS NULL
       OR pg_catalog.octet_length(requested_id) NOT BETWEEN 1 AND 1024
       OR requested_digest IS NULL OR pg_catalog.octet_length(requested_digest) <> 32
       OR requested_response IS NULL
       OR pg_catalog.octet_length(requested_response) NOT BETWEEN 1 AND 2097152 THEN
        RETURN NULL;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            requested_domain || E'\n' || requested_actor || E'\n' || requested_id, 0));
    INSERT INTO mix_federated_iq_results(
        authenticated_domain, actor_jid, request_id, request_digest, response
    ) VALUES (
        requested_domain, requested_actor, requested_id, requested_digest, requested_response
    )
    ON CONFLICT (authenticated_domain, actor_jid, request_id) DO NOTHING;
    GET DIAGNOSTICS created = ROW_COUNT;
    RETURN created = 1;
END;
$northstar_mix_federated_iq_result_insert$;

-- Remove up to the given number of expired federated IQ results, skipping
-- rows another transaction holds. Returns the number removed, or NULL for a
-- limit outside 1..2,048.
CREATE FUNCTION northstar_mix_federated_iq_results_prune(
    requested_limit BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_federated_iq_results_prune$
DECLARE
    removed BIGINT;
BEGIN
    IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 2048 THEN
        RETURN NULL;
    END IF;
    WITH expired AS (
        SELECT result.authenticated_domain, result.actor_jid, result.request_id
          FROM mix_federated_iq_results result
         WHERE result.expires_at <= pg_catalog.clock_timestamp()
         ORDER BY result.expires_at, result.authenticated_domain,
                  result.actor_jid, result.request_id
         LIMIT requested_limit
           FOR UPDATE OF result SKIP LOCKED
    )
    DELETE FROM mix_federated_iq_results result
     USING expired
     WHERE result.authenticated_domain = expired.authenticated_domain
       AND result.actor_jid = expired.actor_jid
       AND result.request_id = expired.request_id;
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END;
$northstar_mix_federated_iq_results_prune$;

-- Record a MIX source retraction fact. The caller must already hold the
-- exclusive source lock (the two-key transaction advisory lock on this
-- table's oid and hashtext(channel || ':' || id)) of both the target and the
-- action. Returns TRUE when the action is bound to this target and
-- participant (newly or already), FALSE when the locks are not held or the
-- action is bound to another target or participant, and NULL for invalid
-- input.
CREATE FUNCTION northstar_mix_source_retraction_record(
    requested_channel TEXT,
    requested_target UUID,
    requested_action UUID,
    requested_participant TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_source_retraction_record$
DECLARE
    relation_key pg_catalog.int4;
    held_count BIGINT;
    bound_target UUID;
    bound_participant TEXT;
BEGIN
    IF requested_channel IS NULL
       OR pg_catalog.octet_length(requested_channel) NOT BETWEEN 3 AND 1277
       OR pg_catalog.strpos(requested_channel, '@') <= 1
       OR pg_catalog.strpos(requested_channel, '/') <> 0
       OR requested_target IS NULL OR requested_action IS NULL
       OR requested_target = requested_action
       OR requested_participant IS NULL
       OR pg_catalog.octet_length(requested_participant) NOT BETWEEN 1 AND 1023
       OR pg_catalog.strpos(requested_participant, '@') <> 0
       OR pg_catalog.strpos(requested_participant, '/') <> 0
       OR pg_catalog.strpos(requested_participant, '#') <> 0 THEN
        RETURN NULL;
    END IF;
    relation_key := ('mix_source_retractions'::pg_catalog.regclass)::pg_catalog.oid::pg_catalog.int4;
    SELECT pg_catalog.count(DISTINCT wanted.lock_key) INTO held_count
      FROM (VALUES
              (pg_catalog.hashtext(requested_channel || ':' || requested_target::pg_catalog.text)),
              (pg_catalog.hashtext(requested_channel || ':' || requested_action::pg_catalog.text))
           ) AS wanted(lock_key)
      JOIN pg_catalog.pg_locks held
        ON held.locktype = 'advisory'
       AND held.pid = pg_catalog.pg_backend_pid()
       AND held.granted
       AND held.mode = 'ExclusiveLock'
       AND held.database = (SELECT database.oid FROM pg_catalog.pg_database database
                             WHERE database.datname = pg_catalog.current_database())
       AND held.objsubid = 2
       AND held.classid = (relation_key::pg_catalog.int8 & 4294967295)::pg_catalog.oid
       AND held.objid = (wanted.lock_key::pg_catalog.int8 & 4294967295)::pg_catalog.oid;
    IF held_count <> (SELECT pg_catalog.count(DISTINCT key.lock_key)
                        FROM (VALUES
                                (pg_catalog.hashtext(requested_channel || ':' || requested_target::pg_catalog.text)),
                                (pg_catalog.hashtext(requested_channel || ':' || requested_action::pg_catalog.text))
                             ) AS key(lock_key)) THEN
        RETURN FALSE;
    END IF;
    INSERT INTO mix_source_retractions(
        source_by, target_stanza_id, action_stanza_id, source_participant, first_for_target
    )
    SELECT requested_channel, requested_target, requested_action, requested_participant,
           NOT EXISTS (
               SELECT 1 FROM mix_source_retractions fact
                WHERE fact.source_by = requested_channel
                  AND fact.target_stanza_id = requested_target
                  AND fact.first_for_target
           )
    ON CONFLICT (source_by, action_stanza_id) DO NOTHING;
    SELECT fact.target_stanza_id, fact.source_participant
      INTO bound_target, bound_participant
      FROM mix_source_retractions fact
     WHERE fact.source_by = requested_channel
       AND fact.action_stanza_id = requested_action;
    RETURN FOUND
       AND bound_target = requested_target
       AND bound_participant = requested_participant;
END;
$northstar_mix_source_retraction_record$;

DO $pin_mix_replay_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'MIX replay capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_mix_business_intent_lock(uuid,text,text,text)',
        'northstar_mix_business_intent_admit(uuid,text,text,text,text,bytea,uuid,uuid)',
        'northstar_mix_business_intents_prune(int8)',
        'northstar_mix_federated_iq_result_lock(text,text,text)',
        'northstar_mix_federated_iq_result_insert(text,text,text,bytea,text)',
        'northstar_mix_federated_iq_results_prune(int8)',
        'northstar_mix_source_retraction_record(text,uuid,uuid,text)'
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
$pin_mix_replay_capabilities$;
