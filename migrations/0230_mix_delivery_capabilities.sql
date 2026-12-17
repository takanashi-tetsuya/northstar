-- Move the hosted MIX delivery queue (events, recipient sequences, the
-- capacity ledger, dead letters and remote-node hand-off fences) behind
-- capabilities (database role split, MIX slice four).
--
-- Runtime wrote mix_delivery_events, mix_delivery_recipient_sequences,
-- mix_delivery_capacity, mix_delivery_dead_letters and
-- mix_cluster_delivery_fences with arbitrary SQL and row-locked them with
-- FOR UPDATE. A caller with arbitrary runtime SQL could rewrite the capacity
-- ledger and bypass the outbox limits, reuse or rewind a recipient's
-- delivery sequence, rewrite a queued stanza, drop or forge dead letters,
-- requeue a dead letter without charging capacity, and create or remove a
-- remote-node hand-off fence for a delivery it does not lease.
--
-- Every write and every row lock on those five tables now goes through one
-- of the SECURITY DEFINER capabilities below, owned by the migration role,
-- with search_path pinned and EXECUTE granted only to runtime by the
-- capability manifest. Runtime keeps SELECT on the five tables and loses
-- INSERT, UPDATE and DELETE.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an
-- empty set for a table result); an authority or precondition failure
-- returns FALSE or an empty set.
--
-- Invariants the capabilities add over the statements they replace:
--   * every producer write (event, sequence allocation, capacity
--     reservation, dead-letter requeue) takes the schema-local admission
--     fence, the same transaction-level advisory lock runtime takes first in
--     every producer transaction, so the capacity check is serialized with
--     every other admission even for a caller that skipped the fence;
--   * the capacity limits (100,000 queued rows and 256 MiB) are checked in
--     the same call that charges the ledger, after folding the release
--     journal, and a refused reservation changes nothing;
--   * a recipient sequence only moves forward and is allocated once per
--     recipient per call;
--   * a dead letter is recorded only for the exact leased recipient, which
--     the same call removes, and the journal stays at 10,000 entries;
--   * a requeue charges the recipient and, when it recreates the event, the
--     template, allocates a fresh tail sequence and only then removes the
--     dead letter;
--   * empty events and sequences are removed only after a fresh READ
--     COMMITTED recheck while their rows are locked;
--   * a hand-off fence is created only for the recipient lease it names,
--     and consumed, replaced or released only with the exact lease token.
--
-- Runtime still runs the same checks before it calls these capabilities, so
-- it can tell the caller which check failed.

-- Store one delivery event (the shared stanza template). Returns TRUE when
-- the event was created, FALSE when an event with the same id exists, and
-- NULL for invalid input.
CREATE FUNCTION northstar_mix_delivery_event_insert(
    requested_event UUID,
    requested_channel UUID,
    requested_channel_jid TEXT,
    requested_template TEXT,
    requested_stanza_id UUID,
    requested_archive BOOLEAN,
    requested_encrypted BOOLEAN
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_delivery_event_insert$
DECLARE
    created BIGINT;
BEGIN
    IF requested_event IS NULL OR requested_channel IS NULL
       OR requested_channel_jid IS NULL
       OR pg_catalog.octet_length(requested_channel_jid) NOT BETWEEN 3 AND 3071
       OR requested_template IS NULL
       OR pg_catalog.octet_length(requested_template) NOT BETWEEN 1 AND 2097152
       OR requested_archive IS NULL OR requested_encrypted IS NULL
       OR requested_archive IS DISTINCT FROM (requested_stanza_id IS NOT NULL) THEN
        RETURN NULL;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            'mix-delivery-capacity-v3:' ||
            ('mix_delivery_capacity'::pg_catalog.regclass)::pg_catalog.oid::pg_catalog.text,
            0));
    INSERT INTO mix_delivery_events(
        event_id,channel_id,channel_jid,stanza_template,authoritative_stanza_id,archive,encrypted
    ) VALUES (
        requested_event,requested_channel,requested_channel_jid,requested_template,
        requested_stanza_id,requested_archive,requested_encrypted
    )
    ON CONFLICT (event_id) DO NOTHING;
    GET DIAGNOSTICS created = ROW_COUNT;
    RETURN created = 1;
END;
$northstar_mix_delivery_event_insert$;

-- Allocate the next delivery sequence of each distinct recipient, in
-- canonical JID order (the producer lock order). Returns one row per
-- recipient, or an empty set for invalid input (more than 5,000 recipients,
-- a missing or malformed address, or a duplicate).
CREATE FUNCTION northstar_mix_delivery_sequences_allocate(
    requested_jids TEXT[]
) RETURNS TABLE (recipient_jid TEXT, delivery_sequence BIGINT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_delivery_sequences_allocate$
#variable_conflict use_column
BEGIN
    IF requested_jids IS NULL
       OR pg_catalog.cardinality(requested_jids) NOT BETWEEN 1 AND 5000
       OR EXISTS (
           SELECT 1 FROM pg_catalog.unnest(requested_jids) AS supplied(jid)
            WHERE supplied.jid IS NULL
               OR pg_catalog.octet_length(supplied.jid) NOT BETWEEN 3 AND 3071
       )
       OR (SELECT pg_catalog.count(DISTINCT supplied.jid)
             FROM pg_catalog.unnest(requested_jids) AS supplied(jid))
          <> pg_catalog.cardinality(requested_jids) THEN
        RETURN;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            'mix-delivery-capacity-v3:' ||
            ('mix_delivery_capacity'::pg_catalog.regclass)::pg_catalog.oid::pg_catalog.text,
            0));
    RETURN QUERY
    INSERT INTO mix_delivery_recipient_sequences AS authority(recipient_jid,next_sequence)
    SELECT supplied.jid, 2
      FROM pg_catalog.unnest(requested_jids) AS supplied(jid)
     ORDER BY supplied.jid
    ON CONFLICT (recipient_jid) DO UPDATE
       SET next_sequence = authority.next_sequence + 1
    RETURNING authority.recipient_jid::TEXT, authority.next_sequence - 1;
END;
$northstar_mix_delivery_sequences_allocate$;

-- Charge the capacity ledger. Takes the admission fence, folds the release
-- journal, and charges the per-bucket deltas only when the totals stay
-- within 100,000 rows and 268,435,456 bytes. Returns TRUE when charged,
-- FALSE when the outbox is full (nothing is charged), and NULL for invalid
-- input. A missing ledger bucket is ledger corruption and raises.
CREATE FUNCTION northstar_mix_delivery_capacity_reserve(
    requested_buckets SMALLINT[],
    requested_rows BIGINT[],
    requested_bytes BIGINT[]
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_delivery_capacity_reserve$
DECLARE
    bucket_count INTEGER;
    queued_rows NUMERIC;
    queued_bytes NUMERIC;
    added_rows NUMERIC;
    added_bytes NUMERIC;
    updated BIGINT;
BEGIN
    bucket_count := pg_catalog.cardinality(requested_buckets);
    IF requested_buckets IS NULL OR requested_rows IS NULL OR requested_bytes IS NULL
       OR bucket_count NOT BETWEEN 1 AND 64
       OR pg_catalog.cardinality(requested_rows) <> bucket_count
       OR pg_catalog.cardinality(requested_bytes) <> bucket_count
       OR EXISTS (
           SELECT 1
             FROM ROWS FROM (pg_catalog.unnest(requested_buckets), pg_catalog.unnest(requested_rows),
                            pg_catalog.unnest(requested_bytes))
                  AS delta(bucket, row_delta, byte_delta)
            WHERE delta.bucket IS NULL OR delta.bucket NOT BETWEEN 0 AND 63
               OR delta.row_delta IS NULL OR delta.row_delta < 0
               OR delta.byte_delta IS NULL OR delta.byte_delta < 0
       )
       OR (SELECT pg_catalog.count(DISTINCT supplied.bucket)
             FROM pg_catalog.unnest(requested_buckets) AS supplied(bucket))
          <> bucket_count THEN
        RETURN NULL;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            'mix-delivery-capacity-v3:' ||
            ('mix_delivery_capacity'::pg_catalog.regclass)::pg_catalog.oid::pg_catalog.text,
            0));
    PERFORM northstar_mix_delivery_capacity_drain();
    SELECT COALESCE(pg_catalog.sum(capacity.queued_rows), 0),
           COALESCE(pg_catalog.sum(capacity.queued_bytes), 0)
      INTO queued_rows, queued_bytes
      FROM mix_delivery_capacity capacity;
    SELECT pg_catalog.sum(delta.row_delta), pg_catalog.sum(delta.byte_delta)
      INTO added_rows, added_bytes
      FROM ROWS FROM (pg_catalog.unnest(requested_rows), pg_catalog.unnest(requested_bytes)) AS delta(row_delta, byte_delta);
    IF queued_rows + added_rows > 100000
       OR queued_bytes + added_bytes > 268435456 THEN
        RETURN FALSE;
    END IF;
    UPDATE mix_delivery_capacity capacity
       SET queued_rows = capacity.queued_rows + delta.row_delta,
           queued_bytes = capacity.queued_bytes + delta.byte_delta,
           updated_at = pg_catalog.clock_timestamp()
      FROM ROWS FROM (pg_catalog.unnest(requested_buckets), pg_catalog.unnest(requested_rows),
                            pg_catalog.unnest(requested_bytes))
           AS delta(bucket, row_delta, byte_delta)
     WHERE capacity.bucket = delta.bucket;
    GET DIAGNOSTICS updated = ROW_COUNT;
    IF updated <> bucket_count THEN
        RAISE EXCEPTION 'MIX delivery capacity ledger is incomplete'
            USING ERRCODE = '55000';
    END IF;
    RETURN TRUE;
END;
$northstar_mix_delivery_capacity_reserve$;

-- Record the dead letter of one exact leased recipient and remove that
-- recipient, then trim the journal to its newest 10,000 entries. Returns
-- TRUE when moved, FALSE when the lease no longer matches (or the recipient
-- already has a dead letter), and NULL for invalid input.
CREATE FUNCTION northstar_mix_delivery_dead_letter_move(
    requested_delivery UUID,
    requested_token UUID,
    requested_reason TEXT,
    requested_error TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_delivery_dead_letter_move$
DECLARE
    inserted BIGINT;
BEGIN
    IF requested_delivery IS NULL OR requested_token IS NULL
       OR requested_reason IS NULL
       OR pg_catalog.octet_length(requested_reason) NOT BETWEEN 1 AND 64
       OR requested_error IS NULL THEN
        RETURN NULL;
    END IF;
    INSERT INTO mix_delivery_dead_letters(
        dead_letter_id,delivery_id,event_id,channel_id,channel_jid,
        recipient_participant_id,recipient_jid,delivery_sequence,recipient_local_user_id,
        stanza_template,authoritative_stanza_id,archive,encrypted,
        attempt_count,terminal_reason,last_error,
        original_created_at,original_expires_at
    )
    SELECT pg_catalog.gen_random_uuid(),recipient.delivery_id,event.event_id,
           event.channel_id,event.channel_jid,
           recipient.recipient_participant_id,recipient.recipient_jid,
           recipient.delivery_sequence,recipient.recipient_local_user_id,event.stanza_template,
           event.authoritative_stanza_id,event.archive,event.encrypted,
           recipient.attempt_count,requested_reason,pg_catalog.left(requested_error,2048),
           recipient.created_at,event.expires_at
      FROM mix_delivery_recipients recipient
      JOIN mix_delivery_events event ON event.event_id = recipient.event_id
     WHERE recipient.delivery_id = requested_delivery
       AND recipient.lease_token = requested_token
    ON CONFLICT (delivery_id) DO NOTHING;
    GET DIAGNOSTICS inserted = ROW_COUNT;
    IF inserted <> 1 THEN
        RETURN FALSE;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM northstar_mix_delivery_remove(requested_delivery, requested_token)
    ) THEN
        RAISE EXCEPTION 'MIX dead-letter projection lost its delivery fence'
            USING ERRCODE = '40001';
    END IF;
    DELETE FROM mix_delivery_dead_letters dead
     WHERE dead.dead_letter_id IN (
         SELECT newest.dead_letter_id FROM mix_delivery_dead_letters newest
          ORDER BY newest.failed_at DESC, newest.dead_letter_id DESC
         OFFSET 10000
     );
    RETURN TRUE;
END;
$northstar_mix_delivery_dead_letter_move$;

-- Requeue one dead letter at its recipient's queue tail. Takes the
-- admission fence, locks the dead letter and the event it names, and
-- charges capacity before writing anything. Returns 'requeued', 'missing'
-- (no such dead letter), 'conflict' (a queued event with that id has a
-- different identity), 'capacity' (the outbox is full; nothing is written),
-- or NULL for invalid input.
CREATE FUNCTION northstar_mix_delivery_dead_letter_requeue(
    requested_dead_letter UUID
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_delivery_dead_letter_requeue$
DECLARE
    letter mix_delivery_dead_letters%ROWTYPE;
    existing mix_delivery_events%ROWTYPE;
    event_exists BOOLEAN;
    recipient_bucket SMALLINT;
    template_bucket SMALLINT;
    recipient_bytes BIGINT;
    template_bytes BIGINT;
    charged BOOLEAN;
    allocated BIGINT;
    inserted BIGINT;
BEGIN
    IF requested_dead_letter IS NULL THEN
        RETURN NULL;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            'mix-delivery-capacity-v3:' ||
            ('mix_delivery_capacity'::pg_catalog.regclass)::pg_catalog.oid::pg_catalog.text,
            0));
    SELECT dead.* INTO letter
      FROM mix_delivery_dead_letters dead
     WHERE dead.dead_letter_id = requested_dead_letter
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'missing';
    END IF;
    -- Every event insert takes the admission fence this call holds, so an
    -- event that is absent now stays absent until this call creates it, and
    -- the row lock keeps garbage collection away from one that exists.
    SELECT event.* INTO existing
      FROM mix_delivery_events event
     WHERE event.event_id = letter.event_id
     FOR UPDATE;
    event_exists := FOUND;
    IF event_exists AND (
           existing.channel_id IS DISTINCT FROM letter.channel_id
        OR existing.channel_jid IS DISTINCT FROM letter.channel_jid
        OR existing.stanza_template IS DISTINCT FROM letter.stanza_template
        OR existing.authoritative_stanza_id IS DISTINCT FROM letter.authoritative_stanza_id
        OR existing.archive IS DISTINCT FROM letter.archive
        OR existing.encrypted IS DISTINCT FROM letter.encrypted) THEN
        RETURN 'conflict';
    END IF;
    recipient_bucket := (pg_catalog.get_byte(pg_catalog.uuid_send(letter.delivery_id), 0) % 64)::SMALLINT;
    template_bucket := (pg_catalog.get_byte(pg_catalog.uuid_send(letter.event_id), 0) % 64)::SMALLINT;
    recipient_bytes := pg_catalog.octet_length(letter.recipient_jid) + 128;
    template_bytes := CASE WHEN event_exists THEN 0
                           ELSE pg_catalog.octet_length(letter.stanza_template) END;
    IF template_bytes > 0 AND template_bucket <> recipient_bucket THEN
        charged := northstar_mix_delivery_capacity_reserve(
            ARRAY[recipient_bucket, template_bucket],
            ARRAY[1, 0]::BIGINT[],
            ARRAY[recipient_bytes, template_bytes]);
    ELSE
        charged := northstar_mix_delivery_capacity_reserve(
            ARRAY[recipient_bucket],
            ARRAY[1]::BIGINT[],
            ARRAY[recipient_bytes + template_bytes]);
    END IF;
    IF charged IS NOT TRUE THEN
        RETURN 'capacity';
    END IF;
    IF event_exists THEN
        UPDATE mix_delivery_events event
           SET expires_at = GREATEST(event.expires_at,
                                     pg_catalog.clock_timestamp() + INTERVAL '7 days')
         WHERE event.event_id = letter.event_id;
    ELSE
        INSERT INTO mix_delivery_events(
            event_id,channel_id,channel_jid,stanza_template,authoritative_stanza_id,
            archive,encrypted,created_at,expires_at
        ) VALUES (
            letter.event_id,letter.channel_id,letter.channel_jid,letter.stanza_template,
            letter.authoritative_stanza_id,letter.archive,letter.encrypted,
            letter.original_created_at,
            GREATEST(letter.original_expires_at, pg_catalog.clock_timestamp() + INTERVAL '7 days')
        );
    END IF;
    -- A historical sequence can be lower than an already delivered
    -- successor, so the requeued recipient takes a fresh tail sequence.
    INSERT INTO mix_delivery_recipient_sequences AS authority(recipient_jid,next_sequence)
    VALUES (letter.recipient_jid, 2)
    ON CONFLICT (recipient_jid) DO UPDATE
       SET next_sequence = authority.next_sequence + 1
    RETURNING authority.next_sequence - 1 INTO allocated;
    inserted := northstar_mix_delivery_recipients_insert(
        letter.event_id,
        ARRAY[letter.delivery_id],
        ARRAY[letter.recipient_participant_id],
        ARRAY[letter.recipient_jid::TEXT],
        ARRAY[allocated],
        ARRAY[letter.recipient_local_user_id],
        ARRAY[letter.original_created_at]);
    IF inserted IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'MIX dead-letter requeue did not insert its recipient'
            USING ERRCODE = '40001';
    END IF;
    DELETE FROM mix_delivery_dead_letters dead
     WHERE dead.dead_letter_id = requested_dead_letter;
    RETURN 'requeued';
END;
$northstar_mix_delivery_dead_letter_requeue$;

-- Remove up to the given number of events that no longer have recipients.
-- Candidates come from the recipient release journal, are locked with SKIP
-- LOCKED, and are deleted only after a second statement rechecks them with
-- a fresh READ COMMITTED snapshot, so a requeue that commits after the
-- first snapshot is never cascaded away. Returns the removed event ids, or
-- an empty set for invalid input or outside READ COMMITTED.
CREATE FUNCTION northstar_mix_delivery_events_prune(
    requested_limit BIGINT
) RETURNS SETOF UUID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_delivery_events_prune$
DECLARE
    candidates UUID[];
BEGIN
    IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 4096
       OR pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RETURN;
    END IF;
    SELECT pg_catalog.array_agg(locked.event_id ORDER BY locked.event_id) INTO candidates
      FROM (
          WITH candidate AS (
              SELECT DISTINCT event.event_id
                FROM mix_delivery_capacity_releases release
                JOIN mix_delivery_events event
                  ON event.event_id = release.parent_event_id
               WHERE release.release_kind = 1
                 AND release.parent_event_id IS NOT NULL
                 AND NOT EXISTS (
                     SELECT 1 FROM mix_delivery_recipients recipient
                      WHERE recipient.event_id = event.event_id
                 )
               ORDER BY event.event_id
               LIMIT requested_limit
          )
          SELECT event.event_id
            FROM mix_delivery_events event
            JOIN candidate USING (event_id)
           WHERE NOT EXISTS (
                     SELECT 1 FROM mix_delivery_recipients recipient
                      WHERE recipient.event_id = event.event_id
                 )
           ORDER BY event.event_id
             FOR UPDATE OF event SKIP LOCKED
      ) locked;
    IF candidates IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    DELETE FROM mix_delivery_events event
     WHERE event.event_id = ANY(candidates)
       AND NOT EXISTS (
           SELECT 1 FROM mix_delivery_recipients recipient
            WHERE recipient.event_id = event.event_id
       )
    RETURNING event.event_id;
END;
$northstar_mix_delivery_events_prune$;

-- Remove up to the given number of recipient sequences that no longer have
-- a queued recipient or a dead letter, with the same lock-then-recheck
-- protocol. Returns the removed addresses, or an empty set for invalid
-- input or outside READ COMMITTED.
CREATE FUNCTION northstar_mix_delivery_sequences_prune(
    requested_limit BIGINT
) RETURNS SETOF TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_delivery_sequences_prune$
DECLARE
    candidates TEXT[];
BEGIN
    IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 1024
       OR pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RETURN;
    END IF;
    SELECT pg_catalog.array_agg(locked.recipient_jid ORDER BY locked.recipient_jid)
      INTO candidates
      FROM (
          SELECT authority.recipient_jid::TEXT AS recipient_jid
            FROM mix_delivery_recipient_sequences authority
           WHERE NOT EXISTS (
                     SELECT 1 FROM mix_delivery_recipients live
                      WHERE live.recipient_jid = authority.recipient_jid
                 )
             AND NOT EXISTS (
                     SELECT 1 FROM mix_delivery_dead_letters dead
                      WHERE dead.recipient_jid = authority.recipient_jid
                 )
           ORDER BY authority.recipient_jid
           LIMIT requested_limit
             FOR UPDATE SKIP LOCKED
      ) locked;
    IF candidates IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    DELETE FROM mix_delivery_recipient_sequences authority
     WHERE authority.recipient_jid = ANY(candidates)
       AND NOT EXISTS (
           SELECT 1 FROM mix_delivery_recipients live
            WHERE live.recipient_jid = authority.recipient_jid
       )
       AND NOT EXISTS (
           SELECT 1 FROM mix_delivery_dead_letters dead
            WHERE dead.recipient_jid = authority.recipient_jid
       )
    RETURNING authority.recipient_jid::TEXT;
END;
$northstar_mix_delivery_sequences_prune$;

-- Lock one recipient's remote-node hand-off fence. Returns the fence, or an
-- empty set when there is none or the input is invalid.
CREATE FUNCTION northstar_mix_cluster_fence_lock(
    requested_delivery UUID
) RETURNS TABLE (lease_token UUID, node_id TEXT, request_id UUID, active BOOLEAN)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_cluster_fence_lock$
#variable_conflict use_column
BEGIN
    IF requested_delivery IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT fence.lease_token, fence.node_id, fence.request_id,
           fence.expires_at > pg_catalog.clock_timestamp()
      FROM mix_cluster_delivery_fences fence
     WHERE fence.delivery_id = requested_delivery
       FOR UPDATE OF fence;
END;
$northstar_mix_cluster_fence_lock$;

-- Consume a recipient's hand-off fence before a local transport takes the
-- recipient over. The caller must still lease the recipient with the given
-- token. Returns TRUE when there was no fence or it carried that token and
-- is now removed, FALSE when the recipient lease or the fence belongs to
-- another token, and NULL for invalid input.
CREATE FUNCTION northstar_mix_cluster_fence_consume(
    requested_delivery UUID,
    requested_token UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_cluster_fence_consume$
DECLARE
    fence_token UUID;
BEGIN
    IF requested_delivery IS NULL OR requested_token IS NULL THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM mix_delivery_recipients recipient
     WHERE recipient.delivery_id = requested_delivery
       AND recipient.lease_token = requested_token
       FOR UPDATE OF recipient;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    SELECT fence.lease_token INTO fence_token
      FROM mix_cluster_delivery_fences fence
     WHERE fence.delivery_id = requested_delivery
       FOR UPDATE OF fence;
    IF NOT FOUND THEN
        RETURN TRUE;
    END IF;
    IF fence_token <> requested_token THEN
        RETURN FALSE;
    END IF;
    DELETE FROM mix_cluster_delivery_fences fence
     WHERE fence.delivery_id = requested_delivery
       AND fence.lease_token = requested_token;
    RETURN TRUE;
END;
$northstar_mix_cluster_fence_consume$;

-- Remove a recipient's hand-off fence only once it has expired. Returns
-- TRUE when removed, FALSE when there is none or it is still active, and
-- NULL for invalid input.
CREATE FUNCTION northstar_mix_cluster_fence_remove_expired(
    requested_delivery UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_cluster_fence_remove_expired$
DECLARE
    removed BIGINT;
BEGIN
    IF requested_delivery IS NULL THEN
        RETURN NULL;
    END IF;
    DELETE FROM mix_cluster_delivery_fences fence
     WHERE fence.delivery_id = requested_delivery
       AND fence.expires_at <= pg_catalog.clock_timestamp();
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed = 1;
END;
$northstar_mix_cluster_fence_remove_expired$;

-- Create the hand-off fence of a recipient moved to one remote node. The
-- recipient must hold an active lease with the given (rotated) token.
-- Returns TRUE when created, FALSE when the lease does not match or a fence
-- for the recipient or the node request already exists, and NULL for
-- invalid input (a node id that is empty, longer than 128 bytes or holds a
-- control character, or a lifetime outside 1 to 300 seconds).
CREATE FUNCTION northstar_mix_cluster_fence_create(
    requested_delivery UUID,
    requested_token UUID,
    requested_node TEXT,
    requested_request UUID,
    ttl_seconds BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_cluster_fence_create$
DECLARE
    created BIGINT;
BEGIN
    IF requested_delivery IS NULL OR requested_token IS NULL
       OR requested_node IS NULL OR requested_node = ''
       OR pg_catalog.octet_length(requested_node) > 128
       OR requested_node ~ '[\u0001-\u001f\u007f-\u009f]'
       OR requested_request IS NULL
       OR ttl_seconds IS NULL OR ttl_seconds NOT BETWEEN 1 AND 300 THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM mix_delivery_recipients recipient
     WHERE recipient.delivery_id = requested_delivery
       AND recipient.lease_token = requested_token
       AND recipient.lease_until > pg_catalog.clock_timestamp()
       FOR UPDATE OF recipient;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    WITH owned(at) AS (SELECT pg_catalog.clock_timestamp())
    INSERT INTO mix_cluster_delivery_fences(
        delivery_id,lease_token,node_id,request_id,first_owned_at,expires_at
    )
    SELECT requested_delivery,requested_token,requested_node,requested_request,owned.at,
           owned.at + pg_catalog.make_interval(secs => ttl_seconds)
      FROM owned
    ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS created = ROW_COUNT;
    RETURN created = 1;
END;
$northstar_mix_cluster_fence_create$;

-- Remove the hand-off fence of one exact remote-node request. Returns TRUE
-- when removed, FALSE when no fence matches all four values, and NULL for
-- invalid input.
CREATE FUNCTION northstar_mix_cluster_fence_release(
    requested_delivery UUID,
    requested_token UUID,
    requested_node TEXT,
    requested_request UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_cluster_fence_release$
DECLARE
    removed BIGINT;
BEGIN
    IF requested_delivery IS NULL OR requested_token IS NULL
       OR requested_node IS NULL OR requested_request IS NULL THEN
        RETURN NULL;
    END IF;
    DELETE FROM mix_cluster_delivery_fences fence
     WHERE fence.delivery_id = requested_delivery
       AND fence.lease_token = requested_token
       AND fence.node_id = requested_node
       AND fence.request_id = requested_request;
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed = 1;
END;
$northstar_mix_cluster_fence_release$;

DO $pin_mix_delivery_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'MIX delivery capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_mix_delivery_event_insert(uuid,uuid,text,text,uuid,bool,bool)',
        'northstar_mix_delivery_sequences_allocate(text[])',
        'northstar_mix_delivery_capacity_reserve(int2[],int8[],int8[])',
        'northstar_mix_delivery_dead_letter_move(uuid,uuid,text,text)',
        'northstar_mix_delivery_dead_letter_requeue(uuid)',
        'northstar_mix_delivery_events_prune(int8)',
        'northstar_mix_delivery_sequences_prune(int8)',
        'northstar_mix_cluster_fence_lock(uuid)',
        'northstar_mix_cluster_fence_consume(uuid,uuid)',
        'northstar_mix_cluster_fence_remove_expired(uuid)',
        'northstar_mix_cluster_fence_create(uuid,uuid,text,uuid,int8)',
        'northstar_mix_cluster_fence_release(uuid,uuid,text,uuid)'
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
$pin_mix_delivery_capabilities$;
