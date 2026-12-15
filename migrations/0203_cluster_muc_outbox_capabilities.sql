-- Move the cluster MUC operation journal and audience outbox behind
-- capabilities (database role split, MUC slice two, first part).
--
-- Runtime wrote cluster_muc_operations, cluster_muc_event_outbox,
-- cluster_muc_event_delivery_items and cluster_muc_event_dead_letters with
-- arbitrary SQL and locked the three capacity tables (cluster_muc_outbox_
-- capacity, cluster_muc_room_outbox_capacity, cluster_muc_dead_letter_
-- capacity) with FOR UPDATE. A caller with arbitrary runtime SQL could forge
-- an operation for any room, queue a delivery whose digest or capacity shard
-- does not match its payload, acknowledge, renew or dead-letter another
-- node's claim without its token, purge dead letters before their 30-day
-- window, or rewrite the capacity counters directly.
--
-- Every write and every row lock on those tables now goes through one of the
-- SECURITY DEFINER capabilities below, owned by the migration role, with
-- search_path pinned and EXECUTE granted only to runtime by the capability
-- manifest. The capacity triggers keep counting: inside a capability they run
-- as its owner. Runtime keeps SELECT on the seven tables and loses INSERT,
-- UPDATE and DELETE.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an
-- empty set for a table result); an authority or precondition failure
-- returns FALSE.
--
-- Invariants the capabilities add over the statements they replace:
--   * an operation is recorded only for an existing room incarnation and an
--     event sequence that room has already allocated;
--   * a delivery is queued only for a recorded operation with the same room,
--     incarnation, event sequence and event id, with a payload digest that is
--     the SHA-256 of the payload and the capacity shard of its delivery id;
--   * a claim, renewal, acknowledgement, retry, item reservation or item
--     completion acts only with the delivery's live claim token;
--   * a claim or renewal lease is 5 to 300 seconds and a claim batch is 1 to
--     256 deliveries;
--   * a dead letter is written only from the outbox row it replaces, in the
--     same call, and dead letters are purged only after their purge time.

CREATE FUNCTION northstar_cluster_muc_operation_record(
    requested_operation UUID,
    requested_room UUID,
    requested_room_epoch UUID,
    requested_kind TEXT,
    requested_digest BYTEA,
    requested_actor_bare_jid TEXT,
    requested_actor_full_jid TEXT,
    requested_actor_affiliation TEXT,
    requested_authorization_source TEXT,
    requested_authorization_snapshot JSONB,
    requested_target_incarnation UUID,
    requested_target_occupancy_epoch BIGINT,
    requested_target_full_jid TEXT,
    requested_target_nick TEXT,
    requested_target_connection UUID,
    requested_target_connection_epoch BIGINT,
    requested_target_snapshot JSONB,
    requested_config_version_before BIGINT,
    requested_config_version_after BIGINT,
    requested_event_sequence BIGINT,
    requested_event_id UUID,
    requested_audience_snapshot JSONB,
    requested_details JSONB
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_operation_record$
BEGIN
    IF requested_operation IS NULL OR requested_room IS NULL
       OR requested_room_epoch IS NULL OR requested_kind IS NULL
       OR requested_digest IS NULL OR requested_authorization_source IS NULL
       OR requested_authorization_snapshot IS NULL
       OR requested_config_version_before IS NULL
       OR requested_config_version_after IS NULL
       OR requested_event_sequence IS NULL OR requested_event_id IS NULL
       OR requested_audience_snapshot IS NULL OR requested_details IS NULL
       OR requested_event_id <> requested_operation
       OR requested_event_sequence < 0 THEN
        RETURN NULL;
    END IF;
    -- The room incarnation must exist and must already have allocated this
    -- event sequence; a destroyed room still records its destroy operation.
    PERFORM 1 FROM muc_rooms room
      WHERE room.id = requested_room
        AND room.room_epoch = requested_room_epoch
        AND room.next_event_sequence > requested_event_sequence
      FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    INSERT INTO cluster_muc_operations(
        operation_id, room_id, room_epoch, operation_kind, request_digest,
        actor_bare_jid, actor_full_jid, actor_affiliation, authorization_source,
        actor_authorization_snapshot, target_occupant_incarnation,
        target_occupancy_epoch, target_full_jid, target_nick,
        target_connection_uuid, target_connection_epoch, target_snapshot,
        config_version_before, config_version_after, event_sequence, event_id,
        audience_snapshot, details)
    VALUES (
        requested_operation, requested_room, requested_room_epoch, requested_kind,
        requested_digest, requested_actor_bare_jid, requested_actor_full_jid,
        requested_actor_affiliation, requested_authorization_source,
        requested_authorization_snapshot, requested_target_incarnation,
        requested_target_occupancy_epoch, requested_target_full_jid,
        requested_target_nick, requested_target_connection,
        requested_target_connection_epoch, requested_target_snapshot,
        requested_config_version_before, requested_config_version_after,
        requested_event_sequence, requested_event_id,
        requested_audience_snapshot, requested_details);
    RETURN TRUE;
END;
$northstar_cluster_muc_operation_record$;

CREATE FUNCTION northstar_cluster_muc_outbox_enqueue(
    requested_delivery UUID,
    requested_operation UUID,
    requested_room UUID,
    requested_room_epoch UUID,
    requested_event_sequence BIGINT,
    requested_event_id UUID,
    requested_target_node TEXT,
    requested_full_jid TEXT,
    requested_nick TEXT,
    requested_incarnation UUID,
    requested_occupancy_epoch BIGINT,
    requested_connection UUID,
    requested_connection_epoch BIGINT,
    requested_payload TEXT,
    requested_digest BYTEA,
    requested_shard SMALLINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_outbox_enqueue$
BEGIN
    IF requested_delivery IS NULL OR requested_operation IS NULL
       OR requested_room IS NULL OR requested_room_epoch IS NULL
       OR requested_event_sequence IS NULL OR requested_event_id IS NULL
       OR requested_target_node IS NULL OR requested_payload IS NULL
       OR requested_digest IS NULL OR requested_shard IS NULL THEN
        RETURN NULL;
    END IF;
    IF requested_digest <> pg_catalog.sha256(pg_catalog.convert_to(requested_payload, 'UTF8'))
       OR requested_shard <> (pg_catalog.get_byte(pg_catalog.uuid_send(requested_delivery), 0) & 63)
    THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM cluster_muc_operations operation
      WHERE operation.operation_id = requested_operation
        AND operation.room_id = requested_room
        AND operation.room_epoch = requested_room_epoch
        AND operation.event_sequence = requested_event_sequence
        AND operation.event_id = requested_event_id
      FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    INSERT INTO cluster_muc_event_outbox(
        delivery_id, operation_id, room_id, room_epoch, event_sequence, event_id,
        audience_kind, target_node_id, recipient_full_jid, recipient_nick,
        recipient_occupant_incarnation, recipient_occupancy_epoch,
        recipient_connection_uuid, recipient_connection_epoch, payload,
        payload_digest, capacity_shard)
    VALUES (
        requested_delivery, requested_operation, requested_room, requested_room_epoch,
        requested_event_sequence, requested_event_id, 'occupant', requested_target_node,
        requested_full_jid, requested_nick, requested_incarnation,
        requested_occupancy_epoch, requested_connection, requested_connection_epoch,
        requested_payload, requested_digest, requested_shard);
    RETURN TRUE;
END;
$northstar_cluster_muc_outbox_enqueue$;

-- Lock the requested outbox capacity shards in shard order, so a batch that
-- touches several shards cannot deadlock against the capacity triggers.
CREATE FUNCTION northstar_cluster_muc_outbox_capacity_lock(
    requested_shards SMALLINT[]
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_outbox_capacity_lock$
DECLARE
    locked BIGINT;
BEGIN
    IF requested_shards IS NULL
       OR pg_catalog.array_position(requested_shards, NULL) IS NOT NULL THEN
        RETURN NULL;
    END IF;
    SELECT pg_catalog.count(*) INTO locked FROM (
        SELECT capacity.shard FROM cluster_muc_outbox_capacity capacity
         WHERE capacity.shard = ANY(requested_shards)
         ORDER BY capacity.shard
           FOR UPDATE
    ) shards;
    RETURN locked;
END;
$northstar_cluster_muc_outbox_capacity_lock$;

CREATE FUNCTION northstar_cluster_muc_dead_letter_capacity_lock(
    requested_shards SMALLINT[]
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_dead_letter_capacity_lock$
DECLARE
    locked BIGINT;
BEGIN
    IF requested_shards IS NULL
       OR pg_catalog.array_position(requested_shards, NULL) IS NOT NULL THEN
        RETURN NULL;
    END IF;
    SELECT pg_catalog.count(*) INTO locked FROM (
        SELECT capacity.shard FROM cluster_muc_dead_letter_capacity capacity
         WHERE capacity.shard = ANY(requested_shards)
         ORDER BY capacity.shard
           FOR UPDATE
    ) shards;
    RETURN locked;
END;
$northstar_cluster_muc_dead_letter_capacity_lock$;

-- Claim a bounded ordered batch for one node. A later event for a room
-- cannot pass an earlier pending event, while equal-sequence audience rows
-- may be processed concurrently.
CREATE FUNCTION northstar_cluster_muc_outbox_claim(
    requested_node TEXT,
    requested_limit BIGINT,
    requested_token UUID,
    requested_lease_seconds INTEGER
) RETURNS TABLE(
    delivery_id UUID,
    operation_id UUID,
    room_id UUID,
    room_epoch UUID,
    event_sequence BIGINT,
    event_id UUID,
    audience_kind TEXT,
    target_node_id TEXT,
    recipient_full_jid TEXT,
    recipient_nick TEXT,
    recipient_occupant_incarnation UUID,
    recipient_occupancy_epoch BIGINT,
    recipient_connection_uuid UUID,
    recipient_connection_epoch BIGINT,
    payload TEXT,
    payload_digest BYTEA,
    attempt_count INTEGER,
    handoff_version BIGINT
)
LANGUAGE sql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_outbox_claim$
    WITH candidates AS (
        SELECT current.delivery_id
          FROM cluster_muc_event_outbox current
         WHERE requested_node IS NOT NULL AND requested_token IS NOT NULL
           AND requested_limit BETWEEN 1 AND 256
           AND requested_lease_seconds BETWEEN 5 AND 300
           AND current.target_node_id = requested_node
           AND current.next_attempt_at <= pg_catalog.clock_timestamp()
           AND current.expires_at > pg_catalog.clock_timestamp()
           AND current.attempt_count < 16
           AND (current.claim_token IS NULL
                OR current.lease_until <= pg_catalog.clock_timestamp())
           AND NOT EXISTS (
               SELECT 1 FROM cluster_muc_event_outbox earlier
                WHERE earlier.room_id = current.room_id
                  AND ((current.audience_kind = 'occupant'
                        AND earlier.audience_kind = 'occupant'
                        AND earlier.recipient_occupant_incarnation = current.recipient_occupant_incarnation)
                       OR (current.audience_kind = 'node_pull'
                           AND earlier.audience_kind = 'node_pull'
                           AND earlier.target_node_id = current.target_node_id))
                  AND earlier.event_sequence < current.event_sequence)
         ORDER BY current.room_id, current.event_sequence, current.delivery_id
           FOR UPDATE SKIP LOCKED
         LIMIT requested_limit
    ), claimed AS (
        UPDATE cluster_muc_event_outbox current SET
            claim_token = requested_token,
            lease_until = pg_catalog.clock_timestamp()
                + pg_catalog.make_interval(secs => requested_lease_seconds),
            attempt_count = current.attempt_count + 1
          FROM candidates
         WHERE current.delivery_id = candidates.delivery_id
        RETURNING current.*
    )
    SELECT claimed.delivery_id, claimed.operation_id, claimed.room_id,
           claimed.room_epoch, claimed.event_sequence, claimed.event_id,
           claimed.audience_kind::TEXT, claimed.target_node_id::TEXT,
           claimed.recipient_full_jid::TEXT, claimed.recipient_nick::TEXT,
           claimed.recipient_occupant_incarnation, claimed.recipient_occupancy_epoch,
           claimed.recipient_connection_uuid, claimed.recipient_connection_epoch,
           claimed.payload, claimed.payload_digest, claimed.attempt_count,
           COALESCE((SELECT pg_catalog.max(handoff.handoff_version)
                       FROM cluster_muc_delivery_handoffs handoff
                      WHERE handoff.delivery_id = claimed.delivery_id), 0)
      FROM claimed
$northstar_cluster_muc_outbox_claim$;

CREATE FUNCTION northstar_cluster_muc_outbox_ack(
    requested_delivery UUID,
    requested_token UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_outbox_ack$
DECLARE
    removed BIGINT;
BEGIN
    IF requested_delivery IS NULL OR requested_token IS NULL THEN
        RETURN NULL;
    END IF;
    DELETE FROM cluster_muc_event_outbox outbox
     WHERE outbox.delivery_id = requested_delivery
       AND outbox.claim_token = requested_token
       AND outbox.lease_until > pg_catalog.clock_timestamp();
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed = 1;
END;
$northstar_cluster_muc_outbox_ack$;

-- The exact claim identity a worker holds: the delivery, its live claim
-- token, the room incarnation, the target connection and the latest handoff.
CREATE FUNCTION northstar_cluster_muc_outbox_lock_claim(
    requested_delivery UUID,
    requested_token UUID,
    requested_room UUID,
    requested_room_epoch UUID,
    requested_node TEXT,
    requested_incarnation UUID,
    requested_connection UUID,
    requested_connection_epoch BIGINT,
    requested_handoff_version BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_outbox_lock_claim$
DECLARE
    parent RECORD;
BEGIN
    IF requested_delivery IS NULL OR requested_token IS NULL
       OR requested_room IS NULL OR requested_room_epoch IS NULL
       OR requested_node IS NULL OR requested_handoff_version IS NULL THEN
        RETURN NULL;
    END IF;
    SELECT outbox.claim_token, outbox.lease_until, outbox.expires_at, outbox.room_id,
           outbox.room_epoch, outbox.target_node_id, outbox.recipient_occupant_incarnation,
           outbox.recipient_connection_uuid, outbox.recipient_connection_epoch
      INTO parent
      FROM cluster_muc_event_outbox outbox
     WHERE outbox.delivery_id = requested_delivery FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    RETURN parent.claim_token = requested_token
       AND parent.lease_until > pg_catalog.clock_timestamp()
       AND parent.expires_at > pg_catalog.clock_timestamp()
       AND parent.room_id = requested_room
       AND parent.room_epoch = requested_room_epoch
       AND parent.target_node_id = requested_node
       AND parent.recipient_occupant_incarnation IS NOT DISTINCT FROM requested_incarnation
       AND parent.recipient_connection_uuid IS NOT DISTINCT FROM requested_connection
       AND parent.recipient_connection_epoch IS NOT DISTINCT FROM requested_connection_epoch
       AND COALESCE((SELECT pg_catalog.max(handoff.handoff_version)
                       FROM cluster_muc_delivery_handoffs handoff
                      WHERE handoff.delivery_id = requested_delivery), 0)
           = requested_handoff_version;
END;
$northstar_cluster_muc_outbox_lock_claim$;

CREATE FUNCTION northstar_cluster_muc_outbox_renew(
    requested_delivery UUID,
    requested_token UUID,
    requested_lease_seconds INTEGER,
    requested_room UUID,
    requested_room_epoch UUID,
    requested_node TEXT,
    requested_incarnation UUID,
    requested_connection UUID,
    requested_connection_epoch BIGINT,
    requested_handoff_version BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_outbox_renew$
DECLARE
    claim_held BOOLEAN;
BEGIN
    IF requested_lease_seconds IS NULL OR requested_lease_seconds NOT BETWEEN 5 AND 300 THEN
        RETURN NULL;
    END IF;
    claim_held := northstar_cluster_muc_outbox_lock_claim(
        requested_delivery, requested_token, requested_room, requested_room_epoch,
        requested_node, requested_incarnation, requested_connection,
        requested_connection_epoch, requested_handoff_version);
    IF claim_held IS NOT TRUE THEN
        RETURN claim_held;
    END IF;
    UPDATE cluster_muc_event_outbox outbox
       SET lease_until = pg_catalog.clock_timestamp()
           + pg_catalog.make_interval(secs => requested_lease_seconds)
     WHERE outbox.delivery_id = requested_delivery;
    RETURN TRUE;
END;
$northstar_cluster_muc_outbox_renew$;

CREATE FUNCTION northstar_cluster_muc_delivery_item_reserve(
    requested_delivery UUID,
    requested_token UUID,
    requested_room UUID,
    requested_room_epoch UUID,
    requested_node TEXT,
    requested_incarnation UUID,
    requested_connection UUID,
    requested_connection_epoch BIGINT,
    requested_handoff_version BIGINT,
    requested_ordinal INTEGER,
    requested_stable_id TEXT
) RETURNS TABLE(stable_id TEXT, completed BOOLEAN)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_delivery_item_reserve$
#variable_conflict use_column
BEGIN
    IF requested_ordinal IS NULL OR requested_ordinal NOT BETWEEN 0 AND 63
       OR requested_stable_id IS NULL
       OR pg_catalog.octet_length(requested_stable_id) NOT BETWEEN 1 AND 128 THEN
        RETURN;
    END IF;
    IF northstar_cluster_muc_outbox_lock_claim(
           requested_delivery, requested_token, requested_room, requested_room_epoch,
           requested_node, requested_incarnation, requested_connection,
           requested_connection_epoch, requested_handoff_version) IS NOT TRUE THEN
        RETURN;
    END IF;
    RETURN QUERY
    INSERT INTO cluster_muc_event_delivery_items AS item (delivery_id, ordinal, stable_id)
    VALUES (requested_delivery, requested_ordinal, requested_stable_id)
    ON CONFLICT (delivery_id, ordinal) DO UPDATE SET stable_id = item.stable_id
    RETURNING item.stable_id, item.completed_at IS NOT NULL;
END;
$northstar_cluster_muc_delivery_item_reserve$;

CREATE FUNCTION northstar_cluster_muc_delivery_item_complete(
    requested_delivery UUID,
    requested_token UUID,
    requested_room UUID,
    requested_room_epoch UUID,
    requested_node TEXT,
    requested_incarnation UUID,
    requested_connection UUID,
    requested_connection_epoch BIGINT,
    requested_handoff_version BIGINT,
    requested_ordinal INTEGER,
    requested_stable_id TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_delivery_item_complete$
DECLARE
    claim_held BOOLEAN;
    completed BIGINT;
BEGIN
    IF requested_ordinal IS NULL OR requested_stable_id IS NULL THEN
        RETURN NULL;
    END IF;
    claim_held := northstar_cluster_muc_outbox_lock_claim(
        requested_delivery, requested_token, requested_room, requested_room_epoch,
        requested_node, requested_incarnation, requested_connection,
        requested_connection_epoch, requested_handoff_version);
    IF claim_held IS NOT TRUE THEN
        RETURN claim_held;
    END IF;
    UPDATE cluster_muc_event_delivery_items item
       SET completed_at = COALESCE(item.completed_at, pg_catalog.clock_timestamp())
     WHERE item.delivery_id = requested_delivery
       AND item.ordinal = requested_ordinal
       AND item.stable_id = requested_stable_id;
    GET DIAGNOSTICS completed = ROW_COUNT;
    RETURN completed = 1;
END;
$northstar_cluster_muc_delivery_item_complete$;

CREATE FUNCTION northstar_cluster_muc_outbox_retry(
    requested_delivery UUID,
    requested_token UUID,
    requested_error TEXT,
    requested_delay_seconds INTEGER
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_outbox_retry$
DECLARE
    retried BIGINT;
BEGIN
    IF requested_delivery IS NULL OR requested_token IS NULL
       OR requested_error IS NULL OR pg_catalog.char_length(requested_error) > 4096
       OR requested_delay_seconds IS NULL
       OR requested_delay_seconds NOT BETWEEN 1 AND 1024 THEN
        RETURN NULL;
    END IF;
    UPDATE cluster_muc_event_outbox outbox SET
        claim_token = NULL,
        lease_until = NULL,
        last_error = requested_error,
        next_attempt_at = pg_catalog.clock_timestamp()
            + pg_catalog.make_interval(secs => requested_delay_seconds)
     WHERE outbox.delivery_id = requested_delivery
       AND outbox.claim_token = requested_token
       AND outbox.expires_at > pg_catalog.clock_timestamp();
    GET DIAGNOSTICS retried = ROW_COUNT;
    RETURN retried = 1;
END;
$northstar_cluster_muc_outbox_retry$;

-- Move outbox rows to the dead-letter table, room by room in room order, and
-- only then take the dead-letter capacity locks, in the order the single-row
-- path takes them: outbox shard, room, dead-letter shard. A requested token
-- moves only that live claim; without one the caller has already locked the
-- victims. The moved rows keep their identity, digest and shard.
CREATE FUNCTION northstar_cluster_muc_outbox_move_to_dead_letters(
    requested_deliveries UUID[],
    requested_token UUID,
    requested_reason TEXT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_outbox_move_to_dead_letters$
DECLARE
    removed_rows cluster_muc_event_dead_letters[] := ARRAY[]::cluster_muc_event_dead_letters[];
    room_rows cluster_muc_event_dead_letters[];
    removed_shards SMALLINT[];
    each_room UUID;
    moved BIGINT;
BEGIN
    FOR each_room IN
        SELECT DISTINCT outbox.room_id FROM cluster_muc_event_outbox outbox
         WHERE outbox.delivery_id = ANY(requested_deliveries)
         ORDER BY outbox.room_id
    LOOP
        WITH removed AS (
            DELETE FROM cluster_muc_event_outbox outbox
             WHERE outbox.delivery_id = ANY(requested_deliveries)
               AND outbox.room_id = each_room
               AND (requested_token IS NULL OR outbox.claim_token = requested_token)
            RETURNING outbox.delivery_id, outbox.operation_id, outbox.room_id,
                      outbox.room_epoch, outbox.event_sequence, outbox.event_id,
                      outbox.target_node_id, outbox.recipient_occupant_incarnation,
                      outbox.payload_digest, outbox.capacity_shard, outbox.attempt_count,
                      COALESCE(requested_reason,
                               CASE WHEN outbox.expires_at <= pg_catalog.clock_timestamp()
                                    THEN 'expired' ELSE 'attempt_limit' END) AS terminal_reason,
                      outbox.created_at
        )
        SELECT pg_catalog.array_agg(ROW(
                   removed.delivery_id, removed.operation_id, removed.room_id,
                   removed.room_epoch, removed.event_sequence, removed.event_id,
                   removed.target_node_id, removed.recipient_occupant_incarnation,
                   removed.payload_digest, removed.capacity_shard, removed.attempt_count,
                   removed.terminal_reason, removed.created_at, NULL, NULL
               )::cluster_muc_event_dead_letters)
          INTO room_rows
          FROM removed;
        removed_rows := removed_rows || COALESCE(room_rows, ARRAY[]::cluster_muc_event_dead_letters[]);
    END LOOP;
    IF pg_catalog.cardinality(removed_rows) = 0 THEN
        RETURN 0;
    END IF;
    SELECT pg_catalog.array_agg(DISTINCT dead.capacity_shard)
      INTO removed_shards FROM pg_catalog.unnest(removed_rows) dead;
    IF pg_catalog.cardinality(removed_shards) > 1 THEN
        PERFORM northstar_cluster_muc_dead_letter_capacity_lock(removed_shards);
    END IF;
    INSERT INTO cluster_muc_event_dead_letters(
        delivery_id, operation_id, room_id, room_epoch, event_sequence, event_id,
        target_node_id, recipient_occupant_incarnation, payload_digest,
        capacity_shard, attempt_count, terminal_reason, created_at)
    SELECT dead.delivery_id, dead.operation_id, dead.room_id, dead.room_epoch,
           dead.event_sequence, dead.event_id, dead.target_node_id,
           dead.recipient_occupant_incarnation, dead.payload_digest,
           dead.capacity_shard, dead.attempt_count, dead.terminal_reason, dead.created_at
      FROM pg_catalog.unnest(removed_rows) dead
     ORDER BY dead.capacity_shard, dead.delivery_id
    ON CONFLICT (delivery_id) DO NOTHING;
    GET DIAGNOSTICS moved = ROW_COUNT;
    RETURN moved;
END;
$northstar_cluster_muc_outbox_move_to_dead_letters$;

CREATE FUNCTION northstar_cluster_muc_outbox_dead_letter(
    requested_delivery UUID,
    requested_token UUID,
    requested_reason TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_outbox_dead_letter$
BEGIN
    IF requested_delivery IS NULL OR requested_token IS NULL
       OR requested_reason IS NULL
       OR pg_catalog.char_length(requested_reason) > 4096 THEN
        RETURN NULL;
    END IF;
    RETURN northstar_cluster_muc_outbox_move_to_dead_letters(
        ARRAY[requested_delivery], requested_token, requested_reason) = 1;
END;
$northstar_cluster_muc_outbox_dead_letter$;

CREATE FUNCTION northstar_cluster_muc_outbox_dead_letter_expired(
    requested_limit BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_outbox_dead_letter_expired$
DECLARE
    victim_ids UUID[];
    victim_shards SMALLINT[];
BEGIN
    IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 1000 THEN
        RETURN NULL;
    END IF;
    SELECT pg_catalog.array_agg(victim.delivery_id),
           pg_catalog.array_agg(DISTINCT victim.capacity_shard)
      INTO victim_ids, victim_shards
      FROM (
        SELECT outbox.delivery_id, outbox.capacity_shard
          FROM cluster_muc_event_outbox outbox
         WHERE outbox.expires_at <= pg_catalog.clock_timestamp()
            OR outbox.attempt_count >= 16
         ORDER BY outbox.expires_at, outbox.delivery_id
           FOR UPDATE SKIP LOCKED
         LIMIT requested_limit
      ) victim;
    IF victim_ids IS NULL THEN
        RETURN 0;
    END IF;
    IF pg_catalog.cardinality(victim_shards) > 1 THEN
        PERFORM northstar_cluster_muc_outbox_capacity_lock(victim_shards);
    END IF;
    RETURN northstar_cluster_muc_outbox_move_to_dead_letters(victim_ids, NULL, NULL);
END;
$northstar_cluster_muc_outbox_dead_letter_expired$;

CREATE FUNCTION northstar_cluster_muc_dead_letters_cleanup(
    requested_limit BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_dead_letters_cleanup$
DECLARE
    victim_ids UUID[];
    victim_shards SMALLINT[];
    removed BIGINT;
BEGIN
    IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 1000 THEN
        RETURN NULL;
    END IF;
    SELECT pg_catalog.array_agg(victim.delivery_id),
           pg_catalog.array_agg(DISTINCT victim.capacity_shard)
      INTO victim_ids, victim_shards
      FROM (
        SELECT dead.delivery_id, dead.capacity_shard
          FROM cluster_muc_event_dead_letters dead
         WHERE dead.purge_after <= pg_catalog.clock_timestamp()
         ORDER BY dead.purge_after, dead.delivery_id
           FOR UPDATE
         LIMIT requested_limit
      ) victim;
    IF victim_ids IS NULL THEN
        RETURN 0;
    END IF;
    IF pg_catalog.cardinality(victim_shards) > 1 THEN
        PERFORM northstar_cluster_muc_dead_letter_capacity_lock(victim_shards);
    END IF;
    DELETE FROM cluster_muc_event_dead_letters dead
     WHERE dead.delivery_id = ANY(victim_ids);
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END;
$northstar_cluster_muc_dead_letters_cleanup$;

DO $pin_cluster_muc_outbox_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'cluster MUC outbox capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_cluster_muc_operation_record(uuid,uuid,uuid,text,bytea,text,text,text,text,jsonb,uuid,int8,text,text,uuid,int8,jsonb,int8,int8,int8,uuid,jsonb,jsonb)',
        'northstar_cluster_muc_outbox_enqueue(uuid,uuid,uuid,uuid,int8,uuid,text,text,text,uuid,int8,uuid,int8,text,bytea,int2)',
        'northstar_cluster_muc_outbox_capacity_lock(int2[])',
        'northstar_cluster_muc_dead_letter_capacity_lock(int2[])',
        'northstar_cluster_muc_outbox_claim(text,int8,uuid,int4)',
        'northstar_cluster_muc_outbox_ack(uuid,uuid)',
        'northstar_cluster_muc_outbox_lock_claim(uuid,uuid,uuid,uuid,text,uuid,uuid,int8,int8)',
        'northstar_cluster_muc_outbox_renew(uuid,uuid,int4,uuid,uuid,text,uuid,uuid,int8,int8)',
        'northstar_cluster_muc_delivery_item_reserve(uuid,uuid,uuid,uuid,text,uuid,uuid,int8,int8,int4,text)',
        'northstar_cluster_muc_delivery_item_complete(uuid,uuid,uuid,uuid,text,uuid,uuid,int8,int8,int4,text)',
        'northstar_cluster_muc_outbox_retry(uuid,uuid,text,int4)',
        'northstar_cluster_muc_outbox_move_to_dead_letters(uuid[],uuid,text)',
        'northstar_cluster_muc_outbox_dead_letter(uuid,uuid,text)',
        'northstar_cluster_muc_outbox_dead_letter_expired(int8)',
        'northstar_cluster_muc_dead_letters_cleanup(int8)'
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
$pin_cluster_muc_outbox_capabilities$;
