-- MUC groupchat: a per-room sequence and a short event ledger so a node can
-- detect a lost cross-node groupchat envelope and refill it from the MUC
-- archive (ARCH-CLU-VOLATILE; design in
-- docs/architecture/cluster-reliability.zh-TW.md, 4.1, slice 1).
--
-- Cross-node groupchat fan-out is a fire-and-forget Redis envelope. The
-- admission transaction already archives the message (when the room logs)
-- and captures the exact live audience, but nothing records what a node
-- delivered, so a lost envelope was only recovered by the client's own MAM
-- query.
--
-- * muc_groupchat_sequences holds one counter per room. A discussion or a
--   live retraction (author or moderator) allocates the next value under the
--   room authority lock it already holds and before it captures the
--   audience. The counter row stays locked until commit, so per room the
--   sequence order is the commit order and a rolled-back admission leaves
--   no hole.
-- * muc_groupchat_ledger maps a sequence to the archive row written in the
--   same transaction, or to nothing when the message is not archived
--   (logging off, no-store, not eligible). It holds no content. Rows are
--   kept 15 minutes and at most 10,000 per room.
-- * A join (and an SM resume) reads the counter FOR SHARE in its own
--   transaction, together with its history projection, so every message
--   after that value captured the new occupant and none before it did.
--
-- No workload has table privileges. The runtime allocates, observes, reads
-- the heads of at most 256 rooms, reads a repair range of at most 256
-- sequences, and reaps expired ledger rows in bounded batches. The repair
-- read returns only archive rows of the same room that are neither
-- retracted nor moderated; the runtime can already SELECT muc_messages.

CREATE TABLE muc_groupchat_sequences (
    room_id UUID PRIMARY KEY REFERENCES muc_rooms(id) ON DELETE CASCADE,
    last_sequence BIGINT NOT NULL CHECK (last_sequence >= 0)
);
REVOKE ALL ON TABLE muc_groupchat_sequences FROM PUBLIC;

CREATE TABLE muc_groupchat_ledger (
    room_id UUID NOT NULL
        REFERENCES muc_groupchat_sequences(room_id) ON DELETE CASCADE,
    sequence BIGINT NOT NULL CHECK (sequence >= 1),
    message_id UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (room_id, sequence)
);
CREATE UNIQUE INDEX muc_groupchat_ledger_message_key
    ON muc_groupchat_ledger(room_id, message_id) WHERE message_id IS NOT NULL;
CREATE INDEX muc_groupchat_ledger_expiry_idx
    ON muc_groupchat_ledger(created_at, room_id, sequence);
REVOKE ALL ON TABLE muc_groupchat_ledger FROM PUBLIC;

-- runtime: allocate the next groupchat sequence of a live room. A non-NULL
-- message must be the archive row (discussion or retraction action) this
-- transaction inserted in the same room. Returns the sequence or NULL.
CREATE FUNCTION northstar_muc_groupchat_sequence_allocate(
    requested_room UUID,
    requested_message UUID
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_groupchat_sequence_allocate$
DECLARE
    allocated BIGINT;
BEGIN
    IF requested_room IS NULL THEN
        RETURN NULL;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM muc_rooms room
         WHERE room.id = requested_room AND room.destroyed_at IS NULL) THEN
        RETURN NULL;
    END IF;
    IF requested_message IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM muc_messages message
         WHERE message.id = requested_message
           AND message.room_id = requested_room
           AND message.message_kind IN ('discussion', 'retraction', 'moderation')
           AND message.xmin = pg_catalog.pg_current_xact_id()::xid) THEN
        RETURN NULL;
    END IF;
    INSERT INTO muc_groupchat_sequences AS counter(room_id, last_sequence)
    VALUES (requested_room, 1)
    ON CONFLICT (room_id) DO UPDATE
        SET last_sequence = counter.last_sequence + 1
    RETURNING counter.last_sequence INTO allocated;
    INSERT INTO muc_groupchat_ledger(room_id, sequence, message_id)
    VALUES (requested_room, allocated, requested_message);
    IF allocated > 10000 THEN
        DELETE FROM muc_groupchat_ledger ledger
         WHERE ledger.room_id = requested_room
           AND ledger.sequence <= allocated - 10000;
    END IF;
    RETURN allocated;
END;
$northstar_muc_groupchat_sequence_allocate$;

-- runtime: the room's current sequence, read FOR SHARE so a concurrent
-- allocation commits either wholly before or wholly after this transaction.
-- Returns 0 for a room with no groupchat yet, NULL for a missing room.
CREATE FUNCTION northstar_muc_groupchat_sequence_observe(
    requested_room UUID
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_groupchat_sequence_observe$
DECLARE
    observed BIGINT;
BEGIN
    IF requested_room IS NULL OR NOT EXISTS (
        SELECT 1 FROM muc_rooms room
         WHERE room.id = requested_room AND room.destroyed_at IS NULL) THEN
        RETURN NULL;
    END IF;
    INSERT INTO muc_groupchat_sequences(room_id, last_sequence)
    VALUES (requested_room, 0)
    ON CONFLICT (room_id) DO NOTHING;
    SELECT counter.last_sequence INTO observed
      FROM muc_groupchat_sequences counter
     WHERE counter.room_id = requested_room
       FOR SHARE;
    RETURN observed;
END;
$northstar_muc_groupchat_sequence_observe$;

-- runtime: the current sequence of at most 256 rooms, without locks.
-- Rooms with no groupchat yet are omitted.
CREATE FUNCTION northstar_muc_groupchat_sequence_heads(
    requested_rooms UUID[]
) RETURNS TABLE (room_id UUID, last_sequence BIGINT)
LANGUAGE plpgsql STABLE SECURITY DEFINER
AS $northstar_muc_groupchat_sequence_heads$
BEGIN
    IF requested_rooms IS NULL
       OR pg_catalog.cardinality(requested_rooms) > 256 THEN
        RAISE EXCEPTION 'groupchat sequence heads take at most 256 rooms'
            USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
    SELECT counter.room_id, counter.last_sequence
      FROM muc_groupchat_sequences counter
     WHERE counter.room_id = ANY (requested_rooms);
END;
$northstar_muc_groupchat_sequence_heads$;

-- runtime: the ledger of one room in (after, through], at most 256
-- sequences, with the archived stanza where one can be refilled: an
-- archive row of the same room that is neither retracted nor moderated
-- and has no display overlay. Sequences the ledger no longer holds are
-- omitted; the caller treats them as unrecoverable.
CREATE FUNCTION northstar_muc_groupchat_repair_read(
    requested_room UUID,
    requested_after BIGINT,
    requested_through BIGINT
) RETURNS TABLE (
    sequence BIGINT,
    message_id UUID,
    sender_jid TEXT,
    stanza TEXT,
    created_at TIMESTAMPTZ
)
LANGUAGE plpgsql STABLE SECURITY DEFINER
AS $northstar_muc_groupchat_repair_read$
BEGIN
    IF requested_room IS NULL OR requested_after IS NULL
       OR requested_through IS NULL OR requested_after < 0
       OR requested_through <= requested_after
       OR requested_through - requested_after > 256 THEN
        RAISE EXCEPTION 'groupchat repair reads 1 to 256 sequences'
            USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
    SELECT ledger.sequence, message.id, message.sender_jid::TEXT,
           message.stanza, message.created_at
      FROM muc_groupchat_ledger ledger
      LEFT JOIN muc_messages message
        ON message.id = ledger.message_id
       AND message.room_id = ledger.room_id
       AND message.retracted_at IS NULL
       AND message.message_kind IN ('discussion', 'retraction', 'moderation')
       AND NOT EXISTS (
           SELECT 1 FROM muc_archive_display_changes display
            WHERE display.message_id = message.id)
     WHERE ledger.room_id = requested_room
       AND ledger.sequence > requested_after
       AND ledger.sequence <= requested_through
     ORDER BY ledger.sequence;
END;
$northstar_muc_groupchat_repair_read$;

-- runtime: delete at most requested_limit (1 to 5,000) ledger rows older
-- than 15 minutes. Returns the number deleted.
CREATE FUNCTION northstar_muc_groupchat_ledger_reap(
    requested_limit INTEGER
) RETURNS INTEGER
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_groupchat_ledger_reap$
DECLARE
    removed INTEGER;
BEGIN
    IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 5000 THEN
        RETURN 0;
    END IF;
    WITH expired AS (
        SELECT ledger.room_id, ledger.sequence
          FROM muc_groupchat_ledger ledger
         WHERE ledger.created_at < pg_catalog.clock_timestamp()
                                   - pg_catalog.make_interval(mins => 15)
         ORDER BY ledger.created_at
         LIMIT requested_limit
           FOR UPDATE SKIP LOCKED
    )
    DELETE FROM muc_groupchat_ledger ledger
     USING expired
     WHERE ledger.room_id = expired.room_id
       AND ledger.sequence = expired.sequence;
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END;
$northstar_muc_groupchat_ledger_reap$;

DO $pin_muc_groupchat_sequence$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'groupchat sequences require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_muc_groupchat_sequence_allocate(uuid,uuid)',
        'northstar_muc_groupchat_sequence_observe(uuid)',
        'northstar_muc_groupchat_sequence_heads(uuid[])',
        'northstar_muc_groupchat_repair_read(uuid,int8,int8)',
        'northstar_muc_groupchat_ledger_reap(int4)'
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
$pin_muc_groupchat_sequence$;
