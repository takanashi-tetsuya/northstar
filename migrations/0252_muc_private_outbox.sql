-- MUC private messages, voice requests and invitation declines: a bounded
-- recipient outbox so a cross-node delivery that Redis lost is sent again
-- (ARCH-CLU-VOLATILE; design in docs/architecture/cluster-reliability.zh-TW.md,
-- 4.3, slice 3).
--
-- These stanzas address one exact occupant route and have no durable
-- source to refill from: a private message is not archived, a voice
-- request and a decline are not stored. They were published fire-and-forget
-- to every node of the room.
--
-- * cluster_muc_private_receivers lists the nodes that acknowledge outbox
--   deliveries; a node renews its row every round of its outbox worker. An
--   older node never acknowledges, so nothing is enqueued for it and its
--   occupants keep the fire-and-forget delivery.
-- * cluster_muc_private_outbox holds one row per delivery to a route owned
--   by another node: the exact route, the stanza and the real sender. It is
--   enqueued only when the route is a current (active or suspended)
--   occupancy owned by a live receiver, and at most 20,000 rows exist, at
--   most 5,000 per target node. A row lives at most 120 seconds.
-- * The target node acknowledges a row once it delivered the stanza, found
--   the route gone or the role no longer allowed; any node's worker claims
--   unacknowledged rows with SKIP LOCKED and publishes them again to the
--   target node after 2, 4, 8, 16, 16 ... seconds. Expired rows are reaped.
--
-- No workload has table privileges; the runtime uses five capabilities.

CREATE INDEX cluster_muc_occupancies_incarnation_idx
    ON cluster_muc_occupancies (occupant_incarnation);

CREATE TABLE cluster_muc_private_receivers (
    node_id VARCHAR(128) PRIMARY KEY
        CHECK (node_id ~ '^[A-Za-z0-9._-]{1,128}$'),
    receiving_until TIMESTAMPTZ NOT NULL
);
REVOKE ALL ON TABLE cluster_muc_private_receivers FROM PUBLIC;

CREATE TABLE cluster_muc_private_outbox (
    id UUID PRIMARY KEY,
    room_id UUID NOT NULL REFERENCES muc_rooms(id) ON DELETE CASCADE,
    room_jid VARCHAR(3071) NOT NULL,
    occupant_incarnation UUID NOT NULL,
    target_node_id VARCHAR(128) NOT NULL,
    target_connection UUID NOT NULL,
    target_full_jid VARCHAR(3071) NOT NULL,
    target_nick VARCHAR(128) NOT NULL,
    require_moderator BOOLEAN NOT NULL,
    real_sender VARCHAR(3071) NOT NULL,
    stanza TEXT NOT NULL CHECK (octet_length(stanza) <= 1048576),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at TIMESTAMPTZ NOT NULL
);
REVOKE ALL ON TABLE cluster_muc_private_outbox FROM PUBLIC;
CREATE INDEX cluster_muc_private_outbox_target_idx
    ON cluster_muc_private_outbox (target_node_id);
CREATE INDEX cluster_muc_private_outbox_due_idx
    ON cluster_muc_private_outbox (next_attempt_at);
CREATE INDEX cluster_muc_private_outbox_expiry_idx
    ON cluster_muc_private_outbox (expires_at);

-- runtime: record a delivery to an exact route on another node. Returns the
-- target node, or NULL when the route is not a current occupancy, is owned
-- by the calling node, its node does not acknowledge, or the outbox is full;
-- the caller then publishes fire-and-forget as before.
CREATE FUNCTION northstar_muc_private_outbox_enqueue(
    requested_id UUID,
    requested_room_jid TEXT,
    requested_incarnation UUID,
    requested_connection UUID,
    requested_full_jid TEXT,
    requested_nick TEXT,
    requested_require_moderator BOOLEAN,
    requested_real_sender TEXT,
    requested_stanza TEXT,
    requested_source_node TEXT
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_private_outbox_enqueue$
DECLARE
    occupancy_room UUID;
    owner_node TEXT;
    now_at TIMESTAMPTZ := pg_catalog.clock_timestamp();
BEGIN
    IF requested_id IS NULL OR requested_room_jid IS NULL
       OR requested_incarnation IS NULL OR requested_connection IS NULL
       OR requested_full_jid IS NULL OR requested_nick IS NULL
       OR requested_require_moderator IS NULL OR requested_real_sender IS NULL
       OR requested_stanza IS NULL OR requested_source_node IS NULL
       OR pg_catalog.octet_length(requested_stanza) > 1048576
       OR pg_catalog.octet_length(requested_room_jid) > 3071
       OR pg_catalog.octet_length(requested_real_sender) > 3071 THEN
        RETURN NULL;
    END IF;
    SELECT occupancy.room_id, occupancy.owner_node_id
      INTO occupancy_room, owner_node
      FROM cluster_muc_occupancies occupancy
     WHERE occupancy.occupant_incarnation = requested_incarnation
       AND occupancy.connection_uuid = requested_connection
       AND occupancy.full_jid = requested_full_jid
       AND occupancy.nick = requested_nick
       AND occupancy.state IN ('active', 'suspended');
    IF owner_node IS NULL OR owner_node = requested_source_node THEN
        RETURN NULL;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM cluster_muc_private_receivers receiver
         WHERE receiver.node_id = owner_node
           AND receiver.receiving_until > now_at
    ) THEN
        RETURN NULL;
    END IF;
    IF (SELECT pg_catalog.count(*) FROM (
            SELECT 1 FROM cluster_muc_private_outbox LIMIT 20000) total) >= 20000
       OR (SELECT pg_catalog.count(*) FROM (
            SELECT 1 FROM cluster_muc_private_outbox pending
             WHERE pending.target_node_id = owner_node LIMIT 5000) per_node) >= 5000 THEN
        RETURN NULL;
    END IF;
    INSERT INTO cluster_muc_private_outbox (
        id, room_id, room_jid, occupant_incarnation, target_node_id,
        target_connection, target_full_jid, target_nick, require_moderator,
        real_sender, stanza, created_at, expires_at, next_attempt_at)
    VALUES (
        requested_id, occupancy_room, requested_room_jid, requested_incarnation,
        owner_node, requested_connection, requested_full_jid, requested_nick,
        requested_require_moderator, requested_real_sender, requested_stanza,
        now_at, now_at + pg_catalog.make_interval(secs => 120),
        now_at + pg_catalog.make_interval(secs => 2))
    ON CONFLICT (id) DO NOTHING;
    RETURN owner_node;
END;
$northstar_muc_private_outbox_enqueue$;

-- runtime: the target node acknowledges at most 256 rows addressed to it.
CREATE FUNCTION northstar_muc_private_outbox_ack(
    requested_ids UUID[],
    requested_node TEXT
) RETURNS INTEGER
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_private_outbox_ack$
DECLARE
    removed INTEGER;
BEGIN
    IF requested_ids IS NULL OR requested_node IS NULL
       OR pg_catalog.cardinality(requested_ids) > 256 THEN
        RAISE EXCEPTION 'private outbox acknowledgements take at most 256 rows'
            USING ERRCODE = '22023';
    END IF;
    DELETE FROM cluster_muc_private_outbox outbox
     WHERE outbox.id = ANY (requested_ids)
       AND outbox.target_node_id = requested_node;
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END;
$northstar_muc_private_outbox_ack$;

-- runtime: claim at most 256 unexpired rows that are due, push their next
-- attempt back (2, 4, 8, 16 seconds, then every 16) and return them.
CREATE FUNCTION northstar_muc_private_outbox_claim(
    requested_limit INTEGER
) RETURNS TABLE (
    id UUID,
    room_jid TEXT,
    occupant_incarnation UUID,
    target_node_id TEXT,
    target_connection UUID,
    target_full_jid TEXT,
    target_nick TEXT,
    require_moderator BOOLEAN,
    real_sender TEXT,
    stanza TEXT,
    attempts INTEGER
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_private_outbox_claim$
DECLARE
    now_at TIMESTAMPTZ := pg_catalog.clock_timestamp();
BEGIN
    IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 256 THEN
        RAISE EXCEPTION 'private outbox claims take 1 to 256 rows'
            USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
    WITH due AS (
        SELECT outbox.id
          FROM cluster_muc_private_outbox outbox
         WHERE outbox.next_attempt_at <= now_at
           AND outbox.expires_at > now_at
         ORDER BY outbox.next_attempt_at
         LIMIT requested_limit
           FOR UPDATE SKIP LOCKED
    )
    UPDATE cluster_muc_private_outbox claimed
       SET attempts = claimed.attempts + 1,
           next_attempt_at = now_at + pg_catalog.make_interval(
               secs => pg_catalog.power(2, LEAST(claimed.attempts + 2, 4)))
      FROM due
     WHERE claimed.id = due.id
    RETURNING claimed.id, claimed.room_jid::TEXT, claimed.occupant_incarnation,
              claimed.target_node_id::TEXT, claimed.target_connection,
              claimed.target_full_jid::TEXT, claimed.target_nick::TEXT,
              claimed.require_moderator, claimed.real_sender::TEXT,
              claimed.stanza, claimed.attempts;
END;
$northstar_muc_private_outbox_claim$;

-- runtime: delete at most `requested_limit` (1 to 5000) expired rows.
CREATE FUNCTION northstar_muc_private_outbox_reap(
    requested_limit INTEGER
) RETURNS INTEGER
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_private_outbox_reap$
DECLARE
    removed INTEGER;
BEGIN
    IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 5000 THEN
        RETURN 0;
    END IF;
    DELETE FROM cluster_muc_private_outbox outbox
     WHERE outbox.id IN (
        SELECT expired.id FROM cluster_muc_private_outbox expired
         WHERE expired.expires_at <= pg_catalog.clock_timestamp()
         ORDER BY expired.expires_at
         LIMIT requested_limit
           FOR UPDATE SKIP LOCKED);
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END;
$northstar_muc_private_outbox_reap$;

-- runtime: this node acknowledges outbox deliveries for the next 90 seconds.
CREATE FUNCTION northstar_muc_private_receiver_renew(
    requested_node TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_private_receiver_renew$
BEGIN
    IF requested_node IS NULL
       OR requested_node !~ '^[A-Za-z0-9._-]{1,128}$' THEN
        RETURN FALSE;
    END IF;
    INSERT INTO cluster_muc_private_receivers (node_id, receiving_until)
    VALUES (requested_node,
            pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => 90))
    ON CONFLICT (node_id) DO UPDATE
       SET receiving_until = EXCLUDED.receiving_until;
    RETURN TRUE;
END;
$northstar_muc_private_receiver_renew$;

DO $pin_muc_private_outbox$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'the MUC private outbox requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_muc_private_outbox_enqueue(uuid,text,uuid,uuid,text,text,bool,text,text,text)',
        'northstar_muc_private_outbox_ack(uuid[],text)',
        'northstar_muc_private_outbox_claim(int4)',
        'northstar_muc_private_outbox_reap(int4)',
        'northstar_muc_private_receiver_renew(text)'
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
$pin_muc_private_outbox$;
