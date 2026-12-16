-- Move hosted MIX channel events (messages, presence, participants,
-- information, configuration, access list, jidmap and avatar items) behind
-- capabilities (database role split, MIX slice three).
--
-- Runtime wrote mix_events with arbitrary SQL and row-locked it with
-- FOR UPDATE. A caller with arbitrary runtime SQL could store an event under
-- any publisher address, publish presence for another participant's
-- resource, keep a channel's message history past its limit, keep stale
-- presence alive forever, rewrite or delete any message, and remove the
-- participant item of a participant who is still in the channel.
--
-- Every write and every row lock on mix_events now goes through one of the
-- SECURITY DEFINER capabilities below, owned by the migration role, with
-- search_path pinned and EXECUTE granted only to runtime by the capability
-- manifest. Runtime keeps SELECT on mix_events and loses INSERT, UPDATE and
-- DELETE. The RFC 7622 identity migration keeps its migrator-role
-- statements.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an
-- empty set for a table result); an authority or precondition failure
-- returns FALSE or an empty set.
--
-- Invariants the capabilities add over the statements they replace:
--   * a stored event's publisher address is the stored address of a current
--     participant of the channel, never one the caller supplies; message
--     and presence items always have such a publisher, a participants item
--     is the publisher's own, and a presence item records a publishing full
--     JID of that participant;
--   * the retention limits are applied in the same call, under the channel
--     row lock the runtime holds: the channel's stored max_events for
--     messages, one current information and configuration item, one avatar
--     metadata item and 64 avatar data items;
--   * message history is never deleted here, and a message is tombstoned
--     only by its publisher when the channel allows that, or by the role the
--     channel's retraction rights name;
--   * a participants item is removed only after its participant has left,
--     and an access list item only after its entry is gone;
--   * presence refresh and expiry never use a time past the database clock.
--
-- Runtime still runs the same checks before it calls these capabilities, so
-- it can tell the caller which check failed; the capabilities repeat each
-- check under the channel lock.

-- Store one event. Returns (TRUE, id) for a stored or replaced item,
-- (FALSE, NULL) when a message item with the same id already exists, and an
-- empty set for invalid input, a missing channel or a publisher that is not
-- a current participant.
CREATE FUNCTION northstar_mix_event_store(
    requested_channel UUID,
    requested_node TEXT,
    requested_item_id TEXT,
    requested_publisher UUID,
    requested_payload TEXT,
    requested_source_full_jid TEXT
) RETURNS TABLE (stored BOOLEAN, event_id UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_event_store$
#variable_conflict use_column
DECLARE
    locked_max_events INTEGER;
    publisher_jid TEXT;
    new_id UUID := pg_catalog.gen_random_uuid();
    written UUID;
BEGIN
    IF requested_channel IS NULL
       OR requested_node IS NULL
       OR requested_node NOT IN (
           'urn:xmpp:mix:nodes:messages', 'urn:xmpp:mix:nodes:presence',
           'urn:xmpp:mix:nodes:participants', 'urn:xmpp:mix:nodes:info',
           'urn:xmpp:mix:nodes:config', 'urn:xmpp:mix:nodes:allowed',
           'urn:xmpp:mix:nodes:banned', 'urn:xmpp:mix:nodes:jidmap',
           'urn:xmpp:avatar:data', 'urn:xmpp:avatar:metadata')
       OR requested_item_id IS NULL
       OR requested_item_id = ''
       OR pg_catalog.length(requested_item_id) > 3071
       OR requested_payload IS NULL
       OR pg_catalog.octet_length(requested_payload) > 1048576
       OR (requested_node IN ('urn:xmpp:mix:nodes:messages',
                              'urn:xmpp:mix:nodes:presence',
                              'urn:xmpp:mix:nodes:participants')
           AND requested_publisher IS NULL)
       OR (requested_node = 'urn:xmpp:mix:nodes:participants'
           AND requested_item_id <> requested_publisher::TEXT)
       OR ((requested_node = 'urn:xmpp:mix:nodes:presence')
           <> (requested_source_full_jid IS NOT NULL))
       OR (requested_source_full_jid IS NOT NULL
           AND (pg_catalog.strpos(requested_source_full_jid, '/') <= 1
                OR pg_catalog.length(requested_source_full_jid) > 4095)) THEN
        RETURN;
    END IF;
    SELECT channel.max_events INTO locked_max_events
      FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF requested_publisher IS NOT NULL THEN
        SELECT participant.jid INTO publisher_jid
          FROM mix_participants participant
         WHERE participant.channel_id = requested_channel
           AND participant.participant_id = requested_publisher;
        IF NOT FOUND THEN
            RETURN;
        END IF;
        -- A presence item belongs to one of the publisher's own resources.
        IF requested_source_full_jid IS NOT NULL
           AND pg_catalog.split_part(requested_source_full_jid, '/', 1)
               <> publisher_jid THEN
            RETURN;
        END IF;
    END IF;
    IF requested_node = 'urn:xmpp:avatar:metadata' THEN
        -- Avatar metadata is a singleton current-state node.
        DELETE FROM mix_events stale
         WHERE stale.channel_id = requested_channel
           AND stale.node = requested_node
           AND stale.item_id <> requested_item_id;
    END IF;
    IF requested_node = 'urn:xmpp:mix:nodes:messages' THEN
        INSERT INTO mix_events AS existing
               (id, channel_id, node, item_id, publisher_id, publisher_jid,
                payload, source_full_jid, created_at)
        VALUES (new_id, requested_channel, requested_node, requested_item_id,
                requested_publisher, publisher_jid, requested_payload, NULL,
                pg_catalog.clock_timestamp())
        ON CONFLICT (channel_id, node, item_id) DO NOTHING
        RETURNING existing.id INTO written;
    ELSE
        INSERT INTO mix_events AS existing
               (id, channel_id, node, item_id, publisher_id, publisher_jid,
                payload, source_full_jid, created_at)
        VALUES (new_id, requested_channel, requested_node, requested_item_id,
                requested_publisher, publisher_jid, requested_payload,
                requested_source_full_jid, pg_catalog.clock_timestamp())
        ON CONFLICT (channel_id, node, item_id) DO UPDATE
           SET publisher_id = EXCLUDED.publisher_id,
               publisher_jid = EXCLUDED.publisher_jid,
               payload = EXCLUDED.payload,
               source_full_jid = EXCLUDED.source_full_jid,
               -- Read the clock after the row lock is granted: a refresh that
               -- waited behind a recovery sweep must not carry the earlier
               -- time from VALUES.
               created_at = pg_catalog.clock_timestamp()
        RETURNING existing.id INTO written;
    END IF;
    IF written IS NULL THEN
        RETURN QUERY SELECT FALSE, NULL::UUID;
        RETURN;
    END IF;
    -- Message history is retained up to the channel's own limit; current-state
    -- nodes are independent of message traffic.
    DELETE FROM mix_events old
     WHERE old.channel_id = requested_channel
       AND old.node = 'urn:xmpp:mix:nodes:messages'
       AND old.id NOT IN (
           SELECT kept.id FROM mix_events kept
            WHERE kept.channel_id = requested_channel
              AND kept.node = 'urn:xmpp:mix:nodes:messages'
            ORDER BY kept.created_at DESC, kept.id DESC
            LIMIT locked_max_events);
    DELETE FROM mix_events old
     WHERE old.channel_id = requested_channel
       AND old.node IN ('urn:xmpp:mix:nodes:info', 'urn:xmpp:mix:nodes:config')
       AND old.id NOT IN (
           SELECT DISTINCT ON (kept.node) kept.id FROM mix_events kept
            WHERE kept.channel_id = requested_channel
              AND kept.node IN ('urn:xmpp:mix:nodes:info',
                                'urn:xmpp:mix:nodes:config')
            ORDER BY kept.node, kept.created_at DESC, kept.id DESC);
    IF requested_node = 'urn:xmpp:avatar:data' THEN
        DELETE FROM mix_events old
         WHERE old.channel_id = requested_channel
           AND old.node = requested_node
           AND old.id NOT IN (
               SELECT kept.id FROM mix_events kept
                WHERE kept.channel_id = requested_channel
                  AND kept.node = requested_node
                ORDER BY kept.created_at DESC, kept.id DESC
                LIMIT 64);
    END IF;
    -- event_id names this publication (its delivery event), not the row: a
    -- replaced current-state item keeps its row id, so a fresh id is returned
    -- as the runtime did before this migration.
    RETURN QUERY SELECT TRUE, new_id;
END;
$northstar_mix_event_store$;

-- Remove one current-state item: a participants item whose participant has
-- left, an access list item whose entry is gone, or an avatar item. Message,
-- presence, information and configuration items have their own paths.
CREATE FUNCTION northstar_mix_event_remove(
    requested_channel UUID,
    requested_node TEXT,
    requested_item_id TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_event_remove$
BEGIN
    IF requested_channel IS NULL
       OR requested_node IS NULL
       OR requested_node NOT IN (
           'urn:xmpp:mix:nodes:participants', 'urn:xmpp:mix:nodes:allowed',
           'urn:xmpp:mix:nodes:banned', 'urn:xmpp:avatar:data',
           'urn:xmpp:avatar:metadata')
       OR requested_item_id IS NULL
       OR requested_item_id = '' THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    IF requested_node = 'urn:xmpp:mix:nodes:participants' AND EXISTS (
           SELECT 1 FROM mix_participants participant
            WHERE participant.channel_id = requested_channel
              AND participant.participant_id::TEXT = requested_item_id) THEN
        RETURN FALSE;
    END IF;
    IF requested_node = 'urn:xmpp:mix:nodes:allowed' AND EXISTS (
           SELECT 1 FROM mix_allowed entry
            WHERE entry.channel_id = requested_channel
              AND entry.jid_pattern = requested_item_id) THEN
        RETURN FALSE;
    END IF;
    IF requested_node = 'urn:xmpp:mix:nodes:banned' AND EXISTS (
           SELECT 1 FROM mix_banned entry
            WHERE entry.channel_id = requested_channel
              AND entry.jid_pattern = requested_item_id) THEN
        RETURN FALSE;
    END IF;
    DELETE FROM mix_events item
     WHERE item.channel_id = requested_channel
       AND item.node = requested_node
       AND item.item_id = requested_item_id;
    RETURN FOUND;
END;
$northstar_mix_event_remove$;

-- Remove every presence item of one participant, returning them so the
-- caller can announce each as unavailable.
CREATE FUNCTION northstar_mix_presence_remove(
    requested_channel UUID,
    requested_participant UUID
) RETURNS TABLE (item_id TEXT, payload TEXT, source_full_jid TEXT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_presence_remove$
#variable_conflict use_column
BEGIN
    IF requested_channel IS NULL OR requested_participant IS NULL THEN
        RETURN;
    END IF;
    PERFORM 1 FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    RETURN QUERY
    DELETE FROM mix_events item
     WHERE item.channel_id = requested_channel
       AND item.node = 'urn:xmpp:mix:nodes:presence'
       AND item.publisher_id = requested_participant
    RETURNING item.item_id::TEXT, item.payload, item.source_full_jid::TEXT;
END;
$northstar_mix_presence_remove$;

-- Remove one presence item of one participant, by its public item id.
CREATE FUNCTION northstar_mix_presence_item_remove(
    requested_channel UUID,
    requested_participant UUID,
    requested_item_id TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_presence_item_remove$
BEGIN
    IF requested_channel IS NULL OR requested_participant IS NULL
       OR requested_item_id IS NULL OR requested_item_id = '' THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    DELETE FROM mix_events item
     WHERE item.channel_id = requested_channel
       AND item.node = 'urn:xmpp:mix:nodes:presence'
       AND item.publisher_id = requested_participant
       AND item.item_id = requested_item_id;
    RETURN FOUND;
END;
$northstar_mix_presence_item_remove$;

-- Retract the presence one participant published from one full JID.
CREATE FUNCTION northstar_mix_presence_retract(
    requested_channel UUID,
    requested_participant UUID,
    requested_source_full_jid TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_presence_retract$
BEGIN
    IF requested_channel IS NULL OR requested_participant IS NULL
       OR requested_source_full_jid IS NULL
       OR pg_catalog.strpos(requested_source_full_jid, '/') <= 1 THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    DELETE FROM mix_events item
     WHERE item.channel_id = requested_channel
       AND item.node = 'urn:xmpp:mix:nodes:presence'
       AND item.publisher_id = requested_participant
       AND item.source_full_jid = requested_source_full_jid;
    RETURN FOUND;
END;
$northstar_mix_presence_retract$;

-- Refresh the presence one participant published from one full JID, so that
-- recovery does not expire it. The refresh time never passes the database
-- clock. FALSE when there is no such presence.
CREATE FUNCTION northstar_mix_presence_touch(
    requested_channel UUID,
    requested_participant UUID,
    requested_source_full_jid TEXT,
    requested_cutoff TIMESTAMPTZ
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_presence_touch$
BEGIN
    IF requested_channel IS NULL OR requested_participant IS NULL
       OR requested_source_full_jid IS NULL
       OR pg_catalog.strpos(requested_source_full_jid, '/') <= 1 THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    UPDATE mix_events item
       SET created_at = GREATEST(
               item.created_at,
               pg_catalog.clock_timestamp(),
               LEAST(requested_cutoff, pg_catalog.clock_timestamp()))
     WHERE item.channel_id = requested_channel
       AND item.node = 'urn:xmpp:mix:nodes:presence'
       AND item.source_full_jid = requested_source_full_jid
       AND item.publisher_id = requested_participant;
    RETURN FOUND;
END;
$northstar_mix_presence_touch$;

-- Lock a channel's presence items, in publication order, with their
-- publishers and preferences, for a change that moves them.
CREATE FUNCTION northstar_mix_presence_lock(
    requested_channel UUID
) RETURNS TABLE (
    item_id TEXT,
    payload TEXT,
    source_full_jid TEXT,
    participant_id UUID,
    jid TEXT,
    nick TEXT,
    jid_visibility TEXT,
    private_messages TEXT,
    vcard TEXT,
    share_presence BOOLEAN
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_presence_lock$
#variable_conflict use_column
BEGIN
    IF requested_channel IS NULL THEN
        RETURN;
    END IF;
    PERFORM 1 FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT item.item_id::TEXT, item.payload, item.source_full_jid::TEXT,
           participant.participant_id, participant.jid::TEXT,
           participant.nick::TEXT, stored.jid_visibility::TEXT,
           stored.private_messages::TEXT, stored.vcard::TEXT,
           stored.share_presence
      FROM mix_events item
      JOIN mix_participants participant
        ON participant.channel_id = item.channel_id
       AND participant.participant_id = item.publisher_id
      JOIN mix_participant_preferences stored
        ON stored.channel_id = participant.channel_id
       AND stored.participant_id = participant.participant_id
     WHERE item.channel_id = requested_channel
       AND item.node = 'urn:xmpp:mix:nodes:presence'
     ORDER BY item.created_at, item.id
       FOR UPDATE OF item;
END;
$northstar_mix_presence_lock$;

-- Expire presence older than the recovery cutoff, at most one page, skipping
-- items another transaction holds. The cutoff never passes the database
-- clock and the page never exceeds 128 items. Returns the expired items with
-- their publishers, when still participants.
CREATE FUNCTION northstar_mix_presence_expire(
    requested_cutoff TIMESTAMPTZ,
    requested_budget INTEGER
) RETURNS TABLE (
    channel_id UUID,
    participant_id UUID,
    jid TEXT,
    nick TEXT,
    item_id TEXT,
    payload TEXT,
    source_full_jid TEXT
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_presence_expire$
#variable_conflict use_column
BEGIN
    IF requested_cutoff IS NULL OR requested_budget IS NULL
       OR requested_budget < 1 THEN
        RETURN;
    END IF;
    RETURN QUERY
    WITH stale AS (
        SELECT item.id FROM mix_events item
         WHERE item.node = 'urn:xmpp:mix:nodes:presence'
           AND item.created_at < LEAST(requested_cutoff,
                                       pg_catalog.clock_timestamp())
         ORDER BY item.created_at, item.id
         LIMIT LEAST(requested_budget, 128)
           FOR UPDATE SKIP LOCKED
    ), deleted AS (
        DELETE FROM mix_events item USING stale
         WHERE item.id = stale.id
        RETURNING item.channel_id, item.publisher_id, item.item_id,
                  item.payload, item.source_full_jid
    )
    SELECT deleted.channel_id, deleted.publisher_id, participant.jid::TEXT,
           participant.nick::TEXT, deleted.item_id::TEXT, deleted.payload,
           deleted.source_full_jid::TEXT
      FROM deleted
      LEFT JOIN mix_participants participant
        ON participant.channel_id = deleted.channel_id
       AND participant.participant_id = deleted.publisher_id
     ORDER BY deleted.channel_id, deleted.publisher_id, deleted.item_id;
END;
$northstar_mix_presence_expire$;

-- Lock one message for a retraction. Returns its publisher address (NULL
-- when the publisher is unknown); empty when there is no such message.
CREATE FUNCTION northstar_mix_message_lock(
    requested_channel UUID,
    requested_item_id TEXT
) RETURNS TABLE (publisher_jid TEXT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_message_lock$
#variable_conflict use_column
BEGIN
    IF requested_channel IS NULL OR requested_item_id IS NULL
       OR requested_item_id = '' THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT item.publisher_jid::TEXT
      FROM mix_events item
     WHERE item.channel_id = requested_channel
       AND item.node = 'urn:xmpp:mix:nodes:messages'
       AND item.item_id = requested_item_id
       FOR UPDATE;
END;
$northstar_mix_message_lock$;

-- Replace a message with its retraction tombstone. The actor must be a
-- current participant and either the message's publisher, in a channel that
-- lets participants retract their own messages, or hold the role the
-- channel's administrator retraction rights name.
CREATE FUNCTION northstar_mix_message_tombstone(
    requested_channel UUID,
    requested_item_id TEXT,
    requested_actor TEXT,
    requested_payload TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_message_tombstone$
DECLARE
    locked mix_channels%ROWTYPE;
    target_publisher TEXT;
    actor_role TEXT;
BEGIN
    IF requested_channel IS NULL OR requested_item_id IS NULL
       OR requested_item_id = ''
       OR NOT northstar_mix_bare_jid_valid(requested_actor)
       OR requested_payload IS NULL
       OR pg_catalog.octet_length(requested_payload) > 1048576 THEN
        RETURN NULL;
    END IF;
    SELECT channel.* INTO locked
      FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    SELECT item.publisher_jid INTO target_publisher
      FROM mix_events item
     WHERE item.channel_id = requested_channel
       AND item.node = 'urn:xmpp:mix:nodes:messages'
       AND item.item_id = requested_item_id
       FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    IF NOT EXISTS (
           SELECT 1 FROM mix_participants participant
            WHERE participant.channel_id = requested_channel
              AND participant.jid = requested_actor) THEN
        RETURN FALSE;
    END IF;
    SELECT assigned.role INTO actor_role
      FROM mix_channel_roles assigned
     WHERE assigned.channel_id = requested_channel
       AND assigned.jid = requested_actor;
    IF NOT ((locked.allow_user_message_retraction
             AND target_publisher IS NOT DISTINCT FROM requested_actor)
            OR (locked.administrator_retraction_rights = 'administrators'
                AND actor_role IS NOT NULL)
            OR (locked.administrator_retraction_rights = 'owners'
                AND actor_role IS NOT DISTINCT FROM 'owner')) THEN
        RETURN FALSE;
    END IF;
    UPDATE mix_events item
       SET payload = requested_payload
     WHERE item.channel_id = requested_channel
       AND item.node = 'urn:xmpp:mix:nodes:messages'
       AND item.item_id = requested_item_id;
    RETURN TRUE;
END;
$northstar_mix_message_tombstone$;

-- Replace the 0214 nick change. 0214 checked only the nicks of the other
-- participants of the channel, so a channel that enforces registered nicks
-- accepted any nick after the join, and a participant could take a nick
-- another address registered on the service. The replacement takes the same
-- actor, nick and channel locks, in the same order, as the registration
-- capability, and refuses both. Outcomes: set, conflict (another participant
-- holds the nick, or another address registered it), registered_nick_required
-- (the channel enforces registered nicks and the nick is not the address's
-- registered nick), not_participant, missing.
CREATE OR REPLACE FUNCTION northstar_mix_participant_set_nick(
    requested_channel UUID,
    requested_jid TEXT,
    requested_nick TEXT
) RETURNS TABLE (
    outcome TEXT,
    channel_id UUID,
    participant_id UUID,
    jid TEXT,
    nick TEXT,
    role TEXT,
    joined_at TIMESTAMPTZ
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_participant_set_nick$
#variable_conflict use_column
DECLARE
    channel_service TEXT;
    locked mix_channels%ROWTYPE;
    registered TEXT;
BEGIN
    IF requested_channel IS NULL
       OR NOT northstar_mix_bare_jid_valid(requested_jid)
       OR requested_nick IS NULL
       OR pg_catalog.octet_length(requested_nick) NOT BETWEEN 1 AND 1023 THEN
        RETURN;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('mix-actor:' || requested_jid, 0));
    -- A channel's service never changes, so it can name the nick lock before
    -- the channel row is locked.
    SELECT channel.service_domain INTO channel_service
      FROM mix_channels channel
     WHERE channel.id = requested_channel;
    IF NOT FOUND THEN
        outcome := 'missing';
        RETURN NEXT;
        RETURN;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            'mix-nick:' || channel_service || ':' || requested_nick, 0));
    SELECT channel.* INTO locked
      FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR UPDATE;
    IF NOT FOUND THEN
        outcome := 'missing';
        RETURN NEXT;
        RETURN;
    END IF;
    IF EXISTS (
        SELECT 1 FROM mix_participants other
         WHERE other.channel_id = requested_channel
           AND other.nick = requested_nick
           AND other.jid <> requested_jid
    ) OR EXISTS (
        SELECT 1 FROM mix_registered_nicks registration
         WHERE registration.service_domain = locked.service_domain
           AND registration.nick = requested_nick
           AND registration.jid <> requested_jid
    ) THEN
        outcome := 'conflict';
        RETURN NEXT;
        RETURN;
    END IF;
    IF locked.enforce_registered_nick THEN
        SELECT registration.nick INTO registered
          FROM mix_registered_nicks registration
         WHERE registration.service_domain = locked.service_domain
           AND registration.jid = requested_jid;
        IF registered IS DISTINCT FROM requested_nick THEN
            outcome := 'registered_nick_required';
            RETURN NEXT;
            RETURN;
        END IF;
    END IF;
    UPDATE mix_participants participant
       SET nick = requested_nick,
           updated_at = pg_catalog.now()
     WHERE participant.channel_id = requested_channel
       AND participant.jid = requested_jid
    RETURNING participant.channel_id, participant.participant_id, participant.jid::TEXT,
              participant.nick::TEXT, participant.role::TEXT, participant.joined_at
         INTO channel_id, participant_id, jid, nick, role, joined_at;
    IF NOT FOUND THEN
        outcome := 'not_participant';
        RETURN NEXT;
        RETURN;
    END IF;
    outcome := 'set';
    RETURN NEXT;
END;
$northstar_mix_participant_set_nick$;

DO $pin_mix_event_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'MIX event capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_mix_event_store(uuid,text,text,uuid,text,text)',
        'northstar_mix_event_remove(uuid,text,text)',
        'northstar_mix_presence_remove(uuid,uuid)',
        'northstar_mix_presence_item_remove(uuid,uuid,text)',
        'northstar_mix_presence_retract(uuid,uuid,text)',
        'northstar_mix_presence_touch(uuid,uuid,text,timestamptz)',
        'northstar_mix_presence_lock(uuid)',
        'northstar_mix_presence_expire(timestamptz,int4)',
        'northstar_mix_message_lock(uuid,text)',
        'northstar_mix_message_tombstone(uuid,text,text,text)',
        'northstar_mix_participant_set_nick(uuid,text,text)'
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
$pin_mix_event_capabilities$;
