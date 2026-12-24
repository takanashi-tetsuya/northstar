-- Close three gaps of MIX channels for people who should not reach somebody.
--
-- 1. Blocking a person did not stop what they sent through a channel. The
--    channel is the sender of a message or presence on the wire, and the real
--    address of the participant was known only while the event was stored, so
--    the delivery could compare the block list with the channel alone. A
--    delivery event, and a dead letter made from it, now records the sender's
--    real address. It is read only to decide about blocking, by the server
--    that delivers, and is never sent. Node events (information, configuration,
--    lists, participants) come from the channel itself and have no sender, and
--    neither have the events that are already queued.
--
-- 2. Withdrawing an allowance left the person in the channel. A new capability
--    removes the participants whom the withdrawn entry allowed and no other
--    entry does, as a ban does. Owners and administrators need no entry and
--    stay. It concerns only channels with the allowlist access model, and only
--    the entry that was withdrawn: changing the access model removes nobody.
--
-- 3. The lists of allowed and banned addresses and the open invitations of a
--    channel had no limit. A channel now holds at most 10,000 entries in each
--    list and 1,000 open invitations. Lists above the limit stay as they are;
--    an entry they already have can still be written again.
--
-- One signature changes (the event insert takes the sender) and one function
-- is new; the others keep signature, owner and grants.

ALTER TABLE mix_delivery_events ADD COLUMN sender_jid VARCHAR(3071);
COMMENT ON COLUMN mix_delivery_events.sender_jid IS
    'Real bare JID of the participant whose message or presence this is, for the block lists of the recipients only; NULL when the channel itself is the sender.';
ALTER TABLE mix_delivery_dead_letters ADD COLUMN sender_jid VARCHAR(3071);
COMMENT ON COLUMN mix_delivery_dead_letters.sender_jid IS
    'mix_delivery_events.sender_jid of the event, so that a requeue keeps it.';

DROP FUNCTION northstar_mix_delivery_event_insert(uuid,uuid,text,text,uuid,bool,bool);

-- 0230 body; the event records its sender.
CREATE FUNCTION northstar_mix_delivery_event_insert(
    requested_event UUID,
    requested_channel UUID,
    requested_channel_jid TEXT,
    requested_template TEXT,
    requested_stanza_id UUID,
    requested_archive BOOLEAN,
    requested_encrypted BOOLEAN,
    requested_sender TEXT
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
       OR requested_archive IS DISTINCT FROM (requested_stanza_id IS NOT NULL)
       OR (requested_sender IS NOT NULL
           AND NOT northstar_mix_bare_jid_valid(requested_sender)) THEN
        RETURN NULL;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            'mix-delivery-capacity-v3:' ||
            ('mix_delivery_capacity'::pg_catalog.regclass)::pg_catalog.oid::pg_catalog.text,
            0));
    INSERT INTO mix_delivery_events(
        event_id,channel_id,channel_jid,stanza_template,authoritative_stanza_id,archive,encrypted,
        sender_jid
    ) VALUES (
        requested_event,requested_channel,requested_channel_jid,requested_template,
        requested_stanza_id,requested_archive,requested_encrypted,
        requested_sender
    )
    ON CONFLICT (event_id) DO NOTHING;
    GET DIAGNOSTICS created = ROW_COUNT;
    RETURN created = 1;
END;
$northstar_mix_delivery_event_insert$;

-- 0230 body; the dead letter keeps the sender.
CREATE OR REPLACE FUNCTION northstar_mix_delivery_dead_letter_move(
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
        original_created_at,original_expires_at,sender_jid
    )
    SELECT pg_catalog.gen_random_uuid(),recipient.delivery_id,event.event_id,
           event.channel_id,event.channel_jid,
           recipient.recipient_participant_id,recipient.recipient_jid,
           recipient.delivery_sequence,recipient.recipient_local_user_id,event.stanza_template,
           event.authoritative_stanza_id,event.archive,event.encrypted,
           recipient.attempt_count,requested_reason,pg_catalog.left(requested_error,2048),
           recipient.created_at,event.expires_at,event.sender_jid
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

-- 0230 body; the requeued event keeps the sender.
CREATE OR REPLACE FUNCTION northstar_mix_delivery_dead_letter_requeue(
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
        OR existing.encrypted IS DISTINCT FROM letter.encrypted
        OR existing.sender_jid IS DISTINCT FROM letter.sender_jid) THEN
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
            archive,encrypted,sender_jid,created_at,expires_at
        ) VALUES (
            letter.event_id,letter.channel_id,letter.channel_jid,letter.stanza_template,
            letter.authoritative_stanza_id,letter.archive,letter.encrypted,letter.sender_jid,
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

-- 0245 body; a list takes at most 10,000 entries (outcome 'full'). The channel
-- row lock serializes the count with every other writer of the lists.
CREATE OR REPLACE FUNCTION northstar_mix_access_entry_put(
    requested_channel UUID,
    requested_banned BOOLEAN,
    requested_pattern TEXT,
    requested_actor TEXT,
    requested_reason TEXT,
    presented_credential TEXT
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_access_entry_put$
DECLARE
    locked_frozen BOOLEAN;
BEGIN
    IF requested_channel IS NULL OR requested_banned IS NULL
       OR requested_pattern IS NULL
       OR pg_catalog.octet_length(requested_pattern) NOT BETWEEN 1 AND 3071
       OR requested_pattern <> pg_catalog.lower(requested_pattern)
       OR pg_catalog.strpos(requested_pattern, '/') <> 0
       OR (pg_catalog.strpos(requested_pattern, '@') <> 0
           AND NOT northstar_mix_bare_jid_valid(requested_pattern))
       OR NOT northstar_mix_bare_jid_valid(requested_actor)
       OR (requested_reason IS NOT NULL AND NOT requested_banned)
       OR (requested_reason IS NOT NULL
           AND pg_catalog.octet_length(requested_reason) > 1024) THEN
        RETURN NULL;
    END IF;
    -- 0245: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_actor, presented_credential);
    SELECT channel.owner_frozen_at IS NOT NULL INTO locked_frozen
      FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR UPDATE;
    IF NOT FOUND OR (NOT requested_banned AND locked_frozen) OR NOT EXISTS (
        SELECT 1 FROM mix_channel_roles role
         WHERE role.channel_id = requested_channel AND role.jid = requested_actor
           AND role.role IN ('owner', 'administrator')
    ) THEN
        RETURN 'forbidden';
    END IF;
    IF requested_banned THEN
        IF EXISTS (SELECT 1 FROM mix_allowed entry
                    WHERE entry.channel_id = requested_channel
                      AND entry.jid_pattern = requested_pattern) THEN
            RETURN 'conflict';
        END IF;
        IF NOT EXISTS (SELECT 1 FROM mix_banned entry
                        WHERE entry.channel_id = requested_channel
                          AND entry.jid_pattern = requested_pattern)
           AND (SELECT pg_catalog.count(*) FROM mix_banned entry
                 WHERE entry.channel_id = requested_channel) >= 10000 THEN
            RETURN 'full';
        END IF;
        INSERT INTO mix_banned (channel_id, jid_pattern, added_by, reason)
        VALUES (requested_channel, requested_pattern, requested_actor, requested_reason)
        ON CONFLICT (channel_id, jid_pattern) DO UPDATE
           SET added_by = EXCLUDED.added_by, reason = EXCLUDED.reason,
               created_at = pg_catalog.now();
    ELSE
        IF EXISTS (SELECT 1 FROM mix_banned entry
                    WHERE entry.channel_id = requested_channel
                      AND entry.jid_pattern = requested_pattern) THEN
            RETURN 'conflict';
        END IF;
        IF NOT EXISTS (SELECT 1 FROM mix_allowed entry
                        WHERE entry.channel_id = requested_channel
                          AND entry.jid_pattern = requested_pattern)
           AND (SELECT pg_catalog.count(*) FROM mix_allowed entry
                 WHERE entry.channel_id = requested_channel) >= 10000 THEN
            RETURN 'full';
        END IF;
        INSERT INTO mix_allowed (channel_id, jid_pattern, added_by)
        VALUES (requested_channel, requested_pattern, requested_actor)
        ON CONFLICT (channel_id, jid_pattern) DO UPDATE
           SET added_by = EXCLUDED.added_by, created_at = pg_catalog.now();
    END IF;
    RETURN 'stored';
END;
$northstar_mix_access_entry_put$;

-- 0245 body; FALSE also when the channel has 1,000 open invitations. The
-- statement before the count removed the expired ones.
CREATE OR REPLACE FUNCTION northstar_mix_invitation_issue(
    requested_invitation UUID,
    requested_channel UUID,
    requested_inviter TEXT,
    requested_invitee TEXT,
    requested_token_hash BYTEA,
    requested_lifetime_seconds BIGINT,
    presented_credential TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_invitation_issue$
DECLARE
    invites_allowed BOOLEAN;
BEGIN
    IF requested_invitation IS NULL OR requested_channel IS NULL
       OR NOT northstar_mix_bare_jid_valid(requested_inviter)
       OR NOT northstar_mix_bare_jid_valid(requested_invitee)
       OR requested_token_hash IS NULL
       OR pg_catalog.octet_length(requested_token_hash) <> 32
       OR requested_lifetime_seconds IS NULL THEN
        RETURN NULL;
    END IF;
    -- 0245: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_inviter, presented_credential);
    SELECT channel.allow_participant_invites INTO invites_allowed
      FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR UPDATE;
    IF NOT FOUND OR NOT (
        EXISTS (SELECT 1 FROM mix_channel_roles role
                 WHERE role.channel_id = requested_channel
                   AND role.jid = requested_inviter
                   AND role.role IN ('owner', 'administrator'))
        OR (invites_allowed AND EXISTS (
            SELECT 1 FROM mix_participants participant
             WHERE participant.channel_id = requested_channel
               AND participant.jid = requested_inviter))
    ) THEN
        RETURN FALSE;
    END IF;
    DELETE FROM mix_invitations invitation
     WHERE invitation.expires_at <= pg_catalog.now()
        OR invitation.consumed_at IS NOT NULL;
    IF (SELECT pg_catalog.count(*) FROM mix_invitations invitation
         WHERE invitation.channel_id = requested_channel
           AND invitation.consumed_at IS NULL) >= 1000 THEN
        RETURN FALSE;
    END IF;
    INSERT INTO mix_invitations (id, channel_id, inviter_jid, invitee_jid, token_hash, expires_at)
    VALUES (requested_invitation, requested_channel, requested_inviter, requested_invitee,
            requested_token_hash,
            pg_catalog.now() + pg_catalog.make_interval(
                secs => GREATEST(60, LEAST(86400, requested_lifetime_seconds))::DOUBLE PRECISION));
    RETURN TRUE;
END;
$northstar_mix_invitation_issue$;

-- 0211 body; the limit of the allowed list applies to invitees as well.
CREATE OR REPLACE FUNCTION northstar_mix_invitation_consume(
    requested_channel UUID,
    requested_inviter TEXT,
    requested_invitee TEXT,
    requested_token_hash BYTEA
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_invitation_consume$
DECLARE
    locked_access_model TEXT;
    locked_frozen BOOLEAN;
BEGIN
    IF requested_channel IS NULL
       OR NOT northstar_mix_bare_jid_valid(requested_inviter)
       OR NOT northstar_mix_bare_jid_valid(requested_invitee)
       OR requested_token_hash IS NULL
       OR pg_catalog.octet_length(requested_token_hash) <> 32 THEN
        RETURN NULL;
    END IF;
    SELECT channel.access_model, channel.owner_frozen_at IS NOT NULL
      INTO locked_access_model, locked_frozen
      FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR UPDATE;
    -- A frozen channel admits nobody new, as northstar_mix_access_entry_put.
    IF NOT FOUND OR locked_access_model <> 'allowlist' OR locked_frozen OR EXISTS (
        SELECT 1 FROM mix_banned entry
         WHERE entry.channel_id = requested_channel
           AND entry.jid_pattern IN (requested_invitee,
                                     pg_catalog.split_part(requested_invitee, '@', 2))
    ) THEN
        RETURN FALSE;
    END IF;
    -- The invitation adds its invitee to the allowed list. A full list leaves
    -- it unspent, so it still works after an entry was removed.
    IF NOT EXISTS (SELECT 1 FROM mix_allowed entry
                    WHERE entry.channel_id = requested_channel
                      AND entry.jid_pattern = requested_invitee)
       AND (SELECT pg_catalog.count(*) FROM mix_allowed entry
             WHERE entry.channel_id = requested_channel) >= 10000 THEN
        RETURN FALSE;
    END IF;
    UPDATE mix_invitations invitation
       SET consumed_at = pg_catalog.now()
     WHERE invitation.channel_id = requested_channel
       AND invitation.inviter_jid = requested_inviter
       AND invitation.invitee_jid = requested_invitee
       AND invitation.token_hash = requested_token_hash
       AND invitation.consumed_at IS NULL
       AND invitation.expires_at > pg_catalog.now();
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    INSERT INTO mix_allowed (channel_id, jid_pattern, added_by)
    VALUES (requested_channel, requested_invitee, requested_inviter)
    ON CONFLICT (channel_id, jid_pattern) DO NOTHING;
    RETURN TRUE;
END;
$northstar_mix_invitation_consume$;

-- Remove the participants whom a withdrawn entry of the allowed list let in and
-- whom no other entry, for the address or its domain, allows. Returns what
-- northstar_mix_banned_participants_remove returns. Empty unless the actor is
-- an owner or administrator, the channel admits only allowed addresses, and
-- the entry is gone.
CREATE FUNCTION northstar_mix_disallowed_participants_remove(
    requested_channel UUID,
    requested_pattern TEXT,
    requested_actor TEXT,
    presented_credential TEXT
) RETURNS TABLE (
    channel_id UUID,
    participant_id UUID,
    jid TEXT,
    nick TEXT,
    role TEXT,
    joined_at TIMESTAMPTZ,
    jid_visibility TEXT,
    private_messages TEXT,
    vcard TEXT,
    share_presence BOOLEAN
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_disallowed_participants_remove$
#variable_conflict use_column
DECLARE
    disallowed UUID[];
BEGIN
    IF requested_channel IS NULL
       OR requested_pattern IS NULL
       OR pg_catalog.octet_length(requested_pattern) NOT BETWEEN 1 AND 3071
       OR NOT northstar_mix_bare_jid_valid(requested_actor) THEN
        RETURN;
    END IF;
    PERFORM northstar_stream_jid_require(requested_actor, presented_credential);
    PERFORM 1 FROM mix_channels channel
     WHERE channel.id = requested_channel
       AND channel.access_model = 'allowlist'
     FOR UPDATE;
    IF NOT FOUND OR NOT EXISTS (
        SELECT 1 FROM mix_channel_roles held
         WHERE held.channel_id = requested_channel AND held.jid = requested_actor
           AND held.role IN ('owner', 'administrator')
    ) THEN
        RETURN;
    END IF;
    SELECT pg_catalog.array_agg(participant.participant_id) INTO disallowed
      FROM mix_participants participant
     WHERE participant.channel_id = requested_channel
       AND (participant.jid = requested_pattern
            OR pg_catalog.split_part(participant.jid, '@', 2) = requested_pattern)
       AND NOT EXISTS (
           SELECT 1 FROM mix_allowed entry
            WHERE entry.channel_id = requested_channel
              AND entry.jid_pattern IN (participant.jid,
                                        pg_catalog.split_part(participant.jid, '@', 2)))
       AND NOT EXISTS (
           SELECT 1 FROM mix_channel_roles held
            WHERE held.channel_id = requested_channel AND held.jid = participant.jid);
    IF disallowed IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT participant.channel_id, participant.participant_id, participant.jid::TEXT,
           participant.nick::TEXT, participant.role::TEXT, participant.joined_at,
           stored.jid_visibility::TEXT, stored.private_messages::TEXT,
           stored.vcard::TEXT, stored.share_presence
      FROM mix_participants participant
      JOIN mix_participant_preferences stored
        ON stored.channel_id = participant.channel_id
       AND stored.participant_id = participant.participant_id
     WHERE participant.channel_id = requested_channel
       AND participant.participant_id = ANY (disallowed)
     ORDER BY participant.participant_id
       FOR UPDATE OF participant, stored;
    DELETE FROM mix_participants participant
     WHERE participant.channel_id = requested_channel
       AND participant.participant_id = ANY (disallowed);
END;
$northstar_mix_disallowed_participants_remove$;

DO $pin_mix_peer_controls$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'MIX peer controls require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_mix_delivery_event_insert(uuid,uuid,text,text,uuid,bool,bool,text)',
        'northstar_mix_delivery_dead_letter_move(uuid,uuid,text,text)',
        'northstar_mix_delivery_dead_letter_requeue(uuid)',
        'northstar_mix_access_entry_put(uuid,bool,text,text,text,text)',
        'northstar_mix_invitation_issue(uuid,uuid,text,text,bytea,int8,text)',
        'northstar_mix_invitation_consume(uuid,text,text,bytea)',
        'northstar_mix_disallowed_participants_remove(uuid,text,text,text)'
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
$pin_mix_peer_controls$;
