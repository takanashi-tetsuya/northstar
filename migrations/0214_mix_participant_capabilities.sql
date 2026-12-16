-- Move hosted MIX participants, their stable identities, node
-- subscriptions, preferences and registered nicks behind capabilities
-- (database role split, MIX slice two).
--
-- Runtime wrote mix_participant_identities, mix_participants,
-- mix_subscriptions, mix_participant_preferences and mix_registered_nicks
-- with arbitrary SQL and row-locked mix_participants and
-- mix_participant_preferences with FOR UPDATE. A caller with arbitrary
-- runtime SQL could join a channel past its participant limit, while it is
-- frozen, from a banned address or past its allow list, take a nick another
-- participant holds, register a nick another address holds, give a
-- participant any role, subscribe to nodes that do not exist, or remove any
-- participant from any channel.
--
-- Every write and every row lock on those tables now goes through one of the
-- SECURITY DEFINER capabilities below, owned by the migration role, with
-- search_path pinned and EXECUTE granted only to runtime by the capability
-- manifest. Runtime keeps SELECT on the five tables and loses INSERT, UPDATE
-- and DELETE. The RFC 7622 identity migration keeps its migrator-role
-- statements.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an
-- empty set for a table result); an authority or precondition failure
-- returns FALSE, a named outcome or an empty set.
--
-- Invariants the capabilities add over the statements they replace:
--   * a new participant joins only while the channel is not frozen and has
--     fewer participants than its limit, counted while holding the same
--     channel advisory lock and channel row lock the runtime took; a joiner
--     is never banned, passes the allow list unless it holds a role, takes
--     the role the role table gives it and a nick no other participant of
--     the channel holds, and meets the channel's nick and address
--     visibility rules;
--   * a nick change or a registered nick never collides with another
--     address in the channel or the service, checked under the channel lock
--     and the same per-actor and per-nick advisory locks the runtime took;
--   * preferences fit the channel's address visibility, and subscriptions
--     name only MIX nodes, for an existing participant;
--   * a participant leaves only by its own address, and a ban removes only
--     the addresses its ban list entry matches.
--
-- Migration 0211's configuration capability is replaced so that a role
-- grant refused because an account was deleted after the configuration
-- checked it fails the transaction (40001) instead of leaving the channel
-- without that owner.
--
-- Runtime still runs the same checks before it calls these capabilities, so
-- it can tell the caller which check failed; the capabilities repeat each
-- check under the channel lock.

CREATE FUNCTION northstar_mix_participant_preference_valid(
    requested_jid_visibility TEXT,
    requested_private_messages TEXT,
    requested_vcard TEXT,
    requested_share_presence BOOLEAN
) RETURNS BOOLEAN
LANGUAGE sql IMMUTABLE SECURITY DEFINER
AS $northstar_mix_participant_preference_valid$
    SELECT COALESCE(
               requested_jid_visibility IN ('default', 'never', 'always', 'prefer not')
               AND requested_private_messages IN ('allow', 'block')
               AND requested_vcard IN ('allow', 'block')
               AND requested_share_presence IS NOT NULL,
               FALSE);
$northstar_mix_participant_preference_valid$;

CREATE FUNCTION northstar_mix_subscription_nodes_valid(
    requested_nodes TEXT[]
) RETURNS BOOLEAN
LANGUAGE sql IMMUTABLE SECURITY DEFINER
AS $northstar_mix_subscription_nodes_valid$
    SELECT requested_nodes IS NOT NULL
       AND pg_catalog.cardinality(requested_nodes) <= 10
       AND NOT EXISTS (
           SELECT 1 FROM pg_catalog.unnest(requested_nodes) listed(node)
            WHERE listed.node IS NULL
               OR listed.node NOT IN (
                   'urn:xmpp:mix:nodes:messages',
                   'urn:xmpp:mix:nodes:presence',
                   'urn:xmpp:mix:nodes:participants',
                   'urn:xmpp:mix:nodes:info',
                   'urn:xmpp:mix:nodes:config',
                   'urn:xmpp:mix:nodes:allowed',
                   'urn:xmpp:mix:nodes:banned',
                   'urn:xmpp:mix:nodes:jidmap',
                   'urn:xmpp:avatar:data',
                   'urn:xmpp:avatar:metadata'));
$northstar_mix_subscription_nodes_valid$;

-- Join a channel, or update a participant that already joined. Outcomes:
-- joined, missing (no channel), not_allowed (address visibility, allow
-- list, or a frozen channel for a new participant), missing_nick,
-- nick_conflict, banned, full. Only joined carries the participant.
CREATE FUNCTION northstar_mix_participant_join(
    requested_channel UUID,
    requested_jid TEXT,
    requested_nick TEXT,
    requested_jid_visibility TEXT,
    requested_private_messages TEXT,
    requested_vcard TEXT,
    requested_share_presence BOOLEAN,
    requested_replace_preference BOOLEAN,
    requested_nodes TEXT[]
) RETURNS TABLE (
    outcome TEXT,
    participant_id UUID,
    nick TEXT,
    role TEXT,
    joined_at TIMESTAMPTZ,
    newly_joined BOOLEAN,
    nick_changed BOOLEAN,
    jid_visibility TEXT,
    private_messages TEXT,
    vcard TEXT,
    share_presence BOOLEAN
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_participant_join$
#variable_conflict use_column
DECLARE
    locked mix_channels%ROWTYPE;
    existing mix_participants%ROWTYPE;
    registered TEXT;
    joiner_domain TEXT;
    participant_count BIGINT;
    granted_role TEXT;
    joined_id UUID;
BEGIN
    IF requested_channel IS NULL
       OR NOT northstar_mix_bare_jid_valid(requested_jid)
       OR (requested_nick IS NOT NULL
           AND pg_catalog.octet_length(requested_nick) NOT BETWEEN 1 AND 1023)
       OR NOT northstar_mix_participant_preference_valid(
               requested_jid_visibility, requested_private_messages,
               requested_vcard, requested_share_presence)
       OR requested_replace_preference IS NULL
       OR NOT northstar_mix_subscription_nodes_valid(requested_nodes) THEN
        RETURN;
    END IF;
    -- The runtime takes this advisory lock and then the channel row lock
    -- before it counts; take both again so a join that skipped the runtime
    -- still counts behind every concurrent join and leave.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(requested_channel::TEXT, 0));
    SELECT channel.* INTO locked
      FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR UPDATE;
    IF NOT FOUND THEN
        outcome := 'missing';
        RETURN NEXT;
        RETURN;
    END IF;
    IF (locked.jid_visibility = 'visible' AND requested_jid_visibility = 'never')
       OR (locked.jid_visibility = 'hidden' AND requested_jid_visibility = 'always') THEN
        outcome := 'not_allowed';
        RETURN NEXT;
        RETURN;
    END IF;
    SELECT registration.nick INTO registered
      FROM mix_registered_nicks registration
     WHERE registration.service_domain = locked.service_domain
       AND registration.jid = requested_jid;
    IF locked.enforce_registered_nick AND registered IS DISTINCT FROM requested_nick THEN
        outcome := CASE WHEN requested_nick IS NULL THEN 'missing_nick' ELSE 'nick_conflict' END;
        RETURN NEXT;
        RETURN;
    END IF;
    IF locked.nick_required AND requested_nick IS NULL THEN
        outcome := 'missing_nick';
        RETURN NEXT;
        RETURN;
    END IF;
    IF requested_nick IS NOT NULL AND EXISTS (
        SELECT 1 FROM mix_participants other
         WHERE other.channel_id = requested_channel
           AND other.nick = requested_nick
           AND other.jid <> requested_jid
    ) THEN
        outcome := 'nick_conflict';
        RETURN NEXT;
        RETURN;
    END IF;
    joiner_domain := pg_catalog.split_part(requested_jid, '@', 2);
    IF EXISTS (
        SELECT 1 FROM mix_banned entry
         WHERE entry.channel_id = requested_channel
           AND entry.jid_pattern IN (requested_jid, joiner_domain)
    ) THEN
        outcome := 'banned';
        RETURN NEXT;
        RETURN;
    END IF;
    IF locked.access_model = 'allowlist' AND NOT EXISTS (
        SELECT 1 FROM mix_allowed entry
         WHERE entry.channel_id = requested_channel
           AND entry.jid_pattern IN (requested_jid, joiner_domain)
    ) AND NOT EXISTS (
        SELECT 1 FROM mix_channel_roles assigned
         WHERE assigned.channel_id = requested_channel
           AND assigned.jid = requested_jid
    ) THEN
        outcome := 'not_allowed';
        RETURN NEXT;
        RETURN;
    END IF;
    SELECT participant.* INTO existing
      FROM mix_participants participant
     WHERE participant.channel_id = requested_channel
       AND participant.jid = requested_jid
     FOR UPDATE;
    IF FOUND THEN
        joined_id := existing.participant_id;
        newly_joined := FALSE;
        nick_changed := requested_nick IS NOT NULL
                        AND existing.nick IS DISTINCT FROM requested_nick;
        IF nick_changed THEN
            UPDATE mix_participants participant
               SET nick = requested_nick,
                   updated_at = pg_catalog.now()
             WHERE participant.channel_id = requested_channel
               AND participant.participant_id = joined_id;
        END IF;
        IF requested_replace_preference THEN
            INSERT INTO mix_participant_preferences AS stored
                   (channel_id, participant_id, jid_visibility, private_messages,
                    vcard, share_presence)
            VALUES (requested_channel, joined_id, requested_jid_visibility,
                    requested_private_messages, requested_vcard,
                    requested_share_presence)
            ON CONFLICT (channel_id, participant_id) DO UPDATE
               SET jid_visibility = EXCLUDED.jid_visibility,
                   private_messages = EXCLUDED.private_messages,
                   vcard = EXCLUDED.vcard,
                   share_presence = EXCLUDED.share_presence,
                   updated_at = pg_catalog.now();
        END IF;
    ELSE
        -- A channel frozen awaiting owners keeps its participants but
        -- admits no new ones.
        IF locked.owner_frozen_at IS NOT NULL THEN
            outcome := 'not_allowed';
            RETURN NEXT;
            RETURN;
        END IF;
        SELECT pg_catalog.count(*) INTO participant_count
          FROM mix_participants participant
         WHERE participant.channel_id = requested_channel;
        IF participant_count >= locked.max_participants THEN
            outcome := 'full';
            RETURN NEXT;
            RETURN;
        END IF;
        newly_joined := TRUE;
        nick_changed := FALSE;
        INSERT INTO mix_participant_identities AS stable (channel_id, jid, participant_id)
        VALUES (requested_channel, requested_jid, pg_catalog.gen_random_uuid())
        ON CONFLICT (channel_id, jid) DO NOTHING;
        SELECT stable.participant_id INTO joined_id
          FROM mix_participant_identities stable
         WHERE stable.channel_id = requested_channel
           AND stable.jid = requested_jid;
        SELECT assigned.role INTO granted_role
          FROM mix_channel_roles assigned
         WHERE assigned.channel_id = requested_channel
           AND assigned.jid = requested_jid
           AND assigned.role IN ('owner', 'administrator');
        INSERT INTO mix_participants AS participant
               (channel_id, participant_id, jid, nick, role)
        VALUES (requested_channel, joined_id, requested_jid, requested_nick,
                COALESCE(granted_role, 'participant'));
        INSERT INTO mix_participant_preferences AS stored
               (channel_id, participant_id, jid_visibility, private_messages,
                vcard, share_presence)
        VALUES (requested_channel, joined_id, requested_jid_visibility,
                requested_private_messages, requested_vcard,
                requested_share_presence);
    END IF;
    INSERT INTO mix_subscriptions AS subscribed (channel_id, participant_id, node)
    SELECT DISTINCT requested_channel, joined_id, listed.node
      FROM pg_catalog.unnest(requested_nodes) listed(node)
    ON CONFLICT DO NOTHING;
    SELECT participant.participant_id, participant.nick::TEXT, participant.role::TEXT,
           participant.joined_at
      INTO participant_id, nick, role, joined_at
      FROM mix_participants participant
     WHERE participant.channel_id = requested_channel
       AND participant.participant_id = joined_id;
    SELECT stored.jid_visibility::TEXT, stored.private_messages::TEXT,
           stored.vcard::TEXT, stored.share_presence
      INTO jid_visibility, private_messages, vcard, share_presence
      FROM mix_participant_preferences stored
     WHERE stored.channel_id = requested_channel
       AND stored.participant_id = joined_id;
    outcome := 'joined';
    RETURN NEXT;
END;
$northstar_mix_participant_join$;

-- Lock one participant and its preferences for a change.
CREATE FUNCTION northstar_mix_participant_lock(
    requested_channel UUID,
    requested_jid TEXT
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
AS $northstar_mix_participant_lock$
#variable_conflict use_column
BEGIN
    IF requested_channel IS NULL OR NOT northstar_mix_bare_jid_valid(requested_jid) THEN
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
       AND participant.jid = requested_jid
       FOR UPDATE OF participant, stored;
END;
$northstar_mix_participant_lock$;

-- Lock several participants of one channel and their preferences, in
-- participant order.
CREATE FUNCTION northstar_mix_participants_lock(
    requested_channel UUID,
    requested_participants UUID[]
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
AS $northstar_mix_participants_lock$
#variable_conflict use_column
BEGIN
    IF requested_channel IS NULL
       OR requested_participants IS NULL
       OR pg_catalog.cardinality(requested_participants) > 5000 THEN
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
       AND participant.participant_id = ANY(requested_participants)
     ORDER BY participant.participant_id
       FOR UPDATE OF participant, stored;
END;
$northstar_mix_participants_lock$;

-- Change a participant's nick. Outcomes: set (with the participant),
-- missing (no channel), conflict (another address holds the nick),
-- not_participant.
CREATE FUNCTION northstar_mix_participant_set_nick(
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
BEGIN
    IF requested_channel IS NULL
       OR NOT northstar_mix_bare_jid_valid(requested_jid)
       OR requested_nick IS NULL
       OR pg_catalog.octet_length(requested_nick) NOT BETWEEN 1 AND 1023 THEN
        RETURN;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('mix-actor:' || requested_jid, 0));
    PERFORM 1 FROM mix_channels channel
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
    ) THEN
        outcome := 'conflict';
        RETURN NEXT;
        RETURN;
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

-- Register an address's nick on a MIX service. Outcomes: registered,
-- conflict (another address registered it, or holds it in a channel of the
-- service the address participates in).
CREATE FUNCTION northstar_mix_registered_nick_put(
    requested_service TEXT,
    requested_jid TEXT,
    requested_nick TEXT
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_registered_nick_put$
BEGIN
    IF requested_service IS NULL
       OR pg_catalog.octet_length(requested_service) NOT BETWEEN 1 AND 1023
       OR requested_service <> pg_catalog.lower(requested_service)
       OR NOT northstar_mix_bare_jid_valid(requested_jid)
       OR requested_nick IS NULL
       OR pg_catalog.octet_length(requested_nick) NOT BETWEEN 1 AND 1023 THEN
        RETURN NULL;
    END IF;
    -- The runtime's order: the actor, then the nick, then each channel.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('mix-actor:' || requested_jid, 0));
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            'mix-nick:' || requested_service || ':' || requested_nick, 0));
    IF EXISTS (
        SELECT 1 FROM mix_registered_nicks registration
         WHERE registration.service_domain = requested_service
           AND registration.nick = requested_nick
           AND registration.jid <> requested_jid
    ) THEN
        RETURN 'conflict';
    END IF;
    PERFORM 1 FROM mix_channels channel
     WHERE channel.service_domain = requested_service
       AND EXISTS (
           SELECT 1 FROM mix_participants participant
            WHERE participant.channel_id = channel.id
              AND participant.jid = requested_jid)
     ORDER BY channel.id
       FOR UPDATE;
    IF EXISTS (
        SELECT 1 FROM mix_participants participant
          JOIN mix_participants other
            ON other.channel_id = participant.channel_id
          JOIN mix_channels channel
            ON channel.id = participant.channel_id
         WHERE channel.service_domain = requested_service
           AND participant.jid = requested_jid
           AND other.jid <> requested_jid
           AND other.nick = requested_nick
    ) THEN
        RETURN 'conflict';
    END IF;
    INSERT INTO mix_registered_nicks AS registration (service_domain, jid, nick)
    VALUES (requested_service, requested_jid, requested_nick)
    ON CONFLICT (service_domain, jid) DO UPDATE
       SET nick = EXCLUDED.nick,
           updated_at = pg_catalog.now();
    RETURN 'registered';
END;
$northstar_mix_registered_nick_put$;

-- Replace a participant's preferences. FALSE when the channel or the
-- participant is gone, or the preferences do not fit the channel's address
-- visibility.
CREATE FUNCTION northstar_mix_participant_preferences_put(
    requested_channel UUID,
    requested_participant UUID,
    requested_jid_visibility TEXT,
    requested_private_messages TEXT,
    requested_vcard TEXT,
    requested_share_presence BOOLEAN
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_participant_preferences_put$
DECLARE
    channel_visibility TEXT;
BEGIN
    IF requested_channel IS NULL
       OR requested_participant IS NULL
       OR NOT northstar_mix_participant_preference_valid(
               requested_jid_visibility, requested_private_messages,
               requested_vcard, requested_share_presence) THEN
        RETURN NULL;
    END IF;
    SELECT channel.jid_visibility INTO channel_visibility
      FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR UPDATE;
    IF NOT FOUND
       OR (channel_visibility = 'visible' AND requested_jid_visibility = 'never')
       OR (channel_visibility = 'hidden' AND requested_jid_visibility = 'always') THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM mix_participants participant
     WHERE participant.channel_id = requested_channel
       AND participant.participant_id = requested_participant
       FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    INSERT INTO mix_participant_preferences AS stored
           (channel_id, participant_id, jid_visibility, private_messages,
            vcard, share_presence)
    VALUES (requested_channel, requested_participant, requested_jid_visibility,
            requested_private_messages, requested_vcard, requested_share_presence)
    ON CONFLICT (channel_id, participant_id) DO UPDATE
       SET jid_visibility = EXCLUDED.jid_visibility,
           private_messages = EXCLUDED.private_messages,
           vcard = EXCLUDED.vcard,
           share_presence = EXCLUDED.share_presence,
           updated_at = pg_catalog.now();
    RETURN TRUE;
END;
$northstar_mix_participant_preferences_put$;

-- Subscribe a participant to some nodes and unsubscribe it from others.
-- NULL when a list names something other than a MIX node or one node is on
-- both lists; FALSE when the channel or the participant is gone.
CREATE FUNCTION northstar_mix_subscriptions_change(
    requested_channel UUID,
    requested_participant UUID,
    requested_subscribe TEXT[],
    requested_unsubscribe TEXT[]
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_subscriptions_change$
BEGIN
    IF requested_channel IS NULL
       OR requested_participant IS NULL
       OR NOT northstar_mix_subscription_nodes_valid(requested_subscribe)
       OR NOT northstar_mix_subscription_nodes_valid(requested_unsubscribe)
       OR requested_subscribe && requested_unsubscribe THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM mix_participants participant
     WHERE participant.channel_id = requested_channel
       AND participant.participant_id = requested_participant
       FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    INSERT INTO mix_subscriptions AS subscribed (channel_id, participant_id, node)
    SELECT DISTINCT requested_channel, requested_participant, listed.node
      FROM pg_catalog.unnest(requested_subscribe) listed(node)
    ON CONFLICT DO NOTHING;
    DELETE FROM mix_subscriptions subscribed
     WHERE subscribed.channel_id = requested_channel
       AND subscribed.participant_id = requested_participant
       AND subscribed.node = ANY(requested_unsubscribe);
    RETURN TRUE;
END;
$northstar_mix_subscriptions_change$;

-- Remove the participant at an address; its preferences and subscriptions
-- cascade and its stable identity stays. FALSE when it had not joined.
CREATE FUNCTION northstar_mix_participant_leave(
    requested_channel UUID,
    requested_jid TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_participant_leave$
BEGIN
    IF requested_channel IS NULL OR NOT northstar_mix_bare_jid_valid(requested_jid) THEN
        RETURN NULL;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(requested_channel::TEXT, 0));
    PERFORM 1 FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    DELETE FROM mix_participants participant
     WHERE participant.channel_id = requested_channel
       AND participant.jid = requested_jid;
    RETURN FOUND;
END;
$northstar_mix_participant_leave$;

-- Remove the participants a ban list entry matches: the address, or every
-- address at a domain entry. Returns the removed participants with their
-- preferences; empty when the pattern is not on the channel's ban list.
CREATE FUNCTION northstar_mix_banned_participants_remove(
    requested_channel UUID,
    requested_pattern TEXT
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
AS $northstar_mix_banned_participants_remove$
#variable_conflict use_column
DECLARE
    domain_pattern BOOLEAN;
BEGIN
    IF requested_channel IS NULL
       OR requested_pattern IS NULL
       OR pg_catalog.octet_length(requested_pattern) NOT BETWEEN 1 AND 3071 THEN
        RETURN;
    END IF;
    PERFORM 1 FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR UPDATE;
    IF NOT FOUND OR NOT EXISTS (
        SELECT 1 FROM mix_banned entry
         WHERE entry.channel_id = requested_channel
           AND entry.jid_pattern = requested_pattern
    ) THEN
        RETURN;
    END IF;
    domain_pattern := pg_catalog.strpos(requested_pattern, '@') = 0;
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
       AND (participant.jid = requested_pattern
            OR (domain_pattern
                AND pg_catalog.split_part(participant.jid, '@', 2) = requested_pattern))
     ORDER BY participant.participant_id
       FOR UPDATE OF participant, stored;
    DELETE FROM mix_participants participant
     WHERE participant.channel_id = requested_channel
       AND (participant.jid = requested_pattern
            OR (domain_pattern
                AND pg_catalog.split_part(participant.jid, '@', 2) = requested_pattern));
END;
$northstar_mix_banned_participants_remove$;

-- Migration 0211's configuration, with each role grant's result checked.
CREATE OR REPLACE FUNCTION northstar_mix_channel_configure(
    requested_channel UUID,
    requested_actor TEXT,
    requested_access_model TEXT,
    requested_jid_visibility TEXT,
    requested_nick_required BOOLEAN,
    requested_max_participants INTEGER,
    requested_max_events INTEGER,
    requested_allow_private_messages BOOLEAN,
    requested_allow_participant_invites BOOLEAN,
    requested_allow_user_message_retraction BOOLEAN,
    requested_administrator_retraction_rights TEXT,
    requested_enforce_registered_nick BOOLEAN,
    requested_expected_revision BIGINT,
    requested_owners TEXT[],
    requested_administrators TEXT[],
    requested_admin_assignment BOOLEAN
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_channel_configure$
DECLARE
    locked mix_channels%ROWTYPE;
    resolved_owners TEXT[];
    resolved_administrators TEXT[];
    actor_is_owner BOOLEAN;
    listed_jid TEXT;
BEGIN
    IF requested_channel IS NULL
       OR NOT northstar_mix_bare_jid_valid(requested_actor)
       OR requested_access_model IS NULL
       OR requested_access_model NOT IN ('open', 'allowlist')
       OR requested_jid_visibility IS NULL
       OR requested_jid_visibility NOT IN ('visible', 'maybe', 'hidden')
       OR requested_nick_required IS NULL
       OR (requested_jid_visibility <> 'visible' AND NOT requested_nick_required)
       OR requested_max_participants IS NULL
       OR requested_max_participants NOT BETWEEN 2 AND 5000
       OR requested_max_events IS NULL
       OR requested_max_events NOT BETWEEN 100 AND 100000
       OR requested_allow_private_messages IS NULL
       OR requested_allow_participant_invites IS NULL
       OR requested_allow_user_message_retraction IS NULL
       OR requested_administrator_retraction_rights IS NULL
       OR requested_administrator_retraction_rights
            NOT IN ('nobody', 'administrators', 'owners')
       OR requested_enforce_registered_nick IS NULL
       OR requested_expected_revision IS NULL
       OR requested_admin_assignment IS NULL
       OR pg_catalog.cardinality(requested_owners) > 1000
       OR pg_catalog.cardinality(requested_administrators) > 1000
       OR EXISTS (
           SELECT 1 FROM pg_catalog.unnest(
               COALESCE(requested_owners, '{}'::TEXT[])
               || COALESCE(requested_administrators, '{}'::TEXT[])) listed(jid)
            WHERE NOT northstar_mix_bare_jid_valid(listed.jid)
       )
       OR (SELECT pg_catalog.count(DISTINCT listed.jid) <> pg_catalog.count(*)
             FROM pg_catalog.unnest(requested_owners) listed(jid))
       OR (SELECT pg_catalog.count(DISTINCT listed.jid) <> pg_catalog.count(*)
             FROM pg_catalog.unnest(requested_administrators) listed(jid)) THEN
        RETURN NULL;
    END IF;
    SELECT channel.* INTO locked
      FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'not_found';
    END IF;
    IF locked.revision <> requested_expected_revision THEN
        RETURN 'conflict';
    END IF;
    actor_is_owner := EXISTS (
        SELECT 1 FROM mix_channel_roles role
         WHERE role.channel_id = requested_channel AND role.jid = requested_actor
           AND role.role = 'owner'
    );
    -- A channel frozen by its last owner's account deletion is reassigned
    -- by an enabled local server administrator.
    IF NOT actor_is_owner AND NOT (
        requested_admin_assignment
        AND locked.owner_frozen_at IS NOT NULL
        AND EXISTS (
            SELECT 1 FROM users account
             WHERE locked.service_domain
                     = 'mix.' || pg_catalog.split_part(requested_actor, '@', 2)
               AND account.username = pg_catalog.split_part(requested_actor, '@', 1)
               AND account.is_admin AND NOT account.is_disabled
               AND NOT EXISTS (SELECT 1 FROM account_deletion_requests request
                                WHERE request.user_id = account.id)
        )
    ) THEN
        RETURN 'forbidden';
    END IF;
    resolved_owners := COALESCE(requested_owners, ARRAY(
        SELECT role.jid::TEXT FROM mix_channel_roles role
         WHERE role.channel_id = requested_channel AND role.role = 'owner'));
    resolved_administrators := COALESCE(requested_administrators, ARRAY(
        SELECT role.jid::TEXT FROM mix_channel_roles role
         WHERE role.channel_id = requested_channel AND role.role = 'administrator'));
    IF pg_catalog.cardinality(resolved_owners) = 0
       OR resolved_owners && resolved_administrators THEN
        RETURN 'invalid_roles';
    END IF;
    -- Check every new local address before writing anything, so a refusal
    -- leaves the channel as it was.
    IF EXISTS (
        SELECT 1 FROM pg_catalog.unnest(
            COALESCE(requested_owners, '{}'::TEXT[])
            || COALESCE(requested_administrators, '{}'::TEXT[])) listed(jid)
         WHERE locked.service_domain = 'mix.' || pg_catalog.split_part(listed.jid, '@', 2)
           AND NOT EXISTS (
               SELECT 1 FROM users account
                WHERE account.username = pg_catalog.split_part(listed.jid, '@', 1))
    ) THEN
        RETURN 'no_account';
    END IF;
    UPDATE mix_channels channel
       SET access_model = requested_access_model,
           jid_visibility = requested_jid_visibility,
           nick_required = requested_nick_required,
           max_participants = requested_max_participants,
           max_events = requested_max_events,
           allow_private_messages = requested_allow_private_messages,
           allow_participant_invites = requested_allow_participant_invites,
           allow_user_message_retraction = requested_allow_user_message_retraction,
           administrator_retraction_rights = requested_administrator_retraction_rights,
           enforce_registered_nick = requested_enforce_registered_nick,
           owner_frozen_at = NULL,
           revision = channel.revision + 1,
           updated_at = pg_catalog.now()
     WHERE channel.id = requested_channel;
    IF requested_owners IS NOT NULL THEN
        DELETE FROM mix_channel_roles role
         WHERE role.channel_id = requested_channel AND role.role = 'owner';
    END IF;
    IF requested_administrators IS NOT NULL THEN
        DELETE FROM mix_channel_roles role
         WHERE role.channel_id = requested_channel AND role.role = 'administrator';
    END IF;
    -- An account checked above can be deleted before its grant; the grant
    -- then writes nothing and returns FALSE, so retry rather than leave the
    -- channel without that owner or administrator.
    IF requested_owners IS NOT NULL THEN
        FOR listed_jid IN
            SELECT listed.jid FROM pg_catalog.unnest(requested_owners) listed(jid)
             ORDER BY listed.jid
        LOOP
            IF NOT northstar_mix_channel_role_grant(requested_channel, listed_jid, 'owner') THEN
                RAISE EXCEPTION 'MIX channel owner lost its account during configuration'
                    USING ERRCODE = '40001';
            END IF;
        END LOOP;
    END IF;
    IF requested_administrators IS NOT NULL THEN
        FOR listed_jid IN
            SELECT listed.jid FROM pg_catalog.unnest(requested_administrators) listed(jid)
             ORDER BY listed.jid
        LOOP
            IF NOT northstar_mix_channel_role_grant(requested_channel, listed_jid, 'administrator') THEN
                RAISE EXCEPTION 'MIX channel administrator lost its account during configuration'
                    USING ERRCODE = '40001';
            END IF;
        END LOOP;
    END IF;
    UPDATE mix_participants participant
       SET role = COALESCE((SELECT role.role FROM mix_channel_roles role
                             WHERE role.channel_id = participant.channel_id
                               AND role.jid = participant.jid), 'participant'),
           updated_at = pg_catalog.now()
     WHERE participant.channel_id = requested_channel;
    RETURN 'applied';
END;
$northstar_mix_channel_configure$;

DO $pin_mix_participant_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'MIX participant capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_mix_participant_preference_valid(text,text,text,bool)',
        'northstar_mix_subscription_nodes_valid(text[])',
        'northstar_mix_participant_join(uuid,text,text,text,text,text,bool,bool,text[])',
        'northstar_mix_participant_lock(uuid,text)',
        'northstar_mix_participants_lock(uuid,uuid[])',
        'northstar_mix_participant_set_nick(uuid,text,text)',
        'northstar_mix_registered_nick_put(text,text,text)',
        'northstar_mix_participant_preferences_put(uuid,uuid,text,text,text,bool)',
        'northstar_mix_subscriptions_change(uuid,uuid,text[],text[])',
        'northstar_mix_participant_leave(uuid,text)',
        'northstar_mix_banned_participants_remove(uuid,text)',
        'northstar_mix_channel_configure(uuid,text,text,text,bool,int4,int4,bool,bool,bool,text,bool,int8,text[],text[],bool)'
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
$pin_mix_participant_capabilities$;
