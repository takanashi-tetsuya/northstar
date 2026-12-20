-- Bind C2S MIX actors to stream credentials (ARCH-DB-ROLE, C2S actor slice 3;
-- design in docs/architecture/auth-authority.zh-TW.md, chapter 11, table 11.3).
--
-- Until now the MIX capabilities (0211, 0214, 0220, 0233) took the actor's
-- JID, a participant id or an account id from the caller, and the runtime can
-- read every one of them. Joining, leaving, nick changes and registered
-- nicks did not check a local account at all; a frozen channel's
-- reassignment trusted an administrator by name; the PAM projection matched
-- a requester by localpart only.
--
-- Every MIX capability that changes a channel, its access lists, its
-- participants or a PAM membership on a user's behalf now drops its old
-- signature and takes the actor's stream credential (0240) last:
--
-- * an actor JID of the hosted domain needs the credential of a live stream
--   of that bare JID (the 0244 helper northstar_stream_jid_require); an actor
--   of another domain, a federated MIX request, carries none;
-- * a change keyed by a participant id needs a stream of that participant's
--   own bare JID;
-- * a PAM membership change needs a stream of the account itself, for the
--   requester's bare JID where the request names one.
--
-- A refusal raises 42501, so a batch never commits half its changes. The
-- hosted domain is the one 0243 records from the migrator. Message and
-- presence fan-out, delivery, the event store, derived projections, account
-- deletion freezes, invitation consumption, MUC mirror linking, workers and
-- locks are not bound (design 11.3, 11.8).

-- Private: a change keyed by a participant id is made by that participant's
-- own stream; an unknown participant is left for the capability to refuse.
CREATE FUNCTION northstar_mix_participant_require(
    requested_channel UUID,
    requested_participant UUID,
    presented_credential TEXT
) RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_participant_require$
DECLARE
    participant_jid TEXT;
BEGIN
    SELECT participant.jid INTO participant_jid
      FROM mix_participants participant
     WHERE participant.channel_id = requested_channel
       AND participant.participant_id = requested_participant;
    IF NOT FOUND THEN
        IF presented_credential IS NOT NULL AND NOT EXISTS (
            SELECT 1 FROM northstar_stream_credential_actor(presented_credential)
        ) THEN
            RAISE EXCEPTION 'the stream credential does not prove a stream'
                USING ERRCODE = '42501';
        END IF;
        RETURN;
    END IF;
    PERFORM northstar_stream_jid_require(participant_jid, presented_credential);
END;
$northstar_mix_participant_require$;

-- Private: raise unless the credential proves a live stream of the account,
-- for the requester's bare JID when one is named.
CREATE FUNCTION northstar_stream_account_require(
    requested_user UUID,
    requested_full_jid TEXT,
    presented_credential TEXT
) RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_stream_account_require$
BEGIN
    IF requested_user IS NULL OR NOT EXISTS (
        SELECT 1 FROM northstar_stream_credential_actor(presented_credential) proven
         WHERE proven.user_id = requested_user
           AND (requested_full_jid IS NULL
                OR pg_catalog.split_part(proven.full_jid, '/', 1)
                   = pg_catalog.split_part(requested_full_jid, '/', 1))
    ) THEN
        RAISE EXCEPTION 'the stream credential does not prove the account'
            USING ERRCODE = '42501';
    END IF;
END;
$northstar_stream_account_require$;

DROP FUNCTION northstar_mix_channel_create(uuid,text,text,text,bool,int8);

-- 0211 body; the actor must be proven.
CREATE FUNCTION northstar_mix_channel_create(
    requested_channel UUID,
    requested_service_domain TEXT,
    requested_localpart TEXT,
    requested_creator TEXT,
    requested_discoverable BOOLEAN,
    requested_max_channels BIGINT,
    presented_credential TEXT
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_channel_create$
DECLARE
    created_count BIGINT;
BEGIN
    IF requested_channel IS NULL
       OR requested_service_domain IS NULL
       OR pg_catalog.octet_length(requested_service_domain) NOT BETWEEN 1 AND 1023
       OR requested_service_domain <> pg_catalog.lower(requested_service_domain)
       OR pg_catalog.strpos(requested_service_domain, '@') <> 0
       OR pg_catalog.strpos(requested_service_domain, '/') <> 0
       OR requested_localpart IS NULL
       OR pg_catalog.octet_length(requested_localpart) NOT BETWEEN 1 AND 1023
       OR requested_localpart <> pg_catalog.lower(requested_localpart)
       OR pg_catalog.strpos(requested_localpart, '@') <> 0
       OR pg_catalog.strpos(requested_localpart, '/') <> 0
       OR NOT northstar_mix_bare_jid_valid(requested_creator)
       OR requested_discoverable IS NULL
       OR requested_max_channels IS NULL OR requested_max_channels < 1 THEN
        RETURN NULL;
    END IF;
    -- 0245: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_creator, presented_credential);
    -- The runtime counted under this per-creator lock; keep the same lock so
    -- two creations by one creator cannot both pass the quota.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(requested_creator, 0));
    IF requested_service_domain = 'mix.' || pg_catalog.split_part(requested_creator, '@', 2)
       AND NOT EXISTS (
           SELECT 1 FROM users account
            WHERE account.username = pg_catalog.split_part(requested_creator, '@', 1)
              AND NOT account.is_disabled
       ) THEN
        RETURN 'no_account';
    END IF;
    SELECT pg_catalog.count(*) INTO created_count
      FROM mix_channels channel
     WHERE channel.creator_jid = requested_creator;
    IF created_count >= requested_max_channels THEN
        RETURN 'quota';
    END IF;
    INSERT INTO mix_channels (id, service_domain, localpart, creator_jid, discoverable)
    VALUES (requested_channel, requested_service_domain, requested_localpart,
            requested_creator, requested_discoverable)
    ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN
        RETURN 'conflict';
    END IF;
    IF NOT northstar_mix_channel_role_grant(requested_channel, requested_creator, 'owner') THEN
        RAISE EXCEPTION 'MIX channel creator lost its account'
            USING ERRCODE = '40001';
    END IF;
    RETURN 'created';
END;
$northstar_mix_channel_create$;

DROP FUNCTION northstar_mix_channel_set_info(uuid,text,text,text,jsonb,int8);

-- 0211 body; the actor must be proven.
CREATE FUNCTION northstar_mix_channel_set_info(
    requested_channel UUID,
    requested_actor TEXT,
    requested_name TEXT,
    requested_description TEXT,
    requested_contacts JSONB,
    requested_expected_revision BIGINT,
    presented_credential TEXT
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_channel_set_info$
DECLARE
    locked mix_channels%ROWTYPE;
BEGIN
    IF requested_channel IS NULL
       OR NOT northstar_mix_bare_jid_valid(requested_actor)
       OR (requested_name IS NOT NULL AND pg_catalog.octet_length(requested_name) > 512)
       OR (requested_description IS NOT NULL
           AND pg_catalog.octet_length(requested_description) > 4096)
       OR requested_contacts IS NULL
       OR pg_catalog.jsonb_typeof(requested_contacts) <> 'array'
       OR pg_catalog.jsonb_array_length(requested_contacts) > 64
       OR EXISTS (
           SELECT 1 FROM pg_catalog.jsonb_array_elements(requested_contacts) contact(value)
            WHERE pg_catalog.jsonb_typeof(contact.value) <> 'string'
               OR NOT northstar_mix_bare_jid_valid(contact.value #>> '{}')
       )
       OR requested_expected_revision IS NULL THEN
        RETURN NULL;
    END IF;
    -- 0245: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_actor, presented_credential);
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
    IF locked.owner_frozen_at IS NOT NULL OR NOT EXISTS (
        SELECT 1 FROM mix_channel_roles role
         WHERE role.channel_id = requested_channel AND role.jid = requested_actor
           AND role.role IN ('owner', 'administrator')
    ) THEN
        RETURN 'forbidden';
    END IF;
    UPDATE mix_channels channel
       SET name = requested_name,
           description = requested_description,
           contacts = requested_contacts,
           revision = channel.revision + 1,
           updated_at = pg_catalog.now()
     WHERE channel.id = requested_channel;
    RETURN 'applied';
END;
$northstar_mix_channel_set_info$;

DROP FUNCTION northstar_mix_channel_configure(uuid,text,text,text,bool,int4,int4,bool,bool,bool,text,bool,int8,text[],text[],bool);

-- 0214 body; the actor must be proven.
CREATE FUNCTION northstar_mix_channel_configure(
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
    requested_admin_assignment BOOLEAN,
    presented_credential TEXT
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
    -- 0245: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_actor, presented_credential);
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

DROP FUNCTION northstar_mix_channel_destroy(uuid,text);

-- 0211 body; the actor must be proven.
CREATE FUNCTION northstar_mix_channel_destroy(
    requested_channel UUID,
    requested_actor TEXT,
    presented_credential TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_channel_destroy$
BEGIN
    IF requested_channel IS NULL OR NOT northstar_mix_bare_jid_valid(requested_actor) THEN
        RETURN NULL;
    END IF;
    -- 0245: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_actor, presented_credential);
    PERFORM 1 FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR UPDATE;
    IF NOT FOUND OR NOT EXISTS (
        SELECT 1 FROM mix_channel_roles role
         WHERE role.channel_id = requested_channel AND role.jid = requested_actor
           AND role.role = 'owner'
    ) THEN
        RETURN FALSE;
    END IF;
    DELETE FROM mix_channels channel WHERE channel.id = requested_channel;
    RETURN TRUE;
END;
$northstar_mix_channel_destroy$;

DROP FUNCTION northstar_mix_access_entry_put(uuid,bool,text,text,text);

-- 0211 body; the actor must be proven.
CREATE FUNCTION northstar_mix_access_entry_put(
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
        INSERT INTO mix_allowed (channel_id, jid_pattern, added_by)
        VALUES (requested_channel, requested_pattern, requested_actor)
        ON CONFLICT (channel_id, jid_pattern) DO UPDATE
           SET added_by = EXCLUDED.added_by, created_at = pg_catalog.now();
    END IF;
    RETURN 'stored';
END;
$northstar_mix_access_entry_put$;

DROP FUNCTION northstar_mix_access_entry_remove(uuid,bool,text,text);

-- 0211 body; the actor must be proven.
CREATE FUNCTION northstar_mix_access_entry_remove(
    requested_channel UUID,
    requested_banned BOOLEAN,
    requested_pattern TEXT,
    requested_actor TEXT,
    presented_credential TEXT
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_access_entry_remove$
DECLARE
    locked_frozen BOOLEAN;
BEGIN
    IF requested_channel IS NULL OR requested_banned IS NULL
       OR requested_pattern IS NULL
       OR pg_catalog.octet_length(requested_pattern) NOT BETWEEN 1 AND 3071
       OR NOT northstar_mix_bare_jid_valid(requested_actor) THEN
        RETURN NULL;
    END IF;
    -- 0245: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_actor, presented_credential);
    SELECT channel.owner_frozen_at IS NOT NULL INTO locked_frozen
      FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR UPDATE;
    IF NOT FOUND OR (requested_banned AND locked_frozen) OR NOT EXISTS (
        SELECT 1 FROM mix_channel_roles role
         WHERE role.channel_id = requested_channel AND role.jid = requested_actor
           AND role.role IN ('owner', 'administrator')
    ) THEN
        RETURN 'forbidden';
    END IF;
    IF requested_banned THEN
        DELETE FROM mix_banned entry
         WHERE entry.channel_id = requested_channel
           AND entry.jid_pattern = requested_pattern;
    ELSE
        DELETE FROM mix_allowed entry
         WHERE entry.channel_id = requested_channel
           AND entry.jid_pattern = requested_pattern;
    END IF;
    IF FOUND THEN
        RETURN 'removed';
    END IF;
    RETURN 'absent';
END;
$northstar_mix_access_entry_remove$;

DROP FUNCTION northstar_mix_invitation_issue(uuid,uuid,text,text,bytea,int8);

-- 0211 body; the actor must be proven.
CREATE FUNCTION northstar_mix_invitation_issue(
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
    INSERT INTO mix_invitations (id, channel_id, inviter_jid, invitee_jid, token_hash, expires_at)
    VALUES (requested_invitation, requested_channel, requested_inviter, requested_invitee,
            requested_token_hash,
            pg_catalog.now() + pg_catalog.make_interval(
                secs => GREATEST(60, LEAST(86400, requested_lifetime_seconds))::DOUBLE PRECISION));
    RETURN TRUE;
END;
$northstar_mix_invitation_issue$;

DROP FUNCTION northstar_mix_participant_join(uuid,text,text,text,text,text,bool,bool,text[]);

-- 0214 body; the actor must be proven.
CREATE FUNCTION northstar_mix_participant_join(
    requested_channel UUID,
    requested_jid TEXT,
    requested_nick TEXT,
    requested_jid_visibility TEXT,
    requested_private_messages TEXT,
    requested_vcard TEXT,
    requested_share_presence BOOLEAN,
    requested_replace_preference BOOLEAN,
    requested_nodes TEXT[],
    presented_credential TEXT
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
    -- 0245: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_jid, presented_credential);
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

DROP FUNCTION northstar_mix_participant_leave(uuid,text);

-- 0214 body; the actor must be proven.
CREATE FUNCTION northstar_mix_participant_leave(
    requested_channel UUID,
    requested_jid TEXT,
    presented_credential TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_participant_leave$
BEGIN
    IF requested_channel IS NULL OR NOT northstar_mix_bare_jid_valid(requested_jid) THEN
        RETURN NULL;
    END IF;
    -- 0245: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_jid, presented_credential);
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

DROP FUNCTION northstar_mix_participant_set_nick(uuid,text,text);

-- 0220 body; the actor must be proven.
CREATE FUNCTION northstar_mix_participant_set_nick(
    requested_channel UUID,
    requested_jid TEXT,
    requested_nick TEXT,
    presented_credential TEXT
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
    -- 0245: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_jid, presented_credential);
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

DROP FUNCTION northstar_mix_registered_nick_put(text,text,text);

-- 0214 body; the actor must be proven.
CREATE FUNCTION northstar_mix_registered_nick_put(
    requested_service TEXT,
    requested_jid TEXT,
    requested_nick TEXT,
    presented_credential TEXT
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
    -- 0245: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_jid, presented_credential);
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

DROP FUNCTION northstar_mix_participant_preferences_put(uuid,uuid,text,text,text,bool);

-- 0214 body; the actor must be proven.
CREATE FUNCTION northstar_mix_participant_preferences_put(
    requested_channel UUID,
    requested_participant UUID,
    requested_jid_visibility TEXT,
    requested_private_messages TEXT,
    requested_vcard TEXT,
    requested_share_presence BOOLEAN,
    presented_credential TEXT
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
    -- 0245: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_mix_participant_require(
        requested_channel, requested_participant, presented_credential);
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

DROP FUNCTION northstar_mix_subscriptions_change(uuid,uuid,text[],text[]);

-- 0214 body; the actor must be proven.
CREATE FUNCTION northstar_mix_subscriptions_change(
    requested_channel UUID,
    requested_participant UUID,
    requested_subscribe TEXT[],
    requested_unsubscribe TEXT[],
    presented_credential TEXT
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
    -- 0245: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_mix_participant_require(
        requested_channel, requested_participant, presented_credential);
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

DROP FUNCTION northstar_mix_message_tombstone(uuid,text,text,text);

-- 0220 body; the actor must be proven.
CREATE FUNCTION northstar_mix_message_tombstone(
    requested_channel UUID,
    requested_item_id TEXT,
    requested_actor TEXT,
    requested_payload TEXT,
    presented_credential TEXT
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
    -- 0245: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_actor, presented_credential);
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

DROP FUNCTION northstar_mix_pam_membership_begin_join(uuid,text,text,text,text,text,text,text[]);

-- 0233 body; the actor must be proven.
CREATE FUNCTION northstar_mix_pam_membership_begin_join(
    requested_user UUID,
    expected_username TEXT,
    requested_channel_jid TEXT,
    requested_nick TEXT,
    requested_request_id TEXT,
    requested_client_request_id TEXT,
    requested_requester_full_jid TEXT,
    requested_nodes TEXT[],
    presented_credential TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_pam_membership_begin_join$
DECLARE
    locked_membership UUID;
    membership_state TEXT;
    membership_participant TEXT;
BEGIN
    IF requested_user IS NULL
       OR expected_username IS NULL
       OR pg_catalog.octet_length(expected_username) NOT BETWEEN 1 AND 64
       OR NOT northstar_mix_bare_jid_valid(requested_channel_jid)
       OR (requested_nick IS NOT NULL
           AND pg_catalog.octet_length(requested_nick) NOT BETWEEN 1 AND 1023)
       OR requested_request_id IS NULL
       OR pg_catalog.octet_length(requested_request_id) NOT BETWEEN 1 AND 128
       OR requested_client_request_id IS NULL
       OR pg_catalog.octet_length(requested_client_request_id) NOT BETWEEN 1 AND 1024
       OR requested_requester_full_jid IS NULL
       OR pg_catalog.octet_length(requested_requester_full_jid) > 3071
       OR NOT northstar_mix_bare_jid_valid(
              pg_catalog.split_part(requested_requester_full_jid, '/', 1))
       OR pg_catalog.strpos(requested_requester_full_jid, '/') = 0
       OR pg_catalog.split_part(requested_requester_full_jid, '/', 2) = ''
       OR pg_catalog.split_part(requested_requester_full_jid, '@', 1)
            <> expected_username
       OR requested_nodes IS NULL
       OR pg_catalog.array_position(requested_nodes, NULL) IS NOT NULL
       OR NOT requested_nodes <@ ARRAY[
              'urn:xmpp:mix:nodes:messages',
              'urn:xmpp:mix:nodes:presence',
              'urn:xmpp:mix:nodes:participants',
              'urn:xmpp:mix:nodes:info',
              'urn:xmpp:avatar:data',
              'urn:xmpp:avatar:metadata'
          ]::pg_catalog.text[] THEN
        RETURN NULL;
    END IF;
    -- 0245: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_account_require(
        requested_user, requested_requester_full_jid, presented_credential);
    -- Same order as runtime: account, global PAM authority, membership.
    IF northstar_mix_pam_account_capacity_lock(requested_user, expected_username)
         IS DISTINCT FROM TRUE THEN
        RETURN FALSE;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            'pam-membership:' || requested_user::pg_catalog.text || ':'
              || requested_channel_jid,
            0));
    SELECT membership.id, membership.state, membership.participant_id
      INTO locked_membership, membership_state, membership_participant
      FROM mix_pam_memberships membership
     WHERE membership.user_id = requested_user
       AND membership.channel_jid = requested_channel_jid
     FOR UPDATE;
    IF FOUND THEN
        IF membership_state <> 'joined' OR membership_participant IS NULL THEN
            RETURN FALSE;
        END IF;
        UPDATE mix_pam_memberships membership
           SET nick = requested_nick,
               state = 'pending_join',
               request_id = requested_request_id,
               client_request_id = requested_client_request_id,
               requester_full_jid = requested_requester_full_jid,
               updated_at = pg_catalog.now()
         WHERE membership.id = locked_membership;
        DELETE FROM mix_pam_subscriptions subscription
         WHERE subscription.membership_id = locked_membership;
    ELSE
        locked_membership := pg_catalog.gen_random_uuid();
        INSERT INTO mix_pam_memberships(
            id, user_id, channel_jid, nick, state, request_id,
            client_request_id, requester_full_jid
        ) VALUES (
            locked_membership, requested_user, requested_channel_jid,
            requested_nick, 'pending_join', requested_request_id,
            requested_client_request_id, requested_requester_full_jid
        );
    END IF;
    INSERT INTO mix_pam_subscriptions(membership_id, node)
    SELECT DISTINCT locked_membership, requested.node
      FROM pg_catalog.unnest(requested_nodes) AS requested(node);
    RETURN TRUE;
END;
$northstar_mix_pam_membership_begin_join$;

DROP FUNCTION northstar_mix_pam_membership_begin_leave(uuid,text,text,text,text,text);

-- 0233 body; the actor must be proven.
CREATE FUNCTION northstar_mix_pam_membership_begin_leave(
    requested_user UUID,
    expected_username TEXT,
    requested_channel_jid TEXT,
    requested_request_id TEXT,
    requested_client_request_id TEXT,
    requested_requester_full_jid TEXT,
    presented_credential TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_pam_membership_begin_leave$
DECLARE
    changed BIGINT;
BEGIN
    IF requested_user IS NULL
       OR expected_username IS NULL
       OR pg_catalog.octet_length(expected_username) NOT BETWEEN 1 AND 64
       OR NOT northstar_mix_bare_jid_valid(requested_channel_jid)
       OR requested_request_id IS NULL
       OR pg_catalog.octet_length(requested_request_id) NOT BETWEEN 1 AND 128
       OR requested_client_request_id IS NULL
       OR pg_catalog.octet_length(requested_client_request_id) NOT BETWEEN 1 AND 1024
       OR requested_requester_full_jid IS NULL
       OR pg_catalog.octet_length(requested_requester_full_jid) > 3071
       OR NOT northstar_mix_bare_jid_valid(
              pg_catalog.split_part(requested_requester_full_jid, '/', 1))
       OR pg_catalog.strpos(requested_requester_full_jid, '/') = 0
       OR pg_catalog.split_part(requested_requester_full_jid, '/', 2) = ''
       OR pg_catalog.split_part(requested_requester_full_jid, '@', 1)
            <> expected_username THEN
        RETURN NULL;
    END IF;
    -- 0245: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_account_require(
        requested_user, requested_requester_full_jid, presented_credential);
    IF northstar_mix_pam_account_capacity_lock(requested_user, expected_username)
         IS DISTINCT FROM TRUE THEN
        RETURN FALSE;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            'pam-membership:' || requested_user::pg_catalog.text || ':'
              || requested_channel_jid,
            0));
    UPDATE mix_pam_memberships membership
       SET state = 'pending_leave',
           request_id = requested_request_id,
           client_request_id = requested_client_request_id,
           requester_full_jid = requested_requester_full_jid,
           updated_at = pg_catalog.now()
     WHERE membership.user_id = requested_user
       AND membership.channel_jid = requested_channel_jid
       AND membership.state = 'joined';
    GET DIAGNOSTICS changed = ROW_COUNT;
    RETURN changed = 1;
END;
$northstar_mix_pam_membership_begin_leave$;

DROP FUNCTION northstar_mix_pam_membership_join_local(uuid,uuid,uuid);

-- 0233 body; the actor must be proven.
CREATE FUNCTION northstar_mix_pam_membership_join_local(
    requested_user UUID,
    requested_channel UUID,
    requested_participant UUID,
    presented_credential TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_pam_membership_join_local$
DECLARE
    channel_address TEXT;
    participant_jid TEXT;
    participant_nick TEXT;
    account_username TEXT;
    locked_membership UUID;
BEGIN
    IF requested_user IS NULL OR requested_channel IS NULL
       OR requested_participant IS NULL THEN
        RETURN NULL;
    END IF;
    -- 0245: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_account_require(
        requested_user, NULL, presented_credential);
    SELECT account.username INTO account_username
      FROM users account
     WHERE account.id = requested_user AND NOT account.is_disabled
     FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    SELECT channel.localpart || '@' || channel.service_domain
      INTO channel_address
      FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    SELECT participant.jid, participant.nick
      INTO participant_jid, participant_nick
      FROM mix_participants participant
     WHERE participant.channel_id = requested_channel
       AND participant.participant_id = requested_participant
     FOR KEY SHARE;
    IF NOT FOUND
       OR pg_catalog.split_part(participant_jid, '@', 1) <> account_username THEN
        RETURN FALSE;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            'pam-membership:' || requested_user::pg_catalog.text || ':'
              || channel_address,
            0));
    SELECT membership.id INTO locked_membership
      FROM mix_pam_memberships membership
     WHERE membership.user_id = requested_user
       AND membership.channel_jid = channel_address
     FOR UPDATE;
    IF FOUND THEN
        UPDATE mix_pam_memberships membership
           SET participant_id = requested_participant::pg_catalog.text,
               nick = participant_nick,
               state = 'joined',
               request_id = NULL,
               client_request_id = NULL,
               requester_full_jid = NULL,
               updated_at = pg_catalog.now()
         WHERE membership.id = locked_membership;
    ELSE
        INSERT INTO mix_pam_memberships(
            id, user_id, channel_jid, participant_id, nick, state
        ) VALUES (
            pg_catalog.gen_random_uuid(), requested_user, channel_address,
            requested_participant::pg_catalog.text, participant_nick, 'joined'
        );
    END IF;
    RETURN TRUE;
END;
$northstar_mix_pam_membership_join_local$;

DROP FUNCTION northstar_mix_pam_memberships_remove_for_destroy(uuid,text);

-- 0233 body; the actor must be proven.
CREATE FUNCTION northstar_mix_pam_memberships_remove_for_destroy(
    requested_channel UUID,
    requested_actor TEXT,
    presented_credential TEXT
) RETURNS SETOF UUID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_pam_memberships_remove_for_destroy$
DECLARE
    channel_address TEXT;
BEGIN
    IF requested_channel IS NULL OR NOT northstar_mix_bare_jid_valid(requested_actor) THEN
        RETURN;
    END IF;
    -- 0245: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_actor, presented_credential);
    SELECT channel.localpart || '@' || channel.service_domain
      INTO channel_address
      FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR UPDATE;
    IF NOT FOUND OR NOT EXISTS (
        SELECT 1 FROM mix_channel_roles role
         WHERE role.channel_id = requested_channel AND role.jid = requested_actor
           AND role.role = 'owner'
    ) THEN
        RETURN;
    END IF;
    RETURN QUERY
    DELETE FROM mix_pam_memberships membership
     WHERE membership.channel_jid = channel_address
    RETURNING membership.user_id;
END;
$northstar_mix_pam_memberships_remove_for_destroy$;

DO $pin_mix_actor_binding$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'MIX actor binding requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_mix_participant_require(uuid,uuid,text)',
        'northstar_stream_account_require(uuid,text,text)',
        'northstar_mix_channel_create(uuid,text,text,text,bool,int8,text)',
        'northstar_mix_channel_set_info(uuid,text,text,text,jsonb,int8,text)',
        'northstar_mix_channel_configure(uuid,text,text,text,bool,int4,int4,bool,bool,bool,text,bool,int8,text[],text[],bool,text)',
        'northstar_mix_channel_destroy(uuid,text,text)',
        'northstar_mix_access_entry_put(uuid,bool,text,text,text,text)',
        'northstar_mix_access_entry_remove(uuid,bool,text,text,text)',
        'northstar_mix_invitation_issue(uuid,uuid,text,text,bytea,int8,text)',
        'northstar_mix_participant_join(uuid,text,text,text,text,text,bool,bool,text[],text)',
        'northstar_mix_participant_leave(uuid,text,text)',
        'northstar_mix_participant_set_nick(uuid,text,text,text)',
        'northstar_mix_registered_nick_put(text,text,text,text)',
        'northstar_mix_participant_preferences_put(uuid,uuid,text,text,text,bool,text)',
        'northstar_mix_subscriptions_change(uuid,uuid,text[],text[],text)',
        'northstar_mix_message_tombstone(uuid,text,text,text,text)',
        'northstar_mix_pam_membership_begin_join(uuid,text,text,text,text,text,text,text[],text)',
        'northstar_mix_pam_membership_begin_leave(uuid,text,text,text,text,text,text)',
        'northstar_mix_pam_membership_join_local(uuid,uuid,uuid,text)',
        'northstar_mix_pam_memberships_remove_for_destroy(uuid,text,text)'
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
$pin_mix_actor_binding$;
