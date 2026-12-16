-- Move hosted MIX channels, their roles, access lists, invitations and MUC
-- mirrors behind capabilities (database role split, MIX slice one).
--
-- Runtime wrote mix_channels, mix_channel_roles, mix_allowed, mix_banned,
-- mix_invitations and mix_muc_mirrors with arbitrary SQL and row-locked
-- mix_channels and mix_muc_mirrors with FOR UPDATE and FOR SHARE. A caller
-- with arbitrary runtime SQL could create channels past the per-creator
-- quota, give itself a role in any channel, reconfigure or destroy a channel
-- it does not own, thaw a frozen channel, put one address on both access
-- lists, mint invitations nobody authorized, or mirror a MUC room it does not
-- own.
--
-- Every write and every row lock on those tables now goes through one of the
-- SECURITY DEFINER capabilities below, owned by the migration role, with
-- search_path pinned and EXECUTE granted only to runtime by the capability
-- manifest. Runtime keeps SELECT on the six tables and loses INSERT, UPDATE
-- and DELETE. The RFC 7622 identity migration keeps its migrator-role
-- statements.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an
-- empty set for a table result); an authority or precondition failure
-- returns FALSE or a named outcome.
--
-- Invariants the capabilities add over the statements they replace:
--   * a channel is created only under the creator's quota, counted while
--     holding the same per-creator advisory lock the runtime took, and only
--     for a creator that is remote or holds an enabled local account;
--   * information changes need an owner or administrator of a channel that
--     is not frozen, configuration changes need an owner, or, for a frozen
--     channel, an enabled local server administrator with no pending
--     deletion; both check the revision under the channel lock;
--   * a channel always keeps at least one owner, no address holds two roles,
--     every local role is bound to the account holding the address, and
--     participant roles follow the role table;
--   * only an owner destroys a channel;
--   * only an account deletion whose authority migration 0187 checks
--     freezes the channels it alone owned;
--   * access list entries are changed only by an owner or administrator,
--     never put one pattern on both lists, and grant no access while the
--     channel is frozen;
--   * an invitation is issued only by an owner, an administrator, or a
--     participant of a channel that allows participant invitations, with a
--     lifetime of one minute to one day, and consumed once, before it
--     expires, by an address that is not banned;
--   * a MIX channel and a MUC room are mirrored only when the actor owns
--     both, each at most once.
--
-- Runtime still checks the actor's role, the frozen state and the revision
-- before it calls these capabilities, so it can tell the caller which check
-- failed; the capabilities repeat each check under the channel lock.

CREATE FUNCTION northstar_mix_bare_jid_valid(
    requested_jid TEXT
) RETURNS BOOLEAN
LANGUAGE sql IMMUTABLE SECURITY DEFINER
AS $northstar_mix_bare_jid_valid$
    SELECT requested_jid IS NOT NULL
       AND pg_catalog.octet_length(requested_jid) BETWEEN 3 AND 3071
       AND requested_jid = pg_catalog.lower(requested_jid)
       AND pg_catalog.strpos(requested_jid, '@') > 1
       AND pg_catalog.split_part(requested_jid, '@', 2) <> ''
       AND pg_catalog.split_part(requested_jid, '@', 3) = ''
       AND pg_catalog.strpos(requested_jid, '/') = 0;
$northstar_mix_bare_jid_valid$;

-- Grant a role on a channel the caller has locked. A local address binds the
-- account that holds it; FALSE means the address is local and no account
-- holds it, and nothing was written.
CREATE FUNCTION northstar_mix_channel_role_grant(
    requested_channel UUID,
    requested_jid TEXT,
    requested_role TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_channel_role_grant$
DECLARE
    channel_service TEXT;
    local_address BOOLEAN;
    bound_account UUID;
BEGIN
    IF requested_channel IS NULL
       OR NOT northstar_mix_bare_jid_valid(requested_jid)
       OR requested_role IS NULL
       OR requested_role NOT IN ('owner', 'administrator') THEN
        RETURN NULL;
    END IF;
    SELECT channel.service_domain INTO channel_service
      FROM mix_channels channel
     WHERE channel.id = requested_channel;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    local_address := channel_service = 'mix.' || pg_catalog.split_part(requested_jid, '@', 2);
    IF local_address THEN
        SELECT account.id INTO bound_account
          FROM users account
         WHERE account.username = pg_catalog.split_part(requested_jid, '@', 1);
        IF bound_account IS NULL THEN
            RETURN FALSE;
        END IF;
    END IF;
    INSERT INTO mix_channel_roles (channel_id, jid, role, local_user_id)
    VALUES (requested_channel, requested_jid, requested_role, bound_account)
    ON CONFLICT (channel_id, jid) DO UPDATE
       SET role = EXCLUDED.role,
           local_user_id = EXCLUDED.local_user_id,
           updated_at = pg_catalog.now();
    RETURN TRUE;
END;
$northstar_mix_channel_role_grant$;

-- Lock a channel row: exclusively for a change, shared for a read that must
-- not race one.
CREATE FUNCTION northstar_mix_channel_lock(
    requested_channel UUID,
    requested_exclusive BOOLEAN
) RETURNS SETOF mix_channels
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_channel_lock$
BEGIN
    IF requested_channel IS NULL OR requested_exclusive IS NULL THEN
        RETURN;
    END IF;
    IF requested_exclusive THEN
        RETURN QUERY
        SELECT channel.* FROM mix_channels channel
         WHERE channel.id = requested_channel
         FOR UPDATE;
    ELSE
        RETURN QUERY
        SELECT channel.* FROM mix_channels channel
         WHERE channel.id = requested_channel
         FOR SHARE;
    END IF;
END;
$northstar_mix_channel_lock$;

-- Create a channel owned by its creator. Outcomes: created, quota, conflict
-- (the address is taken), no_account (a local creator without an enabled
-- account).
CREATE FUNCTION northstar_mix_channel_create(
    requested_channel UUID,
    requested_service_domain TEXT,
    requested_localpart TEXT,
    requested_creator TEXT,
    requested_discoverable BOOLEAN,
    requested_max_channels BIGINT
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

-- Replace the information of a channel. Outcomes: applied, not_found,
-- conflict (the revision moved), forbidden.
CREATE FUNCTION northstar_mix_channel_set_info(
    requested_channel UUID,
    requested_actor TEXT,
    requested_name TEXT,
    requested_description TEXT,
    requested_contacts JSONB,
    requested_expected_revision BIGINT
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

-- Replace the configuration of a channel, and its owner or administrator
-- list when given. Outcomes: applied, not_found, conflict (the revision
-- moved), forbidden, invalid_roles (no owner left or an address with two
-- roles), no_account (a local address without an account).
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
    requested_admin_assignment BOOLEAN
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_channel_configure$
DECLARE
    locked mix_channels%ROWTYPE;
    resolved_owners TEXT[];
    resolved_administrators TEXT[];
    actor_is_owner BOOLEAN;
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
    IF requested_owners IS NOT NULL THEN
        PERFORM northstar_mix_channel_role_grant(requested_channel, listed.jid, 'owner')
           FROM pg_catalog.unnest(requested_owners) listed(jid)
          ORDER BY listed.jid;
    END IF;
    IF requested_administrators IS NOT NULL THEN
        PERFORM northstar_mix_channel_role_grant(requested_channel, listed.jid, 'administrator')
           FROM pg_catalog.unnest(requested_administrators) listed(jid)
          ORDER BY listed.jid;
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

-- Destroy a channel its owner asked to destroy; its dependent rows cascade.
CREATE FUNCTION northstar_mix_channel_destroy(
    requested_channel UUID,
    requested_actor TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_channel_destroy$
BEGIN
    IF requested_channel IS NULL OR NOT northstar_mix_bare_jid_valid(requested_actor) THEN
        RETURN NULL;
    END IF;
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

-- Freeze, inside an account deletion, every hosted channel whose only owner
-- roles belong to the deleted account. The authority arguments and checks
-- are those of northstar_personal_admissions_release_account (0187). Returns
-- the number of channels frozen, or NULL when the deletion authority does
-- not hold.
CREATE FUNCTION northstar_mix_channels_freeze_for_account_deletion(
    requested_user UUID,
    requested_account TEXT,
    admin_claim_token TEXT,
    admin_actor UUID,
    admin_actor_username TEXT,
    admin_generation BIGINT,
    admin_target_digest BYTEA
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_channels_freeze_for_account_deletion$
DECLARE
    locked_username TEXT;
    locked_disabled BOOLEAN;
    claim_session UUID;
    frozen BIGINT;
BEGIN
    IF requested_user IS NULL OR NOT northstar_mix_bare_jid_valid(requested_account) THEN
        RETURN NULL;
    END IF;
    SELECT account.username, account.is_disabled
      INTO locked_username, locked_disabled
      FROM users account
     WHERE account.id = requested_user
     FOR UPDATE;
    IF NOT FOUND
       OR pg_catalog.split_part(requested_account, '@', 1) <> locked_username THEN
        RETURN NULL;
    END IF;
    IF admin_claim_token IS NULL THEN
        IF NOT locked_disabled OR NOT EXISTS (
            SELECT 1 FROM account_deletion_requests request
             WHERE request.user_id = requested_user
        ) THEN
            RETURN NULL;
        END IF;
    ELSE
        IF admin_actor IS NULL OR admin_actor = requested_user THEN
            RETURN NULL;
        END IF;
        claim_session := northstar_admin_command_lock_claim(
            admin_claim_token, admin_actor, admin_actor_username, admin_generation,
            'http://jabber.org/protocol/admin#delete-user', admin_target_digest);
        IF claim_session IS NULL THEN
            RETURN NULL;
        END IF;
        PERFORM 1
           FROM admin_command_sessions command_session
           JOIN admin_session_cleanup_effects effect
             ON effect.command_operation_id = command_session.operation_id
          WHERE command_session.id = claim_session
            AND effect.kind = 'account_generation'
            AND effect.user_id = requested_user
            AND effect.bare_jid = requested_account;
        IF NOT FOUND THEN
            RETURN NULL;
        END IF;
    END IF;
    -- Every owner change also updates its channel row, so locking the
    -- channels first turns an owner change committed after a SERIALIZABLE
    -- snapshot into a serialization failure instead of a stale check.
    PERFORM 1 FROM mix_channels channel
     WHERE channel.id IN (SELECT role.channel_id FROM mix_channel_roles role
                           WHERE role.local_user_id = requested_user
                             AND role.role = 'owner')
     ORDER BY channel.id
     FOR UPDATE;
    UPDATE mix_channels channel
       SET owner_frozen_at = COALESCE(channel.owner_frozen_at, pg_catalog.now())
     WHERE EXISTS (SELECT 1 FROM mix_channel_roles role
                    WHERE role.channel_id = channel.id AND role.role = 'owner'
                      AND role.local_user_id = requested_user)
       AND NOT EXISTS (SELECT 1 FROM mix_channel_roles role
                        WHERE role.channel_id = channel.id AND role.role = 'owner'
                          AND role.local_user_id IS DISTINCT FROM requested_user);
    GET DIAGNOSTICS frozen = ROW_COUNT;
    RETURN frozen;
END;
$northstar_mix_channels_freeze_for_account_deletion$;

-- Put a pattern on the allowed or banned list. Outcomes: stored, forbidden
-- (the actor is no owner or administrator, or the entry would admit someone
-- to a frozen channel), conflict (the pattern is on the other list).
CREATE FUNCTION northstar_mix_access_entry_put(
    requested_channel UUID,
    requested_banned BOOLEAN,
    requested_pattern TEXT,
    requested_actor TEXT,
    requested_reason TEXT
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

-- Take a pattern off the allowed or banned list. Outcomes: removed, absent,
-- forbidden (the actor is no owner or administrator, or the unban would
-- admit someone to a frozen channel).
CREATE FUNCTION northstar_mix_access_entry_remove(
    requested_channel UUID,
    requested_banned BOOLEAN,
    requested_pattern TEXT,
    requested_actor TEXT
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

-- Issue an invitation. FALSE when the channel is gone or the inviter may not
-- invite. Spent and expired invitations are purged first.
CREATE FUNCTION northstar_mix_invitation_issue(
    requested_invitation UUID,
    requested_channel UUID,
    requested_inviter TEXT,
    requested_invitee TEXT,
    requested_token_hash BYTEA,
    requested_lifetime_seconds BIGINT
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

-- Spend an invitation to an allowlist channel and allow its invitee. FALSE
-- when no live invitation matches, the channel is not an allowlist channel
-- or is frozen awaiting owners, or the invitee is banned.
CREATE FUNCTION northstar_mix_invitation_consume(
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

-- Mirror a MIX channel and the MUC room at the same localpart when the actor
-- owns both. Outcomes: linked, already (this pair is mirrored), conflict
-- (either side mirrors something else), missing (no live pair), not_owner.
CREATE FUNCTION northstar_mix_muc_mirror_link(
    requested_channel UUID,
    requested_room UUID,
    requested_actor TEXT,
    requested_local_domain TEXT
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_muc_mirror_link$
DECLARE
    existing_channel UUID;
    existing_room UUID;
BEGIN
    IF requested_channel IS NULL OR requested_room IS NULL
       OR NOT northstar_mix_bare_jid_valid(requested_actor)
       OR requested_local_domain IS NULL
       OR requested_local_domain <> pg_catalog.lower(requested_local_domain)
       OR pg_catalog.octet_length(requested_local_domain) NOT BETWEEN 1 AND 1023 THEN
        RETURN NULL;
    END IF;
    PERFORM 1
       FROM mix_channels c
       JOIN muc_rooms r ON r.localpart = c.localpart
      WHERE c.id = requested_channel AND r.id = requested_room
        AND r.destroyed_at IS NULL
        FOR UPDATE OF c, r;
    IF NOT FOUND THEN
        RETURN 'missing';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM mix_channel_roles role
         WHERE role.channel_id = requested_channel AND role.jid = requested_actor
           AND role.role = 'owner'
    ) OR NOT (
        CASE WHEN pg_catalog.split_part(requested_actor, '@', 2) = requested_local_domain THEN
            EXISTS (SELECT 1 FROM muc_affiliations affiliation
                      JOIN users account ON account.id = affiliation.user_id
                     WHERE affiliation.room_id = requested_room
                       AND account.username = pg_catalog.split_part(requested_actor, '@', 1)
                       AND affiliation.affiliation = 'owner')
        ELSE
            EXISTS (SELECT 1 FROM muc_external_affiliations affiliation
                     WHERE affiliation.room_id = requested_room
                       AND affiliation.jid = requested_actor
                       AND affiliation.affiliation = 'owner')
        END
    ) THEN
        RETURN 'not_owner';
    END IF;
    SELECT mirror.mix_channel_id, mirror.muc_room_id
      INTO existing_channel, existing_room
      FROM mix_muc_mirrors mirror
     WHERE mirror.mix_channel_id = requested_channel
        OR mirror.muc_room_id = requested_room
     LIMIT 1
     FOR UPDATE;
    IF FOUND THEN
        IF existing_channel = requested_channel AND existing_room = requested_room THEN
            RETURN 'already';
        END IF;
        RETURN 'conflict';
    END IF;
    INSERT INTO mix_muc_mirrors (mix_channel_id, muc_room_id, created_by)
    VALUES (requested_channel, requested_room, requested_actor);
    RETURN 'linked';
END;
$northstar_mix_muc_mirror_link$;

-- Mirror, at startup, every same-localpart pair whose recorded MIX creator
-- still owns both sides. Returns the number of pairs linked.
CREATE FUNCTION northstar_mix_muc_mirrors_reconcile(
    requested_mix_domain TEXT,
    requested_local_domain TEXT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_muc_mirrors_reconcile$
DECLARE
    linked BIGINT;
BEGIN
    IF requested_mix_domain IS NULL OR requested_local_domain IS NULL THEN
        RETURN NULL;
    END IF;
    INSERT INTO mix_muc_mirrors (mix_channel_id, muc_room_id, created_by)
    SELECT c.id, r.id, c.creator_jid
      FROM mix_channels c
      JOIN muc_rooms r ON r.localpart = c.localpart
     WHERE c.service_domain = requested_mix_domain AND r.destroyed_at IS NULL
       AND EXISTS (
           SELECT 1 FROM mix_channel_roles role
            WHERE role.channel_id = c.id
              AND role.jid = c.creator_jid
              AND role.role = 'owner'
       )
       AND (
           (
               pg_catalog.split_part(c.creator_jid, '@', 2) = requested_local_domain
               AND EXISTS (
                   SELECT 1 FROM muc_affiliations affiliation
                     JOIN users account ON account.id = affiliation.user_id
                    WHERE affiliation.room_id = r.id
                      AND affiliation.affiliation = 'owner'
                      AND account.username = pg_catalog.split_part(c.creator_jid, '@', 1)
               )
           )
           OR EXISTS (
               SELECT 1 FROM muc_external_affiliations affiliation
                WHERE affiliation.room_id = r.id
                  AND affiliation.affiliation = 'owner'
                  AND affiliation.jid = c.creator_jid
           )
       )
    ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS linked = ROW_COUNT;
    RETURN linked;
END;
$northstar_mix_muc_mirrors_reconcile$;

DO $pin_mix_channel_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'MIX channel capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_mix_bare_jid_valid(text)',
        'northstar_mix_channel_role_grant(uuid,text,text)',
        'northstar_mix_channel_lock(uuid,bool)',
        'northstar_mix_channel_create(uuid,text,text,text,bool,int8)',
        'northstar_mix_channel_set_info(uuid,text,text,text,jsonb,int8)',
        'northstar_mix_channel_configure(uuid,text,text,text,bool,int4,int4,bool,bool,bool,text,bool,int8,text[],text[],bool)',
        'northstar_mix_channel_destroy(uuid,text)',
        'northstar_mix_channels_freeze_for_account_deletion(uuid,text,text,uuid,text,int8,bytea)',
        'northstar_mix_access_entry_put(uuid,bool,text,text,text)',
        'northstar_mix_access_entry_remove(uuid,bool,text,text)',
        'northstar_mix_invitation_issue(uuid,uuid,text,text,bytea,int8)',
        'northstar_mix_invitation_consume(uuid,text,text,bytea)',
        'northstar_mix_muc_mirror_link(uuid,uuid,text,text)',
        'northstar_mix_muc_mirrors_reconcile(text,text)'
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
$pin_mix_channel_capabilities$;
