-- Move the MIX-PAM membership projection (mix_pam_memberships and
-- mix_pam_subscriptions) behind capabilities (database role split, MIX
-- slice five).
--
-- Runtime wrote both tables with arbitrary SQL and row-locked memberships
-- with FOR UPDATE. A caller with arbitrary runtime SQL could put any
-- account's membership into a pending state, mark a remote join as joined
-- without the authenticated remote result, restore a membership the
-- operation journal never recorded, give a hosted-channel membership a
-- participant or nick that the channel does not hold, subscribe a
-- membership to nodes its participant never subscribed to, and delete PAM
-- memberships whose participants are still in the channel.
--
-- Every write and every row lock on those two tables now goes through one
-- of the SECURITY DEFINER capabilities below, owned by the migration role,
-- with search_path pinned and EXECUTE granted only to runtime by the
-- capability manifest. Runtime keeps SELECT on both tables and loses
-- INSERT, UPDATE and DELETE.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an
-- empty set for a table result); an authority or precondition failure
-- returns FALSE or an empty set.
--
-- Invariants the capabilities add over the statements they replace:
--   * a remote join or leave starts only for an enabled account whose
--     username is the requester's localpart, after the same account and
--     global PAM capacity locks (0128) and the same per-membership advisory
--     lock runtime takes, and never over a membership that is already
--     pending;
--   * a pending membership is completed or rolled back only through the
--     pending or reconciling operation journal row (0123) that carries its
--     request id, and a rollback restores exactly the prior state that row
--     recorded;
--   * a completed join keeps only subscriptions that were requested;
--   * a hosted-channel membership takes its channel address, participant id
--     and nick from the channel's own participant row, and only for the
--     account whose username is that participant's localpart;
--   * hosted nick and subscription mirrors copy the participant's committed
--     nick and node set instead of caller-supplied values;
--   * hosted memberships are removed only once their participant has left
--     the channel, or by the channel owner that destroys it.
--
-- Runtime still runs the same checks before it calls these capabilities, so
-- it can tell the caller which check failed.

-- Lock one membership and return it with its subscriptions. An empty set
-- means no membership or invalid input.
CREATE FUNCTION northstar_mix_pam_membership_lock(
    requested_user UUID,
    requested_channel_jid TEXT
) RETURNS TABLE (
    id UUID,
    user_id UUID,
    channel_jid TEXT,
    participant_id TEXT,
    nick TEXT,
    state TEXT,
    request_id TEXT,
    client_request_id TEXT,
    requester_full_jid TEXT,
    subscriptions TEXT[]
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_pam_membership_lock$
#variable_conflict use_column
DECLARE
    locked mix_pam_memberships%ROWTYPE;
BEGIN
    IF requested_user IS NULL
       OR NOT northstar_mix_bare_jid_valid(requested_channel_jid) THEN
        RETURN;
    END IF;
    SELECT membership.* INTO locked
      FROM mix_pam_memberships membership
     WHERE membership.user_id = requested_user
       AND membership.channel_jid = requested_channel_jid
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    RETURN QUERY SELECT
        locked.id,
        locked.user_id,
        locked.channel_jid::pg_catalog.text,
        locked.participant_id::pg_catalog.text,
        locked.nick::pg_catalog.text,
        locked.state::pg_catalog.text,
        locked.request_id::pg_catalog.text,
        locked.client_request_id::pg_catalog.text,
        locked.requester_full_jid::pg_catalog.text,
        ARRAY(
            SELECT subscription.node::pg_catalog.text
              FROM mix_pam_subscriptions subscription
             WHERE subscription.membership_id = locked.id
             ORDER BY subscription.node
        );
END;
$northstar_mix_pam_membership_lock$;

-- Start a remote PAM join: create or update the membership as pending_join
-- with the requested nick and replace its subscriptions. Returns TRUE when
-- the membership is pending, FALSE when the account does not match or the
-- membership is already pending, and NULL for invalid input.
CREATE FUNCTION northstar_mix_pam_membership_begin_join(
    requested_user UUID,
    expected_username TEXT,
    requested_channel_jid TEXT,
    requested_nick TEXT,
    requested_request_id TEXT,
    requested_client_request_id TEXT,
    requested_requester_full_jid TEXT,
    requested_nodes TEXT[]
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

-- Start a remote PAM leave of a joined membership. Returns TRUE when the
-- membership is pending_leave, FALSE when the account does not match or no
-- joined membership exists, and NULL for invalid input.
CREATE FUNCTION northstar_mix_pam_membership_begin_leave(
    requested_user UUID,
    expected_username TEXT,
    requested_channel_jid TEXT,
    requested_request_id TEXT,
    requested_client_request_id TEXT,
    requested_requester_full_jid TEXT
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

-- Apply an authenticated remote success to the membership its pending or
-- reconciling operation names. A join becomes joined with the remote
-- participant id, the returned nick (or the requested one) and the returned
-- subscriptions, which must be a subset of the requested ones; a leave
-- removes the membership. A join takes a participant id and nodes, a leave
-- takes neither. Returns FALSE when no such operation or matching pending
-- membership exists, or a join returns unrequested subscriptions.
CREATE FUNCTION northstar_mix_pam_membership_complete(
    requested_remote_request_id TEXT,
    requested_participant_id TEXT,
    requested_nick TEXT,
    requested_nodes TEXT[]
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_pam_membership_complete$
DECLARE
    operation_kind TEXT;
    operation_user UUID;
    operation_channel TEXT;
    locked_membership UUID;
    membership_state TEXT;
    current_nodes pg_catalog.text[];
BEGIN
    IF requested_remote_request_id IS NULL
       OR pg_catalog.octet_length(requested_remote_request_id) NOT BETWEEN 1 AND 128
       OR (requested_participant_id IS NOT NULL AND (
              pg_catalog.octet_length(requested_participant_id) NOT BETWEEN 1 AND 1023
              OR pg_catalog.strpos(requested_participant_id, '@') <> 0
              OR pg_catalog.strpos(requested_participant_id, '/') <> 0
              OR pg_catalog.strpos(requested_participant_id, '#') <> 0))
       OR (requested_nick IS NOT NULL
           AND pg_catalog.octet_length(requested_nick) NOT BETWEEN 1 AND 1023)
       OR pg_catalog.array_position(requested_nodes, NULL) IS NOT NULL THEN
        RETURN NULL;
    END IF;
    SELECT operation.operation, operation.user_id, operation.channel_jid
      INTO operation_kind, operation_user, operation_channel
      FROM mix_pam_operations operation
     WHERE operation.remote_request_id = requested_remote_request_id
       AND operation.state IN ('pending', 'reconciliation')
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    IF operation_kind = 'join' THEN
        IF requested_participant_id IS NULL OR requested_nodes IS NULL THEN
            RETURN NULL;
        END IF;
    ELSIF requested_participant_id IS NOT NULL OR requested_nick IS NOT NULL
          OR requested_nodes IS NOT NULL THEN
        RETURN NULL;
    END IF;
    SELECT membership.id, membership.state
      INTO locked_membership, membership_state
      FROM mix_pam_memberships membership
     WHERE membership.user_id = operation_user
       AND membership.channel_jid = operation_channel
       AND membership.request_id = requested_remote_request_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    IF operation_kind = 'leave' THEN
        IF membership_state <> 'pending_leave' THEN
            RETURN FALSE;
        END IF;
        DELETE FROM mix_pam_memberships membership
         WHERE membership.id = locked_membership;
        RETURN TRUE;
    END IF;
    IF membership_state <> 'pending_join' THEN
        RETURN FALSE;
    END IF;
    current_nodes := ARRAY(
        SELECT subscription.node::pg_catalog.text
          FROM mix_pam_subscriptions subscription
         WHERE subscription.membership_id = locked_membership
    );
    IF NOT requested_nodes <@ current_nodes
       OR (pg_catalog.cardinality(current_nodes) > 0
           AND pg_catalog.cardinality(requested_nodes) = 0) THEN
        RETURN FALSE;
    END IF;
    UPDATE mix_pam_memberships membership
       SET participant_id = requested_participant_id,
           nick = COALESCE(requested_nick, membership.nick),
           state = 'joined',
           request_id = NULL,
           client_request_id = NULL,
           requester_full_jid = NULL,
           updated_at = pg_catalog.clock_timestamp()
     WHERE membership.id = locked_membership;
    DELETE FROM mix_pam_subscriptions subscription
     WHERE subscription.membership_id = locked_membership
       AND NOT (subscription.node = ANY (requested_nodes));
    RETURN TRUE;
END;
$northstar_mix_pam_membership_complete$;

-- Undo a pending membership after an authenticated remote error. A join
-- that replaced a joined membership restores the participant id, nick and
-- subscriptions its operation recorded; any other join is removed; a leave
-- returns to joined. Returns FALSE when no pending or reconciling operation
-- with a matching pending membership exists.
CREATE FUNCTION northstar_mix_pam_membership_rollback(
    requested_remote_request_id TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_pam_membership_rollback$
DECLARE
    operation_row mix_pam_operations%ROWTYPE;
    locked_membership UUID;
    membership_state TEXT;
BEGIN
    IF requested_remote_request_id IS NULL
       OR pg_catalog.octet_length(requested_remote_request_id) NOT BETWEEN 1 AND 128 THEN
        RETURN NULL;
    END IF;
    SELECT operation.* INTO operation_row
      FROM mix_pam_operations operation
     WHERE operation.remote_request_id = requested_remote_request_id
       AND operation.state IN ('pending', 'reconciliation')
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    SELECT membership.id, membership.state
      INTO locked_membership, membership_state
      FROM mix_pam_memberships membership
     WHERE membership.user_id = operation_row.user_id
       AND membership.channel_jid = operation_row.channel_jid
       AND membership.request_id = requested_remote_request_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    IF operation_row.operation = 'leave' THEN
        IF membership_state <> 'pending_leave' THEN
            RETURN FALSE;
        END IF;
        UPDATE mix_pam_memberships membership
           SET state = 'joined',
               request_id = NULL,
               client_request_id = NULL,
               requester_full_jid = NULL,
               updated_at = pg_catalog.clock_timestamp()
         WHERE membership.id = locked_membership;
        RETURN TRUE;
    END IF;
    IF membership_state <> 'pending_join' THEN
        RETURN FALSE;
    END IF;
    IF NOT operation_row.prior_joined THEN
        DELETE FROM mix_pam_memberships membership
         WHERE membership.id = locked_membership;
        RETURN TRUE;
    END IF;
    UPDATE mix_pam_memberships membership
       SET participant_id = operation_row.prior_participant_id,
           nick = operation_row.prior_nick,
           state = 'joined',
           request_id = NULL,
           client_request_id = NULL,
           requester_full_jid = NULL,
           updated_at = pg_catalog.clock_timestamp()
     WHERE membership.id = locked_membership;
    DELETE FROM mix_pam_subscriptions subscription
     WHERE subscription.membership_id = locked_membership;
    INSERT INTO mix_pam_subscriptions(membership_id, node)
    SELECT DISTINCT locked_membership, prior.node
      FROM pg_catalog.unnest(operation_row.prior_subscriptions) AS prior(node);
    RETURN TRUE;
END;
$northstar_mix_pam_membership_rollback$;

-- Record a local account's join of a channel hosted here. The channel
-- address, participant id and nick come from the participant row. Returns
-- FALSE when the channel or participant is missing, or the account is
-- disabled or is not the participant.
CREATE FUNCTION northstar_mix_pam_membership_join_local(
    requested_user UUID,
    requested_channel UUID,
    requested_participant UUID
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

-- Copy a hosted participant's committed nick onto the PAM memberships that
-- mirror it, optionally only for the listed accounts. Returns FALSE when
-- the channel or participant is missing.
CREATE FUNCTION northstar_mix_pam_memberships_set_nick(
    requested_channel UUID,
    requested_participant UUID,
    requested_users UUID[]
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_pam_memberships_set_nick$
DECLARE
    channel_address TEXT;
    participant_nick TEXT;
BEGIN
    IF requested_channel IS NULL OR requested_participant IS NULL THEN
        RETURN NULL;
    END IF;
    SELECT channel.localpart || '@' || channel.service_domain
      INTO channel_address
      FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    SELECT participant.nick INTO participant_nick
      FROM mix_participants participant
     WHERE participant.channel_id = requested_channel
       AND participant.participant_id = requested_participant
     FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    PERFORM 1
      FROM mix_pam_memberships membership
     WHERE membership.channel_jid = channel_address
       AND membership.participant_id = requested_participant::pg_catalog.text
       AND (requested_users IS NULL OR membership.user_id = ANY (requested_users))
     ORDER BY membership.id
     FOR UPDATE;
    UPDATE mix_pam_memberships membership
       SET nick = participant_nick,
           updated_at = pg_catalog.now()
     WHERE membership.channel_jid = channel_address
       AND membership.participant_id = requested_participant::pg_catalog.text
       AND (requested_users IS NULL OR membership.user_id = ANY (requested_users));
    RETURN TRUE;
END;
$northstar_mix_pam_memberships_set_nick$;

-- Mirror a hosted participant's committed subscriptions onto the listed
-- accounts' joined PAM memberships. Returns FALSE when the channel or
-- participant is missing.
CREATE FUNCTION northstar_mix_pam_subscriptions_mirror(
    requested_channel UUID,
    requested_participant UUID,
    requested_users UUID[]
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_pam_subscriptions_mirror$
DECLARE
    channel_address TEXT;
    committed_nodes pg_catalog.text[];
    memberships UUID[];
BEGIN
    IF requested_channel IS NULL OR requested_participant IS NULL
       OR requested_users IS NULL THEN
        RETURN NULL;
    END IF;
    SELECT channel.localpart || '@' || channel.service_domain
      INTO channel_address
      FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    PERFORM 1
      FROM mix_participants participant
     WHERE participant.channel_id = requested_channel
       AND participant.participant_id = requested_participant
     FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    memberships := ARRAY(
        SELECT membership.id
          FROM mix_pam_memberships membership
         WHERE membership.channel_jid = channel_address
           AND membership.participant_id = requested_participant::pg_catalog.text
           AND membership.user_id = ANY (requested_users)
           AND membership.state = 'joined'
         ORDER BY membership.id
         FOR UPDATE
    );
    IF pg_catalog.cardinality(memberships) = 0 THEN
        RETURN TRUE;
    END IF;
    committed_nodes := ARRAY(
        SELECT subscription.node::pg_catalog.text
          FROM mix_subscriptions subscription
         WHERE subscription.channel_id = requested_channel
           AND subscription.participant_id = requested_participant
    );
    DELETE FROM mix_pam_subscriptions subscription
     WHERE subscription.membership_id = ANY (memberships)
       AND NOT (subscription.node = ANY (committed_nodes));
    INSERT INTO mix_pam_subscriptions(membership_id, node)
    SELECT membership.membership_id, subscription.node
      FROM pg_catalog.unnest(memberships) AS membership(membership_id)
     CROSS JOIN pg_catalog.unnest(committed_nodes) AS subscription(node)
    ON CONFLICT DO NOTHING;
    RETURN TRUE;
END;
$northstar_mix_pam_subscriptions_mirror$;

-- Remove the hosted channel's PAM memberships of a participant (and/or of
-- the listed accounts) once that participant has left. Memberships whose
-- participant is still in the channel are kept. Returns the removed
-- accounts; an empty set when nothing was removed, the channel is missing
-- or neither filter is given.
CREATE FUNCTION northstar_mix_pam_memberships_remove_departed(
    requested_channel UUID,
    requested_participant UUID,
    requested_users UUID[]
) RETURNS SETOF UUID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_pam_memberships_remove_departed$
DECLARE
    channel_address TEXT;
BEGIN
    IF requested_channel IS NULL
       OR (requested_participant IS NULL AND requested_users IS NULL) THEN
        RETURN;
    END IF;
    SELECT channel.localpart || '@' || channel.service_domain
      INTO channel_address
      FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    RETURN QUERY
    DELETE FROM mix_pam_memberships membership
     WHERE membership.channel_jid = channel_address
       AND (requested_participant IS NULL
            OR membership.participant_id = requested_participant::pg_catalog.text)
       AND (requested_users IS NULL OR membership.user_id = ANY (requested_users))
       AND NOT EXISTS (
           SELECT 1 FROM mix_participants participant
            WHERE participant.channel_id = requested_channel
              AND participant.participant_id::pg_catalog.text = membership.participant_id
       )
    RETURNING membership.user_id;
END;
$northstar_mix_pam_memberships_remove_departed$;

-- Remove every PAM membership of a hosted channel that the actor owns and
-- is about to destroy, with the owner check of northstar_mix_channel_destroy
-- (0211). Returns the removed accounts; an empty set when the channel is
-- missing, the actor is not an owner, or the input is invalid.
CREATE FUNCTION northstar_mix_pam_memberships_remove_for_destroy(
    requested_channel UUID,
    requested_actor TEXT
) RETURNS SETOF UUID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_pam_memberships_remove_for_destroy$
DECLARE
    channel_address TEXT;
BEGIN
    IF requested_channel IS NULL OR NOT northstar_mix_bare_jid_valid(requested_actor) THEN
        RETURN;
    END IF;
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

DO $pin_mix_pam_membership_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'MIX-PAM membership capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_mix_pam_membership_lock(uuid,text)',
        'northstar_mix_pam_membership_begin_join(uuid,text,text,text,text,text,text,text[])',
        'northstar_mix_pam_membership_begin_leave(uuid,text,text,text,text,text)',
        'northstar_mix_pam_membership_complete(text,text,text,text[])',
        'northstar_mix_pam_membership_rollback(text)',
        'northstar_mix_pam_membership_join_local(uuid,uuid,uuid)',
        'northstar_mix_pam_memberships_set_nick(uuid,uuid,uuid[])',
        'northstar_mix_pam_subscriptions_mirror(uuid,uuid,uuid[])',
        'northstar_mix_pam_memberships_remove_departed(uuid,uuid,uuid[])',
        'northstar_mix_pam_memberships_remove_for_destroy(uuid,text)'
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
$pin_mix_pam_membership_capabilities$;
