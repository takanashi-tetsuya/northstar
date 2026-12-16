-- Move cluster_muc_occupancies behind capabilities (database role split,
-- MUC slice two, second part).
--
-- Runtime inserted, updated and row-locked cluster_muc_occupancies with
-- arbitrary SQL. A caller with arbitrary runtime SQL could seat an occupant
-- in any room without its room lock, configuration version or affiliation,
-- give an occupancy an affiliation or role its durable affiliation does not
-- grant, extend or revive another node's lease, move a connection to a new
-- socket without a newer epoch, or revoke every occupant of a room without a
-- journalled destroy.
--
-- Every write and every row lock on the table now goes through one of the
-- SECURITY DEFINER capabilities below, owned by the migration role, with
-- search_path pinned and EXECUTE granted only to runtime by the capability
-- manifest. The identity fence trigger of migration 0089 still runs inside
-- each capability. Runtime keeps SELECT and loses INSERT, UPDATE and DELETE.
-- The RFC 7622 nickname key backfill keeps writing the table as the migrator.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an
-- empty set for a table result); an authority or precondition failure
-- returns FALSE or an empty set.
--
-- Invariants the capabilities add over the statements they replace:
--   * a join seats an occupant only in a live room incarnation with the
--     caller's configuration version, an occupancy epoch the room has already
--     allocated, a configuration that is active (or locked by this owner and
--     not expired), room capacity left, no live occupancy of the same full
--     JID, the durable affiliation of the principal (never outcast, never
--     none in a members-only room) and the role that affiliation implies;
--   * an affiliation written to an occupancy is the principal's durable
--     affiliation, and configuration changes take the room's own flags and
--     configuration version;
--   * suspend, resume, rebind and leave keep their state machine: resume and
--     rebind need a newer connection epoch, suspend and resume an exact SM
--     session;
--   * every lease is 15 to 600 seconds, a renewal batch is at most 128
--     distinct occupancies, and a lease is extended only on the owning node;
--   * an expiry acts only on a lapsed lease, and revoking a whole room needs
--     a journalled destroy or locked-expiry operation of its live
--     incarnation.

CREATE FUNCTION northstar_cluster_muc_occupancy_durable_affiliation(
    requested_room UUID,
    requested_local_user UUID,
    requested_bare_jid TEXT
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_durable_affiliation$
BEGIN
    IF requested_room IS NULL
       OR (requested_local_user IS NULL) = (requested_bare_jid IS NULL) THEN
        RETURN NULL;
    END IF;
    IF requested_local_user IS NOT NULL THEN
        RETURN COALESCE((SELECT affiliation.affiliation FROM muc_affiliations affiliation
                          WHERE affiliation.room_id = requested_room
                            AND affiliation.user_id = requested_local_user), 'none');
    END IF;
    RETURN COALESCE((SELECT affiliation.affiliation FROM muc_external_affiliations affiliation
                      WHERE affiliation.room_id = requested_room
                        AND affiliation.jid = requested_bare_jid), 'none');
END;
$northstar_cluster_muc_occupancy_durable_affiliation$;

CREATE FUNCTION northstar_cluster_muc_occupancy_lock_exact(
    requested_room UUID,
    requested_room_epoch UUID,
    requested_incarnation UUID,
    requested_occupancy_epoch BIGINT,
    requested_full_jid TEXT,
    requested_nick TEXT,
    requested_connection UUID,
    requested_connection_epoch BIGINT,
    requested_node TEXT,
    requested_include_suspended BOOLEAN,
    requested_require_live BOOLEAN
) RETURNS SETOF cluster_muc_occupancies
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_lock_exact$
BEGIN
    -- The room incarnation and owning node are optional filters; every
    -- other part of the exact target is required.
    IF requested_room IS NULL OR requested_incarnation IS NULL
       OR requested_occupancy_epoch IS NULL OR requested_full_jid IS NULL
       OR requested_nick IS NULL OR requested_connection IS NULL
       OR requested_connection_epoch IS NULL
       OR requested_include_suspended IS NULL OR requested_require_live IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT occupancy.* FROM cluster_muc_occupancies occupancy
     WHERE occupancy.room_id = requested_room
       AND (requested_room_epoch IS NULL OR occupancy.room_epoch = requested_room_epoch)
       AND occupancy.occupant_incarnation = requested_incarnation
       AND occupancy.occupancy_epoch = requested_occupancy_epoch
       AND occupancy.full_jid = requested_full_jid
       AND occupancy.nick = requested_nick
       AND occupancy.connection_uuid = requested_connection
       AND occupancy.connection_epoch = requested_connection_epoch
       AND (requested_node IS NULL OR occupancy.owner_node_id = requested_node)
       AND (occupancy.state = 'active'
            OR (requested_include_suspended AND occupancy.state = 'suspended'))
       AND (NOT requested_require_live OR occupancy.lease_until > pg_catalog.clock_timestamp())
       FOR UPDATE;
END;
$northstar_cluster_muc_occupancy_lock_exact$;

CREATE FUNCTION northstar_cluster_muc_occupancy_lock_principal(
    requested_room UUID,
    requested_local_user UUID,
    requested_bare_jid TEXT,
    requested_require_live BOOLEAN
) RETURNS SETOF cluster_muc_occupancies
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_lock_principal$
BEGIN
    IF requested_room IS NULL OR requested_require_live IS NULL
       OR (requested_local_user IS NULL) = (requested_bare_jid IS NULL) THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT occupancy.* FROM cluster_muc_occupancies occupancy
     WHERE occupancy.room_id = requested_room
       AND (CASE WHEN requested_local_user IS NOT NULL
                 THEN occupancy.local_user_id = requested_local_user
                 ELSE occupancy.identity_kind = 'federated'
                      AND occupancy.bare_jid = requested_bare_jid END)
       AND occupancy.state IN ('active', 'suspended')
       AND (NOT requested_require_live OR occupancy.lease_until > pg_catalog.clock_timestamp())
     ORDER BY occupancy.occupant_incarnation
       FOR UPDATE;
END;
$northstar_cluster_muc_occupancy_lock_principal$;

CREATE FUNCTION northstar_cluster_muc_occupancy_lock_room(
    requested_room UUID,
    requested_room_epoch UUID,
    requested_require_live BOOLEAN,
    requested_limit BIGINT
) RETURNS SETOF cluster_muc_occupancies
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_lock_room$
BEGIN
    -- The room incarnation and the row limit are optional.
    IF requested_room IS NULL OR requested_require_live IS NULL
       OR (requested_limit IS NOT NULL AND requested_limit NOT BETWEEN 1 AND 10001) THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT occupancy.* FROM cluster_muc_occupancies occupancy
     WHERE occupancy.room_id = requested_room
       AND (requested_room_epoch IS NULL OR occupancy.room_epoch = requested_room_epoch)
       AND occupancy.state IN ('active', 'suspended')
       AND (NOT requested_require_live OR occupancy.lease_until > pg_catalog.clock_timestamp())
     ORDER BY occupancy.occupant_incarnation
     LIMIT requested_limit
       FOR UPDATE;
END;
$northstar_cluster_muc_occupancy_lock_room$;

CREATE FUNCTION northstar_cluster_muc_occupancy_lock_expired(
    requested_room UUID
) RETURNS SETOF cluster_muc_occupancies
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_lock_expired$
BEGIN
    IF requested_room IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT occupancy.* FROM cluster_muc_occupancies occupancy
     WHERE occupancy.room_id = requested_room
       AND occupancy.state IN ('active', 'suspended')
       AND occupancy.lease_until <= pg_catalog.clock_timestamp()
     ORDER BY occupancy.lease_until, occupancy.occupancy_epoch
       FOR UPDATE LIMIT 1000;
END;
$northstar_cluster_muc_occupancy_lock_expired$;

CREATE FUNCTION northstar_cluster_muc_occupancy_lock_rooms(
    requested_rooms UUID[],
    requested_local_user UUID
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_lock_rooms$
DECLARE
    locked_rows BIGINT;
BEGIN
    IF requested_rooms IS NULL OR pg_catalog.array_position(requested_rooms, NULL) IS NOT NULL THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM cluster_muc_occupancies occupancy
     WHERE occupancy.room_id = ANY(requested_rooms)
       AND (requested_local_user IS NULL OR occupancy.local_user_id = requested_local_user)
       AND occupancy.state IN ('active', 'suspended')
     ORDER BY occupancy.room_id, occupancy.occupancy_epoch
       FOR UPDATE;
    GET DIAGNOSTICS locked_rows = ROW_COUNT;
    RETURN locked_rows;
END;
$northstar_cluster_muc_occupancy_lock_rooms$;

CREATE FUNCTION northstar_cluster_muc_occupancy_join(
    requested_room UUID,
    requested_room_epoch UUID,
    requested_incarnation UUID,
    requested_occupancy_epoch BIGINT,
    requested_config_version BIGINT,
    requested_identity_kind TEXT,
    requested_local_user UUID,
    requested_bare_jid TEXT,
    requested_full_jid TEXT,
    requested_nick TEXT,
    requested_nick_key BYTEA,
    requested_authenticated_domain TEXT,
    requested_node TEXT,
    requested_connection UUID,
    requested_connection_epoch BIGINT,
    requested_sm_session UUID,
    requested_role TEXT,
    requested_affiliation TEXT,
    requested_presence TEXT,
    requested_lease_seconds INTEGER
) RETURNS SETOF cluster_muc_occupancies
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_join$
DECLARE
    room muc_rooms;
    durable TEXT;
BEGIN
    IF requested_room IS NULL OR requested_room_epoch IS NULL
       OR requested_incarnation IS NULL OR requested_occupancy_epoch IS NULL
       OR requested_config_version IS NULL OR requested_bare_jid IS NULL
       OR requested_full_jid IS NULL OR requested_nick IS NULL
       OR requested_nick_key IS NULL OR pg_catalog.octet_length(requested_nick_key) <> 32
       OR COALESCE(pg_catalog.octet_length(requested_nick) NOT BETWEEN 1 AND 128, TRUE)
       OR COALESCE(requested_node !~ '^[A-Za-z0-9._-]{1,128}$', TRUE)
       OR requested_connection IS NULL
       OR requested_connection_epoch IS NULL OR requested_connection_epoch < 1
       OR requested_role IS NULL OR requested_affiliation IS NULL
       OR requested_presence IS NULL OR pg_catalog.octet_length(requested_presence) > 1048576
       OR COALESCE(requested_lease_seconds NOT BETWEEN 15 AND 600, TRUE)
       OR COALESCE(NOT (
              (requested_identity_kind = 'local' AND requested_local_user IS NOT NULL
               AND requested_authenticated_domain IS NULL)
           OR (requested_identity_kind = 'federated' AND requested_local_user IS NULL
               AND requested_authenticated_domain IS NOT NULL)), TRUE)
       OR pg_catalog.split_part(requested_full_jid, '/', 1) <> requested_bare_jid THEN
        RETURN;
    END IF;
    SELECT * INTO room FROM muc_rooms
     WHERE id = requested_room AND destroyed_at IS NULL
       FOR SHARE;
    IF NOT FOUND OR room.room_epoch <> requested_room_epoch
       OR room.config_version <> requested_config_version
       OR requested_occupancy_epoch >= room.next_occupancy_epoch THEN
        RETURN;
    END IF;
    durable := northstar_cluster_muc_occupancy_durable_affiliation(
        requested_room, requested_local_user,
        CASE WHEN requested_local_user IS NULL THEN requested_bare_jid END);
    IF durable IS DISTINCT FROM requested_affiliation OR durable = 'outcast'
       OR (room.members_only AND durable = 'none') THEN
        RETURN;
    END IF;
    IF requested_role IS DISTINCT FROM
       (CASE WHEN durable IN ('owner', 'admin') THEN 'moderator'
             WHEN room.moderated AND durable = 'none' THEN 'visitor'
             ELSE 'participant' END) THEN
        RETURN;
    END IF;
    IF NOT (room.configuration_state = 'active'
            OR (room.configuration_state = 'locked'
                AND COALESCE(room.configuration_expires_at > pg_catalog.clock_timestamp(), TRUE)
                AND room.configuration_owner_jid = requested_full_jid
                AND durable = 'owner')) THEN
        RETURN;
    END IF;
    IF (SELECT pg_catalog.count(*) FROM cluster_muc_occupancies occupancy
         WHERE occupancy.room_id = requested_room
           AND occupancy.state IN ('active', 'suspended'))
       >= room.max_occupants + (CASE WHEN durable IN ('owner', 'admin') THEN 10 ELSE 0 END) THEN
        RETURN;
    END IF;
    IF EXISTS (SELECT 1 FROM cluster_muc_occupancies occupancy
                WHERE occupancy.room_id = requested_room
                  AND occupancy.full_jid = requested_full_jid
                  AND occupancy.state IN ('active', 'suspended')) THEN
        RETURN;
    END IF;
    RETURN QUERY
    INSERT INTO cluster_muc_occupancies(
        room_id, room_epoch, occupant_incarnation, occupancy_epoch, config_version,
        identity_kind, local_user_id, bare_jid, full_jid, nick, authenticated_domain,
        owner_node_id, connection_uuid, connection_epoch, sm_session_id, state, role,
        affiliation, presence_payload, lease_until, nick_key)
    VALUES (
        requested_room, requested_room_epoch, requested_incarnation,
        requested_occupancy_epoch, requested_config_version,
        requested_identity_kind, requested_local_user, requested_bare_jid,
        requested_full_jid, requested_nick, requested_authenticated_domain,
        requested_node, requested_connection, requested_connection_epoch,
        requested_sm_session, 'active', requested_role, durable,
        requested_presence, pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => requested_lease_seconds), requested_nick_key)
    RETURNING *;
END;
$northstar_cluster_muc_occupancy_join$;

CREATE FUNCTION northstar_cluster_muc_occupancy_renew(
    requested_room UUID,
    requested_room_epoch UUID,
    requested_incarnation UUID,
    requested_occupancy_epoch BIGINT,
    requested_full_jid TEXT,
    requested_nick TEXT,
    requested_connection UUID,
    requested_connection_epoch BIGINT,
    requested_node TEXT,
    requested_lease_seconds INTEGER
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_renew$
BEGIN
    IF requested_room IS NULL OR requested_room_epoch IS NULL
       OR requested_incarnation IS NULL OR requested_occupancy_epoch IS NULL
       OR requested_full_jid IS NULL OR requested_nick IS NULL
       OR requested_connection IS NULL OR requested_connection_epoch IS NULL
       OR COALESCE(requested_node !~ '^[A-Za-z0-9._-]{1,128}$', TRUE) OR COALESCE(requested_lease_seconds NOT BETWEEN 15 AND 600, TRUE) THEN
        RETURN NULL;
    END IF;
    UPDATE cluster_muc_occupancies occupancy
       SET lease_until = pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => requested_lease_seconds),
           updated_at = pg_catalog.clock_timestamp()
     WHERE occupancy.room_id = requested_room
       AND occupancy.room_epoch = requested_room_epoch
       AND occupancy.occupant_incarnation = requested_incarnation
       AND occupancy.occupancy_epoch = requested_occupancy_epoch
       AND occupancy.full_jid = requested_full_jid
       AND occupancy.nick = requested_nick
       AND occupancy.connection_uuid = requested_connection
       AND occupancy.connection_epoch = requested_connection_epoch
       AND occupancy.owner_node_id = requested_node
       AND occupancy.state IN ('active', 'suspended')
       AND occupancy.lease_until > pg_catalog.clock_timestamp();
    RETURN FOUND;
END;
$northstar_cluster_muc_occupancy_renew$;

CREATE FUNCTION northstar_cluster_muc_occupancy_renew_batch(
    requested_targets JSONB,
    requested_node TEXT,
    requested_lease_seconds INTEGER
) RETURNS TABLE(
    room_id UUID,
    room_epoch UUID,
    occupant_incarnation UUID,
    occupancy_epoch BIGINT,
    full_jid TEXT,
    nick TEXT,
    connection_uuid UUID,
    connection_epoch BIGINT
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_renew_batch$
BEGIN
    IF requested_targets IS NULL OR pg_catalog.jsonb_typeof(requested_targets) <> 'array'
       OR pg_catalog.jsonb_array_length(requested_targets) > 128
       OR COALESCE(requested_node !~ '^[A-Za-z0-9._-]{1,128}$', TRUE) OR COALESCE(requested_lease_seconds NOT BETWEEN 15 AND 600, TRUE) THEN
        RETURN;
    END IF;
    -- A batch that names one incarnation twice is malformed.
    IF (SELECT pg_catalog.count(*) <> pg_catalog.count(DISTINCT (item.room_id, item.occupant_incarnation))
               OR pg_catalog.bool_or(item.room_id IS NULL OR item.occupant_incarnation IS NULL)
          FROM pg_catalog.jsonb_to_recordset(requested_targets)
               AS item(room_id uuid, occupant_incarnation uuid)) THEN
        RETURN;
    END IF;
    RETURN QUERY
    WITH input AS MATERIALIZED (
        SELECT * FROM pg_catalog.jsonb_to_recordset(requested_targets) AS item(
            room_id uuid, room_epoch uuid, occupant_incarnation uuid,
            occupancy_epoch bigint, full_jid text, nick text,
            connection_uuid uuid, connection_epoch bigint)
    ), locked AS MATERIALIZED (
        SELECT occupancy.room_id, occupancy.occupant_incarnation
          FROM cluster_muc_occupancies occupancy
          JOIN input ON occupancy.room_id = input.room_id
               AND occupancy.room_epoch = input.room_epoch
               AND occupancy.occupant_incarnation = input.occupant_incarnation
               AND occupancy.occupancy_epoch = input.occupancy_epoch
               AND occupancy.full_jid = input.full_jid AND occupancy.nick = input.nick
               AND occupancy.connection_uuid = input.connection_uuid
               AND occupancy.connection_epoch = input.connection_epoch
         WHERE occupancy.owner_node_id = requested_node
           AND occupancy.state IN ('active', 'suspended')
           AND occupancy.lease_until > pg_catalog.clock_timestamp()
         ORDER BY occupancy.room_id, occupancy.occupant_incarnation
           FOR UPDATE OF occupancy
    )
    UPDATE cluster_muc_occupancies AS occupancy
       SET lease_until = pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => requested_lease_seconds),
           updated_at = pg_catalog.clock_timestamp()
      FROM locked
     WHERE occupancy.room_id = locked.room_id
       AND occupancy.occupant_incarnation = locked.occupant_incarnation
    RETURNING occupancy.room_id, occupancy.room_epoch, occupancy.occupant_incarnation,
              occupancy.occupancy_epoch, occupancy.full_jid::text, occupancy.nick::text,
              occupancy.connection_uuid, occupancy.connection_epoch;
END;
$northstar_cluster_muc_occupancy_renew_batch$;

CREATE FUNCTION northstar_cluster_muc_occupancy_refresh_presence(
    requested_room UUID,
    requested_room_epoch UUID,
    requested_incarnation UUID,
    requested_occupancy_epoch BIGINT,
    requested_full_jid TEXT,
    requested_nick TEXT,
    requested_connection UUID,
    requested_connection_epoch BIGINT,
    requested_node TEXT,
    requested_presence TEXT,
    requested_lease_seconds INTEGER
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_refresh_presence$
BEGIN
    IF requested_room IS NULL OR requested_room_epoch IS NULL
       OR requested_incarnation IS NULL OR requested_occupancy_epoch IS NULL
       OR requested_full_jid IS NULL OR requested_nick IS NULL
       OR requested_connection IS NULL OR requested_connection_epoch IS NULL
       OR COALESCE(requested_node !~ '^[A-Za-z0-9._-]{1,128}$', TRUE) OR COALESCE(requested_lease_seconds NOT BETWEEN 15 AND 600, TRUE)
       OR requested_presence IS NULL
       OR pg_catalog.octet_length(requested_presence) > 1048576 THEN
        RETURN NULL;
    END IF;
    UPDATE cluster_muc_occupancies occupancy
       SET presence_payload = requested_presence,
           lease_until = pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => requested_lease_seconds),
           updated_at = pg_catalog.clock_timestamp()
     WHERE occupancy.room_id = requested_room
       AND occupancy.room_epoch = requested_room_epoch
       AND occupancy.occupant_incarnation = requested_incarnation
       AND occupancy.occupancy_epoch = requested_occupancy_epoch
       AND occupancy.full_jid = requested_full_jid
       AND occupancy.nick = requested_nick
       AND occupancy.connection_uuid = requested_connection
       AND occupancy.connection_epoch = requested_connection_epoch
       AND occupancy.owner_node_id = requested_node
       AND occupancy.state = 'active'
       AND occupancy.lease_until > pg_catalog.clock_timestamp();
    RETURN FOUND;
END;
$northstar_cluster_muc_occupancy_refresh_presence$;

CREATE FUNCTION northstar_cluster_muc_occupancy_associate_sm(
    requested_room UUID,
    requested_room_epoch UUID,
    requested_incarnation UUID,
    requested_occupancy_epoch BIGINT,
    requested_full_jid TEXT,
    requested_nick TEXT,
    requested_connection UUID,
    requested_connection_epoch BIGINT,
    requested_node TEXT,
    requested_sm_session UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_associate_sm$
BEGIN
    IF requested_room IS NULL OR requested_room_epoch IS NULL
       OR requested_incarnation IS NULL OR requested_occupancy_epoch IS NULL
       OR requested_full_jid IS NULL OR requested_nick IS NULL
       OR requested_connection IS NULL OR requested_connection_epoch IS NULL
       OR COALESCE(requested_node !~ '^[A-Za-z0-9._-]{1,128}$', TRUE) OR requested_sm_session IS NULL THEN
        RETURN NULL;
    END IF;
    UPDATE cluster_muc_occupancies occupancy
       SET sm_session_id = requested_sm_session,
           updated_at = pg_catalog.clock_timestamp()
     WHERE occupancy.room_id = requested_room
       AND occupancy.room_epoch = requested_room_epoch
       AND occupancy.occupant_incarnation = requested_incarnation
       AND occupancy.occupancy_epoch = requested_occupancy_epoch
       AND occupancy.full_jid = requested_full_jid
       AND occupancy.nick = requested_nick
       AND occupancy.connection_uuid = requested_connection
       AND occupancy.connection_epoch = requested_connection_epoch
       AND occupancy.owner_node_id = requested_node
       AND occupancy.state = 'active'
       AND occupancy.lease_until > pg_catalog.clock_timestamp();
    RETURN FOUND;
END;
$northstar_cluster_muc_occupancy_associate_sm$;

CREATE FUNCTION northstar_cluster_muc_occupancy_transition(
    requested_room UUID,
    requested_room_epoch UUID,
    requested_incarnation UUID,
    requested_occupancy_epoch BIGINT,
    requested_full_jid TEXT,
    requested_nick TEXT,
    requested_connection UUID,
    requested_connection_epoch BIGINT,
    requested_node TEXT,
    requested_transition TEXT,
    requested_new_connection UUID,
    requested_new_connection_epoch BIGINT,
    requested_sm_session UUID,
    requested_lease_seconds INTEGER
) RETURNS SETOF cluster_muc_occupancies
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_transition$
DECLARE
    new_state TEXT;
    expected_state TEXT;
    is_resume BOOLEAN;
BEGIN
    IF requested_room IS NULL OR requested_room_epoch IS NULL
       OR requested_incarnation IS NULL OR requested_occupancy_epoch IS NULL
       OR requested_full_jid IS NULL OR requested_nick IS NULL
       OR requested_connection IS NULL OR requested_connection_epoch IS NULL
       OR COALESCE(requested_node !~ '^[A-Za-z0-9._-]{1,128}$', TRUE) OR COALESCE(requested_lease_seconds NOT BETWEEN 15 AND 600, TRUE) THEN
        RETURN;
    END IF;
    -- Suspend and leave keep the connection; resume and rebind move it to a
    -- newer epoch. Suspend and resume name the exact SM session, rebind and
    -- leave clear it.
    IF requested_transition = 'suspend' THEN
        IF requested_sm_session IS NULL OR requested_new_connection IS NOT NULL
           OR requested_new_connection_epoch IS NOT NULL THEN
            RETURN;
        END IF;
        new_state := 'suspended';
        expected_state := 'active';
    ELSIF requested_transition = 'resume' THEN
        IF requested_sm_session IS NULL OR requested_new_connection IS NULL
           OR requested_new_connection = '00000000-0000-0000-0000-000000000000'::uuid
           OR COALESCE(requested_new_connection_epoch <= requested_connection_epoch, TRUE) THEN
            RETURN;
        END IF;
        new_state := 'active';
        expected_state := 'suspended';
    ELSIF requested_transition = 'rebind' THEN
        IF requested_sm_session IS NOT NULL OR requested_new_connection IS NULL
           OR requested_new_connection = '00000000-0000-0000-0000-000000000000'::uuid
           OR requested_new_connection = requested_connection
           OR COALESCE(requested_new_connection_epoch <= requested_connection_epoch, TRUE) THEN
            RETURN;
        END IF;
        new_state := 'active';
        expected_state := 'active';
    ELSIF requested_transition = 'leave' THEN
        IF requested_sm_session IS NOT NULL OR requested_new_connection IS NOT NULL
           OR requested_new_connection_epoch IS NOT NULL THEN
            RETURN;
        END IF;
        new_state := 'left';
        expected_state := 'active';
    ELSE
        RETURN;
    END IF;
    is_resume := requested_transition = 'resume';
    RETURN QUERY
    UPDATE cluster_muc_occupancies occupancy SET
        state = new_state,
        owner_node_id = CASE WHEN is_resume THEN requested_node ELSE occupancy.owner_node_id END,
        connection_uuid = COALESCE(requested_new_connection, occupancy.connection_uuid),
        connection_epoch = COALESCE(requested_new_connection_epoch, occupancy.connection_epoch),
        sm_session_id = requested_sm_session,
        lease_until = CASE WHEN new_state = 'left' THEN pg_catalog.clock_timestamp()
                           ELSE pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => requested_lease_seconds) END,
        ended_at = CASE WHEN new_state = 'left' THEN pg_catalog.clock_timestamp() ELSE NULL END,
        updated_at = pg_catalog.clock_timestamp()
     WHERE occupancy.room_id = requested_room
       AND occupancy.room_epoch = requested_room_epoch
       AND occupancy.occupant_incarnation = requested_incarnation
       AND occupancy.occupancy_epoch = requested_occupancy_epoch
       AND occupancy.full_jid = requested_full_jid
       AND occupancy.nick = requested_nick
       AND occupancy.connection_uuid = requested_connection
       AND occupancy.connection_epoch = requested_connection_epoch
       AND (occupancy.owner_node_id = requested_node OR is_resume)
       AND occupancy.state = expected_state
       AND (new_state = 'left' OR occupancy.lease_until > pg_catalog.clock_timestamp())
       AND (NOT (is_resume OR new_state = 'suspended')
            OR occupancy.sm_session_id = requested_sm_session)
    RETURNING occupancy.*;
END;
$northstar_cluster_muc_occupancy_transition$;

CREATE FUNCTION northstar_cluster_muc_occupancy_rename(
    requested_room UUID,
    requested_room_epoch UUID,
    requested_incarnation UUID,
    requested_occupancy_epoch BIGINT,
    requested_full_jid TEXT,
    requested_nick TEXT,
    requested_connection UUID,
    requested_connection_epoch BIGINT,
    requested_node TEXT,
    requested_new_nick TEXT,
    requested_new_nick_key BYTEA
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_rename$
BEGIN
    IF requested_room IS NULL OR requested_room_epoch IS NULL
       OR requested_incarnation IS NULL OR requested_occupancy_epoch IS NULL
       OR requested_full_jid IS NULL OR requested_nick IS NULL
       OR requested_connection IS NULL OR requested_connection_epoch IS NULL
       OR COALESCE(requested_node !~ '^[A-Za-z0-9._-]{1,128}$', TRUE)
       OR COALESCE(pg_catalog.octet_length(requested_new_nick) NOT BETWEEN 1 AND 128, TRUE)
       OR requested_new_nick_key IS NULL
       OR pg_catalog.octet_length(requested_new_nick_key) <> 32 THEN
        RETURN NULL;
    END IF;
    UPDATE cluster_muc_occupancies occupancy
       SET nick = requested_new_nick,
           nick_key = requested_new_nick_key,
           updated_at = pg_catalog.clock_timestamp()
     WHERE occupancy.room_id = requested_room
       AND occupancy.room_epoch = requested_room_epoch
       AND occupancy.occupant_incarnation = requested_incarnation
       AND occupancy.occupancy_epoch = requested_occupancy_epoch
       AND occupancy.full_jid = requested_full_jid
       AND occupancy.nick = requested_nick
       AND occupancy.connection_uuid = requested_connection
       AND occupancy.connection_epoch = requested_connection_epoch
       AND occupancy.owner_node_id = requested_node
       AND occupancy.state IN ('active', 'suspended');
    RETURN FOUND;
END;
$northstar_cluster_muc_occupancy_rename$;

CREATE FUNCTION northstar_cluster_muc_occupancy_expire(
    requested_room UUID,
    requested_incarnation UUID,
    requested_occupancy_epoch BIGINT,
    requested_connection UUID,
    requested_connection_epoch BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_expire$
BEGIN
    IF requested_room IS NULL OR requested_incarnation IS NULL
       OR requested_occupancy_epoch IS NULL OR requested_connection IS NULL
       OR requested_connection_epoch IS NULL THEN
        RETURN NULL;
    END IF;
    UPDATE cluster_muc_occupancies occupancy
       SET state = 'expired', role = 'none',
           ended_at = pg_catalog.clock_timestamp(),
           lease_until = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE occupancy.room_id = requested_room
       AND occupancy.occupant_incarnation = requested_incarnation
       AND occupancy.occupancy_epoch = requested_occupancy_epoch
       AND occupancy.connection_uuid = requested_connection
       AND occupancy.connection_epoch = requested_connection_epoch
       AND occupancy.state IN ('active', 'suspended')
       AND occupancy.lease_until <= pg_catalog.clock_timestamp();
    RETURN FOUND;
END;
$northstar_cluster_muc_occupancy_expire$;

CREATE FUNCTION northstar_cluster_muc_occupancy_revoke(
    requested_room UUID,
    requested_incarnation UUID,
    requested_occupancy_epoch BIGINT,
    requested_connection UUID,
    requested_connection_epoch BIGINT,
    requested_clear_role BOOLEAN
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_revoke$
BEGIN
    IF requested_room IS NULL OR requested_incarnation IS NULL
       OR requested_occupancy_epoch IS NULL OR requested_connection IS NULL
       OR requested_connection_epoch IS NULL OR requested_clear_role IS NULL THEN
        RETURN NULL;
    END IF;
    UPDATE cluster_muc_occupancies occupancy
       SET state = 'revoked',
           role = CASE WHEN requested_clear_role THEN 'none' ELSE occupancy.role END,
           ended_at = pg_catalog.clock_timestamp(),
           lease_until = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE occupancy.room_id = requested_room
       AND occupancy.occupant_incarnation = requested_incarnation
       AND occupancy.occupancy_epoch = requested_occupancy_epoch
       AND occupancy.connection_uuid = requested_connection
       AND occupancy.connection_epoch = requested_connection_epoch
       AND occupancy.state IN ('active', 'suspended');
    RETURN FOUND;
END;
$northstar_cluster_muc_occupancy_revoke$;

CREATE FUNCTION northstar_cluster_muc_occupancy_set_affiliation(
    requested_room UUID,
    requested_local_user UUID,
    requested_bare_jid TEXT,
    requested_affiliation TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_set_affiliation$
DECLARE
    room_moderated BOOLEAN;
    room_members_only BOOLEAN;
BEGIN
    IF requested_room IS NULL
       OR (requested_local_user IS NULL) = (requested_bare_jid IS NULL)
       OR requested_affiliation IS NULL
       OR requested_affiliation NOT IN ('owner', 'admin', 'member', 'outcast', 'none') THEN
        RETURN NULL;
    END IF;
    -- The room's own flags decide the role and whether the occupancy ends.
    SELECT room.moderated, room.members_only
      INTO room_moderated, room_members_only
      FROM muc_rooms room
     WHERE room.id = requested_room AND room.destroyed_at IS NULL;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    -- The occupancy copies the principal's durable affiliation.
    IF northstar_cluster_muc_occupancy_durable_affiliation(
           requested_room, requested_local_user, requested_bare_jid)
       IS DISTINCT FROM requested_affiliation THEN
        RETURN FALSE;
    END IF;
    UPDATE cluster_muc_occupancies occupancy
       SET affiliation = requested_affiliation,
           role = CASE WHEN requested_affiliation = 'outcast'
                            OR (room_members_only AND requested_affiliation = 'none') THEN 'none'
                       WHEN requested_affiliation IN ('owner', 'admin') THEN 'moderator'
                       WHEN room_moderated AND requested_affiliation = 'none' THEN 'visitor'
                       ELSE 'participant' END,
           state = CASE WHEN requested_affiliation = 'outcast'
                             OR (room_members_only AND requested_affiliation = 'none')
                        THEN 'revoked' ELSE occupancy.state END,
           lease_until = CASE WHEN requested_affiliation = 'outcast'
                                   OR (room_members_only AND requested_affiliation = 'none')
                              THEN pg_catalog.clock_timestamp() ELSE occupancy.lease_until END,
           ended_at = CASE WHEN requested_affiliation = 'outcast'
                                OR (room_members_only AND requested_affiliation = 'none')
                           THEN pg_catalog.clock_timestamp() ELSE occupancy.ended_at END,
           updated_at = pg_catalog.clock_timestamp()
     WHERE occupancy.room_id = requested_room
       AND (CASE WHEN requested_local_user IS NOT NULL
                 THEN occupancy.local_user_id = requested_local_user
                 ELSE occupancy.identity_kind = 'federated'
                      AND occupancy.bare_jid = requested_bare_jid END)
       AND occupancy.state IN ('active', 'suspended')
       AND occupancy.lease_until > pg_catalog.clock_timestamp();
    RETURN TRUE;
END;
$northstar_cluster_muc_occupancy_set_affiliation$;

CREATE FUNCTION northstar_cluster_muc_occupancy_set_target_affiliation(
    requested_room UUID,
    requested_room_epoch UUID,
    requested_incarnation UUID,
    requested_occupancy_epoch BIGINT,
    requested_full_jid TEXT,
    requested_nick TEXT,
    requested_connection UUID,
    requested_connection_epoch BIGINT,
    requested_affiliation TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_set_target_affiliation$
DECLARE
    target_user UUID;
    target_bare TEXT;
    room_moderated BOOLEAN;
    room_members_only BOOLEAN;
BEGIN
    IF requested_room IS NULL OR requested_room_epoch IS NULL
       OR requested_incarnation IS NULL OR requested_occupancy_epoch IS NULL
       OR requested_full_jid IS NULL OR requested_nick IS NULL
       OR requested_connection IS NULL OR requested_connection_epoch IS NULL
       OR requested_affiliation IS NULL
       OR requested_affiliation NOT IN ('owner', 'admin', 'member', 'outcast', 'none') THEN
        RETURN NULL;
    END IF;
    -- The room's own flags decide the role and whether the occupancy ends.
    SELECT room.moderated, room.members_only
      INTO room_moderated, room_members_only
      FROM muc_rooms room
     WHERE room.id = requested_room AND room.destroyed_at IS NULL;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    SELECT occupancy.local_user_id, occupancy.bare_jid
      INTO target_user, target_bare
      FROM cluster_muc_occupancies occupancy
     WHERE occupancy.room_id = requested_room
       AND occupancy.room_epoch = requested_room_epoch
       AND occupancy.occupant_incarnation = requested_incarnation
       AND occupancy.occupancy_epoch = requested_occupancy_epoch
       AND occupancy.full_jid = requested_full_jid
       AND occupancy.nick = requested_nick
       AND occupancy.connection_uuid = requested_connection
       AND occupancy.connection_epoch = requested_connection_epoch
       AND occupancy.state IN ('active', 'suspended')
       FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    -- The occupancy copies the principal's durable affiliation.
    IF northstar_cluster_muc_occupancy_durable_affiliation(
           requested_room, target_user,
           CASE WHEN target_user IS NULL THEN target_bare END)
       IS DISTINCT FROM requested_affiliation THEN
        RETURN FALSE;
    END IF;
    UPDATE cluster_muc_occupancies occupancy
       SET affiliation = requested_affiliation,
           role = CASE WHEN requested_affiliation = 'outcast'
                            OR (room_members_only AND requested_affiliation = 'none') THEN 'none'
                       WHEN requested_affiliation IN ('owner', 'admin') THEN 'moderator'
                       WHEN room_moderated AND requested_affiliation = 'none' THEN 'visitor'
                       ELSE 'participant' END,
           state = CASE WHEN requested_affiliation = 'outcast'
                             OR (room_members_only AND requested_affiliation = 'none')
                        THEN 'revoked' ELSE occupancy.state END,
           lease_until = CASE WHEN requested_affiliation = 'outcast'
                                   OR (room_members_only AND requested_affiliation = 'none')
                              THEN pg_catalog.clock_timestamp() ELSE occupancy.lease_until END,
           ended_at = CASE WHEN requested_affiliation = 'outcast'
                                OR (room_members_only AND requested_affiliation = 'none')
                           THEN pg_catalog.clock_timestamp() ELSE occupancy.ended_at END,
           updated_at = pg_catalog.clock_timestamp()
     WHERE occupancy.room_id = requested_room
       AND occupancy.room_epoch = requested_room_epoch
       AND occupancy.occupant_incarnation = requested_incarnation
       AND occupancy.occupancy_epoch = requested_occupancy_epoch
       AND occupancy.full_jid = requested_full_jid
       AND occupancy.nick = requested_nick
       AND occupancy.connection_uuid = requested_connection
       AND occupancy.connection_epoch = requested_connection_epoch
       AND occupancy.state IN ('active', 'suspended');
    RETURN FOUND;
END;
$northstar_cluster_muc_occupancy_set_target_affiliation$;

CREATE FUNCTION northstar_cluster_muc_occupancy_set_role(
    requested_room UUID,
    requested_room_epoch UUID,
    requested_incarnation UUID,
    requested_occupancy_epoch BIGINT,
    requested_full_jid TEXT,
    requested_nick TEXT,
    requested_connection UUID,
    requested_connection_epoch BIGINT,
    requested_role TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_set_role$
BEGIN
    IF requested_room IS NULL OR requested_room_epoch IS NULL
       OR requested_incarnation IS NULL OR requested_occupancy_epoch IS NULL
       OR requested_full_jid IS NULL OR requested_nick IS NULL
       OR requested_connection IS NULL OR requested_connection_epoch IS NULL
       OR requested_role IS NULL
       OR requested_role NOT IN ('moderator', 'participant', 'visitor', 'none') THEN
        RETURN NULL;
    END IF;
    -- Taking the role away ends the occupancy.
    UPDATE cluster_muc_occupancies occupancy
       SET role = requested_role,
           state = CASE WHEN requested_role = 'none' THEN 'revoked' ELSE occupancy.state END,
           lease_until = CASE WHEN requested_role = 'none' THEN pg_catalog.clock_timestamp()
                              ELSE occupancy.lease_until END,
           ended_at = CASE WHEN requested_role = 'none' THEN pg_catalog.clock_timestamp()
                           ELSE occupancy.ended_at END,
           updated_at = pg_catalog.clock_timestamp()
     WHERE occupancy.room_id = requested_room
       AND occupancy.room_epoch = requested_room_epoch
       AND occupancy.occupant_incarnation = requested_incarnation
       AND occupancy.occupancy_epoch = requested_occupancy_epoch
       AND occupancy.full_jid = requested_full_jid
       AND occupancy.nick = requested_nick
       AND occupancy.connection_uuid = requested_connection
       AND occupancy.connection_epoch = requested_connection_epoch
       AND occupancy.state IN ('active', 'suspended');
    RETURN FOUND;
END;
$northstar_cluster_muc_occupancy_set_role$;

CREATE FUNCTION northstar_cluster_muc_occupancy_apply_configuration(
    requested_room UUID,
    requested_config_version BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_apply_configuration$
DECLARE
    room muc_rooms;
BEGIN
    IF requested_room IS NULL OR requested_config_version IS NULL THEN
        RETURN NULL;
    END IF;
    -- The room's own flags and configuration version are projected, so an
    -- occupancy can never carry a configuration the room does not hold.
    SELECT * INTO room FROM muc_rooms
     WHERE id = requested_room AND destroyed_at IS NULL
       FOR SHARE;
    IF NOT FOUND OR room.config_version <> requested_config_version THEN
        RETURN FALSE;
    END IF;
    UPDATE cluster_muc_occupancies occupancy SET
        config_version = room.config_version,
        affiliation = COALESCE(durable.affiliation, 'none'),
        role = CASE WHEN COALESCE(durable.affiliation, 'none') IN ('owner', 'admin') THEN 'moderator'
                    WHEN room.moderated AND COALESCE(durable.affiliation, 'none') = 'none' THEN 'visitor'
                    ELSE 'participant' END,
        state = CASE WHEN room.members_only AND durable.affiliation IS NULL
                     THEN 'revoked' ELSE occupancy.state END,
        lease_until = CASE WHEN room.members_only AND durable.affiliation IS NULL
                           THEN pg_catalog.clock_timestamp() ELSE occupancy.lease_until END,
        ended_at = CASE WHEN room.members_only AND durable.affiliation IS NULL
                        THEN pg_catalog.clock_timestamp() ELSE occupancy.ended_at END,
        updated_at = pg_catalog.clock_timestamp()
      FROM (SELECT live.occupant_incarnation, stored.affiliation
              FROM cluster_muc_occupancies live
              LEFT JOIN muc_affiliations stored
                ON stored.room_id = live.room_id AND stored.user_id = live.local_user_id
             WHERE live.room_id = requested_room AND live.identity_kind = 'local'
               AND live.state IN ('active', 'suspended')) durable
     WHERE occupancy.room_id = requested_room
       AND occupancy.occupant_incarnation = durable.occupant_incarnation;
    UPDATE cluster_muc_occupancies occupancy SET
        config_version = room.config_version,
        affiliation = COALESCE(durable.affiliation, 'none'),
        role = CASE WHEN COALESCE(durable.affiliation, 'none') IN ('owner', 'admin') THEN 'moderator'
                    WHEN room.moderated AND COALESCE(durable.affiliation, 'none') = 'none' THEN 'visitor'
                    ELSE 'participant' END,
        state = CASE WHEN room.members_only AND durable.affiliation IS NULL
                     THEN 'revoked' ELSE occupancy.state END,
        lease_until = CASE WHEN room.members_only AND durable.affiliation IS NULL
                           THEN pg_catalog.clock_timestamp() ELSE occupancy.lease_until END,
        ended_at = CASE WHEN room.members_only AND durable.affiliation IS NULL
                        THEN pg_catalog.clock_timestamp() ELSE occupancy.ended_at END,
        updated_at = pg_catalog.clock_timestamp()
      FROM (SELECT live.occupant_incarnation, stored.affiliation
              FROM cluster_muc_occupancies live
              LEFT JOIN muc_external_affiliations stored
                ON stored.room_id = live.room_id AND stored.jid = live.bare_jid
             WHERE live.room_id = requested_room AND live.identity_kind = 'federated'
               AND live.state IN ('active', 'suspended')) durable
     WHERE occupancy.room_id = requested_room
       AND occupancy.occupant_incarnation = durable.occupant_incarnation;
    RETURN TRUE;
END;
$northstar_cluster_muc_occupancy_apply_configuration$;

CREATE FUNCTION northstar_cluster_muc_occupancy_refresh_activity(
    requested_localpart TEXT,
    requested_incarnation UUID,
    requested_connection UUID,
    requested_full_jid TEXT,
    requested_nick TEXT,
    requested_node TEXT,
    requested_authenticated_domain TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_refresh_activity$
BEGIN
    -- The authenticated domain is NULL for a local occupant.
    IF requested_localpart IS NULL OR requested_incarnation IS NULL
       OR requested_connection IS NULL OR requested_full_jid IS NULL
       OR requested_nick IS NULL OR COALESCE(requested_node !~ '^[A-Za-z0-9._-]{1,128}$', TRUE) THEN
        RETURN NULL;
    END IF;
    UPDATE cluster_muc_occupancies AS occupancy
       SET lease_until = pg_catalog.clock_timestamp() + interval '90 seconds',
           updated_at = pg_catalog.clock_timestamp()
      FROM muc_rooms AS room
     WHERE room.localpart = requested_localpart AND room.destroyed_at IS NULL
       AND room.id = occupancy.room_id AND room.room_epoch = occupancy.room_epoch
       AND occupancy.occupant_incarnation = requested_incarnation
       AND occupancy.connection_uuid = requested_connection
       AND occupancy.full_jid = requested_full_jid AND occupancy.nick = requested_nick
       AND occupancy.owner_node_id = requested_node
       AND occupancy.authenticated_domain IS NOT DISTINCT FROM requested_authenticated_domain
       AND occupancy.state = 'active' AND occupancy.lease_until > pg_catalog.clock_timestamp()
       AND (requested_authenticated_domain IS NULL OR room.configuration_state = 'active'
            OR (room.configuration_owner_jid = requested_full_jid
                AND room.configuration_expires_at > pg_catalog.clock_timestamp()));
    RETURN FOUND;
END;
$northstar_cluster_muc_occupancy_refresh_activity$;

CREATE FUNCTION northstar_cluster_muc_occupancy_revoke_room(
    requested_room UUID,
    requested_operation UUID
) RETURNS TABLE(
    nick TEXT,
    full_jid TEXT,
    connection_uuid UUID,
    occupant_incarnation UUID
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_cluster_muc_occupancy_revoke_room$
BEGIN
    IF requested_room IS NULL OR requested_operation IS NULL THEN
        RETURN;
    END IF;
    -- Revoking every occupant needs the room's journalled destroy or
    -- locked-expiry operation for its current incarnation.
    IF NOT EXISTS (
        SELECT 1 FROM cluster_muc_operations operation
          JOIN muc_rooms room ON room.id = operation.room_id
                             AND room.room_epoch = operation.room_epoch
                             AND room.destroyed_at IS NULL
         WHERE operation.operation_id = requested_operation
           AND operation.room_id = requested_room
           AND operation.operation_kind IN ('destroy', 'locked_expiry')) THEN
        RETURN;
    END IF;
    RETURN QUERY
    UPDATE cluster_muc_occupancies occupancy
       SET state = 'revoked',
           ended_at = pg_catalog.clock_timestamp(),
           lease_until = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE occupancy.room_id = requested_room
       AND occupancy.state IN ('active', 'suspended')
    RETURNING occupancy.nick::text, occupancy.full_jid::text,
              occupancy.connection_uuid, occupancy.occupant_incarnation;
END;
$northstar_cluster_muc_occupancy_revoke_room$;

DO $pin_cluster_muc_occupancy_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'cluster MUC occupancy capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_cluster_muc_occupancy_durable_affiliation(uuid,uuid,text)',
        'northstar_cluster_muc_occupancy_lock_exact(uuid,uuid,uuid,int8,text,text,uuid,int8,text,bool,bool)',
        'northstar_cluster_muc_occupancy_lock_principal(uuid,uuid,text,bool)',
        'northstar_cluster_muc_occupancy_lock_room(uuid,uuid,bool,int8)',
        'northstar_cluster_muc_occupancy_lock_expired(uuid)',
        'northstar_cluster_muc_occupancy_lock_rooms(uuid[],uuid)',
        'northstar_cluster_muc_occupancy_join(uuid,uuid,uuid,int8,int8,text,uuid,text,text,text,bytea,text,text,uuid,int8,uuid,text,text,text,int4)',
        'northstar_cluster_muc_occupancy_renew(uuid,uuid,uuid,int8,text,text,uuid,int8,text,int4)',
        'northstar_cluster_muc_occupancy_renew_batch(jsonb,text,int4)',
        'northstar_cluster_muc_occupancy_refresh_presence(uuid,uuid,uuid,int8,text,text,uuid,int8,text,text,int4)',
        'northstar_cluster_muc_occupancy_associate_sm(uuid,uuid,uuid,int8,text,text,uuid,int8,text,uuid)',
        'northstar_cluster_muc_occupancy_transition(uuid,uuid,uuid,int8,text,text,uuid,int8,text,text,uuid,int8,uuid,int4)',
        'northstar_cluster_muc_occupancy_rename(uuid,uuid,uuid,int8,text,text,uuid,int8,text,text,bytea)',
        'northstar_cluster_muc_occupancy_expire(uuid,uuid,int8,uuid,int8)',
        'northstar_cluster_muc_occupancy_revoke(uuid,uuid,int8,uuid,int8,bool)',
        'northstar_cluster_muc_occupancy_set_affiliation(uuid,uuid,text,text)',
        'northstar_cluster_muc_occupancy_set_target_affiliation(uuid,uuid,uuid,int8,text,text,uuid,int8,text)',
        'northstar_cluster_muc_occupancy_set_role(uuid,uuid,uuid,int8,text,text,uuid,int8,text)',
        'northstar_cluster_muc_occupancy_apply_configuration(uuid,int8)',
        'northstar_cluster_muc_occupancy_refresh_activity(text,uuid,uuid,text,text,text,text)',
        'northstar_cluster_muc_occupancy_revoke_room(uuid,uuid)'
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
$pin_cluster_muc_occupancy_capabilities$;
