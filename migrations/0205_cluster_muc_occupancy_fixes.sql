-- Fixes forward two cluster MUC occupancy capabilities of migration 0204.
--
-- northstar_cluster_muc_occupancy_join counted the room's live occupancies
-- under a FOR SHARE lock on muc_rooms, so two transactions that called it
-- without first taking northstar_muc_room_lock_authority could both count
-- below max_occupants and both insert. The room row is now locked FOR UPDATE.
-- The runtime's join path already holds that lock in the same transaction.
--
-- northstar_cluster_muc_occupancy_apply_configuration kept an occupancy whose
-- durable affiliation is outcast active as a participant. It now revokes that
-- occupancy, like an unaffiliated occupant of a members-only room, with role
-- none and the lease and end time set to now, as set_affiliation does.
--
-- Both callable identities, results and grants are unchanged; the hardening
-- loop re-pins them because CREATE OR REPLACE resets their settings.

CREATE OR REPLACE FUNCTION northstar_cluster_muc_occupancy_join(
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
    -- The capacity count below is only sound while no other join for the room
    -- can run, so the room row is locked exclusively. The runtime already
    -- holds this lock through northstar_muc_room_lock_authority, so the
    -- admitted path gains no new wait.
    SELECT * INTO room FROM muc_rooms
     WHERE id = requested_room AND destroyed_at IS NULL
       FOR UPDATE;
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

CREATE OR REPLACE FUNCTION northstar_cluster_muc_occupancy_apply_configuration(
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
    -- An outcast, or an unaffiliated occupant of a members-only room, leaves
    -- the room exactly as northstar_cluster_muc_occupancy_set_affiliation
    -- removes it.
    SELECT * INTO room FROM muc_rooms
     WHERE id = requested_room AND destroyed_at IS NULL
       FOR SHARE;
    IF NOT FOUND OR room.config_version <> requested_config_version THEN
        RETURN FALSE;
    END IF;
    UPDATE cluster_muc_occupancies occupancy SET
        config_version = room.config_version,
        affiliation = COALESCE(durable.affiliation, 'none'),
        role = CASE WHEN (COALESCE(durable.affiliation, 'none') = 'outcast'
                     OR (room.members_only AND COALESCE(durable.affiliation, 'none') = 'none')) THEN 'none'
                    WHEN COALESCE(durable.affiliation, 'none') IN ('owner', 'admin') THEN 'moderator'
                    WHEN room.moderated AND COALESCE(durable.affiliation, 'none') = 'none' THEN 'visitor'
                    ELSE 'participant' END,
        state = CASE WHEN (COALESCE(durable.affiliation, 'none') = 'outcast'
                     OR (room.members_only AND COALESCE(durable.affiliation, 'none') = 'none'))
                     THEN 'revoked' ELSE occupancy.state END,
        lease_until = CASE WHEN (COALESCE(durable.affiliation, 'none') = 'outcast'
                     OR (room.members_only AND COALESCE(durable.affiliation, 'none') = 'none'))
                           THEN pg_catalog.clock_timestamp() ELSE occupancy.lease_until END,
        ended_at = CASE WHEN (COALESCE(durable.affiliation, 'none') = 'outcast'
                     OR (room.members_only AND COALESCE(durable.affiliation, 'none') = 'none'))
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
        role = CASE WHEN (COALESCE(durable.affiliation, 'none') = 'outcast'
                     OR (room.members_only AND COALESCE(durable.affiliation, 'none') = 'none')) THEN 'none'
                    WHEN COALESCE(durable.affiliation, 'none') IN ('owner', 'admin') THEN 'moderator'
                    WHEN room.moderated AND COALESCE(durable.affiliation, 'none') = 'none' THEN 'visitor'
                    ELSE 'participant' END,
        state = CASE WHEN (COALESCE(durable.affiliation, 'none') = 'outcast'
                     OR (room.members_only AND COALESCE(durable.affiliation, 'none') = 'none'))
                     THEN 'revoked' ELSE occupancy.state END,
        lease_until = CASE WHEN (COALESCE(durable.affiliation, 'none') = 'outcast'
                     OR (room.members_only AND COALESCE(durable.affiliation, 'none') = 'none'))
                           THEN pg_catalog.clock_timestamp() ELSE occupancy.lease_until END,
        ended_at = CASE WHEN (COALESCE(durable.affiliation, 'none') = 'outcast'
                     OR (room.members_only AND COALESCE(durable.affiliation, 'none') = 'none'))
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

DO $pin_cluster_muc_occupancy_fixes$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'cluster MUC occupancy capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_cluster_muc_occupancy_join(uuid,uuid,uuid,int8,int8,text,uuid,text,text,text,bytea,text,text,uuid,int8,uuid,text,text,text,int4)',
        'northstar_cluster_muc_occupancy_apply_configuration(uuid,int8)'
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
$pin_cluster_muc_occupancy_fixes$;
