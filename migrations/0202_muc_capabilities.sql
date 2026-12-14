-- Move the shared MUC tables behind capabilities (database role split, MUC
-- slice one).
--
-- Runtime wrote muc_rooms, muc_affiliations, muc_external_affiliations,
-- muc_messages, muc_origin_admissions, muc_retention_policies,
-- muc_archive_display_changes and api_muc_destroy_intents with arbitrary
-- SQL. A caller with arbitrary runtime SQL could rewrite any room's
-- configuration, owner or archive, delete held-adjacent history with a future
-- cutoff, admit itself to any room, or attach an arbitrary display overlay.
--
-- Every write and every row or table lock on those tables now goes through
-- one of the SECURITY DEFINER capabilities below, owned by the migration
-- role, with search_path pinned and EXECUTE granted only to runtime by the
-- capability manifest. Runtime keeps SELECT on the eight tables and loses
-- INSERT, UPDATE and DELETE.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an
-- empty set for a table result); an authority or precondition failure
-- returns FALSE (or a named outcome). The retention sweeps keep the existing
-- 22023 error for invalid batches, as the personal archive sweeps do.
--
-- Invariants the capabilities add over the statements they replace:
--   * a reserved room's configuration lease is always the server's
--     300-second window, and a federated owner's lease belongs to that owner;
--   * an origin-id digest is computed by the database, and a discussion
--     message with an origin id is stored only for the admission it matches;
--   * a subject message is stored only for the room's current subject;
--   * a nickname registration never turns an outcast into a member;
--   * the archive retention cutoff is clamped to at least one day before the
--     database clock, and origin admissions keep at least one day;
--   * a retraction locks, re-reads, and either rewrites the unheld original
--     or writes an overlay for a held one, and archives the action, in one
--     call;
--   * the room archive SHARE barrier acts only for an enabled administrator;
--   * a room retention policy is changed only by an administrator, the
--     room's creator or an owner affiliation, and a non-administrator may
--     only shorten it;
--   * a destroy intent is recorded only for a pending admin.muc_destroy
--     operation on that room by an enabled administrator.

-- ---------------------------------------------------------------------------
-- Rooms
-- ---------------------------------------------------------------------------

CREATE FUNCTION northstar_muc_room_reserve(
    requested_room UUID,
    requested_localpart TEXT,
    requested_owner UUID,
    requested_owner_jid TEXT,
    requested_secret BYTEA,
    requested_configuration_owner TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_reserve$
DECLARE
    inserted_rows BIGINT;
BEGIN
    IF requested_room IS NULL OR requested_localpart IS NULL
       OR COALESCE(pg_catalog.char_length(requested_localpart) NOT BETWEEN 1 AND 255, TRUE)
       OR (requested_owner IS NULL) = (requested_owner_jid IS NULL)
       OR (requested_owner_jid IS NOT NULL
           AND COALESCE(pg_catalog.octet_length(requested_owner_jid) NOT BETWEEN 3 AND 3071, TRUE))
       OR requested_secret IS NULL OR pg_catalog.octet_length(requested_secret) <> 32
       OR requested_configuration_owner IS NULL
       OR COALESCE(pg_catalog.octet_length(requested_configuration_owner) NOT BETWEEN 3 AND 3071, TRUE) THEN
        RETURN NULL;
    END IF;
    -- A federated creator's configuration lease belongs to that creator.
    IF requested_owner_jid IS NOT NULL
       AND pg_catalog.split_part(requested_configuration_owner, '/', 1) <> requested_owner_jid THEN
        RETURN FALSE;
    END IF;
    INSERT INTO muc_rooms (
        id, localpart, owner_id, occupant_id_secret,
        configuration_state, configuration_owner_jid, configuration_expires_at
    ) VALUES (
        requested_room, requested_localpart, requested_owner, requested_secret,
        'locked', requested_configuration_owner, NOW() + INTERVAL '300 seconds'
    )
    ON CONFLICT (localpart) WHERE destroyed_at IS NULL DO NOTHING;
    GET DIAGNOSTICS inserted_rows = ROW_COUNT;
    IF inserted_rows <> 1 THEN
        RETURN FALSE;
    END IF;
    IF requested_owner IS NOT NULL THEN
        INSERT INTO muc_affiliations (room_id, user_id, affiliation)
        VALUES (requested_room, requested_owner, 'owner');
    ELSE
        INSERT INTO muc_external_affiliations (room_id, jid, affiliation)
        VALUES (requested_room, requested_owner_jid, 'owner');
    END IF;
    RETURN TRUE;
END;
$northstar_muc_room_reserve$;

-- Give a legacy room its occupant-id secret once.
CREATE FUNCTION northstar_muc_room_set_occupant_secret(
    requested_room UUID,
    requested_secret BYTEA
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_set_occupant_secret$
DECLARE
    changed BIGINT;
BEGIN
    IF requested_room IS NULL OR requested_secret IS NULL
       OR pg_catalog.octet_length(requested_secret) <> 32 THEN
        RETURN NULL;
    END IF;
    UPDATE muc_rooms SET occupant_id_secret=requested_secret
     WHERE id=requested_room AND occupant_id_secret IS NULL;
    GET DIAGNOSTICS changed = ROW_COUNT;
    RETURN changed = 1;
END;
$northstar_muc_room_set_occupant_secret$;

-- Apply a room configuration form: an active room, or a locked room inside
-- its lease for the configuration owner.
CREATE FUNCTION northstar_muc_room_configure(
    requested_room UUID,
    requested_title TEXT,
    requested_persistent BOOLEAN,
    requested_members_only BOOLEAN,
    requested_public BOOLEAN,
    requested_moderated BOOLEAN,
    requested_non_anonymous BOOLEAN,
    requested_max_occupants INTEGER,
    requested_password_hash TEXT,
    requested_description TEXT,
    requested_allow_subject_change BOOLEAN,
    requested_allow_invites BOOLEAN,
    requested_allow_private_messages BOOLEAN,
    requested_logging_enabled BOOLEAN,
    requested_allow_registration BOOLEAN,
    requested_configuration_owner TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_configure$
DECLARE
    changed BIGINT;
BEGIN
    IF requested_room IS NULL OR requested_persistent IS NULL
       OR requested_members_only IS NULL OR requested_public IS NULL
       OR requested_moderated IS NULL OR requested_non_anonymous IS NULL
       OR requested_max_occupants IS NULL
       OR requested_max_occupants NOT BETWEEN 2 AND 1000
       OR requested_allow_subject_change IS NULL OR requested_allow_invites IS NULL
       OR requested_allow_private_messages IS NULL OR requested_logging_enabled IS NULL
       OR requested_allow_registration IS NULL
       OR requested_configuration_owner IS NULL THEN
        RETURN NULL;
    END IF;
    WITH locked_room AS MATERIALIZED (
        SELECT room.id, room.configuration_state, room.configuration_expires_at
          FROM muc_rooms room
         WHERE room.id = requested_room AND room.destroyed_at IS NULL
           AND (room.configuration_state = 'active'
                OR (room.configuration_state = 'locked'
                    AND room.configuration_owner_jid = requested_configuration_owner
                    AND room.configuration_expires_at > pg_catalog.clock_timestamp()))
           FOR UPDATE
    )
    UPDATE muc_rooms SET
        title = requested_title, persistent = requested_persistent,
        members_only = requested_members_only, public = requested_public,
        moderated = requested_moderated, non_anonymous = requested_non_anonymous,
        max_occupants = requested_max_occupants,
        password_hash = requested_password_hash, description = requested_description,
        allow_subject_change = requested_allow_subject_change,
        allow_invites = requested_allow_invites,
        allow_private_messages = requested_allow_private_messages,
        logging_enabled = requested_logging_enabled,
        allow_registration = requested_allow_registration,
        configuration_state = 'active', configuration_owner_jid = NULL,
        configuration_expires_at = NULL
     WHERE id = (
        SELECT locked_room.id FROM locked_room
         WHERE locked_room.configuration_state = 'active'
            OR locked_room.configuration_expires_at > pg_catalog.clock_timestamp()
     );
    GET DIAGNOSTICS changed = ROW_COUNT;
    RETURN changed = 1;
END;
$northstar_muc_room_configure$;

-- The clustered variant fences the room incarnation and configuration
-- version and returns the new version.
CREATE FUNCTION northstar_muc_room_configure_incarnation(
    requested_room UUID,
    requested_title TEXT,
    requested_persistent BOOLEAN,
    requested_members_only BOOLEAN,
    requested_public BOOLEAN,
    requested_moderated BOOLEAN,
    requested_non_anonymous BOOLEAN,
    requested_max_occupants INTEGER,
    requested_password_hash TEXT,
    requested_description TEXT,
    requested_allow_subject_change BOOLEAN,
    requested_allow_invites BOOLEAN,
    requested_allow_private_messages BOOLEAN,
    requested_logging_enabled BOOLEAN,
    requested_allow_registration BOOLEAN,
    requested_room_epoch UUID,
    requested_config_version BIGINT
) RETURNS TABLE(config_version BIGINT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_configure_incarnation$
BEGIN
    IF requested_room IS NULL OR requested_persistent IS NULL
       OR requested_members_only IS NULL OR requested_public IS NULL
       OR requested_moderated IS NULL OR requested_non_anonymous IS NULL
       OR requested_max_occupants IS NULL
       OR requested_max_occupants NOT BETWEEN 2 AND 1000
       OR requested_allow_subject_change IS NULL OR requested_allow_invites IS NULL
       OR requested_allow_private_messages IS NULL OR requested_logging_enabled IS NULL
       OR requested_allow_registration IS NULL
       OR requested_room_epoch IS NULL OR requested_config_version IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    UPDATE muc_rooms room SET
        title = requested_title, persistent = requested_persistent,
        members_only = requested_members_only, public = requested_public,
        moderated = requested_moderated, non_anonymous = requested_non_anonymous,
        max_occupants = requested_max_occupants,
        password_hash = requested_password_hash, description = requested_description,
        allow_subject_change = requested_allow_subject_change,
        allow_invites = requested_allow_invites,
        allow_private_messages = requested_allow_private_messages,
        logging_enabled = requested_logging_enabled,
        allow_registration = requested_allow_registration,
        configuration_state = 'active', configuration_owner_jid = NULL,
        configuration_expires_at = NULL
     WHERE room.id = requested_room AND room.room_epoch = requested_room_epoch
       AND room.config_version = requested_config_version AND room.destroyed_at IS NULL
    RETURNING room.config_version;
END;
$northstar_muc_room_configure_incarnation$;

-- Room row locks used by the lifecycle, protocol and control-plane paths.
CREATE FUNCTION northstar_muc_room_lock_configuration_owner(
    requested_room UUID,
    requested_configuration_owner TEXT
) RETURNS TABLE(id UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_lock_configuration_owner$
BEGIN
    IF requested_room IS NULL OR requested_configuration_owner IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT room.id FROM muc_rooms room
     WHERE room.id = requested_room AND room.destroyed_at IS NULL
       AND room.configuration_state = 'locked'
       AND room.configuration_owner_jid = requested_configuration_owner
       FOR UPDATE;
END;
$northstar_muc_room_lock_configuration_owner$;

CREATE FUNCTION northstar_muc_room_lock_expired_configuration(
    requested_room UUID
) RETURNS TABLE(id UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_lock_expired_configuration$
BEGIN
    IF requested_room IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT room.id FROM muc_rooms room
     WHERE room.id = requested_room AND room.destroyed_at IS NULL
       AND room.configuration_state = 'locked'
       AND room.configuration_expires_at <= pg_catalog.clock_timestamp()
       FOR UPDATE;
END;
$northstar_muc_room_lock_expired_configuration$;

CREATE FUNCTION northstar_muc_room_lock_expired_configurations(
    batch_limit BIGINT
) RETURNS TABLE(id UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_lock_expired_configurations$
BEGIN
    IF batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 100 THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT room.id FROM muc_rooms room
     WHERE room.destroyed_at IS NULL AND room.configuration_state = 'locked'
       AND room.configuration_expires_at <= pg_catalog.clock_timestamp()
     ORDER BY room.configuration_expires_at, room.id
       FOR UPDATE SKIP LOCKED
     LIMIT batch_limit;
END;
$northstar_muc_room_lock_expired_configurations$;

CREATE FUNCTION northstar_muc_room_lock_live(
    requested_room UUID
) RETURNS TABLE(id UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_lock_live$
BEGIN
    IF requested_room IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT room.id FROM muc_rooms room
     WHERE room.id = requested_room AND room.destroyed_at IS NULL
       FOR UPDATE;
END;
$northstar_muc_room_lock_live$;

CREATE FUNCTION northstar_muc_room_lock_temporary(
    requested_room UUID,
    requested_room_epoch UUID,
    requested_config_version BIGINT
) RETURNS TABLE(id UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_lock_temporary$
BEGIN
    IF requested_room IS NULL OR requested_room_epoch IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT room.id FROM muc_rooms room
     WHERE room.id = requested_room AND room.room_epoch = requested_room_epoch
       AND (requested_config_version IS NULL
            OR room.config_version = requested_config_version)
       AND NOT room.persistent AND room.destroyed_at IS NULL
       FOR UPDATE;
END;
$northstar_muc_room_lock_temporary$;

CREATE FUNCTION northstar_muc_room_lock_live_localpart(
    requested_localpart TEXT
) RETURNS TABLE(id UUID, localpart TEXT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_lock_live_localpart$
BEGIN
    IF requested_localpart IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT room.id, room.localpart::TEXT FROM muc_rooms room
     WHERE room.localpart = requested_localpart AND room.destroyed_at IS NULL
       FOR UPDATE;
END;
$northstar_muc_room_lock_live_localpart$;

-- Lock a room and return its authority. The volatile deadline is evaluated
-- after any wait for the row.
CREATE FUNCTION northstar_muc_room_lock_authority(
    requested_room UUID
) RETURNS TABLE(
    room_epoch UUID,
    config_version BIGINT,
    configuration_state TEXT,
    configuration_owner_jid TEXT,
    configuration_expires_at TIMESTAMPTZ,
    destroyed_at TIMESTAMPTZ,
    members_only BOOLEAN,
    moderated BOOLEAN,
    non_anonymous BOOLEAN,
    allow_registration BOOLEAN,
    allow_invites BOOLEAN,
    allow_subject_change BOOLEAN,
    logging_enabled BOOLEAN,
    max_occupants INTEGER,
    destroyed BOOLEAN,
    configuration_expired BOOLEAN
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_lock_authority$
BEGIN
    IF requested_room IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    WITH locked_room AS MATERIALIZED (
        SELECT room.room_epoch, room.config_version, room.configuration_state,
               room.configuration_owner_jid, room.configuration_expires_at,
               room.destroyed_at, room.members_only, room.moderated,
               room.non_anonymous, room.allow_registration, room.allow_invites,
               room.allow_subject_change, room.logging_enabled, room.max_occupants
          FROM muc_rooms room WHERE room.id = requested_room FOR UPDATE
    )
    SELECT locked_room.room_epoch, locked_room.config_version,
           locked_room.configuration_state::TEXT,
           locked_room.configuration_owner_jid::TEXT,
           locked_room.configuration_expires_at, locked_room.destroyed_at,
           locked_room.members_only, locked_room.moderated,
           locked_room.non_anonymous, locked_room.allow_registration,
           locked_room.allow_invites, locked_room.allow_subject_change,
           locked_room.logging_enabled, locked_room.max_occupants,
           locked_room.destroyed_at IS NOT NULL,
           COALESCE(locked_room.configuration_expires_at <= pg_catalog.clock_timestamp(), FALSE)
      FROM locked_room;
END;
$northstar_muc_room_lock_authority$;

-- Share-lock a live room whose archive the viewer may see: an active room,
-- or a locked room inside the viewer's own configuration lease.
CREATE FUNCTION northstar_muc_room_share_archive_view(
    requested_localpart TEXT,
    requested_viewer TEXT,
    requested_room UUID
) RETURNS TABLE(
    id UUID,
    room_epoch UUID,
    localpart TEXT,
    members_only BOOLEAN,
    non_anonymous BOOLEAN,
    password_hash TEXT,
    occupant_id_secret BYTEA
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_share_archive_view$
BEGIN
    IF requested_localpart IS NULL OR requested_viewer IS NULL OR requested_room IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT r.id, r.room_epoch, r.localpart::TEXT, r.members_only, r.non_anonymous,
           r.password_hash, r.occupant_id_secret
      FROM muc_rooms r
     WHERE r.localpart = requested_localpart AND r.id = requested_room
       AND r.destroyed_at IS NULL
       AND (r.configuration_state <> 'locked'
            OR (r.configuration_owner_jid = requested_viewer
                AND r.configuration_expires_at > pg_catalog.clock_timestamp()))
       FOR SHARE;
END;
$northstar_muc_room_share_archive_view$;

-- Keep a room from being deleted while a legal-hold scope names it.
CREATE FUNCTION northstar_muc_room_key_share(
    requested_room UUID
) RETURNS TABLE(id UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_key_share$
BEGIN
    IF requested_room IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT room.id FROM muc_rooms room WHERE room.id = requested_room FOR KEY SHARE;
END;
$northstar_muc_room_key_share$;

-- Lock a MIX channel and its live same-address MUC room together.
CREATE FUNCTION northstar_mix_muc_lock_link(
    requested_service_domain TEXT,
    requested_localpart TEXT,
    requested_channel UUID
) RETURNS TABLE(mix_channel_id UUID, muc_room_id UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_muc_lock_link$
BEGIN
    IF requested_service_domain IS NULL
       OR (requested_localpart IS NULL AND requested_channel IS NULL) THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT c.id, r.id
      FROM mix_channels c
      JOIN muc_rooms r ON r.localpart = c.localpart
     WHERE c.service_domain = requested_service_domain
       AND (requested_localpart IS NULL OR c.localpart = requested_localpart)
       AND (requested_channel IS NULL OR c.id = requested_channel)
       AND r.destroyed_at IS NULL
       FOR UPDATE OF c, r;
END;
$northstar_mix_muc_lock_link$;

-- Allocate the next event sequence, and optionally the next occupancy
-- epoch, of a live room.
CREATE FUNCTION northstar_muc_room_advance_sequences(
    requested_room UUID,
    requested_occupancy BOOLEAN
) RETURNS TABLE(occupancy_epoch BIGINT, event_sequence BIGINT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_advance_sequences$
BEGIN
    IF requested_room IS NULL OR requested_occupancy IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    UPDATE muc_rooms room SET
        next_occupancy_epoch = room.next_occupancy_epoch
            + CASE WHEN requested_occupancy THEN 1 ELSE 0 END,
        next_event_sequence = room.next_event_sequence + 1
     WHERE room.id = requested_room AND room.destroyed_at IS NULL
    RETURNING CASE WHEN requested_occupancy THEN room.next_occupancy_epoch - 1 ELSE NULL END,
              room.next_event_sequence - 1;
END;
$northstar_muc_room_advance_sequences$;

-- Set the subject of a live room incarnation; the clustered path also fences
-- the configuration version.
CREATE FUNCTION northstar_muc_room_set_subject(
    requested_room UUID,
    requested_subject TEXT,
    requested_set_by TEXT,
    requested_stanza UUID,
    requested_room_epoch UUID,
    requested_config_version BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_set_subject$
DECLARE
    changed BIGINT;
BEGIN
    IF requested_room IS NULL OR requested_set_by IS NULL
       OR COALESCE(pg_catalog.octet_length(requested_set_by) NOT BETWEEN 1 AND 3071, TRUE)
       OR requested_stanza IS NULL OR requested_room_epoch IS NULL THEN
        RETURN NULL;
    END IF;
    UPDATE muc_rooms room
       SET subject = requested_subject, subject_set_by = requested_set_by,
           subject_stanza_id = requested_stanza,
           subject_changed_at = pg_catalog.clock_timestamp()
     WHERE room.id = requested_room AND room.room_epoch = requested_room_epoch
       AND (requested_config_version IS NULL
            OR room.config_version = requested_config_version)
       AND room.destroyed_at IS NULL;
    GET DIAGNOSTICS changed = ROW_COUNT;
    RETURN changed = 1;
END;
$northstar_muc_room_set_subject$;

-- Tombstone a live room incarnation. Returns its localpart when it changed.
CREATE FUNCTION northstar_muc_room_destroy(
    requested_room UUID,
    requested_operation UUID,
    requested_destroyed_by TEXT,
    requested_reason TEXT,
    requested_alternate_jid TEXT,
    requested_room_epoch UUID
) RETURNS TABLE(localpart TEXT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_room_destroy$
BEGIN
    IF requested_room IS NULL OR requested_operation IS NULL
       OR requested_room_epoch IS NULL
       OR (requested_destroyed_by IS NOT NULL AND pg_catalog.octet_length(requested_destroyed_by) NOT BETWEEN 1 AND 3071)
       OR (requested_alternate_jid IS NOT NULL AND pg_catalog.octet_length(requested_alternate_jid) NOT BETWEEN 1 AND 3071) THEN
        RETURN;
    END IF;
    RETURN QUERY
    UPDATE muc_rooms room
       SET destroyed_at = pg_catalog.clock_timestamp(),
           destroyed_operation_id = requested_operation,
           destroyed_by = requested_destroyed_by,
           destroy_reason = requested_reason,
           destroy_alternate_jid = requested_alternate_jid
     WHERE room.id = requested_room AND room.room_epoch = requested_room_epoch
       AND room.destroyed_at IS NULL
    RETURNING room.localpart::TEXT;
END;
$northstar_muc_room_destroy$;

-- ---------------------------------------------------------------------------
-- Affiliations. A principal is exactly one of a local account or a federated
-- bare JID; the two live in muc_affiliations and muc_external_affiliations.
-- ---------------------------------------------------------------------------

CREATE FUNCTION northstar_muc_affiliation_lock(
    requested_room UUID,
    requested_user UUID,
    requested_jid TEXT,
    requested_exclusive BOOLEAN
) RETURNS TABLE(affiliation TEXT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_affiliation_lock$
BEGIN
    IF requested_room IS NULL OR requested_exclusive IS NULL
       OR (requested_user IS NULL) = (requested_jid IS NULL) THEN
        RETURN;
    END IF;
    IF requested_user IS NOT NULL THEN
        IF requested_exclusive THEN
            RETURN QUERY
            SELECT local.affiliation::TEXT FROM muc_affiliations local
             WHERE local.room_id = requested_room AND local.user_id = requested_user
               FOR UPDATE;
        ELSE
            RETURN QUERY
            SELECT local.affiliation::TEXT FROM muc_affiliations local
             WHERE local.room_id = requested_room AND local.user_id = requested_user
               FOR SHARE;
        END IF;
    ELSIF requested_exclusive THEN
        RETURN QUERY
        SELECT external.affiliation::TEXT FROM muc_external_affiliations external
         WHERE external.room_id = requested_room AND external.jid = requested_jid
           FOR UPDATE;
    ELSE
        RETURN QUERY
        SELECT external.affiliation::TEXT FROM muc_external_affiliations external
         WHERE external.room_id = requested_room AND external.jid = requested_jid
           FOR SHARE;
    END IF;
END;
$northstar_muc_affiliation_lock$;

-- Grant an affiliation. The room administration path also drops an
-- outcast's reserved nickname; the clustered batch keeps it.
CREATE FUNCTION northstar_muc_affiliation_set(
    requested_room UUID,
    requested_user UUID,
    requested_jid TEXT,
    requested_affiliation TEXT,
    requested_clear_outcast_nick BOOLEAN
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_affiliation_set$
DECLARE
    clear_nick BOOLEAN;
BEGIN
    IF requested_room IS NULL
       OR (requested_user IS NULL) = (requested_jid IS NULL)
       OR requested_affiliation IS NULL
       OR requested_affiliation NOT IN ('owner','admin','member','outcast')
       OR requested_clear_outcast_nick IS NULL THEN
        RETURN NULL;
    END IF;
    clear_nick := requested_clear_outcast_nick AND requested_affiliation = 'outcast';
    IF requested_user IS NOT NULL THEN
        INSERT INTO muc_affiliations AS current (room_id, user_id, affiliation, updated_at)
        VALUES (requested_room, requested_user, requested_affiliation, NOW())
        ON CONFLICT (room_id, user_id) DO UPDATE SET
            affiliation = EXCLUDED.affiliation,
            reserved_nick = CASE WHEN clear_nick THEN NULL ELSE current.reserved_nick END,
            reserved_nick_key = CASE WHEN clear_nick THEN NULL ELSE current.reserved_nick_key END,
            updated_at = NOW();
    ELSE
        INSERT INTO muc_external_affiliations AS current (room_id, jid, affiliation, updated_at)
        VALUES (requested_room, requested_jid, requested_affiliation, NOW())
        ON CONFLICT (room_id, jid) DO UPDATE SET
            affiliation = EXCLUDED.affiliation,
            reserved_nick = CASE WHEN clear_nick THEN NULL ELSE current.reserved_nick END,
            reserved_nick_key = CASE WHEN clear_nick THEN NULL ELSE current.reserved_nick_key END,
            updated_at = NOW();
    END IF;
    RETURN TRUE;
END;
$northstar_muc_affiliation_set$;

CREATE FUNCTION northstar_muc_affiliation_remove(
    requested_room UUID,
    requested_user UUID,
    requested_jid TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_affiliation_remove$
DECLARE
    removed BIGINT;
BEGIN
    IF requested_room IS NULL OR (requested_user IS NULL) = (requested_jid IS NULL) THEN
        RETURN NULL;
    END IF;
    IF requested_user IS NOT NULL THEN
        DELETE FROM muc_affiliations local
         WHERE local.room_id = requested_room AND local.user_id = requested_user;
    ELSE
        DELETE FROM muc_external_affiliations external
         WHERE external.room_id = requested_room AND external.jid = requested_jid;
    END IF;
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed = 1;
END;
$northstar_muc_affiliation_remove$;

CREATE FUNCTION northstar_muc_affiliation_clear_nick(
    requested_room UUID,
    requested_user UUID,
    requested_jid TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_affiliation_clear_nick$
DECLARE
    changed BIGINT;
BEGIN
    IF requested_room IS NULL OR (requested_user IS NULL) = (requested_jid IS NULL) THEN
        RETURN NULL;
    END IF;
    IF requested_user IS NOT NULL THEN
        UPDATE muc_affiliations local
           SET reserved_nick = NULL, reserved_nick_key = NULL,
               updated_at = NOW()
         WHERE local.room_id = requested_room AND local.user_id = requested_user;
    ELSE
        UPDATE muc_external_affiliations external
           SET reserved_nick = NULL, reserved_nick_key = NULL,
               updated_at = NOW()
         WHERE external.room_id = requested_room AND external.jid = requested_jid;
    END IF;
    GET DIAGNOSTICS changed = ROW_COUNT;
    RETURN changed = 1;
END;
$northstar_muc_affiliation_clear_nick$;

-- Register a nickname. A new registration is a member; an owner or admin
-- keeps its affiliation; an outcast is refused. The comparison key is kept
-- only when no other holder in the room already has it.
CREATE FUNCTION northstar_muc_affiliation_register_nick(
    requested_room UUID,
    requested_user UUID,
    requested_jid TEXT,
    requested_nick TEXT,
    requested_nick_key BYTEA
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_affiliation_register_nick$
BEGIN
    IF requested_room IS NULL OR (requested_user IS NULL) = (requested_jid IS NULL)
       OR requested_nick IS NULL
       OR COALESCE(pg_catalog.octet_length(requested_nick) NOT BETWEEN 1 AND 128, TRUE)
       OR requested_nick_key IS NULL
       OR pg_catalog.octet_length(requested_nick_key) <> 32 THEN
        RETURN NULL;
    END IF;
    IF requested_user IS NOT NULL THEN
        IF EXISTS (
            SELECT 1 FROM muc_affiliations local
             WHERE local.room_id = requested_room AND local.user_id = requested_user
               AND local.affiliation = 'outcast'
        ) THEN
            RETURN FALSE;
        END IF;
        INSERT INTO muc_affiliations AS current
            (room_id, user_id, affiliation, reserved_nick, reserved_nick_key, updated_at)
        VALUES (requested_room, requested_user, 'member', requested_nick,
                CASE WHEN EXISTS (
                    SELECT 1 FROM muc_affiliations other
                     WHERE other.room_id = requested_room AND other.user_id <> requested_user
                       AND other.reserved_nick IS NOT NULL
                       AND other.reserved_nick_key = requested_nick_key)
                THEN NULL ELSE requested_nick_key END,
                NOW())
        ON CONFLICT (room_id, user_id) DO UPDATE SET
            affiliation = CASE WHEN current.affiliation IN ('owner','admin')
                               THEN current.affiliation ELSE 'member' END,
            reserved_nick = EXCLUDED.reserved_nick,
            reserved_nick_key = EXCLUDED.reserved_nick_key,
            updated_at = NOW();
    ELSE
        IF EXISTS (
            SELECT 1 FROM muc_external_affiliations external
             WHERE external.room_id = requested_room AND external.jid = requested_jid
               AND external.affiliation = 'outcast'
        ) THEN
            RETURN FALSE;
        END IF;
        INSERT INTO muc_external_affiliations AS current
            (room_id, jid, affiliation, reserved_nick, reserved_nick_key, updated_at)
        VALUES (requested_room, requested_jid, 'member', requested_nick,
                CASE WHEN EXISTS (
                    SELECT 1 FROM muc_external_affiliations other
                     WHERE other.room_id = requested_room AND other.jid <> requested_jid
                       AND other.reserved_nick IS NOT NULL
                       AND other.reserved_nick_key = requested_nick_key)
                THEN NULL ELSE requested_nick_key END,
                NOW())
        ON CONFLICT (room_id, jid) DO UPDATE SET
            affiliation = CASE WHEN current.affiliation IN ('owner','admin')
                               THEN current.affiliation ELSE 'member' END,
            reserved_nick = EXCLUDED.reserved_nick,
            reserved_nick_key = EXCLUDED.reserved_nick_key,
            updated_at = NOW();
    END IF;
    RETURN TRUE;
END;
$northstar_muc_affiliation_register_nick$;

-- Admit a principal as a member unless it already has an affiliation.
CREATE FUNCTION northstar_muc_affiliation_admit_member(
    requested_room UUID,
    requested_user UUID,
    requested_jid TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_affiliation_admit_member$
DECLARE
    inserted_rows BIGINT;
BEGIN
    IF requested_room IS NULL OR (requested_user IS NULL) = (requested_jid IS NULL) THEN
        RETURN NULL;
    END IF;
    IF requested_user IS NOT NULL THEN
        INSERT INTO muc_affiliations (room_id, user_id, affiliation, updated_at)
        VALUES (requested_room, requested_user, 'member', NOW())
        ON CONFLICT (room_id, user_id) DO NOTHING;
    ELSE
        INSERT INTO muc_external_affiliations (room_id, jid, affiliation, updated_at)
        VALUES (requested_room, requested_jid, 'member', NOW())
        ON CONFLICT (room_id, jid) DO NOTHING;
    END IF;
    GET DIAGNOSTICS inserted_rows = ROW_COUNT;
    RETURN inserted_rows = 1;
END;
$northstar_muc_affiliation_admit_member$;

-- ---------------------------------------------------------------------------
-- Room archive
-- ---------------------------------------------------------------------------

-- The origin-id digest, as computed by the application: a versioned prefix
-- and two length-prefixed UTF-8 strings.
CREATE FUNCTION northstar_muc_origin_digest(
    requested_actor_scope TEXT,
    requested_origin TEXT
) RETURNS BYTEA
LANGUAGE sql IMMUTABLE STRICT SECURITY DEFINER
AS $northstar_muc_origin_digest$
    SELECT pg_catalog.sha256(
        pg_catalog.convert_to('northstar:muc-origin-id:v1', 'UTF8')
        || '\x00'::BYTEA
        || pg_catalog.int4send(pg_catalog.octet_length(requested_actor_scope))
        || pg_catalog.convert_to(requested_actor_scope, 'UTF8')
        || pg_catalog.int4send(pg_catalog.octet_length(requested_origin))
        || pg_catalog.convert_to(requested_origin, 'UTF8')
    )
$northstar_muc_origin_digest$;

CREATE FUNCTION northstar_muc_message_store_discussion(
    requested_message UUID,
    requested_room UUID,
    requested_sender TEXT,
    requested_nick TEXT,
    requested_stanza TEXT,
    requested_encrypted BOOLEAN,
    requested_actor_scope TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_message_store_discussion$
BEGIN
    IF requested_message IS NULL OR requested_room IS NULL
       OR COALESCE(pg_catalog.octet_length(requested_sender) NOT BETWEEN 1 AND 3071, TRUE)
       OR COALESCE(pg_catalog.octet_length(requested_nick) NOT BETWEEN 1 AND 128, TRUE)
       OR COALESCE(pg_catalog.octet_length(requested_stanza) NOT BETWEEN 1 AND 1048576, TRUE)
       OR requested_encrypted IS NULL
       OR COALESCE(pg_catalog.octet_length(requested_actor_scope) NOT BETWEEN 1 AND 3071, TRUE) THEN
        RETURN NULL;
    END IF;
    INSERT INTO muc_messages
        (id, room_id, sender_jid, nick, stanza, encrypted, message_kind, actor_scope, created_at)
    VALUES (requested_message, requested_room, requested_sender, requested_nick,
            requested_stanza, requested_encrypted, 'discussion', requested_actor_scope,
            pg_catalog.clock_timestamp());
    RETURN TRUE;
END;
$northstar_muc_message_store_discussion$;

-- Admit an origin id for a stanza. FALSE means the room already admitted it.
CREATE FUNCTION northstar_muc_origin_admit(
    requested_room UUID,
    requested_actor_scope TEXT,
    requested_origin TEXT,
    requested_stanza UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_origin_admit$
DECLARE
    inserted_rows BIGINT;
BEGIN
    IF requested_room IS NULL OR requested_stanza IS NULL
       OR COALESCE(pg_catalog.octet_length(requested_actor_scope) NOT BETWEEN 1 AND 3071, TRUE)
       OR COALESCE(pg_catalog.octet_length(requested_origin) NOT BETWEEN 1 AND 128, TRUE) THEN
        RETURN NULL;
    END IF;
    INSERT INTO muc_origin_admissions
        (room_id, origin_digest, actor_scope, origin_id, stanza_id)
    VALUES (requested_room,
            northstar_muc_origin_digest(requested_actor_scope, requested_origin),
            requested_actor_scope, requested_origin, requested_stanza)
    ON CONFLICT (room_id, origin_digest) DO NOTHING;
    GET DIAGNOSTICS inserted_rows = ROW_COUNT;
    RETURN inserted_rows = 1;
END;
$northstar_muc_origin_admit$;

-- Store a discussion message carrying an origin id. The room must have
-- admitted this origin id for this stanza.
CREATE FUNCTION northstar_muc_message_store_origin_discussion(
    requested_message UUID,
    requested_room UUID,
    requested_sender TEXT,
    requested_nick TEXT,
    requested_stanza TEXT,
    requested_encrypted BOOLEAN,
    requested_actor_scope TEXT,
    requested_origin TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_message_store_origin_discussion$
DECLARE
    digest BYTEA;
BEGIN
    IF requested_message IS NULL OR requested_room IS NULL
       OR COALESCE(pg_catalog.octet_length(requested_sender) NOT BETWEEN 1 AND 3071, TRUE)
       OR COALESCE(pg_catalog.octet_length(requested_nick) NOT BETWEEN 1 AND 128, TRUE)
       OR COALESCE(pg_catalog.octet_length(requested_stanza) NOT BETWEEN 1 AND 1048576, TRUE)
       OR requested_encrypted IS NULL
       OR COALESCE(pg_catalog.octet_length(requested_actor_scope) NOT BETWEEN 1 AND 3071, TRUE)
       OR COALESCE(pg_catalog.octet_length(requested_origin) NOT BETWEEN 1 AND 128, TRUE) THEN
        RETURN NULL;
    END IF;
    digest := northstar_muc_origin_digest(requested_actor_scope, requested_origin);
    IF NOT EXISTS (
        SELECT 1 FROM muc_origin_admissions admission
         WHERE admission.room_id = requested_room AND admission.origin_digest = digest
           AND admission.stanza_id = requested_message
           AND admission.actor_scope = requested_actor_scope
           AND admission.origin_id = requested_origin
    ) THEN
        RETURN FALSE;
    END IF;
    INSERT INTO muc_messages
        (id, room_id, sender_jid, nick, stanza, encrypted, message_kind,
         actor_scope, origin_id, origin_digest, created_at)
    VALUES (requested_message, requested_room, requested_sender, requested_nick,
            requested_stanza, requested_encrypted, 'discussion',
            requested_actor_scope, requested_origin, digest, pg_catalog.clock_timestamp());
    RETURN TRUE;
END;
$northstar_muc_message_store_origin_discussion$;

-- Drop a bounded batch of a room's origin admissions older than its
-- retention period (at least one day).
CREATE FUNCTION northstar_muc_origin_expire(
    requested_room UUID,
    retention_days BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_origin_expire$
DECLARE
    expired_count BIGINT;
BEGIN
    IF requested_room IS NULL OR retention_days IS NULL
       OR retention_days NOT BETWEEN 1 AND 36500 THEN
        RETURN NULL;
    END IF;
    WITH expired AS MATERIALIZED (
        SELECT admission.origin_digest FROM muc_origin_admissions admission
         WHERE admission.room_id = requested_room
           AND admission.created_at < NOW() - (retention_days * INTERVAL '1 day')
         ORDER BY admission.created_at, admission.origin_digest
         LIMIT 1000 FOR UPDATE SKIP LOCKED
    )
    DELETE FROM muc_origin_admissions admission
     USING expired
     WHERE admission.room_id = requested_room
       AND admission.origin_digest = expired.origin_digest;
    GET DIAGNOSTICS expired_count = ROW_COUNT;
    RETURN expired_count;
END;
$northstar_muc_origin_expire$;

-- Share-lock the admission of an origin id that is already known.
CREATE FUNCTION northstar_muc_origin_share(
    requested_room UUID,
    requested_actor_scope TEXT,
    requested_origin TEXT
) RETURNS TABLE(stanza_id UUID, actor_scope TEXT, origin_id TEXT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_origin_share$
BEGIN
    IF requested_room IS NULL
       OR COALESCE(pg_catalog.octet_length(requested_actor_scope) NOT BETWEEN 1 AND 3071, TRUE)
       OR COALESCE(pg_catalog.octet_length(requested_origin) NOT BETWEEN 1 AND 128, TRUE) THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT admission.stanza_id, admission.actor_scope::TEXT, admission.origin_id::TEXT
      FROM muc_origin_admissions admission
     WHERE admission.room_id = requested_room
       AND admission.origin_digest
           = northstar_muc_origin_digest(requested_actor_scope, requested_origin)
       FOR SHARE;
END;
$northstar_muc_origin_share$;

-- Archive the room's current subject change. FALSE when the stanza is not
-- the room's current subject or is already archived.
CREATE FUNCTION northstar_muc_message_store_subject(
    requested_message UUID,
    requested_room UUID,
    requested_sender TEXT,
    requested_nick TEXT,
    requested_stanza TEXT,
    requested_encrypted BOOLEAN,
    requested_actor_scope TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_message_store_subject$
DECLARE
    inserted_rows BIGINT;
BEGIN
    IF requested_message IS NULL OR requested_room IS NULL
       OR COALESCE(pg_catalog.octet_length(requested_sender) NOT BETWEEN 1 AND 3071, TRUE)
       OR COALESCE(pg_catalog.octet_length(requested_nick) NOT BETWEEN 1 AND 128, TRUE)
       OR COALESCE(pg_catalog.octet_length(requested_stanza) NOT BETWEEN 1 AND 1048576, TRUE)
       OR requested_encrypted IS NULL
       OR COALESCE(pg_catalog.octet_length(requested_actor_scope) NOT BETWEEN 1 AND 3071, TRUE) THEN
        RETURN NULL;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM muc_rooms room
         WHERE room.id = requested_room AND room.subject_stanza_id = requested_message
    ) THEN
        RETURN FALSE;
    END IF;
    INSERT INTO muc_messages
        (id, room_id, sender_jid, nick, stanza, encrypted, message_kind, actor_scope, created_at)
    VALUES (requested_message, requested_room, requested_sender, requested_nick,
            requested_stanza, requested_encrypted, 'subject', requested_actor_scope,
            pg_catalog.clock_timestamp())
    ON CONFLICT (id) DO NOTHING;
    GET DIAGNOSTICS inserted_rows = ROW_COUNT;
    RETURN inserted_rows = 1;
END;
$northstar_muc_message_store_subject$;

-- Retract or moderate one discussion message and archive the action.
-- Locks the original, re-reads it in a new statement (a waiter sees holds
-- and overlays committed meanwhile), then rewrites an unheld original or
-- writes an overlay for a held one. Returns 'replaced', 'overlay',
-- 'missing' (no such live message, or an overlay exists) or 'mismatch'
-- (the stanza changed, or an author retraction names another author);
-- invalid input returns NULL.
CREATE FUNCTION northstar_muc_archive_apply_retraction(
    requested_room UUID,
    requested_target UUID,
    expected_stanza TEXT,
    requested_tombstone TEXT,
    requested_kind TEXT,
    requested_actor_scope TEXT,
    requested_reason TEXT,
    requested_action UUID,
    requested_sender TEXT,
    requested_nick TEXT,
    requested_action_stanza TEXT
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_archive_apply_retraction$
DECLARE
    locked UUID;
    current_stanza TEXT;
    current_actor TEXT;
    held BOOLEAN;
    changed BIGINT;
BEGIN
    IF requested_room IS NULL OR requested_target IS NULL OR expected_stanza IS NULL
       OR COALESCE(pg_catalog.octet_length(requested_tombstone) NOT BETWEEN 1 AND 1048576, TRUE)
       OR requested_kind IS NULL OR requested_kind NOT IN ('author','moderator')
       OR COALESCE(pg_catalog.octet_length(requested_actor_scope) NOT BETWEEN 1 AND 3071, TRUE)
       OR pg_catalog.octet_length(requested_reason) > 4096
       OR requested_action IS NULL
       OR COALESCE(pg_catalog.octet_length(requested_sender) NOT BETWEEN 1 AND 3071, TRUE)
       OR COALESCE(pg_catalog.octet_length(requested_nick) NOT BETWEEN 1 AND 128, TRUE)
       OR COALESCE(pg_catalog.octet_length(requested_action_stanza) NOT BETWEEN 1 AND 1048576, TRUE) THEN
        RETURN NULL;
    END IF;
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'MUC retraction writes require READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    SELECT message.id INTO locked
      FROM muc_messages message
     WHERE message.room_id = requested_room AND message.id = requested_target
       AND message.message_kind = 'discussion' AND message.retracted_at IS NULL
       FOR UPDATE;
    IF locked IS NULL THEN
        RETURN 'missing';
    END IF;
    -- A new statement takes a new snapshot.
    SELECT message.stanza, message.actor_scope,
           EXISTS (
               SELECT 1 FROM legal_hold_muc_archives link
                 JOIN legal_holds hold ON hold.id = link.hold_id
                WHERE link.message_id = message.id AND hold.released_at IS NULL
           ) OR EXISTS (
               SELECT 1 FROM legal_hold_scopes scope_link
                 JOIN legal_holds hold ON hold.id = scope_link.hold_id
                WHERE scope_link.scope_type = 'muc_archive_room'
                  AND scope_link.subject_id = message.room_id
                  AND hold.released_at IS NULL
           )
      INTO current_stanza, current_actor, held
      FROM muc_messages message
     WHERE message.id = locked
       AND NOT EXISTS (
           SELECT 1 FROM muc_archive_display_changes display
            WHERE display.message_id = message.id
       );
    IF NOT FOUND THEN
        RETURN 'missing';
    END IF;
    IF current_stanza <> expected_stanza
       OR (requested_kind = 'author'
           AND current_actor IS DISTINCT FROM requested_actor_scope) THEN
        RETURN 'mismatch';
    END IF;
    IF held THEN
        INSERT INTO muc_archive_display_changes
            (message_id, display_stanza, change_kind, actor_bare_jid, action_id, reason)
        VALUES (locked, requested_tombstone,
                CASE requested_kind WHEN 'author' THEN 'muc_retraction' ELSE 'muc_moderation' END,
                requested_actor_scope, requested_action, requested_reason);
    ELSE
        UPDATE muc_messages message
           SET stanza = requested_tombstone, encrypted = FALSE, retracted_at = NOW(),
               retracted_by = requested_actor_scope, retraction_reason = requested_reason,
               retraction_action_id = requested_action
         WHERE message.id = locked AND message.stanza = expected_stanza
           AND message.message_kind = 'discussion' AND message.retracted_at IS NULL;
        GET DIAGNOSTICS changed = ROW_COUNT;
        IF changed <> 1 THEN
            RETURN 'missing';
        END IF;
    END IF;
    INSERT INTO muc_messages
        (id, room_id, sender_jid, nick, stanza, encrypted, message_kind, actor_scope, created_at)
    VALUES (requested_action, requested_room, requested_sender, requested_nick,
            requested_action_stanza, FALSE,
            CASE requested_kind WHEN 'author' THEN 'retraction' ELSE 'moderation' END,
            requested_actor_scope, pg_catalog.clock_timestamp());
    RETURN CASE WHEN held THEN 'overlay' ELSE 'replaced' END;
END;
$northstar_muc_archive_apply_retraction$;

CREATE FUNCTION northstar_muc_archive_expire_before(
    cutoff TIMESTAMPTZ,
    batch_limit BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_archive_expire_before$
DECLARE
    effective_cutoff TIMESTAMPTZ;
    expired_count BIGINT;
BEGIN
    IF cutoff IS NULL OR batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION 'MUC archive retention arguments are invalid' USING ERRCODE = '22023';
    END IF;
    -- A caller may only lengthen retention, never reach the last day.
    effective_cutoff := LEAST(cutoff, pg_catalog.clock_timestamp() - INTERVAL '1 day');
    WITH expired AS MATERIALIZED (
        SELECT archive.id FROM muc_messages archive
         WHERE archive.created_at < effective_cutoff
           AND NOT EXISTS (
               SELECT 1 FROM legal_holds hold
                WHERE hold.released_at IS NULL AND (
                    EXISTS (SELECT 1 FROM legal_hold_muc_archives link
                             WHERE link.hold_id=hold.id AND link.message_id=archive.id)
                    OR EXISTS (SELECT 1 FROM legal_hold_scopes scope_link
                               WHERE scope_link.hold_id=hold.id
                                 AND scope_link.scope_type='muc_archive_room'
                                 AND scope_link.subject_id=archive.room_id)
                )
           )
         ORDER BY archive.created_at, archive.id
         LIMIT batch_limit
           FOR UPDATE OF archive SKIP LOCKED
    )
    DELETE FROM muc_messages AS archive
     USING expired
     WHERE archive.id = expired.id;
    GET DIAGNOSTICS expired_count = ROW_COUNT;
    RETURN expired_count;
END;
$northstar_muc_archive_expire_before$;

CREATE FUNCTION northstar_muc_archive_expire_by_policy(
    policy_now TIMESTAMPTZ,
    default_days BIGINT,
    batch_limit BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_archive_expire_by_policy$
DECLARE
    effective_now TIMESTAMPTZ;
    expired_count BIGINT;
BEGIN
    IF policy_now IS NULL OR default_days IS NULL OR default_days NOT BETWEEN 0 AND 36500
       OR batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION 'MUC archive retention arguments are invalid' USING ERRCODE = '22023';
    END IF;
    -- Every effective period is at least one day, so the cutoff stays at
    -- least one day before the database clock.
    effective_now := LEAST(policy_now, pg_catalog.clock_timestamp());
    WITH expired AS MATERIALIZED (
        SELECT archive.id
          FROM muc_messages archive
          LEFT JOIN muc_retention_policies policy
            ON policy.room_id=archive.room_id
         WHERE COALESCE(policy.retention_days,NULLIF(default_days,0)) IS NOT NULL
           AND archive.created_at < effective_now-(
               COALESCE(policy.retention_days,NULLIF(default_days,0))::BIGINT
               * INTERVAL '1 day')
           AND NOT EXISTS (
               SELECT 1 FROM legal_holds hold
                WHERE hold.released_at IS NULL AND (
                    EXISTS (SELECT 1 FROM legal_hold_muc_archives link
                             WHERE link.hold_id=hold.id AND link.message_id=archive.id)
                    OR EXISTS (SELECT 1 FROM legal_hold_scopes scope_link
                               WHERE scope_link.hold_id=hold.id
                                 AND scope_link.scope_type='muc_archive_room'
                                 AND scope_link.subject_id=archive.room_id)
                )
           )
         ORDER BY archive.created_at,archive.id LIMIT batch_limit
           FOR UPDATE OF archive SKIP LOCKED
    )
    DELETE FROM muc_messages archive USING expired
     WHERE archive.id=expired.id;
    GET DIAGNOSTICS expired_count = ROW_COUNT;
    RETURN expired_count;
END;
$northstar_muc_archive_expire_by_policy$;

-- Lock one room archive row for legal-hold capture.
CREATE FUNCTION northstar_muc_archive_lock_record(
    requested_message UUID
) RETURNS TABLE(
    id UUID,
    room_id UUID,
    encrypted BOOLEAN,
    created_at TIMESTAMPTZ
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_archive_lock_record$
BEGIN
    IF requested_message IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT message.id, message.room_id, message.encrypted, message.created_at
      FROM muc_messages message
     WHERE message.id = requested_message
       FOR UPDATE;
END;
$northstar_muc_archive_lock_record$;

-- Ordinary archive writers take ROW EXCLUSIVE so that they wait for the
-- SHARE holders below.
CREATE FUNCTION northstar_muc_archive_lock_table_row_exclusive()
RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_archive_lock_table_row_exclusive$
BEGIN
    LOCK TABLE muc_messages IN ROW EXCLUSIVE MODE;
END;
$northstar_muc_archive_lock_table_row_exclusive$;

-- Legal-hold creation and held-record export: an enabled administrator only.
CREATE FUNCTION northstar_muc_archive_lock_table_share(
    requested_actor UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_archive_lock_table_share$
BEGIN
    IF requested_actor IS NULL THEN
        RETURN NULL;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM users actor
         WHERE actor.id=requested_actor AND actor.is_admin AND NOT actor.is_disabled
    ) THEN
        RETURN FALSE;
    END IF;
    LOCK TABLE muc_messages IN SHARE MODE;
    RETURN TRUE;
END;
$northstar_muc_archive_lock_table_share$;

-- ---------------------------------------------------------------------------
-- Room retention policy
-- ---------------------------------------------------------------------------

-- Set (requested_days) or clear (NULL) a room's retention policy. Locks the
-- actor (KEY SHARE), the room (SHARE), a secondary owner affiliation
-- (SHARE) and the policy (UPDATE), in that order. An enabled administrator,
-- the room's creator or an owner affiliation may change it; only an
-- administrator may lengthen the effective period. Returns 'applied',
-- 'forbidden' or 'missing' (no such room) with the previous days; invalid
-- input returns an empty set.
CREATE FUNCTION northstar_muc_retention_policy_apply(
    requested_actor UUID,
    requested_room UUID,
    requested_days INTEGER,
    global_days BIGINT
) RETURNS TABLE(outcome TEXT, previous_days INTEGER)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_retention_policy_apply$
DECLARE
    actor_is_admin BOOLEAN;
    room_owner UUID;
    old_days INTEGER;
    old_effective BIGINT;
    new_effective BIGINT;
BEGIN
    IF requested_actor IS NULL OR requested_room IS NULL
       OR global_days IS NULL OR global_days NOT BETWEEN 0 AND 36500 THEN
        RETURN;
    END IF;
    IF requested_days IS NOT NULL
       AND (requested_days NOT BETWEEN 1 AND 36500
            OR (global_days <> 0 AND requested_days > global_days)) THEN
        RETURN QUERY SELECT 'forbidden'::TEXT, NULL::INTEGER;
        RETURN;
    END IF;
    SELECT account.is_admin AND NOT account.is_disabled INTO actor_is_admin
      FROM users account WHERE account.id = requested_actor FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'forbidden'::TEXT, NULL::INTEGER;
        RETURN;
    END IF;
    SELECT room.owner_id INTO room_owner
      FROM muc_rooms room WHERE room.id = requested_room FOR SHARE;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'missing'::TEXT, NULL::INTEGER;
        RETURN;
    END IF;
    IF NOT actor_is_admin AND room_owner IS DISTINCT FROM requested_actor
       AND NOT EXISTS (
           SELECT 1 FROM muc_affiliations local
            WHERE local.room_id = requested_room AND local.user_id = requested_actor
              AND local.affiliation = 'owner'
              FOR SHARE
       ) THEN
        RETURN QUERY SELECT 'forbidden'::TEXT, NULL::INTEGER;
        RETURN;
    END IF;
    SELECT policy.retention_days INTO old_days
      FROM muc_retention_policies policy WHERE policy.room_id = requested_room FOR UPDATE;
    old_effective := COALESCE(old_days::BIGINT,
                              CASE WHEN global_days = 0 THEN 9223372036854775807 ELSE global_days END);
    new_effective := COALESCE(requested_days::BIGINT,
                              CASE WHEN global_days = 0 THEN 9223372036854775807 ELSE global_days END);
    IF NOT actor_is_admin AND new_effective > old_effective THEN
        RETURN QUERY SELECT 'forbidden'::TEXT, old_days;
        RETURN;
    END IF;
    IF requested_days IS NOT NULL THEN
        INSERT INTO muc_retention_policies (room_id, retention_days, updated_by, updated_at)
        VALUES (requested_room, requested_days, requested_actor, pg_catalog.clock_timestamp())
        ON CONFLICT (room_id) DO UPDATE SET
            retention_days = EXCLUDED.retention_days,
            updated_by = EXCLUDED.updated_by,
            updated_at = pg_catalog.clock_timestamp();
    ELSE
        DELETE FROM muc_retention_policies policy WHERE policy.room_id = requested_room;
    END IF;
    RETURN QUERY SELECT 'applied'::TEXT, old_days;
END;
$northstar_muc_retention_policy_apply$;

-- ---------------------------------------------------------------------------
-- Control-plane room destroy intents
-- ---------------------------------------------------------------------------

-- Record the durable intent of a pending admin.muc_destroy operation on a
-- live room. FALSE when the operation, its actor or the room do not match.
CREATE FUNCTION northstar_muc_destroy_intent_record(
    requested_room_jid TEXT,
    requested_localpart TEXT,
    requested_operation UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_destroy_intent_record$
BEGIN
    IF requested_room_jid IS NULL
       OR COALESCE(pg_catalog.octet_length(requested_room_jid) NOT BETWEEN 3 AND 4096, TRUE)
       OR requested_localpart IS NULL
       OR COALESCE(pg_catalog.char_length(requested_localpart) NOT BETWEEN 1 AND 255, TRUE)
       OR requested_operation IS NULL THEN
        RETURN NULL;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM api_operation_journal operation
          JOIN users actor ON actor.id = operation.actor_id
         WHERE operation.id = requested_operation
           AND operation.kind = 'admin.muc_destroy'
           AND operation.target = requested_room_jid
           AND operation.status = 'pending'
           AND actor.is_admin AND NOT actor.is_disabled
    ) OR NOT EXISTS (
        SELECT 1 FROM muc_rooms room
         WHERE room.localpart = requested_localpart AND room.destroyed_at IS NULL
    ) THEN
        RETURN FALSE;
    END IF;
    INSERT INTO api_muc_destroy_intents (room_jid, localpart, operation_id)
    VALUES (requested_room_jid, requested_localpart, requested_operation);
    RETURN TRUE;
END;
$northstar_muc_destroy_intent_record$;

CREATE FUNCTION northstar_muc_destroy_intent_lock(
    requested_room_jid TEXT,
    requested_localpart TEXT,
    requested_operation UUID
) RETURNS TABLE(operation_id UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_destroy_intent_lock$
BEGIN
    IF requested_room_jid IS NULL OR requested_localpart IS NULL
       OR requested_operation IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT intent.operation_id FROM api_muc_destroy_intents intent
     WHERE intent.room_jid = requested_room_jid AND intent.localpart = requested_localpart
       AND intent.operation_id = requested_operation
       FOR UPDATE;
END;
$northstar_muc_destroy_intent_lock$;

CREATE FUNCTION northstar_muc_destroy_intent_remove(
    requested_operation UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_destroy_intent_remove$
DECLARE
    removed BIGINT;
BEGIN
    IF requested_operation IS NULL THEN
        RETURN NULL;
    END IF;
    DELETE FROM api_muc_destroy_intents intent WHERE intent.operation_id = requested_operation;
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed = 1;
END;
$northstar_muc_destroy_intent_remove$;

DO $pin_muc_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'MUC capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_muc_room_reserve(uuid,text,uuid,text,bytea,text)',
        'northstar_muc_room_set_occupant_secret(uuid,bytea)',
        'northstar_muc_room_configure(uuid,text,bool,bool,bool,bool,bool,int4,text,text,bool,bool,bool,bool,bool,text)',
        'northstar_muc_room_configure_incarnation(uuid,text,bool,bool,bool,bool,bool,int4,text,text,bool,bool,bool,bool,bool,uuid,int8)',
        'northstar_muc_room_lock_configuration_owner(uuid,text)',
        'northstar_muc_room_lock_expired_configuration(uuid)',
        'northstar_muc_room_lock_expired_configurations(int8)',
        'northstar_muc_room_lock_live(uuid)',
        'northstar_muc_room_lock_temporary(uuid,uuid,int8)',
        'northstar_muc_room_lock_live_localpart(text)',
        'northstar_muc_room_lock_authority(uuid)',
        'northstar_muc_room_share_archive_view(text,text,uuid)',
        'northstar_muc_room_key_share(uuid)',
        'northstar_mix_muc_lock_link(text,text,uuid)',
        'northstar_muc_room_advance_sequences(uuid,bool)',
        'northstar_muc_room_set_subject(uuid,text,text,uuid,uuid,int8)',
        'northstar_muc_room_destroy(uuid,uuid,text,text,text,uuid)',
        'northstar_muc_affiliation_lock(uuid,uuid,text,bool)',
        'northstar_muc_affiliation_set(uuid,uuid,text,text,bool)',
        'northstar_muc_affiliation_remove(uuid,uuid,text)',
        'northstar_muc_affiliation_clear_nick(uuid,uuid,text)',
        'northstar_muc_affiliation_register_nick(uuid,uuid,text,text,bytea)',
        'northstar_muc_affiliation_admit_member(uuid,uuid,text)',
        'northstar_muc_origin_digest(text,text)',
        'northstar_muc_message_store_discussion(uuid,uuid,text,text,text,bool,text)',
        'northstar_muc_origin_admit(uuid,text,text,uuid)',
        'northstar_muc_message_store_origin_discussion(uuid,uuid,text,text,text,bool,text,text)',
        'northstar_muc_origin_expire(uuid,int8)',
        'northstar_muc_origin_share(uuid,text,text)',
        'northstar_muc_message_store_subject(uuid,uuid,text,text,text,bool,text)',
        'northstar_muc_archive_apply_retraction(uuid,uuid,text,text,text,text,text,uuid,text,text,text)',
        'northstar_muc_archive_expire_before(timestamptz,int8)',
        'northstar_muc_archive_expire_by_policy(timestamptz,int8,int8)',
        'northstar_muc_archive_lock_record(uuid)',
        'northstar_muc_archive_lock_table_row_exclusive()',
        'northstar_muc_archive_lock_table_share(uuid)',
        'northstar_muc_retention_policy_apply(uuid,uuid,int4,int8)',
        'northstar_muc_destroy_intent_record(text,text,uuid)',
        'northstar_muc_destroy_intent_lock(text,text,uuid)',
        'northstar_muc_destroy_intent_remove(uuid)'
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
$pin_muc_capabilities$;
