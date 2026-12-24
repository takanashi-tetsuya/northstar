-- Keep strangers from registering themselves as members of a members-only room.
--
-- XEP-0045 registration (jabber:iq:register sent to the room) makes the
-- sender a member at once. The room option for it is on by default and was the
-- only condition, so anybody who knew the address of a members-only room
-- could become a member, enter it and read its archive. In such a room only
-- somebody who already is a member, admin or owner can now register, which
-- changes no more than the reserved nickname.
--
-- The body is that of 0243 except for the value of
-- room_allows_registration. No table or grant changes.

CREATE OR REPLACE FUNCTION northstar_muc_authority_require(
    requested_room UUID,
    requested_action TEXT,
    requested_target_user UUID,
    requested_target_jid TEXT,
    requested_new_affiliation TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_muc_authority_require$
DECLARE
    authority muc_transaction_authorities;
    held_affiliation TEXT;
    actor_role TEXT;
    target_affiliation TEXT;
    is_self BOOLEAN;
    allowed BOOLEAN;
    room_allows_registration BOOLEAN;
    room_allows_invites BOOLEAN;
    room_allows_subject BOOLEAN;
BEGIN
    IF requested_room IS NULL OR requested_action IS NULL
       OR requested_action NOT IN ('owner', 'configuration_owner', 'destroy', 'subject',
                                   'affiliation', 'nick', 'register', 'invite', 'role',
                                   'moderate') THEN
        RETURN FALSE;
    END IF;
    IF requested_action = 'destroy' AND EXISTS (
        SELECT 1 FROM muc_transaction_authorities recorded
         WHERE recorded.transaction_id = pg_catalog.pg_current_xact_id()
           AND recorded.room_id = requested_room
           AND recorded.source IN ('system', 'admin_intent')) THEN
        RETURN TRUE;
    END IF;
    -- Registration grants membership without an owner or admin, so it cannot
    -- open a room that only its members may enter.
    SELECT room.allow_registration AND NOT room.members_only,
           room.allow_invites, room.allow_subject_change
      INTO room_allows_registration, room_allows_invites, room_allows_subject
      FROM muc_rooms room WHERE room.id = requested_room;
    IF requested_target_user IS NOT NULL THEN
        SELECT local.affiliation INTO target_affiliation FROM muc_affiliations local
         WHERE local.room_id = requested_room AND local.user_id = requested_target_user;
    ELSIF requested_target_jid IS NOT NULL THEN
        SELECT external.affiliation INTO target_affiliation
          FROM muc_external_affiliations external
         WHERE external.room_id = requested_room AND external.jid = requested_target_jid;
    END IF;
    target_affiliation := COALESCE(target_affiliation, 'none');
    FOR authority IN
        SELECT * FROM muc_transaction_authorities recorded
         WHERE recorded.transaction_id = pg_catalog.pg_current_xact_id()
           AND recorded.room_id = requested_room
           AND recorded.source IN ('stream', 'remote')
    LOOP
        IF authority.source = 'stream' THEN
            SELECT local.affiliation INTO held_affiliation FROM muc_affiliations local
             WHERE local.room_id = requested_room AND local.user_id = authority.actor_user_id;
        ELSE
            SELECT external.affiliation INTO held_affiliation
              FROM muc_external_affiliations external
             WHERE external.room_id = requested_room
               AND external.jid = authority.actor_bare_jid;
        END IF;
        held_affiliation := COALESCE(held_affiliation, 'none');
        -- XEP-0045 judges one request by the actor's privileges when it
        -- starts: an owner who demotes itself in a batch may still finish it.
        IF authority.actor_affiliation IS NULL THEN
            UPDATE muc_transaction_authorities recorded
               SET actor_affiliation = held_affiliation
             WHERE recorded.transaction_id = authority.transaction_id
               AND recorded.room_id = authority.room_id
               AND recorded.source = authority.source;
        ELSE
            held_affiliation := authority.actor_affiliation;
        END IF;
        SELECT CASE WHEN pg_catalog.bool_or(occupancy.role = 'moderator') THEN 'moderator'
                    WHEN pg_catalog.bool_or(occupancy.role = 'participant') THEN 'participant'
                    WHEN pg_catalog.bool_or(occupancy.role = 'visitor') THEN 'visitor'
                    ELSE 'none' END
          INTO actor_role
          FROM cluster_muc_occupancies occupancy
         WHERE occupancy.room_id = requested_room
           AND occupancy.full_jid = authority.actor_full_jid
           AND occupancy.state = 'active'
           AND occupancy.lease_until > pg_catalog.clock_timestamp()
           AND (CASE WHEN authority.source = 'stream'
                     THEN occupancy.identity_kind = 'local'
                          AND occupancy.local_user_id = authority.actor_user_id
                     ELSE occupancy.identity_kind = 'federated'
                          AND occupancy.bare_jid = authority.actor_bare_jid END);
        actor_role := COALESCE(actor_role, 'none');
        is_self := CASE WHEN authority.source = 'stream'
                        THEN requested_target_user IS NOT NULL
                             AND requested_target_user = authority.actor_user_id
                        ELSE requested_target_user IS NULL
                             AND requested_target_jid = authority.actor_bare_jid END;
        allowed := CASE requested_action
            WHEN 'owner' THEN held_affiliation = 'owner'
            WHEN 'destroy' THEN held_affiliation = 'owner'
            WHEN 'configuration_owner' THEN authority.actor_full_jid = requested_target_jid
            WHEN 'subject' THEN actor_role = 'moderator'
                OR held_affiliation IN ('owner', 'admin')
                OR (COALESCE(room_allows_subject, FALSE) AND actor_role = 'participant')
            WHEN 'affiliation' THEN held_affiliation = 'owner'
                OR (held_affiliation = 'admin'
                    AND target_affiliation NOT IN ('owner', 'admin')
                    AND COALESCE(requested_new_affiliation, 'none') NOT IN ('owner', 'admin'))
                OR (is_self AND requested_new_affiliation = 'member'
                    AND target_affiliation IN ('none', 'member')
                    AND COALESCE(room_allows_registration, FALSE))
                OR (is_self AND COALESCE(requested_new_affiliation, 'none') = 'none'
                    AND target_affiliation = 'member')
            WHEN 'nick' THEN is_self OR held_affiliation IN ('owner', 'admin')
            WHEN 'register' THEN held_affiliation IN ('owner', 'admin')
                OR (is_self AND (COALESCE(room_allows_registration, FALSE)
                                 OR target_affiliation IN ('member', 'admin', 'owner')))
            WHEN 'invite' THEN held_affiliation IN ('owner', 'admin')
                OR (COALESCE(room_allows_invites, FALSE) AND held_affiliation <> 'outcast'
                    AND (actor_role IN ('moderator', 'participant')
                         OR held_affiliation = 'member'))
            WHEN 'role' THEN actor_role = 'moderator' OR held_affiliation IN ('owner', 'admin')
            WHEN 'moderate' THEN actor_role = 'moderator'
                OR held_affiliation IN ('owner', 'admin')
            ELSE FALSE
        END;
        IF allowed THEN
            RETURN TRUE;
        END IF;
    END LOOP;
    RETURN FALSE;
END;
$northstar_muc_authority_require$;

DO $pin_muc_members_only_registration$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'members-only registration requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_muc_authority_require(uuid,text,uuid,text,text)'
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
$pin_muc_members_only_registration$;
