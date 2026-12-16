-- Move account retention policies and legal hold creation behind capabilities
-- (database role split, governance slice one).
--
-- Runtime wrote user_retention_policies, legal_holds and the six legal hold
-- target tables with arbitrary SQL. A caller with arbitrary runtime SQL could
-- lengthen another account's retention past what that account chose, create a
-- hold without an administrator, attach targets to an existing or released
-- hold, or record a target whose row it never locked.
--
-- Every write and every row lock on those tables now goes through one of the
-- SECURITY DEFINER capabilities below, owned by the migration role, with
-- search_path pinned and EXECUTE granted only to runtime by the capability
-- manifest. Runtime keeps SELECT on the eight tables and loses INSERT, UPDATE
-- and DELETE. legal_hold_offline_snapshots is written only by the delete
-- trigger on offline_messages, which now runs inside the offline capabilities
-- of migration 0197, and by the release snapshot purge of migration 0111;
-- runtime loses its unused INSERT there as well. Release keeps its existing
-- capability, northstar_release_legal_hold.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an empty
-- set for a table result); an authority or precondition failure returns a
-- named outcome the caller maps to its error.
--
-- Invariants the capabilities add over the statements they replace:
--   * only the account itself or an administrator changes an account
--     retention policy, and only an administrator lengthens it;
--   * a requested period stays inside the operator's ceiling and the column
--     floors (one day, thirty days for moderation evidence);
--   * a legal hold is created only by an enabled administrator, together with
--     all of its targets in one call: nothing is left behind when a target is
--     missing, and no target can be attached to a hold later;
--   * every exact target is locked FOR UPDATE and every scope subject FOR KEY
--     SHARE before its link is written, and the SHARE barrier on the scoped
--     data table is taken inside the capability, so a concurrent cleanup
--     either finishes first or sees the committed scope.

CREATE FUNCTION northstar_user_retention_policy_apply(
    requested_actor UUID,
    requested_user UUID,
    requested_personal_mam_days INTEGER,
    requested_offline_message_days INTEGER,
    requested_moderation_evidence_days INTEGER,
    limit_personal_mam_days BIGINT,
    limit_offline_message_days BIGINT,
    limit_moderation_evidence_days BIGINT
) RETURNS TABLE(
    outcome TEXT,
    previous_personal_mam_days INTEGER,
    previous_offline_message_days INTEGER,
    previous_moderation_evidence_days INTEGER
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_user_retention_policy_apply$
DECLARE
    actor_is_admin BOOLEAN;
    subject_found BOOLEAN;
    old_personal INTEGER;
    old_offline INTEGER;
    old_moderation INTEGER;
BEGIN
    IF requested_actor IS NULL OR requested_user IS NULL
       OR limit_personal_mam_days IS NULL
       OR limit_personal_mam_days NOT BETWEEN 0 AND 36500
       OR limit_offline_message_days IS NULL
       OR limit_offline_message_days NOT BETWEEN 0 AND 36500
       OR limit_moderation_evidence_days IS NULL
       OR limit_moderation_evidence_days NOT BETWEEN 0 AND 36500 THEN
        RETURN;
    END IF;
    -- A period is at least the column floor and never past the operator's
    -- ceiling (0 means no ceiling).
    IF (requested_personal_mam_days IS NOT NULL
        AND (requested_personal_mam_days NOT BETWEEN 1 AND 36500
             OR (limit_personal_mam_days <> 0
                 AND requested_personal_mam_days > limit_personal_mam_days)))
       OR (requested_offline_message_days IS NOT NULL
           AND (requested_offline_message_days NOT BETWEEN 1 AND 36500
                OR (limit_offline_message_days <> 0
                    AND requested_offline_message_days > limit_offline_message_days)))
       OR (requested_moderation_evidence_days IS NOT NULL
           AND (requested_moderation_evidence_days NOT BETWEEN 30 AND 36500
                OR (limit_moderation_evidence_days <> 0
                    AND requested_moderation_evidence_days > limit_moderation_evidence_days))) THEN
        RETURN QUERY SELECT 'forbidden'::TEXT, NULL::INTEGER, NULL::INTEGER, NULL::INTEGER;
        RETURN;
    END IF;
    -- Lock the two accounts FOR KEY SHARE in id order, as the statements this
    -- replaces did for the actor, so neither account is deleted before the
    -- policy commits.
    IF requested_user < requested_actor THEN
        PERFORM 1 FROM users account WHERE account.id = requested_user FOR KEY SHARE;
        subject_found := FOUND;
    END IF;
    SELECT account.is_admin INTO actor_is_admin
      FROM users account WHERE account.id = requested_actor
      FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'forbidden'::TEXT, NULL::INTEGER, NULL::INTEGER, NULL::INTEGER;
        RETURN;
    END IF;
    IF requested_user = requested_actor THEN
        subject_found := TRUE;
    ELSIF requested_user > requested_actor THEN
        PERFORM 1 FROM users account WHERE account.id = requested_user FOR KEY SHARE;
        subject_found := FOUND;
    END IF;
    IF NOT subject_found THEN
        RETURN QUERY SELECT 'missing'::TEXT, NULL::INTEGER, NULL::INTEGER, NULL::INTEGER;
        RETURN;
    END IF;
    -- Only an administrator acts on another account.
    IF requested_user <> requested_actor AND NOT actor_is_admin THEN
        RETURN QUERY SELECT 'forbidden'::TEXT, NULL::INTEGER, NULL::INTEGER, NULL::INTEGER;
        RETURN;
    END IF;
    SELECT policy.personal_mam_days, policy.offline_message_days,
           policy.moderation_evidence_days
      INTO old_personal, old_offline, old_moderation
      FROM user_retention_policies policy
     WHERE policy.user_id = requested_user
       FOR UPDATE;
    -- Only an administrator moves an effective cutoff later.
    IF NOT actor_is_admin AND (
        COALESCE(requested_personal_mam_days::BIGINT,
                 NULLIF(limit_personal_mam_days, 0), 9223372036854775807)
          > COALESCE(old_personal::BIGINT,
                     NULLIF(limit_personal_mam_days, 0), 9223372036854775807)
        OR COALESCE(requested_offline_message_days::BIGINT,
                    NULLIF(limit_offline_message_days, 0), 9223372036854775807)
          > COALESCE(old_offline::BIGINT,
                     NULLIF(limit_offline_message_days, 0), 9223372036854775807)
        OR COALESCE(requested_moderation_evidence_days::BIGINT,
                    NULLIF(limit_moderation_evidence_days, 0), 9223372036854775807)
          > COALESCE(old_moderation::BIGINT,
                     NULLIF(limit_moderation_evidence_days, 0), 9223372036854775807)
    ) THEN
        RETURN QUERY SELECT 'forbidden'::TEXT, old_personal, old_offline, old_moderation;
        RETURN;
    END IF;
    IF requested_personal_mam_days IS NULL
       AND requested_offline_message_days IS NULL
       AND requested_moderation_evidence_days IS NULL THEN
        DELETE FROM user_retention_policies policy WHERE policy.user_id = requested_user;
    ELSE
        INSERT INTO user_retention_policies(
            user_id, personal_mam_days, offline_message_days,
            moderation_evidence_days, updated_by, updated_at)
        VALUES (
            requested_user, requested_personal_mam_days,
            requested_offline_message_days, requested_moderation_evidence_days,
            requested_actor, pg_catalog.clock_timestamp())
        ON CONFLICT (user_id) DO UPDATE SET
            personal_mam_days = EXCLUDED.personal_mam_days,
            offline_message_days = EXCLUDED.offline_message_days,
            moderation_evidence_days = EXCLUDED.moderation_evidence_days,
            updated_by = EXCLUDED.updated_by,
            updated_at = pg_catalog.clock_timestamp();
    END IF;
    RETURN QUERY SELECT 'applied'::TEXT, old_personal, old_offline, old_moderation;
END;
$northstar_user_retention_policy_apply$;

-- Create a legal hold with all of its targets. requested_target_kinds and
-- requested_target_ids are parallel arrays; a kind is one of the eight target
-- kinds below. Returns 'created', 'forbidden' (the actor is not an enabled
-- administrator), 'conflict' (the request id already created a hold) or
-- 'not_found' (a target does not exist; nothing is written). Invalid input
-- returns NULL.
CREATE FUNCTION northstar_legal_hold_create(
    requested_actor UUID,
    requested_hold UUID,
    requested_title TEXT,
    requested_authority_reference TEXT,
    requested_reason TEXT,
    requested_request UUID,
    requested_target_kinds TEXT[],
    requested_target_ids UUID[]
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_legal_hold_create$
DECLARE
    target_position INTEGER;
    target_kind TEXT;
    target_id UUID;
BEGIN
    IF requested_actor IS NULL OR requested_hold IS NULL OR requested_request IS NULL
       OR requested_title IS NULL OR pg_catalog.btrim(requested_title) = ''
       OR pg_catalog.octet_length(pg_catalog.btrim(requested_title)) > 1024
       OR pg_catalog.char_length(pg_catalog.btrim(requested_title)) > 256
       OR requested_authority_reference IS NULL
       OR pg_catalog.btrim(requested_authority_reference) = ''
       OR pg_catalog.octet_length(pg_catalog.btrim(requested_authority_reference)) > 2048
       OR pg_catalog.char_length(pg_catalog.btrim(requested_authority_reference)) > 512
       OR requested_reason IS NULL OR pg_catalog.btrim(requested_reason) = ''
       OR pg_catalog.octet_length(pg_catalog.btrim(requested_reason)) > 16384
       OR requested_target_kinds IS NULL
       OR pg_catalog.array_ndims(requested_target_kinds) <> 1
       OR pg_catalog.array_position(requested_target_kinds, NULL) IS NOT NULL
       OR requested_target_ids IS NULL
       OR pg_catalog.array_ndims(requested_target_ids) <> 1
       OR pg_catalog.array_position(requested_target_ids, NULL) IS NOT NULL
       OR pg_catalog.cardinality(requested_target_kinds) <> pg_catalog.cardinality(requested_target_ids)
       OR pg_catalog.cardinality(requested_target_kinds) NOT BETWEEN 1 AND 1000
       OR EXISTS (
           SELECT 1 FROM pg_catalog.unnest(requested_target_kinds) requested(kind)
            WHERE requested.kind NOT IN (
                'personal_archive', 'muc_archive', 'offline_message', 'report_evidence',
                'personal_archive_owner', 'muc_archive_room',
                'offline_message_recipient', 'report_evidence_report'))
       OR (SELECT pg_catalog.count(DISTINCT (target.kind, target.id))
             FROM unnest(requested_target_kinds, requested_target_ids) target(kind, id))
          <> pg_catalog.cardinality(requested_target_kinds) THEN
        RETURN NULL;
    END IF;
    -- Only an enabled administrator takes the barriers below.
    IF NOT EXISTS (
        SELECT 1 FROM users account
         WHERE account.id = requested_actor AND account.is_admin AND NOT account.is_disabled
    ) THEN
        RETURN 'forbidden';
    END IF;
    -- A controlled scope takes the SHARE barrier on its data table through
    -- the reviewed administrator-only barrier capabilities (migrations 0201,
    -- 0202 and 0208), in the order the runtime has always used and before any
    -- row lock, so a concurrent cleanup either finishes before the hold
    -- begins or observes the committed scope.
    IF 'personal_archive_owner' = ANY (requested_target_kinds)
       AND northstar_personal_archive_lock_table_share(requested_actor) IS NOT TRUE THEN
        RETURN 'forbidden';
    END IF;
    IF 'muc_archive_room' = ANY (requested_target_kinds)
       AND northstar_muc_archive_lock_table_share(requested_actor) IS NOT TRUE THEN
        RETURN 'forbidden';
    END IF;
    IF 'offline_message_recipient' = ANY (requested_target_kinds)
       AND northstar_offline_messages_lock_table_share(requested_actor) IS NOT TRUE THEN
        RETURN 'forbidden';
    END IF;
    IF 'report_evidence_report' = ANY (requested_target_kinds)
       AND northstar_abuse_report_evidence_lock_table_share(requested_actor) IS NOT TRUE THEN
        RETURN 'forbidden';
    END IF;
    -- The actor stays an enabled administrator until the hold commits.
    PERFORM 1 FROM users account
      WHERE account.id = requested_actor AND account.is_admin AND NOT account.is_disabled
      FOR SHARE;
    IF NOT FOUND THEN
        RETURN 'forbidden';
    END IF;
    BEGIN
        INSERT INTO legal_holds(
            id, title, authority_reference, reason, created_by, created_request_id)
        VALUES (
            requested_hold, pg_catalog.btrim(requested_title),
            pg_catalog.btrim(requested_authority_reference),
            pg_catalog.btrim(requested_reason), requested_actor, requested_request)
        ON CONFLICT (created_request_id) DO NOTHING;
        IF NOT FOUND THEN
            RETURN 'conflict';
        END IF;
        FOR target_position IN 1 .. pg_catalog.cardinality(requested_target_kinds) LOOP
            target_kind := requested_target_kinds[target_position];
            target_id := requested_target_ids[target_position];
            -- Every row and subject is locked through the capability the
            -- runtime used before this migration (migrations 0162, 0197,
            -- 0198, 0202 and 0208), so the lock strengths stay the same.
            IF target_kind = 'personal_archive' THEN
                INSERT INTO legal_hold_personal_archives(
                    hold_id, archive_id, owner_id, encrypted, record_created_at)
                SELECT requested_hold, locked.id, locked.owner_id,
                       locked.encrypted, locked.created_at
                  FROM northstar_personal_archive_lock_record(target_id) locked;
            ELSIF target_kind = 'muc_archive' THEN
                INSERT INTO legal_hold_muc_archives(
                    hold_id, message_id, room_id, encrypted, record_created_at)
                SELECT requested_hold, locked.id, locked.room_id,
                       locked.encrypted, locked.created_at
                  FROM northstar_muc_archive_lock_record(target_id) locked;
            ELSIF target_kind = 'offline_message' THEN
                INSERT INTO legal_hold_offline_messages(
                    hold_id, message_id, recipient_id, encrypted, record_created_at)
                SELECT requested_hold, locked.id, locked.recipient_id,
                       locked.encrypted, locked.created_at
                  FROM northstar_offline_message_lock_record(target_id) locked;
            ELSIF target_kind = 'report_evidence' THEN
                INSERT INTO legal_hold_report_evidence(
                    hold_id, evidence_id, report_id, encrypted, record_created_at)
                SELECT requested_hold, locked.id, locked.report_id,
                       locked.encrypted, locked.created_at
                  FROM northstar_abuse_report_evidence_lock_record(target_id) locked;
            ELSIF target_kind IN ('personal_archive_owner', 'offline_message_recipient') THEN
                INSERT INTO legal_hold_scopes(hold_id, scope_type, subject_id)
                SELECT requested_hold, target_kind, locked.id
                  FROM northstar_lock_user_rows_key_share(ARRAY[target_id]) locked;
            ELSIF target_kind = 'muc_archive_room' THEN
                INSERT INTO legal_hold_scopes(hold_id, scope_type, subject_id)
                SELECT requested_hold, target_kind, locked.id
                  FROM northstar_muc_room_key_share(target_id) locked;
            ELSE
                INSERT INTO legal_hold_scopes(hold_id, scope_type, subject_id)
                SELECT requested_hold, target_kind, locked.id
                  FROM northstar_abuse_report_key_share(target_id) locked;
            END IF;
            IF NOT FOUND THEN
                -- Undo the hold and every earlier target.
                RAISE EXCEPTION USING ERRCODE = 'P0002';
            END IF;
        END LOOP;
    EXCEPTION
        WHEN no_data_found THEN
            RETURN 'not_found';
    END;
    RETURN 'created';
END;
$northstar_legal_hold_create$;

DO $pin_legal_hold_retention_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'legal hold and retention capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_user_retention_policy_apply(uuid,uuid,int4,int4,int4,int8,int8,int8)',
        'northstar_legal_hold_create(uuid,uuid,text,text,text,uuid,text[],uuid[])'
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
$pin_legal_hold_retention_capabilities$;
