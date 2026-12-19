-- Bind the REST administrator and account-owner capabilities to the
-- caller's own API session bearer (ARCH-DB-ROLE, administrator actor slice
-- one).
--
-- Migrations 0201, 0202, 0209 and 0210 made these capabilities act only for
-- an enabled administrator (or, for the two retention policies, for the
-- account itself or a room owner), but they compared only the actor UUID
-- the caller passed. Runtime can SELECT users and read every
-- administrator's id, so arbitrary runtime SQL could clear the offline
-- queue, create or release a legal hold, open a governance export or change
-- a retention policy in an administrator's name.
--
-- Every entry point of these capabilities is a REST request that already
-- presents the actor's bearer token. The capabilities below now take that
-- bearer as their last argument. A private helper hashes it with SHA-256
-- (the BearerDigest of migration 0174), locks the actor's users row FOR KEY
-- SHARE while it is enabled (and an administrator where required), then
-- locks the matching api_sessions row FOR SHARE while it belongs to the
-- actor and has not expired. Runtime can read api_sessions.token_hash but
-- never the bearer behind it, so it can no longer act for an account
-- without one of that account's live sessions. Both locks are held until
-- commit: a concurrent logout, password change, session revocation,
-- disable or administrator demotion either commits first and the call is
-- refused, or waits for this transaction.
--
-- The runtime already takes the same users -> api_sessions locks when it
-- authorizes the request at the start of the transaction, so the helper
-- adds no new lock order. The previous signatures are dropped; apart from
-- the session check the bodies are unchanged.

CREATE FUNCTION northstar_api_session_bind_actor(
    requested_actor UUID,
    presented_bearer TEXT,
    require_admin BOOLEAN
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_session_bind_actor$
BEGIN
    IF requested_actor IS NULL OR presented_bearer IS NULL OR require_admin IS NULL
       OR pg_catalog.octet_length(presented_bearer) <> 64
       OR presented_bearer !~ '^[0-9A-Za-z]{64}$' THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM users account
     WHERE account.id = requested_actor
       AND NOT account.is_disabled
       AND (account.is_admin OR NOT require_admin)
       FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM api_sessions session
     WHERE session.token_hash
           = pg_catalog.sha256(pg_catalog.convert_to(presented_bearer, 'UTF8'))
       AND session.user_id = requested_actor
       AND session.expires_at > pg_catalog.clock_timestamp()
       FOR SHARE;
    RETURN FOUND;
END;
$northstar_api_session_bind_actor$;

DROP FUNCTION northstar_legal_hold_create(UUID, UUID, TEXT, TEXT, TEXT, UUID, TEXT[], UUID[]);
DROP FUNCTION northstar_release_legal_hold(UUID, UUID, TEXT, UUID);
DROP FUNCTION northstar_lock_legal_hold_export(UUID, UUID, BOOLEAN);
DROP FUNCTION northstar_governance_export_lease_lock(UUID, UUID, TEXT);
DROP FUNCTION northstar_audit_export_lease_open(UUID, UUID, TIMESTAMPTZ, TIMESTAMPTZ, INTEGER);
DROP FUNCTION northstar_legal_hold_export_lease_open(UUID, UUID, UUID, INTEGER);
DROP FUNCTION northstar_governance_export_lease_complete(UUID, UUID, TEXT);
DROP FUNCTION northstar_offline_messages_clear(UUID);
DROP FUNCTION northstar_muc_retention_policy_apply(UUID, UUID, INTEGER, BIGINT);
DROP FUNCTION northstar_user_retention_policy_apply(UUID, UUID, INTEGER, INTEGER, INTEGER, BIGINT, BIGINT, BIGINT);

CREATE FUNCTION northstar_legal_hold_create(
    requested_actor UUID,
    requested_hold UUID,
    requested_title TEXT,
    requested_authority_reference TEXT,
    requested_reason TEXT,
    requested_request UUID,
    requested_target_kinds TEXT[],
    requested_target_ids UUID[],
    presented_bearer TEXT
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
    -- Only an enabled administrator presenting one of their own live API
    -- sessions takes the barriers below.
    IF NOT northstar_api_session_bind_actor(requested_actor, presented_bearer, TRUE) THEN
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

CREATE FUNCTION northstar_release_legal_hold(
    requested_actor_id UUID,
    requested_hold_id UUID,
    requested_reason TEXT,
    requested_request_id UUID,
    presented_bearer TEXT
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_release_legal_hold$
DECLARE
    actor_allowed BOOLEAN;
    existing_released_at TIMESTAMPTZ;
    existing_request_id UUID;
BEGIN
    IF requested_reason IS NULL
       OR btrim(requested_reason)=''
       OR octet_length(btrim(requested_reason))>16384 THEN
        RETURN 'invalid';
    END IF;

    IF NOT northstar_api_session_bind_actor(requested_actor_id, presented_bearer, TRUE) THEN
        RETURN 'forbidden';
    END IF;
    SELECT account.is_admin AND NOT account.is_disabled
      INTO actor_allowed
      FROM users account
     WHERE account.id=requested_actor_id
     FOR SHARE;
    IF COALESCE(actor_allowed,FALSE)=FALSE THEN
        RETURN 'forbidden';
    END IF;

    SELECT hold.released_at,hold.released_request_id
      INTO existing_released_at,existing_request_id
      FROM legal_holds hold
     WHERE hold.id=requested_hold_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'not_found';
    END IF;
    IF existing_released_at IS NOT NULL THEN
        IF existing_request_id=requested_request_id THEN
            RETURN 'replayed';
        END IF;
        RETURN 'conflict';
    END IF;
    IF EXISTS (
        SELECT 1 FROM governance_export_leases lease
         WHERE lease.export_kind='legal_hold'
           AND lease.hold_id=requested_hold_id
           AND lease.completed_at IS NULL
           AND lease.expires_at>clock_timestamp()
    ) THEN
        RETURN 'conflict';
    END IF;

    UPDATE legal_holds
       SET released_by=requested_actor_id,
           released_request_id=requested_request_id,
           released_at=clock_timestamp(),
           release_reason=btrim(requested_reason)
     WHERE id=requested_hold_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'legal hold disappeared while locked' USING ERRCODE='40001';
    END IF;
    INSERT INTO audit_log(actor_id,action,target,details,request_id)
    VALUES(
        requested_actor_id,
        'data.legal_hold.release',
        requested_hold_id::TEXT,
        pg_catalog.jsonb_build_object('reason',btrim(requested_reason)),
        requested_request_id
    );
    RETURN 'released';
END;
$northstar_release_legal_hold$;

CREATE FUNCTION northstar_lock_legal_hold_export(
    requested_actor UUID,
    requested_hold UUID,
    first_page BOOLEAN,
    presented_bearer TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_lock_legal_hold_export$
DECLARE
    released TIMESTAMPTZ;
BEGIN
    IF NOT northstar_api_session_bind_actor(requested_actor, presented_bearer, TRUE) THEN
        RETURN FALSE;
    END IF;
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'legal hold export requires READ COMMITTED' USING ERRCODE='25000';
    END IF;
    SELECT released_at INTO released FROM legal_holds
     WHERE id=requested_hold FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    IF first_page AND released IS NULL THEN
        LOCK TABLE mix_source_retractions IN SHARE MODE;
    END IF;
    RETURN TRUE;
END;
$northstar_lock_legal_hold_export$;

CREATE FUNCTION northstar_governance_export_lease_lock(
    requested_actor UUID,
    requested_export UUID,
    requested_kind TEXT,
    presented_bearer TEXT
) RETURNS TABLE(lease_hold_id UUID, lease_filter_start TIMESTAMPTZ, lease_filter_end TIMESTAMPTZ, lease_snapshot_at TIMESTAMPTZ, lease_snapshot_max_id BIGINT, lease_expires_at TIMESTAMPTZ, lease_completed_at TIMESTAMPTZ, lease_max_display_sequence BIGINT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_governance_export_lease_lock$
BEGIN
    IF requested_actor IS NULL OR requested_export IS NULL
       OR requested_kind IS NULL OR requested_kind NOT IN ('audit','legal_hold') THEN
        RETURN;
    END IF;
    IF NOT northstar_api_session_bind_actor(requested_actor, presented_bearer, TRUE) THEN
        RETURN;
    END IF;
    -- The row lock the runtime took on a continuation page, limited to the
    -- administrator who opened the lease.
    RETURN QUERY
    SELECT lease.hold_id, lease.filter_start, lease.filter_end, lease.snapshot_at,
           lease.snapshot_max_id, lease.expires_at, lease.completed_at,
           (SELECT cutoff.max_display_sequence
              FROM legal_hold_export_display_cutoffs cutoff
             WHERE cutoff.export_id = lease.id)
      FROM governance_export_leases lease
     WHERE lease.id = requested_export
       AND lease.export_kind = requested_kind
       AND lease.actor_id = requested_actor
       FOR UPDATE OF lease;
END;
$northstar_governance_export_lease_lock$;

CREATE FUNCTION northstar_audit_export_lease_open(
    requested_actor UUID,
    requested_export UUID,
    requested_start TIMESTAMPTZ,
    requested_end TIMESTAMPTZ,
    requested_lease_seconds INTEGER,
    presented_bearer TEXT
) RETURNS TABLE(lease_snapshot_at TIMESTAMPTZ, lease_snapshot_max_id BIGINT, lease_expires_at TIMESTAMPTZ)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_audit_export_lease_open$
DECLARE
    opened_at TIMESTAMPTZ;
    high_water BIGINT;
BEGIN
    IF requested_actor IS NULL OR requested_export IS NULL
       OR requested_lease_seconds IS NULL
       OR requested_lease_seconds NOT BETWEEN 1 AND 900
       OR (requested_start IS NOT NULL AND requested_end IS NOT NULL
           AND requested_start >= requested_end) THEN
        RETURN;
    END IF;
    IF NOT northstar_api_session_bind_actor(requested_actor, presented_bearer, TRUE) THEN
        RETURN;
    END IF;
    -- Same order as the runtime: serialize initial exporters, then take the
    -- audit_log SHARE barrier of migration 0201, so two compatible SHARE
    -- holders never deadlock while each appends its access event.
    PERFORM pg_catalog.pg_advisory_xact_lock(1314079572, 2);
    IF northstar_audit_log_lock_table_share(requested_actor) IS NOT TRUE THEN
        RETURN;
    END IF;
    opened_at := pg_catalog.clock_timestamp();
    SELECT COALESCE(MAX(entry.id), 0)::BIGINT INTO high_water
      FROM audit_log entry
     WHERE (requested_start IS NULL OR entry.created_at >= requested_start)
       AND (requested_end IS NULL OR entry.created_at < requested_end);
    INSERT INTO governance_export_leases(
        id, export_kind, actor_id, filter_start, filter_end, snapshot_at,
        snapshot_max_id, expires_at
    ) VALUES (
        requested_export, 'audit', requested_actor, requested_start, requested_end,
        opened_at, high_water,
        opened_at + pg_catalog.make_interval(secs => requested_lease_seconds)
    );
    RETURN QUERY SELECT opened_at, high_water,
        opened_at + pg_catalog.make_interval(secs => requested_lease_seconds);
END;
$northstar_audit_export_lease_open$;

CREATE FUNCTION northstar_legal_hold_export_lease_open(
    requested_actor UUID,
    requested_hold UUID,
    requested_export UUID,
    requested_lease_seconds INTEGER,
    presented_bearer TEXT
) RETURNS TABLE(lease_snapshot_at TIMESTAMPTZ, lease_expires_at TIMESTAMPTZ, lease_max_display_sequence BIGINT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_legal_hold_export_lease_open$
DECLARE
    hold_released TIMESTAMPTZ;
    display_cutoff BIGINT;
    opened_at TIMESTAMPTZ;
BEGIN
    IF requested_actor IS NULL OR requested_hold IS NULL OR requested_export IS NULL
       OR requested_lease_seconds IS NULL
       OR requested_lease_seconds NOT BETWEEN 1 AND 900 THEN
        RETURN;
    END IF;
    IF NOT northstar_api_session_bind_actor(requested_actor, presented_bearer, TRUE) THEN
        RETURN;
    END IF;
    -- The caller already holds this header lock from
    -- northstar_lock_legal_hold_export; taking it again here waits for
    -- nothing and keeps release out until the lease commits.
    SELECT hold.released_at INTO hold_released
      FROM legal_holds hold
     WHERE hold.id = requested_hold
       FOR UPDATE;
    IF NOT FOUND OR hold_released IS NOT NULL THEN
        RETURN;
    END IF;
    -- The barrier closes the backdated uncommitted row window: every
    -- pre-cutoff writer commits before the snapshot time. Same order as one
    -- LOCK TABLE list, through the capabilities of 0201, 0202 and 0208.
    IF northstar_personal_archive_lock_table_share(requested_actor) IS NOT TRUE
       OR northstar_muc_archive_lock_table_share(requested_actor) IS NOT TRUE
       OR northstar_offline_messages_lock_table_share(requested_actor) IS NOT TRUE
       OR northstar_abuse_report_evidence_lock_table_share(requested_actor) IS NOT TRUE THEN
        RETURN;
    END IF;
    SELECT CASE WHEN display_seq.is_called THEN display_seq.last_value ELSE 0 END
      INTO display_cutoff
      FROM archive_display_change_seq display_seq;
    opened_at := pg_catalog.clock_timestamp();
    INSERT INTO governance_export_leases(
        id, export_kind, actor_id, hold_id, snapshot_at, expires_at
    ) VALUES (
        requested_export, 'legal_hold', requested_actor, requested_hold, opened_at,
        opened_at + pg_catalog.make_interval(secs => requested_lease_seconds)
    );
    INSERT INTO legal_hold_export_display_cutoffs(export_id, max_display_sequence)
    VALUES (requested_export, display_cutoff);
    RETURN QUERY SELECT opened_at,
        opened_at + pg_catalog.make_interval(secs => requested_lease_seconds),
        display_cutoff;
END;
$northstar_legal_hold_export_lease_open$;

CREATE FUNCTION northstar_governance_export_lease_complete(
    requested_actor UUID,
    requested_export UUID,
    requested_kind TEXT,
    presented_bearer TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_governance_export_lease_complete$
BEGIN
    IF requested_actor IS NULL OR requested_export IS NULL
       OR requested_kind IS NULL OR requested_kind NOT IN ('audit','legal_hold') THEN
        RETURN NULL;
    END IF;
    IF NOT northstar_api_session_bind_actor(requested_actor, presented_bearer, TRUE) THEN
        RETURN FALSE;
    END IF;
    UPDATE governance_export_leases lease
       SET completed_at = pg_catalog.clock_timestamp()
     WHERE lease.id = requested_export
       AND lease.export_kind = requested_kind
       AND lease.actor_id = requested_actor
       AND lease.completed_at IS NULL
       AND lease.expires_at > pg_catalog.clock_timestamp();
    RETURN FOUND;
END;
$northstar_governance_export_lease_complete$;

CREATE FUNCTION northstar_offline_messages_clear(
    requested_actor UUID,
    presented_bearer TEXT,
    OUT authorized BOOLEAN,
    OUT removed BIGINT
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_messages_clear$
BEGIN
    IF requested_actor IS NULL THEN
        RETURN;
    END IF;
    IF NOT northstar_api_session_bind_actor(requested_actor, presented_bearer, TRUE) THEN
        authorized := FALSE;
        removed := 0;
        RETURN;
    END IF;
    DELETE FROM offline_messages;
    GET DIAGNOSTICS removed = ROW_COUNT;
    authorized := TRUE;
END;
$northstar_offline_messages_clear$;

CREATE FUNCTION northstar_muc_retention_policy_apply(
    requested_actor UUID,
    requested_room UUID,
    requested_days INTEGER,
    global_days BIGINT,
    presented_bearer TEXT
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
    -- The actor is an enabled account presenting one of its own live API
    -- sessions; the helper locks the account FOR KEY SHARE and the session
    -- FOR SHARE until commit.
    IF NOT northstar_api_session_bind_actor(requested_actor, presented_bearer, FALSE) THEN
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

CREATE FUNCTION northstar_user_retention_policy_apply(
    requested_actor UUID,
    requested_user UUID,
    requested_personal_mam_days INTEGER,
    requested_offline_message_days INTEGER,
    requested_moderation_evidence_days INTEGER,
    limit_personal_mam_days BIGINT,
    limit_offline_message_days BIGINT,
    limit_moderation_evidence_days BIGINT,
    presented_bearer TEXT
) RETURNS TABLE(outcome TEXT, previous_personal_mam_days INTEGER, previous_offline_message_days INTEGER, previous_moderation_evidence_days INTEGER)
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
    -- The actor is an enabled account presenting one of its own live API
    -- sessions. The helper locks the actor FOR KEY SHARE and the session FOR
    -- SHARE; the runtime already holds both locks from authorizing the
    -- request, so taking them first adds no new lock order.
    IF NOT northstar_api_session_bind_actor(requested_actor, presented_bearer, FALSE) THEN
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
    -- FOR UPDATE below locks nothing while the account has no policy row,
    -- so two writers would both compare against "no row" and the later
    -- commit would win. Serialize every writer of this account's policy
    -- before the old values are read.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('user_retention_policy:' || requested_user::TEXT, 0)
    );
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

DO $pin_admin_session_bearer_binding$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'administrator session binding requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_api_session_bind_actor(uuid,text,bool)',
        'northstar_legal_hold_create(uuid,uuid,text,text,text,uuid,text[],uuid[],text)',
        'northstar_release_legal_hold(uuid,uuid,text,uuid,text)',
        'northstar_lock_legal_hold_export(uuid,uuid,bool,text)',
        'northstar_governance_export_lease_lock(uuid,uuid,text,text)',
        'northstar_audit_export_lease_open(uuid,uuid,timestamptz,timestamptz,int4,text)',
        'northstar_legal_hold_export_lease_open(uuid,uuid,uuid,int4,text)',
        'northstar_governance_export_lease_complete(uuid,uuid,text,text)',
        'northstar_offline_messages_clear(uuid,text)',
        'northstar_muc_retention_policy_apply(uuid,uuid,int4,int8,text)',
        'northstar_user_retention_policy_apply(uuid,uuid,int4,int4,int4,int8,int8,int8,text)'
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
$pin_admin_session_bearer_binding$;
