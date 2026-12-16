-- Move governance export leases and legal hold export display cutoffs behind
-- capabilities (database role split, governance slice two), and serialize
-- account retention policy writers (fix forward for migration 0209, below).
--
-- Runtime opened, locked and completed the snapshot leases of the paginated
-- audit and legal hold exports, and wrote the display cutoff of a V3 legal
-- hold export, with arbitrary SQL. A caller with arbitrary runtime SQL could
-- open a lease for a hold or audit range without an administrator or without
-- the writer barrier that makes its snapshot stable, fence hold release and
-- payload cleanup for fifteen minutes with a lease nobody exports, or lock
-- and complete another administrator's export.
--
-- Every write and every row lock on governance_export_leases and
-- legal_hold_export_display_cutoffs now goes through one of the SECURITY
-- DEFINER capabilities below, owned by the migration role, with search_path
-- pinned and EXECUTE granted only to runtime by the capability manifest.
-- Runtime keeps SELECT on both tables and loses INSERT, UPDATE and DELETE.
-- Bounded cleanup keeps its existing capability,
-- northstar_purge_governance_export_leases.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an empty
-- set for a table result); an authority or precondition failure returns FALSE
-- (an empty set for a table result).
--
-- Invariants the capabilities add over the statements they replace:
--   * a lease is opened only by an enabled administrator, and only after the
--     same writer barriers the runtime took: the audit_log SHARE barrier
--     under the initial-exporter advisory lock, and for a legal hold the
--     SHARE barriers of migrations 0201, 0202 and 0208 in their table order;
--   * snapshot time, high-water mark, display cutoff and expiry are chosen by
--     the database, so a caller cannot backdate a snapshot or stretch a lease;
--   * a legal hold lease exists only for an active hold and always has its
--     display cutoff;
--   * only the administrator who opened a lease locks or completes it.

CREATE FUNCTION northstar_governance_export_lease_lock(
    requested_actor UUID,
    requested_export UUID,
    requested_kind TEXT
) RETURNS TABLE(
    lease_hold_id UUID,
    lease_filter_start TIMESTAMPTZ,
    lease_filter_end TIMESTAMPTZ,
    lease_snapshot_at TIMESTAMPTZ,
    lease_snapshot_max_id BIGINT,
    lease_expires_at TIMESTAMPTZ,
    lease_completed_at TIMESTAMPTZ,
    lease_max_display_sequence BIGINT
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_governance_export_lease_lock$
BEGIN
    IF requested_actor IS NULL OR requested_export IS NULL
       OR requested_kind IS NULL OR requested_kind NOT IN ('audit','legal_hold') THEN
        RETURN;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM users account
         WHERE account.id = requested_actor AND account.is_admin AND NOT account.is_disabled
    ) THEN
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
    requested_lease_seconds INTEGER
) RETURNS TABLE(
    lease_snapshot_at TIMESTAMPTZ,
    lease_snapshot_max_id BIGINT,
    lease_expires_at TIMESTAMPTZ
)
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
    IF NOT EXISTS (
        SELECT 1 FROM users account
         WHERE account.id = requested_actor AND account.is_admin AND NOT account.is_disabled
    ) THEN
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
    requested_lease_seconds INTEGER
) RETURNS TABLE(
    lease_snapshot_at TIMESTAMPTZ,
    lease_expires_at TIMESTAMPTZ,
    lease_max_display_sequence BIGINT
)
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
    IF NOT EXISTS (
        SELECT 1 FROM users account
         WHERE account.id = requested_actor AND account.is_admin AND NOT account.is_disabled
    ) THEN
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
    requested_kind TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_governance_export_lease_complete$
BEGIN
    IF requested_actor IS NULL OR requested_export IS NULL
       OR requested_kind IS NULL OR requested_kind NOT IN ('audit','legal_hold') THEN
        RETURN NULL;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM users account
         WHERE account.id = requested_actor AND account.is_admin AND NOT account.is_disabled
    ) THEN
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

-- Fix forward for migration 0209: northstar_user_retention_policy_apply read
-- the old policy FOR UPDATE, which locks nothing while the account has no
-- policy row. An administrator setting 365 days and the account itself
-- setting 400 days at the same time both compared against "no row" (no
-- ceiling), so the account's later commit replaced the administrator's value
-- and a non-administrator lengthened its own retention. The replacement takes
-- a transaction advisory lock keyed on the account before it reads the old
-- values; everything else is unchanged.
CREATE OR REPLACE FUNCTION northstar_user_retention_policy_apply(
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

DO $pin_governance_export_lease_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'governance export lease capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_governance_export_lease_lock(uuid,uuid,text)',
        'northstar_audit_export_lease_open(uuid,uuid,timestamptz,timestamptz,int4)',
        'northstar_legal_hold_export_lease_open(uuid,uuid,uuid,int4)',
        'northstar_governance_export_lease_complete(uuid,uuid,text)',
        'northstar_user_retention_policy_apply(uuid,uuid,int4,int4,int4,int8,int8,int8)'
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
$pin_governance_export_lease_capabilities$;
