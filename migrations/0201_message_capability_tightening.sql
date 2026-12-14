-- Tighten three message capabilities a caller with arbitrary runtime SQL
-- could still misuse.
--
-- 1. Retention deletes took the cutoff the caller passed. A runtime caller
--    could pass 'infinity' (or any future instant) and empty the personal
--    archive or the offline queue of every unheld row, and a negative
--    default_days did the same to one recipient's queue. The global cutoff
--    is now clamped to at least one day before the database clock, the
--    policy instant to the database clock, and default_days must be 0 (no
--    default) or 1..36500. The callable identities, bounds and errors are
--    otherwise unchanged; personal retraction intents already expire on the
--    database clock.
--
-- 2. The administrator's offline queue clear and the three SHARE table
--    barriers used by legal-hold creation, held-record export and audit
--    export ran for any runtime caller. Each now takes the acting user and
--    acts only for an enabled administrator: invalid input returns NULL, a
--    caller that is not one returns FALSE and takes no lock. These paths are
--    REST administration only; no XEP-0133 claim reaches them. The old
--    signatures are dropped. The ROW EXCLUSIVE barriers stay unchanged:
--    ordinary writers need them and they only wait for the SHARE holders.
--
-- 3. Runtime inserted personal archive display overlays itself, so it could
--    attach an arbitrary overlay to any row. One capability now locks the
--    original row, re-reads it in a new statement (a new snapshot sees holds
--    and overlays committed while it waited), and then writes the overlay
--    for a held row or rewrites the stanza of an unheld one. It returns
--    'replaced', 'overlay' or 'missing'; invalid input returns NULL. The
--    separate lock and replace capabilities are dropped and runtime loses
--    INSERT on personal_archive_display_changes. The MUC overlay table moves
--    with the MUC slice.

CREATE OR REPLACE FUNCTION northstar_personal_archive_expire_before(
    cutoff TIMESTAMPTZ,
    batch_limit BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_archive_expire_before$
DECLARE
    effective_cutoff TIMESTAMPTZ;
    expired_count BIGINT;
BEGIN
    IF cutoff IS NULL OR batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION 'personal archive retention arguments are invalid' USING ERRCODE = '22023';
    END IF;
    -- A caller may only lengthen retention, never reach the last day.
    effective_cutoff := LEAST(cutoff, pg_catalog.clock_timestamp() - INTERVAL '1 day');
    WITH expired AS MATERIALIZED (
        SELECT archive.id FROM message_archive archive
         WHERE archive.created_at < effective_cutoff
           AND NOT EXISTS (
               SELECT 1 FROM legal_holds hold
                WHERE hold.released_at IS NULL AND (
                    EXISTS (SELECT 1 FROM legal_hold_personal_archives link
                             WHERE link.hold_id=hold.id AND link.archive_id=archive.id)
                    OR EXISTS (SELECT 1 FROM legal_hold_scopes scope_link
                               WHERE scope_link.hold_id=hold.id
                                 AND scope_link.scope_type='personal_archive_owner'
                                 AND scope_link.subject_id=archive.owner_id)
                )
           )
         ORDER BY archive.created_at, archive.id
         LIMIT batch_limit
           FOR UPDATE OF archive SKIP LOCKED
    )
    DELETE FROM message_archive AS archive
     USING expired
     WHERE archive.id = expired.id;
    GET DIAGNOSTICS expired_count = ROW_COUNT;
    RETURN expired_count;
END;
$northstar_personal_archive_expire_before$;

CREATE OR REPLACE FUNCTION northstar_personal_archive_expire_by_policy(
    policy_now TIMESTAMPTZ,
    default_days BIGINT,
    batch_limit BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_archive_expire_by_policy$
DECLARE
    effective_now TIMESTAMPTZ;
    expired_count BIGINT;
BEGIN
    IF policy_now IS NULL OR default_days IS NULL OR default_days NOT BETWEEN 0 AND 36500
       OR batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION 'personal archive retention arguments are invalid' USING ERRCODE = '22023';
    END IF;
    -- Every effective period is at least one day, so the cutoff stays at
    -- least one day before the database clock.
    effective_now := LEAST(policy_now, pg_catalog.clock_timestamp());
    WITH expired AS MATERIALIZED (
        SELECT archive.id
          FROM message_archive archive
          LEFT JOIN user_retention_policies policy
            ON policy.user_id=archive.owner_id
         WHERE COALESCE(policy.personal_mam_days,NULLIF(default_days,0)) IS NOT NULL
           AND archive.created_at < effective_now-(
               COALESCE(policy.personal_mam_days,NULLIF(default_days,0))::BIGINT
               * INTERVAL '1 day')
           AND NOT EXISTS (
               SELECT 1 FROM legal_holds hold
                WHERE hold.released_at IS NULL AND (
                    EXISTS (SELECT 1 FROM legal_hold_personal_archives link
                             WHERE link.hold_id=hold.id AND link.archive_id=archive.id)
                    OR EXISTS (SELECT 1 FROM legal_hold_scopes scope_link
                               WHERE scope_link.hold_id=hold.id
                                 AND scope_link.scope_type='personal_archive_owner'
                                 AND scope_link.subject_id=archive.owner_id)
                )
           )
         ORDER BY archive.created_at,archive.id LIMIT batch_limit
           FOR UPDATE OF archive SKIP LOCKED
    )
    DELETE FROM message_archive archive USING expired
     WHERE archive.id=expired.id;
    GET DIAGNOSTICS expired_count = ROW_COUNT;
    RETURN expired_count;
END;
$northstar_personal_archive_expire_by_policy$;

CREATE OR REPLACE FUNCTION northstar_offline_messages_expire_before(
    cutoff TIMESTAMPTZ,
    batch_limit BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_messages_expire_before$
DECLARE
    effective_cutoff TIMESTAMPTZ;
    expired_count BIGINT;
BEGIN
    IF cutoff IS NULL OR batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION 'offline retention arguments are invalid' USING ERRCODE = '22023';
    END IF;
    -- A caller may only lengthen retention, never reach the last day.
    effective_cutoff := LEAST(cutoff, pg_catalog.clock_timestamp() - INTERVAL '1 day');
    WITH expired AS MATERIALIZED (
        SELECT message.id FROM offline_messages message
         WHERE message.created_at < effective_cutoff
           AND (message.delivery_claim_id IS NULL
                OR message.delivery_claim_expires_at<=pg_catalog.clock_timestamp())
           AND NOT EXISTS (
               SELECT 1 FROM sm_resume_stanzas sm
                WHERE sm.delivery_message_id=message.id
           )
           AND NOT EXISTS (
               SELECT 1 FROM bosh_delivery_fences bosh
                WHERE bosh.message_id=message.id
           )
           AND NOT EXISTS (
               SELECT 1 FROM legal_holds hold
                WHERE hold.released_at IS NULL AND (
                    EXISTS (SELECT 1 FROM legal_hold_offline_messages link
                             WHERE link.hold_id=hold.id AND link.message_id=message.id)
                    OR EXISTS (SELECT 1 FROM legal_hold_scopes scope_link
                               WHERE scope_link.hold_id=hold.id
                                 AND scope_link.scope_type='offline_message_recipient'
                                 AND scope_link.subject_id=message.recipient_id)
                )
           )
         ORDER BY message.created_at, message.id
         LIMIT batch_limit
           FOR UPDATE OF message SKIP LOCKED
    )
    DELETE FROM offline_messages AS message
     USING expired
     WHERE message.id = expired.id;
    GET DIAGNOSTICS expired_count = ROW_COUNT;
    RETURN expired_count;
END;
$northstar_offline_messages_expire_before$;

CREATE OR REPLACE FUNCTION northstar_offline_messages_expire_by_policy(
    policy_now TIMESTAMPTZ,
    default_days BIGINT,
    batch_limit BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_messages_expire_by_policy$
DECLARE
    effective_now TIMESTAMPTZ;
    expired_count BIGINT;
BEGIN
    IF policy_now IS NULL OR default_days IS NULL OR default_days NOT BETWEEN 0 AND 36500
       OR batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION 'offline retention arguments are invalid' USING ERRCODE = '22023';
    END IF;
    -- Every effective period is at least one day, so the cutoff stays at
    -- least one day before the database clock.
    effective_now := LEAST(policy_now, pg_catalog.clock_timestamp());
    WITH expired AS MATERIALIZED (
        SELECT message.id
          FROM offline_messages message
          LEFT JOIN user_retention_policies policy
            ON policy.user_id=message.recipient_id
         WHERE COALESCE(policy.offline_message_days,NULLIF(default_days,0)) IS NOT NULL
           AND message.created_at < effective_now-(
               COALESCE(policy.offline_message_days,NULLIF(default_days,0))::BIGINT
               * INTERVAL '1 day')
           AND (message.delivery_claim_id IS NULL
                OR message.delivery_claim_expires_at<=pg_catalog.clock_timestamp())
           AND NOT EXISTS (SELECT 1 FROM sm_resume_stanzas sm
                            WHERE sm.delivery_message_id=message.id)
           AND NOT EXISTS (SELECT 1 FROM bosh_delivery_fences bosh
                            WHERE bosh.message_id=message.id)
           AND NOT EXISTS (
               SELECT 1 FROM legal_holds hold
                WHERE hold.released_at IS NULL AND (
                    EXISTS (SELECT 1 FROM legal_hold_offline_messages link
                             WHERE link.hold_id=hold.id AND link.message_id=message.id)
                    OR EXISTS (SELECT 1 FROM legal_hold_scopes scope_link
                               WHERE scope_link.hold_id=hold.id
                                 AND scope_link.scope_type='offline_message_recipient'
                                 AND scope_link.subject_id=message.recipient_id)
                )
           )
         ORDER BY message.created_at,message.id LIMIT batch_limit
           FOR UPDATE OF message SKIP LOCKED
    )
    DELETE FROM offline_messages message USING expired
     WHERE message.id=expired.id;
    GET DIAGNOSTICS expired_count = ROW_COUNT;
    RETURN expired_count;
END;
$northstar_offline_messages_expire_by_policy$;

CREATE OR REPLACE FUNCTION northstar_offline_message_expire_recipient(
    requested_recipient UUID,
    default_days BIGINT,
    batch_limit BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_message_expire_recipient$
DECLARE
    expired_count BIGINT;
BEGIN
    -- A negative default moved the cutoff into the future and emptied the
    -- recipient's queue; 0 still means "no default".
    IF requested_recipient IS NULL
       OR default_days IS NULL OR default_days NOT BETWEEN 0 AND 36500
       OR (batch_limit IS NOT NULL AND batch_limit NOT BETWEEN 1 AND 10000) THEN
        RAISE EXCEPTION 'offline recipient expiry arguments are invalid' USING ERRCODE = '22023';
    END IF;
    WITH expired AS MATERIALIZED (
        SELECT message.id FROM offline_messages message
         WHERE message.recipient_id=requested_recipient
           AND COALESCE(
               (SELECT retention.offline_message_days
                  FROM user_retention_policies retention
                 WHERE retention.user_id=requested_recipient),NULLIF(default_days,0)
           ) IS NOT NULL
           AND message.created_at < pg_catalog.clock_timestamp()-(
               COALESCE(
                   (SELECT retention.offline_message_days
                      FROM user_retention_policies retention
                     WHERE retention.user_id=requested_recipient),NULLIF(default_days,0)
               )::BIGINT*INTERVAL '1 day')
           AND (message.delivery_claim_id IS NULL
                OR message.delivery_claim_expires_at<=pg_catalog.clock_timestamp())
           AND NOT EXISTS (
               SELECT 1 FROM sm_resume_stanzas sm
                WHERE sm.delivery_message_id=message.id
           )
           AND NOT EXISTS (
               SELECT 1 FROM bosh_delivery_fences bosh
                WHERE bosh.message_id=message.id
           )
           AND NOT EXISTS (
               SELECT 1 FROM legal_holds hold
                WHERE hold.released_at IS NULL AND (
                    EXISTS (SELECT 1 FROM legal_hold_offline_messages link
                             WHERE link.hold_id=hold.id AND link.message_id=message.id)
                    OR EXISTS (SELECT 1 FROM legal_hold_scopes scope_link
                               WHERE scope_link.hold_id=hold.id
                                 AND scope_link.scope_type='offline_message_recipient'
                                 AND scope_link.subject_id=message.recipient_id)
                )
           )
         ORDER BY message.created_at,message.id
         LIMIT batch_limit
           FOR UPDATE OF message SKIP LOCKED
    )
    DELETE FROM offline_messages message USING expired
     WHERE message.id=expired.id;
    GET DIAGNOSTICS expired_count = ROW_COUNT;
    RETURN expired_count;
END;
$northstar_offline_message_expire_recipient$;

DROP FUNCTION northstar_offline_messages_clear();
DROP FUNCTION northstar_personal_archive_lock_table_share();
DROP FUNCTION northstar_offline_messages_lock_table_share();
DROP FUNCTION northstar_audit_log_lock_table_share();
DROP FUNCTION northstar_personal_archive_lock_original(UUID, UUID);
DROP FUNCTION northstar_personal_archive_replace_display(UUID, UUID, TEXT, TEXT);

-- The administrator's clear command. The caller has already checked, in the
-- same transaction, that no transport owns a row.
CREATE FUNCTION northstar_offline_messages_clear(
    requested_actor UUID,
    OUT authorized BOOLEAN,
    OUT removed BIGINT
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_messages_clear$
BEGIN
    IF requested_actor IS NULL THEN
        RETURN;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM users actor
         WHERE actor.id=requested_actor AND actor.is_admin AND NOT actor.is_disabled
    ) THEN
        authorized := FALSE;
        removed := 0;
        RETURN;
    END IF;
    DELETE FROM offline_messages;
    GET DIAGNOSTICS removed = ROW_COUNT;
    authorized := TRUE;
END;
$northstar_offline_messages_clear$;

CREATE FUNCTION northstar_personal_archive_lock_table_share(
    requested_actor UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_archive_lock_table_share$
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
    LOCK TABLE message_archive IN SHARE MODE;
    RETURN TRUE;
END;
$northstar_personal_archive_lock_table_share$;

CREATE FUNCTION northstar_offline_messages_lock_table_share(
    requested_actor UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_messages_lock_table_share$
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
    LOCK TABLE offline_messages IN SHARE MODE;
    RETURN TRUE;
END;
$northstar_offline_messages_lock_table_share$;

CREATE FUNCTION northstar_audit_log_lock_table_share(
    requested_actor UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_audit_log_lock_table_share$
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
    LOCK TABLE audit_log IN SHARE MODE;
    RETURN TRUE;
END;
$northstar_audit_log_lock_table_share$;

-- One personal display change. The caller holds ROW EXCLUSIVE on
-- message_archive (migration 0200), so legal-hold creation and the first
-- export page, which take SHARE, cannot interleave with it.
CREATE FUNCTION northstar_personal_archive_apply_display(
    requested_owner UUID,
    requested_archive UUID,
    expected_stanza TEXT,
    requested_display TEXT,
    requested_actor_bare_jid TEXT,
    requested_action TEXT
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_archive_apply_display$
DECLARE
    locked UUID;
    matches_original BOOLEAN;
    held BOOLEAN;
BEGIN
    IF requested_owner IS NULL OR requested_archive IS NULL OR expected_stanza IS NULL
       OR requested_display IS NULL OR requested_display = ''
       OR requested_actor_bare_jid IS NULL
       OR pg_catalog.octet_length(requested_actor_bare_jid) NOT BETWEEN 1 AND 3071
       OR requested_action IS NULL OR requested_action = '' THEN
        RETURN NULL;
    END IF;
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'personal display writes require READ COMMITTED' USING ERRCODE = '25000';
    END IF;
    SELECT archive.id INTO locked
      FROM message_archive archive
     WHERE archive.owner_id=requested_owner AND archive.id=requested_archive
       AND archive.source_stanza_id IS NULL
       FOR UPDATE;
    IF locked IS NULL THEN
        RETURN 'missing';
    END IF;
    -- A new statement takes a new snapshot: a waiter on the original row
    -- sees holds and overlays committed while it was waiting.
    SELECT archive.stanza=expected_stanza AND NOT EXISTS (
               SELECT 1 FROM personal_archive_display_changes display
                WHERE display.archive_id=archive.id
           ),
           EXISTS (
               SELECT 1 FROM legal_hold_personal_archives link
                 JOIN legal_holds hold ON hold.id=link.hold_id
                WHERE link.archive_id=archive.id AND hold.released_at IS NULL
           ) OR EXISTS (
               SELECT 1 FROM legal_hold_scopes scope_link
                 JOIN legal_holds hold ON hold.id=scope_link.hold_id
                WHERE scope_link.scope_type='personal_archive_owner'
                  AND scope_link.subject_id=archive.owner_id
                  AND hold.released_at IS NULL
           )
      INTO matches_original, held
      FROM message_archive archive
     WHERE archive.id=locked;
    IF NOT matches_original THEN
        RETURN 'missing';
    END IF;
    IF held THEN
        INSERT INTO personal_archive_display_changes
            (archive_id,display_stanza,change_kind,actor_bare_jid,action_id)
        VALUES (locked,requested_display,'personal_retraction',
                requested_actor_bare_jid,requested_action);
        RETURN 'overlay';
    END IF;
    UPDATE message_archive archive
       SET stanza=requested_display,encrypted=FALSE
     WHERE archive.id=locked;
    RETURN 'replaced';
END;
$northstar_personal_archive_apply_display$;

DO $pin_message_capability_tightening$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'message capability tightening requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_personal_archive_expire_before(timestamptz,int8)',
        'northstar_personal_archive_expire_by_policy(timestamptz,int8,int8)',
        'northstar_offline_messages_expire_before(timestamptz,int8)',
        'northstar_offline_messages_expire_by_policy(timestamptz,int8,int8)',
        'northstar_offline_message_expire_recipient(uuid,int8,int8)',
        'northstar_offline_messages_clear(uuid)',
        'northstar_personal_archive_lock_table_share(uuid)',
        'northstar_offline_messages_lock_table_share(uuid)',
        'northstar_audit_log_lock_table_share(uuid)',
        'northstar_personal_archive_apply_display(uuid,uuid,text,text,text,text)'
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
$pin_message_capability_tightening$;
