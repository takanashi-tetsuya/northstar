-- Table-lock barriers the runtime role can no longer take itself.
--
-- PostgreSQL grants LOCK TABLE ... ACCESS SHARE with SELECT, ROW EXCLUSIVE
-- with INSERT, UPDATE or DELETE, and every stronger mode only with UPDATE or
-- DELETE. Migrations 0197 and 0198 left runtime only SELECT on
-- offline_messages and message_archive, and runtime has only SELECT and
-- INSERT on the append-only audit_log. Six runtime barriers therefore failed
-- with SQLSTATE 42501 under reconciled grants while every owner-role fixture
-- passed:
--
-- * legal-hold scope creation and the first held-record export page take
--   SHARE on message_archive and offline_messages, so cleanup and
--   backdated writers cannot pass the hold or the export snapshot;
-- * the first audit export page takes SHARE on audit_log, so every lower
--   audit id is settled before its high-water mark is chosen;
-- * personal display changes take ROW EXCLUSIVE on message_archive, and
--   personal retraction takes ROW EXCLUSIVE on offline_messages, so they
--   wait for those SHARE barriers;
-- * the administrator's offline queue clear takes SHARE ROW EXCLUSIVE on
--   offline_messages to close its check/delete race with transport binders.
--
-- Each function below takes exactly one of those locks and nothing else. A
-- table lock taken inside a SECURITY DEFINER function belongs to the calling
-- transaction, so lock order and duration stay with the caller. No table,
-- row or other function changes.

CREATE FUNCTION northstar_personal_archive_lock_table_share()
RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_archive_lock_table_share$
BEGIN
    LOCK TABLE message_archive IN SHARE MODE;
END;
$northstar_personal_archive_lock_table_share$;

CREATE FUNCTION northstar_personal_archive_lock_table_row_exclusive()
RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_archive_lock_table_row_exclusive$
BEGIN
    LOCK TABLE message_archive IN ROW EXCLUSIVE MODE;
END;
$northstar_personal_archive_lock_table_row_exclusive$;

CREATE FUNCTION northstar_offline_messages_lock_table_share()
RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_messages_lock_table_share$
BEGIN
    LOCK TABLE offline_messages IN SHARE MODE;
END;
$northstar_offline_messages_lock_table_share$;

CREATE FUNCTION northstar_offline_messages_lock_table_row_exclusive()
RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_messages_lock_table_row_exclusive$
BEGIN
    LOCK TABLE offline_messages IN ROW EXCLUSIVE MODE;
END;
$northstar_offline_messages_lock_table_row_exclusive$;

CREATE FUNCTION northstar_offline_messages_lock_table_share_row_exclusive()
RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_messages_lock_table_share_row_exclusive$
BEGIN
    LOCK TABLE offline_messages IN SHARE ROW EXCLUSIVE MODE;
END;
$northstar_offline_messages_lock_table_share_row_exclusive$;

CREATE FUNCTION northstar_audit_log_lock_table_share()
RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_audit_log_lock_table_share$
BEGIN
    LOCK TABLE audit_log IN SHARE MODE;
END;
$northstar_audit_log_lock_table_share$;

DO $pin_table_lock_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'table lock capability migration requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_personal_archive_lock_table_share()',
        'northstar_personal_archive_lock_table_row_exclusive()',
        'northstar_offline_messages_lock_table_share()',
        'northstar_offline_messages_lock_table_row_exclusive()',
        'northstar_offline_messages_lock_table_share_row_exclusive()',
        'northstar_audit_log_lock_table_share()'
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
$pin_table_lock_capabilities$;
