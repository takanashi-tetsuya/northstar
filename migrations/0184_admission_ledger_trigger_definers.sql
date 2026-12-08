-- The triggers that keep the message admission ledgers consistent run as
-- their owner. Runtime deletes spooled messages, archive rows and S2S
-- outbox rows, and deletes offline admissions, and each delete updates an
-- admission ledger through one of these trigger functions:
--
-- * release_offline_message_admission_capacity: an offline admission frees
--   its capacity shard;
-- * detach_delivered_offline_message_admission: a delivered spooled
--   message leaves its offline admission a bounded replay grace;
-- * preserve_personal_message_archive_identity,
--   preserve_personal_message_delivery_identity and
--   preserve_personal_message_s2s_identity: a finished archive, C2S or S2S
--   projection detaches from its personal admission.
--
-- As invokers they need runtime UPDATE on the ledgers. As private
-- SECURITY DEFINER functions owned by the migrator and pinned to the
-- installation schema they keep the same bodies, and a later migration can
-- withdraw runtime's direct ledger privileges without breaking those
-- deletes. No role is granted EXECUTE: a trigger function runs only from
-- its trigger.

DO $pin_admission_ledger_trigger_definers$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
    routine_oid pg_catalog.oid;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'admission ledger trigger migration requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'release_offline_message_admission_capacity()',
        'detach_delivered_offline_message_admission()',
        'preserve_personal_message_archive_identity()',
        'preserve_personal_message_delivery_identity()',
        'preserve_personal_message_s2s_identity()'
    ] LOOP
        routine_oid := pg_catalog.to_regprocedure(
            pg_catalog.format('%I.%s', migration_schema, routine_signature)
        );
        IF routine_oid IS NULL THEN
            RAISE EXCEPTION 'admission ledger trigger % is absent', routine_signature
                USING ERRCODE = '42883';
        END IF;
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
        IF NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_proc AS routine
             WHERE routine.oid = routine_oid
               AND routine.prokind = 'f'
               AND routine.prorettype = 'pg_catalog.trigger'::pg_catalog.regtype
               AND routine.prosecdef
               AND routine.proowner = (
                   SELECT namespace.nspowner
                     FROM pg_catalog.pg_namespace AS namespace
                    WHERE namespace.nspname = migration_schema
               )
               AND routine.proconfig = ARRAY[
                   pg_catalog.format('search_path=pg_catalog, %I, pg_temp', migration_schema)
               ]::pg_catalog.text[]
        ) THEN
            RAISE EXCEPTION 'admission ledger trigger % has an unsafe owner, security or path',
                routine_signature USING ERRCODE = '55000';
        END IF;
    END LOOP;
END;
$pin_admission_ledger_trigger_definers$;
