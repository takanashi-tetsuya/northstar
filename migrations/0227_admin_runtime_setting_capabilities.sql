-- Move administrator runtime settings behind capabilities (database role
-- split, deployment control slice one).
--
-- Runtime wrote admin_runtime_settings with arbitrary SQL: process startup
-- seeded island_mode and registration_closed, and the REST island-mode route
-- upserted a setting and wrote its audit row next to it. A caller with
-- arbitrary runtime SQL could open registration or leave island mode without
-- an administrator, and without an audit row.
--
-- Both writes now go through the SECURITY DEFINER capabilities below, owned by
-- the migration role, with search_path pinned and EXECUTE granted only to
-- runtime by the capability manifest. Runtime keeps SELECT on
-- admin_runtime_settings and loses INSERT, UPDATE and DELETE. The REST
-- registration command of migration 0156 keeps its own capability.
--
-- Conventions, as in the earlier slices: invalid input returns NULL; an
-- authority failure returns FALSE.
--
-- Invariants the capabilities add over the statements they replace:
--   * a setting changes only for an enabled administrator whose
--     authentication generation is current, checked FOR SHARE under the same
--     per-setting advisory lock the REST registration command takes, and every
--     change writes its audit row in the same call;
--   * startup seeding inserts only missing settings and can only close
--     registration, never open it or change island mode.

CREATE FUNCTION northstar_admin_runtime_settings_initialize(
    requested_island_mode BOOLEAN,
    requested_registration_closed BOOLEAN,
    requested_registration_must_remain_closed BOOLEAN
) RETURNS BOOLEAN
LANGUAGE plpgsql
AS $function$
BEGIN
    IF requested_island_mode IS NULL OR requested_registration_closed IS NULL
       OR requested_registration_must_remain_closed IS NULL THEN
        RETURN NULL;
    END IF;
    INSERT INTO admin_runtime_settings(key, enabled)
    VALUES ('island_mode', requested_island_mode),
           ('registration_closed', requested_registration_closed)
    ON CONFLICT (key) DO UPDATE
       SET enabled = TRUE,
           revision = admin_runtime_settings.revision + 1,
           updated_at = pg_catalog.clock_timestamp()
     WHERE requested_registration_must_remain_closed
       AND EXCLUDED.key = 'registration_closed'
       AND NOT admin_runtime_settings.enabled;
    RETURN TRUE;
END;
$function$;

CREATE FUNCTION northstar_admin_runtime_setting_set(
    requested_actor UUID,
    requested_actor_generation BIGINT,
    requested_key TEXT,
    requested_enabled BOOLEAN,
    requested_request_id UUID,
    requested_source TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql
AS $function$
BEGIN
    IF requested_actor IS NULL OR requested_actor_generation IS NULL
       OR requested_key IS NULL OR requested_enabled IS NULL
       OR requested_key NOT IN ('island_mode', 'registration_closed')
       OR (requested_source IS NOT NULL AND requested_source <> 'rest') THEN
        RETURN NULL;
    END IF;

    -- The same lock the REST registration command of migration 0156 takes.
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        'northstar:admin-runtime-setting:' || requested_key, 0));

    PERFORM 1 FROM users AS actor
     WHERE actor.id = requested_actor
       AND actor.auth_generation = requested_actor_generation
       AND actor.is_admin AND NOT actor.is_disabled
       FOR SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    INSERT INTO admin_runtime_settings(key, enabled, updated_by)
    VALUES (requested_key, requested_enabled, requested_actor)
    ON CONFLICT (key) DO UPDATE
       SET enabled = EXCLUDED.enabled,
           revision = admin_runtime_settings.revision + 1,
           updated_by = EXCLUDED.updated_by,
           updated_at = pg_catalog.clock_timestamp();
    INSERT INTO audit_log(actor_id, action, target, details, request_id)
    VALUES (
        requested_actor, 'admin.runtime_setting.set', requested_key,
        CASE WHEN requested_source IS NULL
             THEN pg_catalog.jsonb_build_object('enabled', requested_enabled)
             ELSE pg_catalog.jsonb_build_object(
                 'enabled', requested_enabled, 'source', requested_source)
        END,
        requested_request_id
    );
    RETURN TRUE;
END;
$function$;

DO $pin_admin_runtime_setting_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'admin runtime setting capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_admin_runtime_settings_initialize(bool,bool,bool)',
        'northstar_admin_runtime_setting_set(uuid,int8,text,bool,uuid,text)'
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
$pin_admin_runtime_setting_capabilities$;
