-- The roster change log lets a client fetch only what changed since the
-- version it knows. It kept the last 10,000 versions of an account whatever
-- their size, and one version can carry 128 groups of 1,024 bytes, so a
-- single account could fill more than a gigabyte.
--
-- The log of one account now also stays below 8 MiB. The oldest versions go
-- first, and a client that knows an older one gets the full roster, as it
-- does for a version that left the log by its age.

ALTER TABLE roster_change_log
    ADD COLUMN entry_bytes INTEGER NOT NULL GENERATED ALWAYS AS (
        octet_length(contact_jid)
        + COALESCE(octet_length(display_name), 0)
        + octet_length(groups::text)
    ) STORED;

CREATE FUNCTION northstar_roster_log_trim()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
AS $northstar_roster_log_trim$
BEGIN
    -- The version just written stays in any case: the capability that wrote
    -- it reads it back. Its owner's row is locked, so versions of one
    -- account arrive one after another.
    DELETE FROM roster_change_log entry
     USING (SELECT log.version,
                   pg_catalog.sum(log.entry_bytes) OVER (ORDER BY log.version DESC) AS bytes
              FROM roster_change_log log
             WHERE log.owner_id = NEW.owner_id) AS since
     WHERE entry.owner_id = NEW.owner_id
       AND entry.version = since.version
       AND entry.version < NEW.version
       AND since.bytes >= 8388608;
    RETURN NULL;
END;
$northstar_roster_log_trim$;

CREATE TRIGGER roster_change_log_trim
AFTER INSERT ON roster_change_log
FOR EACH ROW EXECUTE FUNCTION northstar_roster_log_trim();

DELETE FROM roster_change_log entry
 USING (SELECT log.owner_id, log.version,
               pg_catalog.sum(log.entry_bytes)
                   OVER (PARTITION BY log.owner_id ORDER BY log.version DESC) AS bytes,
               pg_catalog.max(log.version) OVER (PARTITION BY log.owner_id) AS newest
          FROM roster_change_log log) AS since
 WHERE entry.owner_id = since.owner_id
   AND entry.version = since.version
   AND entry.version < since.newest
   AND since.bytes >= 8388608;

-- The trigger runs with the rights of whoever writes the log, which only the
-- roster capabilities do, so nobody needs to be able to call it.
DO $pin_roster_log_trim$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'the roster log limit requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    EXECUTE pg_catalog.format(
        'ALTER FUNCTION %I.northstar_roster_log_trim() SET search_path TO pg_catalog, %I, pg_temp',
        migration_schema, migration_schema
    );
    EXECUTE pg_catalog.format(
        'REVOKE ALL ON FUNCTION %I.northstar_roster_log_trim() FROM PUBLIC', migration_schema
    );
END;
$pin_roster_log_trim$;

COMMENT ON FUNCTION northstar_roster_log_trim() IS
  'SECURITY INVOKER row trigger: keeps the roster change log of one account below 8 MiB';
