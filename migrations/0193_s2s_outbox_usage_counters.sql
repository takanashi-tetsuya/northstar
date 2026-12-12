-- Every S2S outbox admission used to count and size the whole outbox under
-- the global outbox advisory lock, so the cost of one enqueue grew with the
-- backlog and every enqueue waited behind it. The outbox now keeps its row
-- and byte usage per target domain:
--
-- * statement triggers on s2s_outbox append one usage delta per target
--   domain for each INSERT and DELETE statement, and a row trigger does the
--   same when an UPDATE moves a row to another domain or changes its stanza
--   size. The triggers only append, so deletes on the delivery, expiry,
--   account removal and migration paths never wait on a shared counter row;
-- * northstar_s2s_outbox_usage folds the committed deltas into
--   s2s_outbox_usage under the outbox advisory lock and returns the global
--   and per-domain usage. The admission path calls it under the same lock
--   before it inserts.
--
-- The usage counts every stored row, expired or not, so it is never lower
-- than the live usage the admission limit is defined on. Admission reads the
-- exact live usage only when the folded usage reaches a limit.
--
-- Runtime has no privilege on either table. The trigger function is a
-- private definer that no role may execute; the fold function is a runtime
-- capability.

LOCK TABLE s2s_outbox IN SHARE ROW EXCLUSIVE MODE;

CREATE TABLE s2s_outbox_usage (
    target_domain VARCHAR(253) PRIMARY KEY,
    row_count BIGINT NOT NULL,
    byte_count BIGINT NOT NULL
);

CREATE TABLE s2s_outbox_usage_deltas (
    target_domain VARCHAR(253) NOT NULL,
    row_delta BIGINT NOT NULL,
    byte_delta BIGINT NOT NULL
);

REVOKE ALL ON TABLE s2s_outbox_usage FROM PUBLIC;
REVOKE ALL ON TABLE s2s_outbox_usage_deltas FROM PUBLIC;

CREATE FUNCTION record_s2s_outbox_usage() RETURNS TRIGGER
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $record_s2s_outbox_usage$
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO s2s_outbox_usage_deltas (target_domain, row_delta, byte_delta)
        SELECT added.target_domain, pg_catalog.count(*),
               pg_catalog.sum(pg_catalog.octet_length(added.stanza))
          FROM s2s_outbox_added_rows AS added
         GROUP BY added.target_domain;
    ELSIF TG_OP = 'DELETE' THEN
        INSERT INTO s2s_outbox_usage_deltas (target_domain, row_delta, byte_delta)
        SELECT removed.target_domain, -pg_catalog.count(*),
               -pg_catalog.sum(pg_catalog.octet_length(removed.stanza))
          FROM s2s_outbox_removed_rows AS removed
         GROUP BY removed.target_domain;
    ELSIF TG_OP = 'UPDATE' THEN
        INSERT INTO s2s_outbox_usage_deltas (target_domain, row_delta, byte_delta)
        VALUES (OLD.target_domain, -1, -pg_catalog.octet_length(OLD.stanza)),
               (NEW.target_domain, 1, pg_catalog.octet_length(NEW.stanza));
    ELSIF TG_OP = 'TRUNCATE' THEN
        -- TRUNCATE waits for every other writer of s2s_outbox, so no delta
        -- of a still-running transaction can be lost here.
        PERFORM pg_catalog.pg_advisory_xact_lock(5643946233636541780);
        DELETE FROM s2s_outbox_usage_deltas;
        DELETE FROM s2s_outbox_usage;
    END IF;
    RETURN NULL;
END;
$record_s2s_outbox_usage$;

CREATE TRIGGER s2s_outbox_usage_insert
    AFTER INSERT ON s2s_outbox
    REFERENCING NEW TABLE AS s2s_outbox_added_rows
    FOR EACH STATEMENT EXECUTE FUNCTION record_s2s_outbox_usage();

CREATE TRIGGER s2s_outbox_usage_delete
    AFTER DELETE ON s2s_outbox
    REFERENCING OLD TABLE AS s2s_outbox_removed_rows
    FOR EACH STATEMENT EXECUTE FUNCTION record_s2s_outbox_usage();

CREATE TRIGGER s2s_outbox_usage_update
    AFTER UPDATE OF target_domain, stanza ON s2s_outbox
    FOR EACH ROW
    WHEN (
        OLD.target_domain IS DISTINCT FROM NEW.target_domain
        OR pg_catalog.octet_length(OLD.stanza) IS DISTINCT FROM pg_catalog.octet_length(NEW.stanza)
    )
    EXECUTE FUNCTION record_s2s_outbox_usage();

CREATE TRIGGER s2s_outbox_usage_truncate
    AFTER TRUNCATE ON s2s_outbox
    FOR EACH STATEMENT EXECUTE FUNCTION record_s2s_outbox_usage();

INSERT INTO s2s_outbox_usage (target_domain, row_count, byte_count)
SELECT stored.target_domain, pg_catalog.count(*),
       pg_catalog.sum(pg_catalog.octet_length(stored.stanza))
  FROM s2s_outbox AS stored
 GROUP BY stored.target_domain;

CREATE FUNCTION northstar_s2s_outbox_usage(
    requested_domain TEXT
) RETURNS TABLE (
    global_rows BIGINT,
    global_bytes BIGINT,
    domain_rows BIGINT,
    domain_bytes BIGINT
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_s2s_outbox_usage$
BEGIN
    IF requested_domain IS NULL THEN
        RETURN;
    END IF;
    -- The admission path already holds this transaction lock; taking it
    -- again keeps any other caller from folding concurrently.
    PERFORM pg_catalog.pg_advisory_xact_lock(5643946233636541780);
    WITH folded AS (
        DELETE FROM s2s_outbox_usage_deltas
        RETURNING target_domain, row_delta, byte_delta
    ), per_domain AS (
        SELECT folded.target_domain,
               pg_catalog.sum(folded.row_delta)::BIGINT AS row_delta,
               pg_catalog.sum(folded.byte_delta)::BIGINT AS byte_delta
          FROM folded
         GROUP BY folded.target_domain
    ), updated AS (
        UPDATE s2s_outbox_usage AS usage
           SET row_count = usage.row_count + per_domain.row_delta,
               byte_count = usage.byte_count + per_domain.byte_delta
          FROM per_domain
         WHERE usage.target_domain = per_domain.target_domain
        RETURNING usage.target_domain
    )
    INSERT INTO s2s_outbox_usage (target_domain, row_count, byte_count)
    SELECT per_domain.target_domain, per_domain.row_delta, per_domain.byte_delta
      FROM per_domain
     WHERE NOT EXISTS (
         SELECT 1 FROM updated WHERE updated.target_domain = per_domain.target_domain
     );
    DELETE FROM s2s_outbox_usage AS usage WHERE usage.row_count <= 0;
    RETURN QUERY
    SELECT COALESCE(pg_catalog.sum(usage.row_count), 0)::BIGINT,
           COALESCE(pg_catalog.sum(usage.byte_count), 0)::BIGINT,
           COALESCE(pg_catalog.sum(usage.row_count)
               FILTER (WHERE usage.target_domain = requested_domain), 0)::BIGINT,
           COALESCE(pg_catalog.sum(usage.byte_count)
               FILTER (WHERE usage.target_domain = requested_domain), 0)::BIGINT
      FROM s2s_outbox_usage AS usage;
END;
$northstar_s2s_outbox_usage$;

DO $pin_s2s_outbox_usage_routines$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'S2S outbox usage migration requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'record_s2s_outbox_usage()',
        'northstar_s2s_outbox_usage(text)'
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
$pin_s2s_outbox_usage_routines$;
