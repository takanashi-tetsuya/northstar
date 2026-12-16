-- Move XEP-0054 vCards and XEP-0049 private XML storage behind capabilities
-- (database role split, profile storage).
--
-- Runtime wrote vcards and private_xml with arbitrary SQL and row-locked
-- vcards FOR UPDATE. A caller with arbitrary runtime SQL could store a vCard
-- with a malformed avatar hash for a disabled account, store private XML
-- past the 8 MiB account budget, or write either for an account it holds no
-- lock on.
--
-- Every write and every row lock on those tables now goes through one of the
-- SECURITY DEFINER capabilities below, owned by the migration role, with
-- search_path pinned and EXECUTE granted by the capability manifest. Runtime
-- keeps SELECT on both tables and loses INSERT, UPDATE and DELETE. The
-- XEP-0227 import connects with the migration role, which owns the tables,
-- and keeps its own inserts.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an
-- empty set for a table result); an authority or precondition failure
-- returns FALSE (an empty set for a table result).
--
-- Invariants the capabilities add over the statements they replace:
--   * a private XML store holds the owner's users row FOR UPDATE, the lock
--     the runtime takes for the same quota, while it sums the stored bytes;
--     it refuses a store that would leave the account above the budget the
--     caller passes, which may not exceed 8 MiB, and writes every entry of
--     the batch or none;
--   * a vCard store holds the owner's users row FOR SHARE, as the runtime
--     profile mutation that already holds it does, needs an enabled account
--     and stores only a NULL or 40-digit lowercase hex avatar hash.
--
-- Runtime still validates the XML, chooses which elements a request may
-- name, renders the vCard and its avatar projection, and orders the PEP
-- avatar publication around the vCard write.

CREATE FUNCTION northstar_private_xml_store(
    requested_owner UUID,
    requested_names TEXT[],
    requested_namespaces TEXT[],
    requested_payloads TEXT[],
    requested_max_bytes BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_private_xml_store$
DECLARE
    entry_count INTEGER;
    existing_bytes NUMERIC;
    replaced_bytes NUMERIC;
    added_bytes NUMERIC;
BEGIN
    -- Stores or replaces 1 to 65,536 elements of an enabled account. NULL
    -- for an invalid batch: a missing value, a name longer than 255 bytes, a
    -- namespace longer than 1,024 bytes or equal to jabber:iq:private, or the
    -- same element twice. FALSE when the owner is gone or disabled, or when
    -- the account would end above requested_max_bytes (0 to 8 MiB).
    IF requested_owner IS NULL OR requested_names IS NULL
       OR requested_namespaces IS NULL OR requested_payloads IS NULL
       OR requested_max_bytes IS NULL
       OR requested_max_bytes NOT BETWEEN 0 AND 8388608 THEN
        RETURN NULL;
    END IF;
    entry_count := pg_catalog.cardinality(requested_names);
    IF entry_count NOT BETWEEN 1 AND 65536
       OR pg_catalog.array_ndims(requested_names) <> 1
       OR pg_catalog.array_ndims(requested_namespaces) <> 1
       OR pg_catalog.array_ndims(requested_payloads) <> 1
       OR pg_catalog.cardinality(requested_namespaces) <> entry_count
       OR pg_catalog.cardinality(requested_payloads) <> entry_count THEN
        RETURN NULL;
    END IF;
    IF EXISTS (
        SELECT 1
          FROM ROWS FROM (
                   pg_catalog.unnest(requested_names),
                   pg_catalog.unnest(requested_namespaces),
                   pg_catalog.unnest(requested_payloads)
               ) AS item(element_name, element_ns, xml_data)
         WHERE item.element_name IS NULL OR item.element_ns IS NULL
            OR item.xml_data IS NULL
            OR pg_catalog.octet_length(item.element_name) NOT BETWEEN 1 AND 255
            OR pg_catalog.octet_length(item.element_ns) NOT BETWEEN 1 AND 1024
            OR item.element_ns = 'jabber:iq:private'
    ) OR (
        SELECT pg_catalog.count(*)
          FROM (
              SELECT DISTINCT item.element_name, item.element_ns
                FROM ROWS FROM (
                         pg_catalog.unnest(requested_names),
                         pg_catalog.unnest(requested_namespaces)
                     ) AS item(element_name, element_ns)
          ) distinct_items
    ) <> entry_count THEN
        RETURN NULL;
    END IF;

    PERFORM 1 FROM users account
     WHERE account.id = requested_owner AND NOT account.is_disabled
       FOR UPDATE OF account;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    SELECT COALESCE(pg_catalog.sum(pg_catalog.octet_length(stored.xml_data)), 0)
      INTO existing_bytes
      FROM private_xml stored
     WHERE stored.user_id = requested_owner;
    SELECT COALESCE(pg_catalog.sum(pg_catalog.octet_length(stored.xml_data)), 0)
      INTO replaced_bytes
      FROM private_xml stored
      JOIN ROWS FROM (
               pg_catalog.unnest(requested_names),
               pg_catalog.unnest(requested_namespaces)
           ) AS item(element_name, element_ns)
        ON stored.element_name = item.element_name
       AND stored.element_ns = item.element_ns
     WHERE stored.user_id = requested_owner;
    SELECT pg_catalog.sum(pg_catalog.octet_length(item.xml_data))
      INTO added_bytes
      FROM pg_catalog.unnest(requested_payloads) AS item(xml_data);
    IF existing_bytes - replaced_bytes + added_bytes > requested_max_bytes THEN
        RETURN FALSE;
    END IF;

    INSERT INTO private_xml AS stored (user_id, element_name, element_ns, xml_data)
    SELECT requested_owner, item.element_name, item.element_ns, item.xml_data
      FROM ROWS FROM (
               pg_catalog.unnest(requested_names),
               pg_catalog.unnest(requested_namespaces),
               pg_catalog.unnest(requested_payloads)
           ) AS item(element_name, element_ns, xml_data)
    ON CONFLICT ON CONSTRAINT private_xml_pkey
    DO UPDATE SET xml_data = EXCLUDED.xml_data;
    RETURN TRUE;
END;
$northstar_private_xml_store$;

CREATE FUNCTION northstar_vcard_store(
    requested_owner UUID,
    requested_payload TEXT,
    requested_avatar_hash TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_vcard_store$
BEGIN
    -- Stores or replaces an enabled account's vCard. NULL for a missing
    -- payload or an avatar hash that is not 40 lowercase hex digits. FALSE
    -- when the owner is gone or disabled. The owner's users row is taken FOR
    -- SHARE: the runtime profile mutation already holds that lock, and an
    -- account disable takes it FOR UPDATE.
    IF requested_owner IS NULL OR requested_payload IS NULL
       OR (requested_avatar_hash IS NOT NULL
           AND requested_avatar_hash !~ '^[0-9a-f]{40}$') THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM users account
     WHERE account.id = requested_owner AND NOT account.is_disabled
       FOR SHARE OF account;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    INSERT INTO vcards AS stored (user_id, payload, avatar_hash)
    VALUES (requested_owner, requested_payload, requested_avatar_hash)
    ON CONFLICT ON CONSTRAINT vcards_pkey
    DO UPDATE SET payload = EXCLUDED.payload,
                  avatar_hash = EXCLUDED.avatar_hash,
                  updated_at = pg_catalog.clock_timestamp();
    RETURN TRUE;
END;
$northstar_vcard_store$;

CREATE FUNCTION northstar_vcard_lock(
    requested_owner UUID
) RETURNS TABLE(payload TEXT, avatar_hash TEXT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_vcard_lock$
BEGIN
    -- Locks the owner's vCard FOR UPDATE and returns it, or nothing when
    -- the owner has none.
    IF requested_owner IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT stored.payload, stored.avatar_hash::TEXT
      FROM vcards stored
     WHERE stored.user_id = requested_owner
       FOR UPDATE OF stored;
END;
$northstar_vcard_lock$;

DO $pin_profile_storage_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'profile storage capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_private_xml_store(uuid,text[],text[],text[],int8)',
        'northstar_vcard_store(uuid,text,text)',
        'northstar_vcard_lock(uuid)'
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
$pin_profile_storage_capabilities$;
