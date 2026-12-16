-- Move XEP-0191 blocklists and their revision journal behind capabilities
-- (database role split, blocklists).
--
-- Runtime wrote blocked_jids, blocklist_revisions and blocklist_change_log
-- with arbitrary SQL and row-locked blocked_jids FOR SHARE. A caller with
-- arbitrary runtime SQL could change a blocklist without advancing its
-- revision or journalling the change, journal a change that did not happen,
-- move a revision backwards, or store more than 1,024 blocked JIDs for an
-- account.
--
-- Every write and every row lock on those tables now goes through one of the
-- SECURITY DEFINER capabilities below, owned by the migration role, with
-- search_path pinned and EXECUTE granted by the capability manifest. Runtime
-- keeps SELECT on the three tables and loses INSERT, UPDATE and DELETE. The
-- PIE import connects with the migration role and uses the private
-- capability at the end of this file.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an
-- empty set for a table result); an authority or precondition failure
-- returns FALSE (an empty set for a table result).
--
-- Invariants the capabilities add over the statements they replace:
--   * a block or unblock that changes the list advances the owner's revision
--     by one and journals exactly the changed patterns with their action, in
--     the same call; a call that changes nothing journals nothing; the
--     journal keeps its last 10,000 revisions;
--   * only an enabled account's blocklist changes;
--   * a block counts the stored patterns under the same two locks the
--     runtime blocking paths take, in the same order: the owner's users row
--     FOR UPDATE, then the block policy advisory lock
--     (hashtextextended('<owner>', 0)); it refuses the whole request when
--     the list would exceed 1,024 patterns, as before.
--
-- Runtime still canonicalizes the patterns (RFC 7622), matches them against
-- stanzas, and decides which presence and roster effects a change has.

CREATE FUNCTION northstar_blocklist_journal_change(
    requested_owner UUID,
    requested_action TEXT,
    requested_patterns TEXT[]
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_blocklist_journal_change$
DECLARE
    next_revision BIGINT;
BEGIN
    -- Private helper: advances the revision and journals one change. The
    -- callers hold the owner's locks and pass a non-empty sorted delta.
    INSERT INTO blocklist_revisions AS counter (owner_id, revision)
    VALUES (requested_owner, 1)
    ON CONFLICT ON CONSTRAINT blocklist_revisions_pkey
    DO UPDATE SET revision = counter.revision + 1
    RETURNING counter.revision INTO next_revision;
    INSERT INTO blocklist_change_log (owner_id, revision, action, patterns)
    VALUES (requested_owner, next_revision, requested_action, requested_patterns);
    DELETE FROM blocklist_change_log entry
     WHERE entry.owner_id = requested_owner
       AND entry.revision <= next_revision - 10000;
    RETURN next_revision;
END;
$northstar_blocklist_journal_change$;

CREATE FUNCTION northstar_blocklist_lock_owner(requested_owner UUID)
RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_blocklist_lock_owner$
BEGIN
    -- Private helper: the runtime's lock order for a blocklist change. TRUE
    -- when the owner is an enabled account.
    PERFORM 1 FROM users owner
     WHERE owner.id = requested_owner AND NOT owner.is_disabled
     FOR UPDATE OF owner;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(requested_owner::pg_catalog.text, 0));
    RETURN TRUE;
END;
$northstar_blocklist_lock_owner$;

CREATE FUNCTION northstar_blocklist_block(
    requested_owner UUID,
    requested_patterns TEXT[]
) RETURNS TABLE(revision BIGINT, changed TEXT[])
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_blocklist_block$
DECLARE
    stored_count BIGINT;
    added_count BIGINT;
    added TEXT[];
    next_revision BIGINT;
BEGIN
    -- Blocks the patterns. Returns the revision and the newly blocked
    -- patterns, sorted (empty when every pattern was already blocked), or an
    -- empty set when the owner is missing or disabled or the list would
    -- exceed 1,024 patterns; a refused request changes nothing.
    IF requested_owner IS NULL OR requested_patterns IS NULL
       OR pg_catalog.cardinality(requested_patterns) = 0
       OR pg_catalog.array_ndims(requested_patterns) <> 1
       OR EXISTS (SELECT 1 FROM pg_catalog.unnest(requested_patterns) AS requested(pattern)
                   WHERE requested.pattern IS NULL
                      OR pg_catalog.length(requested.pattern) NOT BETWEEN 1 AND 3071) THEN
        RETURN;
    END IF;
    IF NOT northstar_blocklist_lock_owner(requested_owner) THEN
        RETURN;
    END IF;
    SELECT pg_catalog.count(*) INTO stored_count
      FROM blocked_jids stored WHERE stored.owner_id = requested_owner;
    SELECT pg_catalog.count(DISTINCT requested.pattern) INTO added_count
      FROM pg_catalog.unnest(requested_patterns) AS requested(pattern)
     WHERE NOT EXISTS (SELECT 1 FROM blocked_jids stored
                        WHERE stored.owner_id = requested_owner
                          AND stored.blocked_jid = requested.pattern);
    IF added_count > 0 AND stored_count + added_count > 1024 THEN
        RETURN;
    END IF;
    WITH inserted AS (
        INSERT INTO blocked_jids AS stored (owner_id, blocked_jid)
        SELECT requested_owner, requested.pattern
          FROM pg_catalog.unnest(requested_patterns) AS requested(pattern)
        ON CONFLICT ON CONSTRAINT blocked_jids_pkey DO NOTHING
        RETURNING stored.blocked_jid::TEXT AS pattern
    )
    SELECT COALESCE(pg_catalog.array_agg(inserted.pattern ORDER BY inserted.pattern),
                    ARRAY[]::TEXT[])
      INTO added FROM inserted;
    IF pg_catalog.cardinality(added) > 0 THEN
        next_revision := northstar_blocklist_journal_change(requested_owner, 'block', added);
    ELSE
        SELECT COALESCE(pg_catalog.max(counter.revision), 0) INTO next_revision
          FROM blocklist_revisions counter WHERE counter.owner_id = requested_owner;
    END IF;
    RETURN QUERY SELECT next_revision, added;
END;
$northstar_blocklist_block$;

CREATE FUNCTION northstar_blocklist_unblock(
    requested_owner UUID,
    requested_patterns TEXT[]
) RETURNS TABLE(revision BIGINT, changed TEXT[])
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_blocklist_unblock$
DECLARE
    removed TEXT[];
    next_revision BIGINT;
BEGIN
    -- Unblocks the patterns. Returns the revision and the unblocked
    -- patterns, sorted (empty when none was blocked), or an empty set when
    -- the owner is missing or disabled.
    IF requested_owner IS NULL OR requested_patterns IS NULL
       OR pg_catalog.cardinality(requested_patterns) = 0
       OR pg_catalog.array_ndims(requested_patterns) <> 1
       OR EXISTS (SELECT 1 FROM pg_catalog.unnest(requested_patterns) AS requested(pattern)
                   WHERE requested.pattern IS NULL
                      OR pg_catalog.length(requested.pattern) NOT BETWEEN 1 AND 3071) THEN
        RETURN;
    END IF;
    IF NOT northstar_blocklist_lock_owner(requested_owner) THEN
        RETURN;
    END IF;
    WITH deleted AS (
        DELETE FROM blocked_jids stored
         WHERE stored.owner_id = requested_owner
           AND stored.blocked_jid = ANY (requested_patterns)
        RETURNING stored.blocked_jid::TEXT AS pattern
    )
    SELECT COALESCE(pg_catalog.array_agg(deleted.pattern ORDER BY deleted.pattern),
                    ARRAY[]::TEXT[])
      INTO removed FROM deleted;
    IF pg_catalog.cardinality(removed) > 0 THEN
        next_revision := northstar_blocklist_journal_change(requested_owner, 'unblock', removed);
    ELSE
        SELECT COALESCE(pg_catalog.max(counter.revision), 0) INTO next_revision
          FROM blocklist_revisions counter WHERE counter.owner_id = requested_owner;
    END IF;
    RETURN QUERY SELECT next_revision, removed;
END;
$northstar_blocklist_unblock$;

CREATE FUNCTION northstar_blocklist_unblock_all(requested_owner UUID)
RETURNS TABLE(revision BIGINT, changed TEXT[])
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_blocklist_unblock_all$
DECLARE
    removed TEXT[];
    next_revision BIGINT;
BEGIN
    -- Empties the blocklist. Returns the revision and the unblocked
    -- patterns, sorted (empty when the list was empty), or an empty set when
    -- the owner is missing or disabled.
    IF requested_owner IS NULL THEN
        RETURN;
    END IF;
    IF NOT northstar_blocklist_lock_owner(requested_owner) THEN
        RETURN;
    END IF;
    WITH deleted AS (
        DELETE FROM blocked_jids stored
         WHERE stored.owner_id = requested_owner
        RETURNING stored.blocked_jid::TEXT AS pattern
    )
    SELECT COALESCE(pg_catalog.array_agg(deleted.pattern ORDER BY deleted.pattern),
                    ARRAY[]::TEXT[])
      INTO removed FROM deleted;
    IF pg_catalog.cardinality(removed) > 0 THEN
        next_revision := northstar_blocklist_journal_change(requested_owner, 'unblock-all', removed);
    ELSE
        SELECT COALESCE(pg_catalog.max(counter.revision), 0) INTO next_revision
          FROM blocklist_revisions counter WHERE counter.owner_id = requested_owner;
    END IF;
    RETURN QUERY SELECT next_revision, removed;
END;
$northstar_blocklist_unblock_all$;

CREATE FUNCTION northstar_blocked_jids_lock(requested_owners UUID[])
RETURNS TABLE(owner_id UUID, blocked_jid TEXT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_blocked_jids_lock$
BEGIN
    -- Locks the blocklists of the owners FOR SHARE, in owner then pattern
    -- order, and returns them.
    IF requested_owners IS NULL
       OR pg_catalog.array_position(requested_owners, NULL) IS NOT NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT stored.owner_id, stored.blocked_jid::TEXT
      FROM blocked_jids stored
     WHERE stored.owner_id = ANY (requested_owners)
     ORDER BY stored.owner_id, stored.blocked_jid
     FOR SHARE OF stored;
END;
$northstar_blocked_jids_lock$;

CREATE FUNCTION northstar_pie_import_blocked_jid(
    requested_owner UUID,
    requested_pattern TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pie_import_blocked_jid$
BEGIN
    -- XEP-0227 import: stores one blocked pattern; a duplicate fails the
    -- import as before. The import writes no journal entry, as before.
    IF requested_owner IS NULL OR requested_pattern IS NULL THEN
        RETURN NULL;
    END IF;
    INSERT INTO blocked_jids (owner_id, blocked_jid)
    VALUES (requested_owner, requested_pattern);
    RETURN TRUE;
END;
$northstar_pie_import_blocked_jid$;

DO $pin_blocklist_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'blocklist capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_blocklist_journal_change(uuid,text,text[])',
        'northstar_blocklist_lock_owner(uuid)',
        'northstar_blocklist_block(uuid,text[])',
        'northstar_blocklist_unblock(uuid,text[])',
        'northstar_blocklist_unblock_all(uuid)',
        'northstar_blocked_jids_lock(uuid[])',
        'northstar_pie_import_blocked_jid(uuid,text)'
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
$pin_blocklist_capabilities$;
