-- Move XEP-0016 privacy lists, default lists and active selections behind
-- capabilities (database role split, privacy lists).
--
-- Runtime wrote privacy_lists, privacy_list_items, privacy_default_lists and
-- privacy_active_sessions with arbitrary SQL and row-locked them FOR SHARE
-- and FOR UPDATE. A caller with arbitrary runtime SQL could store a 65th
-- list or a list with duplicate or out-of-range item orders, remove a list
-- that is still the default or a live selection, extend an expired active
-- selection, or select a list for an account it holds no lock on.
--
-- Every write and every row lock on those tables now goes through one of the
-- SECURITY DEFINER capabilities below, owned by the migration role, with
-- search_path pinned and EXECUTE granted by the capability manifest. Runtime
-- keeps SELECT on the four tables and loses INSERT, UPDATE and DELETE. The
-- RFC 7622 identity migration connects with the migration role, which owns
-- the tables, and keeps its own table lock and rewrite of
-- privacy_list_items.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an
-- empty set for a table result); an authority or precondition failure
-- returns FALSE (an empty set for a table result).
--
-- Invariants the capabilities add over the statements they replace:
--   * a list replacement holds the owner's users row FOR UPDATE, the lock the
--     runtime list commands take, while it counts the stored lists; it
--     refuses a new list past 64 and stores 1 to 256 items with unique
--     orders, as before;
--   * a list removal, default selection or default clear holds the same
--     users row FOR UPDATE; a removal refuses a list that is the default, a
--     live active selection or a suspended stream management session's
--     selection, after dropping the owner's expired active selections;
--   * an active selection holds the owner's users row FOR SHARE, as the
--     stream management finalization that may already hold it does, and
--     names an existing list; a renewal extends only selections that have
--     not expired, so an expired selection is never brought back.
--
-- Runtime still parses and evaluates the lists, decides which resources a
-- default change or removal conflicts with, and orders policy reads.

CREATE FUNCTION northstar_privacy_list_replace(
    requested_owner UUID,
    requested_name TEXT,
    requested_orders BIGINT[],
    requested_actions TEXT[],
    requested_match_types TEXT[],
    requested_match_values TEXT[],
    requested_messages BOOLEAN[],
    requested_iqs BOOLEAN[],
    requested_presence_in BOOLEAN[],
    requested_presence_out BOOLEAN[]
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_privacy_list_replace$
DECLARE
    item_count INTEGER;
    stored_lists BIGINT;
BEGIN
    -- Replaces the items of one list, creating the list when the owner has
    -- fewer than 64. FALSE when the owner is gone or the list would be the
    -- 65th.
    IF requested_owner IS NULL OR requested_name IS NULL
       OR pg_catalog.length(requested_name) NOT BETWEEN 1 AND 128
       OR requested_orders IS NULL OR requested_actions IS NULL
       OR requested_match_types IS NULL OR requested_match_values IS NULL
       OR requested_messages IS NULL OR requested_iqs IS NULL
       OR requested_presence_in IS NULL OR requested_presence_out IS NULL THEN
        RETURN NULL;
    END IF;
    item_count := pg_catalog.cardinality(requested_orders);
    IF item_count NOT BETWEEN 1 AND 256
       OR pg_catalog.array_ndims(requested_orders) <> 1
       OR pg_catalog.array_ndims(requested_actions) IS DISTINCT FROM 1
       OR pg_catalog.array_ndims(requested_match_types) IS DISTINCT FROM 1
       OR pg_catalog.array_ndims(requested_match_values) IS DISTINCT FROM 1
       OR pg_catalog.array_ndims(requested_messages) IS DISTINCT FROM 1
       OR pg_catalog.array_ndims(requested_iqs) IS DISTINCT FROM 1
       OR pg_catalog.array_ndims(requested_presence_in) IS DISTINCT FROM 1
       OR pg_catalog.array_ndims(requested_presence_out) IS DISTINCT FROM 1
       OR pg_catalog.cardinality(requested_actions) <> item_count
       OR pg_catalog.cardinality(requested_match_types) <> item_count
       OR pg_catalog.cardinality(requested_match_values) <> item_count
       OR pg_catalog.cardinality(requested_messages) <> item_count
       OR pg_catalog.cardinality(requested_iqs) <> item_count
       OR pg_catalog.cardinality(requested_presence_in) <> item_count
       OR pg_catalog.cardinality(requested_presence_out) <> item_count THEN
        RETURN NULL;
    END IF;
    IF EXISTS (
        SELECT 1
          FROM ROWS FROM (pg_catalog.unnest(requested_orders),
                          pg_catalog.unnest(requested_actions),
                          pg_catalog.unnest(requested_match_types),
                          pg_catalog.unnest(requested_match_values),
                          pg_catalog.unnest(requested_messages),
                          pg_catalog.unnest(requested_iqs),
                          pg_catalog.unnest(requested_presence_in),
                          pg_catalog.unnest(requested_presence_out))
               AS item(item_order, action, match_type, match_value, filter_message,
                       filter_iq, filter_presence_in, filter_presence_out)
         WHERE item.item_order IS NULL
            OR item.item_order NOT BETWEEN 0 AND 4294967295
            OR item.action IS NULL OR item.action NOT IN ('allow', 'deny')
            OR (item.match_type IS NULL) <> (item.match_value IS NULL)
            OR item.match_type NOT IN ('jid', 'group', 'subscription')
            OR (item.match_type = 'subscription'
                AND item.match_value NOT IN ('none', 'to', 'from', 'both'))
            OR pg_catalog.length(item.match_value) > 3071
            OR item.filter_message IS NULL OR item.filter_iq IS NULL
            OR item.filter_presence_in IS NULL OR item.filter_presence_out IS NULL
    ) OR (
        SELECT pg_catalog.count(DISTINCT ordered.item_order)
          FROM pg_catalog.unnest(requested_orders) AS ordered(item_order)
    ) <> item_count THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM users account
     WHERE account.id = requested_owner
       FOR UPDATE OF account;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM privacy_lists stored
         WHERE stored.owner_id = requested_owner AND stored.name = requested_name
    ) THEN
        SELECT pg_catalog.count(*) INTO stored_lists
          FROM privacy_lists stored
         WHERE stored.owner_id = requested_owner;
        IF stored_lists >= 64 THEN
            RETURN FALSE;
        END IF;
    END IF;
    INSERT INTO privacy_lists AS stored (owner_id, name)
    VALUES (requested_owner, requested_name)
    ON CONFLICT ON CONSTRAINT privacy_lists_pkey
    DO UPDATE SET updated_at = pg_catalog.now();
    DELETE FROM privacy_list_items stored
     WHERE stored.owner_id = requested_owner AND stored.list_name = requested_name;
    INSERT INTO privacy_list_items (owner_id, list_name, item_order, action, match_type,
                                    match_value, filter_message, filter_iq,
                                    filter_presence_in, filter_presence_out)
    SELECT requested_owner, requested_name, item.item_order, item.action, item.match_type,
           item.match_value, item.filter_message, item.filter_iq,
           item.filter_presence_in, item.filter_presence_out
      FROM ROWS FROM (pg_catalog.unnest(requested_orders),
                      pg_catalog.unnest(requested_actions),
                      pg_catalog.unnest(requested_match_types),
                      pg_catalog.unnest(requested_match_values),
                      pg_catalog.unnest(requested_messages),
                      pg_catalog.unnest(requested_iqs),
                      pg_catalog.unnest(requested_presence_in),
                      pg_catalog.unnest(requested_presence_out))
           AS item(item_order, action, match_type, match_value, filter_message,
                   filter_iq, filter_presence_in, filter_presence_out);
    RETURN TRUE;
END;
$northstar_privacy_list_replace$;

CREATE FUNCTION northstar_privacy_list_remove(
    requested_owner UUID,
    requested_name TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_privacy_list_remove$
BEGIN
    -- Removes one list and its items. FALSE when the owner or the list is
    -- gone, or the list is the default, a live active selection or a
    -- suspended stream management session's selection.
    IF requested_owner IS NULL OR requested_name IS NULL THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM users account
     WHERE account.id = requested_owner
       FOR UPDATE OF account;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    -- Expired selections confer no authority and must not keep the list.
    WITH expired AS MATERIALIZED (
        SELECT stale.connection_id
          FROM privacy_active_sessions stale
         WHERE stale.owner_id = requested_owner
           AND stale.expires_at <= pg_catalog.clock_timestamp()
         ORDER BY stale.connection_id
           FOR UPDATE OF stale
    )
    DELETE FROM privacy_active_sessions active USING expired
     WHERE active.owner_id = requested_owner
       AND active.connection_id = expired.connection_id
       AND active.expires_at <= pg_catalog.clock_timestamp();
    IF EXISTS (
        SELECT 1 FROM privacy_default_lists selected
         WHERE selected.owner_id = requested_owner AND selected.list_name = requested_name
    ) OR EXISTS (
        SELECT 1 FROM privacy_active_sessions active
         WHERE active.owner_id = requested_owner AND active.list_name = requested_name
    ) OR northstar_sm_privacy_list_in_use(requested_owner, requested_name) THEN
        RETURN FALSE;
    END IF;
    DELETE FROM privacy_lists stored
     WHERE stored.owner_id = requested_owner AND stored.name = requested_name;
    RETURN FOUND;
END;
$northstar_privacy_list_remove$;

CREATE FUNCTION northstar_privacy_default_select(
    requested_owner UUID,
    requested_name TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_privacy_default_select$
BEGIN
    -- Makes an existing list the owner's default. FALSE when the owner or
    -- the list is gone.
    IF requested_owner IS NULL OR requested_name IS NULL THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM users account
     WHERE account.id = requested_owner
       FOR UPDATE OF account;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM privacy_lists stored
         WHERE stored.owner_id = requested_owner AND stored.name = requested_name
    ) THEN
        RETURN FALSE;
    END IF;
    INSERT INTO privacy_default_lists AS selected (owner_id, list_name)
    VALUES (requested_owner, requested_name)
    ON CONFLICT ON CONSTRAINT privacy_default_lists_pkey
    DO UPDATE SET list_name = EXCLUDED.list_name;
    RETURN TRUE;
END;
$northstar_privacy_default_select$;

CREATE FUNCTION northstar_privacy_default_clear(
    requested_owner UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_privacy_default_clear$
BEGIN
    -- Clears the owner's default list, if any. FALSE when the owner is gone.
    IF requested_owner IS NULL THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM users account
     WHERE account.id = requested_owner
       FOR UPDATE OF account;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    DELETE FROM privacy_default_lists selected
     WHERE selected.owner_id = requested_owner;
    RETURN TRUE;
END;
$northstar_privacy_default_clear$;

CREATE FUNCTION northstar_privacy_active_session_select(
    requested_owner UUID,
    requested_connection UUID,
    requested_name TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_privacy_active_session_select$
BEGIN
    -- Selects an existing list for one connection for 24 hours. FALSE when
    -- the owner or the list is gone. The owner's users row is taken FOR
    -- SHARE: stream management finalization already holds that lock, and
    -- list removal takes it FOR UPDATE before it checks the selections.
    IF requested_owner IS NULL OR requested_connection IS NULL
       OR requested_name IS NULL THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM users account
     WHERE account.id = requested_owner
       FOR SHARE OF account;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM privacy_lists stored
         WHERE stored.owner_id = requested_owner AND stored.name = requested_name
    ) THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM privacy_active_sessions active
     WHERE active.owner_id = requested_owner
       AND active.connection_id = requested_connection
       FOR UPDATE OF active;
    INSERT INTO privacy_active_sessions AS active (owner_id, connection_id, list_name,
                                                   updated_at, expires_at)
    SELECT requested_owner, requested_connection, requested_name,
           observed.at, observed.at + INTERVAL '24 hours'
      FROM (SELECT pg_catalog.clock_timestamp() AS at) observed
    ON CONFLICT ON CONSTRAINT privacy_active_sessions_pkey
    DO UPDATE SET list_name = EXCLUDED.list_name,
                  updated_at = EXCLUDED.updated_at,
                  expires_at = EXCLUDED.expires_at;
    RETURN TRUE;
END;
$northstar_privacy_active_session_select$;

CREATE FUNCTION northstar_privacy_active_session_clear(
    requested_owner UUID,
    requested_connection UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_privacy_active_session_clear$
BEGIN
    -- Clears one connection's selection. FALSE when there was none.
    IF requested_owner IS NULL OR requested_connection IS NULL THEN
        RETURN NULL;
    END IF;
    DELETE FROM privacy_active_sessions active
     WHERE active.owner_id = requested_owner
       AND active.connection_id = requested_connection;
    RETURN FOUND;
END;
$northstar_privacy_active_session_clear$;

CREATE FUNCTION northstar_privacy_active_sessions_renew(
    requested_connections UUID[]
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_privacy_active_sessions_renew$
DECLARE
    renewed BIGINT;
BEGIN
    -- Extends the unexpired selections of the connections by 24 hours from
    -- now and returns how many. A selection that has expired stays expired.
    IF requested_connections IS NULL
       OR pg_catalog.array_position(requested_connections, NULL) IS NOT NULL THEN
        RETURN NULL;
    END IF;
    WITH locked AS MATERIALIZED (
        SELECT live.owner_id, live.connection_id, live.expires_at
          FROM privacy_active_sessions live
         WHERE live.connection_id = ANY (requested_connections)
           AND live.expires_at > pg_catalog.statement_timestamp()
         ORDER BY live.owner_id, live.connection_id
           FOR UPDATE OF live
    ), observed AS MATERIALIZED (
        SELECT pg_catalog.clock_timestamp() AS at FROM locked HAVING pg_catalog.count(*) > 0
    )
    UPDATE privacy_active_sessions AS active
       SET updated_at = observed.at,
           expires_at = observed.at + INTERVAL '24 hours'
      FROM locked CROSS JOIN observed
     WHERE active.owner_id = locked.owner_id
       AND active.connection_id = locked.connection_id
       AND locked.expires_at > observed.at;
    GET DIAGNOSTICS renewed = ROW_COUNT;
    RETURN renewed;
END;
$northstar_privacy_active_sessions_renew$;

CREATE FUNCTION northstar_privacy_active_sessions_reap(
    requested_limit BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_privacy_active_sessions_reap$
DECLARE
    reaped BIGINT;
BEGIN
    -- Deletes up to requested_limit (1 to 10,000) expired selections,
    -- skipping locked ones, and returns how many.
    IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 10000 THEN
        RETURN NULL;
    END IF;
    WITH expired AS MATERIALIZED (
        SELECT stale.owner_id, stale.connection_id
          FROM privacy_active_sessions stale
         WHERE stale.expires_at <= pg_catalog.statement_timestamp()
         ORDER BY stale.expires_at, stale.owner_id, stale.connection_id
         LIMIT requested_limit
           FOR UPDATE OF stale SKIP LOCKED
    )
    DELETE FROM privacy_active_sessions active USING expired
     WHERE active.owner_id = expired.owner_id
       AND active.connection_id = expired.connection_id
       AND active.expires_at <= pg_catalog.statement_timestamp();
    GET DIAGNOSTICS reaped = ROW_COUNT;
    RETURN reaped;
END;
$northstar_privacy_active_sessions_reap$;

CREATE FUNCTION northstar_privacy_active_session_lock(
    requested_owner UUID,
    requested_connection UUID,
    requested_live_after TIMESTAMPTZ,
    requested_list TEXT
) RETURNS TABLE(list_name TEXT, expires_at TIMESTAMPTZ)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_privacy_active_session_lock$
BEGIN
    -- Locks one connection's selection FOR SHARE and returns it. A NULL
    -- requested_live_after takes the selection whether or not it has
    -- expired; a NULL requested_list takes any list.
    IF requested_owner IS NULL OR requested_connection IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT active.list_name::TEXT, active.expires_at
      FROM privacy_active_sessions active
     WHERE active.owner_id = requested_owner
       AND active.connection_id = requested_connection
       AND (requested_live_after IS NULL OR active.expires_at > requested_live_after)
       AND (requested_list IS NULL OR active.list_name = requested_list)
       FOR SHARE OF active;
END;
$northstar_privacy_active_session_lock$;

CREATE FUNCTION northstar_privacy_default_list_lock(
    requested_owner UUID
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_privacy_default_list_lock$
DECLARE
    selected_name TEXT;
BEGIN
    -- Locks the owner's default selection FOR SHARE and returns its list
    -- name, or NULL when there is none.
    IF requested_owner IS NULL THEN
        RETURN NULL;
    END IF;
    SELECT selected.list_name::TEXT INTO selected_name
      FROM privacy_default_lists selected
     WHERE selected.owner_id = requested_owner
       FOR SHARE OF selected;
    RETURN selected_name;
END;
$northstar_privacy_default_list_lock$;

CREATE FUNCTION northstar_privacy_list_lock(
    requested_owner UUID,
    requested_name TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_privacy_list_lock$
BEGIN
    -- Locks one list FOR SHARE. FALSE when it does not exist.
    IF requested_owner IS NULL OR requested_name IS NULL THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM privacy_lists stored
     WHERE stored.owner_id = requested_owner AND stored.name = requested_name
       FOR SHARE OF stored;
    RETURN FOUND;
END;
$northstar_privacy_list_lock$;

CREATE FUNCTION northstar_privacy_list_items_lock(
    requested_owner UUID,
    requested_name TEXT
) RETURNS TABLE(
    item_order BIGINT,
    action TEXT,
    match_type TEXT,
    match_value TEXT,
    filter_message BOOLEAN,
    filter_iq BOOLEAN,
    filter_presence_in BOOLEAN,
    filter_presence_out BOOLEAN
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_privacy_list_items_lock$
BEGIN
    -- Locks one list's items FOR SHARE and returns them in order.
    IF requested_owner IS NULL OR requested_name IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT stored.item_order, stored.action::TEXT, stored.match_type::TEXT,
           stored.match_value::TEXT, stored.filter_message, stored.filter_iq,
           stored.filter_presence_in, stored.filter_presence_out
      FROM privacy_list_items stored
     WHERE stored.owner_id = requested_owner AND stored.list_name = requested_name
     ORDER BY stored.item_order
       FOR SHARE OF stored;
END;
$northstar_privacy_list_items_lock$;

DO $pin_privacy_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'privacy-list capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_privacy_list_replace(uuid,text,int8[],text[],text[],text[],bool[],bool[],bool[],bool[])',
        'northstar_privacy_list_remove(uuid,text)',
        'northstar_privacy_default_select(uuid,text)',
        'northstar_privacy_default_clear(uuid)',
        'northstar_privacy_active_session_select(uuid,uuid,text)',
        'northstar_privacy_active_session_clear(uuid,uuid)',
        'northstar_privacy_active_sessions_renew(uuid[])',
        'northstar_privacy_active_sessions_reap(int8)',
        'northstar_privacy_active_session_lock(uuid,uuid,timestamptz,text)',
        'northstar_privacy_default_list_lock(uuid)',
        'northstar_privacy_list_lock(uuid,text)',
        'northstar_privacy_list_items_lock(uuid,text)'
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
$pin_privacy_capabilities$;
