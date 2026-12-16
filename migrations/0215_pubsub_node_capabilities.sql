-- Move PubSub nodes, items, collection edges and node redirects behind
-- capabilities (database role split, core PubSub slice one).
--
-- Runtime wrote pubsub_nodes, pubsub_items, pubsub_collection_members and
-- pubsub_node_redirects with arbitrary SQL and row-locked pubsub_nodes with
-- FOR UPDATE and FOR KEY SHARE. A caller with arbitrary runtime SQL could
-- create nodes past the per-owner node quota, reconfigure or delete a node it
-- does not own, attach another owner's node to a collection, store items
-- past a node's item limit, payload limit or the owner's storage quota,
-- publish to a node it may not publish to, or retract another publisher's
-- items.
--
-- Every write and every row lock on those four tables now goes through one
-- of the SECURITY DEFINER capabilities below, owned by the migration role,
-- with search_path pinned and EXECUTE granted only to runtime by the
-- capability manifest. Runtime keeps SELECT on the four tables and loses
-- INSERT, UPDATE and DELETE. The identity migration keeps its migrator-role
-- statements.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an
-- empty set for a table result); an authority or precondition failure
-- returns FALSE, and a capability that has started writing undoes its own
-- writes before it returns FALSE.
--
-- Every count or limit check takes the same serializing lock as the runtime
-- path it replaces, inside the capability:
--   * the per-owner node quota under the owner's node-quota advisory lock
--     (hashtextextended(<creator>, 0));
--   * the owner's storage quota under the storage advisory lock
--     (hashtextextended(<creator>, 1)), taken before the collection-graph
--     lock and the node row lock, in the runtime's order;
--   * the item limit and payload limit under the node's FOR UPDATE lock;
--   * a collection's child limit, cycles and the depth limit under the
--     collection-graph advisory lock and FOR UPDATE on both nodes (the
--     existing check_pubsub_collection_edge trigger repeats them).
--
-- The per-owner node quota and the storage quota are runtime settings, so
-- the caller passes them; a caller with arbitrary runtime SQL can pass a
-- larger value. Subscriptions, affiliations and the digest queue stay
-- runtime-writable until the next slice.

CREATE FUNCTION northstar_pubsub_node_lock(
    requested_node UUID
) RETURNS UUID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_node_lock$
DECLARE
    locked_id UUID;
BEGIN
    IF requested_node IS NULL THEN
        RETURN NULL;
    END IF;
    SELECT node.id INTO locked_id
      FROM pubsub_nodes node
     WHERE node.id = requested_node
     FOR UPDATE;
    RETURN locked_id;
END;
$northstar_pubsub_node_lock$;

CREATE FUNCTION northstar_pubsub_node_lock_by_name(
    requested_node TEXT
) RETURNS UUID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_node_lock_by_name$
DECLARE
    locked_id UUID;
BEGIN
    IF requested_node IS NULL
       OR pg_catalog.length(requested_node) NOT BETWEEN 1 AND 1024 THEN
        RETURN NULL;
    END IF;
    SELECT node.id INTO locked_id
      FROM pubsub_nodes node
     WHERE node.node = requested_node
     FOR UPDATE;
    RETURN locked_id;
END;
$northstar_pubsub_node_lock_by_name$;

CREATE FUNCTION northstar_pubsub_nodes_lock(
    requested_nodes UUID[]
) RETURNS SETOF UUID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_nodes_lock$
BEGIN
    IF requested_nodes IS NULL
       OR pg_catalog.array_ndims(requested_nodes) > 1
       OR pg_catalog.cardinality(requested_nodes) > 10000
       OR pg_catalog.array_position(requested_nodes, NULL) IS NOT NULL
       OR (SELECT pg_catalog.count(DISTINCT member) FROM pg_catalog.unnest(requested_nodes) member) <> pg_catalog.cardinality(requested_nodes) THEN
        RETURN;
    END IF;
    -- One total order, so two multi-node lockers contend instead of
    -- deadlocking.
    RETURN QUERY
        SELECT node.id
          FROM pubsub_nodes node
         WHERE node.id = ANY(requested_nodes)
         ORDER BY node.id
         FOR UPDATE;
END;
$northstar_pubsub_nodes_lock$;

CREATE FUNCTION northstar_pubsub_notification_authority_lock(
    requested_sources UUID[]
) RETURNS SETOF UUID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_notification_authority_lock$
DECLARE
    authority_ids UUID[];
BEGIN
    IF requested_sources IS NULL
       OR pg_catalog.array_ndims(requested_sources) > 1
       OR pg_catalog.cardinality(requested_sources) > 10000
       OR pg_catalog.array_position(requested_sources, NULL) IS NOT NULL
       OR (SELECT pg_catalog.count(DISTINCT member) FROM pg_catalog.unnest(requested_sources) member) <> pg_catalog.cardinality(requested_sources) THEN
        RETURN;
    END IF;
    -- The sources and every ancestor collection, locked in UUID order: the
    -- audience snapshot a notification is rendered from.
    WITH RECURSIVE authority(id) AS (
        SELECT source.id FROM pg_catalog.unnest(requested_sources) AS source(id)
        UNION
        SELECT edge.collection_node_id
          FROM authority
          JOIN pubsub_collection_members edge ON edge.child_node_id = authority.id
    )
    SELECT pg_catalog.array_agg(authority.id) INTO authority_ids FROM authority;
    RETURN QUERY
        SELECT node.id
          FROM pubsub_nodes node
         WHERE node.id = ANY(authority_ids)
         ORDER BY node.id
         FOR UPDATE;
END;
$northstar_pubsub_notification_authority_lock$;

CREATE FUNCTION northstar_pubsub_node_key_share_lock(
    requested_node UUID
) RETURNS UUID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_node_key_share_lock$
DECLARE
    locked_id UUID;
BEGIN
    IF requested_node IS NULL THEN
        RETURN NULL;
    END IF;
    SELECT node.id INTO locked_id
      FROM pubsub_nodes node
     WHERE node.id = requested_node
     FOR KEY SHARE;
    RETURN locked_id;
END;
$northstar_pubsub_node_key_share_lock$;

CREATE FUNCTION northstar_pubsub_node_create(
    requested_id UUID,
    requested_node TEXT,
    requested_creator TEXT,
    requested_access_model TEXT,
    requested_publish_model TEXT,
    requested_max_items INTEGER,
    requested_title TEXT,
    requested_description TEXT,
    requested_deliver_payloads BOOLEAN,
    requested_notify_delete BOOLEAN,
    requested_notify_retract BOOLEAN,
    requested_persist_items BOOLEAN,
    requested_send_last_published_item TEXT,
    requested_node_type TEXT,
    requested_deliver_notifications BOOLEAN,
    requested_notify_config BOOLEAN,
    requested_notify_sub BOOLEAN,
    requested_language TEXT,
    requested_payload_type TEXT,
    requested_max_payload_size INTEGER,
    requested_children_max INTEGER,
    requested_children_association_policy TEXT,
    requested_children_association_whitelist TEXT[],
    requested_max_nodes BIGINT,
    requested_event_time TIMESTAMPTZ
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_node_create$
BEGIN
    IF requested_id IS NULL
       OR requested_node IS NULL
       OR pg_catalog.length(requested_node) NOT BETWEEN 1 AND 1024
       OR requested_creator IS NULL
       OR pg_catalog.octet_length(requested_creator) NOT BETWEEN 1 AND 3071
       OR pg_catalog.strpos(requested_creator, '/') <> 0
       OR requested_access_model IS NULL
       OR requested_access_model NOT IN ('open', 'authorize', 'whitelist')
       OR requested_publish_model IS NULL
       OR requested_publish_model NOT IN ('open', 'publishers', 'subscribers')
       OR requested_max_items IS NULL OR requested_max_items NOT BETWEEN 1 AND 1000
       OR requested_deliver_payloads IS NULL
       OR requested_notify_delete IS NULL
       OR requested_notify_retract IS NULL
       OR requested_persist_items IS NULL
       OR requested_send_last_published_item IS NULL
       OR requested_send_last_published_item NOT IN ('never', 'on_sub', 'on_sub_and_presence')
       OR requested_node_type IS NULL
       OR requested_node_type NOT IN ('leaf', 'collection')
       OR requested_deliver_notifications IS NULL
       OR requested_notify_config IS NULL
       OR requested_notify_sub IS NULL
       OR requested_max_payload_size IS NULL
       OR requested_max_payload_size NOT BETWEEN 0 AND 1048576
       OR requested_children_max IS NULL OR requested_children_max NOT BETWEEN 0 AND 1000
       OR requested_children_association_policy IS NULL
       OR requested_children_association_policy NOT IN ('owner', 'whitelist', 'all')
       OR requested_children_association_whitelist IS NULL
       OR pg_catalog.array_ndims(requested_children_association_whitelist) > 1
       OR pg_catalog.cardinality(requested_children_association_whitelist) > 10000
       OR pg_catalog.array_position(requested_children_association_whitelist, NULL) IS NOT NULL
       OR EXISTS (
            SELECT 1 FROM pg_catalog.unnest(requested_children_association_whitelist) member
             WHERE pg_catalog.octet_length(member) NOT BETWEEN 1 AND 3071
                OR pg_catalog.strpos(member, '/') <> 0)
       OR (SELECT pg_catalog.count(DISTINCT member)
             FROM pg_catalog.unnest(requested_children_association_whitelist) member)
          <> pg_catalog.cardinality(requested_children_association_whitelist)
       OR requested_max_nodes IS NULL OR requested_max_nodes < 0
       OR requested_event_time IS NULL
       OR requested_event_time < pg_catalog.now()
       OR requested_event_time > pg_catalog.clock_timestamp() THEN
        RETURN NULL;
    END IF;
    -- The runtime's per-owner node-quota lock.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(requested_creator, 0));
    IF EXISTS (SELECT 1 FROM pubsub_nodes node WHERE node.node = requested_node)
       OR (SELECT pg_catalog.count(*) FROM pubsub_nodes node
            WHERE node.creator_jid = requested_creator) >= requested_max_nodes THEN
        RETURN FALSE;
    END IF;
    INSERT INTO pubsub_nodes AS node (
        id, node, creator_jid, access_model, publish_model, max_items, title, description, deliver_payloads, notify_delete, notify_retract, persist_items, send_last_published_item, node_type, deliver_notifications, notify_config, notify_sub, language, payload_type, max_payload_size, children_max, children_association_policy, children_association_whitelist, created_at, updated_at)
    VALUES (
        requested_id, requested_node, requested_creator, requested_access_model, requested_publish_model, requested_max_items, requested_title, requested_description, requested_deliver_payloads, requested_notify_delete, requested_notify_retract, requested_persist_items, requested_send_last_published_item, requested_node_type, requested_deliver_notifications, requested_notify_config, requested_notify_sub, requested_language, requested_payload_type, requested_max_payload_size, requested_children_max, requested_children_association_policy, requested_children_association_whitelist,
        requested_event_time, requested_event_time)
    ON CONFLICT (node) DO NOTHING;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    INSERT INTO pubsub_affiliations (node_id, jid, affiliation)
    VALUES (requested_id, requested_creator, 'owner');
    RETURN TRUE;
END;
$northstar_pubsub_node_create$;

CREATE FUNCTION northstar_pubsub_collection_edge_insert(
    requested_collection UUID,
    requested_child UUID,
    requested_requester TEXT,
    requested_event_time TIMESTAMPTZ
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_collection_edge_insert$
DECLARE
    collection_row pubsub_nodes%ROWTYPE;
BEGIN
    IF requested_collection IS NULL
       OR requested_child IS NULL
       OR requested_collection = requested_child
       OR requested_requester IS NULL
       OR pg_catalog.octet_length(requested_requester) NOT BETWEEN 1 AND 3071
       OR pg_catalog.strpos(requested_requester, '/') <> 0
       OR requested_event_time IS NULL
       OR requested_event_time < pg_catalog.now()
       OR requested_event_time > pg_catalog.clock_timestamp() THEN
        RETURN NULL;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('pubsub-collection-graph', 0));
    PERFORM 1 FROM pubsub_nodes node
     WHERE node.id IN (requested_collection, requested_child)
     ORDER BY node.id
     FOR UPDATE;
    SELECT * INTO collection_row FROM pubsub_nodes node WHERE node.id = requested_collection;
    IF NOT FOUND
       OR NOT EXISTS (SELECT 1 FROM pubsub_nodes node WHERE node.id = requested_child)
       OR collection_row.node_type <> 'collection'
       -- XEP-0248 association is performed by an owner of the child node.
       OR NOT EXISTS (
            SELECT 1 FROM pubsub_affiliations affiliation
             WHERE affiliation.node_id = requested_child
               AND affiliation.jid = requested_requester
               AND affiliation.affiliation = 'owner') THEN
        RETURN FALSE;
    END IF;
    IF EXISTS (
        SELECT 1 FROM pubsub_collection_members edge
         WHERE edge.collection_node_id = requested_collection
           AND edge.child_node_id = requested_child) THEN
        RETURN TRUE;
    END IF;
    IF NOT (collection_row.children_association_policy = 'all'
            OR (collection_row.children_association_policy = 'whitelist'
                AND requested_requester = ANY(collection_row.children_association_whitelist))
            OR EXISTS (
            SELECT 1 FROM pubsub_affiliations affiliation
             WHERE affiliation.node_id = requested_collection
               AND affiliation.jid = requested_requester
               AND affiliation.affiliation = 'owner')) THEN
        RETURN FALSE;
    END IF;
    BEGIN
        -- check_pubsub_collection_edge enforces the child limit, cycles and
        -- the depth limit under the locks held above.
        INSERT INTO pubsub_collection_members (collection_node_id, child_node_id, created_at)
        VALUES (requested_collection, requested_child, requested_event_time);
    EXCEPTION WHEN check_violation THEN
        RETURN FALSE;
    END;
    RETURN TRUE;
END;
$northstar_pubsub_collection_edge_insert$;

CREATE FUNCTION northstar_pubsub_collection_edge_delete(
    requested_collection UUID,
    requested_child UUID,
    requested_requester TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_collection_edge_delete$
BEGIN
    IF requested_collection IS NULL
       OR requested_child IS NULL
       OR requested_collection = requested_child
       OR requested_requester IS NULL
       OR pg_catalog.octet_length(requested_requester) NOT BETWEEN 1 AND 3071
       OR pg_catalog.strpos(requested_requester, '/') <> 0 THEN
        RETURN NULL;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('pubsub-collection-graph', 0));
    PERFORM 1 FROM pubsub_nodes node
     WHERE node.id IN (requested_collection, requested_child)
     ORDER BY node.id
     FOR UPDATE;
    IF NOT EXISTS (
            SELECT 1 FROM pubsub_affiliations affiliation
             WHERE affiliation.node_id = requested_collection
               AND affiliation.jid = requested_requester
               AND affiliation.affiliation = 'owner')
       AND NOT EXISTS (
            SELECT 1 FROM pubsub_affiliations affiliation
             WHERE affiliation.node_id = requested_child
               AND affiliation.jid = requested_requester
               AND affiliation.affiliation = 'owner') THEN
        RETURN FALSE;
    END IF;
    DELETE FROM pubsub_collection_members edge
     WHERE edge.collection_node_id = requested_collection
       AND edge.child_node_id = requested_child;
    RETURN FOUND;
END;
$northstar_pubsub_collection_edge_delete$;

CREATE FUNCTION northstar_pubsub_node_configure(
    requested_node UUID,
    requested_requester TEXT,
    requested_access_model TEXT,
    requested_publish_model TEXT,
    requested_max_items INTEGER,
    requested_title TEXT,
    requested_description TEXT,
    requested_deliver_payloads BOOLEAN,
    requested_notify_delete BOOLEAN,
    requested_notify_retract BOOLEAN,
    requested_persist_items BOOLEAN,
    requested_send_last_published_item TEXT,
    requested_node_type TEXT,
    requested_deliver_notifications BOOLEAN,
    requested_notify_config BOOLEAN,
    requested_notify_sub BOOLEAN,
    requested_language TEXT,
    requested_payload_type TEXT,
    requested_max_payload_size INTEGER,
    requested_children_max INTEGER,
    requested_children_association_policy TEXT,
    requested_children_association_whitelist TEXT[],
    requested_parents UUID[],
    requested_children UUID[],
    requested_event_time TIMESTAMPTZ
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_node_configure$
DECLARE
    current_row pubsub_nodes%ROWTYPE;
    parent_row pubsub_nodes%ROWTYPE;
    endpoint UUID;
BEGIN
    IF requested_node IS NULL
       OR requested_requester IS NULL
       OR pg_catalog.octet_length(requested_requester) NOT BETWEEN 1 AND 3071
       OR pg_catalog.strpos(requested_requester, '/') <> 0
       OR requested_access_model IS NULL
       OR requested_access_model NOT IN ('open', 'authorize', 'whitelist')
       OR requested_publish_model IS NULL
       OR requested_publish_model NOT IN ('open', 'publishers', 'subscribers')
       OR requested_max_items IS NULL OR requested_max_items NOT BETWEEN 1 AND 1000
       OR requested_deliver_payloads IS NULL
       OR requested_notify_delete IS NULL
       OR requested_notify_retract IS NULL
       OR requested_persist_items IS NULL
       OR requested_send_last_published_item IS NULL
       OR requested_send_last_published_item NOT IN ('never', 'on_sub', 'on_sub_and_presence')
       OR requested_node_type IS NULL
       OR requested_node_type NOT IN ('leaf', 'collection')
       OR requested_deliver_notifications IS NULL
       OR requested_notify_config IS NULL
       OR requested_notify_sub IS NULL
       OR requested_max_payload_size IS NULL
       OR requested_max_payload_size NOT BETWEEN 0 AND 1048576
       OR requested_children_max IS NULL OR requested_children_max NOT BETWEEN 0 AND 1000
       OR requested_children_association_policy IS NULL
       OR requested_children_association_policy NOT IN ('owner', 'whitelist', 'all')
       OR requested_children_association_whitelist IS NULL
       OR pg_catalog.array_ndims(requested_children_association_whitelist) > 1
       OR pg_catalog.cardinality(requested_children_association_whitelist) > 10000
       OR pg_catalog.array_position(requested_children_association_whitelist, NULL) IS NOT NULL
       OR EXISTS (
            SELECT 1 FROM pg_catalog.unnest(requested_children_association_whitelist) member
             WHERE pg_catalog.octet_length(member) NOT BETWEEN 1 AND 3071
                OR pg_catalog.strpos(member, '/') <> 0)
       OR (SELECT pg_catalog.count(DISTINCT member)
             FROM pg_catalog.unnest(requested_children_association_whitelist) member)
          <> pg_catalog.cardinality(requested_children_association_whitelist)
       OR requested_parents IS NULL
       OR pg_catalog.array_ndims(requested_parents) > 1
       OR pg_catalog.cardinality(requested_parents) > 10000
       OR pg_catalog.array_position(requested_parents, NULL) IS NOT NULL
       OR (SELECT pg_catalog.count(DISTINCT member) FROM pg_catalog.unnest(requested_parents) member) <> pg_catalog.cardinality(requested_parents)
       OR requested_children IS NULL
       OR pg_catalog.array_ndims(requested_children) > 1
       OR pg_catalog.cardinality(requested_children) > 1000
       OR pg_catalog.array_position(requested_children, NULL) IS NOT NULL
       OR (SELECT pg_catalog.count(DISTINCT member) FROM pg_catalog.unnest(requested_children) member) <> pg_catalog.cardinality(requested_children)
       OR requested_node = ANY(requested_parents)
       OR requested_node = ANY(requested_children)
       OR pg_catalog.cardinality(requested_children) > requested_children_max
       OR (requested_node_type = 'leaf' AND pg_catalog.cardinality(requested_children) > 0)
       OR requested_event_time IS NULL
       OR requested_event_time < pg_catalog.now()
       OR requested_event_time > pg_catalog.clock_timestamp() THEN
        RETURN NULL;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('pubsub-collection-graph', 0));
    SELECT * INTO current_row FROM pubsub_nodes node WHERE node.id = requested_node FOR UPDATE;
    IF NOT FOUND
       OR NOT EXISTS (
            SELECT 1 FROM pubsub_affiliations affiliation
             WHERE affiliation.node_id = requested_node
               AND affiliation.jid = requested_requester
               AND affiliation.affiliation = 'owner')
       OR (current_row.node_type = 'collection' AND requested_node_type <> 'collection') THEN
        RETURN FALSE;
    END IF;
    -- Every endpoint of an old or a new edge, in one total order.
    PERFORM 1 FROM pubsub_nodes node
     WHERE node.id = ANY(requested_parents)
        OR node.id = ANY(requested_children)
        OR node.id IN (
            SELECT edge.collection_node_id FROM pubsub_collection_members edge
             WHERE edge.child_node_id = requested_node
            UNION
            SELECT edge.child_node_id FROM pubsub_collection_members edge
             WHERE edge.collection_node_id = requested_node)
     ORDER BY node.id
     FOR UPDATE;
    FOREACH endpoint IN ARRAY requested_parents LOOP
        SELECT * INTO parent_row FROM pubsub_nodes node WHERE node.id = endpoint;
        IF NOT FOUND
           OR parent_row.node_type <> 'collection'
           -- A kept edge stays; a new one needs the collection's policy.
           OR NOT (EXISTS (
                       SELECT 1 FROM pubsub_collection_members edge
                        WHERE edge.collection_node_id = endpoint
                          AND edge.child_node_id = requested_node)
                   OR parent_row.children_association_policy = 'all'
                   OR (parent_row.children_association_policy = 'whitelist'
                       AND requested_requester = ANY(parent_row.children_association_whitelist))
                   OR EXISTS (
            SELECT 1 FROM pubsub_affiliations affiliation
             WHERE affiliation.node_id = endpoint
               AND affiliation.jid = requested_requester
               AND affiliation.affiliation = 'owner')) THEN
            RETURN FALSE;
        END IF;
    END LOOP;
    FOREACH endpoint IN ARRAY requested_children LOOP
        IF NOT EXISTS (SELECT 1 FROM pubsub_nodes node WHERE node.id = endpoint)
           OR NOT EXISTS (
            SELECT 1 FROM pubsub_affiliations affiliation
             WHERE affiliation.node_id = endpoint
               AND affiliation.jid = requested_requester
               AND affiliation.affiliation = 'owner') THEN
            RETURN FALSE;
        END IF;
    END LOOP;
    BEGIN
        DELETE FROM pubsub_collection_members edge
         WHERE edge.child_node_id = requested_node
            OR edge.collection_node_id = requested_node;
        IF current_row.node_type = 'leaf' AND requested_node_type = 'collection' THEN
            DELETE FROM pubsub_items item WHERE item.node_id = requested_node;
        END IF;
        -- The node kind changes before edges are inserted so the edge
        -- trigger sees it.
        UPDATE pubsub_nodes node
           SET access_model = requested_access_model,
           publish_model = requested_publish_model,
           max_items = requested_max_items,
           title = requested_title,
           description = requested_description,
           deliver_payloads = requested_deliver_payloads,
           notify_delete = requested_notify_delete,
           notify_retract = requested_notify_retract,
           persist_items = requested_persist_items,
           send_last_published_item = requested_send_last_published_item,
           node_type = requested_node_type,
           deliver_notifications = requested_deliver_notifications,
           notify_config = requested_notify_config,
           notify_sub = requested_notify_sub,
           language = requested_language,
           payload_type = requested_payload_type,
           max_payload_size = requested_max_payload_size,
           children_max = requested_children_max,
           children_association_policy = requested_children_association_policy,
           children_association_whitelist = requested_children_association_whitelist,
               updated_at = requested_event_time
         WHERE node.id = requested_node;
        -- check_pubsub_collection_edge enforces each collection's child
        -- limit, cycles and the depth limit under the locks held above.
        INSERT INTO pubsub_collection_members (collection_node_id, child_node_id, created_at)
        SELECT parent.id, requested_node, requested_event_time
          FROM pg_catalog.unnest(requested_parents) WITH ORDINALITY AS parent(id, ordinal)
         ORDER BY parent.ordinal;
        INSERT INTO pubsub_collection_members (collection_node_id, child_node_id, created_at)
        SELECT requested_node, child.id, requested_event_time
          FROM pg_catalog.unnest(requested_children) WITH ORDINALITY AS child(id, ordinal)
         ORDER BY child.ordinal;
    EXCEPTION WHEN check_violation THEN
        RETURN FALSE;
    END;
    IF requested_persist_items THEN
        DELETE FROM pubsub_items item
         WHERE item.node_id = requested_node
           AND item.id NOT IN (
               SELECT kept.id FROM pubsub_items kept
                WHERE kept.node_id = requested_node
                ORDER BY kept.created_at DESC, kept.id DESC
                LIMIT requested_max_items);
    ELSE
        DELETE FROM pubsub_items item WHERE item.node_id = requested_node;
    END IF;
    RETURN TRUE;
END;
$northstar_pubsub_node_configure$;

CREATE FUNCTION northstar_pubsub_node_purge(
    requested_node UUID,
    requested_requester TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_node_purge$
DECLARE
    current_row pubsub_nodes%ROWTYPE;
BEGIN
    IF requested_node IS NULL OR requested_requester IS NULL
       OR pg_catalog.octet_length(requested_requester) NOT BETWEEN 1 AND 3071
       OR pg_catalog.strpos(requested_requester, '/') <> 0 THEN
        RETURN NULL;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('pubsub-collection-graph', 0));
    SELECT * INTO current_row FROM pubsub_nodes node WHERE node.id = requested_node FOR UPDATE;
    IF NOT FOUND
       OR current_row.node_type <> 'leaf'
       OR NOT current_row.persist_items
       OR NOT EXISTS (
            SELECT 1 FROM pubsub_affiliations affiliation
             WHERE affiliation.node_id = requested_node
               AND affiliation.jid = requested_requester
               AND affiliation.affiliation = 'owner') THEN
        RETURN FALSE;
    END IF;
    DELETE FROM pubsub_items item WHERE item.node_id = requested_node;
    RETURN TRUE;
END;
$northstar_pubsub_node_purge$;

CREATE FUNCTION northstar_pubsub_node_delete(
    requested_node UUID,
    requested_requester TEXT,
    requested_redirect TEXT,
    requested_event_time TIMESTAMPTZ
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_node_delete$
DECLARE
    deleted_name TEXT;
BEGIN
    IF requested_node IS NULL
       OR requested_requester IS NULL
       OR pg_catalog.octet_length(requested_requester) NOT BETWEEN 1 AND 3071
       OR pg_catalog.strpos(requested_requester, '/') <> 0
       OR pg_catalog.octet_length(requested_redirect) NOT BETWEEN 1 AND 2048
       OR requested_event_time IS NULL
       OR requested_event_time < pg_catalog.now()
       OR requested_event_time > pg_catalog.clock_timestamp() THEN
        RETURN NULL;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('pubsub-collection-graph', 0));
    SELECT node.node INTO deleted_name
      FROM pubsub_nodes node WHERE node.id = requested_node FOR UPDATE;
    IF NOT FOUND OR NOT EXISTS (
            SELECT 1 FROM pubsub_affiliations affiliation
             WHERE affiliation.node_id = requested_node
               AND affiliation.jid = requested_requester
               AND affiliation.affiliation = 'owner') THEN
        RETURN FALSE;
    END IF;
    DELETE FROM pubsub_nodes node WHERE node.id = requested_node;
    IF requested_redirect IS NULL THEN
        DELETE FROM pubsub_node_redirects redirect WHERE redirect.node = deleted_name;
    ELSE
        INSERT INTO pubsub_node_redirects AS redirect (node, uri, created_at, expires_at)
        VALUES (deleted_name, requested_redirect, requested_event_time,
                requested_event_time + INTERVAL '30 days')
        ON CONFLICT (node) DO UPDATE
           SET uri = EXCLUDED.uri,
               created_at = EXCLUDED.created_at,
               expires_at = EXCLUDED.expires_at;
    END IF;
    RETURN TRUE;
END;
$northstar_pubsub_node_delete$;

CREATE FUNCTION northstar_pubsub_items_publish(
    requested_node UUID,
    requested_publisher TEXT,
    requested_item_ids TEXT[],
    requested_payloads TEXT[],
    requested_max_storage_bytes BIGINT,
    requested_event_time TIMESTAMPTZ
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_items_publish$
DECLARE
    creator TEXT;
    current_row pubsub_nodes%ROWTYPE;
    first_item_time TIMESTAMPTZ;
    stored_bytes BIGINT;
BEGIN
    IF requested_node IS NULL
       OR requested_publisher IS NULL
       OR pg_catalog.octet_length(requested_publisher) NOT BETWEEN 1 AND 3071
       OR pg_catalog.strpos(requested_publisher, '/') <> 0
       OR requested_item_ids IS NULL
       OR pg_catalog.array_ndims(requested_item_ids) > 1
       OR pg_catalog.cardinality(requested_item_ids) > 1000
       OR pg_catalog.array_position(requested_item_ids, NULL) IS NOT NULL
       OR requested_payloads IS NULL
       OR pg_catalog.array_ndims(requested_payloads) > 1
       OR pg_catalog.cardinality(requested_payloads) > 1000
       OR pg_catalog.array_position(requested_payloads, NULL) IS NOT NULL
       OR pg_catalog.cardinality(requested_item_ids) = 0
       OR pg_catalog.cardinality(requested_item_ids) <> pg_catalog.cardinality(requested_payloads)
       OR EXISTS (SELECT 1 FROM pg_catalog.unnest(requested_item_ids) item_id
                   WHERE pg_catalog.length(item_id) NOT BETWEEN 1 AND 1024)
       OR (SELECT pg_catalog.count(DISTINCT item_id)
             FROM pg_catalog.unnest(requested_item_ids) item_id)
          <> pg_catalog.cardinality(requested_item_ids)
       OR EXISTS (SELECT 1 FROM pg_catalog.unnest(requested_payloads) payload
                   WHERE pg_catalog.octet_length(payload) > 1048576)
       OR requested_max_storage_bytes IS NULL OR requested_max_storage_bytes < 0
       OR requested_event_time IS NULL
       OR requested_event_time < pg_catalog.now()
       OR requested_event_time > pg_catalog.clock_timestamp() THEN
        RETURN NULL;
    END IF;
    -- The runtime's lock order: the owner's storage-quota lock, the
    -- collection-graph lock, then the node row.
    SELECT node.creator_jid INTO creator FROM pubsub_nodes node WHERE node.id = requested_node;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(creator, 1));
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('pubsub-collection-graph', 0));
    SELECT * INTO current_row FROM pubsub_nodes node WHERE node.id = requested_node FOR UPDATE;
    IF NOT FOUND
       OR current_row.creator_jid <> creator
       OR current_row.node_type <> 'leaf'
       OR NOT (SELECT CASE
               WHEN publisher_affiliation = 'outcast' THEN FALSE
               WHEN publisher_affiliation IN ('owner', 'publisher', 'publish-only') THEN TRUE
               WHEN current_row.publish_model = 'open' AND current_row.access_model = 'open' THEN TRUE
               WHEN current_row.publish_model = 'open'
                    THEN publisher_affiliation IS NOT DISTINCT FROM 'member' OR publisher_subscribed
               WHEN current_row.publish_model = 'subscribers' THEN publisher_subscribed
               ELSE FALSE
             END
          FROM (SELECT
                  (SELECT affiliation.affiliation FROM pubsub_affiliations affiliation
                    WHERE affiliation.node_id = current_row.id
                      AND affiliation.jid = requested_publisher) AS publisher_affiliation,
                  EXISTS (
                      SELECT 1 FROM pubsub_subscriptions subscription
                       WHERE subscription.node_id = current_row.id
                         AND (subscription.jid = requested_publisher
                              OR pg_catalog.split_part(subscription.jid, '/', 1) = requested_publisher)
                         AND subscription.state = 'subscribed'
                         AND (subscription.expire IS NULL
                              OR subscription.expire > requested_event_time)
                  ) AS publisher_subscribed) authority)
       OR EXISTS (SELECT 1 FROM pg_catalog.unnest(requested_payloads) payload
                   WHERE pg_catalog.octet_length(payload) > current_row.max_payload_size) THEN
        RETURN FALSE;
    END IF;
    IF NOT current_row.persist_items THEN
        RETURN TRUE;
    END IF;
    -- The quota covers everything stored on the creator's nodes. Other
    -- publishers are refused once that total is full; the creator is
    -- charged only for their own items. The total is the one this
    -- publication would leave: the node keeps its max_items newest items,
    -- and the published items are newer than every stored one. It is
    -- computed before writing, so a refusal changes nothing and the rows of
    -- an accepted publication belong to the caller's transaction itself.
    WITH published AS (
        SELECT published.item_id, published.payload, published.ordinal
          FROM ROWS FROM (pg_catalog.unnest(requested_item_ids),
                          pg_catalog.unnest(requested_payloads))
               WITH ORDINALITY AS published(item_id, payload, ordinal)
    ), kept_published AS (
        SELECT published.payload FROM published
         ORDER BY published.ordinal DESC
         LIMIT current_row.max_items
    ), kept_stored AS (
        SELECT item.xml_payload, item.publisher_jid FROM pubsub_items item
         WHERE item.node_id = requested_node
           AND item.item_id NOT IN (SELECT published.item_id FROM published)
         ORDER BY item.created_at DESC, item.id DESC
         LIMIT GREATEST(current_row.max_items - (SELECT pg_catalog.count(*) FROM kept_published), 0)
    )
    SELECT (SELECT COALESCE(pg_catalog.sum(pg_catalog.octet_length(item.xml_payload)), 0)
              FROM pubsub_items item
              JOIN pubsub_nodes node ON node.id = item.node_id
             WHERE node.creator_jid = creator
               AND item.node_id <> requested_node
               AND (requested_publisher <> creator OR item.publisher_jid = creator))
         + (SELECT COALESCE(pg_catalog.sum(pg_catalog.octet_length(kept.payload)), 0)
              FROM kept_published kept)
         + (SELECT COALESCE(pg_catalog.sum(pg_catalog.octet_length(kept.xml_payload)), 0)
              FROM kept_stored kept
             WHERE requested_publisher <> creator OR kept.publisher_jid = creator)
      INTO stored_bytes;
    IF stored_bytes > requested_max_storage_bytes THEN
        RETURN FALSE;
    END IF;
    -- Items of one publication keep their order: each is one microsecond
    -- after the previous one and after the newest retained item.
    SELECT GREATEST(requested_event_time,
                    COALESCE(pg_catalog.max(item.created_at) + INTERVAL '1 microsecond',
                             requested_event_time))
      INTO first_item_time
      FROM pubsub_items item WHERE item.node_id = requested_node;
    INSERT INTO pubsub_items AS item (id, node_id, item_id, publisher_jid, xml_payload, created_at)
    SELECT pg_catalog.gen_random_uuid(), requested_node, published.item_id,
           requested_publisher, published.payload,
           first_item_time + (published.ordinal - 1) * INTERVAL '1 microsecond'
      FROM ROWS FROM (pg_catalog.unnest(requested_item_ids),
                      pg_catalog.unnest(requested_payloads))
           WITH ORDINALITY AS published(item_id, payload, ordinal)
     ORDER BY published.ordinal
    ON CONFLICT (node_id, item_id) DO UPDATE
       SET publisher_jid = EXCLUDED.publisher_jid,
           xml_payload = EXCLUDED.xml_payload,
           created_at = EXCLUDED.created_at;
    DELETE FROM pubsub_items item
     WHERE item.node_id = requested_node
       AND item.id NOT IN (
           SELECT kept.id FROM pubsub_items kept
            WHERE kept.node_id = requested_node
            ORDER BY kept.created_at DESC, kept.id DESC
            LIMIT current_row.max_items);
    RETURN TRUE;
END;
$northstar_pubsub_items_publish$;

CREATE FUNCTION northstar_pubsub_items_retract(
    requested_node UUID,
    requested_requester TEXT,
    requested_item_ids TEXT[],
    requested_event_time TIMESTAMPTZ
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_items_retract$
DECLARE
    current_row pubsub_nodes%ROWTYPE;
    requester_owns BOOLEAN;
BEGIN
    IF requested_node IS NULL
       OR requested_requester IS NULL
       OR pg_catalog.octet_length(requested_requester) NOT BETWEEN 1 AND 3071
       OR pg_catalog.strpos(requested_requester, '/') <> 0
       OR requested_item_ids IS NULL
       OR pg_catalog.array_ndims(requested_item_ids) > 1
       OR pg_catalog.cardinality(requested_item_ids) > 1000
       OR pg_catalog.array_position(requested_item_ids, NULL) IS NOT NULL
       OR pg_catalog.cardinality(requested_item_ids) = 0
       OR (SELECT pg_catalog.count(DISTINCT item_id)
             FROM pg_catalog.unnest(requested_item_ids) item_id)
          <> pg_catalog.cardinality(requested_item_ids)
       OR requested_event_time IS NULL
       OR requested_event_time < pg_catalog.now()
       OR requested_event_time > pg_catalog.clock_timestamp() THEN
        RETURN NULL;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('pubsub-collection-graph', 0));
    SELECT * INTO current_row FROM pubsub_nodes node WHERE node.id = requested_node FOR UPDATE;
    IF NOT FOUND
       OR current_row.node_type <> 'leaf'
       OR NOT current_row.persist_items
       OR NOT (SELECT CASE
               WHEN publisher_affiliation = 'outcast' THEN FALSE
               WHEN publisher_affiliation IN ('owner', 'publisher', 'publish-only') THEN TRUE
               WHEN current_row.publish_model = 'open' AND current_row.access_model = 'open' THEN TRUE
               WHEN current_row.publish_model = 'open'
                    THEN publisher_affiliation IS NOT DISTINCT FROM 'member' OR publisher_subscribed
               WHEN current_row.publish_model = 'subscribers' THEN publisher_subscribed
               ELSE FALSE
             END
          FROM (SELECT
                  (SELECT affiliation.affiliation FROM pubsub_affiliations affiliation
                    WHERE affiliation.node_id = current_row.id
                      AND affiliation.jid = requested_requester) AS publisher_affiliation,
                  EXISTS (
                      SELECT 1 FROM pubsub_subscriptions subscription
                       WHERE subscription.node_id = current_row.id
                         AND (subscription.jid = requested_requester
                              OR pg_catalog.split_part(subscription.jid, '/', 1) = requested_requester)
                         AND subscription.state = 'subscribed'
                         AND (subscription.expire IS NULL
                              OR subscription.expire > requested_event_time)
                  ) AS publisher_subscribed) authority) THEN
        RETURN FALSE;
    END IF;
    requester_owns := EXISTS (
            SELECT 1 FROM pubsub_affiliations affiliation
             WHERE affiliation.node_id = requested_node
               AND affiliation.jid = requested_requester
               AND affiliation.affiliation = 'owner');
    -- Every item must exist, and a publisher who does not own the node
    -- retracts only its own items.
    IF (SELECT pg_catalog.count(*) FROM pubsub_items item
         WHERE item.node_id = requested_node
           AND item.item_id = ANY(requested_item_ids)
           AND (requester_owns OR item.publisher_jid = requested_requester))
       <> pg_catalog.cardinality(requested_item_ids) THEN
        RETURN FALSE;
    END IF;
    DELETE FROM pubsub_items item
     WHERE item.node_id = requested_node
       AND item.item_id = ANY(requested_item_ids);
    RETURN TRUE;
END;
$northstar_pubsub_items_retract$;

-- Private: the account-deletion authority proof of
-- northstar_personal_admissions_release_account (migration 0187), shared by
-- the PubSub account-release capabilities. Not granted to any login.
CREATE FUNCTION northstar_pubsub_account_deletion_authorized(
    requested_user UUID,
    requested_account TEXT,
    admin_claim_token TEXT,
    admin_actor UUID,
    admin_actor_username TEXT,
    admin_generation BIGINT,
    admin_target_digest BYTEA
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_account_deletion_authorized$
DECLARE
    locked_username TEXT;
    locked_disabled BOOLEAN;
    claim_session UUID;
BEGIN
    IF requested_user IS NULL
       OR requested_account IS NULL
       OR pg_catalog.octet_length(requested_account) NOT BETWEEN 3 AND 3071
       OR pg_catalog.strpos(requested_account, '@') <= 1
       OR pg_catalog.split_part(requested_account, '@', 2) = ''
       OR pg_catalog.split_part(requested_account, '@', 3) <> ''
       OR pg_catalog.strpos(requested_account, '/') <> 0 THEN
        RETURN NULL;
    END IF;
    SELECT account.username, account.is_disabled
      INTO locked_username, locked_disabled
      FROM users account
     WHERE account.id = requested_user
     FOR UPDATE;
    IF NOT FOUND
       OR pg_catalog.split_part(requested_account, '@', 1) <> locked_username THEN
        RETURN FALSE;
    END IF;
    IF admin_claim_token IS NULL THEN
        -- The precondition northstar_user_delete_quiesced finalizes.
        RETURN locked_disabled AND EXISTS (
            SELECT 1 FROM account_deletion_requests request
             WHERE request.user_id = requested_user);
    END IF;
    IF admin_actor IS NULL OR admin_actor = requested_user THEN
        RETURN FALSE;
    END IF;
    claim_session := northstar_admin_command_lock_claim(
        admin_claim_token, admin_actor, admin_actor_username, admin_generation,
        'http://jabber.org/protocol/admin#delete-user', admin_target_digest);
    IF claim_session IS NULL THEN
        RETURN FALSE;
    END IF;
    -- northstar_admin_command_issue_delete_cleanup binds the exact bare JID,
    -- in the administrator's own domain, to the claimed operation.
    RETURN EXISTS (
        SELECT 1
          FROM admin_command_sessions command_session
          JOIN admin_session_cleanup_effects effect
            ON effect.command_operation_id = command_session.operation_id
         WHERE command_session.id = claim_session
           AND effect.kind = 'account_generation'
           AND effect.user_id = requested_user
           AND effect.bare_jid = requested_account);
END;
$northstar_pubsub_account_deletion_authorized$;

CREATE FUNCTION northstar_pubsub_account_nodes_release(
    requested_user UUID,
    requested_account TEXT,
    admin_claim_token TEXT,
    admin_actor UUID,
    admin_actor_username TEXT,
    admin_generation BIGINT,
    admin_target_digest BYTEA
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_account_nodes_release$
DECLARE
    authorized BOOLEAN;
BEGIN
    authorized := northstar_pubsub_account_deletion_authorized(
        requested_user, requested_account, admin_claim_token, admin_actor,
        admin_actor_username, admin_generation, admin_target_digest);
    IF authorized IS NULL THEN
        RETURN NULL;
    ELSIF NOT authorized THEN
        RETURN FALSE;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('pubsub-collection-graph', 0));
    -- Nodes the account created, and nodes it alone owns, go with it; their
    -- items, edges and node-scoped rows cascade. Locked in one total order.
    WITH released AS MATERIALIZED (
        SELECT node.id
          FROM pubsub_nodes node
         WHERE node.creator_jid = requested_account
            OR (EXISTS (
                    SELECT 1 FROM pubsub_affiliations mine
                     WHERE mine.node_id = node.id AND mine.jid = requested_account
                       AND mine.affiliation = 'owner')
                AND NOT EXISTS (
                    SELECT 1 FROM pubsub_affiliations other
                     WHERE other.node_id = node.id AND other.jid <> requested_account
                       AND other.affiliation = 'owner'))
         ORDER BY node.id
         FOR UPDATE
    )
    DELETE FROM pubsub_nodes node USING released WHERE node.id = released.id;
    WITH listed AS MATERIALIZED (
        SELECT node.id
          FROM pubsub_nodes node
         WHERE requested_account = ANY(node.children_association_whitelist)
         ORDER BY node.id
         FOR UPDATE
    )
    UPDATE pubsub_nodes node
       SET children_association_whitelist =
               pg_catalog.array_remove(node.children_association_whitelist, requested_account),
           updated_at = pg_catalog.now()
      FROM listed
     WHERE node.id = listed.id;
    RETURN TRUE;
END;
$northstar_pubsub_account_nodes_release$;

DO $pin_pubsub_node_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'PubSub node capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_pubsub_node_lock(uuid)',
        'northstar_pubsub_node_lock_by_name(text)',
        'northstar_pubsub_nodes_lock(uuid[])',
        'northstar_pubsub_notification_authority_lock(uuid[])',
        'northstar_pubsub_node_key_share_lock(uuid)',
        'northstar_pubsub_node_create(uuid,text,text,text,text,int4,text,text,bool,bool,bool,bool,text,text,bool,bool,bool,text,text,int4,int4,text,text[],int8,timestamptz)',
        'northstar_pubsub_collection_edge_insert(uuid,uuid,text,timestamptz)',
        'northstar_pubsub_collection_edge_delete(uuid,uuid,text)',
        'northstar_pubsub_node_configure(uuid,text,text,text,int4,text,text,bool,bool,bool,bool,text,text,bool,bool,bool,text,text,int4,int4,text,text[],uuid[],uuid[],timestamptz)',
        'northstar_pubsub_node_purge(uuid,text)',
        'northstar_pubsub_node_delete(uuid,text,text,timestamptz)',
        'northstar_pubsub_items_publish(uuid,text,text[],text[],int8,timestamptz)',
        'northstar_pubsub_items_retract(uuid,text,text[],timestamptz)',
        'northstar_pubsub_account_deletion_authorized(uuid,text,text,uuid,text,int8,bytea)',
        'northstar_pubsub_account_nodes_release(uuid,text,text,uuid,text,int8,bytea)'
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
$pin_pubsub_node_capabilities$;
