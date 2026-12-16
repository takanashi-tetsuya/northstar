-- Move PEP nodes, items and subscriptions behind capabilities (database
-- role split, PubSub/PEP slice one).
--
-- Runtime wrote pep_nodes, pep_items and pep_subscriptions with arbitrary
-- SQL and row-locked them with FOR UPDATE and FOR SHARE. A caller with
-- arbitrary runtime SQL could create or reconfigure a node for a disabled
-- account, store items in a node that does not persist items or past its
-- item limit, bind a subscription to another local account, exceed the
-- per-node subscription limit, or cancel subscriptions the owner's roster
-- still grants.
--
-- Every write and every row lock on those tables now goes through one of the
-- SECURITY DEFINER capabilities below, owned by the migration role, with
-- search_path pinned and EXECUTE granted only to runtime by the capability
-- manifest. Runtime keeps SELECT on the three tables and loses INSERT,
-- UPDATE and DELETE. The identity migration and the PIE import keep their
-- migrator-role statements.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an
-- empty set for a table result); an authority or precondition failure
-- returns FALSE.
--
-- Invariants the capabilities add over the statements they replace:
--   * a node is created, reconfigured or given items, and a subscription is
--     created, only for an existing account that is not disabled;
--   * a reconfigured node keeps only the items its new configuration
--     allows, and a publish stores items only in a node that persists them,
--     trimmed to its item limit;
--   * a subscription is bound only to the enabled local account whose
--     username is the subscriber JID's localpart, and only while unbound;
--   * a node holds at most 10,000 subscriptions;
--   * roster-driven cancellation removes only subscriptions the owner's
--     roster no longer grants.
--
-- Runtime still checks the per-account node quota, the storage quota and the
-- node access decision before it calls these capabilities.

CREATE FUNCTION northstar_pep_node_create(
    requested_owner UUID,
    requested_node TEXT,
    requested_access_model TEXT,
    requested_max_items INTEGER,
    requested_persist_items BOOLEAN,
    requested_send_last_published_item TEXT,
    requested_deliver_notifications BOOLEAN,
    requested_roster_groups_allowed TEXT[],
    requested_access_whitelist TEXT[]
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_node_create$
BEGIN
    IF requested_owner IS NULL OR requested_node IS NULL
       OR requested_access_model IS NULL
       OR requested_access_model NOT IN ('open', 'presence', 'roster', 'whitelist')
       OR requested_max_items IS NULL OR requested_max_items NOT BETWEEN 1 AND 100
       OR requested_persist_items IS NULL
       OR requested_send_last_published_item IS NULL
       OR requested_send_last_published_item NOT IN ('never', 'on_sub', 'on_sub_and_presence')
       OR requested_deliver_notifications IS NULL
       OR requested_roster_groups_allowed IS NULL
       OR pg_catalog.array_ndims(requested_roster_groups_allowed) > 1
       OR pg_catalog.array_position(requested_roster_groups_allowed, NULL) IS NOT NULL
       OR requested_access_whitelist IS NULL
       OR pg_catalog.array_ndims(requested_access_whitelist) > 1
       OR pg_catalog.array_position(requested_access_whitelist, NULL) IS NOT NULL THEN
        RETURN NULL;
    END IF;
    -- Data is created or changed only for an existing, enabled owner.
    PERFORM 1 FROM users account
      WHERE account.id = requested_owner AND NOT account.is_disabled
      FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    INSERT INTO pep_nodes(
        owner_id, node, access_model, max_items, persist_items,
        send_last_published_item, deliver_notifications,
        roster_groups_allowed, access_whitelist)
    VALUES (
        requested_owner, requested_node, requested_access_model,
        requested_max_items, requested_persist_items,
        requested_send_last_published_item, requested_deliver_notifications,
        requested_roster_groups_allowed, requested_access_whitelist)
    ON CONFLICT (owner_id, node) DO NOTHING;
    RETURN FOUND;
END;
$northstar_pep_node_create$;

CREATE FUNCTION northstar_pep_node_configure(
    requested_owner UUID,
    requested_node TEXT,
    requested_access_model TEXT,
    requested_max_items INTEGER,
    requested_persist_items BOOLEAN,
    requested_send_last_published_item TEXT,
    requested_deliver_notifications BOOLEAN,
    requested_roster_groups_allowed TEXT[],
    requested_access_whitelist TEXT[]
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_node_configure$
BEGIN
    IF requested_owner IS NULL OR requested_node IS NULL
       OR requested_access_model IS NULL
       OR requested_access_model NOT IN ('open', 'presence', 'roster', 'whitelist')
       OR requested_max_items IS NULL OR requested_max_items NOT BETWEEN 1 AND 100
       OR requested_persist_items IS NULL
       OR requested_send_last_published_item IS NULL
       OR requested_send_last_published_item NOT IN ('never', 'on_sub', 'on_sub_and_presence')
       OR requested_deliver_notifications IS NULL
       OR requested_roster_groups_allowed IS NULL
       OR pg_catalog.array_ndims(requested_roster_groups_allowed) > 1
       OR pg_catalog.array_position(requested_roster_groups_allowed, NULL) IS NOT NULL
       OR requested_access_whitelist IS NULL
       OR pg_catalog.array_ndims(requested_access_whitelist) > 1
       OR pg_catalog.array_position(requested_access_whitelist, NULL) IS NOT NULL THEN
        RETURN NULL;
    END IF;
    -- Data is created or changed only for an existing, enabled owner.
    PERFORM 1 FROM users account
      WHERE account.id = requested_owner AND NOT account.is_disabled
      FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    UPDATE pep_nodes pep_node
       SET access_model = requested_access_model,
           max_items = requested_max_items,
           persist_items = requested_persist_items,
           send_last_published_item = requested_send_last_published_item,
           deliver_notifications = requested_deliver_notifications,
           roster_groups_allowed = requested_roster_groups_allowed,
           access_whitelist = requested_access_whitelist,
           updated_at = pg_catalog.clock_timestamp()
     WHERE pep_node.owner_id = requested_owner AND pep_node.node = requested_node;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    -- The stored items always follow the new configuration.
    IF requested_persist_items THEN
        DELETE FROM pep_items item
         WHERE item.owner_id = requested_owner AND item.node = requested_node
           AND item.item_id NOT IN (
               SELECT kept.item_id FROM pep_items kept
                WHERE kept.owner_id = requested_owner AND kept.node = requested_node
                ORDER BY kept.updated_at DESC, kept.item_id DESC
                LIMIT requested_max_items);
    ELSE
        DELETE FROM pep_items item
         WHERE item.owner_id = requested_owner AND item.node = requested_node;
    END IF;
    RETURN TRUE;
END;
$northstar_pep_node_configure$;

CREATE FUNCTION northstar_pep_node_delete(
    requested_owner UUID,
    requested_node TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_node_delete$
BEGIN
    IF requested_owner IS NULL OR requested_node IS NULL THEN
        RETURN NULL;
    END IF;
    DELETE FROM pep_nodes pep_node
     WHERE pep_node.owner_id = requested_owner AND pep_node.node = requested_node;
    RETURN FOUND;
END;
$northstar_pep_node_delete$;

CREATE FUNCTION northstar_pep_items_publish(
    requested_owner UUID,
    requested_node TEXT,
    requested_item_ids TEXT[],
    requested_payloads TEXT[]
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_items_publish$
DECLARE
    stored_node RECORD;
    item_position INTEGER;
BEGIN
    IF requested_owner IS NULL OR requested_node IS NULL
       OR requested_item_ids IS NULL
       OR pg_catalog.array_ndims(requested_item_ids) > 1
       OR pg_catalog.array_position(requested_item_ids, NULL) IS NOT NULL
       OR requested_payloads IS NULL
       OR pg_catalog.array_ndims(requested_payloads) > 1
       OR pg_catalog.array_position(requested_payloads, NULL) IS NOT NULL
       OR pg_catalog.cardinality(requested_item_ids) <> pg_catalog.cardinality(requested_payloads) THEN
        RETURN NULL;
    END IF;
    -- Data is created or changed only for an existing, enabled owner.
    PERFORM 1 FROM users account
      WHERE account.id = requested_owner AND NOT account.is_disabled
      FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    SELECT pep_node.persist_items, pep_node.max_items INTO stored_node
      FROM pep_nodes pep_node
     WHERE pep_node.owner_id = requested_owner AND pep_node.node = requested_node
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    -- A node that does not persist items stores nothing; a persistent node
    -- keeps at most its configured number of newest items.
    IF stored_node.persist_items THEN
        FOR item_position IN 1 .. pg_catalog.cardinality(requested_item_ids) LOOP
            INSERT INTO pep_items(owner_id, node, item_id, payload)
            VALUES (requested_owner, requested_node,
                    requested_item_ids[item_position], requested_payloads[item_position])
            ON CONFLICT (owner_id, node, item_id)
            DO UPDATE SET payload = EXCLUDED.payload, updated_at = pg_catalog.now();
        END LOOP;
        DELETE FROM pep_items item
         WHERE item.owner_id = requested_owner AND item.node = requested_node
           AND item.item_id NOT IN (
               SELECT kept.item_id FROM pep_items kept
                WHERE kept.owner_id = requested_owner AND kept.node = requested_node
                ORDER BY kept.updated_at DESC, kept.item_id DESC
                LIMIT stored_node.max_items);
    END IF;
    RETURN TRUE;
END;
$northstar_pep_items_publish$;

CREATE FUNCTION northstar_pep_items_replace(
    requested_owner UUID,
    requested_node TEXT,
    requested_access_model TEXT,
    requested_max_items INTEGER,
    requested_persist_items BOOLEAN,
    requested_send_last_published_item TEXT,
    requested_deliver_notifications BOOLEAN,
    requested_roster_groups_allowed TEXT[],
    requested_access_whitelist TEXT[],
    requested_item_ids TEXT[],
    requested_payloads TEXT[]
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_items_replace$
DECLARE
    item_position INTEGER;
BEGIN
    IF requested_owner IS NULL OR requested_node IS NULL
       OR requested_access_model IS NULL
       OR requested_access_model NOT IN ('open', 'presence', 'roster', 'whitelist')
       OR requested_max_items IS NULL OR requested_max_items NOT BETWEEN 1 AND 100
       OR requested_persist_items IS NULL
       OR requested_send_last_published_item IS NULL
       OR requested_send_last_published_item NOT IN ('never', 'on_sub', 'on_sub_and_presence')
       OR requested_deliver_notifications IS NULL
       OR requested_roster_groups_allowed IS NULL
       OR pg_catalog.array_ndims(requested_roster_groups_allowed) > 1
       OR pg_catalog.array_position(requested_roster_groups_allowed, NULL) IS NOT NULL
       OR requested_access_whitelist IS NULL
       OR pg_catalog.array_ndims(requested_access_whitelist) > 1
       OR pg_catalog.array_position(requested_access_whitelist, NULL) IS NOT NULL
       OR requested_item_ids IS NULL
       OR pg_catalog.array_ndims(requested_item_ids) > 1
       OR pg_catalog.array_position(requested_item_ids, NULL) IS NOT NULL
       OR requested_payloads IS NULL
       OR pg_catalog.array_ndims(requested_payloads) > 1
       OR pg_catalog.array_position(requested_payloads, NULL) IS NOT NULL
       OR pg_catalog.cardinality(requested_item_ids) <> pg_catalog.cardinality(requested_payloads) THEN
        RETURN NULL;
    END IF;
    IF pg_catalog.cardinality(requested_item_ids) > requested_max_items THEN
        RETURN FALSE;
    END IF;
    -- Data is created or changed only for an existing, enabled owner.
    PERFORM 1 FROM users account
      WHERE account.id = requested_owner AND NOT account.is_disabled
      FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    INSERT INTO pep_nodes(
        owner_id, node, access_model, max_items, persist_items,
        send_last_published_item, deliver_notifications,
        roster_groups_allowed, access_whitelist)
    VALUES (
        requested_owner, requested_node, requested_access_model,
        requested_max_items, requested_persist_items,
        requested_send_last_published_item, requested_deliver_notifications,
        requested_roster_groups_allowed, requested_access_whitelist)
    ON CONFLICT (owner_id, node) DO UPDATE
       SET access_model = EXCLUDED.access_model,
           max_items = EXCLUDED.max_items,
           persist_items = EXCLUDED.persist_items,
           send_last_published_item = EXCLUDED.send_last_published_item,
           deliver_notifications = EXCLUDED.deliver_notifications,
           roster_groups_allowed = EXCLUDED.roster_groups_allowed,
           access_whitelist = EXCLUDED.access_whitelist,
           updated_at = pg_catalog.now();
    DELETE FROM pep_items item
     WHERE item.owner_id = requested_owner AND item.node = requested_node;
    IF requested_persist_items THEN
        FOR item_position IN 1 .. pg_catalog.cardinality(requested_item_ids) LOOP
            INSERT INTO pep_items(owner_id, node, item_id, payload)
            VALUES (requested_owner, requested_node,
                    requested_item_ids[item_position], requested_payloads[item_position]);
        END LOOP;
    END IF;
    RETURN TRUE;
END;
$northstar_pep_items_replace$;

CREATE FUNCTION northstar_pep_items_purge(
    requested_owner UUID,
    requested_node TEXT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_items_purge$
DECLARE
    removed BIGINT;
BEGIN
    IF requested_owner IS NULL OR requested_node IS NULL THEN
        RETURN NULL;
    END IF;
    DELETE FROM pep_items item
     WHERE item.owner_id = requested_owner AND item.node = requested_node;
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END;
$northstar_pep_items_purge$;

CREATE FUNCTION northstar_pep_items_retract(
    requested_owner UUID,
    requested_node TEXT,
    requested_item_ids TEXT[]
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_items_retract$
DECLARE
    removed BIGINT;
BEGIN
    IF requested_owner IS NULL OR requested_node IS NULL
       OR requested_item_ids IS NULL
       OR pg_catalog.array_ndims(requested_item_ids) > 1
       OR pg_catalog.array_position(requested_item_ids, NULL) IS NOT NULL THEN
        RETURN NULL;
    END IF;
    DELETE FROM pep_items item
     WHERE item.owner_id = requested_owner AND item.node = requested_node
       AND item.item_id = ANY(requested_item_ids);
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END;
$northstar_pep_items_retract$;

CREATE FUNCTION northstar_pep_subscription_insert(
    requested_owner UUID,
    requested_node TEXT,
    requested_subscriber_jid TEXT,
    requested_subid TEXT,
    requested_subscriber_user UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_subscription_insert$
DECLARE
    node_subscriptions BIGINT;
BEGIN
    IF requested_owner IS NULL OR requested_node IS NULL
       OR requested_subscriber_jid IS NULL
       OR pg_catalog.octet_length(requested_subscriber_jid) NOT BETWEEN 1 AND 3071
       OR requested_subid IS NULL
       OR pg_catalog.octet_length(requested_subid) NOT BETWEEN 1 AND 128 THEN
        RETURN NULL;
    END IF;
    -- Data is created or changed only for an existing, enabled owner.
    PERFORM 1 FROM users account
      WHERE account.id = requested_owner AND NOT account.is_disabled
      FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    IF requested_subscriber_user IS NOT NULL THEN
        -- A subscription is bound only to the enabled local account whose
        -- username is the subscriber JID's localpart.
        PERFORM 1 FROM users account
          WHERE account.id = requested_subscriber_user
            AND NOT account.is_disabled
            AND account.username = pg_catalog.split_part(
                    pg_catalog.split_part(requested_subscriber_jid, '/', 1), '@', 1)
          FOR KEY SHARE;
        IF NOT FOUND THEN
            RETURN FALSE;
        END IF;
    END IF;
    PERFORM 1 FROM pep_nodes pep_node
      WHERE pep_node.owner_id = requested_owner AND pep_node.node = requested_node
      FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    -- A node holds at most 10,000 subscriptions.
    SELECT pg_catalog.count(*) INTO node_subscriptions
      FROM pep_subscriptions sub
     WHERE sub.owner_id = requested_owner AND sub.node = requested_node;
    IF node_subscriptions >= 10000 THEN
        RETURN FALSE;
    END IF;
    INSERT INTO pep_subscriptions(owner_id, node, subscriber_jid, subid, subscriber_user_id)
    VALUES (requested_owner, requested_node, requested_subscriber_jid,
            requested_subid, requested_subscriber_user);
    RETURN TRUE;
END;
$northstar_pep_subscription_insert$;

CREATE FUNCTION northstar_pep_subscription_bind(
    requested_owner UUID,
    requested_node TEXT,
    requested_subscriber_jid TEXT,
    requested_subscriber_user UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_subscription_bind$
BEGIN
    IF requested_owner IS NULL OR requested_node IS NULL
       OR requested_subscriber_jid IS NULL OR requested_subscriber_user IS NULL THEN
        RETURN NULL;
    END IF;
    -- A subscription is bound only to the enabled local account whose
    -- username is the subscriber JID's localpart.
    PERFORM 1 FROM users account
      WHERE account.id = requested_subscriber_user
        AND NOT account.is_disabled
        AND account.username = pg_catalog.split_part(
                pg_catalog.split_part(requested_subscriber_jid, '/', 1), '@', 1)
      FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    -- Only a subscription that is not yet bound is bound.
    UPDATE pep_subscriptions sub
       SET subscriber_user_id = requested_subscriber_user
     WHERE sub.owner_id = requested_owner AND sub.node = requested_node
       AND sub.subscriber_jid = requested_subscriber_jid
       AND sub.subscriber_user_id IS NULL;
    RETURN FOUND;
END;
$northstar_pep_subscription_bind$;

CREATE FUNCTION northstar_pep_subscription_delete(
    requested_owner UUID,
    requested_node TEXT,
    requested_subscriber_jid TEXT,
    requested_subid TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_subscription_delete$
BEGIN
    -- A NULL subid removes the subscriber's row whatever its subid.
    IF requested_owner IS NULL OR requested_node IS NULL
       OR requested_subscriber_jid IS NULL THEN
        RETURN NULL;
    END IF;
    DELETE FROM pep_subscriptions sub
     WHERE sub.owner_id = requested_owner AND sub.node = requested_node
       AND sub.subscriber_jid = requested_subscriber_jid
       AND (requested_subid IS NULL OR sub.subid = requested_subid);
    RETURN FOUND;
END;
$northstar_pep_subscription_delete$;

CREATE FUNCTION northstar_pep_subscriptions_cancel_inaccessible(
    requested_owner UUID,
    requested_contact TEXT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_subscriptions_cancel_inaccessible$
DECLARE
    removed BIGINT;
BEGIN
    IF requested_owner IS NULL OR requested_contact IS NULL THEN
        RETURN NULL;
    END IF;
    -- Only subscriptions the owner's roster no longer grants are removed:
    -- a presence node needs a 'from' or 'both' subscription, a roster node
    -- also one of its allowed groups.
    DELETE FROM pep_subscriptions sub USING pep_nodes pep_node
     WHERE sub.owner_id = requested_owner
       AND pg_catalog.split_part(sub.subscriber_jid, '/', 1) = requested_contact
       AND pep_node.owner_id = sub.owner_id
       AND pep_node.node = sub.node
       AND (
         (pep_node.access_model = 'presence' AND NOT EXISTS (
            SELECT 1 FROM roster_items roster
             WHERE roster.owner_id = requested_owner
               AND roster.contact_jid = requested_contact
               AND roster.subscription IN ('from', 'both')
         ))
         OR
         (pep_node.access_model = 'roster' AND NOT EXISTS (
            SELECT 1 FROM roster_items roster,
                 pg_catalog.jsonb_array_elements_text(roster.groups) AS granted_group(name)
             WHERE roster.owner_id = requested_owner
               AND roster.contact_jid = requested_contact
               AND roster.subscription IN ('from', 'both')
               AND granted_group.name = ANY(pep_node.roster_groups_allowed)
         ))
       );
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END;
$northstar_pep_subscriptions_cancel_inaccessible$;

CREATE FUNCTION northstar_pep_node_lock(
    requested_owner UUID,
    requested_node TEXT,
    requested_exclusive BOOLEAN
) RETURNS TABLE(
    access_model TEXT,
    max_items INTEGER,
    persist_items BOOLEAN,
    send_last_published_item TEXT,
    deliver_notifications BOOLEAN,
    roster_groups_allowed TEXT[],
    access_whitelist TEXT[]
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_node_lock$
BEGIN
    IF requested_owner IS NULL OR requested_node IS NULL
       OR requested_exclusive IS NULL THEN
        RETURN;
    END IF;
    IF requested_exclusive THEN
        RETURN QUERY
        SELECT pep_node.access_model::TEXT, pep_node.max_items, pep_node.persist_items,
               pep_node.send_last_published_item::TEXT, pep_node.deliver_notifications,
               pep_node.roster_groups_allowed, pep_node.access_whitelist
          FROM pep_nodes pep_node
         WHERE pep_node.owner_id = requested_owner AND pep_node.node = requested_node
         FOR UPDATE;
    ELSE
        RETURN QUERY
        SELECT pep_node.access_model::TEXT, pep_node.max_items, pep_node.persist_items,
               pep_node.send_last_published_item::TEXT, pep_node.deliver_notifications,
               pep_node.roster_groups_allowed, pep_node.access_whitelist
          FROM pep_nodes pep_node
         WHERE pep_node.owner_id = requested_owner AND pep_node.node = requested_node
         FOR SHARE;
    END IF;
END;
$northstar_pep_node_lock$;

CREATE FUNCTION northstar_pep_items_lock(
    requested_owner UUID,
    requested_node TEXT,
    requested_item_ids TEXT[]
) RETURNS TABLE(item_id TEXT, payload TEXT, updated_at TIMESTAMPTZ)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_items_lock$
BEGIN
    -- A NULL item list locks every item of the node.
    IF requested_owner IS NULL OR requested_node IS NULL
       OR pg_catalog.array_ndims(requested_item_ids) > 1
       OR pg_catalog.array_position(requested_item_ids, NULL) IS NOT NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT item.item_id, item.payload, item.updated_at
      FROM pep_items item
     WHERE item.owner_id = requested_owner AND item.node = requested_node
       AND (requested_item_ids IS NULL OR item.item_id = ANY(requested_item_ids))
     ORDER BY item.item_id
     FOR UPDATE;
END;
$northstar_pep_items_lock$;

CREATE FUNCTION northstar_pep_item_lock_latest(
    requested_owner UUID,
    requested_node TEXT
) RETURNS TABLE(item_id TEXT, payload TEXT, updated_at TIMESTAMPTZ)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_item_lock_latest$
BEGIN
    IF requested_owner IS NULL OR requested_node IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT item.item_id, item.payload, item.updated_at
      FROM pep_items item
     WHERE item.owner_id = requested_owner AND item.node = requested_node
     ORDER BY item.updated_at DESC, item.item_id DESC
     LIMIT 1
     FOR SHARE;
END;
$northstar_pep_item_lock_latest$;

CREATE FUNCTION northstar_pep_subscription_lock(
    requested_owner UUID,
    requested_node TEXT,
    requested_subscriber_jid TEXT,
    requested_domain TEXT
) RETURNS TABLE(subid TEXT, subscriber_user_id UUID, incarnation_current BOOLEAN)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_subscription_lock$
BEGIN
    -- incarnation_current is FALSE for an unbound row that an earlier local
    -- account at this address left behind.
    IF requested_owner IS NULL OR requested_node IS NULL
       OR requested_subscriber_jid IS NULL
       OR requested_domain IS NULL OR requested_domain = '' THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT sub.subid, sub.subscriber_user_id,
           (sub.subscriber_user_id IS NOT NULL
             OR pg_catalog.split_part(pg_catalog.split_part(sub.subscriber_jid, '/', 1), '@', 2) <> requested_domain
             OR EXISTS (SELECT 1 FROM users incarnation
                         WHERE incarnation.username = pg_catalog.split_part(pg_catalog.split_part(sub.subscriber_jid, '/', 1), '@', 1)
                           AND incarnation.created_at <= sub.created_at))
      FROM pep_subscriptions sub
     WHERE sub.owner_id = requested_owner AND sub.node = requested_node
       AND sub.subscriber_jid = requested_subscriber_jid
     FOR UPDATE OF sub;
END;
$northstar_pep_subscription_lock$;

CREATE FUNCTION northstar_pep_audience_lock(
    requested_owner UUID,
    requested_node TEXT,
    requested_domain TEXT
) RETURNS TABLE(subscriber_jid TEXT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_audience_lock$
BEGIN
    -- The node's subscribed subscribers of the current incarnation, share
    -- locked in subscriber order.
    IF requested_owner IS NULL OR requested_node IS NULL
       OR requested_domain IS NULL OR requested_domain = '' THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT sub.subscriber_jid
      FROM pep_subscriptions sub
     WHERE sub.owner_id = requested_owner AND sub.node = requested_node
       AND sub.state = 'subscribed'
       AND (sub.subscriber_user_id IS NOT NULL
             OR pg_catalog.split_part(pg_catalog.split_part(sub.subscriber_jid, '/', 1), '@', 2) <> requested_domain
             OR EXISTS (SELECT 1 FROM users incarnation
                         WHERE incarnation.username = pg_catalog.split_part(pg_catalog.split_part(sub.subscriber_jid, '/', 1), '@', 1)
                           AND incarnation.created_at <= sub.created_at))
     ORDER BY sub.subscriber_jid
     FOR SHARE OF sub;
END;
$northstar_pep_audience_lock$;

DO $pin_pep_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'PEP capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_pep_node_create(uuid,text,text,int4,bool,text,bool,text[],text[])',
        'northstar_pep_node_configure(uuid,text,text,int4,bool,text,bool,text[],text[])',
        'northstar_pep_node_delete(uuid,text)',
        'northstar_pep_items_publish(uuid,text,text[],text[])',
        'northstar_pep_items_replace(uuid,text,text,int4,bool,text,bool,text[],text[],text[],text[])',
        'northstar_pep_items_purge(uuid,text)',
        'northstar_pep_items_retract(uuid,text,text[])',
        'northstar_pep_subscription_insert(uuid,text,text,text,uuid)',
        'northstar_pep_subscription_bind(uuid,text,text,uuid)',
        'northstar_pep_subscription_delete(uuid,text,text,text)',
        'northstar_pep_subscriptions_cancel_inaccessible(uuid,text)',
        'northstar_pep_node_lock(uuid,text,bool)',
        'northstar_pep_items_lock(uuid,text,text[])',
        'northstar_pep_item_lock_latest(uuid,text)',
        'northstar_pep_subscription_lock(uuid,text,text,text)',
        'northstar_pep_audience_lock(uuid,text,text)'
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
$pin_pep_capabilities$;
