-- Bind C2S PEP and PubSub actors to stream credentials (ARCH-DB-ROLE, C2S
-- actor slice 2; design in docs/architecture/auth-authority.zh-TW.md,
-- chapter 11, table 11.3).
--
-- Until now the PEP capabilities (0206, 0207) took the owner's account id
-- and the PubSub capabilities (0215, 0228, 0235) the requester's bare JID
-- from the caller, and the runtime can read every account id and JID. PEP
-- delete, purge and retract did not even check that the owner exists, and a
-- PEP subscription was bound to a local account by its localpart alone.
--
-- Every PEP and PubSub capability that changes a node, its items, its
-- affiliations or its subscriptions on a user's behalf now drops its old
-- signature and takes the actor's stream credential (0240) last:
--
-- * PEP owner changes need the credential of a live stream of the owner;
-- * a PEP subscription of a local subscriber needs that subscriber's own
--   credential, and one without a local account must name a JID of another
--   domain and carry no credential (S2S proofs are a later slice);
-- * a PEP unsubscription needs the owner's or the subscriber's credential,
--   or a remote subscriber without one;
-- * a PubSub actor of the hosted domain needs the credential of a live
--   stream of that bare JID; an actor of another domain must carry none.
--
-- A refusal raises 42501, so a batch never commits half its changes. The
-- hosted domain is the one 0243 records from the migrator. Delivery,
-- replay, roster-driven cancellation, account release, locks and workers
-- are not bound (design 11.3).

-- Private: raise unless the credential proves a live stream of the account.
CREATE FUNCTION northstar_pep_owner_require(
    requested_owner UUID,
    presented_credential TEXT
) RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_owner_require$
BEGIN
    IF requested_owner IS NULL OR NOT EXISTS (
        SELECT 1 FROM northstar_stream_credential_actor(presented_credential) proven
         WHERE proven.user_id = requested_owner
    ) THEN
        RAISE EXCEPTION 'the stream credential does not prove the PEP owner'
            USING ERRCODE = '42501';
    END IF;
END;
$northstar_pep_owner_require$;

-- Private: a local subscriber is proven by its own stream (account and bare
-- JID); a subscriber without a local account names another domain and
-- presents no credential.
CREATE FUNCTION northstar_pep_subscriber_require(
    requested_subscriber_jid TEXT,
    requested_subscriber_user UUID,
    presented_credential TEXT
) RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_subscriber_require$
BEGIN
    IF requested_subscriber_user IS NOT NULL THEN
        IF NOT EXISTS (
            SELECT 1 FROM northstar_stream_credential_actor(presented_credential) proven
             WHERE proven.user_id = requested_subscriber_user
               AND pg_catalog.split_part(proven.full_jid, '/', 1)
                   = pg_catalog.split_part(requested_subscriber_jid, '/', 1)
        ) THEN
            RAISE EXCEPTION 'the stream credential does not prove the PEP subscriber'
                USING ERRCODE = '42501';
        END IF;
    ELSIF presented_credential IS NOT NULL
          OR northstar_jid_is_hosted(requested_subscriber_jid) IS DISTINCT FROM FALSE THEN
        RAISE EXCEPTION 'a PEP subscriber without a local account must be remote'
            USING ERRCODE = '42501';
    END IF;
END;
$northstar_pep_subscriber_require$;

-- Private: the owner or the subscriber removes a subscription; a remote
-- subscriber's own removal carries no credential.
CREATE FUNCTION northstar_pep_subscription_actor_require(
    requested_owner UUID,
    requested_subscriber_jid TEXT,
    presented_credential TEXT
) RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_subscription_actor_require$
BEGIN
    IF presented_credential IS NULL THEN
        IF northstar_jid_is_hosted(requested_subscriber_jid) IS FALSE THEN
            RETURN;
        END IF;
    ELSIF EXISTS (
        SELECT 1 FROM northstar_stream_credential_actor(presented_credential) proven
         WHERE proven.user_id = requested_owner
            OR pg_catalog.split_part(proven.full_jid, '/', 1)
               = pg_catalog.split_part(requested_subscriber_jid, '/', 1)
    ) THEN
        RETURN;
    END IF;
    RAISE EXCEPTION 'neither the PEP owner nor the subscriber is proven'
        USING ERRCODE = '42501';
END;
$northstar_pep_subscription_actor_require$;

-- Private: a hosted actor JID is proven by a live stream of that bare JID;
-- an actor of another domain presents no credential.
CREATE FUNCTION northstar_stream_jid_require(
    requested_actor_jid TEXT,
    presented_credential TEXT
) RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_stream_jid_require$
DECLARE
    hosted BOOLEAN := northstar_jid_is_hosted(requested_actor_jid);
BEGIN
    IF hosted IS NULL THEN
        RAISE EXCEPTION 'the hosted domain is unknown or the actor is malformed'
            USING ERRCODE = '42501';
    ELSIF hosted THEN
        IF NOT EXISTS (
            SELECT 1 FROM northstar_stream_credential_actor(presented_credential) proven
             WHERE pg_catalog.split_part(proven.full_jid, '/', 1)
                   = pg_catalog.split_part(requested_actor_jid, '/', 1)
        ) THEN
            RAISE EXCEPTION 'the stream credential does not prove the actor'
                USING ERRCODE = '42501';
        END IF;
    ELSIF presented_credential IS NOT NULL THEN
        RAISE EXCEPTION 'a remote actor presents no stream credential'
            USING ERRCODE = '42501';
    END IF;
END;
$northstar_stream_jid_require$;

DROP FUNCTION northstar_pep_node_create(uuid,text,text,int4,bool,text,bool,text[],text[]);

-- 0206 body; the actor must be proven.
CREATE FUNCTION northstar_pep_node_create(
    requested_owner UUID,
    requested_node TEXT,
    requested_access_model TEXT,
    requested_max_items INTEGER,
    requested_persist_items BOOLEAN,
    requested_send_last_published_item TEXT,
    requested_deliver_notifications BOOLEAN,
    requested_roster_groups_allowed TEXT[],
    requested_access_whitelist TEXT[],
    presented_credential TEXT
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
    -- 0244: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_pep_owner_require(requested_owner, presented_credential);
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

DROP FUNCTION northstar_pep_node_configure(uuid,text,text,int4,bool,text,bool,text[],text[]);

-- 0206 body; the actor must be proven.
CREATE FUNCTION northstar_pep_node_configure(
    requested_owner UUID,
    requested_node TEXT,
    requested_access_model TEXT,
    requested_max_items INTEGER,
    requested_persist_items BOOLEAN,
    requested_send_last_published_item TEXT,
    requested_deliver_notifications BOOLEAN,
    requested_roster_groups_allowed TEXT[],
    requested_access_whitelist TEXT[],
    presented_credential TEXT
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
    -- 0244: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_pep_owner_require(requested_owner, presented_credential);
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

DROP FUNCTION northstar_pep_node_delete(uuid,text);

-- 0206 body; the actor must be proven.
CREATE FUNCTION northstar_pep_node_delete(
    requested_owner UUID,
    requested_node TEXT,
    presented_credential TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_node_delete$
BEGIN
    IF requested_owner IS NULL OR requested_node IS NULL THEN
        RETURN NULL;
    END IF;
    -- 0244: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_pep_owner_require(requested_owner, presented_credential);
    DELETE FROM pep_nodes pep_node
     WHERE pep_node.owner_id = requested_owner AND pep_node.node = requested_node;
    RETURN FOUND;
END;
$northstar_pep_node_delete$;

DROP FUNCTION northstar_pep_items_publish(uuid,text,text[],text[]);

-- 0206 body; the actor must be proven.
CREATE FUNCTION northstar_pep_items_publish(
    requested_owner UUID,
    requested_node TEXT,
    requested_item_ids TEXT[],
    requested_payloads TEXT[],
    presented_credential TEXT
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
    -- 0244: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_pep_owner_require(requested_owner, presented_credential);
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

DROP FUNCTION northstar_pep_items_replace(uuid,text,text,int4,bool,text,bool,text[],text[],text[],text[]);

-- 0206 body; the actor must be proven.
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
    requested_payloads TEXT[],
    presented_credential TEXT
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
    -- 0244: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_pep_owner_require(requested_owner, presented_credential);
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

DROP FUNCTION northstar_pep_items_purge(uuid,text);

-- 0206 body; the actor must be proven.
CREATE FUNCTION northstar_pep_items_purge(
    requested_owner UUID,
    requested_node TEXT,
    presented_credential TEXT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_items_purge$
DECLARE
    removed BIGINT;
BEGIN
    IF requested_owner IS NULL OR requested_node IS NULL THEN
        RETURN NULL;
    END IF;
    -- 0244: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_pep_owner_require(requested_owner, presented_credential);
    DELETE FROM pep_items item
     WHERE item.owner_id = requested_owner AND item.node = requested_node;
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END;
$northstar_pep_items_purge$;

DROP FUNCTION northstar_pep_items_retract(uuid,text,text[]);

-- 0206 body; the actor must be proven.
CREATE FUNCTION northstar_pep_items_retract(
    requested_owner UUID,
    requested_node TEXT,
    requested_item_ids TEXT[],
    presented_credential TEXT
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
    -- 0244: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_pep_owner_require(requested_owner, presented_credential);
    DELETE FROM pep_items item
     WHERE item.owner_id = requested_owner AND item.node = requested_node
       AND item.item_id = ANY(requested_item_ids);
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END;
$northstar_pep_items_retract$;

DROP FUNCTION northstar_pep_subscription_insert(uuid,text,text,text,uuid);

-- 0207 body; the actor must be proven.
CREATE FUNCTION northstar_pep_subscription_insert(
    requested_owner UUID,
    requested_node TEXT,
    requested_subscriber_jid TEXT,
    requested_subid TEXT,
    requested_subscriber_user UUID,
    presented_credential TEXT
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
    -- 0244: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_pep_subscriber_require(
        requested_subscriber_jid, requested_subscriber_user, presented_credential);
    -- Serialize every insert into one node before any row lock, with the
    -- advisory lock the runtime's audience path already holds (it is
    -- reentrant, so the runtime path neither waits longer nor changes its
    -- lock order).  The 10,000-subscription count below then cannot race.
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        requested_owner::pg_catalog.text || ':' || requested_node, 5));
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

DROP FUNCTION northstar_pep_subscription_bind(uuid,text,text,uuid);

-- 0206 body; the actor must be proven.
CREATE FUNCTION northstar_pep_subscription_bind(
    requested_owner UUID,
    requested_node TEXT,
    requested_subscriber_jid TEXT,
    requested_subscriber_user UUID,
    presented_credential TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_subscription_bind$
BEGIN
    IF requested_owner IS NULL OR requested_node IS NULL
       OR requested_subscriber_jid IS NULL OR requested_subscriber_user IS NULL THEN
        RETURN NULL;
    END IF;
    -- 0244: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_pep_subscriber_require(
        requested_subscriber_jid, requested_subscriber_user, presented_credential);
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

DROP FUNCTION northstar_pep_subscription_delete(uuid,text,text,text);

-- 0206 body; the actor must be proven.
CREATE FUNCTION northstar_pep_subscription_delete(
    requested_owner UUID,
    requested_node TEXT,
    requested_subscriber_jid TEXT,
    requested_subid TEXT,
    presented_credential TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pep_subscription_delete$
BEGIN
    -- A NULL subid removes the subscriber's row whatever its subid.
    IF requested_owner IS NULL OR requested_node IS NULL
       OR requested_subscriber_jid IS NULL THEN
        RETURN NULL;
    END IF;
    -- 0244: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_pep_subscription_actor_require(
        requested_owner, requested_subscriber_jid, presented_credential);
    DELETE FROM pep_subscriptions sub
     WHERE sub.owner_id = requested_owner AND sub.node = requested_node
       AND sub.subscriber_jid = requested_subscriber_jid
       AND (requested_subid IS NULL OR sub.subid = requested_subid);
    RETURN FOUND;
END;
$northstar_pep_subscription_delete$;

DROP FUNCTION northstar_pubsub_node_create(uuid,text,text,text,text,int4,text,text,bool,bool,bool,bool,text,text,bool,bool,bool,text,text,int4,int4,text,text[],int8,timestamptz);

-- 0215 body; the actor must be proven.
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
    requested_event_time TIMESTAMPTZ,
    presented_credential TEXT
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
    -- 0244: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_creator, presented_credential);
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

DROP FUNCTION northstar_pubsub_collection_edge_insert(uuid,uuid,text,timestamptz);

-- 0215 body; the actor must be proven.
CREATE FUNCTION northstar_pubsub_collection_edge_insert(
    requested_collection UUID,
    requested_child UUID,
    requested_requester TEXT,
    requested_event_time TIMESTAMPTZ,
    presented_credential TEXT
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
    -- 0244: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_requester, presented_credential);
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

DROP FUNCTION northstar_pubsub_collection_edge_delete(uuid,uuid,text);

-- 0215 body; the actor must be proven.
CREATE FUNCTION northstar_pubsub_collection_edge_delete(
    requested_collection UUID,
    requested_child UUID,
    requested_requester TEXT,
    presented_credential TEXT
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
    -- 0244: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_requester, presented_credential);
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

DROP FUNCTION northstar_pubsub_node_configure(uuid,text,text,text,int4,text,text,bool,bool,bool,bool,text,text,bool,bool,bool,text,text,int4,int4,text,text[],uuid[],uuid[],timestamptz);

-- 0215 body; the actor must be proven.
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
    requested_event_time TIMESTAMPTZ,
    presented_credential TEXT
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
    -- 0244: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_requester, presented_credential);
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

DROP FUNCTION northstar_pubsub_node_purge(uuid,text);

-- 0215 body; the actor must be proven.
CREATE FUNCTION northstar_pubsub_node_purge(
    requested_node UUID,
    requested_requester TEXT,
    presented_credential TEXT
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
    -- 0244: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_requester, presented_credential);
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

DROP FUNCTION northstar_pubsub_node_delete(uuid,text,text,timestamptz);

-- 0215 body; the actor must be proven.
CREATE FUNCTION northstar_pubsub_node_delete(
    requested_node UUID,
    requested_requester TEXT,
    requested_redirect TEXT,
    requested_event_time TIMESTAMPTZ,
    presented_credential TEXT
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
    -- 0244: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_requester, presented_credential);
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

DROP FUNCTION northstar_pubsub_items_publish(uuid,text,text[],text[],int8,timestamptz);

-- 0215 body; the actor must be proven.
CREATE FUNCTION northstar_pubsub_items_publish(
    requested_node UUID,
    requested_publisher TEXT,
    requested_item_ids TEXT[],
    requested_payloads TEXT[],
    requested_max_storage_bytes BIGINT,
    requested_event_time TIMESTAMPTZ,
    presented_credential TEXT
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
    -- 0244: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_publisher, presented_credential);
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

DROP FUNCTION northstar_pubsub_items_retract(uuid,text,text[],timestamptz);

-- 0215 body; the actor must be proven.
CREATE FUNCTION northstar_pubsub_items_retract(
    requested_node UUID,
    requested_requester TEXT,
    requested_item_ids TEXT[],
    requested_event_time TIMESTAMPTZ,
    presented_credential TEXT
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
    -- 0244: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_requester, presented_credential);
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

DROP FUNCTION northstar_pubsub_affiliations_apply(uuid,text,text[],text[],timestamptz);

-- 0228 body; the actor must be proven.
CREATE FUNCTION northstar_pubsub_affiliations_apply(
    requested_node UUID,
    requested_requester TEXT,
    requested_jids TEXT[],
    requested_affiliations TEXT[],
    requested_event_time TIMESTAMPTZ,
    presented_credential TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_affiliations_apply$
DECLARE
    node_access_model TEXT;
    change_index INTEGER;
    change_jid TEXT;
    change_affiliation TEXT;
    previous_affiliation TEXT;
    final_owner_count BIGINT;
BEGIN
    IF requested_node IS NULL
       OR requested_requester IS NULL
       OR pg_catalog.octet_length(requested_requester) NOT BETWEEN 1 AND 3071
       OR pg_catalog.strpos(requested_requester, '/') <> 0
       OR requested_jids IS NULL OR requested_affiliations IS NULL
       OR pg_catalog.array_ndims(requested_jids) IS DISTINCT FROM 1
       OR pg_catalog.array_ndims(requested_affiliations) IS DISTINCT FROM 1
       OR pg_catalog.cardinality(requested_jids) NOT BETWEEN 1 AND 1000
       OR pg_catalog.cardinality(requested_affiliations)
          <> pg_catalog.cardinality(requested_jids)
       OR requested_event_time IS NULL
       OR requested_event_time < pg_catalog.now()
       OR requested_event_time > pg_catalog.clock_timestamp() THEN
        RETURN NULL;
    END IF;
    -- 0244: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_requester, presented_credential);
    IF EXISTS (
        SELECT 1
          FROM unnest(requested_jids, requested_affiliations) AS change(jid, affiliation)
         WHERE change.jid IS NULL
            OR pg_catalog.octet_length(change.jid) NOT BETWEEN 1 AND 3071
            OR pg_catalog.strpos(change.jid, '/') <> 0
            OR change.affiliation IS NULL
            OR change.affiliation NOT IN
               ('owner', 'publisher', 'publish-only', 'member', 'outcast', 'none'))
       OR (SELECT pg_catalog.count(DISTINCT change.jid)
             FROM unnest(requested_jids) AS change(jid))
          <> pg_catalog.cardinality(requested_jids) THEN
        RETURN NULL;
    END IF;
    SELECT node.access_model INTO node_access_model
      FROM pubsub_nodes node WHERE node.id = requested_node FOR UPDATE;
    IF NOT FOUND OR NOT EXISTS (
            SELECT 1 FROM pubsub_affiliations affiliation
             WHERE affiliation.node_id = requested_node
               AND affiliation.jid = requested_requester
               AND affiliation.affiliation = 'owner') THEN
        RETURN FALSE;
    END IF;
    -- XEP-0060 section 8.9.2.4: a node keeps at least one owner. Decide
    -- before writing anything.
    SELECT (SELECT pg_catalog.count(*)
              FROM pubsub_affiliations affiliation
             WHERE affiliation.node_id = requested_node
               AND affiliation.affiliation = 'owner'
               AND affiliation.jid <> ALL(requested_jids))
         + (SELECT pg_catalog.count(*)
              FROM unnest(requested_affiliations) AS change(affiliation)
             WHERE change.affiliation = 'owner')
      INTO final_owner_count;
    IF final_owner_count = 0 THEN
        RETURN FALSE;
    END IF;
    FOR change_index IN 1 .. pg_catalog.cardinality(requested_jids) LOOP
        change_jid := requested_jids[change_index];
        change_affiliation := requested_affiliations[change_index];
        SELECT affiliation.affiliation INTO previous_affiliation
          FROM pubsub_affiliations affiliation
         WHERE affiliation.node_id = requested_node AND affiliation.jid = change_jid;
        IF NOT FOUND THEN
            previous_affiliation := NULL;
        END IF;
        IF change_affiliation = 'none' THEN
            DELETE FROM pubsub_affiliations affiliation
             WHERE affiliation.node_id = requested_node AND affiliation.jid = change_jid;
        ELSIF previous_affiliation IS DISTINCT FROM change_affiliation THEN
            INSERT INTO pubsub_affiliations AS affiliation (node_id, jid, affiliation)
            VALUES (requested_node, change_jid, change_affiliation)
            ON CONFLICT (node_id, jid) DO UPDATE SET affiliation = EXCLUDED.affiliation;
        END IF;
        -- XEP-0060 section 8.9: an outcast or publish-only entity, and an
        -- entity removed from a whitelist node's affiliations, loses every
        -- subscription (and queued digest) of its bare JID on the node.
        IF change_affiliation IN ('outcast', 'publish-only')
           OR (change_affiliation = 'none'
               AND node_access_model = 'whitelist'
               AND previous_affiliation IN ('owner', 'publisher', 'member')) THEN
            DELETE FROM pubsub_digest_queue queued
             WHERE queued.subscription_node_id = requested_node
               AND pg_catalog.split_part(queued.subscriber_jid, '/', 1) = change_jid;
            DELETE FROM pubsub_subscriptions subscription
             WHERE subscription.node_id = requested_node
               AND pg_catalog.split_part(subscription.jid, '/', 1) = change_jid;
        ELSIF change_affiliation IN ('owner', 'publisher') THEN
            UPDATE pubsub_subscriptions subscription
               SET state = 'subscribed', updated_at = requested_event_time
             WHERE subscription.node_id = requested_node
               AND pg_catalog.split_part(subscription.jid, '/', 1) = change_jid
               AND subscription.state = 'pending'
               AND (subscription.expire IS NULL OR subscription.expire > requested_event_time);
        END IF;
    END LOOP;
    RETURN TRUE;
END;
$northstar_pubsub_affiliations_apply$;

DROP FUNCTION northstar_pubsub_subscription_resolve(uuid,text,text,text,bool,timestamptz);

-- 0228 body; the actor must be proven.
CREATE FUNCTION northstar_pubsub_subscription_resolve(
    requested_node UUID,
    requested_requester TEXT,
    requested_subscriber TEXT,
    requested_subid TEXT,
    requested_allow BOOLEAN,
    requested_event_time TIMESTAMPTZ,
    presented_credential TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_subscription_resolve$
DECLARE
    current_row pubsub_subscriptions%ROWTYPE;
BEGIN
    IF requested_node IS NULL
       OR requested_requester IS NULL
       OR pg_catalog.octet_length(requested_requester) NOT BETWEEN 1 AND 3071
       OR pg_catalog.strpos(requested_requester, '/') <> 0
       OR requested_subscriber IS NULL
       OR pg_catalog.octet_length(requested_subscriber) NOT BETWEEN 1 AND 3071
       OR requested_subid IS NULL
       OR pg_catalog.octet_length(requested_subid) NOT BETWEEN 1 AND 1024
       OR requested_allow IS NULL
       OR requested_event_time IS NULL
       OR requested_event_time < pg_catalog.now()
       OR requested_event_time > pg_catalog.clock_timestamp() THEN
        RETURN NULL;
    END IF;
    -- 0244: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_requester, presented_credential);
    PERFORM 1 FROM pubsub_nodes node WHERE node.id = requested_node FOR UPDATE;
    IF NOT FOUND OR NOT EXISTS (
            SELECT 1 FROM pubsub_affiliations affiliation
             WHERE affiliation.node_id = requested_node
               AND affiliation.jid = requested_requester
               AND affiliation.affiliation = 'owner') THEN
        RETURN FALSE;
    END IF;
    SELECT * INTO current_row
      FROM pubsub_subscriptions subscription
     WHERE subscription.node_id = requested_node
       AND subscription.jid = requested_subscriber
     FOR UPDATE;
    IF NOT FOUND
       OR current_row.state <> 'pending'
       OR current_row.subid <> requested_subid
       OR (current_row.expire IS NOT NULL AND current_row.expire <= requested_event_time) THEN
        RETURN FALSE;
    END IF;
    IF requested_allow THEN
        IF EXISTS (
            SELECT 1 FROM pubsub_affiliations affiliation
             WHERE affiliation.node_id = requested_node
               AND affiliation.jid = pg_catalog.split_part(requested_subscriber, '/', 1)
               AND affiliation.affiliation IN ('outcast', 'publish-only')) THEN
            RETURN FALSE;
        END IF;
        UPDATE pubsub_subscriptions subscription
           SET state = 'subscribed', updated_at = requested_event_time
         WHERE subscription.node_id = requested_node
           AND subscription.jid = requested_subscriber;
    ELSE
        DELETE FROM pubsub_digest_queue queued
         WHERE queued.subscription_node_id = requested_node
           AND queued.subscriber_jid = requested_subscriber
           AND queued.source_delivery_id IS NULL;
        DELETE FROM pubsub_subscriptions subscription
         WHERE subscription.node_id = requested_node
           AND subscription.jid = requested_subscriber;
    END IF;
    RETURN TRUE;
END;
$northstar_pubsub_subscription_resolve$;

DROP FUNCTION northstar_pubsub_subscriptions_owner_set(uuid,text,text[],text[],text[],timestamptz);

-- 0228 body; the actor must be proven.
CREATE FUNCTION northstar_pubsub_subscriptions_owner_set(
    requested_node UUID,
    requested_requester TEXT,
    requested_jids TEXT[],
    requested_states TEXT[],
    requested_subids TEXT[],
    requested_event_time TIMESTAMPTZ,
    presented_credential TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_subscriptions_owner_set$
DECLARE
    change_index INTEGER;
    change_jid TEXT;
    change_state TEXT;
    previous_state TEXT;
    live_count BIGINT;
    live_changed BIGINT;
    additions BIGINT;
BEGIN
    IF requested_node IS NULL
       OR requested_requester IS NULL
       OR pg_catalog.octet_length(requested_requester) NOT BETWEEN 1 AND 3071
       OR pg_catalog.strpos(requested_requester, '/') <> 0
       OR requested_jids IS NULL OR requested_states IS NULL OR requested_subids IS NULL
       OR pg_catalog.array_ndims(requested_jids) IS DISTINCT FROM 1
       OR pg_catalog.array_ndims(requested_states) IS DISTINCT FROM 1
       OR pg_catalog.array_ndims(requested_subids) IS DISTINCT FROM 1
       OR pg_catalog.cardinality(requested_jids) NOT BETWEEN 1 AND 1000
       OR pg_catalog.cardinality(requested_states) <> pg_catalog.cardinality(requested_jids)
       OR pg_catalog.cardinality(requested_subids) <> pg_catalog.cardinality(requested_jids)
       OR requested_event_time IS NULL
       OR requested_event_time < pg_catalog.now()
       OR requested_event_time > pg_catalog.clock_timestamp() THEN
        RETURN NULL;
    END IF;
    -- 0244: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_requester, presented_credential);
    IF EXISTS (
        SELECT 1
          FROM unnest(requested_jids, requested_states, requested_subids)
               AS change(jid, state, subid)
         WHERE change.jid IS NULL
            OR pg_catalog.octet_length(change.jid) NOT BETWEEN 1 AND 3071
            OR change.state IS NULL
            OR change.state NOT IN ('subscribed', 'pending', 'unconfigured', 'none')
            OR (change.state <> 'none'
                AND (change.subid IS NULL
                     OR pg_catalog.octet_length(change.subid) NOT BETWEEN 1 AND 1024)))
       OR (SELECT pg_catalog.count(DISTINCT change.jid)
             FROM unnest(requested_jids) AS change(jid))
          <> pg_catalog.cardinality(requested_jids) THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM pubsub_nodes node WHERE node.id = requested_node FOR UPDATE;
    IF NOT FOUND OR NOT EXISTS (
            SELECT 1 FROM pubsub_affiliations affiliation
             WHERE affiliation.node_id = requested_node
               AND affiliation.jid = requested_requester
               AND affiliation.affiliation = 'owner') THEN
        RETURN FALSE;
    END IF;
    IF EXISTS (
        SELECT 1
          FROM unnest(requested_jids, requested_states) AS change(jid, state)
          JOIN pubsub_affiliations affiliation
            ON affiliation.node_id = requested_node
           AND affiliation.jid = pg_catalog.split_part(change.jid, '/', 1)
         WHERE change.state <> 'none'
           AND affiliation.affiliation IN ('outcast', 'publish-only')) THEN
        RETURN FALSE;
    END IF;
    -- At most 10,000 subscriptions per node, counted after expired leases
    -- are dropped, under the node row lock every subscription writer takes.
    SELECT pg_catalog.count(*) INTO live_count
      FROM pubsub_subscriptions subscription
     WHERE subscription.node_id = requested_node
       AND (subscription.expire IS NULL OR subscription.expire > requested_event_time);
    SELECT pg_catalog.count(*) INTO live_changed
      FROM pubsub_subscriptions subscription
     WHERE subscription.node_id = requested_node
       AND subscription.jid = ANY(requested_jids)
       AND (subscription.expire IS NULL OR subscription.expire > requested_event_time);
    SELECT pg_catalog.count(*) INTO additions
      FROM unnest(requested_states) AS change(state)
     WHERE change.state <> 'none';
    IF live_count + additions - live_changed > 10000 THEN
        RETURN FALSE;
    END IF;
    DELETE FROM pubsub_digest_queue queued
     USING pubsub_subscriptions subscription
     WHERE subscription.node_id = requested_node
       AND subscription.expire <= requested_event_time
       AND queued.subscription_node_id = subscription.node_id
       AND queued.subscriber_jid = subscription.jid
       AND queued.source_delivery_id IS NULL;
    DELETE FROM pubsub_subscriptions subscription
     WHERE subscription.node_id = requested_node
       AND subscription.expire <= requested_event_time;
    FOR change_index IN 1 .. pg_catalog.cardinality(requested_jids) LOOP
        change_jid := requested_jids[change_index];
        change_state := requested_states[change_index];
        SELECT subscription.state INTO previous_state
          FROM pubsub_subscriptions subscription
         WHERE subscription.node_id = requested_node AND subscription.jid = change_jid;
        IF NOT FOUND THEN
            previous_state := NULL;
        END IF;
        IF change_state = 'none' THEN
            IF previous_state IS NOT NULL THEN
                DELETE FROM pubsub_subscriptions subscription
                 WHERE subscription.node_id = requested_node
                   AND subscription.jid = change_jid;
                DELETE FROM pubsub_digest_queue queued
                 WHERE queued.subscription_node_id = requested_node
                   AND queued.subscriber_jid = change_jid
                   AND queued.source_delivery_id IS NULL;
            END IF;
        ELSIF previous_state IS DISTINCT FROM change_state THEN
            INSERT INTO pubsub_subscriptions AS subscription
                   (node_id, jid, state, subid, created_at, updated_at)
            VALUES (requested_node, change_jid, change_state, requested_subids[change_index],
                    requested_event_time, requested_event_time)
            ON CONFLICT (node_id, jid) DO UPDATE
               SET state = EXCLUDED.state, updated_at = EXCLUDED.updated_at;
        END IF;
    END LOOP;
    RETURN TRUE;
END;
$northstar_pubsub_subscriptions_owner_set$;

DROP FUNCTION northstar_pubsub_subscribe(uuid,text,text,text,text,int8,text,bool,bool,bool,int4,timestamptz,bool,text[],text,int4,timestamptz);

-- 0235 body; the actor must be proven.
CREATE FUNCTION northstar_pubsub_subscribe(
    requested_node UUID,
    requested_requester TEXT,
    requested_subscriber TEXT,
    requested_state TEXT,
    requested_subid TEXT,
    max_subscriptions BIGINT,
    local_domain TEXT,
    has_options BOOLEAN,
    option_deliver BOOLEAN,
    option_digest BOOLEAN,
    option_digest_frequency INTEGER,
    option_expire TIMESTAMPTZ,
    option_include_body BOOLEAN,
    option_show_values TEXT[],
    option_subscription_type TEXT,
    option_subscription_depth INTEGER,
    requested_event_time TIMESTAMPTZ,
    presented_credential TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_subscribe$
DECLARE
    node_row pubsub_nodes%ROWTYPE;
    requester_affiliation TEXT;
    affiliated BOOLEAN;
    authorized_state TEXT;
    existing_row pubsub_subscriptions%ROWTYPE;
    existing_found BOOLEAN;
    existing_live BOOLEAN;
    live_count BIGINT;
BEGIN
    IF requested_node IS NULL
       OR requested_requester IS NULL
       OR pg_catalog.octet_length(requested_requester) NOT BETWEEN 1 AND 3071
       OR pg_catalog.strpos(requested_requester, '/') <> 0
       OR requested_subscriber IS NULL
       OR pg_catalog.octet_length(requested_subscriber) NOT BETWEEN 1 AND 3071
       OR requested_state IS NULL
       OR requested_state NOT IN ('subscribed', 'pending')
       OR requested_subid IS NULL
       OR pg_catalog.octet_length(requested_subid) NOT BETWEEN 1 AND 1024
       OR max_subscriptions IS NULL OR max_subscriptions < 0
       OR local_domain IS NULL
       OR pg_catalog.octet_length(local_domain) NOT BETWEEN 1 AND 1023
       OR has_options IS NULL
       OR requested_event_time IS NULL
       OR requested_event_time < pg_catalog.now()
       OR requested_event_time > pg_catalog.clock_timestamp() THEN
        RETURN NULL;
    END IF;
    -- 0244: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_requester, presented_credential);
    IF has_options AND (
           option_deliver IS NULL OR option_digest IS NULL OR option_include_body IS NULL
           OR option_digest_frequency IS NULL
           OR option_digest_frequency NOT BETWEEN 1000 AND 86400000
           OR option_show_values IS NULL
           OR pg_catalog.array_ndims(option_show_values) IS DISTINCT FROM 1
           OR pg_catalog.cardinality(option_show_values) NOT BETWEEN 1 AND 5
           OR NOT option_show_values <@ ARRAY['away', 'chat', 'dnd', 'online', 'xa']::TEXT[]
           OR option_subscription_type IS NULL
           OR option_subscription_type NOT IN ('items', 'nodes', 'all')
           OR option_subscription_depth < 0) THEN
        RETURN NULL;
    END IF;
    -- A subscriber subscribes only itself (XEP-0060 section 6.1.3.1).
    IF pg_catalog.split_part(requested_subscriber, '/', 1) <> requested_requester THEN
        RETURN FALSE;
    END IF;
    SELECT * INTO node_row FROM pubsub_nodes node WHERE node.id = requested_node FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    -- The access-model policy of pubsub_subscribe_policy (northstar-pubsub-core).
    SELECT affiliation.affiliation INTO requester_affiliation
      FROM pubsub_affiliations affiliation
     WHERE affiliation.node_id = requested_node AND affiliation.jid = requested_requester;
    affiliated := requester_affiliation IN ('owner', 'publisher', 'member');
    authorized_state := CASE
        WHEN requester_affiliation IN ('outcast', 'publish-only') THEN NULL
        WHEN node_row.access_model = 'open' THEN 'subscribed'
        WHEN node_row.access_model = 'whitelist' AND affiliated THEN 'subscribed'
        WHEN node_row.access_model = 'authorize' AND affiliated THEN 'subscribed'
        WHEN node_row.access_model = 'authorize' THEN 'pending'
        ELSE NULL
    END;
    IF authorized_state IS DISTINCT FROM requested_state THEN
        RETURN FALSE;
    END IF;
    -- The options policy of subscription_options_match_node_policy and
    -- subscription_show_values_allowed; a new leaf subscription has depth 1.
    IF has_options AND (
           (option_include_body
            AND node_row.payload_type IS DISTINCT FROM 'http://www.w3.org/2005/Atom')
           OR (node_row.node_type = 'leaf'
               AND (option_subscription_type <> 'items'
                    OR option_subscription_depth IS DISTINCT FROM 1))
           OR node_row.node_type NOT IN ('leaf', 'collection')
           OR (CASE WHEN pg_catalog.strpos(requested_requester, '@') > 0
                    THEN pg_catalog.split_part(requested_requester, '@', 2)
                    ELSE requested_requester END <> local_domain
               AND NOT ARRAY['away', 'chat', 'dnd', 'online', 'xa']::TEXT[]
                       <@ option_show_values)) THEN
        RETURN FALSE;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(requested_requester, 2));
    SELECT * INTO existing_row
      FROM pubsub_subscriptions subscription
     WHERE subscription.node_id = requested_node
       AND subscription.jid = requested_subscriber
     FOR UPDATE;
    existing_found := FOUND;
    existing_live := existing_found
        AND (existing_row.expire IS NULL OR existing_row.expire > requested_event_time);
    IF existing_live
       AND (existing_row.state = 'pending' OR existing_row.subid <> requested_subid) THEN
        RETURN FALSE;
    END IF;
    IF NOT existing_live THEN
        -- At most 10,000 subscriptions per node, counted as
        -- northstar_pubsub_subscriptions_owner_set counts them: expired
        -- leases do not count, and a subscriber that already holds a live
        -- subscription (handled above) is not counted twice.  The node row
        -- has been locked FOR UPDATE above, the lock every subscription
        -- writer takes first, so two subscribers cannot both take the last
        -- place.
        SELECT pg_catalog.count(*) INTO live_count
          FROM pubsub_subscriptions subscription
         WHERE subscription.node_id = requested_node
           AND (subscription.expire IS NULL OR subscription.expire > requested_event_time);
        IF live_count >= 10000 THEN
            RETURN FALSE;
        END IF;
        SELECT pg_catalog.count(*) INTO live_count
          FROM pubsub_subscriptions subscription
         WHERE pg_catalog.split_part(subscription.jid, '/', 1) = requested_requester
           AND (subscription.expire IS NULL OR subscription.expire > requested_event_time);
        IF live_count >= max_subscriptions THEN
            RETURN FALSE;
        END IF;
    END IF;
    IF existing_found AND NOT existing_live THEN
        DELETE FROM pubsub_digest_queue queued
         WHERE queued.subscription_node_id = requested_node
           AND queued.subscriber_jid = requested_subscriber
           AND queued.source_delivery_id IS NULL;
        DELETE FROM pubsub_subscriptions subscription
         WHERE subscription.node_id = requested_node
           AND subscription.jid = requested_subscriber;
    END IF;
    INSERT INTO pubsub_subscriptions AS subscription
           (node_id, jid, state, subid, created_at, updated_at)
    VALUES (requested_node, requested_subscriber, requested_state, requested_subid,
            requested_event_time, requested_event_time)
    ON CONFLICT (node_id, jid) DO UPDATE
       SET state = EXCLUDED.state, updated_at = EXCLUDED.updated_at;
    IF has_options THEN
        UPDATE pubsub_subscriptions subscription
           SET deliver = option_deliver,
               digest = option_digest,
               digest_frequency = option_digest_frequency,
               expire = option_expire,
               include_body = option_include_body,
               show_values = option_show_values,
               subscription_type = option_subscription_type,
               subscription_depth = option_subscription_depth,
               updated_at = requested_event_time
         WHERE subscription.node_id = requested_node
           AND subscription.jid = requested_subscriber;
    END IF;
    RETURN TRUE;
END;
$northstar_pubsub_subscribe$;

DROP FUNCTION northstar_pubsub_subscription_options_set(uuid,text,text,text,text,bool,bool,int4,timestamptz,bool,text[],text,int4,timestamptz);

-- 0228 body; the actor must be proven.
CREATE FUNCTION northstar_pubsub_subscription_options_set(
    requested_node UUID,
    requested_requester TEXT,
    requested_subscriber TEXT,
    requested_subid TEXT,
    local_domain TEXT,
    option_deliver BOOLEAN,
    option_digest BOOLEAN,
    option_digest_frequency INTEGER,
    option_expire TIMESTAMPTZ,
    option_include_body BOOLEAN,
    option_show_values TEXT[],
    option_subscription_type TEXT,
    option_subscription_depth INTEGER,
    requested_event_time TIMESTAMPTZ,
    presented_credential TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_subscription_options_set$
DECLARE
    node_row pubsub_nodes%ROWTYPE;
    current_row pubsub_subscriptions%ROWTYPE;
BEGIN
    IF requested_node IS NULL
       OR requested_requester IS NULL
       OR pg_catalog.octet_length(requested_requester) NOT BETWEEN 1 AND 3071
       OR pg_catalog.strpos(requested_requester, '/') <> 0
       OR requested_subscriber IS NULL
       OR pg_catalog.octet_length(requested_subscriber) NOT BETWEEN 1 AND 3071
       OR requested_subid IS NULL
       OR pg_catalog.octet_length(requested_subid) NOT BETWEEN 1 AND 1024
       OR local_domain IS NULL
       OR pg_catalog.octet_length(local_domain) NOT BETWEEN 1 AND 1023
       OR option_deliver IS NULL OR option_digest IS NULL OR option_include_body IS NULL
       OR option_digest_frequency IS NULL
       OR option_digest_frequency NOT BETWEEN 1000 AND 86400000
       OR option_show_values IS NULL
       OR pg_catalog.array_ndims(option_show_values) IS DISTINCT FROM 1
       OR pg_catalog.cardinality(option_show_values) NOT BETWEEN 1 AND 5
       OR NOT option_show_values <@ ARRAY['away', 'chat', 'dnd', 'online', 'xa']::TEXT[]
       OR option_subscription_type IS NULL
       OR option_subscription_type NOT IN ('items', 'nodes', 'all')
       OR option_subscription_depth < 0
       OR requested_event_time IS NULL
       OR requested_event_time < pg_catalog.now()
       OR requested_event_time > pg_catalog.clock_timestamp() THEN
        RETURN NULL;
    END IF;
    -- 0244: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_requester, presented_credential);
    IF pg_catalog.split_part(requested_subscriber, '/', 1) <> requested_requester THEN
        RETURN FALSE;
    END IF;
    SELECT * INTO node_row FROM pubsub_nodes node WHERE node.id = requested_node FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    SELECT * INTO current_row
      FROM pubsub_subscriptions subscription
     WHERE subscription.node_id = requested_node
       AND subscription.jid = requested_subscriber
     FOR UPDATE;
    IF NOT FOUND
       OR current_row.subid <> requested_subid
       OR (current_row.expire IS NOT NULL AND current_row.expire <= requested_event_time) THEN
        RETURN FALSE;
    END IF;
    -- A leaf keeps its current depth; clients cannot set a new one.
    IF (option_include_body
        AND node_row.payload_type IS DISTINCT FROM 'http://www.w3.org/2005/Atom')
       OR (node_row.node_type = 'leaf'
           AND (option_subscription_type <> 'items'
                OR option_subscription_depth IS DISTINCT FROM current_row.subscription_depth))
       OR node_row.node_type NOT IN ('leaf', 'collection')
       OR (CASE WHEN pg_catalog.strpos(requested_requester, '@') > 0
                THEN pg_catalog.split_part(requested_requester, '@', 2)
                ELSE requested_requester END <> local_domain
           AND NOT ARRAY['away', 'chat', 'dnd', 'online', 'xa']::TEXT[] <@ option_show_values) THEN
        RETURN FALSE;
    END IF;
    UPDATE pubsub_subscriptions subscription
       SET deliver = option_deliver,
           digest = option_digest,
           digest_frequency = option_digest_frequency,
           expire = option_expire,
           include_body = option_include_body,
           show_values = option_show_values,
           subscription_type = option_subscription_type,
           subscription_depth = option_subscription_depth,
           updated_at = requested_event_time
     WHERE subscription.node_id = requested_node
       AND subscription.jid = requested_subscriber;
    RETURN TRUE;
END;
$northstar_pubsub_subscription_options_set$;

DROP FUNCTION northstar_pubsub_unsubscribe(uuid,text,text,text,timestamptz);

-- 0228 body; the actor must be proven.
CREATE FUNCTION northstar_pubsub_unsubscribe(
    requested_node UUID,
    requested_requester TEXT,
    requested_subscriber TEXT,
    requested_subid TEXT,
    requested_event_time TIMESTAMPTZ,
    presented_credential TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_unsubscribe$
DECLARE
    current_row pubsub_subscriptions%ROWTYPE;
BEGIN
    IF requested_node IS NULL
       OR requested_requester IS NULL
       OR pg_catalog.octet_length(requested_requester) NOT BETWEEN 1 AND 3071
       OR pg_catalog.strpos(requested_requester, '/') <> 0
       OR requested_subscriber IS NULL
       OR pg_catalog.octet_length(requested_subscriber) NOT BETWEEN 1 AND 3071
       OR requested_subid IS NULL
       OR pg_catalog.octet_length(requested_subid) NOT BETWEEN 1 AND 1024
       OR requested_event_time IS NULL
       OR requested_event_time < pg_catalog.now()
       OR requested_event_time > pg_catalog.clock_timestamp() THEN
        RETURN NULL;
    END IF;
    -- 0244: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_requester, presented_credential);
    IF pg_catalog.split_part(requested_subscriber, '/', 1) <> requested_requester THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM pubsub_nodes node WHERE node.id = requested_node FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    SELECT * INTO current_row
      FROM pubsub_subscriptions subscription
     WHERE subscription.node_id = requested_node
       AND subscription.jid = requested_subscriber
     FOR UPDATE;
    IF NOT FOUND
       OR current_row.subid <> requested_subid
       OR (current_row.expire IS NOT NULL AND current_row.expire <= requested_event_time) THEN
        RETURN FALSE;
    END IF;
    DELETE FROM pubsub_digest_queue queued
     WHERE queued.subscription_node_id = requested_node
       AND queued.subscriber_jid = requested_subscriber
       AND queued.source_delivery_id IS NULL;
    DELETE FROM pubsub_subscriptions subscription
     WHERE subscription.node_id = requested_node
       AND subscription.jid = requested_subscriber;
    RETURN TRUE;
END;
$northstar_pubsub_unsubscribe$;
DO $pin_pubsub_actor_binding$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'PEP and PubSub actor binding requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_pep_owner_require(uuid,text)',
        'northstar_pep_subscriber_require(text,uuid,text)',
        'northstar_pep_subscription_actor_require(uuid,text,text)',
        'northstar_stream_jid_require(text,text)',
        'northstar_pep_node_create(uuid,text,text,int4,bool,text,bool,text[],text[],text)',
        'northstar_pep_node_configure(uuid,text,text,int4,bool,text,bool,text[],text[],text)',
        'northstar_pep_node_delete(uuid,text,text)',
        'northstar_pep_items_publish(uuid,text,text[],text[],text)',
        'northstar_pep_items_replace(uuid,text,text,int4,bool,text,bool,text[],text[],text[],text[],text)',
        'northstar_pep_items_purge(uuid,text,text)',
        'northstar_pep_items_retract(uuid,text,text[],text)',
        'northstar_pep_subscription_insert(uuid,text,text,text,uuid,text)',
        'northstar_pep_subscription_bind(uuid,text,text,uuid,text)',
        'northstar_pep_subscription_delete(uuid,text,text,text,text)',
        'northstar_pubsub_node_create(uuid,text,text,text,text,int4,text,text,bool,bool,bool,bool,text,text,bool,bool,bool,text,text,int4,int4,text,text[],int8,timestamptz,text)',
        'northstar_pubsub_collection_edge_insert(uuid,uuid,text,timestamptz,text)',
        'northstar_pubsub_collection_edge_delete(uuid,uuid,text,text)',
        'northstar_pubsub_node_configure(uuid,text,text,text,int4,text,text,bool,bool,bool,bool,text,text,bool,bool,bool,text,text,int4,int4,text,text[],uuid[],uuid[],timestamptz,text)',
        'northstar_pubsub_node_purge(uuid,text,text)',
        'northstar_pubsub_node_delete(uuid,text,text,timestamptz,text)',
        'northstar_pubsub_items_publish(uuid,text,text[],text[],int8,timestamptz,text)',
        'northstar_pubsub_items_retract(uuid,text,text[],timestamptz,text)',
        'northstar_pubsub_affiliations_apply(uuid,text,text[],text[],timestamptz,text)',
        'northstar_pubsub_subscription_resolve(uuid,text,text,text,bool,timestamptz,text)',
        'northstar_pubsub_subscriptions_owner_set(uuid,text,text[],text[],text[],timestamptz,text)',
        'northstar_pubsub_subscribe(uuid,text,text,text,text,int8,text,bool,bool,bool,int4,timestamptz,bool,text[],text,int4,timestamptz,text)',
        'northstar_pubsub_subscription_options_set(uuid,text,text,text,text,bool,bool,int4,timestamptz,bool,text[],text,int4,timestamptz,text)',
        'northstar_pubsub_unsubscribe(uuid,text,text,text,timestamptz,text)'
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
$pin_pubsub_actor_binding$;
