-- Move PubSub affiliations, subscriptions and the digest queue behind
-- capabilities (database role split, core PubSub slice two).
--
-- Runtime wrote pubsub_affiliations, pubsub_subscriptions and
-- pubsub_digest_queue with arbitrary SQL and row-locked pubsub_subscriptions
-- with FOR UPDATE and FOR SHARE. A caller with arbitrary runtime SQL could
-- make itself owner of any node, subscribe past the per-account
-- subscription limit, past a node's 10,000-subscription limit or to a
-- whitelist or authorize node it may not join, approve its own pending
-- subscription, cancel or reconfigure another entity's subscription, remove
-- a node's last owner, grow another subscriber's digest queue past its
-- limits, or delete or re-release queued digests.
--
-- Every write and every row lock on those three tables now goes through one
-- of the SECURITY DEFINER capabilities below, owned by the migration role,
-- with search_path pinned and EXECUTE granted only to runtime by the
-- capability manifest. Runtime keeps SELECT on the three tables and loses
-- INSERT, UPDATE and DELETE. The identity migration keeps its migrator-role
-- statements.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an
-- empty set for a table result); an authority or precondition failure
-- returns FALSE, and a capability decides before it writes, so a FALSE
-- result has written nothing.
--
-- Every count or limit check takes the same serializing lock as the runtime
-- path it replaces, inside the capability:
--   * the per-account subscription limit under the subscribe advisory lock
--     (hashtextextended(<bare JID>, 2)). Runtime keyed this lock on the full
--     JID while it counted every resource of the bare JID, so two resources
--     could pass the limit together; runtime and the capability now both key
--     it on the bare JID;
--   * a node's 10,000-subscription limit, the last-owner rule and every
--     affiliation and subscription change under FOR UPDATE on the node row,
--     which every subscription and affiliation writer takes first;
--   * the digest queue limits (10,000 rows and 64 MiB per subscriber, 1,000
--     rows and 16 MiB per subscriber and node) under the digest recipient
--     advisory lock (hashtextextended(<subscriber JID>, 3)).
--
-- The subscription limit and the server's own domain are runtime settings,
-- and a digest snapshot's recipient and content come from the event outbox,
-- so the caller passes them; a caller with arbitrary runtime SQL can pass a
-- larger limit, another domain, or a digest for any recipient within that
-- recipient's queue limits.

CREATE FUNCTION northstar_pubsub_subscription_lock(
    requested_node UUID,
    requested_jid TEXT
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_subscription_lock$
DECLARE
    locked_subid TEXT;
BEGIN
    IF requested_node IS NULL OR requested_jid IS NULL
       OR pg_catalog.octet_length(requested_jid) NOT BETWEEN 1 AND 3071 THEN
        RETURN NULL;
    END IF;
    SELECT subscription.subid INTO locked_subid
      FROM pubsub_subscriptions subscription
     WHERE subscription.node_id = requested_node
       AND subscription.jid = requested_jid
     FOR UPDATE;
    RETURN locked_subid;
END;
$northstar_pubsub_subscription_lock$;

CREATE FUNCTION northstar_pubsub_subscriptions_lock_bare(
    requested_node UUID,
    requested_bare TEXT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_subscriptions_lock_bare$
DECLARE
    locked_count BIGINT;
BEGIN
    IF requested_node IS NULL OR requested_bare IS NULL
       OR pg_catalog.octet_length(requested_bare) NOT BETWEEN 1 AND 3071
       OR pg_catalog.strpos(requested_bare, '/') <> 0 THEN
        RETURN NULL;
    END IF;
    WITH locked AS MATERIALIZED (
        SELECT subscription.jid
          FROM pubsub_subscriptions subscription
         WHERE subscription.node_id = requested_node
           AND pg_catalog.split_part(subscription.jid, '/', 1) = requested_bare
         ORDER BY subscription.jid
         FOR UPDATE
    )
    SELECT pg_catalog.count(*) INTO locked_count FROM locked;
    RETURN locked_count;
END;
$northstar_pubsub_subscriptions_lock_bare$;

CREATE FUNCTION northstar_pubsub_affiliations_apply(
    requested_node UUID,
    requested_requester TEXT,
    requested_jids TEXT[],
    requested_affiliations TEXT[],
    requested_event_time TIMESTAMPTZ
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

CREATE FUNCTION northstar_pubsub_subscription_resolve(
    requested_node UUID,
    requested_requester TEXT,
    requested_subscriber TEXT,
    requested_subid TEXT,
    requested_allow BOOLEAN,
    requested_event_time TIMESTAMPTZ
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

CREATE FUNCTION northstar_pubsub_subscriptions_owner_set(
    requested_node UUID,
    requested_requester TEXT,
    requested_jids TEXT[],
    requested_states TEXT[],
    requested_subids TEXT[],
    requested_event_time TIMESTAMPTZ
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
    requested_event_time TIMESTAMPTZ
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
    requested_event_time TIMESTAMPTZ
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

CREATE FUNCTION northstar_pubsub_unsubscribe(
    requested_node UUID,
    requested_requester TEXT,
    requested_subscriber TEXT,
    requested_subid TEXT,
    requested_event_time TIMESTAMPTZ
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

CREATE FUNCTION northstar_pubsub_subscriptions_cleanup_expired(
    requested_limit INTEGER
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_subscriptions_cleanup_expired$
DECLARE
    deleted_count BIGINT;
BEGIN
    IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 10000 THEN
        RETURN NULL;
    END IF;
    -- Expired leases are already excluded from authorization and delivery;
    -- this removes their rows and their legacy digest fragments.
    WITH expired AS MATERIALIZED (
        SELECT subscription.node_id, subscription.jid
          FROM pubsub_subscriptions subscription
         WHERE subscription.expire <= pg_catalog.now()
         ORDER BY subscription.expire, subscription.node_id, subscription.jid
         LIMIT requested_limit
         FOR UPDATE SKIP LOCKED
    ), dropped_digests AS (
        DELETE FROM pubsub_digest_queue queued
         USING expired
         WHERE queued.subscription_node_id = expired.node_id
           AND queued.subscriber_jid = expired.jid
           AND queued.source_delivery_id IS NULL
        RETURNING queued.id
    ), dropped AS (
        DELETE FROM pubsub_subscriptions subscription
         USING expired
         WHERE subscription.node_id = expired.node_id
           AND subscription.jid = expired.jid
        RETURNING subscription.jid
    )
    SELECT pg_catalog.count(*) INTO deleted_count FROM dropped;
    RETURN deleted_count;
END;
$northstar_pubsub_subscriptions_cleanup_expired$;

CREATE FUNCTION northstar_pubsub_whitelist_subscriptions_revoke(
    requested_node UUID,
    requested_requester TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_whitelist_subscriptions_revoke$
BEGIN
    IF requested_node IS NULL
       OR requested_requester IS NULL
       OR pg_catalog.octet_length(requested_requester) NOT BETWEEN 1 AND 3071
       OR pg_catalog.strpos(requested_requester, '/') <> 0 THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM pubsub_nodes node
     WHERE node.id = requested_node AND node.access_model = 'whitelist'
     FOR UPDATE;
    IF NOT FOUND OR NOT EXISTS (
            SELECT 1 FROM pubsub_affiliations affiliation
             WHERE affiliation.node_id = requested_node
               AND affiliation.jid = requested_requester
               AND affiliation.affiliation = 'owner') THEN
        RETURN FALSE;
    END IF;
    -- Switching to the whitelist model ends every subscription whose bare
    -- JID is not on the whitelist (XEP-0060 section 8.8.4).
    DELETE FROM pubsub_digest_queue queued
     WHERE queued.subscription_node_id = requested_node
       AND pg_catalog.split_part(queued.subscriber_jid, '/', 1) NOT IN (
           SELECT affiliation.jid FROM pubsub_affiliations affiliation
            WHERE affiliation.node_id = requested_node
              AND affiliation.affiliation IN ('owner', 'publisher', 'member'));
    DELETE FROM pubsub_subscriptions subscription
     WHERE subscription.node_id = requested_node
       AND pg_catalog.split_part(subscription.jid, '/', 1) NOT IN (
           SELECT affiliation.jid FROM pubsub_affiliations affiliation
            WHERE affiliation.node_id = requested_node
              AND affiliation.affiliation IN ('owner', 'publisher', 'member'));
    RETURN TRUE;
END;
$northstar_pubsub_whitelist_subscriptions_revoke$;

CREATE FUNCTION northstar_pubsub_account_subscriptions_release(
    requested_user UUID,
    requested_account TEXT,
    admin_claim_token TEXT,
    admin_actor UUID,
    admin_actor_username TEXT,
    admin_generation BIGINT,
    admin_target_digest BYTEA
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_account_subscriptions_release$
DECLARE
    authorized BOOLEAN;
    owned_nodes UUID[];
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
    -- Lock, in one total order, every node the account still owns, so its
    -- owner rows leave under the same lock as the last-owner rule; a node
    -- that loses its last owner here goes with the account, as a node it
    -- alone owned does in northstar_pubsub_account_nodes_release.
    SELECT COALESCE(pg_catalog.array_agg(locked.id ORDER BY locked.id), '{}'::UUID[])
      INTO owned_nodes
      FROM (SELECT node.id
              FROM pubsub_nodes node
             WHERE EXISTS (
                   SELECT 1 FROM pubsub_affiliations affiliation
                    WHERE affiliation.node_id = node.id
                      AND affiliation.jid = requested_account
                      AND affiliation.affiliation = 'owner')
             ORDER BY node.id
             FOR UPDATE) locked;
    DELETE FROM pubsub_digest_queue queued
     WHERE pg_catalog.split_part(queued.subscriber_jid, '/', 1) = requested_account;
    DELETE FROM pubsub_subscriptions subscription
     WHERE pg_catalog.split_part(subscription.jid, '/', 1) = requested_account;
    DELETE FROM pubsub_affiliations affiliation WHERE affiliation.jid = requested_account;
    DELETE FROM pubsub_nodes node
     WHERE node.id = ANY(owned_nodes)
       AND NOT EXISTS (
           SELECT 1 FROM pubsub_affiliations affiliation
            WHERE affiliation.node_id = node.id AND affiliation.affiliation = 'owner');
    RETURN TRUE;
END;
$northstar_pubsub_account_subscriptions_release$;

-- Private: the digest queue limits, checked under the recipient's digest
-- advisory lock that the caller already holds. Not granted to any login.
CREATE FUNCTION northstar_pubsub_digest_within_limits(
    requested_node UUID,
    requested_subscriber TEXT,
    event_bytes BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_digest_within_limits$
DECLARE
    queued_rows BIGINT;
    queued_bytes BIGINT;
BEGIN
    SELECT pg_catalog.count(*),
           COALESCE(pg_catalog.sum(pg_catalog.octet_length(queued.event_xml)), 0)::BIGINT
      INTO queued_rows, queued_bytes
      FROM pubsub_digest_queue queued
     WHERE queued.subscriber_jid = requested_subscriber;
    IF queued_rows >= 10000 OR queued_bytes + event_bytes > 64 * 1048576 THEN
        RETURN FALSE;
    END IF;
    SELECT pg_catalog.count(*),
           COALESCE(pg_catalog.sum(pg_catalog.octet_length(queued.event_xml)), 0)::BIGINT
      INTO queued_rows, queued_bytes
      FROM pubsub_digest_queue queued
     WHERE queued.subscription_node_id = requested_node
       AND queued.subscriber_jid = requested_subscriber;
    RETURN queued_rows < 1000 AND queued_bytes + event_bytes <= 16 * 1048576;
END;
$northstar_pubsub_digest_within_limits$;

CREATE FUNCTION northstar_pubsub_digest_snapshot_enqueue(
    requested_source_delivery UUID,
    requested_node UUID,
    requested_subscriber TEXT,
    requested_event_xml TEXT,
    requested_frequency_ms INTEGER,
    requested_show_values TEXT[]
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_digest_snapshot_enqueue$
BEGIN
    IF requested_source_delivery IS NULL
       OR requested_node IS NULL
       OR requested_subscriber IS NULL
       OR pg_catalog.octet_length(requested_subscriber) NOT BETWEEN 1 AND 3071
       OR requested_event_xml IS NULL
       OR pg_catalog.octet_length(requested_event_xml) NOT BETWEEN 1 AND 4000000
       OR requested_frequency_ms IS NULL
       OR requested_show_values IS NULL
       OR pg_catalog.array_ndims(requested_show_values) IS DISTINCT FROM 1
       OR pg_catalog.cardinality(requested_show_values) NOT BETWEEN 1 AND 8 THEN
        RETURN NULL;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(requested_subscriber, 3));
    -- A retried outbox delivery that already projected is done, even when
    -- the queue has since filled up.
    IF EXISTS (
        SELECT 1 FROM pubsub_digest_queue queued
         WHERE queued.source_delivery_id = requested_source_delivery) THEN
        RETURN TRUE;
    END IF;
    IF NOT northstar_pubsub_digest_within_limits(
            requested_node, requested_subscriber,
            pg_catalog.octet_length(requested_event_xml)) THEN
        RETURN FALSE;
    END IF;
    INSERT INTO pubsub_digest_queue AS queued
           (id, subscription_node_id, subscriber_jid, event_xml, deliver_after,
            source_delivery_id, show_values)
    VALUES (pg_catalog.gen_random_uuid(), requested_node, requested_subscriber,
            requested_event_xml,
            COALESCE((SELECT pg_catalog.min(existing.deliver_after)
                        FROM pubsub_digest_queue existing
                       WHERE existing.subscription_node_id = requested_node
                         AND existing.subscriber_jid = requested_subscriber),
                     pg_catalog.now() + pg_catalog.make_interval(
                         secs => LEAST(GREATEST(requested_frequency_ms, 1000), 86400000)
                                  / 1000.0)),
            requested_source_delivery, requested_show_values)
    ON CONFLICT (source_delivery_id) WHERE source_delivery_id IS NOT NULL DO NOTHING;
    RETURN TRUE;
END;
$northstar_pubsub_digest_snapshot_enqueue$;

CREATE FUNCTION northstar_pubsub_digest_enqueue(
    requested_node UUID,
    requested_subscriber TEXT,
    requested_event_xml TEXT,
    requested_frequency_ms INTEGER
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_digest_enqueue$
BEGIN
    IF requested_node IS NULL
       OR requested_subscriber IS NULL
       OR pg_catalog.octet_length(requested_subscriber) NOT BETWEEN 1 AND 3071
       OR requested_event_xml IS NULL
       OR pg_catalog.octet_length(requested_event_xml) NOT BETWEEN 1 AND 4000000
       OR requested_frequency_ms IS NULL THEN
        RETURN NULL;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(requested_subscriber, 3));
    -- The live subscription must still want digests; a cancelled or stale
    -- notification plan is consumed without queueing anything.
    PERFORM 1 FROM pubsub_subscriptions subscription
     WHERE subscription.node_id = requested_node
       AND subscription.jid = requested_subscriber
       AND subscription.state = 'subscribed'
       AND subscription.deliver AND subscription.digest
       AND (subscription.expire IS NULL OR subscription.expire > pg_catalog.now())
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN TRUE;
    END IF;
    IF NOT northstar_pubsub_digest_within_limits(
            requested_node, requested_subscriber,
            pg_catalog.octet_length(requested_event_xml)) THEN
        RETURN FALSE;
    END IF;
    INSERT INTO pubsub_digest_queue AS queued
           (id, subscription_node_id, subscriber_jid, event_xml, deliver_after)
    VALUES (pg_catalog.gen_random_uuid(), requested_node, requested_subscriber,
            requested_event_xml,
            COALESCE((SELECT pg_catalog.min(existing.deliver_after)
                        FROM pubsub_digest_queue existing
                       WHERE existing.subscription_node_id = requested_node
                         AND existing.subscriber_jid = requested_subscriber),
                     pg_catalog.now() + pg_catalog.make_interval(
                         secs => LEAST(GREATEST(requested_frequency_ms, 1000), 86400000)
                                  / 1000.0)));
    RETURN TRUE;
END;
$northstar_pubsub_digest_enqueue$;

CREATE FUNCTION northstar_pubsub_digest_replay_enqueue(
    requested_node UUID,
    requested_subscriber TEXT,
    requested_subid TEXT,
    requested_digest_frequency INTEGER,
    requested_item_id TEXT,
    requested_event_xml TEXT
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_digest_replay_enqueue$
DECLARE
    current_digest BOOLEAN;
    current_expire TIMESTAMPTZ;
    latest_item_id TEXT;
BEGIN
    IF requested_node IS NULL
       OR requested_subscriber IS NULL
       OR pg_catalog.octet_length(requested_subscriber) NOT BETWEEN 1 AND 3071
       OR requested_subid IS NULL
       OR pg_catalog.octet_length(requested_subid) NOT BETWEEN 1 AND 1024
       OR requested_digest_frequency IS NULL
       OR requested_item_id IS NULL
       OR requested_event_xml IS NULL
       OR pg_catalog.octet_length(requested_event_xml) NOT BETWEEN 1 AND 4000000 THEN
        RETURN NULL;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(requested_subscriber, 3));
    -- Item mutations lock the node FOR UPDATE; key share also lets account
    -- teardown prune the node's whitelist meanwhile.
    PERFORM 1 FROM pubsub_nodes node WHERE node.id = requested_node FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN 'stale';
    END IF;
    SELECT subscription.digest, subscription.expire
      INTO current_digest, current_expire
      FROM pubsub_subscriptions subscription
     WHERE subscription.node_id = requested_node
       AND subscription.jid = requested_subscriber
       AND subscription.subid = requested_subid
       AND subscription.state = 'subscribed'
       AND subscription.deliver
       AND subscription.digest_frequency = requested_digest_frequency
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN 'stale';
    END IF;
    SELECT item.item_id INTO latest_item_id
      FROM pubsub_items item
     WHERE item.node_id = requested_node
     ORDER BY item.created_at DESC, item.id DESC
     LIMIT 1;
    IF (current_expire IS NOT NULL AND current_expire <= pg_catalog.clock_timestamp())
       OR latest_item_id IS DISTINCT FROM requested_item_id THEN
        RETURN 'stale';
    END IF;
    IF NOT current_digest THEN
        RETURN 'not_digest';
    END IF;
    IF NOT northstar_pubsub_digest_within_limits(
            requested_node, requested_subscriber,
            pg_catalog.octet_length(requested_event_xml)) THEN
        RETURN 'limit_exceeded';
    END IF;
    INSERT INTO pubsub_digest_queue AS queued
           (id, subscription_node_id, subscriber_jid, event_xml, deliver_after)
    VALUES (pg_catalog.gen_random_uuid(), requested_node, requested_subscriber,
            requested_event_xml,
            COALESCE((SELECT pg_catalog.min(existing.deliver_after)
                        FROM pubsub_digest_queue existing
                       WHERE existing.subscription_node_id = requested_node
                         AND existing.subscriber_jid = requested_subscriber),
                     pg_catalog.now() + pg_catalog.make_interval(
                         secs => LEAST(GREATEST(requested_digest_frequency, 1000), 86400000)
                                  / 1000.0)));
    RETURN 'enqueued';
END;
$northstar_pubsub_digest_replay_enqueue$;

CREATE FUNCTION northstar_pubsub_digests_claim(
    requested_limit INTEGER
) RETURNS TABLE (
    digest_id UUID,
    digest_node_id UUID,
    digest_subscriber_jid TEXT,
    digest_event_xml TEXT,
    digest_show_values TEXT[]
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_digests_claim$
BEGIN
    IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 1000 THEN
        RETURN;
    END IF;
    RETURN QUERY
    WITH due AS (
        SELECT queued.id
          FROM pubsub_digest_queue queued
         WHERE queued.deliver_after <= pg_catalog.now()
           AND (queued.claimed_until IS NULL OR queued.claimed_until <= pg_catalog.now())
         ORDER BY queued.deliver_after, queued.id
         LIMIT requested_limit
         FOR UPDATE SKIP LOCKED
    )
    UPDATE pubsub_digest_queue claimed
       SET claimed_until = pg_catalog.now() + INTERVAL '1 minute'
      FROM due
     WHERE claimed.id = due.id
    RETURNING claimed.id, claimed.subscription_node_id, claimed.subscriber_jid,
              claimed.event_xml, claimed.show_values;
END;
$northstar_pubsub_digests_claim$;

CREATE FUNCTION northstar_pubsub_digests_release(
    requested_ids UUID[]
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_digests_release$
DECLARE
    released_count BIGINT;
BEGIN
    IF requested_ids IS NULL
       OR pg_catalog.array_ndims(requested_ids) IS DISTINCT FROM 1
       OR pg_catalog.cardinality(requested_ids) NOT BETWEEN 1 AND 1000 THEN
        RETURN NULL;
    END IF;
    -- Only a claimed digest is released; an unclaimed one keeps its turn.
    UPDATE pubsub_digest_queue queued
       SET claimed_until = NULL
     WHERE queued.id = ANY(requested_ids)
       AND queued.claimed_until IS NOT NULL;
    GET DIAGNOSTICS released_count = ROW_COUNT;
    RETURN released_count;
END;
$northstar_pubsub_digests_release$;

CREATE FUNCTION northstar_pubsub_digests_acknowledge(
    requested_ids UUID[]
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_pubsub_digests_acknowledge$
DECLARE
    acknowledged_count BIGINT;
BEGIN
    IF requested_ids IS NULL
       OR pg_catalog.array_ndims(requested_ids) IS DISTINCT FROM 1
       OR pg_catalog.cardinality(requested_ids) NOT BETWEEN 1 AND 1000 THEN
        RETURN NULL;
    END IF;
    -- Only a claimed digest is acknowledged as delivered.
    DELETE FROM pubsub_digest_queue queued
     WHERE queued.id = ANY(requested_ids)
       AND queued.claimed_until IS NOT NULL;
    GET DIAGNOSTICS acknowledged_count = ROW_COUNT;
    RETURN acknowledged_count;
END;
$northstar_pubsub_digests_acknowledge$;

DO $pin_pubsub_subscription_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'PubSub subscription capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_pubsub_subscription_lock(uuid,text)',
        'northstar_pubsub_subscriptions_lock_bare(uuid,text)',
        'northstar_pubsub_affiliations_apply(uuid,text,text[],text[],timestamptz)',
        'northstar_pubsub_subscription_resolve(uuid,text,text,text,bool,timestamptz)',
        'northstar_pubsub_subscriptions_owner_set(uuid,text,text[],text[],text[],timestamptz)',
        'northstar_pubsub_subscribe(uuid,text,text,text,text,int8,text,bool,bool,bool,int4,timestamptz,bool,text[],text,int4,timestamptz)',
        'northstar_pubsub_subscription_options_set(uuid,text,text,text,text,bool,bool,int4,timestamptz,bool,text[],text,int4,timestamptz)',
        'northstar_pubsub_unsubscribe(uuid,text,text,text,timestamptz)',
        'northstar_pubsub_subscriptions_cleanup_expired(int4)',
        'northstar_pubsub_whitelist_subscriptions_revoke(uuid,text)',
        'northstar_pubsub_account_subscriptions_release(uuid,text,text,uuid,text,int8,bytea)',
        'northstar_pubsub_digest_within_limits(uuid,text,int8)',
        'northstar_pubsub_digest_snapshot_enqueue(uuid,uuid,text,text,int4,text[])',
        'northstar_pubsub_digest_enqueue(uuid,text,text,int4)',
        'northstar_pubsub_digest_replay_enqueue(uuid,text,text,int4,text,text)',
        'northstar_pubsub_digests_claim(int4)',
        'northstar_pubsub_digests_release(uuid[])',
        'northstar_pubsub_digests_acknowledge(uuid[])'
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
$pin_pubsub_subscription_capabilities$;
