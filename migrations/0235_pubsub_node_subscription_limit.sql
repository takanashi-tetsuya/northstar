-- Fixes forward one PubSub capability of migration 0228.
--
-- The header of migration 0228 says that a node's 10,000-subscription limit
-- is checked for every subscription write under FOR UPDATE on the node row.
-- That is not accurate: northstar_pubsub_subscriptions_owner_set checks it,
-- but northstar_pubsub_subscribe (an entity subscribing itself) checked only
-- the per-account limit, so self-subscriptions could grow a node past 10,000
-- subscriptions.
--
-- northstar_pubsub_subscribe now counts the node's live subscriptions the way
-- owner_set does (expired leases are not counted; a subscriber that already
-- holds a live subscription is not counted again) and returns FALSE, having
-- written nothing, when a new subscription would be the 10,001st.  The count
-- runs under the node row lock the function already takes FOR UPDATE, so two
-- subscribers racing for the last place are serialized.  No lock is added and
-- the lock order stays node FOR UPDATE, then the subscribe advisory lock
-- (hashtextextended(<bare JID>, 2)), then the subscription row lock.
--
-- The callable identity, result and grant are unchanged; the hardening loop
-- re-pins it because CREATE OR REPLACE resets its settings.

CREATE OR REPLACE FUNCTION northstar_pubsub_subscribe(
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

DO $pin_pubsub_node_subscription_limit$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'PubSub node subscription limit requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_pubsub_subscribe(uuid,text,text,text,text,int8,text,bool,bool,bool,int4,timestamptz,bool,text[],text,int4,timestamptz)'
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
$pin_pubsub_node_subscription_limit$;
