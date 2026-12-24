-- One publisher, one remote domain or one node owner can no longer use up what
-- all PubSub and PEP publishers share.
--
-- 1. The event outbox gives each publisher a share. A publisher is the account
--    for PEP, the creator for a node of the PubSub service, and one other
--    server for all nodes its users created. In each of the 64 shards a
--    publisher whose earlier publishes still hold 97 rows (an eighth of the 781
--    rows a target domain has) or 8 MiB (an eighth of the shard) is refused
--    until some of them are delivered. The limit looks at earlier publishes
--    only, so one publish to the 10,000 subscribers of a full node, about 156
--    rows in each shard, passes; with it a publisher holds at most 390 rows and
--    32 MiB. All nodes of the PubSub service together hold at most half of a
--    shard and of a target domain's rows, so PEP always has the other half.
-- 2. A node owner approves, refuses, changes and removes subscriptions that
--    exist, and adds only the owner's own JIDs. Nobody is subscribed without
--    asking for it.
-- 3. One domain that this server does not host holds at most 2,500 of the
--    10,000 subscriptions of a node, and a node has at most 10,000
--    affiliations.
--
-- Rows, subscriptions and affiliations above a new limit stay; only growth is
-- refused.
--
-- Lock order of the outbox: the shard rows in ascending order, then the domain
-- and publisher rows of a shard, which are only touched under its shard row,
-- then the stream row of an ordering key. A caller that enqueues several
-- deliveries locks all their shards first, and a statement that deletes
-- several rows accounts for them shard by shard.

ALTER TABLE pubsub_event_outbox_capacity
    ADD COLUMN generic_rows BIGINT NOT NULL DEFAULT 0 CHECK (generic_rows >= 0),
    ADD COLUMN generic_bytes BIGINT NOT NULL DEFAULT 0 CHECK (generic_bytes >= 0);
ALTER TABLE pubsub_event_outbox_domain_capacity
    ADD COLUMN generic_rows BIGINT NOT NULL DEFAULT 0 CHECK (generic_rows >= 0);
COMMENT ON COLUMN pubsub_event_outbox_capacity.generic_rows IS
    'the queued rows that nodes of the PubSub service published, not PEP';
COMMENT ON COLUMN pubsub_event_outbox_domain_capacity.generic_rows IS
    'the queued rows that nodes of the PubSub service published, not PEP';

CREATE TABLE pubsub_event_outbox_publisher_capacity (
    publisher TEXT NOT NULL CHECK (octet_length(publisher) BETWEEN 1 AND 2560),
    capacity_shard SMALLINT NOT NULL CHECK (capacity_shard BETWEEN 0 AND 63),
    queued_rows BIGINT NOT NULL DEFAULT 0 CHECK (queued_rows >= 0),
    queued_bytes BIGINT NOT NULL DEFAULT 0 CHECK (queued_bytes >= 0),
    -- What the publisher held when publish_xact, the last transaction that
    -- enqueued for it here, began to do so.
    earlier_rows BIGINT NOT NULL DEFAULT 0 CHECK (earlier_rows >= 0),
    earlier_bytes BIGINT NOT NULL DEFAULT 0 CHECK (earlier_bytes >= 0),
    publish_xact XID8 NOT NULL DEFAULT pg_catalog.pg_current_xact_id(),
    PRIMARY KEY (publisher, capacity_shard)
);

ALTER TABLE pubsub_event_outbox ADD COLUMN publisher TEXT;
COMMENT ON COLUMN pubsub_event_outbox.publisher IS
    'whose share of the outbox the row uses; set by the enqueue capability';

-- Private: whose share a delivery uses. PEP and the PubSub service have
-- separate shares: others can publish into an open node, and that must not
-- stop the PEP nodes of the node's creator.
CREATE FUNCTION northstar_pubsub_outbox_publisher(
    requested_source_kind TEXT,
    requested_source_node TEXT,
    requested_pep_sender_account_id UUID
) RETURNS TEXT
LANGUAGE plpgsql STABLE
AS $northstar_pubsub_outbox_publisher$
DECLARE
    creator TEXT;
BEGIN
    IF requested_source_kind = 'pep' THEN
        RETURN 'pep:' || COALESCE(requested_pep_sender_account_id::TEXT, 'unknown');
    END IF;
    SELECT node.creator_jid INTO creator
      FROM pubsub_nodes node WHERE node.node = requested_source_node;
    IF NOT FOUND THEN
        RETURN 'pubsub-unknown';
    END IF;
    IF northstar_jid_is_hosted(creator) THEN
        RETURN 'pubsub:' || creator;
    END IF;
    RETURN 'pubsub-domain:' || CASE WHEN pg_catalog.strpos(creator, '@') > 0
        THEN pg_catalog.split_part(creator, '@', 2) ELSE creator END;
END;
$northstar_pubsub_outbox_publisher$;

UPDATE pubsub_event_outbox
   SET publisher = northstar_pubsub_outbox_publisher(
           source_kind, source_node, pep_sender_account_id);
ALTER TABLE pubsub_event_outbox ALTER COLUMN publisher SET NOT NULL;

UPDATE pubsub_event_outbox_capacity capacity
   SET generic_rows = queued.held_rows, generic_bytes = queued.held_bytes
  FROM (SELECT capacity_shard,
               pg_catalog.count(*) AS held_rows,
               pg_catalog.sum(pg_catalog.octet_length(payload_xml)) AS held_bytes
          FROM pubsub_event_outbox
         WHERE source_kind = 'pubsub'
         GROUP BY capacity_shard) queued
 WHERE capacity.shard = queued.capacity_shard;
UPDATE pubsub_event_outbox_domain_capacity capacity
   SET generic_rows = queued.held_rows
  FROM (SELECT target_domain, capacity_shard, pg_catalog.count(*) AS held_rows
          FROM pubsub_event_outbox
         WHERE source_kind = 'pubsub'
         GROUP BY target_domain, capacity_shard) queued
 WHERE capacity.target_domain = queued.target_domain
   AND capacity.capacity_shard = queued.capacity_shard;
INSERT INTO pubsub_event_outbox_publisher_capacity
       (publisher, capacity_shard, queued_rows, queued_bytes)
SELECT publisher, capacity_shard, pg_catalog.count(*),
       pg_catalog.sum(pg_catalog.octet_length(payload_xml))
  FROM pubsub_event_outbox
 GROUP BY publisher, capacity_shard;

-- 0085 trigger, now only for an inserted row, with the PubSub service's part
-- and the publisher's share. The enqueue capability holds the shard row.
CREATE OR REPLACE FUNCTION account_pubsub_event_outbox_capacity()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $account_pubsub_event_outbox_capacity$
DECLARE
    payload_bytes BIGINT := pg_catalog.octet_length(NEW.payload_xml);
    generic BIGINT := CASE WHEN NEW.source_kind = 'pubsub' THEN 1 ELSE 0 END;
BEGIN
    UPDATE pubsub_event_outbox_capacity
       SET queued_rows = queued_rows + 1,
           queued_bytes = queued_bytes + payload_bytes,
           generic_rows = generic_rows + generic,
           generic_bytes = generic_bytes + generic * payload_bytes
     WHERE shard = NEW.capacity_shard;
    INSERT INTO pubsub_event_outbox_domain_capacity AS held
           (target_domain, capacity_shard, queued_rows, generic_rows)
    VALUES (NEW.target_domain, NEW.capacity_shard, 1, generic)
    ON CONFLICT (target_domain, capacity_shard) DO UPDATE
       SET queued_rows = held.queued_rows + 1,
           generic_rows = held.generic_rows + generic;
    INSERT INTO pubsub_event_outbox_publisher_capacity AS held
           (publisher, capacity_shard, queued_rows, queued_bytes)
    VALUES (NEW.publisher, NEW.capacity_shard, 1, payload_bytes)
    ON CONFLICT (publisher, capacity_shard) DO UPDATE
       SET queued_rows = held.queued_rows + 1,
           queued_bytes = held.queued_bytes + payload_bytes;
    RETURN NEW;
END;
$account_pubsub_event_outbox_capacity$;

-- Gives back what a statement deleted: a delivery, a batch of expired rows, or
-- the rows of a deleted account.
CREATE FUNCTION account_pubsub_event_outbox_deletions()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $account_pubsub_event_outbox_deletions$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM deleted_rows) THEN
        RETURN NULL;
    END IF;
    -- Deleting an account runs one cascade for the sender and one for the
    -- recipient; the first locks every shard, so the second cannot go back to
    -- a lower one.
    PERFORM 1 FROM pubsub_event_outbox_capacity capacity
      WHERE pg_catalog.pg_trigger_depth() > 1
         OR capacity.shard IN (SELECT gone.capacity_shard FROM deleted_rows gone)
      ORDER BY capacity.shard
      FOR UPDATE OF capacity;
    UPDATE pubsub_event_outbox_capacity capacity
       SET queued_rows = capacity.queued_rows - freed.freed_rows,
           queued_bytes = capacity.queued_bytes - freed.freed_bytes,
           generic_rows = capacity.generic_rows - freed.generic_rows,
           generic_bytes = capacity.generic_bytes - freed.generic_bytes
      FROM (SELECT gone.capacity_shard,
                   pg_catalog.count(*) AS freed_rows,
                   pg_catalog.sum(pg_catalog.octet_length(gone.payload_xml)) AS freed_bytes,
                   pg_catalog.count(*) FILTER (WHERE gone.source_kind = 'pubsub')
                       AS generic_rows,
                   COALESCE(pg_catalog.sum(pg_catalog.octet_length(gone.payload_xml))
                       FILTER (WHERE gone.source_kind = 'pubsub'), 0) AS generic_bytes
              FROM deleted_rows gone
             GROUP BY gone.capacity_shard) freed
     WHERE capacity.shard = freed.capacity_shard;
    UPDATE pubsub_event_outbox_domain_capacity capacity
       SET queued_rows = capacity.queued_rows - freed.freed_rows,
           generic_rows = capacity.generic_rows - freed.generic_rows
      FROM (SELECT gone.target_domain, gone.capacity_shard,
                   pg_catalog.count(*) AS freed_rows,
                   pg_catalog.count(*) FILTER (WHERE gone.source_kind = 'pubsub')
                       AS generic_rows
              FROM deleted_rows gone
             GROUP BY gone.target_domain, gone.capacity_shard) freed
     WHERE capacity.target_domain = freed.target_domain
       AND capacity.capacity_shard = freed.capacity_shard;
    DELETE FROM pubsub_event_outbox_domain_capacity capacity
     USING deleted_rows gone
     WHERE capacity.target_domain = gone.target_domain
       AND capacity.capacity_shard = gone.capacity_shard
       AND capacity.queued_rows = 0;
    UPDATE pubsub_event_outbox_publisher_capacity capacity
       SET queued_rows = capacity.queued_rows - freed.freed_rows,
           queued_bytes = capacity.queued_bytes - freed.freed_bytes
      FROM (SELECT gone.publisher, gone.capacity_shard,
                   pg_catalog.count(*) AS freed_rows,
                   pg_catalog.sum(pg_catalog.octet_length(gone.payload_xml)) AS freed_bytes
              FROM deleted_rows gone
             GROUP BY gone.publisher, gone.capacity_shard) freed
     WHERE capacity.publisher = freed.publisher
       AND capacity.capacity_shard = freed.capacity_shard;
    DELETE FROM pubsub_event_outbox_publisher_capacity capacity
     USING deleted_rows gone
     WHERE capacity.publisher = gone.publisher
       AND capacity.capacity_shard = gone.capacity_shard
       AND capacity.queued_rows = 0;
    RETURN NULL;
END;
$account_pubsub_event_outbox_deletions$;

DROP TRIGGER trg_pubsub_event_outbox_capacity_delete ON pubsub_event_outbox;
CREATE TRIGGER trg_pubsub_event_outbox_capacity_delete
AFTER DELETE ON pubsub_event_outbox
REFERENCING OLD TABLE AS deleted_rows
FOR EACH STATEMENT EXECUTE FUNCTION account_pubsub_event_outbox_deletions();

-- 0116 body; the publisher is part of the snapshot.
CREATE OR REPLACE FUNCTION reject_pubsub_event_outbox_identity_update()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.delivery_id IS DISTINCT FROM OLD.delivery_id
       OR NEW.event_id IS DISTINCT FROM OLD.event_id
       OR NEW.ordering_key IS DISTINCT FROM OLD.ordering_key
       OR NEW.event_sequence IS DISTINCT FROM OLD.event_sequence
       OR NEW.source_kind IS DISTINCT FROM OLD.source_kind
       OR NEW.source_node IS DISTINCT FROM OLD.source_node
       OR NEW.delivery_kind IS DISTINCT FROM OLD.delivery_kind
       OR NEW.recipient_jid IS DISTINCT FROM OLD.recipient_jid
       OR NEW.target_domain IS DISTINCT FROM OLD.target_domain
       OR NEW.payload_xml IS DISTINCT FROM OLD.payload_xml
       OR NEW.payload_digest IS DISTINCT FROM OLD.payload_digest
       OR NEW.show_values IS DISTINCT FROM OLD.show_values
       OR NEW.subscription_node_id IS DISTINCT FROM OLD.subscription_node_id
       OR NEW.digest_frequency_ms IS DISTINCT FROM OLD.digest_frequency_ms
       OR NEW.security_sensitive IS DISTINCT FROM OLD.security_sensitive
       OR NEW.coalesce_key IS DISTINCT FROM OLD.coalesce_key
       OR NEW.capacity_shard IS DISTINCT FROM OLD.capacity_shard
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
       OR NEW.pep_sender_account_id IS DISTINCT FROM OLD.pep_sender_account_id
       OR NEW.pep_sender_bare_jid IS DISTINCT FROM OLD.pep_sender_bare_jid
       OR NEW.pep_sender_connection_id IS DISTINCT FROM OLD.pep_sender_connection_id
       OR NEW.pep_recipient_account_id IS DISTINCT FROM OLD.pep_recipient_account_id
       OR NEW.pep_recipient_is_local IS DISTINCT FROM OLD.pep_recipient_is_local
       OR NEW.pep_event_kind IS DISTINCT FROM OLD.pep_event_kind
       OR NEW.pep_authorization_mode IS DISTINCT FROM OLD.pep_authorization_mode
       OR NEW.pep_legacy_unverifiable IS DISTINCT FROM OLD.pep_legacy_unverifiable
       OR NEW.publisher IS DISTINCT FROM OLD.publisher THEN
        RAISE EXCEPTION 'pubsub event outbox delivery snapshot is immutable';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp;

-- Lock the capacity rows of several deliveries in ascending shard order. A
-- transaction that enqueues more than one delivery calls this first: their
-- shards are random, so two transactions that locked them one delivery at a
-- time could wait for each other.
CREATE FUNCTION northstar_pubsub_outbox_shards_lock(
    requested_delivery_ids UUID[]
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE
AS $northstar_pubsub_outbox_shards_lock$
BEGIN
    -- The 64 shards hold at most 640,000 rows.
    IF requested_delivery_ids IS NULL
       OR pg_catalog.array_ndims(requested_delivery_ids) IS DISTINCT FROM 1
       OR pg_catalog.cardinality(requested_delivery_ids) NOT BETWEEN 1 AND 640000
       OR pg_catalog.array_position(requested_delivery_ids, NULL) IS NOT NULL THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM pubsub_event_outbox_capacity capacity
      WHERE capacity.shard IN (
            SELECT pg_catalog.get_byte(pg_catalog.uuid_send(delivery.id), 0) & 63
              FROM pg_catalog.unnest(requested_delivery_ids) AS delivery(id))
      ORDER BY capacity.shard
      FOR UPDATE OF capacity;
    RETURN TRUE;
END;
$northstar_pubsub_outbox_shards_lock$;

-- 0225 body; the publisher's share and the PubSub service's half are checked
-- under the shard row, which is now locked before the stream row.
CREATE OR REPLACE FUNCTION northstar_pubsub_outbox_enqueue(
    requested_delivery_id UUID,
    requested_event_id UUID,
    requested_ordering_key TEXT,
    requested_event_sequence BIGINT,
    requested_source_kind TEXT,
    requested_source_node TEXT,
    requested_delivery_kind TEXT,
    requested_recipient_jid TEXT,
    requested_target_domain TEXT,
    requested_payload_xml TEXT,
    requested_payload_digest BYTEA,
    requested_show_values TEXT[],
    requested_subscription_node_id UUID,
    requested_digest_frequency_ms INTEGER,
    requested_security_sensitive BOOLEAN,
    requested_coalesce_key TEXT,
    requested_created_at TIMESTAMPTZ,
    requested_expires_at TIMESTAMPTZ,
    requested_pep_sender_account_id UUID,
    requested_pep_sender_bare_jid TEXT,
    requested_pep_sender_connection_id UUID,
    requested_pep_recipient_account_id UUID,
    requested_pep_recipient_is_local BOOLEAN,
    requested_pep_event_kind TEXT,
    requested_pep_authorization_mode TEXT
) RETURNS TABLE (stored BOOLEAN, event_sequence BIGINT)
LANGUAGE plpgsql
VOLATILE
AS $function$
DECLARE
    checked_at TIMESTAMPTZ := pg_catalog.clock_timestamp();
    delivery_created_at TIMESTAMPTZ;
    delivery_sequence BIGINT;
    delivery_shard SMALLINT;
    payload_bytes BIGINT;
    -- 1 for a node of the PubSub service, 0 for PEP.
    generic BIGINT := CASE WHEN requested_source_kind = 'pubsub' THEN 1 ELSE 0 END;
    shard_row pubsub_event_outbox_capacity%ROWTYPE;
    domain_row pubsub_event_outbox_domain_capacity%ROWTYPE;
    delivery_publisher TEXT;
    publisher_row pubsub_event_outbox_publisher_capacity%ROWTYPE;
    lowered_node TEXT;
BEGIN
    IF requested_delivery_id IS NULL
       OR requested_event_id IS NULL
       OR requested_ordering_key IS NULL
       OR requested_source_kind IS NULL
       OR requested_source_node IS NULL
       OR requested_delivery_kind IS NULL
       OR requested_recipient_jid IS NULL
       OR requested_target_domain IS NULL
       OR requested_payload_xml IS NULL
       OR requested_payload_digest IS NULL
       OR requested_security_sensitive IS NULL
       OR requested_expires_at IS NULL
       OR (requested_event_sequence IS NOT NULL AND requested_event_sequence < 1)
       OR requested_source_kind NOT IN ('pubsub', 'pep')
       OR requested_delivery_kind NOT IN (
            'pubsub-children', 'pubsub-digest', 'pubsub-direct', 'pep-stanza'
          )
       OR (requested_delivery_kind = 'pep-stanza') <> (requested_source_kind = 'pep')
       OR pg_catalog.octet_length(requested_ordering_key) NOT BETWEEN 1 AND 2048
       OR pg_catalog.octet_length(requested_source_node) NOT BETWEEN 1 AND 1024
       OR pg_catalog.octet_length(requested_recipient_jid) NOT BETWEEN 1 AND 3071
       OR pg_catalog.octet_length(requested_target_domain) NOT BETWEEN 1 AND 255
       OR pg_catalog.octet_length(requested_payload_xml) NOT BETWEEN 1 AND 4194304
       OR pg_catalog.octet_length(requested_payload_digest) <> 32
       OR (requested_show_values IS NOT NULL
           AND pg_catalog.cardinality(requested_show_values) NOT BETWEEN 1 AND 8)
       OR (requested_delivery_kind = 'pubsub-digest')
          <> (requested_subscription_node_id IS NOT NULL
              AND requested_digest_frequency_ms IS NOT NULL)
       OR (requested_digest_frequency_ms IS NOT NULL
           AND requested_digest_frequency_ms NOT BETWEEN 1000 AND 86400000)
       OR (requested_created_at IS NOT NULL AND requested_created_at > checked_at)
    THEN
        RETURN QUERY SELECT NULL::BOOLEAN, NULL::BIGINT;
        RETURN;
    END IF;

    delivery_created_at := COALESCE(requested_created_at, checked_at);
    IF requested_expires_at <= delivery_created_at THEN
        RETURN QUERY SELECT NULL::BOOLEAN, NULL::BIGINT;
        RETURN;
    END IF;

    lowered_node := pg_catalog.lower(requested_source_node);
    IF requested_coalesce_key IS NOT NULL AND (
        requested_security_sensitive
        OR lowered_node LIKE '%omemo%'
        OR lowered_node LIKE '%axolotl%'
        OR lowered_node LIKE '%device-list%'
        OR lowered_node LIKE '%devices%'
        OR lowered_node LIKE '%bundle%'
        OR lowered_node LIKE '%prekeys%'
        OR lowered_node LIKE '%signed-pre-key%'
        OR pg_catalog.octet_length(requested_coalesce_key) NOT BETWEEN 1 AND 2048
    ) THEN
        RETURN QUERY SELECT NULL::BOOLEAN, NULL::BIGINT;
        RETURN;
    END IF;

    IF requested_delivery_kind = 'pep-stanza' THEN
        IF requested_pep_sender_account_id IS NULL
           OR requested_pep_sender_bare_jid IS NULL
           OR requested_pep_recipient_is_local IS NULL
           OR requested_pep_event_kind IS NULL
           OR requested_pep_authorization_mode IS NULL
           OR requested_pep_recipient_is_local <> (requested_pep_recipient_account_id IS NOT NULL)
           OR requested_pep_event_kind NOT IN (
                'publish', 'last-item', 'retract', 'purge', 'delete', 'configuration',
                'subscription-state', 'affiliation-state'
              )
           OR requested_pep_authorization_mode NOT IN ('causal-audience', 'live-node-access')
           OR pg_catalog.octet_length(requested_pep_sender_bare_jid) NOT BETWEEN 3 AND 3071
           OR (requested_pep_event_kind IN (
                   'retract', 'purge', 'delete', 'configuration',
                   'subscription-state', 'affiliation-state'
               )
               AND requested_pep_authorization_mode <> 'causal-audience')
           OR (requested_security_sensitive
               AND requested_pep_event_kind IN ('publish', 'last-item')
               AND requested_pep_authorization_mode <> 'live-node-access')
        THEN
            RETURN QUERY SELECT NULL::BOOLEAN, NULL::BIGINT;
            RETURN;
        END IF;
    ELSIF requested_pep_sender_account_id IS NOT NULL
       OR requested_pep_sender_bare_jid IS NOT NULL
       OR requested_pep_sender_connection_id IS NOT NULL
       OR requested_pep_recipient_account_id IS NOT NULL
       OR requested_pep_recipient_is_local IS NOT NULL
       OR requested_pep_event_kind IS NOT NULL
       OR requested_pep_authorization_mode IS NOT NULL
    THEN
        RETURN QUERY SELECT NULL::BOOLEAN, NULL::BIGINT;
        RETURN;
    END IF;

    IF EXISTS (
        SELECT 1 FROM pubsub_event_outbox queued
         WHERE queued.delivery_id = requested_delivery_id
    ) THEN
        RETURN QUERY SELECT FALSE, NULL::BIGINT;
        RETURN;
    END IF;
    IF requested_pep_sender_account_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM users sender WHERE sender.id = requested_pep_sender_account_id
    ) OR requested_pep_recipient_account_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM users recipient WHERE recipient.id = requested_pep_recipient_account_id
    ) THEN
        RETURN QUERY SELECT FALSE, NULL::BIGINT;
        RETURN;
    END IF;

    IF requested_event_sequence IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM pubsub_event_outbox earlier
         WHERE earlier.event_id = requested_event_id
           AND earlier.ordering_key = requested_ordering_key
           AND earlier.event_sequence = requested_event_sequence
    ) THEN
        RETURN QUERY SELECT FALSE, NULL::BIGINT;
        RETURN;
    END IF;

    delivery_shard := (
        pg_catalog.get_byte(pg_catalog.uuid_send(requested_delivery_id), 0) & 63
    )::SMALLINT;
    payload_bytes := pg_catalog.octet_length(requested_payload_xml);

    SELECT * INTO shard_row
      FROM pubsub_event_outbox_capacity capacity
     WHERE capacity.shard = delivery_shard
       FOR UPDATE OF capacity;
    IF NOT FOUND
       OR shard_row.queued_rows + 1 > 10000
       OR shard_row.queued_bytes + payload_bytes > 67108864
       OR generic * (shard_row.generic_rows + 1) > 5000
       OR generic * (shard_row.generic_bytes + payload_bytes) > 33554432 THEN
        RETURN QUERY SELECT FALSE, NULL::BIGINT;
        RETURN;
    END IF;

    INSERT INTO pubsub_event_outbox_domain_capacity(target_domain, capacity_shard, queued_rows)
    VALUES (requested_target_domain, delivery_shard, 0)
    ON CONFLICT ON CONSTRAINT pubsub_event_outbox_domain_capacity_pkey DO NOTHING;
    SELECT * INTO domain_row
      FROM pubsub_event_outbox_domain_capacity domain_capacity
     WHERE domain_capacity.target_domain = requested_target_domain
       AND domain_capacity.capacity_shard = delivery_shard
       FOR UPDATE OF domain_capacity;
    IF NOT FOUND
       OR domain_row.queued_rows + 1 > 781
       OR generic * (domain_row.generic_rows + 1) > 390 THEN
        RETURN QUERY SELECT FALSE, NULL::BIGINT;
        RETURN;
    END IF;

    -- The first delivery of a transaction notes what earlier publishes of
    -- this publisher hold; the share is measured by that, so a publish is not
    -- refused because of its own size.
    delivery_publisher := northstar_pubsub_outbox_publisher(
        requested_source_kind, requested_source_node, requested_pep_sender_account_id);
    INSERT INTO pubsub_event_outbox_publisher_capacity AS held(publisher, capacity_shard)
    VALUES (delivery_publisher, delivery_shard)
    ON CONFLICT ON CONSTRAINT pubsub_event_outbox_publisher_capacity_pkey DO UPDATE
       SET earlier_rows = CASE WHEN held.publish_xact = EXCLUDED.publish_xact
                               THEN held.earlier_rows ELSE held.queued_rows END,
           earlier_bytes = CASE WHEN held.publish_xact = EXCLUDED.publish_xact
                                THEN held.earlier_bytes ELSE held.queued_bytes END,
           publish_xact = EXCLUDED.publish_xact
    RETURNING * INTO publisher_row;
    IF publisher_row.earlier_rows >= 97
       OR publisher_row.earlier_bytes >= 8388608
       OR publisher_row.queued_rows + 1 > 390
       OR publisher_row.queued_bytes + payload_bytes > 33554432 THEN
        RETURN QUERY SELECT FALSE, NULL::BIGINT;
        RETURN;
    END IF;

    IF requested_event_sequence IS NULL THEN
        INSERT INTO pubsub_event_streams AS stream(ordering_key, next_sequence)
        VALUES (requested_ordering_key, 2)
        ON CONFLICT ON CONSTRAINT pubsub_event_streams_pkey DO UPDATE
           SET next_sequence = stream.next_sequence + 1,
               updated_at = pg_catalog.clock_timestamp()
        RETURNING stream.next_sequence - 1 INTO delivery_sequence;
    ELSE
        delivery_sequence := requested_event_sequence;
    END IF;

    INSERT INTO pubsub_event_outbox(
        delivery_id, event_id, ordering_key, event_sequence, source_kind, source_node,
        delivery_kind, recipient_jid, target_domain, payload_xml, payload_digest, show_values,
        subscription_node_id, digest_frequency_ms, security_sensitive, coalesce_key,
        capacity_shard, publisher, created_at, expires_at,
        pep_sender_account_id, pep_sender_bare_jid, pep_sender_connection_id,
        pep_recipient_account_id, pep_recipient_is_local, pep_event_kind,
        pep_authorization_mode, pep_legacy_unverifiable
    ) VALUES (
        requested_delivery_id, requested_event_id, requested_ordering_key, delivery_sequence,
        requested_source_kind, requested_source_node, requested_delivery_kind,
        requested_recipient_jid, requested_target_domain, requested_payload_xml,
        requested_payload_digest, requested_show_values, requested_subscription_node_id,
        requested_digest_frequency_ms, requested_security_sensitive, requested_coalesce_key,
        delivery_shard, delivery_publisher, delivery_created_at, requested_expires_at,
        requested_pep_sender_account_id, requested_pep_sender_bare_jid,
        requested_pep_sender_connection_id, requested_pep_recipient_account_id,
        requested_pep_recipient_is_local, requested_pep_event_kind,
        requested_pep_authorization_mode, FALSE
    );
    RETURN QUERY SELECT TRUE, delivery_sequence;
END;
$function$;

-- 0244 body; a node has at most 10,000 affiliations.
CREATE OR REPLACE FUNCTION northstar_pubsub_affiliations_apply(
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
    affiliation_growth BIGINT;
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
    -- At most 10,000 affiliations per node. The node row is locked, so the
    -- count cannot change; a node above the limit can still shrink.
    SELECT pg_catalog.count(*) FILTER (
               WHERE change.affiliation <> 'none' AND existing.jid IS NULL)
         - pg_catalog.count(*) FILTER (
               WHERE change.affiliation = 'none' AND existing.jid IS NOT NULL)
      INTO affiliation_growth
      FROM unnest(requested_jids, requested_affiliations) AS change(jid, affiliation)
      LEFT JOIN pubsub_affiliations existing
        ON existing.node_id = requested_node AND existing.jid = change.jid;
    IF affiliation_growth > 0
       AND (SELECT pg_catalog.count(*) FROM pubsub_affiliations affiliation
             WHERE affiliation.node_id = requested_node) + affiliation_growth > 10000 THEN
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

-- 0244 body; an owner adds only the owner's own JIDs.
CREATE OR REPLACE FUNCTION northstar_pubsub_subscriptions_owner_set(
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
    requester_domain TEXT;
    domain_count BIGINT;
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
    -- An owner decides about the subscriptions that exist and adds only the
    -- owner's own JIDs: an entity that did not subscribe gets no messages.
    IF EXISTS (
        SELECT 1
          FROM unnest(requested_jids, requested_states) AS change(jid, state)
         WHERE change.state <> 'none'
           AND pg_catalog.split_part(change.jid, '/', 1) <> requested_requester
           AND NOT EXISTS (
               SELECT 1 FROM pubsub_subscriptions subscription
                WHERE subscription.node_id = requested_node
                  AND subscription.jid = change.jid
                  AND (subscription.expire IS NULL
                       OR subscription.expire > requested_event_time))) THEN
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
    -- The new rows are the requester's; they count for the requester's
    -- domain as a subscribe request does.
    SELECT pg_catalog.count(*) INTO additions
      FROM unnest(requested_jids, requested_states) AS change(jid, state)
     WHERE change.state <> 'none'
       AND NOT EXISTS (
           SELECT 1 FROM pubsub_subscriptions subscription
            WHERE subscription.node_id = requested_node
              AND subscription.jid = change.jid
              AND (subscription.expire IS NULL
                   OR subscription.expire > requested_event_time));
    IF additions > 0 AND northstar_jid_is_hosted(requested_requester) IS NOT TRUE THEN
        requester_domain := CASE WHEN pg_catalog.strpos(requested_requester, '@') > 0
            THEN pg_catalog.split_part(requested_requester, '@', 2)
            ELSE requested_requester END;
        SELECT pg_catalog.count(*) INTO domain_count
          FROM pubsub_subscriptions subscription
         WHERE subscription.node_id = requested_node
           AND (subscription.expire IS NULL OR subscription.expire > requested_event_time)
           AND NOT EXISTS (
               SELECT 1 FROM unnest(requested_jids, requested_states) AS change(jid, state)
                WHERE change.jid = subscription.jid AND change.state = 'none')
           AND (pg_catalog.split_part(subscription.jid, '/', 1) = requester_domain
                OR pg_catalog.right(pg_catalog.split_part(subscription.jid, '/', 1),
                                    pg_catalog.length(requester_domain) + 1)
                   = '@' || requester_domain);
        IF domain_count + additions > 2500 THEN
            RETURN FALSE;
        END IF;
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

-- 0244 body; one remote domain holds at most a quarter of a node's places.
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
    requester_domain TEXT;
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
        -- One domain that this server does not host takes at most a quarter of
        -- the places, so that it cannot keep everybody else out.
        IF northstar_jid_is_hosted(requested_requester) IS NOT TRUE THEN
            requester_domain := CASE WHEN pg_catalog.strpos(requested_requester, '@') > 0
                THEN pg_catalog.split_part(requested_requester, '@', 2)
                ELSE requested_requester END;
            SELECT pg_catalog.count(*) INTO live_count
              FROM pubsub_subscriptions subscription
             WHERE subscription.node_id = requested_node
               AND (subscription.expire IS NULL OR subscription.expire > requested_event_time)
               AND (pg_catalog.split_part(subscription.jid, '/', 1) = requester_domain
                    OR pg_catalog.right(pg_catalog.split_part(subscription.jid, '/', 1),
                                        pg_catalog.length(requester_domain) + 1)
                       = '@' || requester_domain);
            IF live_count >= 2500 THEN
                RETURN FALSE;
            END IF;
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

-- 0244 body; one remote domain holds at most a quarter of a node's places.
CREATE OR REPLACE FUNCTION northstar_pep_subscription_insert(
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
    subscriber_bare TEXT := pg_catalog.split_part(requested_subscriber_jid, '/', 1);
    subscriber_domain TEXT;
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
    -- One domain that this server does not host takes at most a quarter.
    IF northstar_jid_is_hosted(subscriber_bare) IS NOT TRUE THEN
        subscriber_domain := CASE WHEN pg_catalog.strpos(subscriber_bare, '@') > 0
            THEN pg_catalog.split_part(subscriber_bare, '@', 2)
            ELSE subscriber_bare END;
        SELECT pg_catalog.count(*) INTO node_subscriptions
          FROM pep_subscriptions sub
         WHERE sub.owner_id = requested_owner AND sub.node = requested_node
           AND (pg_catalog.split_part(sub.subscriber_jid, '/', 1) = subscriber_domain
                OR pg_catalog.right(pg_catalog.split_part(sub.subscriber_jid, '/', 1),
                                    pg_catalog.length(subscriber_domain) + 1)
                   = '@' || subscriber_domain);
        IF node_subscriptions >= 2500 THEN
            RETURN FALSE;
        END IF;
    END IF;
    INSERT INTO pep_subscriptions(owner_id, node, subscriber_jid, subid, subscriber_user_id)
    VALUES (requested_owner, requested_node, requested_subscriber_jid,
            requested_subid, requested_subscriber_user);
    RETURN TRUE;
END;
$northstar_pep_subscription_insert$;

DO $pin_pubsub_publisher_shares$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'PubSub publisher shares require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'account_pubsub_event_outbox_capacity()',
        'account_pubsub_event_outbox_deletions()',
        'reject_pubsub_event_outbox_identity_update()',
        'northstar_pubsub_outbox_publisher(text,text,uuid)',
        'northstar_pubsub_outbox_shards_lock(uuid[])',
        'northstar_pubsub_outbox_enqueue(uuid,uuid,text,int8,text,text,text,text,text,text,bytea,text[],uuid,int4,bool,text,timestamptz,timestamptz,uuid,text,uuid,uuid,bool,text,text)',
        'northstar_pubsub_affiliations_apply(uuid,text,text[],text[],timestamptz,text)',
        'northstar_pubsub_subscriptions_owner_set(uuid,text,text[],text[],text[],timestamptz,text)',
        'northstar_pubsub_subscribe(uuid,text,text,text,text,int8,text,bool,bool,bool,int4,timestamptz,bool,text[],text,int4,timestamptz,text)',
        'northstar_pep_subscription_insert(uuid,text,text,text,uuid,text)'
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
$pin_pubsub_publisher_shares$;
