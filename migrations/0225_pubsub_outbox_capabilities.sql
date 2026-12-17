-- Move the durable XEP-0060/XEP-0163 event outbox behind capabilities
-- (database role split, PubSub event outbox).
--
-- Runtime wrote pubsub_event_streams, pubsub_event_outbox and
-- pubsub_event_dead_letters with arbitrary SQL, row-locked the outbox and the
-- stream rows FOR UPDATE, and chose the lease token of every claim itself. A
-- caller with arbitrary runtime SQL could pick its own event sequence, place
-- a delivery in any capacity shard, rewrite the capacity counters, renew a
-- lease that had already lapsed, or move a delivery it never claimed to the
-- dead letters with any reason.
--
-- Every write and every row lock on those tables now goes through one of the
-- SECURITY DEFINER capabilities below, owned by the migration role, with
-- search_path pinned and EXECUTE granted by the capability manifest. Runtime
-- keeps SELECT on the five tables and loses INSERT, UPDATE and DELETE. The
-- capacity triggers of migration 0085 still keep the counters; they now run
-- as the capability owner.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an
-- empty set for a table result); an authority or precondition failure
-- returns FALSE (an empty set for a table result).
--
-- Invariants the capabilities add over the statements they replace:
--   * an enqueue checks the delivery's structured identity before it writes
--     anything; the database derives the capacity shard from the delivery
--     id, and a reused event sequence must name an earlier delivery of the
--     same event on the same ordering key;
--   * an enqueue takes the event stream row, then the shard's capacity row
--     FOR UPDATE, then the target domain's capacity row FOR UPDATE, which are
--     the rows and the order the 0085 capacity trigger already locks, and
--     refuses with FALSE when the shard or the domain is full instead of
--     failing the statement;
--   * a claim takes due rows FOR UPDATE SKIP LOCKED and the database draws
--     the lease token; acknowledge, renew, retry and dead-letter each match
--     that token, and renew also needs the lease and the delivery to be
--     unexpired, so a lapsed lease is never brought back;
--   * a dead letter records only one of the reasons the dispatcher uses.
--
-- Runtime still builds the audience snapshot, the payload and its digest,
-- decides the retry delay and when a delivery has used its attempts, checks
-- the payload binding before delivery, and chooses the claim, expiry and
-- cleanup batch sizes within the bounds below.

CREATE FUNCTION northstar_pubsub_outbox_enqueue(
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
    shard_rows BIGINT;
    shard_bytes BIGINT;
    domain_rows BIGINT;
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

    IF requested_event_sequence IS NULL THEN
        INSERT INTO pubsub_event_streams AS stream(ordering_key, next_sequence)
        VALUES (requested_ordering_key, 2)
        ON CONFLICT ON CONSTRAINT pubsub_event_streams_pkey DO UPDATE
           SET next_sequence = stream.next_sequence + 1,
               updated_at = pg_catalog.clock_timestamp()
        RETURNING stream.next_sequence - 1 INTO delivery_sequence;
    ELSE
        IF NOT EXISTS (
            SELECT 1 FROM pubsub_event_outbox earlier
             WHERE earlier.event_id = requested_event_id
               AND earlier.ordering_key = requested_ordering_key
               AND earlier.event_sequence = requested_event_sequence
        ) THEN
            RETURN QUERY SELECT FALSE, NULL::BIGINT;
            RETURN;
        END IF;
        delivery_sequence := requested_event_sequence;
    END IF;

    delivery_shard := (
        pg_catalog.get_byte(pg_catalog.uuid_send(requested_delivery_id), 0) & 63
    )::SMALLINT;
    payload_bytes := pg_catalog.octet_length(requested_payload_xml);

    SELECT capacity.queued_rows, capacity.queued_bytes
      INTO shard_rows, shard_bytes
      FROM pubsub_event_outbox_capacity capacity
     WHERE capacity.shard = delivery_shard
       FOR UPDATE OF capacity;
    IF NOT FOUND OR shard_rows + 1 > 10000 OR shard_bytes + payload_bytes > 67108864 THEN
        RETURN QUERY SELECT FALSE, NULL::BIGINT;
        RETURN;
    END IF;

    INSERT INTO pubsub_event_outbox_domain_capacity(target_domain, capacity_shard, queued_rows)
    VALUES (requested_target_domain, delivery_shard, 0)
    ON CONFLICT ON CONSTRAINT pubsub_event_outbox_domain_capacity_pkey DO NOTHING;
    SELECT domain_capacity.queued_rows
      INTO domain_rows
      FROM pubsub_event_outbox_domain_capacity domain_capacity
     WHERE domain_capacity.target_domain = requested_target_domain
       AND domain_capacity.capacity_shard = delivery_shard
       FOR UPDATE OF domain_capacity;
    IF NOT FOUND OR domain_rows + 1 > 781 THEN
        RETURN QUERY SELECT FALSE, NULL::BIGINT;
        RETURN;
    END IF;

    INSERT INTO pubsub_event_outbox(
        delivery_id, event_id, ordering_key, event_sequence, source_kind, source_node,
        delivery_kind, recipient_jid, target_domain, payload_xml, payload_digest, show_values,
        subscription_node_id, digest_frequency_ms, security_sensitive, coalesce_key,
        capacity_shard, created_at, expires_at,
        pep_sender_account_id, pep_sender_bare_jid, pep_sender_connection_id,
        pep_recipient_account_id, pep_recipient_is_local, pep_event_kind,
        pep_authorization_mode, pep_legacy_unverifiable
    ) VALUES (
        requested_delivery_id, requested_event_id, requested_ordering_key, delivery_sequence,
        requested_source_kind, requested_source_node, requested_delivery_kind,
        requested_recipient_jid, requested_target_domain, requested_payload_xml,
        requested_payload_digest, requested_show_values, requested_subscription_node_id,
        requested_digest_frequency_ms, requested_security_sensitive, requested_coalesce_key,
        delivery_shard, delivery_created_at, requested_expires_at,
        requested_pep_sender_account_id, requested_pep_sender_bare_jid,
        requested_pep_sender_connection_id, requested_pep_recipient_account_id,
        requested_pep_recipient_is_local, requested_pep_event_kind,
        requested_pep_authorization_mode, FALSE
    );
    RETURN QUERY SELECT TRUE, delivery_sequence;
END;
$function$;

CREATE FUNCTION northstar_pubsub_outbox_claim(
    requested_limit INTEGER,
    requested_lease_seconds INTEGER
) RETURNS TABLE (
    delivery_id UUID,
    event_id UUID,
    ordering_key TEXT,
    event_sequence BIGINT,
    source_kind TEXT,
    source_node TEXT,
    delivery_kind TEXT,
    recipient_jid TEXT,
    target_domain TEXT,
    payload_xml TEXT,
    payload_digest BYTEA,
    show_values TEXT[],
    subscription_node_id UUID,
    digest_frequency_ms INTEGER,
    attempt_count INTEGER,
    lease_token UUID,
    expires_at TIMESTAMPTZ,
    security_sensitive BOOLEAN,
    pep_sender_account_id UUID,
    pep_sender_bare_jid TEXT,
    pep_sender_connection_id UUID,
    pep_recipient_account_id UUID,
    pep_recipient_is_local BOOLEAN,
    pep_event_kind TEXT,
    pep_authorization_mode TEXT,
    pep_legacy_unverifiable BOOLEAN
)
LANGUAGE sql
VOLATILE
AS $function$
    WITH token AS MATERIALIZED (
        SELECT pg_catalog.gen_random_uuid() AS value
         WHERE requested_limit BETWEEN 1 AND 1000
           AND requested_lease_seconds BETWEEN 1 AND 300
    ), eligible AS (
        SELECT current.delivery_id,
               pg_catalog.row_number() OVER (
                   PARTITION BY current.target_domain
                   ORDER BY current.next_attempt_at, current.created_at, current.delivery_id
               ) AS domain_rank
          FROM pubsub_event_outbox current
         WHERE EXISTS (SELECT 1 FROM token)
           AND current.expires_at > pg_catalog.clock_timestamp()
           AND current.next_attempt_at <= pg_catalog.clock_timestamp()
           AND (current.lease_until IS NULL OR current.lease_until <= pg_catalog.clock_timestamp())
           AND NOT EXISTS (
               SELECT 1 FROM pubsub_event_outbox earlier
                WHERE earlier.ordering_key = current.ordering_key
                  AND earlier.event_sequence < current.event_sequence
           )
    ), candidates AS (
        SELECT current.delivery_id
          FROM pubsub_event_outbox current
          JOIN eligible ON eligible.delivery_id = current.delivery_id
         ORDER BY eligible.domain_rank, current.next_attempt_at, current.created_at,
                  current.delivery_id
           FOR UPDATE OF current SKIP LOCKED
         LIMIT requested_limit
    ), claimed AS (
        UPDATE pubsub_event_outbox current
           SET lease_token = token.value,
               lease_until = pg_catalog.clock_timestamp()
                   + requested_lease_seconds * INTERVAL '1 second',
               attempt_count = current.attempt_count + 1
          FROM candidates, token
         WHERE current.delivery_id = candidates.delivery_id
     RETURNING current.*
    )
    SELECT claimed.delivery_id, claimed.event_id, claimed.ordering_key, claimed.event_sequence,
           claimed.source_kind, claimed.source_node, claimed.delivery_kind,
           claimed.recipient_jid, claimed.target_domain, claimed.payload_xml,
           claimed.payload_digest, claimed.show_values, claimed.subscription_node_id,
           claimed.digest_frequency_ms, claimed.attempt_count, claimed.lease_token,
           claimed.expires_at, claimed.security_sensitive, claimed.pep_sender_account_id,
           claimed.pep_sender_bare_jid, claimed.pep_sender_connection_id,
           claimed.pep_recipient_account_id, claimed.pep_recipient_is_local,
           claimed.pep_event_kind, claimed.pep_authorization_mode,
           claimed.pep_legacy_unverifiable
      FROM claimed
     ORDER BY claimed.event_sequence, claimed.delivery_id
$function$;

CREATE FUNCTION northstar_pubsub_outbox_acknowledge(
    requested_delivery_id UUID,
    requested_lease_token UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql
VOLATILE
AS $function$
BEGIN
    IF requested_delivery_id IS NULL OR requested_lease_token IS NULL THEN
        RETURN NULL;
    END IF;
    DELETE FROM pubsub_event_outbox queued
     WHERE queued.delivery_id = requested_delivery_id
       AND queued.lease_token = requested_lease_token;
    RETURN FOUND;
END;
$function$;

CREATE FUNCTION northstar_pubsub_outbox_renew(
    requested_delivery_id UUID,
    requested_lease_token UUID,
    requested_lease_seconds INTEGER
) RETURNS BOOLEAN
LANGUAGE plpgsql
VOLATILE
AS $function$
BEGIN
    IF requested_delivery_id IS NULL
       OR requested_lease_token IS NULL
       OR requested_lease_seconds IS NULL
       OR requested_lease_seconds NOT BETWEEN 1 AND 300 THEN
        RETURN NULL;
    END IF;
    UPDATE pubsub_event_outbox queued
       SET lease_until = pg_catalog.clock_timestamp()
           + requested_lease_seconds * INTERVAL '1 second'
     WHERE queued.delivery_id = requested_delivery_id
       AND queued.lease_token = requested_lease_token
       AND queued.lease_until > pg_catalog.clock_timestamp()
       AND queued.expires_at > pg_catalog.clock_timestamp();
    RETURN FOUND;
END;
$function$;

CREATE FUNCTION northstar_pubsub_outbox_retry(
    requested_delivery_id UUID,
    requested_lease_token UUID,
    requested_delay_seconds INTEGER,
    requested_error TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql
VOLATILE
AS $function$
BEGIN
    IF requested_delivery_id IS NULL
       OR requested_lease_token IS NULL
       OR requested_delay_seconds IS NULL
       OR requested_error IS NULL
       OR requested_delay_seconds NOT BETWEEN 1 AND 300 THEN
        RETURN NULL;
    END IF;
    UPDATE pubsub_event_outbox queued
       SET lease_token = NULL,
           lease_until = NULL,
           next_attempt_at = pg_catalog.clock_timestamp()
               + requested_delay_seconds * INTERVAL '1 second',
           last_error = pg_catalog.left(requested_error, 1024)
     WHERE queued.delivery_id = requested_delivery_id
       AND queued.lease_token = requested_lease_token;
    RETURN FOUND;
END;
$function$;

CREATE FUNCTION northstar_pubsub_outbox_dead_letter(
    requested_delivery_id UUID,
    requested_lease_token UUID,
    requested_reason TEXT,
    requested_error TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql
VOLATILE
AS $function$
DECLARE
    moved_rows BIGINT;
BEGIN
    IF requested_delivery_id IS NULL
       OR requested_lease_token IS NULL
       OR requested_reason IS NULL
       OR requested_error IS NULL
       OR requested_reason NOT IN ('expired', 'attempt-limit', 'payload-integrity') THEN
        RETURN NULL;
    END IF;
    WITH moved AS (
        DELETE FROM pubsub_event_outbox queued
         WHERE queued.delivery_id = requested_delivery_id
           AND queued.lease_token = requested_lease_token
     RETURNING queued.*
    )
    INSERT INTO pubsub_event_dead_letters(
        delivery_id, event_id, ordering_key, event_sequence, source_kind, source_node,
        delivery_kind, recipient_jid, target_domain, payload_digest, attempt_count,
        terminal_reason, last_error, created_at, pep_sender_account_id,
        pep_sender_bare_jid, pep_sender_connection_id, pep_recipient_account_id,
        pep_recipient_is_local, pep_event_kind, pep_authorization_mode,
        pep_legacy_unverifiable
    )
    SELECT moved.delivery_id, moved.event_id, moved.ordering_key, moved.event_sequence,
           moved.source_kind, moved.source_node, moved.delivery_kind, moved.recipient_jid,
           moved.target_domain, moved.payload_digest, moved.attempt_count, requested_reason,
           pg_catalog.left(requested_error, 1024), moved.created_at,
           moved.pep_sender_account_id, moved.pep_sender_bare_jid,
           moved.pep_sender_connection_id, moved.pep_recipient_account_id,
           moved.pep_recipient_is_local, moved.pep_event_kind, moved.pep_authorization_mode,
           moved.pep_legacy_unverifiable
      FROM moved
    ON CONFLICT ON CONSTRAINT pubsub_event_dead_letters_pkey DO NOTHING;
    GET DIAGNOSTICS moved_rows = ROW_COUNT;
    RETURN moved_rows = 1;
END;
$function$;

CREATE FUNCTION northstar_pubsub_outbox_expire(requested_limit INTEGER)
RETURNS BIGINT
LANGUAGE plpgsql
VOLATILE
AS $function$
DECLARE
    moved_rows BIGINT;
BEGIN
    IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 10000 THEN
        RETURN NULL;
    END IF;
    WITH victims AS (
        SELECT queued.delivery_id
          FROM pubsub_event_outbox queued
         WHERE queued.expires_at <= pg_catalog.clock_timestamp()
         ORDER BY queued.expires_at, queued.delivery_id
           FOR UPDATE OF queued SKIP LOCKED
         LIMIT requested_limit
    ), moved AS (
        DELETE FROM pubsub_event_outbox current USING victims
         WHERE current.delivery_id = victims.delivery_id
     RETURNING current.*
    )
    INSERT INTO pubsub_event_dead_letters(
        delivery_id, event_id, ordering_key, event_sequence, source_kind, source_node,
        delivery_kind, recipient_jid, target_domain, payload_digest, attempt_count,
        terminal_reason, last_error, created_at, pep_sender_account_id,
        pep_sender_bare_jid, pep_sender_connection_id, pep_recipient_account_id,
        pep_recipient_is_local, pep_event_kind, pep_authorization_mode,
        pep_legacy_unverifiable
    )
    SELECT moved.delivery_id, moved.event_id, moved.ordering_key, moved.event_sequence,
           moved.source_kind, moved.source_node, moved.delivery_kind, moved.recipient_jid,
           moved.target_domain, moved.payload_digest, moved.attempt_count, 'expired',
           moved.last_error, moved.created_at, moved.pep_sender_account_id,
           moved.pep_sender_bare_jid, moved.pep_sender_connection_id,
           moved.pep_recipient_account_id, moved.pep_recipient_is_local,
           moved.pep_event_kind, moved.pep_authorization_mode,
           moved.pep_legacy_unverifiable
      FROM moved
    ON CONFLICT ON CONSTRAINT pubsub_event_dead_letters_pkey DO NOTHING;
    GET DIAGNOSTICS moved_rows = ROW_COUNT;
    RETURN moved_rows;
END;
$function$;

CREATE FUNCTION northstar_pubsub_dead_letters_purge(requested_limit INTEGER)
RETURNS BIGINT
LANGUAGE plpgsql
VOLATILE
AS $function$
DECLARE
    purged_rows BIGINT;
BEGIN
    IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 10000 THEN
        RETURN NULL;
    END IF;
    DELETE FROM pubsub_event_dead_letters dead
     WHERE dead.delivery_id IN (
        SELECT due.delivery_id
          FROM pubsub_event_dead_letters due
         WHERE due.purge_after <= pg_catalog.clock_timestamp()
         ORDER BY due.purge_after, due.delivery_id
         LIMIT requested_limit
     );
    GET DIAGNOSTICS purged_rows = ROW_COUNT;
    RETURN purged_rows;
END;
$function$;

CREATE FUNCTION northstar_pubsub_event_streams_cleanup(requested_limit INTEGER)
RETURNS BIGINT
LANGUAGE plpgsql
VOLATILE
AS $function$
DECLARE
    removed_rows BIGINT;
BEGIN
    IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 10000 THEN
        RETURN NULL;
    END IF;
    WITH candidates AS (
        SELECT candidate.ordering_key
          FROM pubsub_event_streams candidate
         WHERE candidate.updated_at <= pg_catalog.clock_timestamp() - INTERVAL '30 days'
           AND NOT EXISTS (
               SELECT 1 FROM pubsub_event_outbox queued
                WHERE queued.ordering_key = candidate.ordering_key
           )
         ORDER BY candidate.updated_at, candidate.ordering_key
           FOR UPDATE OF candidate SKIP LOCKED
         LIMIT requested_limit
    )
    DELETE FROM pubsub_event_streams streams USING candidates
     WHERE streams.ordering_key = candidates.ordering_key;
    GET DIAGNOSTICS removed_rows = ROW_COUNT;
    RETURN removed_rows;
END;
$function$;

DO $pin_pubsub_outbox_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'PubSub outbox capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_pubsub_outbox_enqueue(uuid,uuid,text,int8,text,text,text,text,text,text,bytea,text[],uuid,int4,bool,text,timestamptz,timestamptz,uuid,text,uuid,uuid,bool,text,text)',
        'northstar_pubsub_outbox_claim(int4,int4)',
        'northstar_pubsub_outbox_acknowledge(uuid,uuid)',
        'northstar_pubsub_outbox_renew(uuid,uuid,int4)',
        'northstar_pubsub_outbox_retry(uuid,uuid,int4,text)',
        'northstar_pubsub_outbox_dead_letter(uuid,uuid,text,text)',
        'northstar_pubsub_outbox_expire(int4)',
        'northstar_pubsub_dead_letters_purge(int4)',
        'northstar_pubsub_event_streams_cleanup(int4)'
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
$pin_pubsub_outbox_capabilities$;
