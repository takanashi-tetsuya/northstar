-- What strangers cause no longer uses up what belongs to somebody else.
--
-- 1. The offline queue of an account holds a limited number of messages from
--    all senders together. Senders of other servers with whom the account
--    shares no presence could fill it, and then nobody could leave a message
--    any more. They now have a quarter of it. The rooms of this server, which
--    send invitations for whoever joined them, have another quarter.
-- 2. A subscriber gets the last item of a node at once, and that delivery used
--    the publisher's share of the event outbox (0262). Somebody who subscribed
--    again and again could use up the share of another account and stop its
--    publishes. What a subscriber causes now uses the share of the subscriber,
--    or of the subscriber's server when this one does not host it.
-- 3. A participant of a MIX channel without a role in it has at most 50 open
--    invitations, and all such participants together 750 of the 1,000 that a
--    channel can have, so owners and administrators can always invite. The
--    open invitations of somebody who is banned from the channel are void.
--
-- Messages, deliveries and invitations above a new limit stay; only growth is
-- refused.

-- Private: which part of the offline queue of an account the messages of a bare
-- address use. NULL is the whole queue: accounts of this server and contacts.
CREATE FUNCTION northstar_offline_queue_share(
    requested_recipient UUID,
    requested_address TEXT
) RETURNS TEXT
LANGUAGE plpgsql STABLE
AS $northstar_offline_queue_share$
DECLARE
    service_suffix TEXT := '.' || northstar_hosted_domain();
BEGIN
    IF northstar_jid_is_hosted(requested_address) IS DISTINCT FROM FALSE OR EXISTS (
        SELECT 1 FROM roster_items contact
         WHERE contact.owner_id = requested_recipient
           AND contact.contact_jid = requested_address
           AND contact.subscription IN ('to', 'from', 'both')
    ) THEN
        RETURN NULL;
    END IF;
    IF pg_catalog.right(requested_address, pg_catalog.length(service_suffix)) = service_suffix THEN
        RETURN 'service';
    END IF;
    RETURN 'stranger';
END;
$northstar_offline_queue_share$;

-- Whether the offline queue of an account has room for one more message. The
-- caller holds the queue's advisory lock. The first message of a part is
-- admitted whatever its size, as long as the queue has room for it.
CREATE FUNCTION northstar_offline_queue_admits(
    requested_recipient UUID,
    requested_sender TEXT,
    requested_bytes BIGINT,
    max_messages BIGINT,
    max_bytes BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql STABLE
AS $northstar_offline_queue_admits$
DECLARE
    sender_address TEXT := pg_catalog.split_part(requested_sender, '/', 1);
    sender_share TEXT;
    held_messages BIGINT;
    held_bytes BIGINT;
BEGIN
    IF requested_recipient IS NULL OR requested_sender IS NULL OR sender_address = ''
       OR requested_bytes IS NULL OR requested_bytes < 0
       OR max_messages IS NULL OR max_bytes IS NULL THEN
        RETURN NULL;
    END IF;
    SELECT pg_catalog.count(*),
           COALESCE(pg_catalog.sum(pg_catalog.octet_length(message.stanza)), 0)
      INTO held_messages, held_bytes
      FROM offline_messages message
     WHERE message.recipient_id = requested_recipient;
    IF held_messages >= max_messages OR held_bytes > max_bytes - requested_bytes THEN
        RETURN FALSE;
    END IF;
    sender_share := northstar_offline_queue_share(requested_recipient, sender_address);
    IF sender_share IS NULL THEN
        RETURN TRUE;
    END IF;
    SELECT COALESCE(pg_catalog.sum(queued.messages), 0), COALESCE(pg_catalog.sum(queued.bytes), 0)
      INTO held_messages, held_bytes
      FROM (SELECT pg_catalog.split_part(message.sender_jid, '/', 1) AS address,
                   pg_catalog.count(*) AS messages,
                   pg_catalog.sum(pg_catalog.octet_length(message.stanza)) AS bytes
              FROM offline_messages message
             WHERE message.recipient_id = requested_recipient
             GROUP BY 1) queued
     WHERE northstar_offline_queue_share(requested_recipient, queued.address) = sender_share;
    RETURN held_messages = 0
        OR (held_messages < max_messages / 4
            AND held_bytes <= max_bytes / 4 - requested_bytes);
END;
$northstar_offline_queue_admits$;

-- Private: whose share a delivery uses that a subscriber caused.
CREATE FUNCTION northstar_pubsub_outbox_subscriber(
    requested_payer_jid TEXT
) RETURNS TEXT
LANGUAGE plpgsql STABLE
AS $northstar_pubsub_outbox_subscriber$
DECLARE
    address TEXT := pg_catalog.split_part(requested_payer_jid, '/', 1);
BEGIN
    IF northstar_jid_is_hosted(address) THEN
        RETURN 'subscriber:' || address;
    END IF;
    RETURN 'subscriber-domain:' || CASE WHEN pg_catalog.strpos(address, '@') > 0
        THEN pg_catalog.split_part(address, '@', 2) ELSE address END;
END;
$northstar_pubsub_outbox_subscriber$;

-- 0262 body with one more argument: the address that caused the delivery, or
-- NULL when the publisher did.
DROP FUNCTION northstar_pubsub_outbox_enqueue(uuid,uuid,text,int8,text,text,text,text,text,text,bytea,text[],uuid,int4,bool,text,timestamptz,timestamptz,uuid,text,uuid,uuid,bool,text,text);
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
    requested_pep_authorization_mode TEXT,
    requested_payer_jid TEXT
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
       OR (requested_payer_jid IS NOT NULL
           AND pg_catalog.octet_length(requested_payer_jid) NOT BETWEEN 1 AND 3071)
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
    delivery_publisher := CASE WHEN requested_payer_jid IS NULL
        THEN northstar_pubsub_outbox_publisher(
            requested_source_kind, requested_source_node, requested_pep_sender_account_id)
        ELSE northstar_pubsub_outbox_subscriber(requested_payer_jid) END;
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

-- 0263 body; the limits of participants without a role are new.
CREATE OR REPLACE FUNCTION northstar_mix_invitation_issue(
    requested_invitation UUID,
    requested_channel UUID,
    requested_inviter TEXT,
    requested_invitee TEXT,
    requested_token_hash BYTEA,
    requested_lifetime_seconds BIGINT,
    presented_credential TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_invitation_issue$
DECLARE
    invites_allowed BOOLEAN;
    manages BOOLEAN;
BEGIN
    IF requested_invitation IS NULL OR requested_channel IS NULL
       OR NOT northstar_mix_bare_jid_valid(requested_inviter)
       OR NOT northstar_mix_bare_jid_valid(requested_invitee)
       OR requested_token_hash IS NULL
       OR pg_catalog.octet_length(requested_token_hash) <> 32
       OR requested_lifetime_seconds IS NULL THEN
        RETURN NULL;
    END IF;
    -- 0245: the actor is the stream proven by its credential (design 11.3).
    PERFORM northstar_stream_jid_require(requested_inviter, presented_credential);
    SELECT channel.allow_participant_invites INTO invites_allowed
      FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    manages := EXISTS (SELECT 1 FROM mix_channel_roles role
                        WHERE role.channel_id = requested_channel
                          AND role.jid = requested_inviter
                          AND role.role IN ('owner', 'administrator'));
    IF NOT (
        manages
        OR (invites_allowed AND EXISTS (
            SELECT 1 FROM mix_participants participant
             WHERE participant.channel_id = requested_channel
               AND participant.jid = requested_inviter))
    ) THEN
        RETURN FALSE;
    END IF;
    DELETE FROM mix_invitations invitation
     WHERE invitation.expires_at <= pg_catalog.now()
        OR invitation.consumed_at IS NOT NULL;
    IF (SELECT pg_catalog.count(*) FROM mix_invitations invitation
         WHERE invitation.channel_id = requested_channel
           AND invitation.consumed_at IS NULL) >= 1000 THEN
        RETURN FALSE;
    END IF;
    IF NOT manages AND (
        (SELECT pg_catalog.count(*) FROM mix_invitations invitation
          WHERE invitation.channel_id = requested_channel
            AND invitation.inviter_jid = requested_inviter
            AND invitation.consumed_at IS NULL) >= 50
        OR (SELECT pg_catalog.count(*) FROM mix_invitations invitation
             WHERE invitation.channel_id = requested_channel
               AND invitation.consumed_at IS NULL
               AND NOT EXISTS (
                   SELECT 1 FROM mix_channel_roles role
                    WHERE role.channel_id = invitation.channel_id
                      AND role.jid = invitation.inviter_jid
                      AND role.role IN ('owner', 'administrator'))) >= 750
    ) THEN
        RETURN FALSE;
    END IF;
    INSERT INTO mix_invitations (id, channel_id, inviter_jid, invitee_jid, token_hash, expires_at)
    VALUES (requested_invitation, requested_channel, requested_inviter, requested_invitee,
            requested_token_hash,
            pg_catalog.now() + pg_catalog.make_interval(
                secs => GREATEST(60, LEAST(86400, requested_lifetime_seconds))::DOUBLE PRECISION));
    RETURN TRUE;
END;
$northstar_mix_invitation_issue$;

-- 0263 body; the ban list applies to the inviter as well.
CREATE OR REPLACE FUNCTION northstar_mix_invitation_consume(
    requested_channel UUID,
    requested_inviter TEXT,
    requested_invitee TEXT,
    requested_token_hash BYTEA
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_invitation_consume$
DECLARE
    locked_access_model TEXT;
    locked_frozen BOOLEAN;
BEGIN
    IF requested_channel IS NULL
       OR NOT northstar_mix_bare_jid_valid(requested_inviter)
       OR NOT northstar_mix_bare_jid_valid(requested_invitee)
       OR requested_token_hash IS NULL
       OR pg_catalog.octet_length(requested_token_hash) <> 32 THEN
        RETURN NULL;
    END IF;
    SELECT channel.access_model, channel.owner_frozen_at IS NOT NULL
      INTO locked_access_model, locked_frozen
      FROM mix_channels channel
     WHERE channel.id = requested_channel
     FOR UPDATE;
    -- A frozen channel admits nobody new, as northstar_mix_access_entry_put.
    IF NOT FOUND OR locked_access_model <> 'allowlist' OR locked_frozen OR EXISTS (
        SELECT 1 FROM mix_banned entry
         WHERE entry.channel_id = requested_channel
           AND entry.jid_pattern IN (requested_invitee,
                                     pg_catalog.split_part(requested_invitee, '@', 2),
                                     requested_inviter,
                                     pg_catalog.split_part(requested_inviter, '@', 2))
    ) THEN
        RETURN FALSE;
    END IF;
    -- The invitation adds its invitee to the allowed list. A full list leaves
    -- it unspent, so it still works after an entry was removed.
    IF NOT EXISTS (SELECT 1 FROM mix_allowed entry
                    WHERE entry.channel_id = requested_channel
                      AND entry.jid_pattern = requested_invitee)
       AND (SELECT pg_catalog.count(*) FROM mix_allowed entry
             WHERE entry.channel_id = requested_channel) >= 10000 THEN
        RETURN FALSE;
    END IF;
    UPDATE mix_invitations invitation
       SET consumed_at = pg_catalog.now()
     WHERE invitation.channel_id = requested_channel
       AND invitation.inviter_jid = requested_inviter
       AND invitation.invitee_jid = requested_invitee
       AND invitation.token_hash = requested_token_hash
       AND invitation.consumed_at IS NULL
       AND invitation.expires_at > pg_catalog.now();
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    INSERT INTO mix_allowed (channel_id, jid_pattern, added_by)
    VALUES (requested_channel, requested_invitee, requested_inviter)
    ON CONFLICT (channel_id, jid_pattern) DO NOTHING;
    RETURN TRUE;
END;
$northstar_mix_invitation_consume$;

DO $pin_stranger_shares$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'Stranger shares require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_offline_queue_share(uuid,text)',
        'northstar_offline_queue_admits(uuid,text,int8,int8,int8)',
        'northstar_pubsub_outbox_subscriber(text)',
        'northstar_pubsub_outbox_enqueue(uuid,uuid,text,int8,text,text,text,text,text,text,bytea,text[],uuid,int4,bool,text,timestamptz,timestamptz,uuid,text,uuid,uuid,bool,text,text,text)',
        'northstar_mix_invitation_issue(uuid,uuid,text,text,bytea,int8,text)',
        'northstar_mix_invitation_consume(uuid,text,text,bytea)'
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
$pin_stranger_shares$;
