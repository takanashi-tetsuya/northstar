-- Two workers never lease the same PubSub or PEP delivery.
--
-- northstar_pubsub_outbox_claim (0225) looked for a due delivery without a
-- lease only in the subquery that ranks the deliveries of each domain. When
-- another worker leased the row between the snapshot of the statement and the
-- row lock, PostgreSQL checked the conditions of the locking query again on the
-- new version of the row, but not those of the subquery. The second worker then
-- replaced the lease, and both sent the notification. This needs two workers,
-- so it concerned clusters only; one server process has one worker.
--
-- The locking query now repeats the conditions, so that they are checked on the
-- locked version of the row. The signature, the result and the grants do not
-- change.

CREATE OR REPLACE FUNCTION northstar_pubsub_outbox_claim(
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
         -- Checked again on the locked row, see above.
         WHERE current.expires_at > pg_catalog.clock_timestamp()
           AND current.next_attempt_at <= pg_catalog.clock_timestamp()
           AND (current.lease_until IS NULL OR current.lease_until <= pg_catalog.clock_timestamp())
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

DO $pin_pubsub_outbox_claim_once$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'PubSub outbox claim requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    EXECUTE pg_catalog.format(
        'ALTER FUNCTION %I.northstar_pubsub_outbox_claim(int4,int4) RESET ALL', migration_schema
    );
    EXECUTE pg_catalog.format(
        'ALTER FUNCTION %I.northstar_pubsub_outbox_claim(int4,int4) SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp',
        migration_schema, migration_schema
    );
    EXECUTE pg_catalog.format(
        'REVOKE ALL ON FUNCTION %I.northstar_pubsub_outbox_claim(int4,int4) FROM PUBLIC', migration_schema
    );
END;
$pin_pubsub_outbox_claim_once$;
