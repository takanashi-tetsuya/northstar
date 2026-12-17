-- Move the durable S2S and component outbox behind capabilities
-- (database role split, S2S outbox).
--
-- Runtime wrote s2s_outbox and s2s_outbox_enqueue_generation with arbitrary
-- SQL: it took the outbox advisory lock and the generation row itself,
-- counted the usage, inserted the row with its own admission key and expiry,
-- chose the lease token of every claim, and renewed, retried, completed and
-- expired rows with plain UPDATE and DELETE. A caller with arbitrary runtime
-- SQL could skip the capacity check or the generation fence, pick another
-- row's admission key, revive a lapsed lease, delete a row it never claimed,
-- or expire a row whose lease owner was still writing it.
--
-- Every write and every row lock on those two tables now goes through one of
-- the SECURITY DEFINER capabilities below, owned by the migration role, with
-- search_path pinned and EXECUTE granted by the capability manifest. Runtime
-- keeps SELECT on both tables and loses INSERT, UPDATE and DELETE. The usage
-- triggers of migration 0193 and the personal-message identity trigger of
-- migration 0081 still fire; they now run as the capability owner.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an
-- empty set for a table result); an authority or precondition failure
-- returns FALSE (an empty set for a table result).
--
-- What the capabilities keep from the C12/C13 decisions (WP-834 to WP-848):
--   * admission takes the outbox advisory lock, then the generation row
--     FOR NO KEY UPDATE, then folds and reads the usage (0193) and, only when
--     that usage reaches a limit, counts the live rows exactly. All of that
--     runs under the same two locks the runtime statement took, and the
--     generation advances by exactly one in the statement that inserts the
--     row, so a refused admission leaves the generation unchanged;
--   * the stanza keeps the explicit identity the runtime stamped on it
--     (server-assigned, preassigned or unstamped); the database derives the
--     admission key from the row id, so no caller can reuse another row's
--     key;
--   * a claim keeps the per-domain FIFO: an earlier row blocks its successor
--     while it is unexpired or still leased. Due rows are taken FOR UPDATE
--     SKIP LOCKED and the database draws the lease token; complete, renew and
--     retry each match it, and renew also needs a live lease and an
--     unexpired row;
--   * expiry deletes only rows without a live lease, FOR UPDATE SKIP LOCKED,
--     and returns them so the outbox worker can bounce each one once through
--     the local router; the lease owner of an expired row removes it itself
--     with its token (the Expired disposition);
--   * the route-recovery wake moves only the observed, unleased FIFO head
--     at the observed attempt;
--   * a terminal MIX-PAM response withdraws only the request row of an
--     operation that is still pending or in reconciliation.
--
-- Runtime still validates and canonicalizes the target domain and the bounce
-- address, stamps the XEP-0359 identity, computes the byte budget of one
-- domain, decides the retry delay and when a row has used its attempts, and
-- counts capacity rejections. The RFC 7622 identity migration keeps its
-- table lock and rewrite on the migrator pool.

CREATE FUNCTION northstar_s2s_outbox_enqueue(
    requested_id UUID,
    requested_target_domain TEXT,
    requested_bounce_to TEXT,
    requested_stanza TEXT,
    requested_ttl_seconds BIGINT,
    max_rows BIGINT,
    max_bytes BIGINT,
    max_per_domain BIGINT,
    max_bytes_per_domain BIGINT
) RETURNS TABLE (admitted BOOLEAN, exceeded TEXT)
LANGUAGE plpgsql
VOLATILE
AS $function$
DECLARE
    stanza_bytes BIGINT;
    usage_rows BIGINT;
    usage_bytes BIGINT;
    usage_domain_rows BIGINT;
    usage_domain_bytes BIGINT;
    refusal TEXT;
BEGIN
    IF requested_id IS NULL
       OR requested_target_domain IS NULL
       OR requested_stanza IS NULL
       OR requested_ttl_seconds IS NULL
       OR max_rows IS NULL OR max_bytes IS NULL
       OR max_per_domain IS NULL OR max_bytes_per_domain IS NULL
       OR pg_catalog.char_length(requested_target_domain) NOT BETWEEN 1 AND 253
       OR requested_target_domain ~ '[[:space:]@/]'
       OR pg_catalog.octet_length(requested_stanza) NOT BETWEEN 1 AND 1048576
       OR (requested_bounce_to IS NOT NULL
           AND pg_catalog.char_length(requested_bounce_to) NOT BETWEEN 1 AND 3071)
       OR requested_ttl_seconds NOT BETWEEN 1 AND 2592000
       OR max_rows < 0 OR max_bytes < 0
       OR max_per_domain < 0 OR max_bytes_per_domain < 0 THEN
        RETURN;
    END IF;
    stanza_bytes := pg_catalog.octet_length(requested_stanza);

    -- The same advisory lock and generation row the runtime statement took,
    -- in the same order, so admissions stay serialized and the generation
    -- fence is unchanged.
    PERFORM pg_catalog.pg_advisory_xact_lock(5643946233636541780);
    PERFORM 1
       FROM s2s_outbox_enqueue_generation fence
      WHERE fence.singleton
        FOR NO KEY UPDATE OF fence;
    IF NOT FOUND THEN
        admitted := FALSE;
        exceeded := NULL;
        RETURN NEXT;
        RETURN;
    END IF;

    SELECT usage.global_rows, usage.global_bytes, usage.domain_rows, usage.domain_bytes
      INTO usage_rows, usage_bytes, usage_domain_rows, usage_domain_bytes
      FROM northstar_s2s_outbox_usage(requested_target_domain) usage;
    -- The folded usage also counts expired rows the sweep has not removed,
    -- so it is never below the live usage. Count the live rows exactly only
    -- when it reaches a limit.
    IF usage_rows >= max_rows
       OR usage_bytes + stanza_bytes > max_bytes
       OR usage_domain_rows >= max_per_domain
       OR usage_domain_bytes + stanza_bytes > max_bytes_per_domain THEN
        SELECT pg_catalog.count(*)::BIGINT,
               COALESCE(pg_catalog.sum(pg_catalog.octet_length(live.stanza)), 0)::BIGINT,
               (pg_catalog.count(*) FILTER (
                   WHERE live.target_domain = requested_target_domain))::BIGINT,
               COALESCE(pg_catalog.sum(pg_catalog.octet_length(live.stanza)) FILTER (
                   WHERE live.target_domain = requested_target_domain), 0)::BIGINT
          INTO usage_rows, usage_bytes, usage_domain_rows, usage_domain_bytes
          FROM s2s_outbox live
         WHERE live.expires_at > pg_catalog.statement_timestamp();
    END IF;
    IF usage_rows >= max_rows OR usage_bytes + stanza_bytes > max_bytes THEN
        refusal := 'global';
    ELSIF usage_domain_rows >= max_per_domain
          OR usage_domain_bytes + stanza_bytes > max_bytes_per_domain THEN
        refusal := 'domain';
    END IF;
    IF refusal IS NOT NULL THEN
        admitted := FALSE;
        exceeded := refusal;
        RETURN NEXT;
        RETURN;
    END IF;

    IF EXISTS (SELECT 1 FROM s2s_outbox existing WHERE existing.id = requested_id) THEN
        admitted := FALSE;
        exceeded := NULL;
        RETURN NEXT;
        RETURN;
    END IF;

    UPDATE s2s_outbox_enqueue_generation fence
       SET generation = fence.generation + 1
     WHERE fence.singleton;
    INSERT INTO s2s_outbox AS stored
        (id, target_domain, bounce_to, stanza, dedupe_hash, expires_at)
    VALUES (
        requested_id,
        requested_target_domain,
        requested_bounce_to,
        requested_stanza,
        pg_catalog.sha256(pg_catalog.uuid_send(requested_id)),
        pg_catalog.now() + requested_ttl_seconds * INTERVAL '1 second'
    );
    admitted := TRUE;
    exceeded := NULL;
    RETURN NEXT;
END;
$function$;

CREATE FUNCTION northstar_s2s_outbox_claim(
    requested_limit INTEGER,
    requested_lease_seconds INTEGER,
    included_domains TEXT[],
    excluded_domains TEXT[]
) RETURNS TABLE (
    id UUID,
    target_domain TEXT,
    bounce_to TEXT,
    stanza TEXT,
    attempt_count INTEGER,
    lock_token UUID
)
LANGUAGE sql
VOLATILE
AS $function$
    WITH token AS MATERIALIZED (
        SELECT pg_catalog.gen_random_uuid() AS value
         WHERE requested_limit BETWEEN 1 AND 10000
           AND requested_lease_seconds BETWEEN 1 AND 3600
           AND included_domains IS NOT NULL
           AND excluded_domains IS NOT NULL
    ), candidates AS (
        SELECT current.id
          FROM s2s_outbox current
         WHERE EXISTS (SELECT 1 FROM token)
           AND current.expires_at > pg_catalog.now()
           AND current.next_attempt_at <= pg_catalog.now()
           AND (current.locked_until IS NULL OR current.locked_until <= pg_catalog.now())
           AND (pg_catalog.cardinality(included_domains) = 0
                OR current.target_domain = ANY (included_domains))
           AND (pg_catalog.cardinality(excluded_domains) = 0
                OR NOT (current.target_domain = ANY (excluded_domains)))
           AND NOT EXISTS (
               SELECT 1
                 FROM s2s_outbox earlier
                WHERE earlier.target_domain = current.target_domain
                  -- An expired row still blocks while its lease is live: its
                  -- owner may be writing it right now.
                  AND (earlier.expires_at > pg_catalog.now()
                       OR earlier.locked_until > pg_catalog.now())
                  AND earlier.enqueue_sequence < current.enqueue_sequence
           )
         ORDER BY current.next_attempt_at, current.enqueue_sequence
           FOR UPDATE OF current SKIP LOCKED
         LIMIT requested_limit
    ), claimed AS (
        UPDATE s2s_outbox current
           SET locked_until = pg_catalog.now() + requested_lease_seconds * INTERVAL '1 second',
               lock_token = token.value,
               attempt_count = current.attempt_count + 1
          FROM candidates, token
         WHERE current.id = candidates.id
     RETURNING current.id, current.target_domain, current.bounce_to, current.stanza,
               current.attempt_count, current.lock_token, current.enqueue_sequence
    )
    SELECT claimed.id, claimed.target_domain::TEXT, claimed.bounce_to::TEXT, claimed.stanza,
           claimed.attempt_count, claimed.lock_token
      FROM claimed
     ORDER BY claimed.enqueue_sequence
$function$;

CREATE FUNCTION northstar_s2s_outbox_complete(
    requested_id UUID,
    requested_lock_token UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql
VOLATILE
AS $function$
BEGIN
    IF requested_id IS NULL OR requested_lock_token IS NULL THEN
        RETURN NULL;
    END IF;
    -- A late acknowledgement still applies (WP-835): only the token is
    -- matched, not the lease.
    DELETE FROM s2s_outbox queued
     WHERE queued.id = requested_id
       AND queued.lock_token = requested_lock_token;
    RETURN FOUND;
END;
$function$;

CREATE FUNCTION northstar_s2s_outbox_renew(
    requested_id UUID,
    requested_lock_token UUID,
    requested_lease_seconds INTEGER
) RETURNS BOOLEAN
LANGUAGE plpgsql
VOLATILE
AS $function$
BEGIN
    IF requested_id IS NULL
       OR requested_lock_token IS NULL
       OR requested_lease_seconds IS NULL
       OR requested_lease_seconds NOT BETWEEN 1 AND 3600 THEN
        RETURN NULL;
    END IF;
    UPDATE s2s_outbox queued
       SET locked_until = pg_catalog.now() + requested_lease_seconds * INTERVAL '1 second'
     WHERE queued.id = requested_id
       AND queued.lock_token = requested_lock_token
       AND queued.locked_until > pg_catalog.now()
       AND queued.expires_at > pg_catalog.now();
    RETURN FOUND;
END;
$function$;

CREATE FUNCTION northstar_s2s_outbox_retry(
    requested_id UUID,
    requested_lock_token UUID,
    requested_delay_seconds INTEGER,
    requested_error TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql
VOLATILE
AS $function$
BEGIN
    IF requested_id IS NULL
       OR requested_lock_token IS NULL
       OR requested_delay_seconds IS NULL
       OR requested_error IS NULL
       OR requested_delay_seconds NOT BETWEEN 0 AND 86400
       OR pg_catalog.octet_length(requested_error) > 2048 THEN
        RETURN NULL;
    END IF;
    UPDATE s2s_outbox queued
       SET locked_until = NULL,
           lock_token = NULL,
           next_attempt_at = pg_catalog.now() + requested_delay_seconds * INTERVAL '1 second',
           last_error = requested_error
     WHERE queued.id = requested_id
       AND queued.lock_token = requested_lock_token
       AND queued.expires_at > pg_catalog.now();
    RETURN FOUND;
END;
$function$;

CREATE FUNCTION northstar_s2s_outbox_expire(requested_limit INTEGER)
RETURNS TABLE (
    id UUID,
    target_domain TEXT,
    bounce_to TEXT,
    stanza TEXT,
    attempt_count INTEGER,
    created_at TIMESTAMPTZ
)
LANGUAGE sql
VOLATILE
AS $function$
    WITH expired AS (
        SELECT queued.id
          FROM s2s_outbox queued
         WHERE requested_limit BETWEEN 1 AND 10000
           AND queued.expires_at <= pg_catalog.now()
           -- A live lease owner finishes the row itself: completion, or the
           -- Expired disposition, which bounces once.
           AND (queued.locked_until IS NULL OR queued.locked_until <= pg_catalog.now())
         ORDER BY queued.expires_at, queued.id
           FOR UPDATE OF queued SKIP LOCKED
         LIMIT requested_limit
    )
    DELETE FROM s2s_outbox outbox
     USING expired
     WHERE outbox.id = expired.id
 RETURNING outbox.id, outbox.target_domain::TEXT, outbox.bounce_to::TEXT, outbox.stanza,
           outbox.attempt_count, outbox.created_at
$function$;

CREATE FUNCTION northstar_s2s_outbox_wake_route_recovery_head(
    requested_id UUID,
    requested_target_domain TEXT,
    expected_attempt INTEGER
) RETURNS BOOLEAN
LANGUAGE plpgsql
VOLATILE
AS $function$
BEGIN
    IF requested_id IS NULL
       OR requested_target_domain IS NULL
       OR expected_attempt IS NULL
       OR expected_attempt < 0 THEN
        RETURN NULL;
    END IF;
    UPDATE s2s_outbox current
       SET next_attempt_at = pg_catalog.now()
     WHERE current.id = requested_id
       AND current.target_domain = requested_target_domain
       AND current.attempt_count = expected_attempt
       AND current.expires_at > pg_catalog.now()
       AND current.lock_token IS NULL
       AND (current.locked_until IS NULL OR current.locked_until <= pg_catalog.now())
       AND current.next_attempt_at > pg_catalog.now()
       AND NOT EXISTS (
           SELECT 1
             FROM s2s_outbox earlier
            WHERE earlier.target_domain = current.target_domain
              AND (earlier.expires_at > pg_catalog.now()
                   OR earlier.locked_until > pg_catalog.now())
              AND earlier.enqueue_sequence < current.enqueue_sequence
       );
    RETURN FOUND;
END;
$function$;

CREATE FUNCTION northstar_s2s_outbox_withdraw_mix_pam_request(
    requested_id UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql
VOLATILE
AS $function$
BEGIN
    IF requested_id IS NULL THEN
        RETURN NULL;
    END IF;
    -- An authenticated terminal response proves the remote side accepted
    -- this exact request; remove the request row so the worker cannot send
    -- it again. Only the request row of an operation that is not yet
    -- terminal can be withdrawn this way.
    DELETE FROM s2s_outbox queued
     WHERE queued.id = requested_id
       AND EXISTS (
           SELECT 1
             FROM mix_pam_operations operation
            WHERE operation.request_outbox_id = requested_id
              AND operation.state IN ('pending', 'reconciliation')
       );
    RETURN FOUND;
END;
$function$;

DO $pin_s2s_outbox_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'S2S outbox capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_s2s_outbox_enqueue(uuid,text,text,text,int8,int8,int8,int8,int8)',
        'northstar_s2s_outbox_claim(int4,int4,text[],text[])',
        'northstar_s2s_outbox_complete(uuid,uuid)',
        'northstar_s2s_outbox_renew(uuid,uuid,int4)',
        'northstar_s2s_outbox_retry(uuid,uuid,int4,text)',
        'northstar_s2s_outbox_expire(int4)',
        'northstar_s2s_outbox_wake_route_recovery_head(uuid,text,int4)',
        'northstar_s2s_outbox_withdraw_mix_pam_request(uuid)'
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
$pin_s2s_outbox_capabilities$;
