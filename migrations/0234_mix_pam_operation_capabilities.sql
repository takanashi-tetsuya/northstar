-- Move the MIX-PAM operation journal (mix_pam_operations) behind
-- capabilities (database role split, MIX slice five, second part).
--
-- Migration 0128 already admits journal rows and prunes them through
-- capabilities. Runtime still updated the journal with arbitrary SQL and
-- row-locked it with FOR SHARE and FOR UPDATE. A caller with arbitrary
-- runtime SQL could mark any account's operation terminal while its
-- membership was still pending, replace the response a client receives,
-- move an operation into reconciliation before its deadline, lease, delay,
-- acknowledge or dead-letter another worker's result delivery, and reset
-- the delivery attempt count so a failing result is retried forever.
--
-- Every write and every row lock on the journal now goes through one of the
-- SECURITY DEFINER capabilities below or the 0128 insert and prune
-- capabilities, owned by the migration role, with search_path pinned and
-- EXECUTE granted only to runtime by the capability manifest. Runtime keeps
-- SELECT and loses UPDATE.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an
-- empty set for a table result); an authority or precondition failure
-- returns FALSE or an empty set.
--
-- Invariants the capabilities add over the statements they replace:
--   * an operation becomes terminal only while it is pending or in
--     reconciliation and no membership is still pending under its request
--     id, so the membership is resolved first;
--   * an operation moves into reconciliation only once its deadline passed;
--   * the result lease is always the fixed 90 seconds, a claim takes at
--     most 64 results and expiry handles at most 256 rows per call;
--   * a delivery retry counts from the stored attempt count, not from a
--     caller-supplied one, and dead-letters the result at 20 attempts.
--
-- Runtime still renders the responses and computes the digests, and runs
-- the same checks before it calls these capabilities, so it can tell the
-- caller which check failed.

-- Share-lock the journal row of a client request for replay. An empty set
-- means no row or invalid input.
CREATE FUNCTION northstar_mix_pam_operation_replay_lock(
    requested_user UUID,
    requested_requester_full_jid TEXT,
    requested_client_request_id TEXT
) RETURNS TABLE (
    request_digest BYTEA,
    response_xml TEXT
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_pam_operation_replay_lock$
#variable_conflict use_column
BEGIN
    IF requested_user IS NULL
       OR requested_requester_full_jid IS NULL
       OR pg_catalog.char_length(requested_requester_full_jid) NOT BETWEEN 1 AND 3071
       OR requested_client_request_id IS NULL
       OR pg_catalog.octet_length(requested_client_request_id) NOT BETWEEN 1 AND 1024 THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT operation.request_digest, operation.response_xml
      FROM mix_pam_operations operation
     WHERE operation.user_id = requested_user
       AND operation.requester_full_jid = requested_requester_full_jid
       AND operation.client_request_id = requested_client_request_id
       FOR SHARE OF operation;
END;
$northstar_mix_pam_operation_replay_lock$;

-- Lock the journal row of a remote request id for completion. An empty set
-- means no row or invalid input.
CREATE FUNCTION northstar_mix_pam_operation_lock(
    requested_remote_request_id TEXT
) RETURNS TABLE (
    operation_id UUID,
    user_id UUID,
    channel_jid TEXT,
    remote_domain TEXT,
    operation TEXT,
    request_outbox_id UUID,
    prior_joined BOOLEAN,
    prior_participant_id TEXT,
    prior_nick TEXT,
    prior_subscriptions TEXT[],
    client_request_id TEXT,
    requester_full_jid TEXT,
    state TEXT,
    remote_response_digest BYTEA,
    response_xml TEXT
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_pam_operation_lock$
#variable_conflict use_column
BEGIN
    IF requested_remote_request_id IS NULL
       OR pg_catalog.char_length(requested_remote_request_id) NOT BETWEEN 1 AND 128 THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT journal.operation_id,
           journal.user_id,
           journal.channel_jid::pg_catalog.text,
           journal.remote_domain::pg_catalog.text,
           journal.operation::pg_catalog.text,
           journal.request_outbox_id,
           journal.prior_joined,
           journal.prior_participant_id::pg_catalog.text,
           journal.prior_nick::pg_catalog.text,
           journal.prior_subscriptions,
           journal.client_request_id::pg_catalog.text,
           journal.requester_full_jid::pg_catalog.text,
           journal.state::pg_catalog.text,
           journal.remote_response_digest,
           journal.response_xml
      FROM mix_pam_operations journal
     WHERE journal.remote_request_id = requested_remote_request_id
       FOR UPDATE OF journal;
END;
$northstar_mix_pam_operation_lock$;

-- Make a pending or reconciling operation terminal with the authenticated
-- remote response digest and the rendered client response. Returns FALSE
-- when the operation is already terminal, is missing, or a membership is
-- still pending under its request id.
CREATE FUNCTION northstar_mix_pam_operation_finish(
    requested_operation UUID,
    requested_response_digest BYTEA,
    requested_response_xml TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_pam_operation_finish$
DECLARE
    journal mix_pam_operations%ROWTYPE;
BEGIN
    IF requested_operation IS NULL
       OR requested_response_digest IS NULL
       OR pg_catalog.octet_length(requested_response_digest) <> 32
       OR requested_response_xml IS NULL
       OR pg_catalog.octet_length(requested_response_xml) NOT BETWEEN 1 AND 2097152 THEN
        RETURN NULL;
    END IF;
    SELECT locked.* INTO journal
      FROM mix_pam_operations locked
     WHERE locked.operation_id = requested_operation
       FOR UPDATE;
    IF NOT FOUND OR journal.state NOT IN ('pending', 'reconciliation') THEN
        RETURN FALSE;
    END IF;
    IF EXISTS (
        SELECT 1 FROM mix_pam_memberships membership
         WHERE membership.user_id = journal.user_id
           AND membership.request_id = journal.remote_request_id
           AND membership.state IN ('pending_join', 'pending_leave')
    ) THEN
        RETURN FALSE;
    END IF;
    UPDATE mix_pam_operations
       SET state = 'terminal',
           remote_response_digest = requested_response_digest,
           response_xml = requested_response_xml,
           next_delivery_at = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE operation_id = requested_operation;
    RETURN TRUE;
END;
$northstar_mix_pam_operation_finish$;

-- Lock up to `requested_limit` (1..256) pending operations whose deadline
-- passed, skipping rows another transaction holds.
CREATE FUNCTION northstar_mix_pam_operations_lock_expired(
    requested_limit INTEGER
) RETURNS TABLE (
    operation_id UUID,
    user_id UUID,
    channel_jid TEXT,
    client_request_id TEXT,
    requester_full_jid TEXT
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_pam_operations_lock_expired$
#variable_conflict use_column
BEGIN
    IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 256 THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT journal.operation_id,
           journal.user_id,
           journal.channel_jid::pg_catalog.text,
           journal.client_request_id::pg_catalog.text,
           journal.requester_full_jid::pg_catalog.text
      FROM mix_pam_operations journal
     WHERE journal.state = 'pending'
       AND journal.deadline_at <= pg_catalog.clock_timestamp()
     ORDER BY journal.deadline_at, journal.operation_id
     LIMIT requested_limit
       FOR UPDATE OF journal SKIP LOCKED;
END;
$northstar_mix_pam_operations_lock_expired$;

-- Move one pending operation whose deadline passed into reconciliation
-- with the rendered timeout response. The membership stays pending.
CREATE FUNCTION northstar_mix_pam_operation_mark_reconciliation(
    requested_operation UUID,
    requested_response_xml TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_pam_operation_mark_reconciliation$
BEGIN
    IF requested_operation IS NULL
       OR requested_response_xml IS NULL
       OR pg_catalog.octet_length(requested_response_xml) NOT BETWEEN 1 AND 2097152 THEN
        RETURN NULL;
    END IF;
    UPDATE mix_pam_operations
       SET state = 'reconciliation',
           response_xml = requested_response_xml,
           next_delivery_at = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE operation_id = requested_operation
       AND state = 'pending'
       AND deadline_at <= pg_catalog.clock_timestamp();
    RETURN FOUND;
END;
$northstar_mix_pam_operation_mark_reconciliation$;

-- Dead-letter at most 256 undelivered results whose retention expired.
-- Returns how many were dead-lettered.
CREATE FUNCTION northstar_mix_pam_results_expire()
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_pam_results_expire$
DECLARE
    expired_count BIGINT;
BEGIN
    WITH expired AS (
        SELECT journal.operation_id FROM mix_pam_operations journal
         WHERE journal.state IN ('terminal', 'reconciliation')
           AND journal.response_xml IS NOT NULL
           AND journal.delivered_at IS NULL AND journal.dead_lettered_at IS NULL
           AND journal.expires_at <= pg_catalog.clock_timestamp()
           AND (journal.lease_until IS NULL OR journal.lease_until <= pg_catalog.clock_timestamp())
         ORDER BY journal.expires_at, journal.operation_id
         LIMIT 256
           FOR UPDATE OF journal SKIP LOCKED
    )
    UPDATE mix_pam_operations operation
       SET dead_lettered_at = pg_catalog.clock_timestamp(),
           last_error = 'result retention expired',
           lease_token = NULL, lease_until = NULL,
           updated_at = pg_catalog.clock_timestamp()
      FROM expired
     WHERE operation.operation_id = expired.operation_id;
    GET DIAGNOSTICS expired_count = ROW_COUNT;
    RETURN expired_count;
END;
$northstar_mix_pam_results_expire$;

-- Lease up to `requested_limit` (1..64) deliverable results for 90 seconds,
-- the oldest undelivered result of each requester first.
CREATE FUNCTION northstar_mix_pam_results_claim(
    requested_limit INTEGER
) RETURNS TABLE (
    operation_id UUID,
    user_id UUID,
    requester_full_jid TEXT,
    response_xml TEXT,
    delivery_attempt_count INTEGER,
    lease_token UUID
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_pam_results_claim$
#variable_conflict use_column
BEGIN
    IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 64 THEN
        RETURN;
    END IF;
    RETURN QUERY
    WITH candidates AS (
        SELECT journal.operation_id FROM mix_pam_operations journal
         WHERE journal.state IN ('terminal', 'reconciliation')
           AND journal.response_xml IS NOT NULL
           AND journal.delivered_at IS NULL AND journal.dead_lettered_at IS NULL
           AND (journal.state = 'reconciliation' OR journal.expires_at > pg_catalog.clock_timestamp())
           AND journal.next_delivery_at <= pg_catalog.clock_timestamp()
           AND (journal.lease_until IS NULL OR journal.lease_until <= pg_catalog.clock_timestamp())
           AND NOT EXISTS (
               SELECT 1 FROM mix_pam_operations earlier
                WHERE earlier.requester_full_jid = journal.requester_full_jid
                  AND earlier.response_xml IS NOT NULL
                  AND earlier.delivered_at IS NULL
                  AND earlier.dead_lettered_at IS NULL
                  AND (earlier.created_at, earlier.operation_id)
                      < (journal.created_at, journal.operation_id)
           )
         ORDER BY journal.next_delivery_at, journal.created_at, journal.operation_id
         LIMIT requested_limit
           FOR UPDATE OF journal SKIP LOCKED
    ), claimed AS (
        UPDATE mix_pam_operations operation
           SET lease_token = pg_catalog.gen_random_uuid(),
               lease_until = pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => 90)
          FROM candidates
         WHERE operation.operation_id = candidates.operation_id
        RETURNING operation.operation_id, operation.user_id,
                  operation.requester_full_jid, operation.response_xml,
                  operation.delivery_attempt_count, operation.lease_token,
                  operation.next_delivery_at, operation.created_at
    )
    SELECT claimed.operation_id, claimed.user_id,
           claimed.requester_full_jid::pg_catalog.text, claimed.response_xml,
           claimed.delivery_attempt_count, claimed.lease_token
      FROM claimed
     ORDER BY claimed.next_delivery_at, claimed.created_at, claimed.operation_id;
END;
$northstar_mix_pam_results_claim$;

-- Renew a live result lease for another 90 seconds.
CREATE FUNCTION northstar_mix_pam_result_renew(
    requested_operation UUID,
    requested_lease_token UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_pam_result_renew$
BEGIN
    IF requested_operation IS NULL OR requested_lease_token IS NULL THEN
        RETURN NULL;
    END IF;
    UPDATE mix_pam_operations
       SET lease_until = pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => 90),
           updated_at = pg_catalog.clock_timestamp()
     WHERE operation_id = requested_operation
       AND lease_token = requested_lease_token
       AND lease_until > pg_catalog.clock_timestamp()
       AND delivered_at IS NULL AND dead_lettered_at IS NULL;
    RETURN FOUND;
END;
$northstar_mix_pam_result_renew$;

-- Record that the leased result was delivered.
CREATE FUNCTION northstar_mix_pam_result_acknowledge(
    requested_operation UUID,
    requested_lease_token UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_pam_result_acknowledge$
BEGIN
    IF requested_operation IS NULL OR requested_lease_token IS NULL THEN
        RETURN NULL;
    END IF;
    UPDATE mix_pam_operations
       SET delivered_at = pg_catalog.clock_timestamp(),
           lease_token = NULL, lease_until = NULL,
           updated_at = pg_catalog.clock_timestamp()
     WHERE operation_id = requested_operation
       AND lease_token = requested_lease_token
       AND delivered_at IS NULL AND dead_lettered_at IS NULL;
    RETURN FOUND;
END;
$northstar_mix_pam_result_acknowledge$;

-- Release the leased result for another try after 1..300 seconds without
-- counting an attempt.
CREATE FUNCTION northstar_mix_pam_result_defer(
    requested_operation UUID,
    requested_lease_token UUID,
    requested_delay_seconds INTEGER
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_pam_result_defer$
BEGIN
    IF requested_operation IS NULL OR requested_lease_token IS NULL
       OR requested_delay_seconds IS NULL
       OR requested_delay_seconds NOT BETWEEN 1 AND 300 THEN
        RETURN NULL;
    END IF;
    UPDATE mix_pam_operations
       SET next_delivery_at = pg_catalog.clock_timestamp()
                              + pg_catalog.make_interval(secs => requested_delay_seconds),
           lease_token = NULL, lease_until = NULL,
           updated_at = pg_catalog.clock_timestamp()
     WHERE operation_id = requested_operation
       AND lease_token = requested_lease_token
       AND delivered_at IS NULL AND dead_lettered_at IS NULL;
    RETURN FOUND;
END;
$northstar_mix_pam_result_defer$;

-- Count a failed delivery of the leased result: retry after an exponential
-- backoff, or dead-letter it on the 20th attempt. The attempt count is the
-- stored one.
CREATE FUNCTION northstar_mix_pam_result_retry(
    requested_operation UUID,
    requested_lease_token UUID,
    requested_error TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_pam_result_retry$
DECLARE
    next_attempt INTEGER;
BEGIN
    IF requested_operation IS NULL OR requested_lease_token IS NULL
       OR requested_error IS NULL THEN
        RETURN NULL;
    END IF;
    SELECT journal.delivery_attempt_count + 1 INTO next_attempt
      FROM mix_pam_operations journal
     WHERE journal.operation_id = requested_operation
       AND journal.lease_token = requested_lease_token
       AND journal.delivered_at IS NULL AND journal.dead_lettered_at IS NULL
       FOR UPDATE OF journal;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    IF next_attempt >= 20 THEN
        UPDATE mix_pam_operations
           SET delivery_attempt_count = 20,
               dead_lettered_at = pg_catalog.clock_timestamp(),
               lease_token = NULL, lease_until = NULL,
               last_error = pg_catalog.left(requested_error, 2048),
               updated_at = pg_catalog.clock_timestamp()
         WHERE operation_id = requested_operation;
    ELSE
        UPDATE mix_pam_operations
           SET delivery_attempt_count = next_attempt,
               next_delivery_at = pg_catalog.clock_timestamp()
                                  + pg_catalog.make_interval(
                                        secs => (1::pg_catalog.int8 << LEAST(next_attempt, 8))::pg_catalog.float8),
               lease_token = NULL, lease_until = NULL,
               last_error = pg_catalog.left(requested_error, 2048),
               updated_at = pg_catalog.clock_timestamp()
         WHERE operation_id = requested_operation;
    END IF;
    RETURN TRUE;
END;
$northstar_mix_pam_result_retry$;

DO $pin_mix_pam_operation_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'MIX-PAM operation capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_mix_pam_operation_replay_lock(uuid,text,text)',
        'northstar_mix_pam_operation_lock(text)',
        'northstar_mix_pam_operation_finish(uuid,bytea,text)',
        'northstar_mix_pam_operations_lock_expired(int4)',
        'northstar_mix_pam_operation_mark_reconciliation(uuid,text)',
        'northstar_mix_pam_results_expire()',
        'northstar_mix_pam_results_claim(int4)',
        'northstar_mix_pam_result_renew(uuid,uuid)',
        'northstar_mix_pam_result_acknowledge(uuid,uuid)',
        'northstar_mix_pam_result_defer(uuid,uuid,int4)',
        'northstar_mix_pam_result_retry(uuid,uuid,text)'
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
$pin_mix_pam_operation_capabilities$;
