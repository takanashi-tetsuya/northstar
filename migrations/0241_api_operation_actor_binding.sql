-- Bind the API operation journal's actor to the administrator's API session
-- bearer (ARCH-DB-ROLE, worker actor slice).
--
-- The worker capabilities of migration 0216 (claim, lease renewal, point of
-- no return, success, failure, retry, cancel acknowledgement, authorization
-- revocation, expiry) and northstar_muc_destroy_intent_record (0202) take no
-- actor: they read actor_subject_id and actor_auth_generation from the
-- journal row and re-check the enabled administrator there. Those two
-- columns, however, were whatever the caller passed to
-- northstar_api_operation_enqueue, which only compared the actor with the
-- idempotency reservation the caller had also created. The cancel pair
-- recorded any caller-chosen cancel_requested_by and did not check it at all.
-- Arbitrary runtime SQL could therefore enqueue an administrator operation
-- in any administrator's name and cancel any cancelable operation.
--
-- The three are dropped and recreated with a trailing bearer argument:
--   * northstar_api_operation_enqueue loses its generation argument; it calls
--     the private 0236 helper northstar_api_session_bind_actor, which locks
--     the enabled administrator FOR KEY SHARE and the live session matching
--     the bearer's SHA-256 FOR SHARE until commit, and records the
--     generation the database reads for that actor in actor_auth_generation;
--   * northstar_api_operation_cancel_pending and _cancel_request take the
--     actor and the bearer in place of requested_canceled_by and bind them
--     the same way before locking the operation, the order the runtime
--     already uses (its admission holds the same locks).
-- Apart from that the bodies are the 0216 ones. Rows enqueued before this
-- migration keep the actor they were given; they expire with their deadline.

DROP FUNCTION northstar_api_operation_enqueue(UUID, UUID, UUID, BIGINT, TEXT, TEXT, TEXT, SMALLINT, JSONB, INTEGER, BIGINT, UUID);
DROP FUNCTION northstar_api_operation_cancel_pending(UUID, UUID);
DROP FUNCTION northstar_api_operation_cancel_request(UUID, UUID);

CREATE FUNCTION northstar_api_operation_enqueue(
    requested_idempotency_id UUID,
    requested_request_id UUID,
    requested_actor UUID,
    requested_policy TEXT,
    requested_kind TEXT,
    requested_target TEXT,
    requested_payload_version SMALLINT,
    requested_payload JSONB,
    requested_max_attempts INTEGER,
    requested_deadline_seconds BIGINT,
    requested_lease_token UUID,
    presented_bearer TEXT
) RETURNS SETOF api_operation_journal
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_operation_enqueue$
DECLARE
    proven_generation BIGINT;
BEGIN
    IF requested_idempotency_id IS NULL OR requested_request_id IS NULL
       OR requested_actor IS NULL OR requested_lease_token IS NULL
       OR requested_idempotency_id = '00000000-0000-0000-0000-000000000000'::UUID
       OR requested_request_id = '00000000-0000-0000-0000-000000000000'::UUID
       OR requested_actor = '00000000-0000-0000-0000-000000000000'::UUID
       OR requested_lease_token = '00000000-0000-0000-0000-000000000000'::UUID
       OR requested_policy IS NULL OR requested_kind IS NULL
       OR requested_payload_version IS NULL OR requested_payload_version < 1
       OR requested_payload IS NULL
       OR requested_max_attempts IS NULL OR requested_max_attempts NOT BETWEEN 1 AND 1000
       OR requested_deadline_seconds IS NULL
       OR requested_deadline_seconds NOT BETWEEN 1 AND 604800
       OR (requested_target IS NOT NULL
           AND pg_catalog.octet_length(requested_target) NOT BETWEEN 1 AND 4096) THEN
        RETURN;
    END IF;
    -- The actor is an enabled administrator holding a live session for this
    -- bearer; both rows stay locked until commit.
    IF NOT northstar_api_session_bind_actor(requested_actor, presented_bearer, TRUE) THEN
        RETURN;
    END IF;
    -- The generation the workers re-check is the database's, not the caller's.
    SELECT account.auth_generation INTO proven_generation
      FROM users account WHERE account.id = requested_actor;
    RETURN QUERY
    INSERT INTO api_operation_journal AS operation
        (id, request_id, idempotency_id, actor_id, actor_subject_id,
         actor_auth_generation, authorization_policy, kind, target,
         payload_version, payload, max_attempts, deadline_at)
    SELECT pg_catalog.gen_random_uuid(), reservation.request_id, reservation.id,
           requested_actor, requested_actor, proven_generation,
           kind.authorization_policy, kind.kind, requested_target,
           requested_payload_version, requested_payload, requested_max_attempts,
           pg_catalog.clock_timestamp() + requested_deadline_seconds * INTERVAL '1 second'
      FROM api_idempotency_records reservation
      JOIN api_operation_kinds kind
        ON kind.kind = requested_kind AND kind.authorization_policy = requested_policy
     WHERE reservation.id = requested_idempotency_id
       AND reservation.request_id = requested_request_id
       AND reservation.request_actor_id = requested_actor
       AND reservation.state = 'started'
       AND reservation.lease_token = requested_lease_token
       AND reservation.lease_expires_at > pg_catalog.clock_timestamp()
       AND reservation.expires_at > pg_catalog.clock_timestamp()
    RETURNING operation.*;
END;
$northstar_api_operation_enqueue$;

CREATE FUNCTION northstar_api_operation_cancel_pending(
    requested_operation UUID,
    requested_actor UUID,
    presented_bearer TEXT
) RETURNS SETOF api_operation_journal
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_operation_cancel_pending$
BEGIN
    IF requested_operation IS NULL OR requested_actor IS NULL
       OR requested_actor = '00000000-0000-0000-0000-000000000000'::UUID THEN
        RETURN;
    END IF;
    IF NOT northstar_api_session_bind_actor(requested_actor, presented_bearer, TRUE) THEN
        RETURN;
    END IF;
    PERFORM 1 FROM api_operation_journal operation
      JOIN api_operation_kinds kind ON kind.kind = operation.kind
     WHERE operation.id = requested_operation
       AND operation.status = 'pending'
       AND operation.point_of_no_return_at IS NULL
       AND kind.supports_cancel
       AND NOT EXISTS (
           SELECT 1 FROM api_operation_targets target
            WHERE target.operation_id = operation.id
              AND target.point_of_no_return_at IS NOT NULL
       )
       FOR UPDATE OF operation;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    UPDATE api_operation_targets target
       SET status = 'canceled',
           cancel_requested_at = COALESCE(target.cancel_requested_at, pg_catalog.clock_timestamp()),
           worker_id = NULL, lease_token = NULL, lease_expires_at = NULL,
           completed_at = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE target.operation_id = requested_operation AND target.status = 'pending';
    RETURN QUERY
    UPDATE api_operation_journal operation
       SET status = 'canceled',
           cancel_requested_at = COALESCE(operation.cancel_requested_at, pg_catalog.clock_timestamp()),
           cancel_requested_by = requested_actor,
           completed_at = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE operation.id = requested_operation AND operation.status = 'pending'
    RETURNING operation.*;
END;
$northstar_api_operation_cancel_pending$;

CREATE FUNCTION northstar_api_operation_cancel_request(
    requested_operation UUID,
    requested_actor UUID,
    presented_bearer TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_operation_cancel_request$
BEGIN
    IF requested_operation IS NULL OR requested_actor IS NULL
       OR requested_actor = '00000000-0000-0000-0000-000000000000'::UUID THEN
        RETURN NULL;
    END IF;
    IF NOT northstar_api_session_bind_actor(requested_actor, presented_bearer, TRUE) THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM api_operation_journal operation
      JOIN api_operation_kinds kind ON kind.kind = operation.kind
     WHERE operation.id = requested_operation
       AND operation.status = 'running'
       AND operation.point_of_no_return_at IS NULL
       AND kind.supports_cancel
       AND NOT EXISTS (
           SELECT 1 FROM api_operation_targets target
            WHERE target.operation_id = operation.id
              AND target.point_of_no_return_at IS NOT NULL
       )
       FOR UPDATE OF operation;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    UPDATE api_operation_journal operation
       SET cancel_requested_at = COALESCE(operation.cancel_requested_at, pg_catalog.clock_timestamp()),
           cancel_requested_by = COALESCE(operation.cancel_requested_by, requested_actor),
           updated_at = pg_catalog.clock_timestamp()
     WHERE operation.id = requested_operation
       AND operation.status = 'running'
       AND operation.point_of_no_return_at IS NULL;
    UPDATE api_operation_targets target
       SET status = CASE WHEN target.status = 'pending' THEN 'canceled' ELSE target.status END,
           cancel_requested_at = COALESCE(target.cancel_requested_at, pg_catalog.clock_timestamp()),
           completed_at = CASE WHEN target.status = 'pending'
               THEN pg_catalog.clock_timestamp() ELSE target.completed_at END,
           updated_at = pg_catalog.clock_timestamp()
     WHERE target.operation_id = requested_operation
       AND target.status IN ('pending', 'running')
       AND target.point_of_no_return_at IS NULL;
    RETURN TRUE;
END;
$northstar_api_operation_cancel_request$;

DO $pin_api_operation_actor_binding$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'API operation actor binding requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_api_operation_enqueue(uuid,uuid,uuid,text,text,text,int2,jsonb,int4,int8,uuid,text)',
        'northstar_api_operation_cancel_pending(uuid,uuid,text)',
        'northstar_api_operation_cancel_request(uuid,uuid,text)'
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
$pin_api_operation_actor_binding$;
