-- Move the API operation journal and its fan-out targets behind capabilities
-- (database role split, API control slice two).
--
-- Runtime enqueued, claimed, renewed, completed, failed, cancelled, expired
-- and reconciled durable operations and their targets with arbitrary SQL,
-- and could write api_operation_kinds. A caller with arbitrary runtime SQL
-- could take over or complete another worker's lease, mark an effect
-- successful without crossing its point of no return, rewrite a terminal
-- outcome, or reconcile an indeterminate operation without an administrator.
--
-- Every write and every row lock on api_operation_journal and
-- api_operation_targets now goes through one of the SECURITY DEFINER
-- capabilities below, owned by the migration role, with search_path pinned
-- and EXECUTE granted only to runtime by the capability manifest. Runtime
-- keeps SELECT on the journal, the targets and api_operation_kinds and loses
-- INSERT, UPDATE and DELETE on all three; the operation kinds are seeded by
-- migration 0058 and runtime never changed them. The command capabilities of
-- migrations 0153 and 0154 keep their own journal inserts.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an empty
-- set for a table result); a precondition failure returns FALSE (an empty set
-- for a table result, a refusal outcome for a text result).
--
-- Invariants the capabilities keep from the statements they replace:
--   * one winner per claim: operation and target claims pick a due row
--     FOR UPDATE SKIP LOCKED and lease it to the caller with a fresh token
--     chosen here; a second worker skips the locked row;
--   * the lease token fences every later write: renewal, the point of no
--     return, success, failure, retry, cancel acknowledgement and the
--     indeterminate outcome each touch only the running row holding that
--     worker and token while its lease is live;
--   * lock order is parent operation first, then target, then the actor's
--     users row FOR SHARE, as the runtime took them;
--   * an effect is authorized under the parent's lock: a committed
--     consequence, a parent past its point of no return, or an enabled
--     administrator whose authentication generation still matches, read
--     FOR SHARE; a target can cross its point of no return or succeed only
--     then, and a revoked operation fails only when that check fails;
--   * a target succeeds only after its point of no return; the parent
--     succeeds only after every target succeeded; a parent becomes
--     indeterminate only with both its own lease and the target's lease, and
--     only while no other target is running;
--   * manual reconciliation re-checks the enabled administrator under
--     FOR SHARE and resolves an operation only after every indeterminate
--     target was resolved, and to success only when every target succeeded.
--
-- Runtime keeps, by design: the payload schema of each operation kind, the
-- target identity keys and the credential scan of payloads (the database
-- also rejects secret keys through api_json_contains_secret_key); the
-- evidence note checks; retry backoff and the choice of retry time, which
-- the capability bounds to the operation's deadline; batch sizes; the audit
-- rows of every transition; and the reconciler's identity, which the caller
-- passes and the capabilities re-check.

CREATE FUNCTION northstar_api_operation_lock(
    requested_operation UUID
) RETURNS SETOF api_operation_journal
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
BEGIN
    IF requested_operation IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT operation.* FROM api_operation_journal operation
     WHERE operation.id = requested_operation
       FOR UPDATE;
END;
$$;

CREATE FUNCTION northstar_api_operation_lease_lock(
    requested_operation UUID,
    requested_worker UUID,
    requested_token UUID
) RETURNS SETOF api_operation_journal
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
BEGIN
    IF requested_operation IS NULL OR requested_worker IS NULL OR requested_token IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT operation.* FROM api_operation_journal operation
     WHERE operation.id = requested_operation
       AND operation.status = 'running'
       AND operation.worker_id = requested_worker
       AND operation.lease_token = requested_token
       AND operation.lease_expires_at > pg_catalog.clock_timestamp()
       FOR UPDATE;
END;
$$;

CREATE FUNCTION northstar_api_operation_enqueue(
    requested_idempotency_id UUID,
    requested_request_id UUID,
    requested_actor UUID,
    requested_generation BIGINT,
    requested_policy TEXT,
    requested_kind TEXT,
    requested_target TEXT,
    requested_payload_version SMALLINT,
    requested_payload JSONB,
    requested_max_attempts INTEGER,
    requested_deadline_seconds BIGINT,
    requested_lease_token UUID
) RETURNS SETOF api_operation_journal
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
BEGIN
    IF requested_idempotency_id IS NULL OR requested_request_id IS NULL
       OR requested_actor IS NULL OR requested_lease_token IS NULL
       OR requested_idempotency_id = '00000000-0000-0000-0000-000000000000'::UUID
       OR requested_request_id = '00000000-0000-0000-0000-000000000000'::UUID
       OR requested_actor = '00000000-0000-0000-0000-000000000000'::UUID
       OR requested_lease_token = '00000000-0000-0000-0000-000000000000'::UUID
       OR requested_generation IS NULL OR requested_generation < 0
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
    RETURN QUERY
    INSERT INTO api_operation_journal AS operation
        (id, request_id, idempotency_id, actor_id, actor_subject_id,
         actor_auth_generation, authorization_policy, kind, target,
         payload_version, payload, max_attempts, deadline_at)
    SELECT pg_catalog.gen_random_uuid(), reservation.request_id, reservation.id,
           requested_actor, requested_actor, requested_generation,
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
$$;

CREATE FUNCTION northstar_api_operation_claim(
    requested_worker UUID,
    requested_lease_seconds BIGINT
) RETURNS SETOF api_operation_journal
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
BEGIN
    IF requested_worker IS NULL
       OR requested_worker = '00000000-0000-0000-0000-000000000000'::UUID
       OR requested_lease_seconds IS NULL
       OR requested_lease_seconds NOT BETWEEN 5 AND 300 THEN
        RETURN;
    END IF;
    RETURN QUERY
    WITH candidate AS (
        SELECT due.id FROM api_operation_journal due
         WHERE due.cancel_requested_at IS NULL
           AND due.point_of_no_return_at IS NULL
           AND due.attempts < due.max_attempts
           AND due.deadline_at > pg_catalog.clock_timestamp()
           AND (due.authorization_policy = 'committed_consequence' OR EXISTS (
               SELECT 1 FROM users actor
                WHERE actor.id = due.actor_subject_id
                  AND actor.auth_generation = due.actor_auth_generation
                  AND actor.is_admin AND NOT actor.is_disabled
           ))
           AND (
                (due.status = 'pending' AND due.next_attempt_at <= pg_catalog.clock_timestamp())
             OR (due.status = 'running' AND due.lease_expires_at <= pg_catalog.clock_timestamp())
           )
         ORDER BY due.next_attempt_at, due.created_at, due.id
           FOR UPDATE SKIP LOCKED
         LIMIT 1
    )
    UPDATE api_operation_journal operation
       SET status = 'running', worker_id = requested_worker,
           lease_token = pg_catalog.gen_random_uuid(),
           lease_expires_at = LEAST(operation.deadline_at,
               pg_catalog.clock_timestamp() + requested_lease_seconds * INTERVAL '1 second'),
           attempts = operation.attempts + 1,
           updated_at = pg_catalog.clock_timestamp()
      FROM candidate
     WHERE operation.id = candidate.id
    RETURNING operation.*;
END;
$$;

CREATE FUNCTION northstar_api_operation_lease_renew(
    requested_operation UUID,
    requested_worker UUID,
    requested_token UUID,
    requested_lease_seconds BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
BEGIN
    IF requested_operation IS NULL OR requested_worker IS NULL OR requested_token IS NULL
       OR requested_lease_seconds IS NULL
       OR requested_lease_seconds NOT BETWEEN 5 AND 300 THEN
        RETURN NULL;
    END IF;
    UPDATE api_operation_journal operation
       SET lease_expires_at = LEAST(operation.deadline_at,
               pg_catalog.clock_timestamp() + requested_lease_seconds * INTERVAL '1 second'),
           updated_at = pg_catalog.clock_timestamp()
     WHERE operation.id = requested_operation
       AND operation.status = 'running'
       AND operation.worker_id = requested_worker
       AND operation.lease_token = requested_token
       AND operation.lease_expires_at > pg_catalog.clock_timestamp()
       AND operation.deadline_at > pg_catalog.clock_timestamp();
    RETURN FOUND;
END;
$$;

CREATE FUNCTION northstar_api_operation_point_of_no_return_mark(
    requested_operation UUID,
    requested_worker UUID,
    requested_token UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
BEGIN
    IF requested_operation IS NULL OR requested_worker IS NULL OR requested_token IS NULL THEN
        RETURN NULL;
    END IF;
    UPDATE api_operation_journal operation
       SET point_of_no_return_at = COALESCE(operation.point_of_no_return_at,
               pg_catalog.clock_timestamp()),
           updated_at = pg_catalog.clock_timestamp()
     WHERE operation.id = requested_operation
       AND operation.status = 'running'
       AND operation.worker_id = requested_worker
       AND operation.lease_token = requested_token
       AND operation.lease_expires_at > pg_catalog.clock_timestamp()
       AND operation.deadline_at > pg_catalog.clock_timestamp()
       AND operation.cancel_requested_at IS NULL
       AND operation.point_of_no_return_at IS NULL
       AND (operation.authorization_policy = 'committed_consequence' OR EXISTS (
           SELECT 1 FROM users actor
            WHERE actor.id = operation.actor_subject_id
              AND actor.auth_generation = operation.actor_auth_generation
              AND actor.is_admin AND NOT actor.is_disabled
       ));
    RETURN FOUND;
END;
$$;

CREATE FUNCTION northstar_api_operation_succeed(
    requested_operation UUID,
    requested_worker UUID,
    requested_token UUID,
    requested_result JSONB
) RETURNS SETOF api_operation_journal
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
BEGIN
    IF requested_operation IS NULL OR requested_worker IS NULL OR requested_token IS NULL
       OR requested_result IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    UPDATE api_operation_journal operation
       SET status = 'succeeded', result = requested_result, error_code = NULL,
           worker_id = NULL, lease_token = NULL, lease_expires_at = NULL,
           completed_at = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE operation.id = requested_operation
       AND operation.status = 'running'
       AND operation.worker_id = requested_worker
       AND operation.lease_token = requested_token
       AND operation.lease_expires_at > pg_catalog.clock_timestamp()
       AND operation.deadline_at > pg_catalog.clock_timestamp()
       AND (operation.point_of_no_return_at IS NOT NULL OR EXISTS (
           SELECT 1 FROM api_operation_targets any_target
            WHERE any_target.operation_id = operation.id
       ))
       AND (operation.cancel_requested_at IS NULL
            OR operation.point_of_no_return_at IS NOT NULL)
       AND NOT EXISTS (
           SELECT 1 FROM api_operation_targets target
            WHERE target.operation_id = operation.id AND target.status <> 'succeeded'
       )
    RETURNING operation.*;
END;
$$;

CREATE FUNCTION northstar_api_operation_fail(
    requested_operation UUID,
    requested_worker UUID,
    requested_token UUID,
    requested_error_code TEXT,
    requested_result JSONB
) RETURNS SETOF api_operation_journal
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
BEGIN
    IF requested_operation IS NULL OR requested_worker IS NULL OR requested_token IS NULL
       OR requested_error_code IS NULL
       OR requested_error_code !~ '^[a-z0-9_-]{1,128}$' THEN
        RETURN;
    END IF;
    PERFORM 1 FROM api_operation_journal operation
     WHERE operation.id = requested_operation
       AND operation.status = 'running'
       AND operation.worker_id = requested_worker
       AND operation.lease_token = requested_token
       AND operation.lease_expires_at > pg_catalog.clock_timestamp()
       FOR UPDATE;
    IF NOT FOUND OR EXISTS (
        SELECT 1 FROM api_operation_targets target
         WHERE target.operation_id = requested_operation AND target.status = 'running'
    ) THEN
        RETURN;
    END IF;
    UPDATE api_operation_targets target
       SET status = 'failed', error_code = requested_error_code,
           last_error_at = pg_catalog.clock_timestamp(), worker_id = NULL,
           lease_token = NULL, lease_expires_at = NULL,
           completed_at = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE target.operation_id = requested_operation AND target.status = 'pending';
    RETURN QUERY
    UPDATE api_operation_journal operation
       SET status = 'failed', result = requested_result, error_code = requested_error_code,
           last_error_at = pg_catalog.clock_timestamp(), worker_id = NULL,
           lease_token = NULL, lease_expires_at = NULL,
           completed_at = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE operation.id = requested_operation
       AND operation.status = 'running'
       AND operation.worker_id = requested_worker
       AND operation.lease_token = requested_token
       AND operation.lease_expires_at > pg_catalog.clock_timestamp()
    RETURNING operation.*;
END;
$$;

CREATE FUNCTION northstar_api_operation_retry_schedule(
    requested_operation UUID,
    requested_worker UUID,
    requested_token UUID,
    requested_error_code TEXT,
    requested_retry_at TIMESTAMPTZ
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
BEGIN
    IF requested_operation IS NULL OR requested_worker IS NULL OR requested_token IS NULL
       OR requested_error_code IS NULL
       OR requested_error_code !~ '^[a-z0-9_-]{1,128}$'
       OR requested_retry_at IS NULL THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM api_operation_journal operation
     WHERE operation.id = requested_operation
       AND operation.status = 'running'
       AND operation.worker_id = requested_worker
       AND operation.lease_token = requested_token
       AND operation.lease_expires_at > pg_catalog.clock_timestamp()
       FOR UPDATE;
    IF NOT FOUND OR EXISTS (
        SELECT 1 FROM api_operation_targets target
         WHERE target.operation_id = requested_operation
           AND target.status IN ('pending', 'running')
    ) THEN
        RETURN FALSE;
    END IF;
    UPDATE api_operation_journal operation
       SET status = 'pending', error_code = requested_error_code,
           last_error_at = pg_catalog.clock_timestamp(),
           next_attempt_at = requested_retry_at, worker_id = NULL,
           lease_token = NULL, lease_expires_at = NULL,
           updated_at = pg_catalog.clock_timestamp()
     WHERE operation.id = requested_operation
       AND operation.status = 'running'
       AND operation.worker_id = requested_worker
       AND operation.lease_token = requested_token
       AND operation.lease_expires_at > pg_catalog.clock_timestamp()
       AND operation.attempts < operation.max_attempts
       AND requested_retry_at < operation.deadline_at
       AND (operation.cancel_requested_at IS NULL
            OR operation.point_of_no_return_at IS NOT NULL);
    RETURN FOUND;
END;
$$;

CREATE FUNCTION northstar_api_operation_cancel_pending(
    requested_operation UUID,
    requested_canceled_by UUID
) RETURNS SETOF api_operation_journal
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
BEGIN
    IF requested_operation IS NULL OR requested_canceled_by IS NULL
       OR requested_canceled_by = '00000000-0000-0000-0000-000000000000'::UUID THEN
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
           cancel_requested_by = requested_canceled_by,
           completed_at = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE operation.id = requested_operation AND operation.status = 'pending'
    RETURNING operation.*;
END;
$$;

CREATE FUNCTION northstar_api_operation_cancel_request(
    requested_operation UUID,
    requested_canceled_by UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
BEGIN
    IF requested_operation IS NULL OR requested_canceled_by IS NULL
       OR requested_canceled_by = '00000000-0000-0000-0000-000000000000'::UUID THEN
        RETURN NULL;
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
           cancel_requested_by = COALESCE(operation.cancel_requested_by, requested_canceled_by),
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
$$;

CREATE FUNCTION northstar_api_operation_cancel_acknowledge(
    requested_operation UUID,
    requested_worker UUID,
    requested_token UUID
) RETURNS SETOF api_operation_journal
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
BEGIN
    IF requested_operation IS NULL OR requested_worker IS NULL OR requested_token IS NULL THEN
        RETURN;
    END IF;
    PERFORM 1 FROM api_operation_journal operation
     WHERE operation.id = requested_operation
       AND operation.status = 'running'
       AND operation.worker_id = requested_worker
       AND operation.lease_token = requested_token
       AND operation.lease_expires_at > pg_catalog.clock_timestamp()
       AND operation.cancel_requested_at IS NOT NULL
       AND operation.point_of_no_return_at IS NULL
       FOR UPDATE;
    IF NOT FOUND OR EXISTS (
        SELECT 1 FROM api_operation_targets target
         WHERE target.operation_id = requested_operation AND target.status = 'running'
    ) THEN
        RETURN;
    END IF;
    UPDATE api_operation_targets target
       SET status = 'canceled',
           cancel_requested_at = COALESCE(target.cancel_requested_at, pg_catalog.clock_timestamp()),
           completed_at = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE target.operation_id = requested_operation AND target.status = 'pending';
    RETURN QUERY
    UPDATE api_operation_journal operation
       SET status = 'canceled', worker_id = NULL, lease_token = NULL,
           lease_expires_at = NULL, completed_at = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE operation.id = requested_operation
       AND operation.status = 'running'
       AND operation.worker_id = requested_worker
       AND operation.lease_token = requested_token
       AND operation.lease_expires_at > pg_catalog.clock_timestamp()
       AND operation.cancel_requested_at IS NOT NULL
       AND operation.point_of_no_return_at IS NULL
    RETURNING operation.*;
END;
$$;

CREATE FUNCTION northstar_api_operation_cancel_finalize(
    requested_operation UUID
) RETURNS SETOF api_operation_journal
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
BEGIN
    IF requested_operation IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    UPDATE api_operation_journal operation
       SET status = 'canceled', worker_id = NULL, lease_token = NULL,
           lease_expires_at = NULL, completed_at = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE operation.id = requested_operation
       AND operation.status = 'running'
       AND operation.cancel_requested_at IS NOT NULL
       AND operation.point_of_no_return_at IS NULL
       AND NOT EXISTS (
           SELECT 1 FROM api_operation_targets target
            WHERE target.operation_id = operation.id
              AND target.status IN ('pending', 'running')
       )
    RETURNING operation.*;
END;
$$;

CREATE FUNCTION northstar_api_operation_authorization_revoke(
    requested_operation UUID
) RETURNS SETOF api_operation_journal
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
DECLARE
    locked_actor UUID;
    locked_generation BIGINT;
BEGIN
    IF requested_operation IS NULL THEN
        RETURN;
    END IF;
    SELECT operation.actor_subject_id, operation.actor_auth_generation
      INTO locked_actor, locked_generation
      FROM api_operation_journal operation
     WHERE operation.id = requested_operation
       AND operation.authorization_policy = 'reauthorize_until_effect'
       AND operation.status IN ('pending', 'running')
       AND operation.point_of_no_return_at IS NULL
       FOR UPDATE;
    IF NOT FOUND OR EXISTS (
        SELECT 1 FROM api_operation_targets target
         WHERE target.operation_id = requested_operation AND target.status = 'running'
    ) THEN
        RETURN;
    END IF;
    -- The revocation holds only if the actor is still unauthorized on the
    -- row version this transaction locks, the lock the runtime took.
    IF EXISTS (
        SELECT 1 FROM users actor
         WHERE actor.id = locked_actor
           AND actor.auth_generation = locked_generation
           AND actor.is_admin AND NOT actor.is_disabled
           FOR SHARE
    ) THEN
        RETURN;
    END IF;
    UPDATE api_operation_targets target
       SET status = 'failed', error_code = 'authorization_revoked',
           last_error_at = pg_catalog.clock_timestamp(),
           completed_at = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE target.operation_id = requested_operation AND target.status = 'pending';
    RETURN QUERY
    UPDATE api_operation_journal operation
       SET status = 'failed', error_code = 'authorization_revoked',
           last_error_at = pg_catalog.clock_timestamp(), worker_id = NULL,
           lease_token = NULL, lease_expires_at = NULL,
           completed_at = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE operation.id = requested_operation
       AND operation.status IN ('pending', 'running')
       AND operation.point_of_no_return_at IS NULL
    RETURNING operation.*;
END;
$$;

CREATE FUNCTION northstar_api_operations_reject_revoked(
    requested_limit BIGINT
) RETURNS SETOF api_operation_journal
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
DECLARE
    revoked_id UUID;
BEGIN
    IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 1000 THEN
        RETURN;
    END IF;
    FOR revoked_id IN
        SELECT operation.id FROM api_operation_journal operation
         WHERE operation.authorization_policy = 'reauthorize_until_effect'
           AND operation.status IN ('pending', 'running')
           AND operation.point_of_no_return_at IS NULL
           AND (operation.status = 'pending'
                OR operation.lease_expires_at <= pg_catalog.clock_timestamp())
           AND NOT EXISTS (
               SELECT 1 FROM users actor
                WHERE actor.id = operation.actor_subject_id
                  AND actor.auth_generation = operation.actor_auth_generation
                  AND actor.is_admin AND NOT actor.is_disabled
           )
           AND NOT EXISTS (
               SELECT 1 FROM api_operation_targets target
                WHERE target.operation_id = operation.id AND target.status = 'running'
                  AND target.lease_expires_at > pg_catalog.clock_timestamp()
           )
         ORDER BY operation.created_at, operation.id
           FOR UPDATE OF operation SKIP LOCKED
         LIMIT requested_limit
    LOOP
        RETURN QUERY
        SELECT revoked.* FROM northstar_api_operation_authorization_revoke(revoked_id) revoked;
    END LOOP;
END;
$$;

CREATE FUNCTION northstar_api_operations_expire_exhausted(
    requested_limit BIGINT
) RETURNS SETOF api_operation_journal
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
DECLARE
    expired_id UUID;
    locked_point_of_no_return TIMESTAMPTZ;
    locked_cancel_requested_at TIMESTAMPTZ;
    target_point_of_no_return TIMESTAMPTZ;
    expiry_status TEXT;
    expiry_error_code TEXT;
BEGIN
    IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 1000 THEN
        RETURN;
    END IF;
    FOR expired_id IN
        SELECT operation.id FROM api_operation_journal operation
         WHERE operation.status IN ('pending', 'running')
           AND (
                operation.deadline_at <= pg_catalog.clock_timestamp()
             OR (operation.attempts >= operation.max_attempts AND
                 (operation.status = 'pending'
                  OR operation.lease_expires_at <= pg_catalog.clock_timestamp()))
             OR (operation.status = 'running' AND operation.point_of_no_return_at IS NOT NULL
                 AND operation.lease_expires_at <= pg_catalog.clock_timestamp())
             OR (operation.status = 'running' AND operation.cancel_requested_at IS NOT NULL
                 AND operation.lease_expires_at <= pg_catalog.clock_timestamp())
             OR EXISTS (
                 SELECT 1 FROM api_operation_targets expired_target
                  WHERE expired_target.operation_id = operation.id
                    AND expired_target.status = 'running'
                    AND expired_target.point_of_no_return_at IS NOT NULL
                    AND (expired_target.lease_expires_at <= pg_catalog.clock_timestamp()
                         OR expired_target.deadline_at <= pg_catalog.clock_timestamp())
             )
           )
           AND NOT EXISTS (
               SELECT 1 FROM api_operation_targets target
                WHERE target.operation_id = operation.id AND target.status = 'running'
                  AND target.lease_expires_at > pg_catalog.clock_timestamp()
           )
         ORDER BY operation.deadline_at, operation.id
           FOR UPDATE SKIP LOCKED
         LIMIT requested_limit
    LOOP
        SELECT operation.point_of_no_return_at, operation.cancel_requested_at
          INTO locked_point_of_no_return, locked_cancel_requested_at
          FROM api_operation_journal operation
         WHERE operation.id = expired_id
           FOR UPDATE;
        SELECT pg_catalog.min(target.point_of_no_return_at)
          INTO target_point_of_no_return
          FROM api_operation_targets target
         WHERE target.operation_id = expired_id
           AND target.status IN ('running', 'indeterminate')
           AND target.point_of_no_return_at IS NOT NULL;
        IF locked_point_of_no_return IS NOT NULL OR target_point_of_no_return IS NOT NULL THEN
            expiry_status := 'indeterminate';
            expiry_error_code := 'worker_lost_after_point_of_no_return';
            UPDATE api_operation_targets target
               SET status = CASE WHEN target.point_of_no_return_at IS NOT NULL
                                 THEN 'indeterminate' ELSE 'failed' END,
                   error_code = CASE WHEN target.point_of_no_return_at IS NOT NULL
                                     THEN 'worker_lost_after_point_of_no_return'
                                     ELSE 'parent_outcome_indeterminate' END,
                   last_error_at = pg_catalog.clock_timestamp(), worker_id = NULL,
                   lease_token = NULL, lease_expires_at = NULL,
                   completed_at = pg_catalog.clock_timestamp(),
                   updated_at = pg_catalog.clock_timestamp()
             WHERE target.operation_id = expired_id
               AND target.status IN ('pending', 'running');
        ELSIF locked_cancel_requested_at IS NOT NULL THEN
            expiry_status := 'canceled';
            expiry_error_code := NULL;
            UPDATE api_operation_targets target
               SET status = 'canceled',
                   cancel_requested_at = COALESCE(target.cancel_requested_at,
                       pg_catalog.clock_timestamp()),
                   worker_id = NULL, lease_token = NULL, lease_expires_at = NULL,
                   completed_at = pg_catalog.clock_timestamp(),
                   updated_at = pg_catalog.clock_timestamp()
             WHERE target.operation_id = expired_id
               AND target.status IN ('pending', 'running');
        ELSE
            expiry_status := 'failed';
            expiry_error_code := 'operation_deadline_or_attempts_exhausted';
            UPDATE api_operation_targets target
               SET status = 'failed',
                   error_code = 'operation_deadline_or_attempts_exhausted',
                   last_error_at = pg_catalog.clock_timestamp(), worker_id = NULL,
                   lease_token = NULL, lease_expires_at = NULL,
                   completed_at = pg_catalog.clock_timestamp(),
                   updated_at = pg_catalog.clock_timestamp()
             WHERE target.operation_id = expired_id
               AND target.status IN ('pending', 'running');
        END IF;
        RETURN QUERY
        UPDATE api_operation_journal operation
           SET status = expiry_status, error_code = expiry_error_code,
               last_error_at = pg_catalog.clock_timestamp(), worker_id = NULL,
               lease_token = NULL, lease_expires_at = NULL,
               point_of_no_return_at = CASE WHEN expiry_status = 'indeterminate'
                   THEN COALESCE(operation.point_of_no_return_at, target_point_of_no_return,
                                 pg_catalog.clock_timestamp())
                   ELSE operation.point_of_no_return_at END,
               completed_at = pg_catalog.clock_timestamp(),
               updated_at = pg_catalog.clock_timestamp()
         WHERE operation.id = expired_id
           AND operation.status IN ('pending', 'running')
        RETURNING operation.*;
    END LOOP;
END;
$$;

CREATE FUNCTION northstar_api_operation_reconcile(
    requested_operation UUID,
    requested_reconciler UUID,
    requested_generation BIGINT,
    requested_succeeded BOOLEAN,
    requested_result JSONB,
    requested_error_code TEXT
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
DECLARE
    locked_status TEXT;
    indeterminate_count BIGINT;
    not_succeeded_count BIGINT;
BEGIN
    IF requested_operation IS NULL OR requested_reconciler IS NULL
       OR requested_reconciler = '00000000-0000-0000-0000-000000000000'::UUID
       OR requested_generation IS NULL OR requested_generation < 0
       OR requested_succeeded IS NULL
       OR (requested_succeeded AND requested_error_code IS NOT NULL)
       OR (NOT requested_succeeded AND (requested_result IS NOT NULL
           OR requested_error_code IS NULL
           OR requested_error_code !~ '^[a-z0-9_-]{1,128}$')) THEN
        RETURN NULL;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM users reconciler
         WHERE reconciler.id = requested_reconciler
           AND reconciler.auth_generation = requested_generation
           AND reconciler.is_admin AND NOT reconciler.is_disabled
           FOR SHARE
    ) THEN
        RETURN 'not_found';
    END IF;
    SELECT operation.status INTO locked_status
      FROM api_operation_journal operation
     WHERE operation.id = requested_operation
       FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'not_found';
    END IF;
    IF locked_status <> 'indeterminate' THEN
        RETURN 'not_indeterminate';
    END IF;
    SELECT pg_catalog.count(*) FILTER (WHERE target.status = 'indeterminate'),
           pg_catalog.count(*) FILTER (WHERE target.status <> 'succeeded')
      INTO indeterminate_count, not_succeeded_count
      FROM api_operation_targets target
     WHERE target.operation_id = requested_operation;
    IF indeterminate_count <> 0 THEN
        RETURN 'indeterminate_targets_remain';
    END IF;
    IF requested_succeeded AND not_succeeded_count <> 0 THEN
        RETURN 'targets_prevent_success';
    END IF;
    UPDATE api_operation_journal operation
       SET status = CASE WHEN requested_succeeded THEN 'succeeded' ELSE 'failed' END,
           result = requested_result, error_code = requested_error_code,
           last_error_at = CASE WHEN requested_succeeded THEN operation.last_error_at
               ELSE pg_catalog.clock_timestamp() END,
           updated_at = pg_catalog.clock_timestamp()
     WHERE operation.id = requested_operation AND operation.status = 'indeterminate';
    RETURN CASE WHEN requested_succeeded THEN 'succeeded' ELSE 'failed' END;
END;
$$;

CREATE FUNCTION northstar_api_operation_target_enqueue(
    requested_operation UUID,
    requested_target_key TEXT,
    requested_ordinal BIGINT,
    requested_payload JSONB,
    requested_max_attempts INTEGER,
    requested_deadline_seconds BIGINT
) RETURNS SETOF api_operation_targets
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
DECLARE
    locked_deadline TIMESTAMPTZ;
BEGIN
    IF requested_operation IS NULL OR requested_target_key IS NULL
       OR pg_catalog.octet_length(requested_target_key) NOT BETWEEN 1 AND 4096
       OR requested_ordinal IS NULL OR requested_ordinal < 0
       OR requested_payload IS NULL
       OR requested_max_attempts IS NULL OR requested_max_attempts NOT BETWEEN 1 AND 1000
       OR requested_deadline_seconds IS NULL
       OR requested_deadline_seconds NOT BETWEEN 1 AND 604800 THEN
        RETURN;
    END IF;
    SELECT operation.deadline_at INTO locked_deadline
      FROM api_operation_journal operation
      JOIN api_operation_kinds kind ON kind.kind = operation.kind
     WHERE operation.id = requested_operation
       AND operation.status IN ('pending', 'running')
       AND operation.cancel_requested_at IS NULL
       AND operation.point_of_no_return_at IS NULL
       AND operation.deadline_at > pg_catalog.clock_timestamp()
       AND kind.supports_targets
       FOR UPDATE OF operation;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    RETURN QUERY
    INSERT INTO api_operation_targets AS target
        (id, operation_id, target_key, ordinal, payload, max_attempts, deadline_at)
    VALUES (pg_catalog.gen_random_uuid(), requested_operation, requested_target_key,
            requested_ordinal, requested_payload, requested_max_attempts,
            LEAST(locked_deadline,
                  pg_catalog.clock_timestamp() + requested_deadline_seconds * INTERVAL '1 second'))
    ON CONFLICT (operation_id, target_key) DO UPDATE
       SET target_key = EXCLUDED.target_key
     WHERE target.ordinal = EXCLUDED.ordinal
       AND target.payload = EXCLUDED.payload
       AND target.max_attempts = EXCLUDED.max_attempts
    RETURNING target.*;
END;
$$;

CREATE FUNCTION northstar_api_operation_target_claim(
    requested_operation UUID,
    requested_worker UUID,
    requested_lease_seconds BIGINT
) RETURNS SETOF api_operation_targets
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
DECLARE
    effect_authorized BOOLEAN;
BEGIN
    IF requested_operation IS NULL OR requested_worker IS NULL
       OR requested_worker = '00000000-0000-0000-0000-000000000000'::UUID
       OR requested_lease_seconds IS NULL
       OR requested_lease_seconds NOT BETWEEN 5 AND 300 THEN
        RETURN;
    END IF;
    SELECT (operation.authorization_policy = 'committed_consequence'
            OR operation.point_of_no_return_at IS NOT NULL OR EXISTS (
               SELECT 1 FROM users actor
                WHERE actor.id = operation.actor_subject_id
                  AND actor.auth_generation = operation.actor_auth_generation
                  AND actor.is_admin AND NOT actor.is_disabled
            ))
      INTO effect_authorized
      FROM api_operation_journal operation
     WHERE operation.id = requested_operation
       AND operation.status = 'running'
       AND operation.cancel_requested_at IS NULL
       AND operation.lease_expires_at > pg_catalog.clock_timestamp()
       AND operation.deadline_at > pg_catalog.clock_timestamp()
       FOR UPDATE OF operation;
    IF NOT FOUND OR NOT effect_authorized THEN
        RETURN;
    END IF;
    RETURN QUERY
    WITH candidate AS (
        SELECT due.id FROM api_operation_targets due
         WHERE due.operation_id = requested_operation
           AND due.cancel_requested_at IS NULL
           AND due.point_of_no_return_at IS NULL
           AND due.attempts < due.max_attempts
           AND due.deadline_at > pg_catalog.clock_timestamp()
           AND (
                (due.status = 'pending' AND due.next_attempt_at <= pg_catalog.clock_timestamp())
             OR (due.status = 'running' AND due.lease_expires_at <= pg_catalog.clock_timestamp())
           )
         ORDER BY due.next_attempt_at, due.ordinal, due.id
           FOR UPDATE OF due SKIP LOCKED
         LIMIT 1
    )
    UPDATE api_operation_targets target
       SET status = 'running', worker_id = requested_worker,
           lease_token = pg_catalog.gen_random_uuid(),
           lease_expires_at = LEAST(target.deadline_at,
               pg_catalog.clock_timestamp() + requested_lease_seconds * INTERVAL '1 second'),
           attempts = target.attempts + 1,
           updated_at = pg_catalog.clock_timestamp()
      FROM candidate
     WHERE target.id = candidate.id
    RETURNING target.*;
END;
$$;

CREATE FUNCTION northstar_api_operation_target_parent_lock(
    requested_target UUID
) RETURNS SETOF api_operation_journal
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
BEGIN
    IF requested_target IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT operation.* FROM api_operation_journal operation
      JOIN api_operation_targets target ON target.operation_id = operation.id
     WHERE target.id = requested_target
       AND operation.status = 'running'
       AND operation.lease_expires_at > pg_catalog.clock_timestamp()
       AND operation.deadline_at > pg_catalog.clock_timestamp()
       FOR UPDATE OF operation;
END;
$$;

CREATE FUNCTION northstar_api_operation_target_lease_lock(
    requested_target UUID,
    requested_operation UUID,
    requested_worker UUID,
    requested_token UUID
) RETURNS SETOF api_operation_targets
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
BEGIN
    IF requested_target IS NULL OR requested_operation IS NULL
       OR requested_worker IS NULL OR requested_token IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT target.* FROM api_operation_targets target
     WHERE target.id = requested_target
       AND target.operation_id = requested_operation
       AND target.status = 'running'
       AND target.worker_id = requested_worker
       AND target.lease_token = requested_token
       AND target.lease_expires_at > pg_catalog.clock_timestamp()
       AND target.deadline_at > pg_catalog.clock_timestamp()
       FOR UPDATE;
END;
$$;

CREATE FUNCTION northstar_api_operation_target_lease_renew(
    requested_target UUID,
    requested_worker UUID,
    requested_token UUID,
    requested_lease_seconds BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
BEGIN
    IF requested_target IS NULL OR requested_worker IS NULL OR requested_token IS NULL
       OR requested_lease_seconds IS NULL
       OR requested_lease_seconds NOT BETWEEN 5 AND 300 THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM northstar_api_operation_target_parent_lock(requested_target);
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    UPDATE api_operation_targets target
       SET lease_expires_at = LEAST(target.deadline_at,
               pg_catalog.clock_timestamp() + requested_lease_seconds * INTERVAL '1 second'),
           updated_at = pg_catalog.clock_timestamp()
     WHERE target.id = requested_target
       AND target.status = 'running'
       AND target.worker_id = requested_worker
       AND target.lease_token = requested_token
       AND target.lease_expires_at > pg_catalog.clock_timestamp()
       AND target.deadline_at > pg_catalog.clock_timestamp();
    RETURN FOUND;
END;
$$;

CREATE FUNCTION northstar_api_operation_target_point_of_no_return_mark(
    requested_target UUID,
    requested_worker UUID,
    requested_token UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
DECLARE
    parent api_operation_journal%ROWTYPE;
BEGIN
    IF requested_target IS NULL OR requested_worker IS NULL OR requested_token IS NULL THEN
        RETURN NULL;
    END IF;
    SELECT * INTO parent FROM northstar_api_operation_target_parent_lock(requested_target);
    IF NOT FOUND OR parent.cancel_requested_at IS NOT NULL THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM northstar_api_operation_target_lease_lock(
        requested_target, parent.id, requested_worker, requested_token) leased
     WHERE leased.cancel_requested_at IS NULL AND leased.point_of_no_return_at IS NULL;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    IF NOT (parent.authorization_policy = 'committed_consequence'
            OR parent.point_of_no_return_at IS NOT NULL OR EXISTS (
               SELECT 1 FROM users actor
                WHERE actor.id = parent.actor_subject_id
                  AND actor.auth_generation = parent.actor_auth_generation
                  AND actor.is_admin AND NOT actor.is_disabled
                  FOR SHARE
            )) THEN
        RETURN FALSE;
    END IF;
    UPDATE api_operation_targets target
       SET point_of_no_return_at = COALESCE(target.point_of_no_return_at,
               pg_catalog.clock_timestamp()),
           updated_at = pg_catalog.clock_timestamp()
     WHERE target.id = requested_target
       AND target.status = 'running'
       AND target.worker_id = requested_worker
       AND target.lease_token = requested_token
       AND target.lease_expires_at > pg_catalog.clock_timestamp()
       AND target.deadline_at > pg_catalog.clock_timestamp()
       AND target.cancel_requested_at IS NULL
       AND target.point_of_no_return_at IS NULL;
    RETURN FOUND;
END;
$$;

CREATE FUNCTION northstar_api_operation_target_succeed(
    requested_target UUID,
    requested_worker UUID,
    requested_token UUID,
    requested_result JSONB
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
DECLARE
    parent api_operation_journal%ROWTYPE;
BEGIN
    IF requested_target IS NULL OR requested_worker IS NULL OR requested_token IS NULL
       OR requested_result IS NULL THEN
        RETURN NULL;
    END IF;
    SELECT * INTO parent FROM northstar_api_operation_target_parent_lock(requested_target);
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM northstar_api_operation_target_lease_lock(
        requested_target, parent.id, requested_worker, requested_token) leased
     WHERE leased.point_of_no_return_at IS NOT NULL;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    IF NOT (parent.authorization_policy = 'committed_consequence'
            OR parent.point_of_no_return_at IS NOT NULL OR EXISTS (
               SELECT 1 FROM users actor
                WHERE actor.id = parent.actor_subject_id
                  AND actor.auth_generation = parent.actor_auth_generation
                  AND actor.is_admin AND NOT actor.is_disabled
                  FOR SHARE
            )) THEN
        RETURN FALSE;
    END IF;
    UPDATE api_operation_targets target
       SET status = 'succeeded', result = requested_result, error_code = NULL,
           worker_id = NULL, lease_token = NULL, lease_expires_at = NULL,
           completed_at = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE target.id = requested_target
       AND target.status = 'running'
       AND target.worker_id = requested_worker
       AND target.lease_token = requested_token
       AND target.lease_expires_at > pg_catalog.clock_timestamp()
       AND target.deadline_at > pg_catalog.clock_timestamp()
       AND target.point_of_no_return_at IS NOT NULL;
    RETURN FOUND;
END;
$$;

CREATE FUNCTION northstar_api_operation_target_mark_indeterminate(
    requested_operation UUID,
    requested_operation_worker UUID,
    requested_operation_token UUID,
    requested_target UUID,
    requested_target_worker UUID,
    requested_target_token UUID,
    requested_error_code TEXT,
    requested_result JSONB
) RETURNS SETOF api_operation_journal
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
DECLARE
    parent api_operation_journal%ROWTYPE;
    target_point_of_no_return TIMESTAMPTZ;
BEGIN
    IF requested_operation IS NULL OR requested_operation_worker IS NULL
       OR requested_operation_token IS NULL OR requested_target IS NULL
       OR requested_target_worker IS NULL OR requested_target_token IS NULL
       OR requested_error_code IS NULL
       OR requested_error_code !~ '^[a-z0-9_-]{1,128}$' THEN
        RETURN;
    END IF;
    -- Both leases are required: the parent's own token, never the target's,
    -- fences the journal row, so a stale target worker cannot end the parent.
    PERFORM 1 FROM northstar_api_operation_lease_lock(
        requested_operation, requested_operation_worker, requested_operation_token);
    IF NOT FOUND THEN
        RETURN;
    END IF;
    SELECT * INTO parent FROM northstar_api_operation_target_parent_lock(requested_target);
    IF NOT FOUND OR parent.id <> requested_operation THEN
        RETURN;
    END IF;
    SELECT leased.point_of_no_return_at INTO target_point_of_no_return
      FROM northstar_api_operation_target_lease_lock(
          requested_target, parent.id, requested_target_worker, requested_target_token) leased;
    IF NOT FOUND OR target_point_of_no_return IS NULL OR EXISTS (
        SELECT 1 FROM api_operation_targets other
         WHERE other.operation_id = parent.id AND other.id <> requested_target
           AND other.status = 'running'
    ) THEN
        RETURN;
    END IF;
    UPDATE api_operation_targets target
       SET status = 'indeterminate', result = requested_result,
           error_code = requested_error_code,
           last_error_at = pg_catalog.clock_timestamp(), worker_id = NULL,
           lease_token = NULL, lease_expires_at = NULL,
           completed_at = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE target.id = requested_target
       AND target.status = 'running'
       AND target.worker_id = requested_target_worker
       AND target.lease_token = requested_target_token
       AND target.lease_expires_at > pg_catalog.clock_timestamp()
       AND target.deadline_at > pg_catalog.clock_timestamp()
       AND target.point_of_no_return_at IS NOT NULL;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    UPDATE api_operation_targets target
       SET status = 'failed', error_code = 'parent_outcome_indeterminate',
           last_error_at = pg_catalog.clock_timestamp(), worker_id = NULL,
           lease_token = NULL, lease_expires_at = NULL,
           completed_at = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE target.operation_id = parent.id AND target.status = 'pending';
    RETURN QUERY
    UPDATE api_operation_journal operation
       SET status = 'indeterminate', result = requested_result,
           error_code = requested_error_code,
           last_error_at = pg_catalog.clock_timestamp(), worker_id = NULL,
           lease_token = NULL, lease_expires_at = NULL,
           point_of_no_return_at = COALESCE(operation.point_of_no_return_at,
               target_point_of_no_return),
           completed_at = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE operation.id = parent.id
       AND operation.status = 'running'
       AND operation.worker_id = requested_operation_worker
       AND operation.lease_token = requested_operation_token
       AND operation.lease_expires_at > pg_catalog.clock_timestamp()
    RETURNING operation.*;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'parent operation lease changed while recording indeterminate effect';
    END IF;
END;
$$;

CREATE FUNCTION northstar_api_operation_target_cancel_acknowledge(
    requested_target UUID,
    requested_worker UUID,
    requested_token UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
BEGIN
    IF requested_target IS NULL OR requested_worker IS NULL OR requested_token IS NULL THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM northstar_api_operation_target_parent_lock(requested_target);
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    UPDATE api_operation_targets target
       SET status = 'canceled', worker_id = NULL, lease_token = NULL,
           lease_expires_at = NULL, completed_at = pg_catalog.clock_timestamp(),
           updated_at = pg_catalog.clock_timestamp()
     WHERE target.id = requested_target
       AND target.status = 'running'
       AND target.worker_id = requested_worker
       AND target.lease_token = requested_token
       AND target.lease_expires_at > pg_catalog.clock_timestamp()
       AND target.cancel_requested_at IS NOT NULL
       AND target.point_of_no_return_at IS NULL;
    RETURN FOUND;
END;
$$;

CREATE FUNCTION northstar_api_operation_target_reconcile(
    requested_target UUID,
    requested_reconciler UUID,
    requested_generation BIGINT,
    requested_succeeded BOOLEAN,
    requested_result JSONB,
    requested_error_code TEXT
) RETURNS TABLE(outcome TEXT, parent_id UUID, parent_request_id UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $$
DECLARE
    locked_parent UUID;
    locked_request UUID;
BEGIN
    IF requested_target IS NULL OR requested_reconciler IS NULL
       OR requested_reconciler = '00000000-0000-0000-0000-000000000000'::UUID
       OR requested_generation IS NULL OR requested_generation < 0
       OR requested_succeeded IS NULL
       OR (requested_succeeded AND requested_error_code IS NOT NULL)
       OR (NOT requested_succeeded AND (requested_result IS NOT NULL
           OR requested_error_code IS NULL
           OR requested_error_code !~ '^[a-z0-9_-]{1,128}$')) THEN
        RETURN;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM users reconciler
         WHERE reconciler.id = requested_reconciler
           AND reconciler.auth_generation = requested_generation
           AND reconciler.is_admin AND NOT reconciler.is_disabled
           FOR SHARE
    ) THEN
        RETURN QUERY SELECT 'not_found'::TEXT, NULL::UUID, NULL::UUID;
        RETURN;
    END IF;
    SELECT operation.id, operation.request_id INTO locked_parent, locked_request
      FROM api_operation_journal operation
      JOIN api_operation_targets target ON target.operation_id = operation.id
     WHERE target.id = requested_target
       FOR UPDATE OF operation;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'not_found'::TEXT, NULL::UUID, NULL::UUID;
        RETURN;
    END IF;
    UPDATE api_operation_targets target
       SET status = CASE WHEN requested_succeeded THEN 'succeeded' ELSE 'failed' END,
           result = requested_result, error_code = requested_error_code,
           last_error_at = CASE WHEN requested_succeeded THEN target.last_error_at
               ELSE pg_catalog.clock_timestamp() END,
           updated_at = pg_catalog.clock_timestamp()
     WHERE target.id = requested_target AND target.status = 'indeterminate';
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'not_indeterminate'::TEXT, locked_parent, locked_request;
        RETURN;
    END IF;
    RETURN QUERY SELECT
        CASE WHEN requested_succeeded THEN 'succeeded' ELSE 'failed' END,
        locked_parent, locked_request;
END;
$$;

DO $pin_api_operation_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'API operation capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_api_operation_lock(uuid)',
        'northstar_api_operation_lease_lock(uuid,uuid,uuid)',
        'northstar_api_operation_enqueue(uuid,uuid,uuid,int8,text,text,text,int2,jsonb,int4,int8,uuid)',
        'northstar_api_operation_claim(uuid,int8)',
        'northstar_api_operation_lease_renew(uuid,uuid,uuid,int8)',
        'northstar_api_operation_point_of_no_return_mark(uuid,uuid,uuid)',
        'northstar_api_operation_succeed(uuid,uuid,uuid,jsonb)',
        'northstar_api_operation_fail(uuid,uuid,uuid,text,jsonb)',
        'northstar_api_operation_retry_schedule(uuid,uuid,uuid,text,timestamptz)',
        'northstar_api_operation_cancel_pending(uuid,uuid)',
        'northstar_api_operation_cancel_request(uuid,uuid)',
        'northstar_api_operation_cancel_acknowledge(uuid,uuid,uuid)',
        'northstar_api_operation_cancel_finalize(uuid)',
        'northstar_api_operation_authorization_revoke(uuid)',
        'northstar_api_operations_reject_revoked(int8)',
        'northstar_api_operations_expire_exhausted(int8)',
        'northstar_api_operation_reconcile(uuid,uuid,int8,bool,jsonb,text)',
        'northstar_api_operation_target_enqueue(uuid,text,int8,jsonb,int4,int8)',
        'northstar_api_operation_target_claim(uuid,uuid,int8)',
        'northstar_api_operation_target_parent_lock(uuid)',
        'northstar_api_operation_target_lease_lock(uuid,uuid,uuid,uuid)',
        'northstar_api_operation_target_lease_renew(uuid,uuid,uuid,int8)',
        'northstar_api_operation_target_point_of_no_return_mark(uuid,uuid,uuid)',
        'northstar_api_operation_target_succeed(uuid,uuid,uuid,jsonb)',
        'northstar_api_operation_target_mark_indeterminate(uuid,uuid,uuid,uuid,uuid,uuid,text,jsonb)',
        'northstar_api_operation_target_cancel_acknowledge(uuid,uuid,uuid)',
        'northstar_api_operation_target_reconcile(uuid,uuid,int8,bool,jsonb,text)'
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
$pin_api_operation_capabilities$;
