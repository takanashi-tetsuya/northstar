-- Bind the remaining REST administrator capabilities to the caller's own API
-- session bearer (ARCH-DB-ROLE, administrator actor slice two).
--
-- Migration 0236 bound ten REST administrator and owner capabilities to the
-- actor's bearer through the private helper northstar_api_session_bind_actor.
-- Six more capabilities that a REST request reaches still compared only the
-- actor the caller passed (migrations 0177, 0208, 0216 and 0227), and three
-- compared the bearer's SHA-256 digest (baseline, 0113 and 0170). Runtime can
-- read every administrator's id and generation from users and every
-- session's digest from api_sessions, so neither stopped arbitrary runtime
-- SQL from acting in an administrator's name.
--
-- The six actor-only capabilities are dropped and recreated with a trailing
-- bearer argument and call the 0236 helper, which hashes the bearer, locks
-- the actor FOR KEY SHARE while it is an enabled administrator and the
-- matching live session FOR SHARE until commit. The three digest-bound
-- capabilities take the bearer in place of the digest argument and hash it
-- themselves; their existing users and api_sessions row locks are unchanged.
-- Apart from that the bodies are the previous ones.
--
-- The five administrator SHARE barriers of migrations 0201, 0202 and 0208
-- have no runtime caller: only other capabilities, which run as their owner,
-- call them. The capability manifest now lists them as private, so exact
-- grant reconciliation removes the runtime's EXECUTE; this migration does not
-- change them.

DROP FUNCTION northstar_invitation_create(UUID, UUID, BYTEA, TEXT, INTEGER, INTEGER, UUID);
DROP FUNCTION northstar_invitation_revoke(UUID, UUID, UUID);
DROP FUNCTION northstar_abuse_moderation_update(TEXT, UUID, UUID, TEXT, TEXT, UUID);
DROP FUNCTION northstar_admin_runtime_setting_set(UUID, BIGINT, TEXT, BOOLEAN, UUID, TEXT);
DROP FUNCTION northstar_api_operation_reconcile(UUID, UUID, BIGINT, BOOLEAN, JSONB, TEXT);
DROP FUNCTION northstar_api_operation_target_reconcile(UUID, UUID, BIGINT, BOOLEAN, JSONB, TEXT);
DROP FUNCTION northstar_user_set_status_api(UUID, BIGINT, BYTEA, UUID, BOOLEAN, BOOLEAN);
DROP FUNCTION northstar_user_revoke_compromised_credentials_api(UUID, BIGINT, BYTEA, UUID);
DROP FUNCTION northstar_upload_retry_dead_letter(UUID, BIGINT, BYTEA, TEXT, BIGINT, UUID, UUID);

CREATE FUNCTION northstar_invitation_create(
    requested_actor UUID,
    requested_id UUID,
    requested_token_hash BYTEA,
    requested_label TEXT,
    requested_max_uses INTEGER,
    expires_in_hours INTEGER,
    audit_request_id UUID,
    presented_bearer TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_invitation_create$
BEGIN
    IF requested_actor IS NULL OR requested_id IS NULL
       OR requested_token_hash IS NULL
       OR pg_catalog.octet_length(requested_token_hash) <> 32
       OR requested_label IS NULL
       OR pg_catalog.char_length(requested_label) NOT BETWEEN 1 AND 128
       OR pg_catalog.octet_length(requested_label) > 512
       OR requested_label ~ '[\u0001-\u001f\u007f-\u009f‪-‮]'
       OR requested_max_uses IS NULL
       OR requested_max_uses NOT BETWEEN 1 AND 100000
       OR (expires_in_hours IS NOT NULL
           AND expires_in_hours NOT BETWEEN 1 AND 8760) THEN
        RETURN FALSE;
    END IF;
    -- Migration 0237: only with one of the administrator's own live API
    -- sessions.
    IF NOT northstar_api_session_bind_actor(requested_actor, presented_bearer, TRUE) THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM users AS actor
     WHERE actor.id=requested_actor
       AND actor.is_admin
       AND NOT actor.is_disabled
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    INSERT INTO invitation_tokens AS invitation
        (id, token_hash, label, created_by, max_uses, expires_at)
    VALUES (requested_id, requested_token_hash, requested_label,
            requested_actor, requested_max_uses,
            CASE WHEN expires_in_hours IS NULL THEN NULL
                 ELSE pg_catalog.clock_timestamp()
                     + pg_catalog.make_interval(hours => expires_in_hours)
            END);
    INSERT INTO audit_log(actor_id, action, target, details, request_id)
    VALUES (requested_actor, 'admin.invitation.create', requested_id::TEXT,
            pg_catalog.jsonb_build_object(
                'label', requested_label,
                'max_uses', requested_max_uses),
            audit_request_id);
    RETURN TRUE;
END;
$northstar_invitation_create$;

CREATE FUNCTION northstar_invitation_revoke(
    requested_actor UUID,
    requested_id UUID,
    audit_request_id UUID,
    presented_bearer TEXT
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_invitation_revoke$
DECLARE
    found_invitation BOOLEAN;
    previously_revoked TIMESTAMPTZ;
    outcome TEXT;
BEGIN
    IF requested_actor IS NULL OR requested_id IS NULL THEN
        RETURN NULL;
    END IF;
    -- Migration 0237: only with one of the administrator's own live API
    -- sessions.
    IF NOT northstar_api_session_bind_actor(requested_actor, presented_bearer, TRUE) THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM users AS actor
     WHERE actor.id=requested_actor
       AND actor.is_admin
       AND NOT actor.is_disabled
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    SELECT invitation.revoked_at
      INTO previously_revoked
      FROM invitation_tokens AS invitation
     WHERE invitation.id=requested_id
     FOR UPDATE;
    found_invitation := FOUND;
    IF NOT found_invitation THEN
        outcome := 'not_found';
    ELSIF previously_revoked IS NOT NULL THEN
        outcome := 'already_revoked';
    ELSE
        UPDATE invitation_tokens AS invitation
           SET revoked_at=pg_catalog.clock_timestamp()
         WHERE invitation.id=requested_id;
        outcome := 'revoked';
    END IF;
    INSERT INTO audit_log(actor_id, action, target, details, request_id)
    VALUES (requested_actor, 'admin.invitation.revoke', requested_id::TEXT,
            pg_catalog.jsonb_build_object('outcome', outcome),
            audit_request_id);
    RETURN outcome;
END;
$northstar_invitation_revoke$;

CREATE FUNCTION northstar_abuse_moderation_update(
    requested_kind TEXT,
    requested_record UUID,
    requested_actor UUID,
    requested_status TEXT,
    requested_resolution TEXT,
    requested_request UUID,
    presented_bearer TEXT
) RETURNS TABLE(outcome TEXT, previous_status TEXT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_moderation_update$
DECLARE
    audit_action TEXT;
    current_status TEXT;
    allowed BOOLEAN;
BEGIN
    IF requested_kind IS NULL OR requested_kind NOT IN ('report', 'appeal')
       OR requested_record IS NULL OR requested_actor IS NULL
       OR requested_status IS NULL OR pg_catalog.char_length(requested_status) > 64
       OR requested_resolution IS NULL
       OR pg_catalog.char_length(requested_resolution) > 8000
       OR pg_catalog.octet_length(requested_resolution) > 32000
       -- A terminal decision carries a resolution.
       OR (requested_resolution = ''
           AND requested_status IN ('actioned', 'rejected', 'closed', 'upheld', 'denied')) THEN
        RETURN;
    END IF;
    -- Migration 0237: only with one of the administrator's own live API
    -- sessions; the helper locks the actor FOR KEY SHARE and the session
    -- FOR SHARE.
    IF NOT northstar_api_session_bind_actor(requested_actor, presented_bearer, TRUE) THEN
        RETURN;
    END IF;
    IF requested_kind = 'report' THEN
        audit_action := 'admin.report.update';
        SELECT report.status INTO current_status
          FROM abuse_reports report WHERE report.id = requested_record FOR UPDATE;
    ELSE
        audit_action := 'admin.appeal.update';
        SELECT appeal.status INTO current_status
          FROM abuse_appeals appeal WHERE appeal.id = requested_record FOR UPDATE;
    END IF;
    IF NOT FOUND THEN
        INSERT INTO audit_log(actor_id, action, target, details, request_id)
        VALUES (requested_actor, audit_action, requested_record::TEXT,
                pg_catalog.jsonb_build_object('status', requested_status,
                                              'outcome', 'not_found'),
                requested_request);
        RETURN QUERY SELECT 'not_found'::TEXT, NULL::TEXT;
        RETURN;
    END IF;
    IF current_status = requested_status THEN
        allowed := current_status IN ('submitted', 'reviewing');
    ELSIF requested_kind = 'report' THEN
        allowed := current_status IN ('submitted', 'reviewing')
                   AND requested_status IN ('reviewing', 'actioned', 'rejected', 'closed');
    ELSE
        allowed := current_status IN ('submitted', 'reviewing')
                   AND requested_status IN ('reviewing', 'upheld', 'denied');
    END IF;
    IF NOT allowed THEN
        INSERT INTO audit_log(actor_id, action, target, details, request_id)
        VALUES (requested_actor, audit_action, requested_record::TEXT,
                pg_catalog.jsonb_build_object('status', requested_status,
                                              'previous_status', current_status,
                                              'outcome', 'invalid_transition'),
                requested_request);
        RETURN QUERY SELECT 'invalid_transition'::TEXT, current_status;
        RETURN;
    END IF;
    IF requested_kind = 'report' THEN
        UPDATE abuse_reports report
           SET status = requested_status,
               resolution = requested_resolution,
               assigned_admin_id = requested_actor,
               resolved_at = CASE WHEN requested_status IN ('actioned', 'rejected', 'closed')
                                  THEN COALESCE(report.resolved_at, pg_catalog.clock_timestamp())
                                  ELSE NULL END,
               updated_at = pg_catalog.clock_timestamp()
         WHERE report.id = requested_record;
    ELSE
        UPDATE abuse_appeals appeal
           SET status = requested_status,
               resolution = requested_resolution,
               assigned_admin_id = requested_actor,
               resolved_at = CASE WHEN requested_status IN ('upheld', 'denied')
                                  THEN COALESCE(appeal.resolved_at, pg_catalog.clock_timestamp())
                                  ELSE NULL END,
               updated_at = pg_catalog.clock_timestamp()
         WHERE appeal.id = requested_record;
    END IF;
    INSERT INTO audit_log(actor_id, action, target, details, request_id)
    VALUES (requested_actor, audit_action, requested_record::TEXT,
            pg_catalog.jsonb_build_object('status', requested_status, 'outcome', 'updated'),
            requested_request);
    RETURN QUERY SELECT 'updated'::TEXT, current_status;
END;
$northstar_abuse_moderation_update$;

CREATE FUNCTION northstar_admin_runtime_setting_set(
    requested_actor UUID,
    requested_actor_generation BIGINT,
    requested_key TEXT,
    requested_enabled BOOLEAN,
    requested_request_id UUID,
    requested_source TEXT,
    presented_bearer TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_admin_runtime_setting_set$
BEGIN
    IF requested_actor IS NULL OR requested_actor_generation IS NULL
       OR requested_key IS NULL OR requested_enabled IS NULL
       OR requested_key NOT IN ('island_mode', 'registration_closed')
       OR (requested_source IS NOT NULL AND requested_source <> 'rest') THEN
        RETURN NULL;
    END IF;

    -- The same lock the REST registration command of migration 0156 takes.
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
        'northstar:admin-runtime-setting:' || requested_key, 0));

    -- Migration 0237: only with one of the administrator's own live API
    -- sessions.
    IF NOT northstar_api_session_bind_actor(requested_actor, presented_bearer, TRUE) THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM users AS actor
     WHERE actor.id = requested_actor
       AND actor.auth_generation = requested_actor_generation
       AND actor.is_admin AND NOT actor.is_disabled
       FOR SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    INSERT INTO admin_runtime_settings(key, enabled, updated_by)
    VALUES (requested_key, requested_enabled, requested_actor)
    ON CONFLICT (key) DO UPDATE
       SET enabled = EXCLUDED.enabled,
           revision = admin_runtime_settings.revision + 1,
           updated_by = EXCLUDED.updated_by,
           updated_at = pg_catalog.clock_timestamp();
    INSERT INTO audit_log(actor_id, action, target, details, request_id)
    VALUES (
        requested_actor, 'admin.runtime_setting.set', requested_key,
        CASE WHEN requested_source IS NULL
             THEN pg_catalog.jsonb_build_object('enabled', requested_enabled)
             ELSE pg_catalog.jsonb_build_object(
                 'enabled', requested_enabled, 'source', requested_source)
        END,
        requested_request_id
    );
    RETURN TRUE;
END;
$northstar_admin_runtime_setting_set$;

CREATE FUNCTION northstar_api_operation_reconcile(
    requested_operation UUID,
    requested_reconciler UUID,
    requested_generation BIGINT,
    requested_succeeded BOOLEAN,
    requested_result JSONB,
    requested_error_code TEXT,
    presented_bearer TEXT
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_operation_reconcile$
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
    -- Migration 0237: only with one of the reconciling administrator's own
    -- live API sessions.
    IF NOT northstar_api_session_bind_actor(requested_reconciler, presented_bearer, TRUE) THEN
        RETURN 'not_found';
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
$northstar_api_operation_reconcile$;

CREATE FUNCTION northstar_api_operation_target_reconcile(
    requested_target UUID,
    requested_reconciler UUID,
    requested_generation BIGINT,
    requested_succeeded BOOLEAN,
    requested_result JSONB,
    requested_error_code TEXT,
    presented_bearer TEXT
) RETURNS TABLE(outcome TEXT, parent_id UUID, parent_request_id UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_operation_target_reconcile$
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
    -- Migration 0237: only with one of the reconciling administrator's own
    -- live API sessions.
    IF NOT northstar_api_session_bind_actor(requested_reconciler, presented_bearer, TRUE) THEN
        RETURN QUERY SELECT 'not_found'::TEXT, NULL::UUID, NULL::UUID;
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
$northstar_api_operation_target_reconcile$;

CREATE FUNCTION northstar_user_set_status_api(
    requested_actor_id UUID,
    expected_actor_generation BIGINT,
    presented_bearer TEXT,
    requested_target_id UUID,
    requested_disabled BOOLEAN,
    requested_admin BOOLEAN
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_user_set_status_api$
DECLARE target_admin BOOLEAN; target_disabled BOOLEAN; previous_generation BIGINT;
BEGIN
    IF requested_disabled IS NULL AND requested_admin IS NULL THEN
        RAISE EXCEPTION 'empty account-status command' USING ERRCODE='22023';
    END IF;
    -- Migration 0237: the caller presents the administrator's bearer, not
    -- its digest, which runtime can read from api_sessions.
    IF presented_bearer IS NULL OR pg_catalog.octet_length(presented_bearer)<>64
       OR presented_bearer !~ '^[0-9A-Za-z]{64}$' THEN
        RETURN -2;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(5645368709120101);
    PERFORM id FROM users WHERE id=ANY(ARRAY[requested_actor_id,requested_target_id])
      ORDER BY id FOR UPDATE;
    PERFORM 1 FROM users actor JOIN api_sessions session ON session.user_id=actor.id
     WHERE actor.id=requested_actor_id
       AND actor.auth_generation=expected_actor_generation
       AND actor.is_admin AND NOT actor.is_disabled
       AND session.token_hash=pg_catalog.sha256(pg_catalog.convert_to(presented_bearer,'UTF8'))
       AND session.expires_at>pg_catalog.clock_timestamp()
     FOR UPDATE OF actor,session;
    IF NOT FOUND THEN RETURN -2; END IF;
    IF requested_actor_id=requested_target_id
       AND (requested_disabled IS TRUE OR requested_admin IS FALSE) THEN
        RETURN -3;
    END IF;
    SELECT is_admin,is_disabled,auth_generation
      INTO target_admin,target_disabled,previous_generation
      FROM users WHERE id=requested_target_id FOR UPDATE;
    IF NOT FOUND THEN RETURN -1; END IF;
    IF target_disabled AND requested_disabled IS FALSE
       AND EXISTS(SELECT 1 FROM account_deletion_requests
                   WHERE user_id=requested_target_id) THEN
        RETURN -5;
    END IF;
    IF target_admin AND NOT target_disabled
       AND (
         NOT COALESCE(requested_admin,target_admin)
         OR COALESCE(requested_disabled,target_disabled)
       ) THEN
        IF (SELECT pg_catalog.count(*) FROM users
             WHERE is_admin AND NOT is_disabled)<=1 THEN
            RETURN -4;
        END IF;
    END IF;
    UPDATE users SET
        is_disabled=COALESCE(requested_disabled,is_disabled),
        is_admin=COALESCE(requested_admin,is_admin),
        auth_generation=auth_generation+CASE
          WHEN is_disabled IS DISTINCT FROM COALESCE(requested_disabled,is_disabled)
            OR is_admin IS DISTINCT FROM COALESCE(requested_admin,is_admin)
          THEN 1 ELSE 0 END
      WHERE id=requested_target_id;
    IF target_disabled IS DISTINCT FROM COALESCE(requested_disabled,target_disabled)
       OR target_admin IS DISTINCT FROM COALESCE(requested_admin,target_admin) THEN
        UPDATE fast_tokens SET revoked_at=pg_catalog.clock_timestamp()
         WHERE user_id=requested_target_id AND revoked_at IS NULL;
        DELETE FROM api_sessions WHERE user_id=requested_target_id;
        UPDATE sm_resume_sessions
           SET resumable=FALSE,live_lease_until=pg_catalog.clock_timestamp(),
               expires_at=pg_catalog.clock_timestamp(),updated_at=pg_catalog.clock_timestamp()
         WHERE user_id=requested_target_id;
    END IF;
    INSERT INTO audit_log(actor_id,action,target,details)
    VALUES(requested_actor_id,'admin.user.update',requested_target_id::TEXT,
           pg_catalog.jsonb_build_object(
             'disabled',requested_disabled,'admin',requested_admin,'source','rest'
           ));
    RETURN previous_generation;
END;
$northstar_user_set_status_api$;

CREATE FUNCTION northstar_user_revoke_compromised_credentials_api(
    requested_actor_id UUID,
    expected_actor_generation BIGINT,
    presented_bearer TEXT,
    requested_target_id UUID
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_user_revoke_compromised_credentials_api$
DECLARE
    previous_generation BIGINT;
    removed_passkeys BIGINT;
    revoked_transfers BIGINT;
BEGIN
    -- Administrator mutations take the account-authority gate before any
    -- account row, then lock the actor and target rows in id order.
    -- Migration 0237: the caller presents the administrator's bearer, not
    -- its digest, which runtime can read from api_sessions.
    IF presented_bearer IS NULL OR pg_catalog.octet_length(presented_bearer)<>64
       OR presented_bearer !~ '^[0-9A-Za-z]{64}$' THEN
        RETURN -2;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(5645368709120101);
    PERFORM id FROM users WHERE id=ANY(ARRAY[requested_actor_id,requested_target_id])
      ORDER BY id FOR UPDATE;
    PERFORM 1 FROM users actor JOIN api_sessions session ON session.user_id=actor.id
     WHERE actor.id=requested_actor_id
       AND actor.auth_generation=expected_actor_generation
       AND actor.is_admin AND NOT actor.is_disabled
       AND session.token_hash=pg_catalog.sha256(pg_catalog.convert_to(presented_bearer,'UTF8'))
       AND session.expires_at>pg_catalog.clock_timestamp()
     FOR UPDATE OF actor,session;
    IF NOT FOUND THEN RETURN -2; END IF;
    IF requested_actor_id=requested_target_id THEN RETURN -3; END IF;
    SELECT auth_generation INTO previous_generation
      FROM users WHERE id=requested_target_id FOR UPDATE;
    IF NOT FOUND THEN RETURN -1; END IF;

    UPDATE users SET auth_generation=auth_generation+1 WHERE id=requested_target_id;
    UPDATE fast_tokens SET revoked_at=pg_catalog.clock_timestamp()
     WHERE user_id=requested_target_id AND revoked_at IS NULL;
    DELETE FROM api_sessions WHERE user_id=requested_target_id;
    UPDATE sm_resume_sessions
       SET resumable=FALSE,live_lease_until=pg_catalog.clock_timestamp(),
           expires_at=pg_catalog.clock_timestamp(),updated_at=pg_catalog.clock_timestamp()
     WHERE user_id=requested_target_id;

    DELETE FROM webauthn_challenges WHERE user_id=requested_target_id;
    DELETE FROM webauthn_credentials WHERE user_id=requested_target_id;
    GET DIAGNOSTICS removed_passkeys = ROW_COUNT;

    -- A transfer already past its deadline is stored the same way; its
    -- revocation time is then at or after the deadline, so it still reads
    -- expired, and LEAST keeps its capability lifetime.
    WITH revoked AS (
        UPDATE omemo_recovery_transfers
           SET state='revoked',revoked_at=pg_catalog.clock_timestamp()
         WHERE user_id=requested_target_id AND state IN ('preparing','prepared')
     RETURNING id
    ), shortened AS (
        UPDATE omemo_recovery_poll_capabilities capability
           SET expires_at=LEAST(capability.expires_at,
                                pg_catalog.clock_timestamp()+INTERVAL '24 hours')
          FROM revoked
         WHERE capability.transfer_id=revoked.id
           AND capability.user_id=requested_target_id
     RETURNING capability.transfer_id
    )
    SELECT pg_catalog.count(*) INTO revoked_transfers FROM revoked;

    INSERT INTO audit_log(actor_id,action,target,details)
    VALUES(requested_actor_id,'admin.user.credentials.revoke',requested_target_id::TEXT,
           pg_catalog.jsonb_build_object(
             'passkeys',removed_passkeys,'omemo_transfers',revoked_transfers,
             'source','rest'
           ));
    RETURN previous_generation;
END;
$northstar_user_revoke_compromised_credentials_api$;

CREATE FUNCTION northstar_upload_retry_dead_letter(
    requested_actor_id UUID,
    requested_actor_generation BIGINT,
    presented_bearer TEXT,
    requested_kind TEXT,
    requested_storage_job_id BIGINT,
    requested_cleanup_recovery_id UUID,
    requested_request_id UUID
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_upload_retry_dead_letter$
DECLARE
    previous_attempts pg_catalog.int8;
    previous_dead_lettered_at pg_catalog.timestamptz;
    had_stored_error pg_catalog.bool;
    had_expired_claim pg_catalog.bool;
    claim_active pg_catalog.bool;
    audit_target pg_catalog.text;
BEGIN
    -- Migration 0237: the caller presents the administrator's bearer, not
    -- its digest, which runtime can read from api_sessions.
    IF presented_bearer IS NULL OR pg_catalog.octet_length(presented_bearer)<>64
       OR presented_bearer !~ '^[0-9A-Za-z]{64}$' THEN
        RETURN 'unauthorized';
    END IF;
    IF requested_request_id IS NULL
       OR (requested_kind='storage_job') IS DISTINCT FROM
          (requested_storage_job_id IS NOT NULL
             AND requested_cleanup_recovery_id IS NULL)
       OR (requested_kind='cleanup') IS DISTINCT FROM
          (requested_storage_job_id IS NULL
             AND requested_cleanup_recovery_id IS NOT NULL) THEN
        RETURN 'invalid';
    END IF;
    -- Lock both sides of the bearer proof in the global users -> api_sessions
    -- order.  A concurrent logout/session revocation or auth-generation
    -- change must serialize before or after the queue mutation; a marked JOIN
    -- would leave PostgreSQL free to choose the opposite row-lock order.
    PERFORM 1 FROM users actor
     WHERE actor.id=requested_actor_id
       AND actor.auth_generation=requested_actor_generation
       AND actor.is_admin AND NOT actor.is_disabled
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN 'unauthorized';
    END IF;
    PERFORM 1 FROM api_sessions session
     WHERE session.user_id=requested_actor_id
       AND session.token_hash=pg_catalog.sha256(pg_catalog.convert_to(presented_bearer,'UTF8'))
       AND session.expires_at>pg_catalog.clock_timestamp()
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN 'unauthorized';
    END IF;
    IF requested_kind='storage_job' THEN
        SELECT job.attempts,job.dead_lettered_at,
               job.last_error IS NOT NULL,
               job.claim_token IS NOT NULL
                 AND job.claim_expires_at<=pg_catalog.clock_timestamp(),
               job.claim_token IS NOT NULL
                 AND job.claim_expires_at>pg_catalog.clock_timestamp()
          INTO previous_attempts,previous_dead_lettered_at,
               had_stored_error,had_expired_claim,claim_active
          FROM upload_storage_jobs job
         WHERE job.id=requested_storage_job_id
           AND job.dead_lettered_at IS NOT NULL
         FOR UPDATE;
        IF NOT FOUND OR claim_active THEN RETURN 'unavailable'; END IF;
        UPDATE upload_storage_jobs
           SET dead_lettered_at=NULL,claim_token=NULL,claim_expires_at=NULL,
               attempts=0,available_at=pg_catalog.clock_timestamp(),
               updated_at=pg_catalog.clock_timestamp()
         WHERE id=requested_storage_job_id
           AND dead_lettered_at=previous_dead_lettered_at
           AND (claim_token IS NULL
                OR claim_expires_at<=pg_catalog.clock_timestamp());
        audit_target:='storage_job:' || requested_storage_job_id::pg_catalog.text;
    ELSIF requested_kind='cleanup' THEN
        SELECT queue.attempts,queue.dead_lettered_at,
               queue.last_error IS NOT NULL,
               queue.claim_token IS NOT NULL
                 AND queue.claim_expires_at<=pg_catalog.clock_timestamp(),
               queue.claim_token IS NOT NULL
                 AND queue.claim_expires_at>pg_catalog.clock_timestamp()
          INTO previous_attempts,previous_dead_lettered_at,
               had_stored_error,had_expired_claim,claim_active
          FROM upload_cleanup_queue queue
         WHERE queue.recovery_id=requested_cleanup_recovery_id
           AND queue.dead_lettered_at IS NOT NULL
         FOR UPDATE;
        IF NOT FOUND OR claim_active THEN RETURN 'unavailable'; END IF;
        UPDATE upload_cleanup_queue
           SET dead_lettered_at=NULL,claim_token=NULL,claim_expires_at=NULL,
               attempts=0,available_at=pg_catalog.clock_timestamp()
         WHERE recovery_id=requested_cleanup_recovery_id
           AND dead_lettered_at=previous_dead_lettered_at
           AND (claim_token IS NULL
                OR claim_expires_at<=pg_catalog.clock_timestamp());
        audit_target:='cleanup:' || requested_cleanup_recovery_id::pg_catalog.text;
    ELSE
        RETURN 'invalid';
    END IF;
    IF NOT FOUND THEN RETURN 'unavailable'; END IF;
    INSERT INTO audit_log(actor_id,action,target,details,request_id)
    VALUES(
        requested_actor_id,'admin.upload_dead_letter.retry',audit_target,
        pg_catalog.jsonb_build_object(
            'kind',requested_kind,
            'previous_attempts',previous_attempts,
            'previous_dead_lettered_at',previous_dead_lettered_at,
            'had_expired_claim',had_expired_claim,
            'had_stored_error',had_stored_error,
            'original_error_retained_on_recovery_row',had_stored_error
        ),requested_request_id
    );
    RETURN 'retried';
END;
$northstar_upload_retry_dead_letter$;

DO $pin_admin_session_bearer_binding_rest$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'administrator session binding requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_invitation_create(uuid,uuid,bytea,text,int4,int4,uuid,text)',
        'northstar_invitation_revoke(uuid,uuid,uuid,text)',
        'northstar_abuse_moderation_update(text,uuid,uuid,text,text,uuid,text)',
        'northstar_admin_runtime_setting_set(uuid,int8,text,bool,uuid,text,text)',
        'northstar_api_operation_reconcile(uuid,uuid,int8,bool,jsonb,text,text)',
        'northstar_api_operation_target_reconcile(uuid,uuid,int8,bool,jsonb,text,text)',
        'northstar_user_set_status_api(uuid,int8,text,uuid,bool,bool)',
        'northstar_user_revoke_compromised_credentials_api(uuid,int8,text,uuid)',
        'northstar_upload_retry_dead_letter(uuid,int8,text,text,int8,uuid,uuid)'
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
$pin_admin_session_bearer_binding_rest$;
