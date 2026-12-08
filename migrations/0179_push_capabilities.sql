-- XEP-0357 push registrations and their delivery correlations move behind
-- typed capabilities. Runtime keeps SELECT on push_subscriptions and
-- push_delivery_attempts for the hand-off check, loses INSERT, UPDATE and
-- DELETE on both, and loses every privilege on push_enable_rate_limits,
-- which it never reads: a registration is enabled and disabled, a burst is
-- claimed, and a correlation is settled or expired, only through the
-- functions below. The functions enforce, even against arbitrary runtime
-- SQL, that an account enables at most 30 registrations a minute and holds
-- at most 16, that an owner-initiated change comes from the account's
-- current authorization generation, that a burst is coalesced to one
-- notification per registration every 15 seconds under a correlation that
-- PostgreSQL itself issues and expires after 300 seconds, that only the
-- registered service settles its own correlation, and that each
-- correlation is settled at most once.
--
-- Every function locks the account row (FOR SHARE at the expected
-- generation for an owner's change, FOR KEY SHARE otherwise), then the
-- account's push advisory lock, then the registration and last the
-- correlation, the order the Rust adapter used, so the functions and any
-- remaining reader follow one account -> advisory -> registration ->
-- correlation order.

CREATE FUNCTION northstar_push_enable(
    requested_user UUID,
    expected_generation BIGINT,
    requested_service TEXT,
    requested_node TEXT,
    requested_options TEXT
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_push_enable$
DECLARE
    enabled_at TIMESTAMPTZ := pg_catalog.now();
    enable_attempts INTEGER;
    registration_exists BOOLEAN;
    registration_count BIGINT;
BEGIN
    IF requested_user IS NULL OR expected_generation IS NULL
       OR expected_generation < 0
       OR requested_service IS NULL
       OR pg_catalog.char_length(requested_service) NOT BETWEEN 1 AND 3071
       OR pg_catalog.strpos(requested_service, '/') <> 0
       OR requested_node IS NULL
       OR pg_catalog.char_length(requested_node) > 1024
       OR pg_catalog.octet_length(requested_options) > 1048576 THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM users AS account
     WHERE account.id=requested_user
       AND account.auth_generation=expected_generation
       AND NOT account.is_disabled
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN 'account-unavailable';
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(requested_user::TEXT, 7)
    );

    -- The attempt counts even when the quota then refuses it.
    INSERT INTO push_enable_rate_limits AS rate (user_id, window_started_at, attempts)
    VALUES (requested_user, enabled_at, 1)
    ON CONFLICT (user_id) DO UPDATE SET
        window_started_at = CASE
            WHEN rate.window_started_at <= enabled_at - INTERVAL '1 minute'
            THEN enabled_at ELSE rate.window_started_at END,
        attempts = CASE
            WHEN rate.window_started_at <= enabled_at - INTERVAL '1 minute'
            THEN 1 ELSE rate.attempts + 1 END
    RETURNING rate.attempts INTO enable_attempts;
    IF enable_attempts > 30 THEN
        RETURN 'rate-limited';
    END IF;

    SELECT EXISTS(
        SELECT 1 FROM push_subscriptions AS registration
         WHERE registration.user_id=requested_user
           AND registration.service_jid=requested_service
           AND registration.node=requested_node
    ) INTO registration_exists;
    IF NOT registration_exists THEN
        SELECT pg_catalog.count(*) INTO registration_count
          FROM push_subscriptions AS registration
         WHERE registration.user_id=requested_user;
        IF registration_count >= 16 THEN
            RETURN 'quota-exceeded';
        END IF;
    END IF;

    INSERT INTO push_subscriptions AS registration
        (user_id, service_jid, node, options, next_notification_at,
         consecutive_failures, updated_at)
    VALUES (requested_user, requested_service, requested_node,
            requested_options, '-infinity', 0, enabled_at)
    ON CONFLICT (user_id, service_jid, node) DO UPDATE SET
        options = EXCLUDED.options,
        next_notification_at = '-infinity',
        consecutive_failures = 0,
        updated_at = EXCLUDED.updated_at;
    -- A re-registration abandons every correlation issued before it.
    DELETE FROM push_delivery_attempts AS attempt
     WHERE attempt.user_id=requested_user
       AND attempt.service_jid=requested_service
       AND attempt.node=requested_node;
    RETURN 'enabled';
END;
$northstar_push_enable$;

CREATE FUNCTION northstar_push_disable_owned(
    requested_user UUID,
    expected_generation BIGINT,
    requested_service TEXT,
    requested_node TEXT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_push_disable_owned$
DECLARE
    removed BIGINT;
BEGIN
    IF requested_user IS NULL OR expected_generation IS NULL
       OR expected_generation < 0
       OR requested_service IS NULL
       OR pg_catalog.char_length(requested_service) NOT BETWEEN 1 AND 3071
       OR pg_catalog.char_length(requested_node) > 1024 THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM users AS account
     WHERE account.id=requested_user
       AND account.auth_generation=expected_generation
       AND NOT account.is_disabled
     FOR SHARE;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(requested_user::TEXT, 7)
    );
    -- A NULL node disables every registration with the service.
    DELETE FROM push_subscriptions AS registration
     WHERE registration.user_id=requested_user
       AND registration.service_jid=requested_service
       AND (requested_node IS NULL OR registration.node=requested_node);
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END;
$northstar_push_disable_owned$;

CREATE FUNCTION northstar_push_disable_for_account(
    requested_user UUID,
    requested_service TEXT,
    requested_node TEXT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_push_disable_for_account$
DECLARE
    removed BIGINT;
BEGIN
    IF requested_user IS NULL
       OR requested_service IS NULL
       OR pg_catalog.char_length(requested_service) NOT BETWEEN 1 AND 3071
       OR pg_catalog.char_length(requested_node) > 1024 THEN
        RETURN NULL;
    END IF;
    -- A service's own report needs no session: only the account's
    -- incarnation is held, so a deletion waits for the removal.
    PERFORM 1 FROM users AS account
     WHERE account.id=requested_user
     FOR KEY SHARE;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(requested_user::TEXT, 7)
    );
    DELETE FROM push_subscriptions AS registration
     WHERE registration.user_id=requested_user
       AND registration.service_jid=requested_service
       AND (requested_node IS NULL OR registration.node=requested_node);
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END;
$northstar_push_disable_for_account$;

CREATE FUNCTION northstar_push_expire_attempts(requested_limit INTEGER)
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_push_expire_attempts$
DECLARE
    removed BIGINT;
BEGIN
    IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 1024 THEN
        RETURN 0;
    END IF;
    WITH expired AS (
        SELECT attempt.request_id
          FROM push_delivery_attempts AS attempt
         WHERE attempt.expires_at <= pg_catalog.now()
         ORDER BY attempt.expires_at, attempt.request_id
         LIMIT requested_limit
         FOR UPDATE SKIP LOCKED
    )
    DELETE FROM push_delivery_attempts AS attempt
     USING expired
     WHERE attempt.request_id=expired.request_id;
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END;
$northstar_push_expire_attempts$;

CREATE FUNCTION northstar_push_claim(requested_user UUID)
RETURNS TABLE(
    claimed_at TIMESTAMPTZ,
    pending_messages BIGINT,
    pending_subscriptions BIGINT,
    delivery_request UUID,
    delivery_service TEXT,
    delivery_node TEXT,
    delivery_options TEXT
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_push_claim$
DECLARE
    eligible RECORD;
    claimed_any BOOLEAN := FALSE;
BEGIN
    IF requested_user IS NULL THEN
        RETURN;
    END IF;
    PERFORM 1 FROM users AS account
     WHERE account.id=requested_user
     FOR KEY SHARE;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(requested_user::TEXT, 7)
    );
    claimed_at := pg_catalog.now();
    -- Both counts come from one statement, so they share one snapshot.
    SELECT (SELECT pg_catalog.count(*) FROM offline_messages AS spool
             WHERE spool.recipient_id=requested_user),
           (SELECT pg_catalog.count(*) FROM pending_presence_subscriptions AS local_pending
             WHERE local_pending.recipient_id=requested_user)
         + (SELECT pg_catalog.count(*) FROM federated_presence_pending AS remote_pending
             WHERE remote_pending.recipient_id=requested_user)
      INTO pending_messages, pending_subscriptions;
    FOR eligible IN
        SELECT registration.service_jid, registration.node, registration.options
          FROM push_subscriptions AS registration
         WHERE registration.user_id=requested_user
           AND registration.next_notification_at <= claimed_at
         ORDER BY registration.service_jid, registration.node
         FOR UPDATE
    LOOP
        UPDATE push_subscriptions AS registration
           SET next_notification_at = claimed_at + INTERVAL '15 seconds'
         WHERE registration.user_id=requested_user
           AND registration.service_jid=eligible.service_jid
           AND registration.node=eligible.node;
        delivery_request := pg_catalog.gen_random_uuid();
        INSERT INTO push_delivery_attempts AS attempt
            (request_id, user_id, service_jid, node, expires_at, created_at)
        VALUES (delivery_request, requested_user, eligible.service_jid,
                eligible.node, claimed_at + INTERVAL '300 seconds', claimed_at);
        delivery_service := eligible.service_jid;
        delivery_node := eligible.node;
        delivery_options := eligible.options;
        claimed_any := TRUE;
        RETURN NEXT;
    END LOOP;
    IF NOT claimed_any THEN
        -- The counts are returned even when no registration is due.
        delivery_request := NULL;
        delivery_service := NULL;
        delivery_node := NULL;
        delivery_options := NULL;
        RETURN NEXT;
    END IF;
END;
$northstar_push_claim$;

CREATE FUNCTION northstar_push_mark_unroutable(requested_request UUID)
RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_push_mark_unroutable$
DECLARE
    attempt_user UUID;
    attempt_service TEXT;
    attempt_node TEXT;
    settled_at TIMESTAMPTZ;
BEGIN
    IF requested_request IS NULL THEN
        RETURN FALSE;
    END IF;
    SELECT attempt.user_id, attempt.service_jid, attempt.node
      INTO attempt_user, attempt_service, attempt_node
      FROM push_delivery_attempts AS attempt
     WHERE attempt.request_id=requested_request;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM users AS account
     WHERE account.id=attempt_user
     FOR KEY SHARE;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(attempt_user::TEXT, 7)
    );
    PERFORM 1 FROM push_subscriptions AS registration
     WHERE registration.user_id=attempt_user
       AND registration.service_jid=attempt_service
       AND registration.node=attempt_node
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM push_delivery_attempts AS attempt
     WHERE attempt.request_id=requested_request
       AND attempt.user_id=attempt_user
       AND attempt.service_jid=attempt_service
       AND attempt.node=attempt_node
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    settled_at := pg_catalog.now();
    UPDATE push_subscriptions AS registration
       SET next_notification_at = GREATEST(registration.next_notification_at,
                                           settled_at + INTERVAL '30 seconds')
     WHERE registration.user_id=attempt_user
       AND registration.service_jid=attempt_service
       AND registration.node=attempt_node;
    DELETE FROM push_delivery_attempts AS attempt
     WHERE attempt.request_id=requested_request;
    RETURN TRUE;
END;
$northstar_push_mark_unroutable$;

CREATE FUNCTION northstar_push_complete(
    requested_request UUID,
    requested_sender TEXT,
    requested_success BOOLEAN
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_push_complete$
DECLARE
    attempt_user UUID;
    attempt_service TEXT;
    attempt_node TEXT;
    attempt_expires TIMESTAMPTZ;
    settled_at TIMESTAMPTZ;
BEGIN
    IF requested_request IS NULL OR requested_sender IS NULL
       OR pg_catalog.char_length(requested_sender) NOT BETWEEN 1 AND 3071
       OR requested_success IS NULL THEN
        RETURN NULL;
    END IF;
    SELECT attempt.user_id, attempt.service_jid, attempt.node
      INTO attempt_user, attempt_service, attempt_node
      FROM push_delivery_attempts AS attempt
     WHERE attempt.request_id=requested_request;
    IF NOT FOUND THEN
        RETURN 'unknown';
    END IF;
    PERFORM 1 FROM users AS account
     WHERE account.id=attempt_user
     FOR KEY SHARE;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(attempt_user::TEXT, 7)
    );
    PERFORM 1 FROM push_subscriptions AS registration
     WHERE registration.user_id=attempt_user
       AND registration.service_jid=attempt_service
       AND registration.node=attempt_node
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'unknown';
    END IF;
    SELECT attempt.expires_at INTO attempt_expires
      FROM push_delivery_attempts AS attempt
     WHERE attempt.request_id=requested_request
       AND attempt.user_id=attempt_user
       AND attempt.service_jid=attempt_service
       AND attempt.node=attempt_node
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'unknown';
    END IF;
    -- Only the registered service settles its own correlation; a mismatch
    -- writes nothing.
    IF attempt_service <> requested_sender THEN
        RETURN 'sender-mismatch';
    END IF;
    settled_at := pg_catalog.now();
    IF attempt_expires <= settled_at THEN
        DELETE FROM push_delivery_attempts AS attempt
         WHERE attempt.request_id=requested_request;
        RETURN 'unknown';
    END IF;
    IF requested_success THEN
        UPDATE push_subscriptions AS registration
           SET consecutive_failures = 0, last_success_at = settled_at
         WHERE registration.user_id=attempt_user
           AND registration.service_jid=attempt_service
           AND registration.node=attempt_node;
        DELETE FROM push_delivery_attempts AS attempt
         WHERE attempt.request_id=requested_request;
        RETURN 'completed';
    END IF;
    -- A permanent error removes the registration and, through the foreign
    -- key, every correlation issued under it.
    DELETE FROM push_subscriptions AS registration
     WHERE registration.user_id=attempt_user
       AND registration.service_jid=attempt_service
       AND registration.node=attempt_node;
    RETURN 'subscription-disabled';
END;
$northstar_push_complete$;

DO $pin_push_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_push_enable(uuid,int8,text,text,text)',
        'northstar_push_disable_owned(uuid,int8,text,text)',
        'northstar_push_disable_for_account(uuid,text,text)',
        'northstar_push_expire_attempts(int4)',
        'northstar_push_claim(uuid)',
        'northstar_push_mark_unroutable(uuid)',
        'northstar_push_complete(uuid,text,bool)'
    ] LOOP
        EXECUTE pg_catalog.format(
            'ALTER FUNCTION %I.%s RESET ALL',migration_schema,routine_signature
        );
        EXECUTE pg_catalog.format(
            'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp',
            migration_schema,routine_signature,migration_schema
        );
        EXECUTE pg_catalog.format(
            'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC',migration_schema,routine_signature
        );
    END LOOP;
END;
$pin_push_capabilities$;
