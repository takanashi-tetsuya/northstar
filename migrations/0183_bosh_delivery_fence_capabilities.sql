-- BOSH response fences over spooled C2S messages move behind typed
-- capabilities. Runtime keeps SELECT on bosh_delivery_fences, for the
-- delivery ownership checks and the per-session response limits, and loses
-- INSERT, UPDATE and DELETE, so it can no longer lock a fence row either. A
-- fence changes only through the six functions below. They enforce, even
-- against arbitrary runtime SQL, that:
--
-- * a message is fenced only while it is spooled, not queued for XEP-0198
--   and not fenced by a live response of another session or RID, and only
--   by consuming the exact replay claim the caller holds;
-- * a fence lives at most 300 seconds past its last renewal and never past
--   five minutes from its first ownership, and an expired fence is never
--   renewed;
-- * a fenced message is consumed only by the owning session's
--   acknowledgement of that or a later RID while the fence is live.
--
-- Every function that touches a spooled message locks it before the fence,
-- the order every fence writer and the replay claim follow. The per-session
-- limits of 512 fenced messages and two unacknowledged responses stay in the
-- server process, which reads them before binding. MIX response fences keep
-- their direct grants: they share each transaction with the MIX recipient
-- rows that runtime still writes.

CREATE FUNCTION northstar_bosh_fence_bind(
    requested_session UUID,
    requested_rid BIGINT,
    requested_recipient UUID,
    requested_message UUID,
    requested_claim UUID,
    ttl_seconds BIGINT
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_bosh_fence_bind$
DECLARE
    stored_claim UUID;
    owner_session UUID;
    owner_rid BIGINT;
    owner_active BOOLEAN;
    bound_at TIMESTAMPTZ;
BEGIN
    IF requested_session IS NULL OR requested_rid IS NULL OR requested_rid < 0
       OR requested_recipient IS NULL OR requested_message IS NULL
       OR ttl_seconds IS NULL OR ttl_seconds NOT BETWEEN 1 AND 300 THEN
        RETURN NULL;
    END IF;
    SELECT message.delivery_claim_id INTO stored_claim
      FROM offline_messages AS message
     WHERE message.recipient_id = requested_recipient
       AND message.id = requested_message
       FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'superseded';
    END IF;
    IF EXISTS (
        SELECT 1 FROM sm_resume_stanzas AS queued
         WHERE queued.delivery_message_id = requested_message
    ) THEN
        RETURN 'superseded';
    END IF;
    SELECT fence.session_id, fence.response_rid,
           fence.expires_at > pg_catalog.clock_timestamp()
      INTO owner_session, owner_rid, owner_active
      FROM bosh_delivery_fences AS fence
     WHERE fence.message_id = requested_message
       FOR UPDATE;
    IF FOUND THEN
        IF owner_session = requested_session AND owner_rid = requested_rid THEN
            -- The same response binds again: renew it unless a replay claim
            -- took the message meanwhile or the response is too old.
            IF stored_claim IS NOT NULL THEN
                RETURN 'superseded';
            END IF;
            UPDATE bosh_delivery_fences AS fence
               SET expires_at = LEAST(
                     pg_catalog.clock_timestamp() + ttl_seconds * INTERVAL '1 second',
                     fence.first_owned_at + INTERVAL '5 minutes')
             WHERE fence.message_id = requested_message
               AND fence.first_owned_at > pg_catalog.clock_timestamp() - INTERVAL '5 minutes';
            IF NOT FOUND THEN
                RETURN 'aged';
            END IF;
            RETURN 'renewed';
        END IF;
        IF owner_active THEN
            RETURN 'superseded';
        END IF;
        DELETE FROM bosh_delivery_fences AS fence
         WHERE fence.message_id = requested_message;
    END IF;
    IF stored_claim IS DISTINCT FROM requested_claim THEN
        RETURN 'superseded';
    END IF;
    UPDATE offline_messages AS message
       SET delivery_claim_id = NULL, delivery_claim_expires_at = NULL
     WHERE message.recipient_id = requested_recipient
       AND message.id = requested_message;
    -- One instant for both columns keeps the five-minute bound exact.
    bound_at := pg_catalog.clock_timestamp();
    INSERT INTO bosh_delivery_fences AS fence (
        message_id, recipient_id, session_id, response_rid,
        expires_at, first_owned_at
    ) VALUES (
        requested_message, requested_recipient, requested_session, requested_rid,
        bound_at + ttl_seconds * INTERVAL '1 second', bound_at
    );
    RETURN 'bound';
END;
$northstar_bosh_fence_bind$;

CREATE FUNCTION northstar_bosh_fences_lock_session(requested_session UUID)
RETURNS TABLE (message_id UUID, response_rid BIGINT, active BOOLEAN)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_bosh_fences_lock_session$
BEGIN
    RETURN QUERY
    SELECT fence.message_id, fence.response_rid,
           fence.expires_at > pg_catalog.clock_timestamp()
           AND fence.first_owned_at > pg_catalog.clock_timestamp() - INTERVAL '5 minutes'
      FROM bosh_delivery_fences AS fence
     WHERE fence.session_id = requested_session
     ORDER BY fence.message_id
       FOR UPDATE;
END;
$northstar_bosh_fences_lock_session$;

CREATE FUNCTION northstar_bosh_fences_renew(
    requested_session UUID,
    ttl_seconds BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_bosh_fences_renew$
DECLARE
    renewed BIGINT;
BEGIN
    IF requested_session IS NULL
       OR ttl_seconds IS NULL OR ttl_seconds NOT BETWEEN 1 AND 300 THEN
        RETURN NULL;
    END IF;
    UPDATE bosh_delivery_fences AS fence
       SET expires_at = LEAST(
             pg_catalog.clock_timestamp() + ttl_seconds * INTERVAL '1 second',
             fence.first_owned_at + INTERVAL '5 minutes')
     WHERE fence.session_id = requested_session
       AND fence.expires_at > pg_catalog.clock_timestamp()
       AND fence.first_owned_at > pg_catalog.clock_timestamp() - INTERVAL '5 minutes';
    GET DIAGNOSTICS renewed = ROW_COUNT;
    RETURN renewed;
END;
$northstar_bosh_fences_renew$;

CREATE FUNCTION northstar_bosh_fence_acknowledge(
    requested_session UUID,
    requested_rid BIGINT,
    requested_recipient UUID,
    requested_message UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_bosh_fence_acknowledge$
BEGIN
    IF requested_session IS NULL OR requested_rid IS NULL OR requested_rid < 0
       OR requested_recipient IS NULL OR requested_message IS NULL THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM offline_messages AS message
     WHERE message.recipient_id = requested_recipient
       AND message.id = requested_message
       FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM bosh_delivery_fences AS fence
     WHERE fence.message_id = requested_message
       AND fence.recipient_id = requested_recipient
       AND fence.session_id = requested_session
       AND fence.response_rid <= requested_rid
       AND fence.expires_at > pg_catalog.clock_timestamp()
       FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    -- Deleting the message cascades to its fence.
    DELETE FROM offline_messages AS message
     WHERE message.recipient_id = requested_recipient
       AND message.id = requested_message;
    RETURN FOUND;
END;
$northstar_bosh_fence_acknowledge$;

CREATE FUNCTION northstar_bosh_fences_release(requested_session UUID)
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_bosh_fences_release$
DECLARE
    released BIGINT;
BEGIN
    IF requested_session IS NULL THEN
        RETURN NULL;
    END IF;
    DELETE FROM bosh_delivery_fences AS fence
     WHERE fence.session_id = requested_session;
    GET DIAGNOSTICS released = ROW_COUNT;
    RETURN released;
END;
$northstar_bosh_fences_release$;

CREATE FUNCTION northstar_bosh_fences_expire(requested_recipient UUID)
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_bosh_fences_expire$
DECLARE
    expired BIGINT;
BEGIN
    IF requested_recipient IS NULL THEN
        RETURN NULL;
    END IF;
    -- Expiry hands the message back to replay, so it takes the spooled row
    -- first, skipping a row another transaction holds, at most 256 at once.
    WITH due AS (
        SELECT message.id
          FROM offline_messages AS message
          JOIN bosh_delivery_fences AS fence ON fence.message_id = message.id
         WHERE message.recipient_id = requested_recipient
           AND fence.expires_at <= pg_catalog.clock_timestamp()
         ORDER BY fence.expires_at, message.id
           FOR UPDATE OF message SKIP LOCKED
         LIMIT 256
    )
    DELETE FROM bosh_delivery_fences AS fence
     USING due
     WHERE fence.message_id = due.id
       AND fence.expires_at <= pg_catalog.clock_timestamp();
    GET DIAGNOSTICS expired = ROW_COUNT;
    RETURN expired;
END;
$northstar_bosh_fences_expire$;

DO $pin_bosh_delivery_fence_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_bosh_fence_bind(uuid,int8,uuid,uuid,uuid,int8)',
        'northstar_bosh_fences_lock_session(uuid)',
        'northstar_bosh_fences_renew(uuid,int8)',
        'northstar_bosh_fence_acknowledge(uuid,int8,uuid,uuid)',
        'northstar_bosh_fences_release(uuid)',
        'northstar_bosh_fences_expire(uuid)'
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
$pin_bosh_delivery_fence_capabilities$;
