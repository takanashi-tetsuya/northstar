-- REST API bearer sessions move behind typed capabilities. Runtime keeps
-- SELECT on api_sessions for non-locking owner discovery and login replay,
-- and loses INSERT, UPDATE and DELETE: it creates, holds, ends and cleans up
-- sessions only through the functions below. They enforce, even against
-- arbitrary runtime SQL, that a session is created only for an enabled
-- account at the expected generation with a bounded lifetime, that an
-- account keeps at most 32 sessions, and that every creation and logout
-- writes its audit row in the same transaction. A function cannot verify the
-- password or passkey proof: the caller does.
--
-- Creation and logout hold the account row at SHARE strength before they
-- touch a session, the users -> api_sessions order every bearer
-- authorization, password change and status change already takes.

CREATE FUNCTION northstar_api_session_create(
    requested_id UUID,
    requested_user UUID,
    expected_generation BIGINT,
    requested_token_hash BYTEA,
    ttl_hours INTEGER,
    audit_request_id UUID
) RETURNS TIMESTAMPTZ
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_session_create$
DECLARE
    created_until TIMESTAMPTZ;
BEGIN
    IF requested_id IS NULL OR requested_user IS NULL
       OR expected_generation IS NULL OR requested_token_hash IS NULL
       OR pg_catalog.octet_length(requested_token_hash) <> 32
       OR ttl_hours IS NULL OR ttl_hours NOT BETWEEN 1 AND 8760 THEN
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
    -- Serialize creation per account so concurrent logins cannot race past
    -- the session bound.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(requested_user::TEXT, 0));
    DELETE FROM api_sessions AS session
     WHERE session.user_id=requested_user
       AND session.expires_at <= pg_catalog.clock_timestamp();
    -- Make room for the new session before inserting it, keeping the 31
    -- newest.
    DELETE FROM api_sessions AS session
     WHERE session.user_id=requested_user
       AND session.id NOT IN (
           SELECT kept.id FROM api_sessions AS kept
            WHERE kept.user_id=requested_user
            ORDER BY kept.created_at DESC, kept.id DESC
            LIMIT 31
       );
    INSERT INTO api_sessions AS session (id, user_id, token_hash, expires_at)
    VALUES (requested_id, requested_user, requested_token_hash,
            pg_catalog.clock_timestamp()
                + pg_catalog.make_interval(hours => ttl_hours))
    RETURNING session.expires_at INTO created_until;
    INSERT INTO audit_log(actor_id, action, target, details, request_id)
    VALUES (requested_user, 'user.session.login', requested_user::TEXT,
            '{}'::jsonb, audit_request_id);
    RETURN created_until;
END;
$northstar_api_session_create$;

-- Lock one live bearer of an account until commit. The caller has already
-- locked the account row; SHARE fences logout and revocation, and the
-- exclusive form also serializes two password changes through one bearer.
CREATE FUNCTION northstar_api_session_hold(
    requested_user UUID,
    requested_token_hash BYTEA,
    exclusive_hold BOOLEAN
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_session_hold$
BEGIN
    IF requested_user IS NULL OR requested_token_hash IS NULL
       OR exclusive_hold IS NULL THEN
        RETURN FALSE;
    END IF;
    IF exclusive_hold THEN
        PERFORM 1 FROM api_sessions AS session
         WHERE session.user_id=requested_user
           AND session.token_hash=requested_token_hash
           AND session.expires_at > pg_catalog.clock_timestamp()
         FOR UPDATE;
    ELSE
        PERFORM 1 FROM api_sessions AS session
         WHERE session.user_id=requested_user
           AND session.token_hash=requested_token_hash
           AND session.expires_at > pg_catalog.clock_timestamp()
         FOR SHARE;
    END IF;
    RETURN FOUND;
END;
$northstar_api_session_hold$;

CREATE FUNCTION northstar_api_session_logout(
    requested_token_hash BYTEA,
    audit_request_id UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_session_logout$
DECLARE
    session_owner UUID;
BEGIN
    IF requested_token_hash IS NULL OR audit_request_id IS NULL THEN
        RETURN FALSE;
    END IF;
    -- Discover the owner without a row mark, then lock the account before the
    -- session; the DELETE rechecks both, so a concurrent revocation leaves an
    -- idempotent no-op.
    SELECT session.user_id INTO session_owner
      FROM api_sessions AS session
     WHERE session.token_hash=requested_token_hash;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM users AS account WHERE account.id=session_owner FOR SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    DELETE FROM api_sessions AS session
     WHERE session.token_hash=requested_token_hash
       AND session.user_id=session_owner;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    INSERT INTO audit_log(actor_id, action, target, details, request_id)
    VALUES (session_owner, 'user.session.logout', session_owner::TEXT,
            '{}'::jsonb, audit_request_id);
    RETURN TRUE;
END;
$northstar_api_session_logout$;

-- Revocation only removes authority: a caller that has already fenced the
-- account ends every session.
CREATE FUNCTION northstar_api_session_revoke_account(requested_user UUID)
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_session_revoke_account$
DECLARE
    revoked BIGINT;
BEGIN
    IF requested_user IS NULL THEN
        RETURN 0;
    END IF;
    DELETE FROM api_sessions AS session WHERE session.user_id=requested_user;
    GET DIAGNOSTICS revoked = ROW_COUNT;
    RETURN revoked;
END;
$northstar_api_session_revoke_account$;

CREATE FUNCTION northstar_api_session_cleanup()
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_api_session_cleanup$
DECLARE
    deleted BIGINT;
BEGIN
    DELETE FROM api_sessions AS session
     WHERE session.expires_at <= pg_catalog.clock_timestamp();
    GET DIAGNOSTICS deleted = ROW_COUNT;
    RETURN deleted;
END;
$northstar_api_session_cleanup$;

DO $pin_api_session_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_api_session_create(uuid,uuid,int8,bytea,int4,uuid)',
        'northstar_api_session_hold(uuid,bytea,bool)',
        'northstar_api_session_logout(bytea,uuid)',
        'northstar_api_session_revoke_account(uuid)',
        'northstar_api_session_cleanup()'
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
$pin_api_session_capabilities$;
