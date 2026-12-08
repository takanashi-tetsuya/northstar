-- Account-deletion finalization leases move behind typed capabilities.
-- Runtime keeps SELECT on account_deletion_requests for the non-locking
-- pending-deletion checks and loses INSERT, UPDATE and DELETE: the quiesce
-- capabilities create a request, the account deletion cascade removes it, and
-- finalizers lease, renew, release and hold it only through the functions
-- below. They enforce, even against arbitrary runtime SQL, that a lease lasts
-- 30 to 3600 seconds from the database clock, that a held or expired lease is
-- never extended or taken over except by a fresh claim of an expired one, that
-- every claim counts an attempt, and that a released request becomes due again
-- after the bounded exponential delay derived from its own attempt count, so
-- a compromised runtime cannot postpone recovery indefinitely or erase a
-- pending deletion.
--
-- Claims, renewals and releases lock only the request row; the final
-- deletion holds it after the caller has locked the account rows, the order
-- every quiesce uses.

CREATE FUNCTION northstar_account_deletion_claim(
    requested_user UUID,
    requested_token UUID,
    lease_seconds INTEGER
) RETURNS TABLE(claimed BOOLEAN, username TEXT, attempts INTEGER)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_account_deletion_claim$
DECLARE
    lease_free BOOLEAN;
    counted INTEGER;
BEGIN
    IF requested_user IS NULL OR requested_token IS NULL
       OR lease_seconds IS NULL OR lease_seconds NOT BETWEEN 30 AND 3600 THEN
        RETURN;
    END IF;
    SELECT (request.claim_until IS NULL
            OR request.claim_until <= pg_catalog.clock_timestamp())
      INTO lease_free
      FROM account_deletion_requests AS request
     WHERE request.user_id=requested_user
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF lease_free THEN
        UPDATE account_deletion_requests AS request
           SET claim_token=requested_token,
               claim_until=pg_catalog.clock_timestamp()
                   + pg_catalog.make_interval(secs => lease_seconds),
               attempts=request.attempts + 1
         WHERE request.user_id=requested_user
        RETURNING request.attempts INTO counted;
    END IF;
    RETURN QUERY
    SELECT lease_free, account.username::TEXT, counted
      FROM users AS account
     WHERE account.id=requested_user;
END;
$northstar_account_deletion_claim$;

-- Extend a finalizer's lease while it is still current. An expired lease is
-- never revived: another finalizer may already have claimed the request.
CREATE FUNCTION northstar_account_deletion_renew(
    requested_user UUID,
    requested_token UUID,
    lease_seconds INTEGER
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_account_deletion_renew$
BEGIN
    IF requested_user IS NULL OR requested_token IS NULL
       OR lease_seconds IS NULL OR lease_seconds NOT BETWEEN 30 AND 3600 THEN
        RETURN FALSE;
    END IF;
    UPDATE account_deletion_requests AS request
       SET claim_until=pg_catalog.clock_timestamp()
               + pg_catalog.make_interval(secs => lease_seconds)
     WHERE request.user_id=requested_user
       AND request.claim_token=requested_token
       AND request.claim_until > pg_catalog.clock_timestamp();
    RETURN FOUND;
END;
$northstar_account_deletion_renew$;

-- Lease up to 128 due requests whose lease is free, skipping rows another
-- finalizer is judging, under one batch token.
CREATE FUNCTION northstar_account_deletion_claim_due(
    batch_limit INTEGER,
    requested_token UUID,
    lease_seconds INTEGER
) RETURNS TABLE(user_id UUID, username TEXT, attempts INTEGER)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_account_deletion_claim_due$
BEGIN
    IF batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 128
       OR requested_token IS NULL
       OR lease_seconds IS NULL OR lease_seconds NOT BETWEEN 30 AND 3600 THEN
        RETURN;
    END IF;
    RETURN QUERY
    WITH candidates AS (
        SELECT due.user_id
          FROM account_deletion_requests AS due
         WHERE due.recovery_after <= pg_catalog.clock_timestamp()
           AND (due.claim_until IS NULL
                OR due.claim_until <= pg_catalog.clock_timestamp())
         ORDER BY due.recovery_after, due.requested_at, due.user_id
         LIMIT batch_limit
         FOR UPDATE SKIP LOCKED
    )
    UPDATE account_deletion_requests AS request
       SET claim_token=requested_token,
           claim_until=pg_catalog.clock_timestamp()
               + pg_catalog.make_interval(secs => lease_seconds),
           attempts=request.attempts + 1
      FROM candidates, users AS account
     WHERE request.user_id=candidates.user_id
       AND account.id=request.user_id
    RETURNING request.user_id, account.username::TEXT, request.attempts;
END;
$northstar_account_deletion_claim_due$;

-- Give a lease back after a failed attempt. The request becomes due again
-- after 2^attempts seconds, clamped to 2..1024, computed from the locked row.
CREATE FUNCTION northstar_account_deletion_release(
    requested_user UUID,
    requested_token UUID,
    error_code TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_account_deletion_release$
BEGIN
    IF requested_user IS NULL OR requested_token IS NULL OR error_code IS NULL
       OR pg_catalog.length(error_code) NOT BETWEEN 1 AND 128
       OR error_code ~ '[[:cntrl:]]' THEN
        RETURN FALSE;
    END IF;
    UPDATE account_deletion_requests AS request
       SET claim_token=NULL,
           claim_until=NULL,
           recovery_after=pg_catalog.clock_timestamp()
               + pg_catalog.make_interval(secs =>
                   pg_catalog.power(2, LEAST(GREATEST(request.attempts, 1), 10))),
           last_error_code=error_code
     WHERE request.user_id=requested_user
       AND request.claim_token=requested_token;
    RETURN FOUND;
END;
$northstar_account_deletion_release$;

-- Hold one account's current lease until commit inside the final deletion,
-- after the caller locked the account rows, so no other finalizer can claim
-- the request while the account is deleted.
CREATE FUNCTION northstar_account_deletion_hold(
    requested_user UUID,
    requested_token UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_account_deletion_hold$
BEGIN
    IF requested_user IS NULL OR requested_token IS NULL THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM account_deletion_requests AS request
     WHERE request.user_id=requested_user
       AND request.claim_token=requested_token
       AND request.claim_until > pg_catalog.clock_timestamp()
     FOR UPDATE;
    RETURN FOUND;
END;
$northstar_account_deletion_hold$;

DO $pin_account_deletion_lease_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_account_deletion_claim(uuid,uuid,int4)',
        'northstar_account_deletion_renew(uuid,uuid,int4)',
        'northstar_account_deletion_claim_due(int4,uuid,int4)',
        'northstar_account_deletion_release(uuid,uuid,text)',
        'northstar_account_deletion_hold(uuid,uuid)'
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
$pin_account_deletion_lease_capabilities$;
