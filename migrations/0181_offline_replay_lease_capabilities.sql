-- XEP-0160 offline replay leases move behind typed capabilities. Runtime
-- loses every privilege on offline_replay_leases: a lease is acquired,
-- renewed and released only through the three functions below, so the
-- runtime login can no longer read another resource's owner token, shorten
-- or extend a lease outside 75 to 300 seconds, take over a lease before it
-- expires, or renew or release a lease it does not own. The functions
-- enforce, even against arbitrary runtime SQL, that:
--
-- * an acquisition takes over an existing resource lease only once it has
--   expired, and otherwise reports the database's own expiry and wait;
-- * a renewal extends only the exact unexpired owner, measured on the
--   database clock;
-- * a release removes only the exact owner.
--
-- A compromised runtime can still acquire and renew the lease of any
-- account resource whose lease has expired; the lease fences concurrent
-- replay, it does not prove the caller authenticated as the account.

CREATE FUNCTION northstar_offline_replay_lease_acquire(
    requested_recipient UUID,
    requested_resource TEXT,
    requested_owner UUID,
    lease_seconds BIGINT
) RETURNS TABLE (
    acquired_at TIMESTAMPTZ,
    busy_until TIMESTAMPTZ,
    retry_after_ms BIGINT
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_replay_lease_acquire$
DECLARE
    observed TIMESTAMPTZ;
    acquired TIMESTAMPTZ;
BEGIN
    IF requested_recipient IS NULL OR requested_resource IS NULL
       OR pg_catalog.octet_length(requested_resource) NOT BETWEEN 1 AND 1023
       OR requested_owner IS NULL
       OR lease_seconds IS NULL OR lease_seconds NOT BETWEEN 75 AND 300 THEN
        RETURN;
    END IF;
    -- A conflicting lease can disappear between the two statements when its
    -- owner releases it, so the pair is tried twice.
    FOR attempt IN 1..2 LOOP
        observed := pg_catalog.clock_timestamp();
        INSERT INTO offline_replay_leases AS lease (
            recipient_id, resource, owner_token,
            acquired_at, renewed_at, expires_at
        ) VALUES (
            requested_recipient, requested_resource, requested_owner,
            observed, observed,
            observed + lease_seconds * INTERVAL '1 second'
        )
        ON CONFLICT (recipient_id, resource) DO UPDATE
           SET owner_token = EXCLUDED.owner_token,
               acquired_at = EXCLUDED.acquired_at,
               renewed_at = EXCLUDED.renewed_at,
               expires_at = EXCLUDED.expires_at
         WHERE lease.expires_at <= observed
        RETURNING lease.acquired_at INTO acquired;
        IF acquired IS NOT NULL THEN
            acquired_at := acquired;
            busy_until := NULL;
            retry_after_ms := NULL;
            RETURN NEXT;
            RETURN;
        END IF;
        SELECT NULL::TIMESTAMPTZ,
               lease.expires_at,
               GREATEST(
                 0,
                 pg_catalog.ceil(
                   EXTRACT(EPOCH FROM (lease.expires_at - pg_catalog.clock_timestamp()))
                   * 1000
                 )
               )::BIGINT
          INTO acquired_at, busy_until, retry_after_ms
          FROM offline_replay_leases AS lease
         WHERE lease.recipient_id = requested_recipient
           AND lease.resource = requested_resource;
        IF FOUND THEN
            RETURN NEXT;
            RETURN;
        END IF;
    END LOOP;
    -- Both attempts lost the conflict: one row without a lease or a wait.
    acquired_at := NULL;
    busy_until := NULL;
    retry_after_ms := NULL;
    RETURN NEXT;
END;
$northstar_offline_replay_lease_acquire$;

CREATE FUNCTION northstar_offline_replay_lease_renew(
    requested_recipient UUID,
    requested_resource TEXT,
    requested_owner UUID,
    lease_seconds BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_replay_lease_renew$
BEGIN
    IF requested_recipient IS NULL OR requested_resource IS NULL
       OR requested_owner IS NULL
       OR lease_seconds IS NULL OR lease_seconds NOT BETWEEN 75 AND 300 THEN
        RETURN NULL;
    END IF;
    UPDATE offline_replay_leases AS lease
       SET renewed_at = pg_catalog.clock_timestamp(),
           expires_at = pg_catalog.clock_timestamp()
                        + lease_seconds * INTERVAL '1 second'
     WHERE lease.recipient_id = requested_recipient
       AND lease.resource = requested_resource
       AND lease.owner_token = requested_owner
       AND lease.expires_at > pg_catalog.clock_timestamp();
    RETURN FOUND;
END;
$northstar_offline_replay_lease_renew$;

CREATE FUNCTION northstar_offline_replay_lease_release(
    requested_recipient UUID,
    requested_resource TEXT,
    requested_owner UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_replay_lease_release$
BEGIN
    IF requested_recipient IS NULL OR requested_resource IS NULL
       OR requested_owner IS NULL THEN
        RETURN NULL;
    END IF;
    DELETE FROM offline_replay_leases AS lease
     WHERE lease.recipient_id = requested_recipient
       AND lease.resource = requested_resource
       AND lease.owner_token = requested_owner;
    RETURN FOUND;
END;
$northstar_offline_replay_lease_release$;

DO $pin_offline_replay_lease_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_offline_replay_lease_acquire(uuid,text,uuid,int8)',
        'northstar_offline_replay_lease_renew(uuid,text,uuid,int8)',
        'northstar_offline_replay_lease_release(uuid,text,uuid)'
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
$pin_offline_replay_lease_capabilities$;
