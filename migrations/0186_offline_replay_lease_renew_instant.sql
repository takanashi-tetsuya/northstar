-- Renewing an offline replay lease takes one instant for both columns. The
-- 0181 renewal read the clock once for renewed_at and again for expires_at,
-- so a renewed lease lived a few microseconds past its requested lifetime,
-- and only the evaluation order of the two assignments kept a 75-second
-- renewal inside the 75-second lease floor. The callable identity, the
-- bounds and the owner and expiry checks are unchanged.

CREATE OR REPLACE FUNCTION northstar_offline_replay_lease_renew(
    requested_recipient UUID,
    requested_resource TEXT,
    requested_owner UUID,
    lease_seconds BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_replay_lease_renew$
DECLARE
    renewed_at_instant TIMESTAMPTZ;
BEGIN
    IF requested_recipient IS NULL OR requested_resource IS NULL
       OR requested_owner IS NULL
       OR lease_seconds IS NULL OR lease_seconds NOT BETWEEN 75 AND 300 THEN
        RETURN NULL;
    END IF;
    renewed_at_instant := pg_catalog.clock_timestamp();
    UPDATE offline_replay_leases AS lease
       SET renewed_at = renewed_at_instant,
           expires_at = renewed_at_instant + lease_seconds * INTERVAL '1 second'
     WHERE lease.recipient_id = requested_recipient
       AND lease.resource = requested_resource
       AND lease.owner_token = requested_owner
       AND lease.expires_at > renewed_at_instant;
    RETURN FOUND;
END;
$northstar_offline_replay_lease_renew$;

DO $pin_offline_replay_lease_renew_instant$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_offline_replay_lease_renew(uuid,text,uuid,int8)'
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
$pin_offline_replay_lease_renew_instant$;
