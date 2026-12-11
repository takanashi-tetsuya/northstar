-- The service message claim purged old message-of-the-day deliveries with a
-- predicate on the volatile clock_timestamp(), which cannot bound an index
-- scan. Every initial presence therefore filtered the whole delivery ledger,
-- including the welcome row each account keeps forever. The claim now reads
-- the purge cutoff once into a variable, a partial index on the
-- message-of-the-day retention instant serves the bounded, ordered purge,
-- and the purge deletes the rows it locked by tuple identity rather than by
-- a key join that hashed the whole ledger.
-- The callable identity, its result, its leases and its purge bounds are
-- unchanged.

CREATE INDEX IF NOT EXISTS admin_service_message_deliveries_motd_retention_idx
    ON admin_service_message_deliveries (COALESCE(delivered_at, claim_expires_at))
    WHERE kind = 'motd';

CREATE OR REPLACE FUNCTION northstar_admin_service_messages_claim(
    requested_user UUID,
    expected_generation BIGINT
) RETURNS TABLE (
    message_kind TEXT,
    message_body TEXT,
    message_revision UUID,
    message_date DATE,
    message_claim UUID
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_admin_service_messages_claim$
DECLARE
    service_message RECORD;
    claim_day DATE;
    next_claim UUID;
    leased BOOLEAN;
    welcome_claimable BOOLEAN;
    purge_cutoff TIMESTAMPTZ;
BEGIN
    IF requested_user IS NULL
       OR expected_generation IS NULL
       OR expected_generation < 0 THEN
        RETURN;
    END IF;
    PERFORM 1 FROM users account
     WHERE account.id = requested_user
       AND NOT account.is_disabled
       AND account.auth_generation = expected_generation;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    FOR service_message IN
        SELECT message.kind,message.body,message.revision
          FROM admin_service_messages message
         ORDER BY message.kind
    LOOP
        next_claim := pg_catalog.gen_random_uuid();
        leased := FALSE;
        IF service_message.kind = 'welcome' THEN
            -- Once per account, not once per edited revision: only an
            -- expired, never-completed first delivery may be reclaimed.
            claim_day := DATE '1970-01-01';
            SELECT delivery.delivered_at IS NULL
                   AND delivery.claim_expires_at <= pg_catalog.statement_timestamp()
              INTO welcome_claimable
              FROM admin_service_message_deliveries delivery
             WHERE delivery.kind = 'welcome' AND delivery.user_id = requested_user
             FOR UPDATE;
            IF NOT FOUND THEN
                -- Two first logins both see no row; the loser waits on the
                -- winner's index entry and then finds the welcome claimed.
                INSERT INTO admin_service_message_deliveries
                    (kind,revision,user_id,delivery_date,delivered_at,claim_id,claim_expires_at)
                VALUES (
                    'welcome',service_message.revision,requested_user,claim_day,NULL,
                    next_claim,pg_catalog.statement_timestamp() + INTERVAL '30 seconds'
                )
                ON CONFLICT DO NOTHING
                RETURNING TRUE INTO leased;
            ELSIF welcome_claimable THEN
                UPDATE admin_service_message_deliveries delivery
                   SET revision = service_message.revision,
                       claim_id = next_claim,
                       claim_expires_at = pg_catalog.statement_timestamp() + INTERVAL '30 seconds'
                 WHERE delivery.kind = 'welcome' AND delivery.user_id = requested_user;
                leased := FOUND;
            END IF;
        ELSE
            claim_day := CURRENT_DATE;
            INSERT INTO admin_service_message_deliveries AS delivery
                (kind,revision,user_id,delivery_date,delivered_at,claim_id,claim_expires_at)
            VALUES (
                service_message.kind,service_message.revision,requested_user,claim_day,
                NULL,next_claim,pg_catalog.statement_timestamp() + INTERVAL '30 seconds'
            )
            ON CONFLICT (kind,revision,user_id,delivery_date) DO UPDATE
               SET claim_id = EXCLUDED.claim_id,
                   claim_expires_at = EXCLUDED.claim_expires_at
             WHERE delivery.delivered_at IS NULL
               AND delivery.claim_expires_at <= pg_catalog.statement_timestamp()
            RETURNING TRUE INTO leased;
        END IF;
        IF COALESCE(leased,FALSE) THEN
            message_kind := service_message.kind;
            message_body := service_message.body;
            message_revision := service_message.revision;
            message_date := claim_day;
            message_claim := next_claim;
            RETURN NEXT;
        END IF;
    END LOOP;
    -- Keep the ledger bounded without a table-wide blocking delete:
    -- concurrent logins skip the rows another one is already deleting. The
    -- cutoff is read once so the purge can range-scan the partial
    -- message-of-the-day index instead of filtering every welcome row.
    purge_cutoff := pg_catalog.clock_timestamp() - INTERVAL '90 days';
    -- The locked rows are deleted by tuple identity: a join on the key let
    -- the planner hash the whole ledger for at most 1000 rows.
    WITH purged AS MATERIALIZED (
        SELECT delivery.ctid AS row_identity
          FROM admin_service_message_deliveries delivery
         WHERE delivery.kind = 'motd'
           AND COALESCE(delivery.delivered_at,delivery.claim_expires_at) < purge_cutoff
         ORDER BY COALESCE(delivery.delivered_at,delivery.claim_expires_at)
         LIMIT 1000
         FOR UPDATE SKIP LOCKED
    )
    DELETE FROM admin_service_message_deliveries delivery
     WHERE delivery.ctid = ANY (ARRAY(SELECT purged.row_identity FROM purged))
       AND delivery.kind = 'motd';
END;
$northstar_admin_service_messages_claim$;

DO $pin_admin_service_message_claim_cutoff$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_admin_service_messages_claim(uuid,int8)'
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
$pin_admin_service_message_claim_cutoff$;
