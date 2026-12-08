-- Administrator service message deliveries move behind typed capabilities.
-- Runtime keeps SELECT on admin_service_message_deliveries, for the
-- pre-enqueue claim check, and loses INSERT, UPDATE and DELETE, so it can no
-- longer lock a delivery either. A delivery changes only through the two
-- functions below and the account foreign key. They enforce, even against
-- arbitrary runtime SQL, that:
--
-- * only an enabled account at its current authentication generation claims
--   its messages, each for 30 seconds, the welcome message once per account
--   and the message of the day once per revision and day;
-- * a claim completes only under its exact claim identity;
-- * only message-of-the-day rows whose delivery or claim ended more than 90
--   days ago are purged, at most 1000 per claim.

CREATE FUNCTION northstar_admin_service_messages_claim(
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
    -- concurrent logins skip the rows another one is already deleting.
    WITH purged AS MATERIALIZED (
        SELECT delivery.kind,delivery.revision,delivery.user_id,delivery.delivery_date
          FROM admin_service_message_deliveries delivery
         WHERE delivery.kind = 'motd'
           AND COALESCE(delivery.delivered_at,delivery.claim_expires_at)
               < pg_catalog.clock_timestamp() - INTERVAL '90 days'
         ORDER BY COALESCE(delivery.delivered_at,delivery.claim_expires_at)
         LIMIT 1000
         FOR UPDATE SKIP LOCKED
    )
    DELETE FROM admin_service_message_deliveries delivery
     USING purged
     WHERE delivery.kind = purged.kind
       AND delivery.revision = purged.revision
       AND delivery.user_id = purged.user_id
       AND delivery.delivery_date = purged.delivery_date;
END;
$northstar_admin_service_messages_claim$;

CREATE FUNCTION northstar_admin_service_message_complete(
    requested_kind TEXT,
    requested_revision UUID,
    requested_user UUID,
    requested_date DATE,
    requested_claim UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_admin_service_message_complete$
BEGIN
    IF requested_kind IS NULL
       OR requested_kind NOT IN ('motd','welcome')
       OR requested_revision IS NULL
       OR requested_user IS NULL
       OR requested_date IS NULL
       OR requested_claim IS NULL THEN
        RETURN NULL;
    END IF;
    UPDATE admin_service_message_deliveries delivery
       SET delivered_at = pg_catalog.clock_timestamp(),
           claim_id = NULL,
           claim_expires_at = NULL
     WHERE delivery.kind = requested_kind
       AND delivery.revision = requested_revision
       AND delivery.user_id = requested_user
       AND delivery.delivery_date = requested_date
       AND delivery.claim_id = requested_claim
       AND delivery.delivered_at IS NULL;
    RETURN FOUND;
END;
$northstar_admin_service_message_complete$;

DO $pin_admin_service_message_delivery_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_admin_service_messages_claim(uuid,int8)',
        'northstar_admin_service_message_complete(text,uuid,uuid,date,uuid)'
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
$pin_admin_service_message_delivery_capabilities$;
