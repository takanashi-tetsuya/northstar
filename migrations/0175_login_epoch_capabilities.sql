-- XEP-0388 user-agent login epochs move behind typed capabilities. Runtime
-- keeps SELECT on user_agent_login_epochs for the replacement projection and
-- loses every privilege on user_agent_login_epoch_sequences and
-- user_agent_login_epoch_stages: it allocates, publishes and expires epochs
-- only through the functions below. They enforce, even against arbitrary
-- runtime SQL, that an epoch is staged only for an enabled account at the
-- expected generation with a bounded lifetime, that the allocation sequence
-- and the published epoch only advance, and that an epoch is published only
-- from its own unexpired stage while its connection holds a live lease or,
-- when the caller allows it, a binding claim. A function cannot verify the
-- authentication proof: the caller does.
--
-- Staging holds the account row at SHARE strength and publication at UPDATE
-- strength before either touches an epoch row, the order account deletion,
-- whose cascade removes the stage, already takes.

CREATE FUNCTION northstar_login_epoch_stage(
    requested_user UUID,
    requested_device UUID,
    expected_generation BIGINT,
    requested_connection UUID,
    requested_operation UUID,
    ttl_seconds INTEGER
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_login_epoch_stage$
DECLARE
    allocated BIGINT;
BEGIN
    IF requested_user IS NULL OR requested_device IS NULL
       OR expected_generation IS NULL OR requested_connection IS NULL
       OR requested_operation IS NULL
       OR ttl_seconds IS NULL OR ttl_seconds NOT BETWEEN 1 AND 3600 THEN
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
    INSERT INTO user_agent_login_epoch_sequences AS allocation
        (user_id, device_id, allocated_epoch)
    VALUES (
        requested_user, requested_device,
        COALESCE((
            SELECT published.epoch FROM user_agent_login_epochs AS published
             WHERE published.user_id=requested_user
               AND published.device_id=requested_device
        ), 0) + 1
    )
    ON CONFLICT (user_id, device_id) DO UPDATE
    SET allocated_epoch=allocation.allocated_epoch + 1,
        updated_at=pg_catalog.clock_timestamp()
    RETURNING allocation.allocated_epoch INTO allocated;
    INSERT INTO user_agent_login_epoch_stages
        (operation_id, connection_id, user_id, device_id, auth_generation,
         epoch, expires_at)
    VALUES (requested_operation, requested_connection, requested_user,
            requested_device, expected_generation, allocated,
            pg_catalog.clock_timestamp()
                + pg_catalog.make_interval(secs => ttl_seconds));
    RETURN allocated;
END;
$northstar_login_epoch_stage$;

-- Publish one staged epoch after the terminal authentication frame was
-- written. A stage whose epoch is not above the durable one lost to a later
-- login on the same device: nothing is published and the stage is left to
-- expire, so the caller rolls its binding back.
CREATE FUNCTION northstar_login_epoch_publish(
    requested_operation UUID,
    requested_connection UUID,
    requested_user UUID,
    requested_device UUID,
    expected_generation BIGINT,
    allow_binding_claim BOOLEAN
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_login_epoch_publish$
DECLARE
    account_generation BIGINT;
    account_disabled BOOLEAN;
    staged BIGINT;
    published BIGINT;
BEGIN
    IF requested_operation IS NULL OR requested_connection IS NULL
       OR requested_user IS NULL OR requested_device IS NULL
       OR expected_generation IS NULL OR allow_binding_claim IS NULL THEN
        RETURN NULL;
    END IF;
    SELECT account.auth_generation, account.is_disabled
      INTO account_generation, account_disabled
      FROM users AS account
     WHERE account.id=requested_user
     FOR UPDATE OF account;
    IF NOT FOUND OR account_disabled
       OR account_generation <> expected_generation THEN
        RETURN NULL;
    END IF;
    SELECT stage.epoch INTO staged
      FROM user_agent_login_epoch_stages AS stage
     WHERE stage.operation_id=requested_operation
       AND stage.connection_id=requested_connection
       AND stage.user_id=requested_user
       AND stage.device_id=requested_device
       AND stage.auth_generation=expected_generation
       AND stage.expires_at > pg_catalog.clock_timestamp()
       AND (
           EXISTS (
               SELECT 1 FROM deployment_session_leases AS lease
                WHERE lease.connection_id=stage.connection_id
                  AND lease.user_id=stage.user_id
                  AND lease.lease_until > pg_catalog.clock_timestamp()
           )
           OR (allow_binding_claim AND EXISTS (
               SELECT 1 FROM deployment_session_binding_claims AS claim
                WHERE claim.connection_id=stage.connection_id
                  AND claim.user_id=stage.user_id
                  AND claim.expires_at > pg_catalog.clock_timestamp()
           ))
       )
     FOR UPDATE OF stage;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    INSERT INTO user_agent_login_epochs AS durable (user_id, device_id, epoch)
    VALUES (requested_user, requested_device, staged)
    ON CONFLICT (user_id, device_id) DO UPDATE
    SET epoch=EXCLUDED.epoch,
        updated_at=pg_catalog.clock_timestamp()
    WHERE durable.epoch < EXCLUDED.epoch
    RETURNING durable.epoch INTO published;
    IF published IS NULL THEN
        RETURN NULL;
    END IF;
    DELETE FROM user_agent_login_epoch_stages AS stage
     WHERE stage.operation_id=requested_operation
       AND stage.connection_id=requested_connection;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'staged login epoch publication fence was lost';
    END IF;
    RETURN published;
END;
$northstar_login_epoch_publish$;

CREATE FUNCTION northstar_login_epoch_stage_cleanup(batch_limit INTEGER)
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_login_epoch_stage_cleanup$
DECLARE
    deleted BIGINT;
BEGIN
    IF batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 10000 THEN
        RETURN 0;
    END IF;
    DELETE FROM user_agent_login_epoch_stages AS stage
     WHERE stage.operation_id IN (
         SELECT expired.operation_id
           FROM user_agent_login_epoch_stages AS expired
          WHERE expired.expires_at <= pg_catalog.clock_timestamp()
          ORDER BY expired.expires_at, expired.operation_id
          LIMIT batch_limit
     );
    GET DIAGNOSTICS deleted = ROW_COUNT;
    RETURN deleted;
END;
$northstar_login_epoch_stage_cleanup$;

DO $pin_login_epoch_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_login_epoch_stage(uuid,uuid,int8,uuid,uuid,int4)',
        'northstar_login_epoch_publish(uuid,uuid,uuid,uuid,int8,bool)',
        'northstar_login_epoch_stage_cleanup(int4)'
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
$pin_login_epoch_capabilities$;
