-- C9-16: a routine password change keeps enrolled passkeys and unconsumed
-- OMEMO transfer packages, and disabling an account blocks their use while
-- keeping them for re-enablement.  An administrator who believes an account
-- is compromised revokes them explicitly with this capability.
--
-- In one transaction it advances the account's credential generation, which
-- invalidates API bearers, FAST tokens and resumable streams exactly as an
-- administrator disable does, deletes every enrolled passkey and pending
-- passkey ceremony, and revokes every transfer that was not consumed.  A
-- revoked transfer keeps its poll capability for at most 24 hours, the same
-- window as a revocation by its owner.  Consumed transfers, the consumed
-- generation high-water mark, the password and the account's enabled and
-- administrator flags are unchanged.
--
-- Outcomes: the target's previous credential generation, or -1 when the
-- target does not exist, -2 when the actor is not an enabled administrator
-- holding the presented bearer at the expected generation, and -3 when the
-- actor names its own account.
CREATE FUNCTION northstar_user_revoke_compromised_credentials_api(
    requested_actor_id UUID,
    expected_actor_generation BIGINT,
    requested_session_hash BYTEA,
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
    PERFORM pg_catalog.pg_advisory_xact_lock(5645368709120101);
    PERFORM id FROM users WHERE id=ANY(ARRAY[requested_actor_id,requested_target_id])
      ORDER BY id FOR UPDATE;
    PERFORM 1 FROM users actor JOIN api_sessions session ON session.user_id=actor.id
     WHERE actor.id=requested_actor_id
       AND actor.auth_generation=expected_actor_generation
       AND actor.is_admin AND NOT actor.is_disabled
       AND session.token_hash=requested_session_hash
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

DO $pin_account_compromise_revocation$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_user_revoke_compromised_credentials_api(uuid,int8,bytea,uuid)'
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
$pin_account_compromise_revocation$;
