-- Personal message identity admissions move behind typed capabilities.
-- Runtime keeps SELECT on personal_message_admissions, for retraction target
-- discovery, the anti-abuse key rotation fence and offline replay authority,
-- and loses INSERT, UPDATE and DELETE, so it can no longer lock an admission
-- either. An admission changes only through the four functions below, the
-- projection triggers 0184 made private definers and the foreign keys. They
-- enforce, even against arbitrary runtime SQL, that:
--
-- * an admission is recorded once per identity with a keyed authenticator and
--   at least one durable projection, and an existing one is only returned,
--   locked, for the caller's exact replay comparison;
-- * legacy unkeyed evidence is replaced by a keyed authenticator only when
--   the caller presents the exact stored legacy digest;
-- * an account's admissions are released only inside its deletion: either
--   the account is quiesced for self-service deletion, or a live
--   administrator delete-user claim has issued this account's cleanup in the
--   same transaction;
-- * retention removes only an admission with no remaining projection whose
--   last projection ended at least 720 hours ago, at most 10000 at once.

CREATE FUNCTION northstar_personal_admission_claim(
    requested_id UUID,
    requested_kind TEXT,
    requested_actor_raw TEXT,
    requested_actor TEXT,
    requested_target TEXT,
    requested_value TEXT,
    requested_digest BYTEA,
    requested_key_id TEXT,
    requested_mac BYTEA,
    requested_sender_archive UUID,
    requested_recipient_archive UUID,
    requested_offline_message UUID,
    requested_s2s_outbox UUID
) RETURNS TABLE (
    admitted BOOLEAN,
    admission_id UUID,
    stored_actor_raw TEXT,
    stored_actor TEXT,
    stored_target TEXT,
    stored_value TEXT,
    stored_key_id TEXT,
    stored_mac BYTEA,
    stored_legacy_digest BYTEA,
    stored_sender_archive UUID,
    stored_recipient_archive UUID
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_admission_claim$
DECLARE
    inserted_id UUID;
BEGIN
    IF requested_id IS NULL
       OR requested_kind IS NULL
       OR requested_kind NOT IN ('local-origin','remote-stanza')
       OR requested_actor_raw IS NULL
       OR pg_catalog.octet_length(requested_actor_raw) NOT BETWEEN 1 AND 3071
       OR requested_actor IS NULL
       OR pg_catalog.octet_length(requested_actor) NOT BETWEEN 1 AND 3071
       OR requested_target IS NULL
       OR pg_catalog.octet_length(requested_target) NOT BETWEEN 1 AND 3071
       OR requested_value IS NULL
       OR pg_catalog.octet_length(requested_value) NOT BETWEEN 1 AND 1024
       OR requested_digest IS NULL
       OR pg_catalog.octet_length(requested_digest) <> 32
       OR requested_key_id IS NULL
       OR requested_key_id !~ '^[A-Za-z0-9_-]{16}$'
       OR requested_mac IS NULL
       OR pg_catalog.octet_length(requested_mac) <> 32
       OR (requested_sender_archive IS NULL
           AND requested_recipient_archive IS NULL
           AND requested_offline_message IS NULL
           AND requested_s2s_outbox IS NULL) THEN
        RETURN;
    END IF;
    INSERT INTO personal_message_admissions AS admission
        (id,identity_kind,actor_scope_raw,actor_scope,target_scope,
         identity_value,identity_digest,payload_key_id,payload_mac,
         sender_archive_id,recipient_archive_id,offline_message_id,s2s_outbox_id)
    VALUES (
        requested_id,requested_kind,requested_actor_raw,requested_actor,
        requested_target,requested_value,requested_digest,requested_key_id,
        requested_mac,requested_sender_archive,requested_recipient_archive,
        requested_offline_message,requested_s2s_outbox
    )
    ON CONFLICT (
        identity_kind,
        (pg_catalog.md5(
            'northstar:personal-admission-actor-scope:v1:'::pg_catalog.text
            || actor_scope::pg_catalog.text
        )),
        (pg_catalog.md5(
            'northstar:personal-admission-target-scope:v1:'::pg_catalog.text
            || target_scope::pg_catalog.text
        )),
        identity_digest
    )
    DO NOTHING
    RETURNING admission.id INTO inserted_id;
    IF inserted_id IS NOT NULL THEN
        RETURN QUERY SELECT
            TRUE,inserted_id,NULL::TEXT,NULL::TEXT,NULL::TEXT,NULL::TEXT,
            NULL::TEXT,NULL::BYTEA,NULL::BYTEA,NULL::UUID,NULL::UUID;
        RETURN;
    END IF;
    -- The scope fingerprints only locate the conflicting row; the caller
    -- compares every scope, the raw authority spelling, the identity value
    -- and the payload evidence exactly before it treats the row as a replay.
    RETURN QUERY
        SELECT FALSE,admission.id,
               admission.actor_scope_raw::TEXT,admission.actor_scope::TEXT,
               admission.target_scope::TEXT,admission.identity_value::TEXT,
               admission.payload_key_id::TEXT,admission.payload_mac,
               admission.payload_digest,admission.sender_archive_id,
               admission.recipient_archive_id
          FROM personal_message_admissions admission
         WHERE admission.identity_kind = requested_kind
           AND pg_catalog.md5(
                 'northstar:personal-admission-actor-scope:v1:'::pg_catalog.text
                 || admission.actor_scope::pg_catalog.text
               ) = pg_catalog.md5(
                 'northstar:personal-admission-actor-scope:v1:'::pg_catalog.text
                 || requested_actor
               )
           AND pg_catalog.md5(
                 'northstar:personal-admission-target-scope:v1:'::pg_catalog.text
                 || admission.target_scope::pg_catalog.text
               ) = pg_catalog.md5(
                 'northstar:personal-admission-target-scope:v1:'::pg_catalog.text
                 || requested_target
               )
           AND admission.identity_digest = requested_digest
         FOR UPDATE;
END;
$northstar_personal_admission_claim$;

CREATE FUNCTION northstar_personal_admission_upgrade_legacy(
    requested_id UUID,
    requested_legacy_digest BYTEA,
    requested_key_id TEXT,
    requested_mac BYTEA
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_admission_upgrade_legacy$
BEGIN
    IF requested_id IS NULL
       OR requested_legacy_digest IS NULL
       OR pg_catalog.octet_length(requested_legacy_digest) <> 32
       OR requested_key_id IS NULL
       OR requested_key_id !~ '^[A-Za-z0-9_-]{16}$'
       OR requested_mac IS NULL
       OR pg_catalog.octet_length(requested_mac) <> 32 THEN
        RETURN NULL;
    END IF;
    UPDATE personal_message_admissions admission
       SET payload_key_id = requested_key_id,
           payload_mac = requested_mac,
           payload_digest = NULL
     WHERE admission.id = requested_id
       AND admission.payload_key_id IS NULL
       AND admission.payload_mac IS NULL
       AND admission.payload_digest = requested_legacy_digest;
    RETURN FOUND;
END;
$northstar_personal_admission_upgrade_legacy$;

CREATE FUNCTION northstar_personal_admissions_release_account(
    requested_user UUID,
    requested_account TEXT,
    admin_claim_token TEXT,
    admin_actor UUID,
    admin_actor_username TEXT,
    admin_generation BIGINT,
    admin_target_digest BYTEA
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_admissions_release_account$
DECLARE
    locked_username TEXT;
    locked_disabled BOOLEAN;
    claim_session UUID;
BEGIN
    IF requested_user IS NULL
       OR requested_account IS NULL
       OR pg_catalog.octet_length(requested_account) NOT BETWEEN 3 AND 3071
       OR pg_catalog.strpos(requested_account,'@') <= 1
       OR pg_catalog.split_part(requested_account,'@',2) = ''
       OR pg_catalog.split_part(requested_account,'@',3) <> ''
       OR pg_catalog.strpos(requested_account,'/') <> 0 THEN
        RETURN NULL;
    END IF;
    SELECT account.username,account.is_disabled
      INTO locked_username,locked_disabled
      FROM users account
     WHERE account.id = requested_user
     FOR UPDATE;
    IF NOT FOUND
       OR pg_catalog.split_part(requested_account,'@',1) <> locked_username THEN
        RETURN FALSE;
    END IF;
    IF admin_claim_token IS NULL THEN
        -- The precondition northstar_user_delete_quiesced finalizes.
        IF NOT locked_disabled OR NOT EXISTS (
            SELECT 1 FROM account_deletion_requests request
             WHERE request.user_id = requested_user
        ) THEN
            RETURN FALSE;
        END IF;
    ELSE
        IF admin_actor IS NULL OR admin_actor = requested_user THEN
            RETURN FALSE;
        END IF;
        claim_session := northstar_admin_command_lock_claim(
            admin_claim_token,admin_actor,admin_actor_username,admin_generation,
            'http://jabber.org/protocol/admin#delete-user',admin_target_digest);
        IF claim_session IS NULL THEN
            RETURN FALSE;
        END IF;
        -- northstar_admin_command_issue_delete_cleanup binds the exact bare
        -- JID, in the administrator's own domain, to the claimed operation.
        PERFORM 1
           FROM admin_command_sessions command_session
           JOIN admin_session_cleanup_effects effect
             ON effect.command_operation_id = command_session.operation_id
          WHERE command_session.id = claim_session
            AND effect.kind = 'account_generation'
            AND effect.user_id = requested_user
            AND effect.bare_jid = requested_account;
        IF NOT FOUND THEN
            RETURN FALSE;
        END IF;
    END IF;
    -- Lock in one total order so two deletions at opposite ends of one
    -- conversation contend instead of deadlocking. The fingerprints only
    -- select index candidates; the scope comparison is exact.
    WITH released AS MATERIALIZED (
        SELECT admission.id
          FROM personal_message_admissions admission
         WHERE (pg_catalog.md5(
                    'northstar:personal-admission-scope:v1:' || admission.actor_scope)
                  = pg_catalog.md5(
                    'northstar:personal-admission-scope:v1:' || requested_account)
                AND admission.actor_scope = requested_account)
            OR (pg_catalog.md5(
                    'northstar:personal-admission-scope:v1:' || admission.target_scope)
                  = pg_catalog.md5(
                    'northstar:personal-admission-scope:v1:' || requested_account)
                AND admission.target_scope = requested_account)
         ORDER BY admission.id
         FOR UPDATE
    )
    DELETE FROM personal_message_admissions admission
     USING released
     WHERE admission.id = released.id;
    RETURN TRUE;
END;
$northstar_personal_admissions_release_account$;

CREATE FUNCTION northstar_personal_admissions_expire(
    requested_cutoff TIMESTAMPTZ,
    batch_limit BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_admissions_expire$
DECLARE
    effective_cutoff TIMESTAMPTZ;
    expired_count BIGINT;
BEGIN
    IF requested_cutoff IS NULL
       OR batch_limit IS NULL
       OR batch_limit NOT BETWEEN 1 AND 10000 THEN
        RETURN NULL;
    END IF;
    -- A caller may only shorten the batch, never the replay grace.
    effective_cutoff := LEAST(
        requested_cutoff,
        pg_catalog.clock_timestamp() - INTERVAL '720 hours'
    );
    WITH expired AS MATERIALIZED (
        SELECT admission.id
          FROM personal_message_admissions admission
         WHERE admission.sender_archive_id IS NULL
           AND admission.recipient_archive_id IS NULL
           AND admission.offline_message_id IS NULL
           AND admission.s2s_outbox_id IS NULL
           AND admission.delivery_completed_at IS NOT NULL
           AND admission.delivery_completed_at < effective_cutoff
         ORDER BY admission.delivery_completed_at,admission.id
         LIMIT batch_limit
         FOR UPDATE SKIP LOCKED
    )
    DELETE FROM personal_message_admissions admission
     USING expired
     WHERE admission.id = expired.id;
    GET DIAGNOSTICS expired_count = ROW_COUNT;
    RETURN expired_count;
END;
$northstar_personal_admissions_expire$;

DO $pin_personal_message_admission_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_personal_admission_claim(uuid,text,text,text,text,text,bytea,text,bytea,uuid,uuid,uuid,uuid)',
        'northstar_personal_admission_upgrade_legacy(uuid,bytea,text,bytea)',
        'northstar_personal_admissions_release_account(uuid,text,text,uuid,text,int8,bytea)',
        'northstar_personal_admissions_expire(timestamptz,int8)'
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
$pin_personal_message_admission_capabilities$;
