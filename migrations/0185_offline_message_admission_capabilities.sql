-- Offline message identity admissions move behind typed capabilities.
-- Runtime keeps SELECT on offline_message_admissions, for the anti-abuse key
-- rotation fence, and loses INSERT, UPDATE and DELETE, so it can no longer
-- lock an admission either. It loses every privilege on
-- offline_message_admission_capacity. An admission changes only through the
-- three functions below, the ledger triggers 0184 made private definers and
-- the foreign keys. They enforce, even against arbitrary runtime SQL, that:
--
-- * an identity is a 32-byte digest admitted with a 32-byte authenticator
--   under a key name of 1 to 64 characters;
-- * an admission names a message spooled for the same recipient, and lives
--   at most the offline retention of 0 to 3650 days plus a safety day;
-- * a recipient holds at most 4096 live admissions and a capacity shard at
--   most 32768, and only an expired admission that no longer names a spooled
--   message is ever removed, at most 128 per shard or 1000 at once.
--
-- The reserve locks the spooled message before any admission, the order the
-- delivery trigger follows when a spooled message is deleted.

CREATE FUNCTION northstar_offline_admission_lock(requested_identity BYTEA)
RETURNS TABLE (recipient_id UUID, payload_key_id TEXT, payload_mac BYTEA)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_admission_lock$
BEGIN
    IF requested_identity IS NULL
       OR pg_catalog.octet_length(requested_identity) <> 32 THEN
        RETURN;
    END IF;
    -- An expired identity never masks the one being admitted. The capacity
    -- trigger frees its shard slot in this transaction.
    DELETE FROM offline_message_admissions AS admission
     WHERE admission.identity_digest = requested_identity
       AND admission.offline_message_id IS NULL
       AND admission.expires_at IS NOT NULL
       AND admission.expires_at <= pg_catalog.clock_timestamp();
    RETURN QUERY
    SELECT admission.recipient_id, admission.payload_key_id::TEXT,
           admission.payload_mac
      FROM offline_message_admissions AS admission
     WHERE admission.identity_digest = requested_identity
       FOR UPDATE;
END;
$northstar_offline_admission_lock$;

CREATE FUNCTION northstar_offline_admission_reserve(
    requested_identity BYTEA,
    requested_key_id TEXT,
    requested_recipient UUID,
    requested_message UUID,
    requested_mac BYTEA,
    ttl_days BIGINT
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_admission_reserve$
DECLARE
    target_shard SMALLINT;
    admitted_at TIMESTAMPTZ;
    recipient_active BIGINT;
BEGIN
    IF requested_identity IS NULL
       OR pg_catalog.octet_length(requested_identity) <> 32
       OR requested_key_id IS NULL
       OR pg_catalog.char_length(requested_key_id) NOT BETWEEN 1 AND 64
       OR requested_recipient IS NULL OR requested_message IS NULL
       OR requested_mac IS NULL OR pg_catalog.octet_length(requested_mac) <> 32
       OR ttl_days IS NULL OR ttl_days NOT BETWEEN 0 AND 3650 THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM offline_messages AS message
     WHERE message.id = requested_message
       AND message.recipient_id = requested_recipient
       FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'unknown';
    END IF;
    IF EXISTS (
        SELECT 1 FROM offline_message_admissions AS admission
         WHERE admission.identity_digest = requested_identity
            OR admission.offline_message_id = requested_message
    ) THEN
        RETURN 'conflict';
    END IF;
    target_shard := (pg_catalog.get_byte(requested_identity, 0) % 64)::SMALLINT;
    -- One instant for the cleanup, the quota and both columns keeps the
    -- retention bound exact.
    admitted_at := pg_catalog.clock_timestamp();
    WITH doomed AS (
        SELECT admission.identity_digest
          FROM offline_message_admissions AS admission
         WHERE admission.capacity_shard = target_shard
           AND admission.offline_message_id IS NULL
           AND admission.expires_at IS NOT NULL
           AND admission.expires_at <= admitted_at
         ORDER BY admission.expires_at, admission.identity_digest
         LIMIT 128
           FOR UPDATE SKIP LOCKED
    )
    DELETE FROM offline_message_admissions AS admission
     USING doomed
     WHERE admission.identity_digest = doomed.identity_digest;
    SELECT pg_catalog.count(*) INTO recipient_active
      FROM offline_message_admissions AS admission
     WHERE admission.recipient_id = requested_recipient
       AND (admission.expires_at IS NULL OR admission.expires_at > admitted_at);
    IF recipient_active >= 4096 THEN
        RETURN 'quota';
    END IF;
    UPDATE offline_message_admission_capacity AS capacity
       SET active_records = capacity.active_records + 1
     WHERE capacity.shard = target_shard
       AND capacity.active_records < 32768;
    IF NOT FOUND THEN
        RETURN 'quota';
    END IF;
    INSERT INTO offline_message_admissions AS admission (
        identity_digest, payload_key_id, recipient_id, offline_message_id,
        capacity_shard, payload_mac, created_at, expires_at
    ) VALUES (
        requested_identity, requested_key_id, requested_recipient,
        requested_message, target_shard, requested_mac, admitted_at,
        CASE WHEN ttl_days = 0 THEN NULL
             ELSE admitted_at + (ttl_days + 1) * INTERVAL '1 day' END
    );
    RETURN 'reserved';
END;
$northstar_offline_admission_reserve$;

CREATE FUNCTION northstar_offline_admissions_expire(batch_limit BIGINT)
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_admissions_expire$
DECLARE
    expired BIGINT;
BEGIN
    IF batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 1000 THEN
        RETURN NULL;
    END IF;
    WITH doomed AS (
        SELECT admission.identity_digest
          FROM offline_message_admissions AS admission
         WHERE admission.offline_message_id IS NULL
           AND admission.expires_at IS NOT NULL
           AND admission.expires_at <= pg_catalog.clock_timestamp()
         ORDER BY admission.expires_at, admission.identity_digest
         LIMIT batch_limit
           FOR UPDATE SKIP LOCKED
    )
    DELETE FROM offline_message_admissions AS admission
     USING doomed
     WHERE admission.identity_digest = doomed.identity_digest;
    GET DIAGNOSTICS expired = ROW_COUNT;
    RETURN expired;
END;
$northstar_offline_admissions_expire$;

DO $pin_offline_message_admission_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_offline_admission_lock(bytea)',
        'northstar_offline_admission_reserve(bytea,text,uuid,uuid,bytea,int8)',
        'northstar_offline_admissions_expire(int8)'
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
$pin_offline_message_admission_capabilities$;
