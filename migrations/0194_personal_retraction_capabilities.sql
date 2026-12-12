-- Personal retraction replay evidence moves behind typed capabilities.
-- Runtime keeps SELECT on personal_retraction_intents and
-- personal_retraction_action_projections, for the replay comparison, the
-- offline replay authority and the abuse fence, and loses INSERT, UPDATE and
-- DELETE, so it can no longer lock either table directly. The evidence
-- changes only through the functions below and the foreign keys. They
-- enforce, even against arbitrary runtime SQL, that:
--
-- * a new intent carries keyed semantic and owner evidence, and keyed C2S
--   evidence exactly when it requests a local delivery, and keeps the
--   30-day replay window the table default gives it;
-- * legacy digest evidence is replaced by keyed evidence only on a row that
--   still holds the complete legacy shape;
-- * an intent receives its projection plan once, with at most two owners;
-- * a requested C2S delivery or S2S projection is bound once, and only when
--   the intent requested it;
-- * expiry removes at most 10,000 intents per call, only after their
--   replay window ended and no live delivery or outbox row still owns them.

CREATE FUNCTION northstar_personal_retraction_intent_record(
    requested_id UUID,
    requested_sender TEXT,
    requested_action_id TEXT,
    requested_action_digest BYTEA,
    requested_target_id TEXT,
    requested_semantic_key_id TEXT,
    requested_semantic_mac BYTEA,
    requested_owner_key_id TEXT,
    requested_owner_mac BYTEA,
    requested_outbound BOOLEAN,
    requested_c2s BOOLEAN,
    requested_c2s_key_id TEXT,
    requested_c2s_mac BYTEA,
    requested_sender_account UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_retraction_intent_record$
DECLARE
    inserted_count BIGINT;
BEGIN
    IF requested_id IS NULL
       OR requested_sender IS NULL
       OR requested_action_id IS NULL
       OR requested_action_digest IS NULL
       OR requested_target_id IS NULL
       OR requested_semantic_key_id IS NULL
       OR requested_semantic_mac IS NULL
       OR requested_owner_key_id IS NULL
       OR requested_owner_mac IS NULL
       OR requested_outbound IS NULL
       OR requested_c2s IS NULL
       OR (requested_c2s AND (requested_c2s_key_id IS NULL OR requested_c2s_mac IS NULL))
       OR (NOT requested_c2s AND (requested_c2s_key_id IS NOT NULL OR requested_c2s_mac IS NOT NULL)) THEN
        RETURN NULL;
    END IF;
    INSERT INTO personal_retraction_intents
        (id,sender_bare_jid,action_id,action_digest,target_id,
         semantic_key_id,semantic_mac,
         owner_projection_key_id,owner_projection_mac,
         outbound_requested,c2s_delivery_requested,
         c2s_projection_key_id,c2s_projection_mac,sender_account_id)
    SELECT requested_id,requested_sender,requested_action_id,requested_action_digest,
           requested_target_id,requested_semantic_key_id,requested_semantic_mac,
           requested_owner_key_id,requested_owner_mac,requested_outbound,requested_c2s,
           requested_c2s_key_id,requested_c2s_mac,requested_sender_account
     WHERE NOT EXISTS (
         SELECT 1 FROM personal_retraction_intents existing
          WHERE existing.sender_bare_jid = requested_sender
            AND existing.action_digest = requested_action_digest
            AND existing.sender_account_id IS NULL
     )
    ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS inserted_count = ROW_COUNT;
    RETURN inserted_count = 1;
END;
$northstar_personal_retraction_intent_record$;

CREATE FUNCTION northstar_personal_retraction_intent_lock(
    requested_sender TEXT,
    requested_action_digest BYTEA,
    requested_sender_account UUID
) RETURNS TABLE (
    locked_id UUID,
    locked_action_id TEXT,
    locked_target_id TEXT,
    locked_semantic_key_id TEXT,
    locked_semantic_mac BYTEA,
    locked_semantic_sha256 BYTEA,
    locked_semantic_sha512 BYTEA,
    locked_semantic_length BIGINT,
    locked_owner_key_id TEXT,
    locked_owner_mac BYTEA,
    locked_owner_sha256 BYTEA,
    locked_owner_sha512 BYTEA,
    locked_owner_length BIGINT,
    locked_outbound_requested BOOLEAN,
    locked_c2s_requested BOOLEAN,
    locked_c2s_key_id TEXT,
    locked_c2s_mac BYTEA
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_retraction_intent_lock$
BEGIN
    IF requested_sender IS NULL OR requested_action_digest IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT intent.id,intent.action_id::TEXT,intent.target_id::TEXT,
           intent.semantic_key_id::TEXT,intent.semantic_mac,
           intent.semantic_sha256,intent.semantic_sha512,intent.semantic_length,
           intent.owner_projection_key_id::TEXT,intent.owner_projection_mac,
           intent.owner_projection_sha256,intent.owner_projection_sha512,
           intent.owner_projection_length,
           intent.outbound_requested,intent.c2s_delivery_requested,
           intent.c2s_projection_key_id::TEXT,intent.c2s_projection_mac
      FROM personal_retraction_intents intent
     WHERE intent.sender_bare_jid = requested_sender
       AND intent.action_digest = requested_action_digest
       AND (intent.sender_account_id = requested_sender_account
            OR intent.sender_account_id IS NULL)
     ORDER BY intent.sender_account_id NULLS LAST
     LIMIT 1
     FOR UPDATE;
END;
$northstar_personal_retraction_intent_lock$;

CREATE FUNCTION northstar_personal_retraction_projections_lock(
    requested_intent UUID
) RETURNS TABLE (
    locked_owner_id UUID,
    locked_archive_id UUID
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_retraction_projections_lock$
BEGIN
    IF requested_intent IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT projection.owner_id,projection.archive_id
      FROM personal_retraction_action_projections projection
     WHERE projection.intent_id = requested_intent
     ORDER BY projection.ordinal
     FOR UPDATE;
END;
$northstar_personal_retraction_projections_lock$;

CREATE FUNCTION northstar_personal_retraction_intent_upgrade_legacy(
    requested_intent UUID,
    requested_semantic_key_id TEXT,
    requested_semantic_mac BYTEA,
    requested_owner_key_id TEXT,
    requested_owner_mac BYTEA
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_retraction_intent_upgrade_legacy$
BEGIN
    IF requested_intent IS NULL
       OR (requested_semantic_key_id IS NULL) <> (requested_semantic_mac IS NULL)
       OR (requested_owner_key_id IS NULL) <> (requested_owner_mac IS NULL)
       OR (requested_semantic_key_id IS NULL AND requested_owner_key_id IS NULL) THEN
        RETURN NULL;
    END IF;
    IF requested_semantic_key_id IS NOT NULL THEN
        UPDATE personal_retraction_intents intent
           SET semantic_key_id = requested_semantic_key_id,
               semantic_mac = requested_semantic_mac,
               semantic_sha256 = NULL,
               semantic_sha512 = NULL,
               semantic_length = NULL
         WHERE intent.id = requested_intent
           AND intent.semantic_key_id IS NULL
           AND intent.semantic_mac IS NULL
           AND intent.semantic_sha256 IS NOT NULL
           AND intent.semantic_sha512 IS NOT NULL
           AND intent.semantic_length IS NOT NULL;
        IF NOT FOUND THEN
            RETURN FALSE;
        END IF;
    END IF;
    IF requested_owner_key_id IS NOT NULL THEN
        UPDATE personal_retraction_intents intent
           SET owner_projection_key_id = requested_owner_key_id,
               owner_projection_mac = requested_owner_mac,
               owner_projection_sha256 = NULL,
               owner_projection_sha512 = NULL,
               owner_projection_length = NULL
         WHERE intent.id = requested_intent
           AND intent.owner_projection_key_id IS NULL
           AND intent.owner_projection_mac IS NULL
           AND intent.owner_projection_sha256 IS NOT NULL
           AND intent.owner_projection_sha512 IS NOT NULL
           AND intent.owner_projection_length IS NOT NULL;
        IF NOT FOUND THEN
            RETURN FALSE;
        END IF;
    END IF;
    RETURN TRUE;
END;
$northstar_personal_retraction_intent_upgrade_legacy$;

CREATE FUNCTION northstar_personal_retraction_projections_record(
    requested_intent UUID,
    requested_owners UUID[],
    requested_archives UUID[]
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_retraction_projections_record$
BEGIN
    IF requested_intent IS NULL
       OR requested_owners IS NULL
       OR requested_archives IS NULL
       OR pg_catalog.cardinality(requested_owners) NOT BETWEEN 1 AND 2
       OR pg_catalog.cardinality(requested_owners) <> pg_catalog.cardinality(requested_archives)
       OR pg_catalog.array_position(requested_owners, NULL) IS NOT NULL THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM personal_retraction_intents intent
     WHERE intent.id = requested_intent
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    IF EXISTS (
        SELECT 1 FROM personal_retraction_action_projections projection
         WHERE projection.intent_id = requested_intent
    ) THEN
        RETURN FALSE;
    END IF;
    INSERT INTO personal_retraction_action_projections (intent_id,ordinal,owner_id,archive_id)
    SELECT requested_intent,(planned.ordinality - 1)::SMALLINT,planned.owner_id,planned.archive_id
      FROM ROWS FROM (pg_catalog.unnest(requested_owners),
                      pg_catalog.unnest(requested_archives))
           WITH ORDINALITY AS planned(owner_id,archive_id,ordinality);
    RETURN TRUE;
END;
$northstar_personal_retraction_projections_record$;

CREATE FUNCTION northstar_personal_retraction_intent_bind_c2s(
    requested_intent UUID,
    requested_delivery UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_retraction_intent_bind_c2s$
BEGIN
    IF requested_intent IS NULL OR requested_delivery IS NULL THEN
        RETURN NULL;
    END IF;
    UPDATE personal_retraction_intents intent
       SET c2s_delivery_id = requested_delivery
     WHERE intent.id = requested_intent
       AND intent.c2s_delivery_requested
       AND intent.c2s_delivery_id IS NULL;
    RETURN FOUND;
END;
$northstar_personal_retraction_intent_bind_c2s$;

CREATE FUNCTION northstar_personal_retraction_intent_bind_s2s(
    requested_intent UUID,
    requested_outbox UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_retraction_intent_bind_s2s$
BEGIN
    IF requested_intent IS NULL OR requested_outbox IS NULL THEN
        RETURN NULL;
    END IF;
    UPDATE personal_retraction_intents intent
       SET s2s_outbox_id = requested_outbox
     WHERE intent.id = requested_intent
       AND intent.outbound_requested
       AND intent.s2s_outbox_id IS NULL;
    RETURN FOUND;
END;
$northstar_personal_retraction_intent_bind_s2s$;

CREATE FUNCTION northstar_personal_retraction_intents_expire(
    requested_limit BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_retraction_intents_expire$
DECLARE
    removed BIGINT;
BEGIN
    IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 10000 THEN
        RETURN NULL;
    END IF;
    WITH expired AS MATERIALIZED (
        SELECT intent.id FROM personal_retraction_intents intent
         WHERE intent.expires_at < pg_catalog.clock_timestamp()
           AND intent.s2s_outbox_id IS NULL
           AND intent.c2s_delivery_id IS NULL
         ORDER BY intent.expires_at,intent.id
         LIMIT requested_limit
         FOR UPDATE SKIP LOCKED
    )
    DELETE FROM personal_retraction_intents intent
     USING expired
     WHERE intent.id = expired.id;
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END;
$northstar_personal_retraction_intents_expire$;

DO $pin_personal_retraction_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'personal retraction capability migration requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_personal_retraction_intent_record(uuid,text,text,bytea,text,text,bytea,text,bytea,bool,bool,text,bytea,uuid)',
        'northstar_personal_retraction_intent_lock(text,bytea,uuid)',
        'northstar_personal_retraction_projections_lock(uuid)',
        'northstar_personal_retraction_intent_upgrade_legacy(uuid,text,bytea,text,bytea)',
        'northstar_personal_retraction_projections_record(uuid,uuid[],uuid[])',
        'northstar_personal_retraction_intent_bind_c2s(uuid,uuid)',
        'northstar_personal_retraction_intent_bind_s2s(uuid,uuid)',
        'northstar_personal_retraction_intents_expire(int8)'
    ] LOOP
        EXECUTE pg_catalog.format(
            'ALTER FUNCTION %I.%s RESET ALL', migration_schema, routine_signature
        );
        EXECUTE pg_catalog.format(
            'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp',
            migration_schema, routine_signature, migration_schema
        );
        EXECUTE pg_catalog.format(
            'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC', migration_schema, routine_signature
        );
    END LOOP;
END;
$pin_personal_retraction_capabilities$;
