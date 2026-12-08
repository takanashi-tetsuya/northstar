-- XEP-0198 resumption queues move behind typed capabilities. Runtime keeps
-- SELECT on sm_resume_stanzas, to read a queue it resumes or checks a
-- delivery against, and loses INSERT, UPDATE and DELETE: a queue changes
-- only through the two functions below. They enforce, even against
-- arbitrary runtime SQL, that:
--
-- * a stanza is appended only to a suspended, unexpired session, at most
--   once per volatile source, within the queue limits the caller states and
--   never beyond 16384 stanzas or 64 MiB, and that the session's outbound
--   counter advances with it;
-- * a whole queue is replaced only by the connection that currently owns
--   the session, never beyond 16384 stanzas of 1 byte to 1 MiB or 64 MiB in
--   all, with each durable source either one offline message or one MIX
--   delivery lease.
--
-- Every caller already holds the session row through an authority
-- capability (creation, activation, snapshot or the suspended lock), and
-- that row lock serializes every queue writer, so the queue rows are no
-- longer locked one by one. The functions do not prove that the client
-- acknowledged the stanzas a replacement drops: the server process decides
-- that from the stream.

CREATE FUNCTION northstar_sm_queue_append_suspended(
    requested_session UUID,
    requested_source UUID,
    requested_stanza TEXT,
    max_stanzas BIGINT,
    max_bytes BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_sm_queue_append_suspended$
DECLARE
    outbound BIGINT;
    stored TEXT;
    queued_count BIGINT;
    queued_bytes BIGINT;
    next_position BIGINT;
BEGIN
    IF requested_session IS NULL OR requested_source IS NULL
       OR requested_source = '00000000-0000-0000-0000-000000000000'::UUID
       OR requested_stanza IS NULL
       OR pg_catalog.octet_length(requested_stanza) NOT BETWEEN 1 AND 1048576
       OR max_stanzas IS NULL OR max_stanzas NOT BETWEEN 1 AND 16384
       OR max_bytes IS NULL OR max_bytes NOT BETWEEN 1 AND 67108864 THEN
        RETURN NULL;
    END IF;
    outbound := northstar_sm_lock_suspended(requested_session);
    IF outbound IS NULL THEN
        RETURN FALSE;
    END IF;
    SELECT queued.stanza INTO stored
      FROM sm_resume_stanzas AS queued
     WHERE queued.session_id = requested_session
       AND queued.volatile_source_id = requested_source;
    IF FOUND THEN
        -- A retried append of the same source is idempotent; a different
        -- stanza under the same source is refused.
        RETURN stored = requested_stanza;
    END IF;
    SELECT pg_catalog.count(*),
           COALESCE(pg_catalog.sum(queued.byte_count), 0),
           COALESCE(pg_catalog.max(queued.position), -1) + 1
      INTO queued_count, queued_bytes, next_position
      FROM sm_resume_stanzas AS queued
     WHERE queued.session_id = requested_session;
    IF queued_count >= max_stanzas
       OR queued_bytes + pg_catalog.octet_length(requested_stanza) > max_bytes THEN
        RETURN FALSE;
    END IF;
    INSERT INTO sm_resume_stanzas AS queued (
        session_id, position, stanza, volatile_source_id
    ) VALUES (
        requested_session, next_position, requested_stanza, requested_source
    );
    IF NOT northstar_sm_advance_suspended(
        requested_session, outbound, (outbound + 1) % 4294967296
    ) THEN
        RAISE EXCEPTION 'suspended SM authority changed while appending a stanza';
    END IF;
    RETURN TRUE;
END;
$northstar_sm_queue_append_suspended$;

CREATE FUNCTION northstar_sm_queue_replace(
    requested_session UUID,
    requested_connection UUID,
    requested_stanzas TEXT[],
    requested_recipients UUID[],
    requested_messages UUID[],
    requested_claims UUID[],
    requested_mix_deliveries UUID[],
    requested_mix_leases UUID[]
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_sm_queue_replace$
DECLARE
    entries BIGINT;
    malformed BIGINT;
    total_bytes BIGINT;
BEGIN
    IF requested_session IS NULL OR requested_connection IS NULL
       OR requested_stanzas IS NULL OR requested_recipients IS NULL
       OR requested_messages IS NULL OR requested_claims IS NULL
       OR requested_mix_deliveries IS NULL OR requested_mix_leases IS NULL
       OR pg_catalog.array_ndims(requested_stanzas) > 1
       OR pg_catalog.array_ndims(requested_recipients) > 1
       OR pg_catalog.array_ndims(requested_messages) > 1
       OR pg_catalog.array_ndims(requested_claims) > 1
       OR pg_catalog.array_ndims(requested_mix_deliveries) > 1
       OR pg_catalog.array_ndims(requested_mix_leases) > 1 THEN
        RETURN NULL;
    END IF;
    entries := pg_catalog.cardinality(requested_stanzas);
    IF entries > 16384
       OR pg_catalog.cardinality(requested_recipients) <> entries
       OR pg_catalog.cardinality(requested_messages) <> entries
       OR pg_catalog.cardinality(requested_claims) <> entries
       OR pg_catalog.cardinality(requested_mix_deliveries) <> entries
       OR pg_catalog.cardinality(requested_mix_leases) <> entries THEN
        RETURN NULL;
    END IF;
    SELECT pg_catalog.count(*) FILTER (
             WHERE entry.stanza IS NULL
                OR pg_catalog.octet_length(entry.stanza) NOT BETWEEN 1 AND 1048576
                OR NOT (
                     (entry.recipient IS NULL AND entry.message IS NULL
                      AND entry.claim IS NULL
                      AND (entry.mix_delivery IS NULL) = (entry.mix_lease IS NULL))
                  OR (entry.recipient IS NOT NULL AND entry.message IS NOT NULL
                      AND entry.mix_delivery IS NULL AND entry.mix_lease IS NULL)
                )
           ),
           COALESCE(pg_catalog.sum(pg_catalog.octet_length(entry.stanza)), 0)
      INTO malformed, total_bytes
      FROM ROWS FROM (
             pg_catalog.unnest(requested_stanzas),
             pg_catalog.unnest(requested_recipients),
             pg_catalog.unnest(requested_messages),
             pg_catalog.unnest(requested_claims),
             pg_catalog.unnest(requested_mix_deliveries),
             pg_catalog.unnest(requested_mix_leases)
           ) AS entry(stanza, recipient, message, claim, mix_delivery, mix_lease);
    IF malformed <> 0 OR total_bytes > 67108864 THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM sm_resume_sessions AS stream
     WHERE stream.id = requested_session
       AND stream.connection_id = requested_connection
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    DELETE FROM sm_resume_stanzas AS queued
     WHERE queued.session_id = requested_session;
    INSERT INTO sm_resume_stanzas AS queued (
        session_id, position, stanza, delivery_recipient_id,
        delivery_message_id, delivery_claim_id,
        mix_delivery_id, mix_delivery_lease_token
    )
    SELECT requested_session, (entry.ordinal - 1)::INTEGER, entry.stanza,
           entry.recipient, entry.message, entry.claim,
           entry.mix_delivery, entry.mix_lease
      FROM ROWS FROM (
             pg_catalog.unnest(requested_stanzas),
             pg_catalog.unnest(requested_recipients),
             pg_catalog.unnest(requested_messages),
             pg_catalog.unnest(requested_claims),
             pg_catalog.unnest(requested_mix_deliveries),
             pg_catalog.unnest(requested_mix_leases)
           ) WITH ORDINALITY
           AS entry(stanza, recipient, message, claim, mix_delivery, mix_lease, ordinal);
    RETURN TRUE;
END;
$northstar_sm_queue_replace$;

DO $pin_sm_resume_queue_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_sm_queue_append_suspended(uuid,uuid,text,int8,int8)',
        'northstar_sm_queue_replace(uuid,uuid,text[],uuid[],uuid[],uuid[],uuid[],uuid[])'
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
$pin_sm_resume_queue_capabilities$;
