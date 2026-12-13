-- MIX delivery recipients and their BOSH response fences move behind typed
-- capabilities. Runtime keeps SELECT on mix_delivery_recipients and
-- mix_bosh_delivery_fences, for the queue, transport ownership and projection
-- reads, and loses INSERT, UPDATE and DELETE, so it can no longer lock a row
-- of either table directly. Both tables move together because every BOSH
-- fence writer also locks and rewrites the exact recipient lease in the same
-- transaction (migration 0183 left them on direct grants for that reason).
-- A row changes only through the functions below. They enforce, even against
-- arbitrary runtime SQL, that:
--
-- * a recipient row is created only at the newest sequence its recipient's
--   ordering authority has allocated, so the per-recipient order cannot be
--   forged or reused;
-- * a lease changes only for the caller holding its exact token, lasts at
--   most 300 seconds, and a rotation always issues a different token;
-- * a retry advances the stored attempt count by exactly one, below the
--   terminal limit of 20, with a bounded backoff, and a deferral waits at
--   most 30 seconds;
-- * a BOSH fence is created only for a recipient whose exact lease is live,
--   keeps its first response binding, and is removed only by its owning
--   session and token or after it has expired.
--
-- Each function is the same statement the runtime ran before, so lock order
-- and transaction boundaries stay with the caller: the recipient row is still
-- locked before its BOSH fence on every path.

CREATE FUNCTION northstar_mix_delivery_recipients_insert(
    requested_event UUID,
    requested_deliveries UUID[],
    requested_participants UUID[],
    requested_jids TEXT[],
    requested_sequences BIGINT[],
    requested_accounts UUID[],
    requested_created TIMESTAMPTZ[]
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_delivery_recipients_insert$
DECLARE
    requested_count INTEGER := pg_catalog.cardinality(requested_deliveries);
    inserted BIGINT;
BEGIN
    IF requested_event IS NULL
       OR requested_count IS NULL
       OR requested_count NOT BETWEEN 1 AND 5000
       OR pg_catalog.cardinality(requested_participants) IS DISTINCT FROM requested_count
       OR pg_catalog.cardinality(requested_jids) IS DISTINCT FROM requested_count
       OR pg_catalog.cardinality(requested_sequences) IS DISTINCT FROM requested_count
       OR pg_catalog.cardinality(requested_accounts) IS DISTINCT FROM requested_count
       OR (requested_created IS NOT NULL
           AND pg_catalog.cardinality(requested_created) IS DISTINCT FROM requested_count) THEN
        RAISE EXCEPTION 'MIX recipient insert arguments are invalid'
            USING ERRCODE = '22023';
    END IF;
    IF EXISTS (
        SELECT 1
          FROM unnest(requested_jids, requested_sequences, requested_created)
               AS supplied(jid, sequence, created)
          LEFT JOIN mix_delivery_recipient_sequences authority
            ON authority.recipient_jid = supplied.jid
         WHERE supplied.sequence IS NULL
            OR authority.next_sequence IS DISTINCT FROM supplied.sequence + 1
            OR supplied.created > pg_catalog.clock_timestamp()
    ) THEN
        RAISE EXCEPTION 'MIX recipient insert does not use the newest ordering sequence'
            USING ERRCODE = '23514';
    END IF;
    INSERT INTO mix_delivery_recipients(
        delivery_id,event_id,recipient_participant_id,recipient_jid,
        delivery_sequence,recipient_local_user_id,created_at
    )
    SELECT supplied.delivery,requested_event,supplied.participant,supplied.jid,
           supplied.sequence,supplied.account,
           COALESCE(supplied.created,pg_catalog.clock_timestamp())
      FROM unnest(
               requested_deliveries,requested_participants,requested_jids,
               requested_sequences,requested_accounts,requested_created
           ) WITH ORDINALITY AS supplied(delivery,participant,jid,sequence,account,created,position)
     ORDER BY supplied.position;
    GET DIAGNOSTICS inserted = ROW_COUNT;
    RETURN inserted;
END;
$northstar_mix_delivery_recipients_insert$;

CREATE FUNCTION northstar_mix_delivery_lock(
    requested_delivery UUID,
    required_token UUID
) RETURNS TABLE(
    lease_token UUID,
    active BOOLEAN,
    attempt_count INTEGER,
    route_wake_generation BIGINT
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_delivery_lock$
#variable_conflict use_column
BEGIN
    IF requested_delivery IS NULL THEN
        RAISE EXCEPTION 'MIX recipient lock requires a delivery' USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
    SELECT recipient.lease_token,
           recipient.lease_until > pg_catalog.clock_timestamp(),
           recipient.attempt_count,
           recipient.route_wake_generation
      FROM mix_delivery_recipients recipient
     WHERE recipient.delivery_id = requested_delivery
       AND (required_token IS NULL OR recipient.lease_token = required_token)
       FOR UPDATE OF recipient;
END;
$northstar_mix_delivery_lock$;

CREATE FUNCTION northstar_mix_delivery_remove(
    requested_delivery UUID,
    requested_token UUID
) RETURNS TABLE(event_id UUID, recipient_jid TEXT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_delivery_remove$
#variable_conflict use_column
BEGIN
    IF requested_delivery IS NULL OR requested_token IS NULL THEN
        RAISE EXCEPTION 'MIX recipient removal requires its exact lease' USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
    DELETE FROM mix_delivery_recipients recipient
     WHERE recipient.delivery_id = requested_delivery
       AND recipient.lease_token = requested_token
    RETURNING recipient.event_id, recipient.recipient_jid::TEXT;
END;
$northstar_mix_delivery_remove$;

CREATE FUNCTION northstar_mix_delivery_renew(
    requested_delivery UUID,
    requested_token UUID,
    ttl_seconds BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_delivery_renew$
DECLARE
    renewed BIGINT;
BEGIN
    IF requested_delivery IS NULL OR requested_token IS NULL
       OR ttl_seconds IS NULL OR ttl_seconds NOT BETWEEN 1 AND 300 THEN
        RAISE EXCEPTION 'MIX lease renewal arguments are invalid' USING ERRCODE = '22023';
    END IF;
    UPDATE mix_delivery_recipients recipient
       SET lease_until = pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => ttl_seconds)
     WHERE recipient.delivery_id = requested_delivery
       AND recipient.lease_token = requested_token
       AND recipient.lease_until > pg_catalog.clock_timestamp();
    GET DIAGNOSTICS renewed = ROW_COUNT;
    RETURN renewed = 1;
END;
$northstar_mix_delivery_renew$;

-- A NULL TTL keeps the current lease expiry (the XEP-0198 hand-off rotates
-- only the token); otherwise the rotated lease lasts ttl_seconds from now.
CREATE FUNCTION northstar_mix_delivery_rotate(
    requested_delivery UUID,
    requested_token UUID,
    replacement_token UUID,
    ttl_seconds BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_delivery_rotate$
DECLARE
    rotated BIGINT;
BEGIN
    IF requested_delivery IS NULL OR requested_token IS NULL
       OR replacement_token IS NULL OR replacement_token = requested_token
       OR (ttl_seconds IS NOT NULL AND ttl_seconds NOT BETWEEN 1 AND 300) THEN
        RAISE EXCEPTION 'MIX lease rotation arguments are invalid' USING ERRCODE = '22023';
    END IF;
    UPDATE mix_delivery_recipients recipient
       SET lease_token = replacement_token,
           lease_until = CASE
               WHEN ttl_seconds IS NULL THEN recipient.lease_until
               ELSE pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => ttl_seconds)
           END
     WHERE recipient.delivery_id = requested_delivery
       AND recipient.lease_token = requested_token;
    GET DIAGNOSTICS rotated = ROW_COUNT;
    RETURN rotated = 1;
END;
$northstar_mix_delivery_rotate$;

-- Release makes the exact leased row eligible now. A NULL error keeps the
-- stored last_error.
CREATE FUNCTION northstar_mix_delivery_release(
    requested_delivery UUID,
    requested_token UUID,
    requested_error TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_delivery_release$
DECLARE
    released BIGINT;
BEGIN
    IF requested_delivery IS NULL OR requested_token IS NULL THEN
        RAISE EXCEPTION 'MIX lease release requires its exact lease' USING ERRCODE = '22023';
    END IF;
    UPDATE mix_delivery_recipients recipient
       SET next_attempt_at = pg_catalog.clock_timestamp(),
           lease_token = NULL,
           lease_until = NULL,
           last_error = CASE
               WHEN requested_error IS NULL THEN recipient.last_error
               ELSE pg_catalog.left(requested_error, 2048)
           END
     WHERE recipient.delivery_id = requested_delivery
       AND recipient.lease_token = requested_token;
    GET DIAGNOSTICS released = ROW_COUNT;
    RETURN released = 1;
END;
$northstar_mix_delivery_release$;

CREATE FUNCTION northstar_mix_delivery_retry(
    requested_delivery UUID,
    requested_token UUID,
    requested_attempt INTEGER,
    observed_wake_generation BIGINT,
    delay_seconds BIGINT,
    requested_error TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_delivery_retry$
DECLARE
    released BIGINT;
BEGIN
    IF requested_delivery IS NULL OR requested_token IS NULL
       OR requested_attempt IS NULL OR requested_attempt NOT BETWEEN 1 AND 19
       OR observed_wake_generation IS NULL
       OR delay_seconds IS NULL OR delay_seconds NOT BETWEEN 1 AND 1024
       OR requested_error IS NULL THEN
        RAISE EXCEPTION 'MIX retry arguments are invalid' USING ERRCODE = '22023';
    END IF;
    UPDATE mix_delivery_recipients recipient
       SET attempt_count = requested_attempt,
           next_attempt_at = CASE
               WHEN recipient.route_wake_generation <> observed_wake_generation
                   THEN pg_catalog.clock_timestamp()
               ELSE pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => delay_seconds)
           END,
           lease_token = NULL,
           lease_until = NULL,
           last_error = pg_catalog.left(requested_error, 2048)
     WHERE recipient.delivery_id = requested_delivery
       AND recipient.lease_token = requested_token
       AND recipient.attempt_count = requested_attempt - 1;
    GET DIAGNOSTICS released = ROW_COUNT;
    RETURN released = 1;
END;
$northstar_mix_delivery_retry$;

CREATE FUNCTION northstar_mix_delivery_defer(
    requested_delivery UUID,
    requested_token UUID,
    observed_wake_generation BIGINT,
    delay_seconds BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_delivery_defer$
DECLARE
    deferred BIGINT;
BEGIN
    IF requested_delivery IS NULL OR requested_token IS NULL
       OR observed_wake_generation IS NULL
       OR delay_seconds IS NULL OR delay_seconds NOT BETWEEN 1 AND 30 THEN
        RAISE EXCEPTION 'MIX deferral arguments are invalid' USING ERRCODE = '22023';
    END IF;
    UPDATE mix_delivery_recipients recipient
       SET next_attempt_at = CASE
               WHEN recipient.route_wake_generation <> observed_wake_generation
                   THEN pg_catalog.clock_timestamp()
               ELSE pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => delay_seconds)
           END,
           lease_token = NULL,
           lease_until = NULL
     WHERE recipient.delivery_id = requested_delivery
       AND recipient.lease_token = requested_token;
    GET DIAGNOSTICS deferred = ROW_COUNT;
    RETURN deferred = 1;
END;
$northstar_mix_delivery_defer$;

-- Advance only the persisted ordered head of one recipient, as before.
CREATE FUNCTION northstar_mix_delivery_wake(
    requested_recipient TEXT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_delivery_wake$
DECLARE
    woken BIGINT;
BEGIN
    IF requested_recipient IS NULL
       OR pg_catalog.octet_length(requested_recipient) NOT BETWEEN 3 AND 3071 THEN
        RAISE EXCEPTION 'MIX recipient wake requires a recipient' USING ERRCODE = '22023';
    END IF;
    UPDATE mix_delivery_recipients recipient
       SET route_wake_generation = recipient.route_wake_generation + 1,
           next_attempt_at = CASE
               WHEN recipient.lease_token IS NULL THEN pg_catalog.clock_timestamp()
               ELSE recipient.next_attempt_at
           END
     WHERE recipient.recipient_jid = requested_recipient
       AND NOT EXISTS (
           SELECT 1 FROM mix_delivery_recipients earlier
            WHERE earlier.recipient_jid = recipient.recipient_jid
              AND earlier.delivery_sequence < recipient.delivery_sequence
       );
    GET DIAGNOSTICS woken = ROW_COUNT;
    RETURN woken;
END;
$northstar_mix_delivery_wake$;

-- The worker claim: the same single statement, ordering and transport-owner
-- predicates as before, with the batch and byte bounds enforced here.
CREATE FUNCTION northstar_mix_delivery_claim(
    requested_limit BIGINT,
    requested_bytes BIGINT,
    ttl_seconds BIGINT
) RETURNS TABLE(
    delivery_id UUID,
    event_id UUID,
    channel_id UUID,
    channel_jid TEXT,
    recipient_participant_id UUID,
    recipient_jid TEXT,
    stanza TEXT,
    authoritative_stanza_id UUID,
    archive BOOLEAN,
    encrypted BOOLEAN,
    attempt_count INTEGER,
    lease_token UUID,
    route_wake_generation BIGINT
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_delivery_claim$
#variable_conflict use_column
BEGIN
    IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 128
       OR requested_bytes IS NULL OR requested_bytes NOT BETWEEN 65536 AND 16777216
       OR ttl_seconds IS NULL OR ttl_seconds NOT BETWEEN 1 AND 300 THEN
        RAISE EXCEPTION 'MIX claim arguments are invalid' USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
    WITH candidates AS (
        SELECT recipient.delivery_id,
               pg_catalog.octet_length(event.stanza_template)
                 + pg_catalog.octet_length(recipient.recipient_jid) + 128 AS delivery_bytes,
               event.created_at,
               recipient.delivery_sequence
          FROM mix_delivery_recipients recipient
          JOIN mix_delivery_events event ON event.event_id = recipient.event_id
          JOIN mix_delivery_recipient_sequences authority
            ON authority.recipient_jid = recipient.recipient_jid
         WHERE event.expires_at > pg_catalog.clock_timestamp()
           AND (recipient.lease_until IS NULL OR recipient.lease_until <= pg_catalog.clock_timestamp())
           AND recipient.next_attempt_at <= pg_catalog.clock_timestamp()
           AND NOT EXISTS (
               SELECT 1
                 FROM sm_resume_stanzas stanza
                 JOIN sm_resume_sessions session ON session.id = stanza.session_id
                WHERE stanza.mix_delivery_id = recipient.delivery_id
                  AND session.expires_at > pg_catalog.clock_timestamp()
           )
           AND NOT EXISTS (
               SELECT 1 FROM mix_bosh_delivery_fences fence
                WHERE fence.delivery_id = recipient.delivery_id
                  AND fence.expires_at > pg_catalog.clock_timestamp()
           )
           AND NOT EXISTS (
               SELECT 1 FROM mix_cluster_delivery_fences fence
                WHERE fence.delivery_id = recipient.delivery_id
                  AND fence.expires_at > pg_catalog.clock_timestamp()
           )
           AND NOT EXISTS (
               SELECT 1 FROM mix_delivery_recipients earlier
                WHERE earlier.recipient_jid = recipient.recipient_jid
                  AND earlier.delivery_sequence < recipient.delivery_sequence
           )
         ORDER BY event.created_at, recipient.delivery_sequence, recipient.delivery_id
         LIMIT 512
           FOR UPDATE OF recipient, authority SKIP LOCKED
    ), sized AS (
        SELECT candidates.delivery_id,
               candidates.delivery_bytes,
               pg_catalog.row_number() OVER ordered AS candidate_rank,
               pg_catalog.sum(candidates.delivery_bytes) OVER ordered AS running_bytes
          FROM candidates
        WINDOW ordered AS (
            ORDER BY candidates.created_at, candidates.delivery_sequence, candidates.delivery_id
        )
    ), eligible AS (
        SELECT sized.delivery_id FROM sized
         WHERE sized.running_bytes <= requested_bytes OR sized.candidate_rank = 1
         ORDER BY sized.running_bytes
         LIMIT requested_limit
    ), claimed AS (
        UPDATE mix_delivery_recipients recipient
           SET lease_token = gen_random_uuid(),
               lease_until = pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => ttl_seconds)
          FROM eligible
         WHERE recipient.delivery_id = eligible.delivery_id
        RETURNING recipient.*
    )
    SELECT claimed.delivery_id, event.event_id, event.channel_id, event.channel_jid::TEXT,
           claimed.recipient_participant_id, claimed.recipient_jid::TEXT,
           event.stanza_template, event.authoritative_stanza_id,
           event.archive, event.encrypted, claimed.attempt_count,
           claimed.lease_token, claimed.route_wake_generation
      FROM claimed
      JOIN mix_delivery_events event ON event.event_id = claimed.event_id
     ORDER BY event.created_at, claimed.delivery_sequence, claimed.delivery_id;
END;
$northstar_mix_delivery_claim$;

-- Retention: lease expired, unowned recipients so the caller can move each
-- to its dead-letter projection in the same transaction.
CREATE FUNCTION northstar_mix_delivery_lease_expired(
    requested_limit BIGINT,
    ttl_seconds BIGINT
) RETURNS TABLE(delivery_id UUID, lease_token UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_delivery_lease_expired$
#variable_conflict use_column
DECLARE
    expired_delivery UUID;
    issued_token UUID;
BEGIN
    IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 1000
       OR ttl_seconds IS NULL OR ttl_seconds NOT BETWEEN 1 AND 300 THEN
        RAISE EXCEPTION 'MIX expiry lease arguments are invalid' USING ERRCODE = '22023';
    END IF;
    FOR expired_delivery IN
        SELECT recipient.delivery_id
          FROM mix_delivery_recipients recipient
          JOIN mix_delivery_events event ON event.event_id = recipient.event_id
         WHERE event.expires_at <= pg_catalog.clock_timestamp()
           AND (recipient.lease_until IS NULL OR recipient.lease_until <= pg_catalog.clock_timestamp())
           AND NOT EXISTS (
               SELECT 1
                 FROM sm_resume_stanzas stanza
                 JOIN sm_resume_sessions session ON session.id = stanza.session_id
                WHERE stanza.mix_delivery_id = recipient.delivery_id
                  AND session.expires_at > pg_catalog.clock_timestamp()
           )
           AND NOT EXISTS (
               SELECT 1 FROM mix_bosh_delivery_fences fence
                WHERE fence.delivery_id = recipient.delivery_id
                  AND fence.expires_at > pg_catalog.clock_timestamp()
           )
           AND NOT EXISTS (
               SELECT 1 FROM mix_cluster_delivery_fences fence
                WHERE fence.delivery_id = recipient.delivery_id
                  AND fence.expires_at > pg_catalog.clock_timestamp()
           )
         ORDER BY event.expires_at, recipient.delivery_sequence
         LIMIT requested_limit
           FOR UPDATE OF recipient SKIP LOCKED
    LOOP
        issued_token := gen_random_uuid();
        UPDATE mix_delivery_recipients recipient
           SET lease_token = issued_token,
               lease_until = pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => ttl_seconds)
         WHERE recipient.delivery_id = expired_delivery
           AND (recipient.lease_until IS NULL OR recipient.lease_until <= pg_catalog.clock_timestamp());
        IF FOUND THEN
            delivery_id := expired_delivery;
            lease_token := issued_token;
            RETURN NEXT;
        END IF;
    END LOOP;
END;
$northstar_mix_delivery_lease_expired$;

-- Lock one recipient's BOSH fence, optionally only when it belongs to the
-- given session and token and is bound at or below the given RID.
CREATE FUNCTION northstar_mix_bosh_fence_lock(
    requested_delivery UUID,
    required_session UUID,
    required_token UUID,
    acknowledged_rid BIGINT
) RETURNS TABLE(
    session_id UUID,
    response_rid BIGINT,
    lease_token UUID,
    active BOOLEAN
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_bosh_fence_lock$
#variable_conflict use_column
BEGIN
    IF requested_delivery IS NULL THEN
        RAISE EXCEPTION 'MIX BOSH fence lock requires a delivery' USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
    SELECT fence.session_id, fence.response_rid, fence.lease_token,
           fence.expires_at > pg_catalog.clock_timestamp()
      FROM mix_bosh_delivery_fences fence
     WHERE fence.delivery_id = requested_delivery
       AND (required_session IS NULL OR fence.session_id = required_session)
       AND (required_token IS NULL OR fence.lease_token = required_token)
       AND (acknowledged_rid IS NULL OR fence.response_rid <= acknowledged_rid)
       FOR UPDATE OF fence;
END;
$northstar_mix_bosh_fence_lock$;

CREATE FUNCTION northstar_mix_bosh_fence_create(
    requested_delivery UUID,
    requested_token UUID,
    requested_session UUID,
    ttl_seconds BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_bosh_fence_create$
DECLARE
    created BIGINT;
BEGIN
    IF requested_delivery IS NULL OR requested_token IS NULL OR requested_session IS NULL
       OR ttl_seconds IS NULL OR ttl_seconds NOT BETWEEN 1 AND 300 THEN
        RAISE EXCEPTION 'MIX BOSH fence arguments are invalid' USING ERRCODE = '22023';
    END IF;
    PERFORM 1 FROM mix_delivery_recipients recipient
     WHERE recipient.delivery_id = requested_delivery
       AND recipient.lease_token = requested_token
       AND recipient.lease_until > pg_catalog.clock_timestamp()
       FOR UPDATE OF recipient;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    WITH owned(at) AS (SELECT pg_catalog.clock_timestamp())
    INSERT INTO mix_bosh_delivery_fences(
        delivery_id,lease_token,session_id,first_owned_at,expires_at
    )
    SELECT requested_delivery,requested_token,requested_session,owned.at,
           owned.at + pg_catalog.make_interval(secs => ttl_seconds)
      FROM owned;
    GET DIAGNOSTICS created = ROW_COUNT;
    RETURN created = 1;
END;
$northstar_mix_bosh_fence_create$;

CREATE FUNCTION northstar_mix_bosh_fence_bind(
    requested_delivery UUID,
    requested_token UUID,
    requested_rid BIGINT,
    ttl_seconds BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_bosh_fence_bind$
DECLARE
    bound BIGINT;
BEGIN
    IF requested_delivery IS NULL OR requested_token IS NULL
       OR requested_rid IS NULL OR requested_rid < 0
       OR ttl_seconds IS NULL OR ttl_seconds NOT BETWEEN 1 AND 300 THEN
        RAISE EXCEPTION 'MIX BOSH fence binding arguments are invalid' USING ERRCODE = '22023';
    END IF;
    UPDATE mix_bosh_delivery_fences fence
       SET response_rid = requested_rid,
           bound_at = COALESCE(fence.bound_at, pg_catalog.clock_timestamp()),
           expires_at = LEAST(
               pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => ttl_seconds),
               fence.first_owned_at + INTERVAL '5 minutes'
           )
     WHERE fence.delivery_id = requested_delivery
       AND fence.lease_token = requested_token
       AND (fence.response_rid IS NULL OR fence.response_rid = requested_rid);
    GET DIAGNOSTICS bound = ROW_COUNT;
    RETURN bound = 1;
END;
$northstar_mix_bosh_fence_bind$;

CREATE FUNCTION northstar_mix_bosh_fence_remove_expired(
    requested_delivery UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_bosh_fence_remove_expired$
DECLARE
    removed BIGINT;
BEGIN
    IF requested_delivery IS NULL THEN
        RAISE EXCEPTION 'MIX BOSH fence removal requires a delivery' USING ERRCODE = '22023';
    END IF;
    DELETE FROM mix_bosh_delivery_fences fence
     WHERE fence.delivery_id = requested_delivery
       AND fence.expires_at <= pg_catalog.clock_timestamp();
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed = 1;
END;
$northstar_mix_bosh_fence_remove_expired$;

CREATE FUNCTION northstar_mix_bosh_fence_release(
    requested_delivery UUID,
    requested_session UUID,
    requested_token UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_bosh_fence_release$
DECLARE
    removed BIGINT;
BEGIN
    IF requested_delivery IS NULL OR requested_session IS NULL OR requested_token IS NULL THEN
        RAISE EXCEPTION 'MIX BOSH fence release requires its exact owner' USING ERRCODE = '22023';
    END IF;
    DELETE FROM mix_bosh_delivery_fences fence
     WHERE fence.delivery_id = requested_delivery
       AND fence.session_id = requested_session
       AND fence.lease_token = requested_token;
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed = 1;
END;
$northstar_mix_bosh_fence_release$;

CREATE FUNCTION northstar_mix_bosh_fences_lock_session(
    requested_session UUID
) RETURNS TABLE(delivery_id UUID, response_rid BIGINT, active BOOLEAN)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_bosh_fences_lock_session$
#variable_conflict use_column
BEGIN
    IF requested_session IS NULL THEN
        RAISE EXCEPTION 'MIX BOSH fence lock requires a session' USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
    SELECT fence.delivery_id, fence.response_rid,
           fence.expires_at > pg_catalog.clock_timestamp()
             AND fence.first_owned_at > pg_catalog.clock_timestamp() - INTERVAL '5 minutes'
      FROM mix_bosh_delivery_fences fence
     WHERE fence.session_id = requested_session
     ORDER BY fence.delivery_id
       FOR UPDATE OF fence;
END;
$northstar_mix_bosh_fences_lock_session$;

CREATE FUNCTION northstar_mix_bosh_fences_renew(
    requested_session UUID,
    ttl_seconds BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_mix_bosh_fences_renew$
DECLARE
    renewed BIGINT;
BEGIN
    IF requested_session IS NULL OR ttl_seconds IS NULL OR ttl_seconds NOT BETWEEN 1 AND 300 THEN
        RAISE EXCEPTION 'MIX BOSH fence renewal arguments are invalid' USING ERRCODE = '22023';
    END IF;
    UPDATE mix_bosh_delivery_fences fence
       SET expires_at = LEAST(
               pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => ttl_seconds),
               fence.first_owned_at + INTERVAL '5 minutes'
           )
     WHERE fence.session_id = requested_session
       AND fence.first_owned_at > pg_catalog.clock_timestamp() - INTERVAL '5 minutes';
    GET DIAGNOSTICS renewed = ROW_COUNT;
    RETURN renewed;
END;
$northstar_mix_bosh_fences_renew$;

DO $pin_mix_delivery_recipient_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'MIX delivery capability migration requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_mix_delivery_recipients_insert(uuid,uuid[],uuid[],text[],int8[],uuid[],timestamptz[])',
        'northstar_mix_delivery_lock(uuid,uuid)',
        'northstar_mix_delivery_remove(uuid,uuid)',
        'northstar_mix_delivery_renew(uuid,uuid,int8)',
        'northstar_mix_delivery_rotate(uuid,uuid,uuid,int8)',
        'northstar_mix_delivery_release(uuid,uuid,text)',
        'northstar_mix_delivery_retry(uuid,uuid,int4,int8,int8,text)',
        'northstar_mix_delivery_defer(uuid,uuid,int8,int8)',
        'northstar_mix_delivery_wake(text)',
        'northstar_mix_delivery_claim(int8,int8,int8)',
        'northstar_mix_delivery_lease_expired(int8,int8)',
        'northstar_mix_bosh_fence_lock(uuid,uuid,uuid,int8)',
        'northstar_mix_bosh_fence_create(uuid,uuid,uuid,int8)',
        'northstar_mix_bosh_fence_bind(uuid,uuid,int8,int8)',
        'northstar_mix_bosh_fence_remove_expired(uuid)',
        'northstar_mix_bosh_fence_release(uuid,uuid,uuid)',
        'northstar_mix_bosh_fences_lock_session(uuid)',
        'northstar_mix_bosh_fences_renew(uuid,int8)'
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
$pin_mix_delivery_recipient_capabilities$;
