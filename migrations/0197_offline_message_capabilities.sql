-- Offline messages move behind typed capabilities. Runtime keeps SELECT on
-- offline_messages, for quota, replay-probe and projection reads, and loses
-- INSERT, UPDATE and DELETE, so it can no longer lock or rewrite a spooled
-- row directly. A row changes only through the functions below. They
-- enforce, even against arbitrary runtime SQL, that:
--
-- * retention, retraction and expiry never remove a row that a live delivery
--   claim, a Stream Management resume queue, a BOSH response fence or an
--   active legal hold still owns;
-- * a delivery claim lasts at most 300 seconds, is renewed, released or
--   consumed only by the caller holding its exact token, and a replay page
--   claims at most 256 rows;
-- * every batch statement is bounded and skips rows other workers hold.
--
-- Each function is the same statement the runtime ran before, so lock order
-- and transaction boundaries stay with the caller. The PIE import and the
-- RFC 7622 identity migration run on the migrator role and are unchanged.

CREATE FUNCTION northstar_offline_message_store(
    requested_id UUID,
    requested_recipient UUID,
    requested_sender TEXT,
    requested_stanza TEXT,
    requested_resource TEXT,
    requested_encrypted BOOLEAN,
    requested_mam_backed BOOLEAN
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_message_store$
BEGIN
    IF requested_id IS NULL OR requested_recipient IS NULL OR requested_sender IS NULL
       OR requested_stanza IS NULL OR requested_encrypted IS NULL
       OR requested_mam_backed IS NULL THEN
        RAISE EXCEPTION 'offline message store arguments are invalid' USING ERRCODE = '22023';
    END IF;
    INSERT INTO offline_messages(
        id,recipient_id,sender_jid,stanza,target_resource,encrypted,mam_backed
    ) VALUES (
        requested_id,requested_recipient,requested_sender,requested_stanza,
        requested_resource,requested_encrypted,requested_mam_backed
    );
    RETURN TRUE;
END;
$northstar_offline_message_store$;

-- Expire one recipient's rows past their effective retention before a new
-- row is admitted. A NULL limit expires every eligible row.
CREATE FUNCTION northstar_offline_message_expire_recipient(
    requested_recipient UUID,
    default_days BIGINT,
    batch_limit BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_message_expire_recipient$
DECLARE
    expired_count BIGINT;
BEGIN
    IF requested_recipient IS NULL
       OR (batch_limit IS NOT NULL AND batch_limit NOT BETWEEN 1 AND 10000) THEN
        RAISE EXCEPTION 'offline recipient expiry arguments are invalid' USING ERRCODE = '22023';
    END IF;
    WITH expired AS MATERIALIZED (
        SELECT message.id FROM offline_messages message
         WHERE message.recipient_id=requested_recipient
           AND COALESCE(
               (SELECT retention.offline_message_days
                  FROM user_retention_policies retention
                 WHERE retention.user_id=requested_recipient),NULLIF(default_days,0)
           ) IS NOT NULL
           AND message.created_at < pg_catalog.clock_timestamp()-(
               COALESCE(
                   (SELECT retention.offline_message_days
                      FROM user_retention_policies retention
                     WHERE retention.user_id=requested_recipient),NULLIF(default_days,0)
               )::BIGINT*INTERVAL '1 day')
           AND (message.delivery_claim_id IS NULL
                OR message.delivery_claim_expires_at<=pg_catalog.clock_timestamp())
           AND NOT EXISTS (
               SELECT 1 FROM sm_resume_stanzas sm
                WHERE sm.delivery_message_id=message.id
           )
           AND NOT EXISTS (
               SELECT 1 FROM bosh_delivery_fences bosh
                WHERE bosh.message_id=message.id
           )
           AND NOT EXISTS (
               SELECT 1 FROM legal_holds hold
                WHERE hold.released_at IS NULL AND (
                    EXISTS (SELECT 1 FROM legal_hold_offline_messages link
                             WHERE link.hold_id=hold.id AND link.message_id=message.id)
                    OR EXISTS (SELECT 1 FROM legal_hold_scopes scope_link
                               WHERE scope_link.hold_id=hold.id
                                 AND scope_link.scope_type='offline_message_recipient'
                                 AND scope_link.subject_id=message.recipient_id)
                )
           )
         ORDER BY message.created_at,message.id
         LIMIT batch_limit
           FOR UPDATE OF message SKIP LOCKED
    )
    DELETE FROM offline_messages message USING expired
     WHERE message.id=expired.id;
    GET DIAGNOSTICS expired_count = ROW_COUNT;
    RETURN expired_count;
END;
$northstar_offline_message_expire_recipient$;

-- A new direct delivery is reserved for live transports with its own row ID
-- as the claim token.
CREATE FUNCTION northstar_offline_message_reserve_live(
    requested_recipient UUID,
    requested_message UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_message_reserve_live$
DECLARE
    reserved BIGINT;
BEGIN
    IF requested_recipient IS NULL OR requested_message IS NULL THEN
        RAISE EXCEPTION 'offline live reservation requires its exact row' USING ERRCODE = '22023';
    END IF;
    UPDATE offline_messages message
       SET delivery_claim_id=requested_message,
           delivery_claim_expires_at=pg_catalog.clock_timestamp()+INTERVAL '60 seconds'
     WHERE message.recipient_id=requested_recipient
       AND message.id=requested_message
       AND message.delivery_claim_id IS NULL;
    GET DIAGNOSTICS reserved = ROW_COUNT;
    RETURN reserved = 1;
END;
$northstar_offline_message_reserve_live$;

-- Release one row's claim. A NULL claim releases whatever claim the row has;
-- callers pass NULL only after locking and checking the row themselves.
CREATE FUNCTION northstar_offline_message_release(
    requested_recipient UUID,
    requested_message UUID,
    requested_claim UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_message_release$
DECLARE
    released BIGINT;
BEGIN
    IF requested_recipient IS NULL OR requested_message IS NULL THEN
        RAISE EXCEPTION 'offline claim release requires its exact row' USING ERRCODE = '22023';
    END IF;
    UPDATE offline_messages message
       SET delivery_claim_id=NULL,delivery_claim_expires_at=NULL
     WHERE message.recipient_id=requested_recipient
       AND message.id=requested_message
       AND (requested_claim IS NULL OR message.delivery_claim_id=requested_claim);
    GET DIAGNOSTICS released = ROW_COUNT;
    RETURN released = 1;
END;
$northstar_offline_message_release$;

-- Claim one chronological replay page for a resource.
CREATE FUNCTION northstar_offline_message_claim_page(
    requested_recipient UUID,
    requested_claim UUID,
    page_limit BIGINT,
    ttl_seconds BIGINT,
    replay_cutoff TIMESTAMPTZ,
    requested_resource TEXT
) RETURNS TABLE(
    id UUID,
    sender_jid TEXT,
    stanza TEXT,
    mam_backed BOOLEAN,
    created_at TIMESTAMPTZ
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_message_claim_page$
#variable_conflict use_column
BEGIN
    IF requested_recipient IS NULL OR requested_claim IS NULL
       OR page_limit IS NULL OR page_limit NOT BETWEEN 1 AND 256
       OR ttl_seconds IS NULL OR ttl_seconds NOT BETWEEN 1 AND 300
       OR replay_cutoff IS NULL THEN
        RAISE EXCEPTION 'offline replay claim arguments are invalid' USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
    WITH candidates AS (
        SELECT candidate.id FROM offline_messages candidate
         WHERE candidate.recipient_id=requested_recipient
           AND candidate.created_at <= replay_cutoff
           AND (candidate.target_resource IS NULL
                OR candidate.target_resource=requested_resource)
           AND NOT EXISTS (
               SELECT 1 FROM sm_resume_stanzas sm
                WHERE sm.delivery_message_id=candidate.id
           )
           AND NOT EXISTS (
               SELECT 1 FROM bosh_delivery_fences bosh
                WHERE bosh.message_id=candidate.id
           )
           AND (candidate.delivery_claim_id IS NULL
                OR candidate.delivery_claim_expires_at<=pg_catalog.clock_timestamp())
         ORDER BY candidate.created_at,candidate.id FOR UPDATE SKIP LOCKED LIMIT page_limit
    )
    UPDATE offline_messages AS message
       SET delivery_claim_id=requested_claim,
           delivery_claim_expires_at=pg_catalog.clock_timestamp()
               +pg_catalog.make_interval(secs => ttl_seconds)
      FROM candidates WHERE message.id=candidates.id
    RETURNING message.id,message.sender_jid::TEXT,message.stanza,message.mam_backed,
              message.created_at;
END;
$northstar_offline_message_claim_page$;

CREATE FUNCTION northstar_offline_message_renew_claims(
    requested_recipient UUID,
    requested_claim UUID,
    requested_messages UUID[],
    ttl_seconds BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_message_renew_claims$
DECLARE
    renewed BIGINT;
BEGIN
    IF requested_recipient IS NULL OR requested_claim IS NULL OR requested_messages IS NULL
       OR ttl_seconds IS NULL OR ttl_seconds NOT BETWEEN 1 AND 300 THEN
        RAISE EXCEPTION 'offline claim renewal arguments are invalid' USING ERRCODE = '22023';
    END IF;
    UPDATE offline_messages message
       SET delivery_claim_expires_at=pg_catalog.clock_timestamp()
           +pg_catalog.make_interval(secs => ttl_seconds)
     WHERE message.recipient_id=requested_recipient
       AND message.delivery_claim_id=requested_claim
       AND message.id=ANY(requested_messages);
    GET DIAGNOSTICS renewed = ROW_COUNT;
    RETURN renewed;
END;
$northstar_offline_message_renew_claims$;

CREATE FUNCTION northstar_offline_message_release_claims(
    requested_recipient UUID,
    requested_claim UUID,
    requested_messages UUID[]
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_message_release_claims$
DECLARE
    released BIGINT;
BEGIN
    IF requested_recipient IS NULL OR requested_claim IS NULL OR requested_messages IS NULL THEN
        RAISE EXCEPTION 'offline claim release arguments are invalid' USING ERRCODE = '22023';
    END IF;
    UPDATE offline_messages message
       SET delivery_claim_id=NULL,delivery_claim_expires_at=NULL
     WHERE message.recipient_id=requested_recipient
       AND message.delivery_claim_id=requested_claim
       AND message.id=ANY(requested_messages);
    GET DIAGNOSTICS released = ROW_COUNT;
    RETURN released;
END;
$northstar_offline_message_release_claims$;

-- Lock one recipient's row and report its current claim, or no row.
CREATE FUNCTION northstar_offline_message_lock(
    requested_recipient UUID,
    requested_message UUID
) RETURNS TABLE(delivery_claim_id UUID, sender_jid TEXT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_message_lock$
#variable_conflict use_column
BEGIN
    IF requested_recipient IS NULL OR requested_message IS NULL THEN
        RAISE EXCEPTION 'offline row lock requires its exact row' USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
    SELECT message.delivery_claim_id,message.sender_jid::TEXT
      FROM offline_messages message
     WHERE message.recipient_id=requested_recipient AND message.id=requested_message
       FOR UPDATE OF message;
END;
$northstar_offline_message_lock$;

-- The same lock without waiting: a busy row raises 55P03.
CREATE FUNCTION northstar_offline_message_lock_nowait(
    requested_recipient UUID,
    requested_message UUID
) RETURNS TABLE(delivery_claim_id UUID, sender_jid TEXT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_message_lock_nowait$
#variable_conflict use_column
BEGIN
    IF requested_recipient IS NULL OR requested_message IS NULL THEN
        RAISE EXCEPTION 'offline row lock requires its exact row' USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
    SELECT message.delivery_claim_id,message.sender_jid::TEXT
      FROM offline_messages message
     WHERE message.recipient_id=requested_recipient AND message.id=requested_message
       FOR UPDATE OF message NOWAIT;
END;
$northstar_offline_message_lock_nowait$;

-- Lock one row only while the caller's exact claim is live.
CREATE FUNCTION northstar_offline_message_lock_claimed(
    requested_recipient UUID,
    requested_claim UUID,
    requested_message UUID
) RETURNS TABLE(stanza TEXT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_message_lock_claimed$
#variable_conflict use_column
BEGIN
    IF requested_recipient IS NULL OR requested_claim IS NULL OR requested_message IS NULL THEN
        RAISE EXCEPTION 'offline claimed lock requires its exact claim' USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
    SELECT message.stanza
      FROM offline_messages message
     WHERE message.recipient_id=requested_recipient
       AND message.delivery_claim_id=requested_claim
       AND message.id=requested_message
       AND message.delivery_claim_expires_at>pg_catalog.clock_timestamp()
       FOR UPDATE OF message;
END;
$northstar_offline_message_lock_claimed$;

-- Lock one row for a legal hold record by ID.
CREATE FUNCTION northstar_offline_message_lock_record(
    requested_message UUID
) RETURNS TABLE(id UUID, recipient_id UUID, encrypted BOOLEAN, created_at TIMESTAMPTZ)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_message_lock_record$
#variable_conflict use_column
BEGIN
    IF requested_message IS NULL THEN
        RAISE EXCEPTION 'offline record lock requires a row' USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
    SELECT message.id,message.recipient_id,message.encrypted,message.created_at
      FROM offline_messages message
     WHERE message.id=requested_message
       FOR UPDATE OF message;
END;
$northstar_offline_message_lock_record$;

-- Acknowledge one delivered row. The stored claim must equal the caller's
-- (NULL for an unclaimed row).
CREATE FUNCTION northstar_offline_message_acknowledge(
    requested_recipient UUID,
    requested_message UUID,
    requested_claim UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_message_acknowledge$
DECLARE
    removed BIGINT;
BEGIN
    IF requested_recipient IS NULL OR requested_message IS NULL THEN
        RAISE EXCEPTION 'offline acknowledgement requires its exact row' USING ERRCODE = '22023';
    END IF;
    DELETE FROM offline_messages message
     WHERE message.recipient_id=requested_recipient
       AND message.id=requested_message
       AND message.delivery_claim_id IS NOT DISTINCT FROM requested_claim;
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed = 1;
END;
$northstar_offline_message_acknowledge$;

-- Remove a row that a Stream Management queue completed. The caller locked
-- the row and the queue entry that owns it in the same transaction.
CREATE FUNCTION northstar_offline_message_complete(
    requested_recipient UUID,
    requested_message UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_message_complete$
DECLARE
    removed BIGINT;
BEGIN
    IF requested_recipient IS NULL OR requested_message IS NULL THEN
        RAISE EXCEPTION 'offline completion requires its exact row' USING ERRCODE = '22023';
    END IF;
    DELETE FROM offline_messages message
     WHERE message.recipient_id=requested_recipient AND message.id=requested_message;
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed = 1;
END;
$northstar_offline_message_complete$;

-- Hand one row to a transport under a fresh claim.
CREATE FUNCTION northstar_offline_message_set_claim(
    requested_recipient UUID,
    requested_message UUID,
    requested_claim UUID,
    ttl_seconds BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_message_set_claim$
DECLARE
    claimed BIGINT;
BEGIN
    IF requested_recipient IS NULL OR requested_message IS NULL OR requested_claim IS NULL
       OR ttl_seconds IS NULL OR ttl_seconds NOT BETWEEN 1 AND 300 THEN
        RAISE EXCEPTION 'offline claim arguments are invalid' USING ERRCODE = '22023';
    END IF;
    UPDATE offline_messages message
       SET delivery_claim_id=requested_claim,
           delivery_claim_expires_at=pg_catalog.clock_timestamp()
               +pg_catalog.make_interval(secs => ttl_seconds)
     WHERE message.recipient_id=requested_recipient AND message.id=requested_message;
    GET DIAGNOSTICS claimed = ROW_COUNT;
    RETURN claimed = 1;
END;
$northstar_offline_message_set_claim$;

-- Remove the rows a replay page delivered under its exact claim.
CREATE FUNCTION northstar_offline_message_remove_claimed(
    requested_recipient UUID,
    requested_claim UUID,
    requested_messages UUID[]
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_message_remove_claimed$
DECLARE
    removed BIGINT;
BEGIN
    IF requested_recipient IS NULL OR requested_claim IS NULL OR requested_messages IS NULL THEN
        RAISE EXCEPTION 'offline claimed removal arguments are invalid' USING ERRCODE = '22023';
    END IF;
    DELETE FROM offline_messages message
     WHERE message.recipient_id=requested_recipient
       AND message.delivery_claim_id=requested_claim
       AND message.id=ANY(requested_messages);
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END;
$northstar_offline_message_remove_claimed$;

-- Retract one spooled copy unless a live claim, transport or hold owns it.
CREATE FUNCTION northstar_offline_message_retract(
    requested_recipient UUID,
    requested_message UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_message_retract$
DECLARE
    removed BIGINT;
BEGIN
    IF requested_recipient IS NULL OR requested_message IS NULL THEN
        RAISE EXCEPTION 'offline retraction requires its exact row' USING ERRCODE = '22023';
    END IF;
    DELETE FROM offline_messages message
     WHERE message.recipient_id=requested_recipient AND message.id=requested_message
       -- A delivery claim that has expired no longer owns the copy,
       -- which would otherwise be redelivered after the retraction.
       AND (message.delivery_claim_id IS NULL
            OR message.delivery_claim_expires_at<=pg_catalog.clock_timestamp())
       AND NOT EXISTS (
           SELECT 1 FROM sm_resume_stanzas sm WHERE sm.delivery_message_id=message.id
       )
       AND NOT EXISTS (
           SELECT 1 FROM bosh_delivery_fences bosh WHERE bosh.message_id=message.id
       )
       AND NOT EXISTS (
           SELECT 1 FROM legal_holds hold
            WHERE hold.released_at IS NULL AND (
                EXISTS (SELECT 1 FROM legal_hold_offline_messages link
                         WHERE link.hold_id=hold.id AND link.message_id=message.id)
                OR EXISTS (SELECT 1 FROM legal_hold_scopes scope_link
                           WHERE scope_link.hold_id=hold.id
                             AND scope_link.scope_type='offline_message_recipient'
                             AND scope_link.subject_id=message.recipient_id)
            )
       );
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed = 1;
END;
$northstar_offline_message_retract$;

-- The administrator's clear command. The caller has already checked, in the
-- same transaction, that no transport owns a row.
CREATE FUNCTION northstar_offline_messages_clear()
RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_messages_clear$
DECLARE
    removed BIGINT;
BEGIN
    DELETE FROM offline_messages;
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END;
$northstar_offline_messages_clear$;

-- Retention with one global cutoff.
CREATE FUNCTION northstar_offline_messages_expire_before(
    cutoff TIMESTAMPTZ,
    batch_limit BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_messages_expire_before$
DECLARE
    expired_count BIGINT;
BEGIN
    IF cutoff IS NULL OR batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION 'offline retention arguments are invalid' USING ERRCODE = '22023';
    END IF;
    WITH expired AS MATERIALIZED (
        SELECT message.id FROM offline_messages message
         WHERE message.created_at < cutoff
           AND (message.delivery_claim_id IS NULL
                OR message.delivery_claim_expires_at<=pg_catalog.clock_timestamp())
           AND NOT EXISTS (
               SELECT 1 FROM sm_resume_stanzas sm
                WHERE sm.delivery_message_id=message.id
           )
           AND NOT EXISTS (
               SELECT 1 FROM bosh_delivery_fences bosh
                WHERE bosh.message_id=message.id
           )
           AND NOT EXISTS (
               SELECT 1 FROM legal_holds hold
                WHERE hold.released_at IS NULL AND (
                    EXISTS (SELECT 1 FROM legal_hold_offline_messages link
                             WHERE link.hold_id=hold.id AND link.message_id=message.id)
                    OR EXISTS (SELECT 1 FROM legal_hold_scopes scope_link
                               WHERE scope_link.hold_id=hold.id
                                 AND scope_link.scope_type='offline_message_recipient'
                                 AND scope_link.subject_id=message.recipient_id)
                )
           )
         ORDER BY message.created_at, message.id
         LIMIT batch_limit
           FOR UPDATE OF message SKIP LOCKED
    )
    DELETE FROM offline_messages AS message
     USING expired
     WHERE message.id = expired.id;
    GET DIAGNOSTICS expired_count = ROW_COUNT;
    RETURN expired_count;
END;
$northstar_offline_messages_expire_before$;

-- Retention by each recipient's effective policy at one snapshot.
CREATE FUNCTION northstar_offline_messages_expire_by_policy(
    policy_now TIMESTAMPTZ,
    default_days BIGINT,
    batch_limit BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_offline_messages_expire_by_policy$
DECLARE
    expired_count BIGINT;
BEGIN
    IF policy_now IS NULL OR default_days IS NULL OR default_days NOT BETWEEN 0 AND 36500
       OR batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION 'offline retention arguments are invalid' USING ERRCODE = '22023';
    END IF;
    WITH expired AS MATERIALIZED (
        SELECT message.id
          FROM offline_messages message
          LEFT JOIN user_retention_policies policy
            ON policy.user_id=message.recipient_id
         WHERE COALESCE(policy.offline_message_days,NULLIF(default_days,0)) IS NOT NULL
           AND message.created_at < policy_now-(
               COALESCE(policy.offline_message_days,NULLIF(default_days,0))::BIGINT
               * INTERVAL '1 day')
           AND (message.delivery_claim_id IS NULL
                OR message.delivery_claim_expires_at<=pg_catalog.clock_timestamp())
           AND NOT EXISTS (SELECT 1 FROM sm_resume_stanzas sm
                            WHERE sm.delivery_message_id=message.id)
           AND NOT EXISTS (SELECT 1 FROM bosh_delivery_fences bosh
                            WHERE bosh.message_id=message.id)
           AND NOT EXISTS (
               SELECT 1 FROM legal_holds hold
                WHERE hold.released_at IS NULL AND (
                    EXISTS (SELECT 1 FROM legal_hold_offline_messages link
                             WHERE link.hold_id=hold.id AND link.message_id=message.id)
                    OR EXISTS (SELECT 1 FROM legal_hold_scopes scope_link
                               WHERE scope_link.hold_id=hold.id
                                 AND scope_link.scope_type='offline_message_recipient'
                                 AND scope_link.subject_id=message.recipient_id)
                )
           )
         ORDER BY message.created_at,message.id LIMIT batch_limit
           FOR UPDATE OF message SKIP LOCKED
    )
    DELETE FROM offline_messages message USING expired
     WHERE message.id=expired.id;
    GET DIAGNOSTICS expired_count = ROW_COUNT;
    RETURN expired_count;
END;
$northstar_offline_messages_expire_by_policy$;

DO $pin_offline_message_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'offline message capability migration requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_offline_message_store(uuid,uuid,text,text,text,bool,bool)',
        'northstar_offline_message_expire_recipient(uuid,int8,int8)',
        'northstar_offline_message_reserve_live(uuid,uuid)',
        'northstar_offline_message_release(uuid,uuid,uuid)',
        'northstar_offline_message_claim_page(uuid,uuid,int8,int8,timestamptz,text)',
        'northstar_offline_message_renew_claims(uuid,uuid,uuid[],int8)',
        'northstar_offline_message_release_claims(uuid,uuid,uuid[])',
        'northstar_offline_message_lock(uuid,uuid)',
        'northstar_offline_message_lock_nowait(uuid,uuid)',
        'northstar_offline_message_lock_claimed(uuid,uuid,uuid)',
        'northstar_offline_message_lock_record(uuid)',
        'northstar_offline_message_acknowledge(uuid,uuid,uuid)',
        'northstar_offline_message_complete(uuid,uuid)',
        'northstar_offline_message_set_claim(uuid,uuid,uuid,int8)',
        'northstar_offline_message_remove_claimed(uuid,uuid,uuid[])',
        'northstar_offline_message_retract(uuid,uuid)',
        'northstar_offline_messages_clear()',
        'northstar_offline_messages_expire_before(timestamptz,int8)',
        'northstar_offline_messages_expire_by_policy(timestamptz,int8,int8)'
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
$pin_offline_message_capabilities$;
