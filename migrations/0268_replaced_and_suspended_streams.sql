-- 1. A client that starts again without resuming its stream signs in with the
--    same resource. Its old stream can never be resumed after that, but it kept
--    its messages and rooms until the time to resume it was over. The scope
--    'replaced' selects the old streams of a resource once requested_id, the
--    connection that took its place, holds the resource.
-- 2. What another server sends to one resource, above all the messages of its
--    rooms, was refused while the stream of that resource was suspended. The
--    room then removed the client, which knew nothing of it when it resumed.
--    northstar_sm_queue_append_resource finds the stream and appends to it.
--    Strangers of other servers fill at most a quarter of a queue.
-- 3. When the queue of a suspended stream was full, further stanzas were
--    dropped, and the client that resumed knew nothing of it. Such a stream
--    now ends, so that its client starts anew, also with the same resource.
-- 4. What happened to an account reached the client of a suspended stream only
--    when no other resource was connected: copies of messages, presence and
--    changes of the block list went to the connected ones alone.
--    northstar_sm_account_streams finds the suspended streams.

-- 0157 body.
CREATE OR REPLACE FUNCTION northstar_sm_take_teardown(
    requested_scope TEXT,requested_id UUID,requested_user UUID,
    requested_generation BIGINT,requested_full_jid TEXT,
    requested_token UUID,requested_lease BIGINT
) RETURNS TABLE(
    id UUID,teardown_token UUID,user_id UUID,username TEXT,full_jid TEXT,
    available BOOLEAN,active_privacy_list TEXT,joined_rooms JSONB,
    directed_presence JSONB
)
LANGUAGE plpgsql
SECURITY DEFINER
AS $northstar_sm_take_teardown$
BEGIN
    IF requested_scope NOT IN ('single','user','before_generation','full','all','expired','replaced')
       OR requested_token='00000000-0000-0000-0000-000000000000'
       OR requested_lease NOT BETWEEN 1 AND 300
       OR (requested_scope='single' AND requested_id IS NULL)
       OR (requested_scope IN ('user','before_generation') AND requested_user IS NULL)
       OR (requested_scope='before_generation' AND requested_generation<=0)
       OR (requested_scope='full' AND requested_full_jid IS NULL)
       OR (requested_scope='replaced' AND (requested_id IS NULL OR requested_user IS NULL
                                           OR requested_full_jid IS NULL)) THEN
        RAISE EXCEPTION 'invalid SM teardown capability request' USING ERRCODE='22023';
    END IF;
    RETURN QUERY
    WITH candidates AS MATERIALIZED (
      SELECT stream.id
        FROM sm_resume_sessions stream
       WHERE (stream.claim_token IS NULL OR stream.claimed_until<=clock_timestamp())
         AND (CASE requested_scope
           WHEN 'single' THEN stream.id=requested_id
           WHEN 'user' THEN stream.user_id=requested_user
           WHEN 'before_generation' THEN stream.user_id=requested_user
                                      AND stream.auth_generation<requested_generation
           WHEN 'full' THEN stream.full_jid=requested_full_jid
           WHEN 'replaced' THEN stream.user_id=requested_user
                            AND stream.full_jid=requested_full_jid
                            AND stream.connection_id<>requested_id
                            AND EXISTS (SELECT 1 FROM deployment_session_leases successor
                                         WHERE successor.connection_id=requested_id
                                           AND successor.user_id=requested_user
                                           AND successor.full_jid=requested_full_jid
                                           AND successor.lease_until>clock_timestamp())
           WHEN 'all' THEN TRUE
           WHEN 'expired' THEN stream.expires_at<=clock_timestamp()
           ELSE FALSE END)
       ORDER BY stream.expires_at,stream.id
       LIMIT CASE WHEN requested_scope='single' THEN 1 ELSE 256 END
       FOR UPDATE SKIP LOCKED
    ), claimed AS (
      UPDATE sm_resume_sessions stream SET
        resumable=FALSE,live_lease_until=clock_timestamp(),
        expires_at=CASE WHEN requested_scope='expired' THEN stream.expires_at
                        ELSE clock_timestamp() END,
        claim_token=requested_token,claim_purpose='teardown',
        claimed_until=clock_timestamp()+pg_catalog.make_interval(
            secs=>requested_lease::DOUBLE PRECISION),
        updated_at=clock_timestamp()
       FROM candidates
      WHERE stream.id=candidates.id
      RETURNING stream.id,stream.claim_token,stream.user_id,stream.full_jid,
                stream.available,stream.active_privacy_list,
                stream.joined_rooms,stream.directed_presence
    )
    SELECT claimed.id,claimed.claim_token,claimed.user_id,
           account.username::pg_catalog.text,
           claimed.full_jid,claimed.available,
           claimed.active_privacy_list::pg_catalog.text,
           claimed.joined_rooms,claimed.directed_presence
      FROM claimed JOIN users account ON account.id=claimed.user_id;
END;
$northstar_sm_take_teardown$;

-- 0182 body. A stream whose queue has no room for a stanza cannot be resumed any
-- more, and its teardown begins at once.
CREATE OR REPLACE FUNCTION northstar_sm_queue_append_suspended(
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
        -- A client that resumes believes that it has missed nothing. Without
        -- its claim, a resumption that has begun fails.
        UPDATE sm_resume_sessions AS stream
           SET resumable = FALSE,
               live_lease_until = pg_catalog.clock_timestamp(),
               expires_at = pg_catalog.clock_timestamp(),
               claim_token = NULL,
               claimed_until = NULL,
               claim_purpose = NULL,
               updated_at = pg_catalog.clock_timestamp()
         WHERE stream.id = requested_session;
        -- A resumption locks the lease before the stream, so nobody may wait
        -- for the lease here.
        UPDATE deployment_session_leases AS lease
           SET lease_until = pg_catalog.clock_timestamp(),
               updated_at = pg_catalog.clock_timestamp()
         WHERE lease.lease_id IN (
             SELECT held.lease_id
               FROM deployment_session_leases AS held
               JOIN sm_resume_sessions AS stream
                 ON stream.connection_id = held.connection_id
              WHERE stream.id = requested_session
                FOR UPDATE OF held SKIP LOCKED
         );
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

-- 'queued'; 'full' when the queue has no room; 'pending' when the stream is not
-- suspended, so the resource is connected or changes hands at this moment;
-- 'absent' when the resource has no stream that can take the stanza, or when
-- requested_room is given and its client has not joined that room. That is
-- also the answer for the stream of a server that was killed: how much of it
-- the client has got is not known, so nothing may be counted after it.
-- 'restricted' when the client has selected a privacy list and the caller does
-- not say that the list admits the stanza. NULL refuses the arguments, with the
-- limits of northstar_sm_queue_append_suspended.
--
-- A queue that is full ends its stream. A stranger must not be able to do that,
-- so 'full' is the answer to one, and the stream stays, when the queue holds a
-- quarter of what it may hold. Nobody is a stranger to whom the client has sent
-- presence.
CREATE FUNCTION northstar_sm_queue_append_resource(
    requested_user UUID,
    requested_full_jid TEXT,
    requested_sender TEXT,
    requested_room TEXT,
    requested_source UUID,
    requested_stanza TEXT,
    screened BOOLEAN,
    max_stanzas BIGINT,
    max_bytes BIGINT
) RETURNS TEXT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_sm_queue_append_resource$
DECLARE
    stream_id UUID;
    suspended BOOLEAN;
    listed BOOLEAN;
    sender_bare TEXT := pg_catalog.split_part(requested_sender, '/', 1);
    sender_is_shown BOOLEAN;
    appended BOOLEAN;
BEGIN
    IF requested_user IS NULL OR requested_full_jid IS NULL OR screened IS NULL
       OR requested_sender IS NULL
       OR pg_catalog.octet_length(requested_sender) NOT BETWEEN 1 AND 3071
       OR requested_stanza IS NULL OR max_stanzas IS NULL OR max_bytes IS NULL THEN
        RETURN NULL;
    END IF;
    SELECT stream.id, stream.resumable, stream.active_privacy_list IS NOT NULL,
           -- Joining a room is directed presence to an address in it.
           EXISTS (
               SELECT FROM pg_catalog.jsonb_array_elements_text(stream.directed_presence)
                        AS target(address)
                WHERE pg_catalog.split_part(target.address, '/', 1)
                      = COALESCE(requested_room, sender_bare)
           )
      INTO stream_id, suspended, listed, sender_is_shown
      FROM sm_resume_sessions stream
     WHERE stream.user_id = requested_user
       AND stream.full_jid = requested_full_jid
       AND stream.expires_at > pg_catalog.clock_timestamp()
       AND stream.claim_purpose IS DISTINCT FROM 'teardown'
       AND (stream.resumable
            OR stream.live_lease_until > pg_catalog.clock_timestamp())
     ORDER BY stream.updated_at DESC, stream.id
     LIMIT 1;
    IF NOT FOUND THEN
        RETURN 'absent';
    END IF;
    IF NOT suspended THEN
        RETURN 'pending';
    END IF;
    IF requested_room IS NOT NULL AND NOT sender_is_shown THEN
        RETURN 'absent';
    END IF;
    IF listed AND NOT screened THEN
        RETURN 'restricted';
    END IF;
    IF NOT sender_is_shown
       AND northstar_offline_queue_share(requested_user, sender_bare) = 'stranger'
       AND EXISTS (
           SELECT FROM sm_resume_stanzas AS queued
            WHERE queued.session_id = stream_id
           HAVING pg_catalog.count(*) >= max_stanzas / 4
               OR COALESCE(pg_catalog.sum(queued.byte_count), 0)
                  + pg_catalog.octet_length(requested_stanza) > max_bytes / 4
       ) THEN
        RETURN 'full';
    END IF;
    appended := northstar_sm_queue_append_suspended(
        stream_id, requested_source, requested_stanza, max_stanzas, max_bytes
    );
    IF appended IS NULL THEN
        RETURN NULL;
    END IF;
    IF appended THEN
        RETURN 'queued';
    END IF;
    -- The append has waited for the row: a resumption may have won.
    PERFORM FROM sm_resume_sessions stream
      WHERE stream.id = stream_id AND NOT stream.resumable
        AND stream.expires_at > pg_catalog.clock_timestamp();
    RETURN CASE WHEN FOUND THEN 'pending' ELSE 'full' END;
END;
$northstar_sm_queue_append_resource$;

-- The streams of the named local accounts, without those that the connections in
-- known_connections serve. A stream that is not suspended is on its way there,
-- resumes at this moment, or belongs to a connection the caller did not know.
-- A restricted stream has selected a privacy list. last_presence is only read with
-- with_presence.
CREATE FUNCTION northstar_sm_account_streams(
    requested_names TEXT[],
    known_connections UUID[],
    with_presence BOOLEAN
) RETURNS TABLE(
    id UUID, user_id UUID, auth_generation BIGINT, connection_id UUID,
    full_jid TEXT, suspended BOOLEAN, available BOOLEAN, priority SMALLINT,
    carbons BOOLEAN, blocklist_requested BOOLEAN, privacy_requested BOOLEAN,
    restricted BOOLEAN, joined_rooms JSONB, last_presence TEXT
)
LANGUAGE sql STABLE SECURITY DEFINER
AS $northstar_sm_account_streams$
    SELECT stream.id, stream.user_id, stream.auth_generation, stream.connection_id,
           stream.full_jid, stream.resumable, stream.available, stream.priority,
           stream.carbons, stream.blocklist_requested, stream.privacy_requested,
           stream.active_privacy_list IS NOT NULL, stream.joined_rooms,
           CASE WHEN with_presence THEN stream.last_presence END
      FROM users account
      JOIN sm_resume_sessions stream
        ON stream.user_id = account.id
       AND stream.auth_generation = account.auth_generation
     WHERE account.username = ANY(requested_names)
       AND NOT account.is_disabled
       AND stream.connection_id <> ALL(known_connections)
       AND stream.expires_at > pg_catalog.clock_timestamp()
       AND stream.claim_purpose IS DISTINCT FROM 'teardown'
       AND (stream.resumable
            OR stream.live_lease_until > pg_catalog.clock_timestamp())
     ORDER BY stream.full_jid, stream.updated_at DESC, stream.id
$northstar_sm_account_streams$;

DO $pin_replaced_and_suspended_streams$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'The streams of 0268 require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_sm_take_teardown(text,uuid,uuid,int8,text,uuid,int8)',
        'northstar_sm_queue_append_suspended(uuid,uuid,text,int8,int8)',
        'northstar_sm_queue_append_resource(uuid,text,text,text,uuid,text,bool,int8,int8)',
        'northstar_sm_account_streams(text[],uuid[],bool)'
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
$pin_replaced_and_suspended_streams$;
