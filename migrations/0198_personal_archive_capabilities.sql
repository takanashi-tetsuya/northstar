-- The personal message archive moves behind typed capabilities. Runtime
-- keeps SELECT on message_archive, for MAM queries, quota and projection
-- reads, and loses INSERT, UPDATE and DELETE, so it can no longer lock,
-- rewrite or delete an archived message directly. A row changes only
-- through the functions below. They enforce, even against arbitrary
-- runtime SQL, that:
--
-- * retention never removes a row that an active legal hold owns, and
--   every retention batch is bounded and skips rows other workers hold;
-- * a retraction display replaces only an original, unheld row that has no
--   display overlay and still holds the exact stanza the caller read;
-- * a MIX source row is stored at most once for its source identity;
-- * every locking read is bounded and names its exact owner.
--
-- Each function is the same statement the runtime ran before, so lock order
-- and transaction boundaries stay with the caller. The PIE import and the
-- RFC 7622 identity migration run on the migrator role and are unchanged.

-- Store one direct-message archive row, stamped after the caller's locks.
CREATE FUNCTION northstar_personal_archive_store(
    requested_id UUID,
    requested_owner UUID,
    requested_peer TEXT,
    requested_peer_full TEXT,
    requested_stanza TEXT,
    requested_encrypted BOOLEAN,
    requested_stanza_id TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_archive_store$
BEGIN
    IF requested_id IS NULL OR requested_owner IS NULL OR requested_peer IS NULL
       OR requested_peer_full IS NULL OR requested_stanza IS NULL
       OR requested_encrypted IS NULL THEN
        RAISE EXCEPTION 'personal archive store arguments are invalid' USING ERRCODE = '22023';
    END IF;
    INSERT INTO message_archive
        (id,owner_id,peer_jid,peer_full_jid,stanza,encrypted,stanza_id,created_at)
    VALUES (requested_id,requested_owner,requested_peer,requested_peer_full,
            requested_stanza,requested_encrypted,requested_stanza_id,
            pg_catalog.clock_timestamp());
    RETURN TRUE;
END;
$northstar_personal_archive_store$;

-- Store one MIX channel message once per (owner, channel, source id).
-- Returns FALSE when a row with that source identity already exists.
CREATE FUNCTION northstar_personal_archive_store_mix_source(
    requested_id UUID,
    requested_owner UUID,
    requested_channel TEXT,
    requested_stanza TEXT,
    requested_encrypted BOOLEAN,
    requested_stanza_id TEXT,
    requested_source_stanza_id UUID,
    requested_digest BYTEA
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_archive_store_mix_source$
DECLARE
    stored BIGINT;
BEGIN
    IF requested_id IS NULL OR requested_owner IS NULL OR requested_channel IS NULL
       OR requested_stanza IS NULL OR requested_encrypted IS NULL
       OR requested_source_stanza_id IS NULL OR requested_digest IS NULL THEN
        RAISE EXCEPTION 'MIX archive store arguments are invalid' USING ERRCODE = '22023';
    END IF;
    INSERT INTO message_archive
        (id,owner_id,peer_jid,peer_full_jid,stanza,encrypted,stanza_id,
         source_by,source_stanza_id,source_payload_digest,created_at)
    VALUES (requested_id,requested_owner,requested_channel,requested_channel,
            requested_stanza,requested_encrypted,requested_stanza_id,
            requested_channel,requested_source_stanza_id,requested_digest,
            pg_catalog.clock_timestamp())
    ON CONFLICT (owner_id,source_by,source_stanza_id)
        WHERE source_stanza_id IS NOT NULL
    DO NOTHING;
    GET DIAGNOSTICS stored = ROW_COUNT;
    RETURN stored = 1;
END;
$northstar_personal_archive_store_mix_source$;

-- Share-lock the row that already holds a MIX source identity.
CREATE FUNCTION northstar_personal_archive_lock_mix_source(
    requested_owner UUID,
    requested_channel TEXT,
    requested_source_stanza_id UUID
) RETURNS TABLE(
    id UUID,
    peer_jid TEXT,
    peer_full_jid TEXT,
    stanza TEXT,
    encrypted BOOLEAN,
    stanza_id TEXT,
    source_by TEXT,
    source_stanza_id UUID,
    source_payload_digest BYTEA
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_archive_lock_mix_source$
#variable_conflict use_column
BEGIN
    IF requested_owner IS NULL OR requested_channel IS NULL
       OR requested_source_stanza_id IS NULL THEN
        RAISE EXCEPTION 'MIX archive lock requires its exact source' USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
    SELECT archive.id,archive.peer_jid::TEXT,archive.peer_full_jid::TEXT,archive.stanza,
           archive.encrypted,archive.stanza_id::TEXT,archive.source_by::TEXT,
           archive.source_stanza_id,archive.source_payload_digest
      FROM message_archive archive
     WHERE archive.owner_id=requested_owner AND archive.source_by=requested_channel
       AND archive.source_stanza_id=requested_source_stanza_id
       FOR SHARE;
END;
$northstar_personal_archive_lock_mix_source$;

-- Lock one original (non-MIX) archive row before a display change.
CREATE FUNCTION northstar_personal_archive_lock_original(
    requested_owner UUID,
    requested_archive UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_archive_lock_original$
DECLARE
    locked UUID;
BEGIN
    IF requested_owner IS NULL OR requested_archive IS NULL THEN
        RAISE EXCEPTION 'personal archive lock requires its exact row' USING ERRCODE = '22023';
    END IF;
    SELECT archive.id INTO locked
      FROM message_archive archive
     WHERE archive.owner_id=requested_owner AND archive.id=requested_archive
       AND archive.source_stanza_id IS NULL
       FOR UPDATE;
    RETURN locked IS NOT NULL;
END;
$northstar_personal_archive_lock_original$;

-- Replace an original row's stanza with its retraction display. Only an
-- unheld original without an overlay that still holds the exact stanza the
-- caller read is replaced; a held row keeps its evidence and gets an overlay.
CREATE FUNCTION northstar_personal_archive_replace_display(
    requested_owner UUID,
    requested_archive UUID,
    requested_display TEXT,
    expected_stanza TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_archive_replace_display$
DECLARE
    replaced BIGINT;
BEGIN
    IF requested_owner IS NULL OR requested_archive IS NULL OR requested_display IS NULL
       OR expected_stanza IS NULL THEN
        RAISE EXCEPTION 'personal archive display arguments are invalid' USING ERRCODE = '22023';
    END IF;
    UPDATE message_archive archive
       SET stanza=requested_display,encrypted=FALSE
     WHERE archive.owner_id=requested_owner AND archive.id=requested_archive
       AND archive.stanza=expected_stanza
       AND archive.source_stanza_id IS NULL
       AND NOT EXISTS (
           SELECT 1 FROM personal_archive_display_changes display
            WHERE display.archive_id=archive.id
       )
       AND NOT EXISTS (
           SELECT 1 FROM legal_holds hold
            WHERE hold.released_at IS NULL AND (
                EXISTS (SELECT 1 FROM legal_hold_personal_archives link
                         WHERE link.hold_id=hold.id AND link.archive_id=archive.id)
                OR EXISTS (SELECT 1 FROM legal_hold_scopes scope_link
                           WHERE scope_link.hold_id=hold.id
                             AND scope_link.scope_type='personal_archive_owner'
                             AND scope_link.subject_id=archive.owner_id)
            )
       );
    GET DIAGNOSTICS replaced = ROW_COUNT;
    RETURN replaced = 1;
END;
$northstar_personal_archive_replace_display$;

-- Lock one archive row so a legal hold can record it.
CREATE FUNCTION northstar_personal_archive_lock_record(
    requested_archive UUID
) RETURNS TABLE(
    id UUID,
    owner_id UUID,
    encrypted BOOLEAN,
    created_at TIMESTAMPTZ
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_archive_lock_record$
#variable_conflict use_column
BEGIN
    IF requested_archive IS NULL THEN
        RAISE EXCEPTION 'personal archive record lock requires a row' USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
    SELECT archive.id,archive.owner_id,archive.encrypted,archive.created_at
      FROM message_archive archive
     WHERE archive.id=requested_archive
       FOR UPDATE;
END;
$northstar_personal_archive_lock_record$;

-- Share-lock the reporter's own visible archive rows offered as report
-- evidence: no MIX source retraction and no display overlay. A report
-- carries at most 20 pieces of evidence.
CREATE FUNCTION northstar_personal_archive_lock_report_evidence(
    requested_owner UUID,
    requested_archives UUID[]
) RETURNS TABLE(id UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_archive_lock_report_evidence$
#variable_conflict use_column
BEGIN
    IF requested_owner IS NULL OR requested_archives IS NULL
       OR pg_catalog.cardinality(requested_archives) NOT BETWEEN 1 AND 20 THEN
        RAISE EXCEPTION 'report evidence lock arguments are invalid' USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
    SELECT ma.id FROM message_archive ma
     WHERE ma.owner_id=requested_owner AND ma.id=ANY(requested_archives)
       AND NOT EXISTS (SELECT 1 FROM mix_source_retractions f
                        WHERE f.source_by=ma.source_by AND f.target_stanza_id=ma.source_stanza_id
                          AND f.first_for_target)
       AND NOT EXISTS (SELECT 1 FROM personal_archive_display_changes d
                        WHERE d.archive_id=ma.id)
     ORDER BY ma.id
       FOR SHARE OF ma;
END;
$northstar_personal_archive_lock_report_evidence$;

-- Pair spooled MAM-backed offline copies with the archive row that proves
-- them, optionally share-locking the archive rows (skipping locked ones).
-- A replay page carries at most 256 candidates.
CREATE FUNCTION northstar_personal_archive_mam_proofs(
    requested_recipient UUID,
    requested_messages UUID[],
    requested_wire_proven BOOLEAN[],
    requested_archive UUID,
    lock_projection BOOLEAN
) RETURNS TABLE(message_id UUID, archive_id UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_archive_mam_proofs$
#variable_conflict use_column
BEGIN
    IF requested_recipient IS NULL OR requested_messages IS NULL
       OR requested_wire_proven IS NULL OR lock_projection IS NULL
       OR pg_catalog.cardinality(requested_messages) NOT BETWEEN 1 AND 256
       OR pg_catalog.cardinality(requested_wire_proven)
          <> pg_catalog.cardinality(requested_messages) THEN
        RAISE EXCEPTION 'MAM proof arguments are invalid' USING ERRCODE = '22023';
    END IF;
    IF lock_projection THEN
        RETURN QUERY
        SELECT message.id,archive.id
          FROM unnest(requested_messages,requested_wire_proven)
               AS candidate(message_id,wire_proven)
          JOIN offline_messages message ON message.id=candidate.message_id
          LEFT JOIN personal_message_admissions admission
            ON admission.offline_message_id=message.id
          JOIN message_archive archive ON archive.owner_id=message.recipient_id
           AND ((candidate.wire_proven AND archive.id=message.id)
                OR archive.id=admission.recipient_archive_id)
         WHERE message.recipient_id=requested_recipient AND message.mam_backed
           AND (requested_archive IS NULL OR archive.id=requested_archive)
           AND NOT EXISTS (SELECT 1 FROM personal_retraction_action_projections action
                            WHERE action.archive_id=archive.id)
           AND NOT EXISTS (
               SELECT 1 FROM blocked_jids block WHERE block.owner_id=archive.owner_id
                 AND block.blocked_jid IN (archive.peer_full_jid,archive.peer_jid,
                     CASE WHEN position('@' in archive.peer_jid)>0
                          THEN split_part(archive.peer_jid,'@',2) ELSE archive.peer_jid END)
           )
         ORDER BY archive.id
           FOR SHARE OF archive SKIP LOCKED;
    ELSE
        RETURN QUERY
        SELECT message.id,archive.id
          FROM unnest(requested_messages,requested_wire_proven)
               AS candidate(message_id,wire_proven)
          JOIN offline_messages message ON message.id=candidate.message_id
          LEFT JOIN personal_message_admissions admission
            ON admission.offline_message_id=message.id
          JOIN message_archive archive ON archive.owner_id=message.recipient_id
           AND ((candidate.wire_proven AND archive.id=message.id)
                OR archive.id=admission.recipient_archive_id)
         WHERE message.recipient_id=requested_recipient AND message.mam_backed
           AND (requested_archive IS NULL OR archive.id=requested_archive)
           AND NOT EXISTS (SELECT 1 FROM personal_retraction_action_projections action
                            WHERE action.archive_id=archive.id)
           AND NOT EXISTS (
               SELECT 1 FROM blocked_jids block WHERE block.owner_id=archive.owner_id
                 AND block.blocked_jid IN (archive.peer_full_jid,archive.peer_jid,
                     CASE WHEN position('@' in archive.peer_jid)>0
                          THEN split_part(archive.peer_jid,'@',2) ELSE archive.peer_jid END)
           )
         ORDER BY archive.id;
    END IF;
END;
$northstar_personal_archive_mam_proofs$;

-- Lock the archive row a recorded retraction projection names.
CREATE FUNCTION northstar_personal_archive_lock_retraction_projection(
    requested_archive UUID,
    requested_owner UUID,
    requested_peer TEXT,
    requested_stanza_id TEXT
) RETURNS TABLE(stanza TEXT, encrypted BOOLEAN)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_archive_lock_retraction_projection$
#variable_conflict use_column
BEGIN
    IF requested_archive IS NULL OR requested_owner IS NULL OR requested_peer IS NULL
       OR requested_stanza_id IS NULL THEN
        RAISE EXCEPTION 'retraction projection lock requires its exact row' USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
    SELECT archive.stanza,archive.encrypted
      FROM message_archive archive
     WHERE archive.id=requested_archive AND archive.owner_id=requested_owner
       AND archive.peer_jid=requested_peer AND archive.stanza_id=requested_stanza_id
       FOR UPDATE;
END;
$northstar_personal_archive_lock_retraction_projection$;

-- Lock, in (owner, id) order, the newest three originals of a retraction
-- target for each owner and peer.
CREATE FUNCTION northstar_personal_archive_lock_retraction_originals(
    requested_owners UUID[],
    requested_peers TEXT[],
    requested_target TEXT
) RETURNS TABLE(owner_id UUID, archive_id UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_archive_lock_retraction_originals$
#variable_conflict use_column
BEGIN
    IF requested_owners IS NULL OR requested_peers IS NULL OR requested_target IS NULL
       OR pg_catalog.cardinality(requested_owners) NOT BETWEEN 1 AND 64
       OR pg_catalog.cardinality(requested_peers)
          <> pg_catalog.cardinality(requested_owners) THEN
        RAISE EXCEPTION 'retraction original lock arguments are invalid' USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
    WITH candidates AS MATERIALIZED (
        SELECT candidate.id
          FROM unnest(requested_owners,requested_peers) AS owner(owner_id,peer)
          CROSS JOIN LATERAL (
              SELECT original.id FROM message_archive original
               WHERE original.owner_id=owner.owner_id
                 AND pg_catalog.md5(original.peer_jid)=pg_catalog.md5(owner.peer)
                 AND pg_catalog.md5(original.stanza_id)=pg_catalog.md5(requested_target)
                 AND original.peer_jid=owner.peer AND original.stanza_id=requested_target
                 AND original.source_stanza_id IS NULL
               ORDER BY original.created_at DESC,original.id DESC LIMIT 3
          ) candidate
    )
    SELECT archive.owner_id,archive.id FROM candidates
      JOIN message_archive archive ON archive.id=candidates.id
     ORDER BY archive.owner_id,archive.id
       FOR UPDATE OF archive;
END;
$northstar_personal_archive_lock_retraction_originals$;

-- Global personal MAM retention before one cutoff.
CREATE FUNCTION northstar_personal_archive_expire_before(
    cutoff TIMESTAMPTZ,
    batch_limit BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_archive_expire_before$
DECLARE
    expired_count BIGINT;
BEGIN
    IF cutoff IS NULL OR batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION 'personal archive retention arguments are invalid' USING ERRCODE = '22023';
    END IF;
    WITH expired AS MATERIALIZED (
        SELECT archive.id FROM message_archive archive
         WHERE archive.created_at < cutoff
           AND NOT EXISTS (
               SELECT 1 FROM legal_holds hold
                WHERE hold.released_at IS NULL AND (
                    EXISTS (SELECT 1 FROM legal_hold_personal_archives link
                             WHERE link.hold_id=hold.id AND link.archive_id=archive.id)
                    OR EXISTS (SELECT 1 FROM legal_hold_scopes scope_link
                               WHERE scope_link.hold_id=hold.id
                                 AND scope_link.scope_type='personal_archive_owner'
                                 AND scope_link.subject_id=archive.owner_id)
                )
           )
         ORDER BY archive.created_at, archive.id
         LIMIT batch_limit
           FOR UPDATE OF archive SKIP LOCKED
    )
    DELETE FROM message_archive AS archive
     USING expired
     WHERE archive.id = expired.id;
    GET DIAGNOSTICS expired_count = ROW_COUNT;
    RETURN expired_count;
END;
$northstar_personal_archive_expire_before$;

-- Personal MAM retention by each owner's effective policy at one snapshot.
CREATE FUNCTION northstar_personal_archive_expire_by_policy(
    policy_now TIMESTAMPTZ,
    default_days BIGINT,
    batch_limit BIGINT
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_personal_archive_expire_by_policy$
DECLARE
    expired_count BIGINT;
BEGIN
    IF policy_now IS NULL OR default_days IS NULL OR default_days NOT BETWEEN 0 AND 36500
       OR batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION 'personal archive retention arguments are invalid' USING ERRCODE = '22023';
    END IF;
    WITH expired AS MATERIALIZED (
        SELECT archive.id
          FROM message_archive archive
          LEFT JOIN user_retention_policies policy
            ON policy.user_id=archive.owner_id
         WHERE COALESCE(policy.personal_mam_days,NULLIF(default_days,0)) IS NOT NULL
           AND archive.created_at < policy_now-(
               COALESCE(policy.personal_mam_days,NULLIF(default_days,0))::BIGINT
               * INTERVAL '1 day')
           AND NOT EXISTS (
               SELECT 1 FROM legal_holds hold
                WHERE hold.released_at IS NULL AND (
                    EXISTS (SELECT 1 FROM legal_hold_personal_archives link
                             WHERE link.hold_id=hold.id AND link.archive_id=archive.id)
                    OR EXISTS (SELECT 1 FROM legal_hold_scopes scope_link
                               WHERE scope_link.hold_id=hold.id
                                 AND scope_link.scope_type='personal_archive_owner'
                                 AND scope_link.subject_id=archive.owner_id)
                )
           )
         ORDER BY archive.created_at,archive.id LIMIT batch_limit
           FOR UPDATE OF archive SKIP LOCKED
    )
    DELETE FROM message_archive archive USING expired
     WHERE archive.id=expired.id;
    GET DIAGNOSTICS expired_count = ROW_COUNT;
    RETURN expired_count;
END;
$northstar_personal_archive_expire_by_policy$;

DO $pin_personal_archive_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'personal archive capability migration requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_personal_archive_store(uuid,uuid,text,text,text,bool,text)',
        'northstar_personal_archive_store_mix_source(uuid,uuid,text,text,bool,text,uuid,bytea)',
        'northstar_personal_archive_lock_mix_source(uuid,text,uuid)',
        'northstar_personal_archive_lock_original(uuid,uuid)',
        'northstar_personal_archive_replace_display(uuid,uuid,text,text)',
        'northstar_personal_archive_lock_record(uuid)',
        'northstar_personal_archive_lock_report_evidence(uuid,uuid[])',
        'northstar_personal_archive_mam_proofs(uuid,uuid[],bool[],uuid,bool)',
        'northstar_personal_archive_lock_retraction_projection(uuid,uuid,text,text)',
        'northstar_personal_archive_lock_retraction_originals(uuid[],text[],text)',
        'northstar_personal_archive_expire_before(timestamptz,int8)',
        'northstar_personal_archive_expire_by_policy(timestamptz,int8,int8)'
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
$pin_personal_archive_capabilities$;
