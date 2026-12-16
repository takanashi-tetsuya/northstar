-- Move abuse reports, report evidence and appeals behind capabilities
-- (database role split, anti-abuse and moderation slice one).
--
-- Runtime wrote abuse_reports, abuse_report_evidence and abuse_appeals with
-- arbitrary SQL, row-locked them with FOR UPDATE and FOR KEY SHARE, and took
-- a SHARE table lock on abuse_report_evidence. A caller with arbitrary
-- runtime SQL could file a report for another account, attach evidence that
-- is not the reporter's own visible archive row or whose digest, timestamp
-- or encryption flag does not match it, appeal another account's report or
-- an unresolved one, resolve a report without an enabled administrator or
-- without an audit row, skip a moderation state rule, or delete a report
-- whose appeal or legal hold committed after the purge chose it.
--
-- Every write and every row or table lock on those tables now goes through
-- one of the SECURITY DEFINER capabilities below, owned by the migration
-- role, with search_path pinned and EXECUTE granted only to runtime by the
-- capability manifest. Runtime keeps SELECT on the three tables and loses
-- INSERT, UPDATE and DELETE. The two identity-migration helpers at the end
-- are private: only the migration role, which owns them, can run them.
--
-- Conventions, as in the earlier slices: invalid input returns NULL (an
-- empty set for a table result); an authority or precondition failure
-- returns FALSE (an empty set for a table result).
--
-- Invariants the capabilities add over the statements they replace:
--   * a report is filed only by an existing, enabled reporter, with 1 to 20
--     pieces of evidence, each the reporter's own archive row that no MIX
--     source retraction or display overlay hides; the database derives the
--     stored digest, client message id, timestamp, encryption flag and
--     evidence source from that row, and writes the audit row;
--   * an appeal is filed only by the reporter of a resolved report that has
--     no appeal yet, under the report's row lock, with its audit row;
--   * a moderation decision is taken only by an enabled administrator, only
--     along the allowed state transitions, and every attempt (updated, not
--     found or refused) writes its audit row;
--   * the purge first locks its candidates and then, in a later statement
--     with a newer snapshot, deletes only those that are still eligible, so
--     an appeal or report-scope legal hold that committed in between keeps
--     its report.
--
-- Runtime still parses the archived stanza (the authoritative sender and
-- the plaintext body) and checks that each piece of evidence belongs to the
-- reported JID's conversation before it calls the report capability.

CREATE FUNCTION northstar_abuse_report_create(
    requested_reporter UUID,
    requested_report UUID,
    requested_reported_jid TEXT,
    requested_category TEXT,
    requested_description TEXT,
    requested_archives UUID[],
    requested_sender_jids TEXT[],
    requested_bodies TEXT[],
    requested_request UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_report_create$
DECLARE
    evidence_count INTEGER;
    visible_count INTEGER;
BEGIN
    evidence_count := pg_catalog.cardinality(requested_archives);
    IF requested_reporter IS NULL OR requested_report IS NULL
       OR requested_reported_jid IS NULL OR requested_reported_jid = ''
       OR pg_catalog.char_length(requested_reported_jid) > 3071
       OR requested_category IS NULL
       OR requested_category NOT IN ('spam', 'harassment', 'threat', 'impersonation', 'illegal', 'other')
       OR requested_description IS NULL
       OR pg_catalog.char_length(requested_description) > 4000
       OR pg_catalog.octet_length(requested_description) > 16000
       OR requested_archives IS NULL OR requested_sender_jids IS NULL OR requested_bodies IS NULL
       OR pg_catalog.array_ndims(requested_archives) <> 1
       OR pg_catalog.array_ndims(requested_sender_jids) <> 1
       OR pg_catalog.array_ndims(requested_bodies) <> 1
       OR evidence_count NOT BETWEEN 1 AND 20
       OR pg_catalog.cardinality(requested_sender_jids) <> evidence_count
       OR pg_catalog.cardinality(requested_bodies) <> evidence_count
       OR pg_catalog.array_position(requested_archives, NULL) IS NOT NULL
       OR pg_catalog.array_position(requested_sender_jids, NULL) IS NOT NULL
       OR pg_catalog.array_position(requested_bodies, NULL) IS NOT NULL
       OR (SELECT pg_catalog.count(DISTINCT archive) FROM pg_catalog.unnest(requested_archives) archive)
          <> evidence_count
       OR EXISTS (
           SELECT 1 FROM unnest(requested_sender_jids, requested_bodies) AS evidence(sender_jid, body)
            WHERE evidence.sender_jid = ''
               OR pg_catalog.char_length(evidence.sender_jid) > 3071
               OR pg_catalog.char_length(evidence.body) NOT BETWEEN 1 AND 8000
               OR pg_catalog.octet_length(evidence.body) > 32000) THEN
        RETURN NULL;
    END IF;
    -- A report is filed only by an existing, enabled account.
    PERFORM 1 FROM users account
      WHERE account.id = requested_reporter AND NOT account.is_disabled
      FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    -- The evidence must be the reporter's own archive rows that are still
    -- visible, share-locked as the runtime's evidence lock takes them.
    SELECT pg_catalog.count(*) INTO visible_count
      FROM (SELECT ma.id FROM message_archive ma
             WHERE ma.owner_id = requested_reporter AND ma.id = ANY(requested_archives)
               AND NOT EXISTS (SELECT 1 FROM mix_source_retractions f
                                WHERE f.source_by = ma.source_by
                                  AND f.target_stanza_id = ma.source_stanza_id
                                  AND f.first_for_target)
               AND NOT EXISTS (SELECT 1 FROM personal_archive_display_changes d
                                WHERE d.archive_id = ma.id)
             ORDER BY ma.id
               FOR SHARE OF ma) visible;
    IF visible_count <> evidence_count THEN
        RETURN FALSE;
    END IF;
    INSERT INTO abuse_reports(id, reporter_id, reported_jid, category, description)
    VALUES (requested_report, requested_reporter, requested_reported_jid,
            requested_category, requested_description)
    ON CONFLICT (id) DO NOTHING;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    INSERT INTO abuse_report_evidence(
        id, report_id, archive_id, archive_stanza_hash, evidence_source,
        client_message_id, sender_jid, sent_at, body_text, encrypted, position)
    SELECT gen_random_uuid(), requested_report, ma.id,
           pg_catalog.sha256(pg_catalog.convert_to(ma.stanza, 'UTF8')),
           CASE WHEN ma.encrypted THEN 'user_decrypted_omemo_unverified'
                ELSE 'server_verified_plaintext' END,
           ma.stanza_id, evidence.sender_jid, ma.created_at, evidence.body,
           ma.encrypted, (evidence.ordinality - 1)::INTEGER
      FROM unnest(requested_archives, requested_sender_jids, requested_bodies)
           WITH ORDINALITY AS evidence(archive_id, sender_jid, body, ordinality)
      JOIN message_archive ma ON ma.id = evidence.archive_id;
    INSERT INTO audit_log(actor_id, action, target, details, request_id)
    VALUES (requested_reporter, 'abuse.report.create', requested_report::TEXT,
            pg_catalog.jsonb_build_object('reported_jid', requested_reported_jid,
                                          'evidence_count', evidence_count),
            requested_request);
    RETURN TRUE;
END;
$northstar_abuse_report_create$;

-- File the one appeal of a resolved report, by its reporter, under the
-- report's row lock.
CREATE FUNCTION northstar_abuse_appeal_create(
    requested_report UUID,
    requested_appellant UUID,
    requested_appeal UUID,
    requested_reason TEXT,
    requested_request UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_appeal_create$
BEGIN
    IF requested_report IS NULL OR requested_appellant IS NULL OR requested_appeal IS NULL
       OR requested_reason IS NULL
       OR pg_catalog.char_length(requested_reason) NOT BETWEEN 20 AND 4000
       OR pg_catalog.octet_length(requested_reason) > 16000 THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM users account
      WHERE account.id = requested_appellant AND NOT account.is_disabled
      FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    PERFORM 1 FROM abuse_reports report
      WHERE report.id = requested_report
        AND report.reporter_id = requested_appellant
        AND report.status IN ('actioned', 'rejected', 'closed')
      FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    IF EXISTS (SELECT 1 FROM abuse_appeals appeal WHERE appeal.report_id = requested_report) THEN
        RETURN FALSE;
    END IF;
    INSERT INTO abuse_appeals(id, report_id, appellant_id, reason)
    VALUES (requested_appeal, requested_report, requested_appellant, requested_reason)
    ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    INSERT INTO audit_log(actor_id, action, target, details, request_id)
    VALUES (requested_appellant, 'abuse.appeal.create', requested_appeal::TEXT,
            pg_catalog.jsonb_build_object('report_id', requested_report),
            requested_request);
    RETURN TRUE;
END;
$northstar_abuse_appeal_create$;

-- One administrator decision on a report or an appeal. The outcome is
-- 'updated', 'not_found' or 'invalid_transition', each with its audit row;
-- previous_status is the locked row's status. An empty set means invalid
-- input or an actor that is not an enabled administrator.
CREATE FUNCTION northstar_abuse_moderation_update(
    requested_kind TEXT,
    requested_record UUID,
    requested_actor UUID,
    requested_status TEXT,
    requested_resolution TEXT,
    requested_request UUID
) RETURNS TABLE(outcome TEXT, previous_status TEXT)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_moderation_update$
DECLARE
    audit_action TEXT;
    current_status TEXT;
    allowed BOOLEAN;
BEGIN
    IF requested_kind IS NULL OR requested_kind NOT IN ('report', 'appeal')
       OR requested_record IS NULL OR requested_actor IS NULL
       OR requested_status IS NULL OR pg_catalog.char_length(requested_status) > 64
       OR requested_resolution IS NULL
       OR pg_catalog.char_length(requested_resolution) > 8000
       OR pg_catalog.octet_length(requested_resolution) > 32000
       -- A terminal decision carries a resolution.
       OR (requested_resolution = ''
           AND requested_status IN ('actioned', 'rejected', 'closed', 'upheld', 'denied')) THEN
        RETURN;
    END IF;
    PERFORM 1 FROM users actor
      WHERE actor.id = requested_actor AND actor.is_admin AND NOT actor.is_disabled
      FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF requested_kind = 'report' THEN
        audit_action := 'admin.report.update';
        SELECT report.status INTO current_status
          FROM abuse_reports report WHERE report.id = requested_record FOR UPDATE;
    ELSE
        audit_action := 'admin.appeal.update';
        SELECT appeal.status INTO current_status
          FROM abuse_appeals appeal WHERE appeal.id = requested_record FOR UPDATE;
    END IF;
    IF NOT FOUND THEN
        INSERT INTO audit_log(actor_id, action, target, details, request_id)
        VALUES (requested_actor, audit_action, requested_record::TEXT,
                pg_catalog.jsonb_build_object('status', requested_status,
                                              'outcome', 'not_found'),
                requested_request);
        RETURN QUERY SELECT 'not_found'::TEXT, NULL::TEXT;
        RETURN;
    END IF;
    IF current_status = requested_status THEN
        allowed := current_status IN ('submitted', 'reviewing');
    ELSIF requested_kind = 'report' THEN
        allowed := current_status IN ('submitted', 'reviewing')
                   AND requested_status IN ('reviewing', 'actioned', 'rejected', 'closed');
    ELSE
        allowed := current_status IN ('submitted', 'reviewing')
                   AND requested_status IN ('reviewing', 'upheld', 'denied');
    END IF;
    IF NOT allowed THEN
        INSERT INTO audit_log(actor_id, action, target, details, request_id)
        VALUES (requested_actor, audit_action, requested_record::TEXT,
                pg_catalog.jsonb_build_object('status', requested_status,
                                              'previous_status', current_status,
                                              'outcome', 'invalid_transition'),
                requested_request);
        RETURN QUERY SELECT 'invalid_transition'::TEXT, current_status;
        RETURN;
    END IF;
    IF requested_kind = 'report' THEN
        UPDATE abuse_reports report
           SET status = requested_status,
               resolution = requested_resolution,
               assigned_admin_id = requested_actor,
               resolved_at = CASE WHEN requested_status IN ('actioned', 'rejected', 'closed')
                                  THEN COALESCE(report.resolved_at, pg_catalog.clock_timestamp())
                                  ELSE NULL END,
               updated_at = pg_catalog.clock_timestamp()
         WHERE report.id = requested_record;
    ELSE
        UPDATE abuse_appeals appeal
           SET status = requested_status,
               resolution = requested_resolution,
               assigned_admin_id = requested_actor,
               resolved_at = CASE WHEN requested_status IN ('upheld', 'denied')
                                  THEN COALESCE(appeal.resolved_at, pg_catalog.clock_timestamp())
                                  ELSE NULL END,
               updated_at = pg_catalog.clock_timestamp()
         WHERE appeal.id = requested_record;
    END IF;
    INSERT INTO audit_log(actor_id, action, target, details, request_id)
    VALUES (requested_actor, audit_action, requested_record::TEXT,
            pg_catalog.jsonb_build_object('status', requested_status, 'outcome', 'updated'),
            requested_request);
    RETURN QUERY SELECT 'updated'::TEXT, current_status;
END;
$northstar_abuse_moderation_update$;

-- Private: whether a locked report is eligible for the moderation purge,
-- with retention_days the deployment ceiling (0 means no ceiling). Pending
-- reports, reports with a pending or recently resolved appeal and reports
-- under an active legal hold are never eligible.
CREATE FUNCTION northstar_abuse_moderation_purge_eligible(
    requested_report UUID,
    retention_days BIGINT
) RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY DEFINER
AS $northstar_abuse_moderation_purge_eligible$
    SELECT EXISTS (
        SELECT 1
          FROM abuse_reports report
          LEFT JOIN user_retention_policies policy ON policy.user_id = report.reporter_id
         WHERE report.id = requested_report
           AND report.status IN ('actioned', 'rejected', 'closed')
           AND report.resolved_at IS NOT NULL
           AND COALESCE(policy.moderation_evidence_days, NULLIF(retention_days, 0)) IS NOT NULL
           AND report.resolved_at < pg_catalog.clock_timestamp() - (
                 COALESCE(policy.moderation_evidence_days, NULLIF(retention_days, 0))::BIGINT
                 * INTERVAL '1 day')
           AND NOT EXISTS (
               SELECT 1 FROM abuse_appeals appeal
                WHERE appeal.report_id = report.id
                  AND (appeal.status IN ('submitted', 'reviewing')
                       OR appeal.resolved_at IS NULL
                       OR appeal.resolved_at >= pg_catalog.clock_timestamp() - (
                            COALESCE(policy.moderation_evidence_days, NULLIF(retention_days, 0))::BIGINT
                            * INTERVAL '1 day')))
           AND NOT EXISTS (
               SELECT 1 FROM legal_holds hold
                WHERE hold.released_at IS NULL
                  AND (EXISTS (SELECT 1 FROM legal_hold_scopes scope_link
                                WHERE scope_link.hold_id = hold.id
                                  AND scope_link.scope_type = 'report_evidence_report'
                                  AND scope_link.subject_id = report.id)
                       OR EXISTS (SELECT 1 FROM abuse_report_evidence evidence
                                    JOIN legal_hold_report_evidence exact_link
                                      ON exact_link.evidence_id = evidence.id
                                     AND exact_link.hold_id = hold.id
                                   WHERE evidence.report_id = report.id))))
$northstar_abuse_moderation_purge_eligible$;

-- First purge statement: lock a bounded batch of eligible completed cases,
-- skipping rows another transaction holds.
CREATE FUNCTION northstar_abuse_moderation_purge_candidates(
    retention_days BIGINT,
    batch_size BIGINT
) RETURNS TABLE(id UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_moderation_purge_candidates$
BEGIN
    IF retention_days IS NULL OR retention_days NOT BETWEEN 0 AND 36500
       OR batch_size IS NULL OR batch_size NOT BETWEEN 1 AND 10000 THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT report.id
      FROM abuse_reports report
     WHERE northstar_abuse_moderation_purge_eligible(report.id, retention_days)
     ORDER BY report.resolved_at, report.id
     LIMIT batch_size
       FOR UPDATE OF report SKIP LOCKED;
END;
$northstar_abuse_moderation_purge_candidates$;

-- Second purge statement: lock the given candidates (waiting for holders),
-- then delete, in a later statement with a newer snapshot, only those still
-- eligible. Evidence and appeals cascade; audit rows remain.
CREATE FUNCTION northstar_abuse_moderation_purge_delete(
    retention_days BIGINT,
    requested_reports UUID[]
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_moderation_purge_delete$
DECLARE
    removed BIGINT;
BEGIN
    IF retention_days IS NULL OR retention_days NOT BETWEEN 0 AND 36500
       OR requested_reports IS NULL OR pg_catalog.array_ndims(requested_reports) > 1
       OR pg_catalog.cardinality(requested_reports) > 10000
       OR pg_catalog.array_position(requested_reports, NULL) IS NOT NULL THEN
        RETURN NULL;
    END IF;
    PERFORM 1 FROM abuse_reports report
      WHERE report.id = ANY(requested_reports)
      ORDER BY report.id
      FOR UPDATE;
    WITH deleted AS (
        DELETE FROM abuse_reports report
         WHERE report.id = ANY(requested_reports)
           AND northstar_abuse_moderation_purge_eligible(report.id, retention_days)
        RETURNING report.id
    ) SELECT pg_catalog.count(*) INTO removed FROM deleted;
    RETURN removed;
END;
$northstar_abuse_moderation_purge_delete$;

-- The SHARE barrier on report evidence that legal-hold creation and the
-- first held-record export page take, for an enabled administrator only.
CREATE FUNCTION northstar_abuse_report_evidence_lock_table_share(
    requested_actor UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_report_evidence_lock_table_share$
BEGIN
    IF requested_actor IS NULL THEN
        RETURN NULL;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM users actor
         WHERE actor.id = requested_actor AND actor.is_admin AND NOT actor.is_disabled
    ) THEN
        RETURN FALSE;
    END IF;
    LOCK TABLE abuse_report_evidence IN SHARE MODE;
    RETURN TRUE;
END;
$northstar_abuse_report_evidence_lock_table_share$;

-- Lock one piece of evidence for an exact legal hold.
CREATE FUNCTION northstar_abuse_report_evidence_lock_record(
    requested_evidence UUID
) RETURNS TABLE(id UUID, report_id UUID, encrypted BOOLEAN, created_at TIMESTAMPTZ)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_report_evidence_lock_record$
#variable_conflict use_column
BEGIN
    IF requested_evidence IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT evidence.id, evidence.report_id, evidence.encrypted, evidence.created_at
      FROM abuse_report_evidence evidence
     WHERE evidence.id = requested_evidence
       FOR UPDATE OF evidence;
END;
$northstar_abuse_report_evidence_lock_record$;

-- Key-share one report for a report-scope legal hold, so the report cannot
-- be deleted before the hold commits.
CREATE FUNCTION northstar_abuse_report_key_share(
    requested_report UUID
) RETURNS TABLE(id UUID)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_report_key_share$
#variable_conflict use_column
BEGIN
    IF requested_report IS NULL THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT report.id FROM abuse_reports report WHERE report.id = requested_report FOR KEY SHARE;
END;
$northstar_abuse_report_key_share$;

-- Private: the RFC 7622 identity migration (migration role only) takes its
-- exclusive lock on the report tables ...
CREATE FUNCTION northstar_abuse_report_identity_lock() RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_report_identity_lock$
BEGIN
    LOCK TABLE abuse_reports, abuse_report_evidence IN ACCESS EXCLUSIVE MODE;
    RETURN TRUE;
END;
$northstar_abuse_report_identity_lock$;

-- ... and rewrites the reported and sender JIDs it canonicalized. Returns
-- the number of changed rows.
CREATE FUNCTION northstar_abuse_report_identity_rewrite(
    requested_reports UUID[],
    requested_reported_jids TEXT[],
    requested_evidence UUID[],
    requested_sender_jids TEXT[]
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
AS $northstar_abuse_report_identity_rewrite$
DECLARE
    reports_changed BIGINT;
    evidence_changed BIGINT;
BEGIN
    IF requested_reports IS NULL OR requested_reported_jids IS NULL
       OR requested_evidence IS NULL OR requested_sender_jids IS NULL
       OR pg_catalog.cardinality(requested_reports) <> pg_catalog.cardinality(requested_reported_jids)
       OR pg_catalog.cardinality(requested_evidence) <> pg_catalog.cardinality(requested_sender_jids)
       OR pg_catalog.array_position(requested_reports, NULL) IS NOT NULL
       OR pg_catalog.array_position(requested_reported_jids, NULL) IS NOT NULL
       OR pg_catalog.array_position(requested_evidence, NULL) IS NOT NULL
       OR pg_catalog.array_position(requested_sender_jids, NULL) IS NOT NULL THEN
        RETURN NULL;
    END IF;
    UPDATE abuse_reports report
       SET reported_jid = rewrite.jid
      FROM unnest(requested_reports, requested_reported_jids) AS rewrite(id, jid)
     WHERE report.id = rewrite.id AND report.reported_jid <> rewrite.jid;
    GET DIAGNOSTICS reports_changed = ROW_COUNT;
    UPDATE abuse_report_evidence evidence
       SET sender_jid = rewrite.jid
      FROM unnest(requested_evidence, requested_sender_jids) AS rewrite(id, jid)
     WHERE evidence.id = rewrite.id AND evidence.sender_jid <> rewrite.jid;
    GET DIAGNOSTICS evidence_changed = ROW_COUNT;
    RETURN reports_changed + evidence_changed;
END;
$northstar_abuse_report_identity_rewrite$;

DO $pin_abuse_report_capabilities$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'abuse report capabilities require a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_abuse_report_create(uuid,uuid,text,text,text,uuid[],text[],text[],uuid)',
        'northstar_abuse_appeal_create(uuid,uuid,uuid,text,uuid)',
        'northstar_abuse_moderation_update(text,uuid,uuid,text,text,uuid)',
        'northstar_abuse_moderation_purge_eligible(uuid,int8)',
        'northstar_abuse_moderation_purge_candidates(int8,int8)',
        'northstar_abuse_moderation_purge_delete(int8,uuid[])',
        'northstar_abuse_report_evidence_lock_table_share(uuid)',
        'northstar_abuse_report_evidence_lock_record(uuid)',
        'northstar_abuse_report_key_share(uuid)',
        'northstar_abuse_report_identity_lock()',
        'northstar_abuse_report_identity_rewrite(uuid[],text[],uuid[],text[])'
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
$pin_abuse_report_capabilities$;
