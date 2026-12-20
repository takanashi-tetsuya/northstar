-- Bind the abuse report and appeal actors to the caller's API session bearer
-- (ARCH-DB-ROLE, report slice).
--
-- northstar_abuse_report_create and northstar_abuse_appeal_create (0208) are
-- reached only from REST (POST /api/v1/reports and its appeals route); there
-- is no C2S entry, since Northstar implements no XEP-0377. Migrations
-- 0236-0238 bound the REST administrator and owner capabilities to the
-- caller's bearer but left these two out, so arbitrary runtime SQL could file
-- a report, or appeal a resolved one, in the name of any enabled account.
--
-- Both are dropped and recreated with a trailing bearer argument. The
-- enabled-account check becomes a call to the private 0236 helper
-- northstar_api_session_bind_actor(actor, bearer, FALSE), which locks the
-- account FOR KEY SHARE and the live session matching the bearer's SHA-256
-- FOR SHARE until commit. The REST transaction already holds those locks from
-- admitting the request, so the order is unchanged. An unproven actor returns
-- FALSE, as an absent or disabled one did. Apart from that the bodies are the
-- 0208 ones.
--
-- northstar_abuse_report_evidence_lock_record and
-- northstar_abuse_report_key_share have no runtime caller: only the legal
-- hold capabilities (0209, re-created in 0236) call them inside SQL. The
-- capability manifest now lists them as private, so grant reconciliation
-- withholds runtime EXECUTE; their bodies do not change.

DROP FUNCTION northstar_abuse_report_create(UUID, UUID, TEXT, TEXT, TEXT, UUID[], TEXT[], TEXT[], UUID);
DROP FUNCTION northstar_abuse_appeal_create(UUID, UUID, UUID, TEXT, UUID);

CREATE FUNCTION northstar_abuse_report_create(
    requested_reporter UUID,
    requested_report UUID,
    requested_reported_jid TEXT,
    requested_category TEXT,
    requested_description TEXT,
    requested_archives UUID[],
    requested_sender_jids TEXT[],
    requested_bodies TEXT[],
    requested_request UUID,
    presented_bearer TEXT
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
    -- A report is filed only by an enabled account presenting its own live
    -- API session bearer; the helper locks the account FOR KEY SHARE and the
    -- session FOR SHARE until commit, the locks the REST admission already
    -- holds.
    IF NOT northstar_api_session_bind_actor(requested_reporter, presented_bearer, FALSE) THEN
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
    requested_request UUID,
    presented_bearer TEXT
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
    -- The appellant presents its own live API session bearer, as for a
    -- report.
    IF NOT northstar_api_session_bind_actor(requested_appellant, presented_bearer, FALSE) THEN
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

DO $pin_abuse_report_binding$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    routine_signature pg_catalog.text;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'abuse report bearer binding requires a current schema'
            USING ERRCODE = '3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_abuse_report_create(uuid,uuid,text,text,text,uuid[],text[],text[],uuid,text)',
        'northstar_abuse_appeal_create(uuid,uuid,uuid,text,uuid,text)'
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
$pin_abuse_report_binding$;
