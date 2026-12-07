-- An account that is disabled, including one quiesced for deletion, must not
-- gain new upload bytes. Reservation proved only that the owner row exists,
-- and the bearer-token claim never looked at the owner, so a disabled account
-- could still reserve slots during session revocation and upload into a slot
-- for its whole PUT window. Reservation now reports an inactive owner as a
-- typed error, and claim rejects new writes into such a slot; a replay of an
-- already committed upload is unchanged.
--
-- Reservation also stops folding lock contention into its quota answer: a
-- NOWAIT collision is raised again as lock_not_available (55P03) after the
-- subtransaction has released the ledger, so callers can tell a transient
-- busy database from exhausted capacity.
CREATE OR REPLACE FUNCTION northstar_upload_reserve_slot(
    requested_id pg_catalog.uuid,requested_user_id pg_catalog.uuid,
    requested_filename pg_catalog.text,requested_content_type pg_catalog.text,
    requested_size pg_catalog.int8,requested_token_hash pg_catalog.bytea,
    requested_user_file_limit pg_catalog.int8,
    requested_user_byte_limit pg_catalog.int8,
    requested_backend pg_catalog.text,
    expected_retained_file_limit pg_catalog.int8,
    expected_retained_byte_limit pg_catalog.int8,
    expected_pending_limit pg_catalog.int8
) RETURNS pg_catalog.bool
LANGUAGE plpgsql
SECURITY DEFINER
AS $northstar_upload_reserve_slot$
DECLARE ledger_row pg_catalog.record;
DECLARE current_files pg_catalog.int8;
DECLARE current_bytes pg_catalog.int8;
DECLARE admission_job_ceiling pg_catalog.int8;
DECLARE caught_message pg_catalog.text;
DECLARE owner_disabled pg_catalog.bool;
BEGIN
    IF requested_size<=0 OR requested_backend NOT IN ('local','s3')
       OR requested_user_file_limit<=0 OR requested_user_byte_limit<=0
       OR expected_retained_file_limit<=0 OR expected_retained_byte_limit<=0
       OR expected_pending_limit<=0 THEN
        RAISE EXCEPTION 'invalid upload reservation policy' USING ERRCODE='22023';
    END IF;

    -- This exception block is deliberately a single SQL subtransaction.  A
    -- successful reservation promotes the ledger lock to the caller's
    -- transaction with its INSERT.  Every typed non-admission result instead
    -- raises the private sentinel, rolls this savepoint back, and therefore
    -- cannot leave the singleton locked while an outer request transaction
    -- continues to do unrelated work.
    BEGIN
        SELECT * INTO ledger_row FROM upload_storage_capacity_ledger
         WHERE singleton FOR UPDATE NOWAIT;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'upload storage capacity authority is missing'
                USING ERRCODE='55000';
        END IF;
        IF ledger_row.configured_pending_limit IS DISTINCT FROM expected_pending_limit
           OR ledger_row.configured_retained_files_limit IS DISTINCT FROM expected_retained_file_limit
           OR ledger_row.configured_retained_bytes_limit IS DISTINCT FROM expected_retained_byte_limit THEN
            RAISE EXCEPTION 'upload admission limits differ from durable deployment authority'
                USING ERRCODE='55000';
        END IF;
        SELECT owner.is_disabled INTO owner_disabled
          FROM users owner WHERE id=requested_user_id FOR UPDATE NOWAIT;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'upload reservation owner does not exist' USING ERRCODE='23503';
        END IF;
        -- Deletion quiesce and administrative disable both update this row.
        -- FOR UPDATE NOWAIT reads the committed value or reports contention,
        -- so a reservation never outlives a disable that committed first.
        IF owner_disabled THEN
            RAISE EXCEPTION 'northstar_upload_reserve_owner_inactive'
                USING ERRCODE='P0001';
        END IF;
        SELECT pg_catalog.count(*)::pg_catalog.int8,
               COALESCE(pg_catalog.sum(size),0)::pg_catalog.int8
          INTO current_files,current_bytes
          FROM upload_slots WHERE user_id=requested_user_id;
        IF current_files>=requested_user_file_limit
           OR current_bytes::pg_catalog.numeric+requested_size::pg_catalog.numeric>
              requested_user_byte_limit::pg_catalog.numeric THEN
            RAISE EXCEPTION 'northstar_upload_reserve_slot_not_admitted'
                USING ERRCODE='P0001';
        END IF;
        admission_job_ceiling := expected_pending_limit*3/4;
        IF ledger_row.retained_files::pg_catalog.numeric
             +ledger_row.recovery_retained_files::pg_catalog.numeric+1>
             expected_retained_file_limit::pg_catalog.numeric
           OR ledger_row.retained_bytes::pg_catalog.numeric
             +ledger_row.recovery_retained_bytes::pg_catalog.numeric
             +requested_size::pg_catalog.numeric>
             expected_retained_byte_limit::pg_catalog.numeric
           OR ledger_row.pending_jobs::pg_catalog.numeric
             +ledger_row.cleanup_obligation_debt::pg_catalog.numeric>=
             admission_job_ceiling::pg_catalog.numeric THEN
            RAISE EXCEPTION 'northstar_upload_reserve_slot_not_admitted'
                USING ERRCODE='P0001';
        END IF;
        INSERT INTO upload_slots(
            id,user_id,filename,content_type,size,token_hash,expires_at,
            put_expires_at,storage_backend
        ) VALUES(
            requested_id,requested_user_id,requested_filename,requested_content_type,
            requested_size,requested_token_hash,
            pg_catalog.clock_timestamp()+INTERVAL '15 minutes',
            pg_catalog.clock_timestamp()+INTERVAL '15 minutes',requested_backend
        );
        RETURN TRUE;
    EXCEPTION
        WHEN lock_not_available THEN
            -- The savepoint is already rolled back, so no ledger or owner
            -- lock survives; report contention instead of a quota denial.
            RAISE EXCEPTION 'upload reservation is contended; retry'
                USING ERRCODE='55P03';
        WHEN SQLSTATE 'P0001' THEN
            GET STACKED DIAGNOSTICS caught_message = MESSAGE_TEXT;
            IF caught_message <> 'northstar_upload_reserve_slot_not_admitted' THEN
                RAISE;
            END IF;
            RETURN FALSE;
    END;
END;
$northstar_upload_reserve_slot$;

CREATE OR REPLACE FUNCTION northstar_upload_claim_slot(
    requested_id pg_catalog.uuid,requested_token_hash pg_catalog.bytea,
    requested_lease_seconds pg_catalog.int8,requested_max_attempts pg_catalog.int8,
    requested_max_replays pg_catalog.int8
) RETURNS TABLE(
    outcome pg_catalog.text,id pg_catalog.uuid,content_type pg_catalog.text,
    size pg_catalog.int8,object_remaining_seconds pg_catalog.int8,
    storage_backend pg_catalog.text,storage_object_key pg_catalog.text,
    storage_object_version pg_catalog.text,content_sha256 pg_catalog.bytea,
    claim_token pg_catalog.uuid,storage_fence pg_catalog.int8,
    retry_after_seconds pg_catalog.int8
)
LANGUAGE plpgsql
SECURITY DEFINER
AS $northstar_upload_claim_slot$
DECLARE slot_row pg_catalog.record;
DECLARE existing_job pg_catalog.record;
DECLARE ledger_row pg_catalog.record;
DECLARE inserted_rows pg_catalog.int8;
DECLARE new_claim pg_catalog.uuid;
DECLARE new_object_key pg_catalog.text;
DECLARE new_stage_key pg_catalog.text;
DECLARE claimed_row pg_catalog.record;
DECLARE caught_message pg_catalog.text;
BEGIN
    IF requested_lease_seconds<15 OR requested_lease_seconds>300
       OR requested_max_attempts<=0 OR requested_max_replays<=0 THEN
        RAISE EXCEPTION 'invalid upload claim policy' USING ERRCODE='22023';
    END IF;
    IF NOT EXISTS(
      SELECT 1 FROM upload_slots slot
       WHERE slot.id=requested_id AND slot.token_hash=requested_token_hash
         AND slot.put_expires_at>pg_catalog.clock_timestamp()
         AND (slot.uploaded OR slot.expires_at>pg_catalog.clock_timestamp())
    ) THEN
      RETURN QUERY SELECT 'rejected'::pg_catalog.text,NULL::pg_catalog.uuid,
        NULL::pg_catalog.text,NULL::pg_catalog.int8,NULL::pg_catalog.int8,
        NULL::pg_catalog.text,NULL::pg_catalog.text,NULL::pg_catalog.text,
        NULL::pg_catalog.bytea,NULL::pg_catalog.uuid,NULL::pg_catalog.int8,
        NULL::pg_catalog.int8;
      RETURN;
    END IF;
    -- Keep the ledger and target-slot acquisition in one exception-backed
    -- subtransaction.  A typed result below intentionally aborts that
    -- savepoint, releasing the ledger before an outer caller transaction can
    -- continue.  The sole acquired path returns normally and therefore keeps
    -- both locks with its durable state transition.
    BEGIN
      SELECT * INTO ledger_row FROM upload_storage_capacity_ledger
       WHERE singleton FOR UPDATE NOWAIT;
      IF NOT FOUND THEN
          RAISE EXCEPTION 'upload storage capacity authority is missing'
              USING ERRCODE='55000';
      END IF;
      SELECT slot.*,
             GREATEST(0,pg_catalog.ceil(EXTRACT(EPOCH FROM
               slot.expires_at-pg_catalog.clock_timestamp())))::pg_catalog.int8
               AS remaining_seconds,
             GREATEST(0,pg_catalog.ceil(EXTRACT(EPOCH FROM
               slot.claim_expires_at-pg_catalog.clock_timestamp())))::pg_catalog.int8
               AS claim_retry_seconds
        INTO slot_row FROM upload_slots slot
       WHERE slot.id=requested_id AND slot.token_hash=requested_token_hash
         AND slot.put_expires_at>pg_catalog.clock_timestamp()
         AND (slot.uploaded OR slot.expires_at>pg_catalog.clock_timestamp())
       FOR UPDATE NOWAIT;
      IF NOT FOUND THEN
        outcome:='rejected';
        id:=NULL; content_type:=NULL; size:=NULL; object_remaining_seconds:=NULL;
        storage_backend:=NULL; storage_object_key:=NULL; storage_object_version:=NULL;
        content_sha256:=NULL; claim_token:=NULL; storage_fence:=NULL;
        retry_after_seconds:=NULL;
        RAISE EXCEPTION 'northstar_upload_claim_slot_not_admitted'
          USING ERRCODE='P0001';
      END IF;
      IF slot_row.uploaded THEN
        IF slot_row.replay_count>=requested_max_replays
           OR slot_row.content_sha256 IS NULL
           OR pg_catalog.octet_length(slot_row.content_sha256)<>32 THEN
          outcome:='rejected';
          id:=NULL; content_type:=NULL; size:=NULL; object_remaining_seconds:=NULL;
          storage_backend:=NULL; storage_object_key:=NULL; storage_object_version:=NULL;
          content_sha256:=NULL; claim_token:=NULL; storage_fence:=NULL;
          retry_after_seconds:=NULL;
        ELSE
          outcome:='replay';
          id:=slot_row.id; content_type:=slot_row.content_type::pg_catalog.text;
          size:=slot_row.size; object_remaining_seconds:=slot_row.remaining_seconds;
          storage_backend:=slot_row.storage_backend;
          storage_object_key:=slot_row.storage_object_key;
          storage_object_version:=slot_row.storage_object_version;
          content_sha256:=slot_row.content_sha256; claim_token:=NULL;
          storage_fence:=slot_row.storage_fence; retry_after_seconds:=NULL;
        END IF;
        RAISE EXCEPTION 'northstar_upload_claim_slot_not_admitted'
          USING ERRCODE='P0001';
      END IF;
      -- A disabled owner, including one quiesced for deletion, gains no new
      -- bytes through a bearer token issued before the disable. Replays of
      -- a committed upload above carry no new bytes and stay unchanged.
      IF EXISTS(
        SELECT 1 FROM users owner
         WHERE owner.id=slot_row.user_id AND owner.is_disabled
      ) THEN
        outcome:='rejected';
        id:=NULL; content_type:=NULL; size:=NULL; object_remaining_seconds:=NULL;
        storage_backend:=NULL; storage_object_key:=NULL; storage_object_version:=NULL;
        content_sha256:=NULL; claim_token:=NULL; storage_fence:=NULL;
        retry_after_seconds:=NULL;
        RAISE EXCEPTION 'northstar_upload_claim_slot_not_admitted'
          USING ERRCODE='P0001';
      END IF;
      IF slot_row.upload_attempts>=requested_max_attempts THEN
        outcome:='rejected';
        id:=NULL; content_type:=NULL; size:=NULL; object_remaining_seconds:=NULL;
        storage_backend:=NULL; storage_object_key:=NULL; storage_object_version:=NULL;
        content_sha256:=NULL; claim_token:=NULL; storage_fence:=NULL;
        retry_after_seconds:=NULL;
        RAISE EXCEPTION 'northstar_upload_claim_slot_not_admitted'
          USING ERRCODE='P0001';
      END IF;
      IF slot_row.storage_state IN ('staged','promoting') THEN
        outcome:='in_progress';
        id:=NULL; content_type:=NULL; size:=NULL; object_remaining_seconds:=NULL;
        storage_backend:=NULL; storage_object_key:=NULL; storage_object_version:=NULL;
        content_sha256:=NULL; claim_token:=NULL; storage_fence:=NULL;
        retry_after_seconds:=1;
        RAISE EXCEPTION 'northstar_upload_claim_slot_not_admitted'
          USING ERRCODE='P0001';
      END IF;
      IF slot_row.uploading AND slot_row.claim_expires_at>pg_catalog.clock_timestamp() THEN
        outcome:='in_progress';
        id:=NULL; content_type:=NULL; size:=NULL; object_remaining_seconds:=NULL;
        storage_backend:=NULL; storage_object_key:=NULL; storage_object_version:=NULL;
        content_sha256:=NULL; claim_token:=NULL; storage_fence:=NULL;
        retry_after_seconds:=GREATEST(1,slot_row.claim_retry_seconds)::pg_catalog.int8;
        RAISE EXCEPTION 'northstar_upload_claim_slot_not_admitted'
          USING ERRCODE='P0001';
      END IF;
      IF slot_row.storage_attempt IS NOT NULL AND slot_row.storage_stage_key IS NOT NULL THEN
        SELECT
          EXISTS(SELECT 1 FROM upload_storage_jobs job
            WHERE job.object_id=requested_id
              AND job.storage_attempt=slot_row.storage_attempt
              AND job.action='delete_stage') AS conflict_exists,
          EXISTS(SELECT 1 FROM upload_storage_jobs job
            WHERE job.object_id=requested_id
              AND job.storage_attempt=slot_row.storage_attempt
              AND job.action='delete_stage'
              AND job.storage_backend=slot_row.storage_backend
              AND job.stage_key=slot_row.storage_stage_key
              AND job.stage_version IS NOT DISTINCT FROM slot_row.storage_stage_version
              AND job.object_key IS NULL AND job.object_version IS NULL
              AND job.storage_fence=slot_row.storage_fence
              AND job.expected_size=slot_row.size AND job.expected_sha256 IS NULL)
            AS exact_exists
          INTO existing_job;
        IF existing_job.conflict_exists AND NOT existing_job.exact_exists THEN
          RAISE EXCEPTION 'conflicting upload attempt cleanup projection has different identity'
            USING ERRCODE='55000';
        END IF;
        IF existing_job.exact_exists AND slot_row.storage_cleanup_debt_reserved THEN
          RAISE EXCEPTION 'existing upload cleanup did not convert reserved debt'
            USING ERRCODE='55000';
        END IF;
        INSERT INTO upload_storage_jobs(
          object_id,storage_attempt,action,storage_backend,stage_key,
          stage_version,storage_fence,expected_size
        ) VALUES(
          requested_id,slot_row.storage_attempt,'delete_stage',slot_row.storage_backend,
          slot_row.storage_stage_key,slot_row.storage_stage_version,
          slot_row.storage_fence,slot_row.size
        ) ON CONFLICT(object_id,storage_attempt,action) DO NOTHING;
        GET DIAGNOSTICS inserted_rows=ROW_COUNT;
        IF inserted_rows=0 AND NOT existing_job.exact_exists THEN
          RAISE EXCEPTION 'conflicting upload attempt cleanup projection has different identity'
            USING ERRCODE='55000';
        END IF;
        SELECT * INTO ledger_row FROM upload_storage_capacity_ledger
         WHERE singleton;
        IF ledger_row.configured_pending_limit IS NULL
           OR ledger_row.configured_retained_files_limit IS NULL
           OR ledger_row.configured_retained_bytes_limit IS NULL THEN
          RAISE EXCEPTION 'upload capacity policy is not bound' USING ERRCODE='55000';
        END IF;
        IF ledger_row.retained_files::pg_catalog.numeric
             +ledger_row.recovery_retained_files::pg_catalog.numeric>
             ledger_row.configured_retained_files_limit::pg_catalog.numeric
           OR ledger_row.retained_bytes::pg_catalog.numeric
             +ledger_row.recovery_retained_bytes::pg_catalog.numeric>
             ledger_row.configured_retained_bytes_limit::pg_catalog.numeric
           OR ledger_row.pending_jobs::pg_catalog.numeric
             +ledger_row.cleanup_obligation_debt::pg_catalog.numeric>=
             LEAST(ledger_row.configured_pending_limit,
                   ledger_row.absolute_disaster_limit)::pg_catalog.numeric THEN
          outcome:='in_progress';
          id:=NULL; content_type:=NULL; size:=NULL; object_remaining_seconds:=NULL;
          storage_backend:=NULL; storage_object_key:=NULL; storage_object_version:=NULL;
          content_sha256:=NULL; claim_token:=NULL; storage_fence:=NULL;
          retry_after_seconds:=5;
          RAISE EXCEPTION 'northstar_upload_claim_slot_not_admitted'
            USING ERRCODE='P0001';
        END IF;
      END IF;
      new_claim := gen_random_uuid();
      IF slot_row.storage_backend='local' THEN
        new_object_key := requested_id::pg_catalog.text;
        new_stage_key := pg_catalog.format('staging/%s/%s',requested_id,new_claim);
      ELSIF slot_row.storage_backend='s3' THEN
        new_object_key := pg_catalog.format('objects/%s/%s',requested_id,new_claim);
        new_stage_key := new_object_key;
      ELSE
        RAISE EXCEPTION 'invalid upload backend' USING ERRCODE='55000';
      END IF;
      UPDATE upload_slots slot
         SET uploading=TRUE,claim_token=new_claim,
             claim_expires_at=LEAST(slot.put_expires_at,
               pg_catalog.clock_timestamp()
               +(requested_lease_seconds*INTERVAL '1 second')),
             upload_attempts=slot.upload_attempts+1,storage_state='writing',
             storage_attempt=new_claim,storage_stage_key=new_stage_key,
             storage_stage_version=NULL,storage_object_key=new_object_key,
             storage_object_version=NULL,storage_sha256=NULL,storage_size=NULL,
             storage_fence=slot.storage_fence+1,
             storage_updated_at=pg_catalog.clock_timestamp()
       WHERE slot.id=requested_id AND NOT slot.uploaded
         AND slot.upload_attempts<requested_max_attempts
         AND slot.put_expires_at>pg_catalog.clock_timestamp()
         AND slot.expires_at>pg_catalog.clock_timestamp()
       RETURNING slot.storage_fence,
         GREATEST(0,pg_catalog.ceil(EXTRACT(EPOCH FROM
           slot.put_expires_at-pg_catalog.clock_timestamp())))::pg_catalog.int8
           AS remaining_seconds
         INTO claimed_row;
      IF NOT FOUND THEN
        outcome:='rejected';
        id:=NULL; content_type:=NULL; size:=NULL; object_remaining_seconds:=NULL;
        storage_backend:=NULL; storage_object_key:=NULL; storage_object_version:=NULL;
        content_sha256:=NULL; claim_token:=NULL; storage_fence:=NULL;
        retry_after_seconds:=NULL;
        RAISE EXCEPTION 'northstar_upload_claim_slot_not_admitted'
          USING ERRCODE='P0001';
      END IF;
      RETURN QUERY SELECT 'acquired'::pg_catalog.text,slot_row.id,
        slot_row.content_type::pg_catalog.text,slot_row.size,slot_row.remaining_seconds,
        slot_row.storage_backend,slot_row.storage_object_key,
        slot_row.storage_object_version,NULL::pg_catalog.bytea,new_claim,
        claimed_row.storage_fence,claimed_row.remaining_seconds;
    EXCEPTION
      WHEN lock_not_available THEN
        RETURN QUERY SELECT 'in_progress'::pg_catalog.text,NULL::pg_catalog.uuid,
          NULL::pg_catalog.text,NULL::pg_catalog.int8,NULL::pg_catalog.int8,
          NULL::pg_catalog.text,NULL::pg_catalog.text,NULL::pg_catalog.text,
          NULL::pg_catalog.bytea,NULL::pg_catalog.uuid,NULL::pg_catalog.int8,
          1::pg_catalog.int8;
        RETURN;
      WHEN SQLSTATE 'P0001' THEN
        GET STACKED DIAGNOSTICS caught_message = MESSAGE_TEXT;
        IF caught_message <> 'northstar_upload_claim_slot_not_admitted' THEN
          RAISE;
        END IF;
        RETURN NEXT;
        RETURN;
    END;
END;
$northstar_upload_claim_slot$;

-- Replacing a SECURITY DEFINER routine must never inherit a session search
-- path. Bind both replacements to the installation schema and attest them.
DO $northstar_upload_owner_active_path$
DECLARE
    migration_schema pg_catalog.text := pg_catalog.current_schema();
    expected_path pg_catalog.text;
    routine_signature pg_catalog.text;
BEGIN
    expected_path := pg_catalog.format(
        'search_path=pg_catalog, %I, pg_temp',migration_schema
    );
    FOREACH routine_signature IN ARRAY ARRAY[
        'northstar_upload_reserve_slot(uuid,uuid,text,text,int8,bytea,int8,int8,text,int8,int8,int8)',
        'northstar_upload_claim_slot(uuid,bytea,int8,int8,int8)'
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
        IF NOT EXISTS(
          SELECT 1
            FROM pg_catalog.pg_proc routine
           WHERE routine.oid=pg_catalog.to_regprocedure(
                   pg_catalog.format('%I.%s',migration_schema,routine_signature))
             AND routine.prosecdef
             AND routine.proconfig=ARRAY[expected_path]::pg_catalog.text[]
        ) THEN
            RAISE EXCEPTION 'upload reservation capability % was not rebound safely',
                routine_signature USING ERRCODE='55000';
        END IF;
    END LOOP;
END;
$northstar_upload_owner_active_path$;
