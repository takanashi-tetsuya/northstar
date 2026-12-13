-- The suspended-session helpers from migration 0114 are only called from
-- other migrator-owned definers now: migration 0182's resumption queue
-- capabilities lock and advance suspended sessions, and migration 0178's
-- OMEMO recovery expires older stream-management generations.  The runtime
-- role has no direct caller left, so its EXECUTE grant only widened what a
-- compromised runtime connection could do (advance a suspended session's
-- outbound counter or expire its resumption state without the queue checks).
--
-- This migration republishes the session capability catalog with those three
-- helpers as private definers.  Grant reconciliation then withholds runtime
-- EXECUTE on them; the catalog rejects any non-owner grant on a private
-- helper, so a stale grant is reported as drift instead of passing silently.
-- No function body, table or row changes.

CREATE OR REPLACE FUNCTION northstar_session_capability_catalog_healthy(
    requested_schema TEXT
) RETURNS BOOLEAN
LANGUAGE sql
SECURITY DEFINER
SET search_path FROM CURRENT
AS $$
WITH namespace AS (
  SELECT oid,nspowner FROM pg_catalog.pg_namespace WHERE nspname=requested_schema
), retention_relation AS (
  SELECT relation.oid,namespace.nspowner FROM namespace
    JOIN pg_catalog.pg_class relation ON relation.relnamespace=namespace.oid
   WHERE relation.relname='sm_resume_sessions' AND relation.relkind='r'
), expected_purpose_constraint(name,expression) AS (
  VALUES
    ('sm_resume_sessions_claim_purpose_pair',
     '((claim_purpose IS NULL) = (claim_token IS NULL))'),
    ('sm_resume_sessions_claim_purpose_value',
     '((claim_purpose IS NULL) OR (claim_purpose = ANY (ARRAY[''resume''::text, ''teardown''::text])))')
), retention_shape AS (
  SELECT EXISTS(
    SELECT 1 FROM retention_relation relation
      JOIN pg_catalog.pg_attribute attribute ON attribute.attrelid=relation.oid
     WHERE attribute.attname='claim_purpose' AND attribute.attnum>0
       AND NOT attribute.attisdropped AND NOT attribute.attnotnull
       AND attribute.atttypid='pg_catalog.text'::pg_catalog.regtype
       AND attribute.atttypmod=-1 AND NOT attribute.atthasdef
       AND attribute.attgenerated='' AND attribute.attidentity=''
  ) AND NOT EXISTS(
    SELECT 1 FROM expected_purpose_constraint expected
     WHERE NOT EXISTS(
       SELECT 1 FROM retention_relation relation
         JOIN pg_catalog.pg_constraint constraint_row ON constraint_row.conrelid=relation.oid
        WHERE constraint_row.conname=expected.name AND constraint_row.contype='c'
          AND constraint_row.convalidated AND NOT constraint_row.connoinherit
          AND NOT constraint_row.condeferrable AND NOT constraint_row.condeferred
          AND constraint_row.conislocal AND constraint_row.coninhcount=0
          AND pg_catalog.pg_get_expr(constraint_row.conbin,constraint_row.conrelid)=expected.expression
     )
  ) AND EXISTS(
    SELECT 1 FROM retention_relation relation
      JOIN pg_catalog.pg_index index_row ON index_row.indrelid=relation.oid
      JOIN pg_catalog.pg_class index_relation ON index_relation.oid=index_row.indexrelid
      JOIN pg_catalog.pg_am method ON method.oid=index_relation.relam
      JOIN namespace ON index_relation.relnamespace=namespace.oid
     WHERE index_relation.relname='sm_resume_sessions_connection_id_idx'
       AND index_relation.relowner=namespace.nspowner AND index_relation.relkind='i'
       AND method.amname='btree' AND index_row.indisvalid AND index_row.indisready
       AND index_row.indislive AND NOT index_row.indisunique
       AND NOT index_row.indisprimary AND NOT index_row.indisexclusion
       AND index_row.indnkeyatts=2 AND index_row.indnatts=2
       AND index_row.indpred IS NULL AND index_row.indexprs IS NULL
       AND ARRAY(
         SELECT attribute.attname::pg_catalog.text
           FROM pg_catalog.unnest(index_row.indkey::pg_catalog.int2[])
                WITH ORDINALITY key(attnum,position)
           JOIN pg_catalog.pg_attribute attribute
             ON attribute.attrelid=relation.oid AND attribute.attnum=key.attnum
          ORDER BY key.position
       )=ARRAY['connection_id','id']::pg_catalog.text[]
       AND NOT EXISTS(
         SELECT 1 FROM pg_catalog.unnest(index_row.indoption::pg_catalog.int2[]) option_value
          WHERE option_value<>0
       )
       AND NOT EXISTS(
         SELECT 1 FROM pg_catalog.unnest(index_row.indcollation::pg_catalog.oid[]) collation_oid
          WHERE collation_oid<>0
       )
       AND NOT EXISTS(
         SELECT 1 FROM pg_catalog.unnest(index_row.indclass::pg_catalog.oid[]) opclass_oid
           LEFT JOIN pg_catalog.pg_opclass opclass ON opclass.oid=opclass_oid
          WHERE opclass.oid IS NULL OR opclass.opcmethod<>method.oid
             OR opclass.opcnamespace<>'pg_catalog'::pg_catalog.regnamespace
             OR opclass.opcname<>'uuid_ops'
       )
  ) AND EXISTS(
    SELECT 1 FROM namespace JOIN pg_catalog.pg_proc routine ON routine.pronamespace=namespace.oid
     WHERE routine.oid=pg_catalog.to_regprocedure(
       pg_catalog.format('%I.northstar_session_recovery_retention(uuid,timestamptz)',requested_schema))
       AND routine.prorettype='pg_catalog.text'::pg_catalog.regtype
       AND NOT routine.proretset AND routine.provolatile='v'
  ) AS healthy
), protected_relations AS (
  SELECT relation.oid,relation.relname,relation.relowner,relation.relacl,
         namespace.nspowner
    FROM namespace JOIN pg_catalog.pg_class relation
      ON relation.relnamespace=namespace.oid
   WHERE relation.relname IN (
     'deployment_session_leases','deployment_session_binding_claims','sm_resume_sessions'
   ) AND relation.relkind IN ('r','p')
), expected_routine(signature,workload) AS (
  VALUES
    ('northstar_session_delete_expired_live_leases()','runtime'),
    ('northstar_session_capacity_reconcile_lock()','runtime'),
    ('northstar_session_reserve_live(uuid,uuid,text,int8,bool)','runtime'),
    ('northstar_session_finalize_binding(uuid,uuid,text)','runtime'),
    ('northstar_session_publish_binding(uuid,uuid,text,int8)','runtime'),
    ('northstar_session_transfer_sm(uuid,uuid,uuid,uuid,uuid,text,int8)','runtime'),
    ('northstar_session_release_live(uuid)','runtime'),
    ('northstar_session_refresh_live(uuid[],int8)','runtime'),
    ('northstar_session_cleanup_live(int8)','runtime'),
    ('northstar_session_recovery_retention(uuid,timestamptz)','runtime'),
    ('northstar_session_extend_live(uuid,int8)','runtime'),
    ('northstar_sm_create(uuid,bytea,uuid,int8,text,text,text,uuid,int8,int8,int8,int8,bool,bool,int2,bool,bool,text,bool,inet,uuid,jsonb,jsonb,text,int8,int8)','runtime'),
    ('northstar_sm_update_snapshot(uuid,uuid,int8,int8,int8,bool,bool,int2,bool,bool,text,bool,inet,uuid,jsonb,jsonb,text,bool,int8,int8)','runtime'),
    ('northstar_sm_remove_memberships(uuid,uuid,jsonb)','runtime'),
    ('northstar_sm_exact_owner_state(uuid,uuid,uuid,int8)','runtime'),
    ('northstar_sm_claim(bytea,uuid,inet,uuid,text,bool,uuid,int8)','runtime'),
    ('northstar_sm_claim_authority(uuid,uuid)','runtime'),
    ('northstar_sm_activate(uuid,uuid,uuid,int8,inet,uuid,int8,int8)','runtime'),
    ('northstar_sm_release_claim(uuid,uuid)','runtime'),
    ('northstar_sm_revoke(uuid)','runtime'),
    ('northstar_sm_take_teardown(text,uuid,uuid,int8,text,uuid,int8)','runtime'),
    ('northstar_sm_teardown_pending(text,uuid,uuid,int8,text,uuid)','runtime'),
    ('northstar_sm_count(text,uuid,int8,text)','runtime'),
    ('northstar_sm_finalize_teardown(uuid,uuid)','runtime'),
    ('northstar_sm_lock_suspended(uuid)','private'),
    ('northstar_sm_advance_suspended(uuid,int8,int8)','private'),
    ('northstar_sm_expire_before_generation(uuid,int8)','private'),
    ('northstar_sm_privacy_list_in_use(uuid,text)','runtime'),
    ('northstar_sm_privacy_state(uuid)','runtime'),
    ('northstar_session_capability_catalog_healthy(text)','runtime'),
    ('northstar_sm_state_version()','private'),
    ('northstar_sm_state_notify()','private')
), resolved_routine AS (
  SELECT expected.*,
         pg_catalog.to_regprocedure(
           pg_catalog.format('%I.',requested_schema)||expected.signature
         ) AS oid
    FROM expected_routine expected
), protected_routines AS (
  SELECT expected.signature,expected.workload,expected.oid AS expected_oid,
         routine.oid,routine.proowner,routine.prosecdef,routine.prokind,
         routine.proconfig,routine.proacl,namespace.nspowner
    FROM namespace CROSS JOIN resolved_routine expected
    LEFT JOIN pg_catalog.pg_proc routine
      ON routine.oid=expected.oid AND routine.pronamespace=namespace.oid
), unexpected_session_routine AS (
  SELECT 1 FROM namespace
    JOIN pg_catalog.pg_proc routine ON routine.pronamespace=namespace.oid
   WHERE routine.prosecdef
     AND routine.proname IN (
       SELECT pg_catalog.split_part(expected.signature,'(',1)
         FROM expected_routine expected
     )
     AND routine.oid NOT IN (
       SELECT resolved.oid FROM resolved_routine resolved
        WHERE resolved.oid IS NOT NULL
     )
), expected_trigger(
  table_name,trigger_name,function_signature,expected_tgtype,
  expected_update_columns,security_definer
) AS (
  VALUES
    ('deployment_session_leases','deployment_session_leases_capacity_insert',
     'northstar_session_capacity_insert()',5::pg_catalog.int2,
     ARRAY[]::pg_catalog.text[],FALSE),
    ('deployment_session_leases','deployment_session_leases_capacity_delete',
     'northstar_session_capacity_delete()',9::pg_catalog.int2,
     ARRAY[]::pg_catalog.text[],FALSE),
    ('deployment_session_leases','deployment_session_leases_capacity_update',
     'northstar_session_capacity_update()',17::pg_catalog.int2,
     ARRAY['lease_id','connection_id','user_id','full_jid']::pg_catalog.text[],FALSE),
    ('sm_resume_sessions','sm_resume_sessions_deployment_capacity_insert',
     'northstar_sm_capacity_insert()',5::pg_catalog.int2,
     ARRAY[]::pg_catalog.text[],FALSE),
    ('sm_resume_sessions','sm_resume_sessions_deployment_capacity_delete',
     'northstar_sm_capacity_delete()',9::pg_catalog.int2,
     ARRAY[]::pg_catalog.text[],FALSE),
    -- This must stay BEFORE DELETE (tgtype 11) so the source queue's exact
    -- rotated lease is released before PostgreSQL cascades it away.
    ('sm_resume_sessions','sm_resume_sessions_release_mix_delivery_owners',
     'northstar_release_sm_session_mix_delivery_owners()',11::pg_catalog.int2,
     ARRAY[]::pg_catalog.text[],FALSE),
    ('sm_resume_sessions','sm_resume_sessions_authority_version',
     'northstar_sm_state_version()',19::pg_catalog.int2,
     ARRAY[]::pg_catalog.text[],TRUE),
    ('sm_resume_sessions','sm_resume_sessions_authority_notify',
     'northstar_sm_state_notify()',29::pg_catalog.int2,
     ARRAY[]::pg_catalog.text[],TRUE)
), protected_triggers AS (
  SELECT expected.*,trigger.oid,trigger.tgfoid,trigger.tgtype,
         trigger.tgenabled,trigger.tgqual,trigger.tgnargs,trigger.tgargs,
         trigger.tgconstraint,trigger.tgdeferrable,trigger.tginitdeferred,
         trigger.tgparentid,routine.proowner,routine.prokind,
         routine.prosecdef,routine.proconfig,routine.prorettype,
         routine.pronargs,routine.provariadic,
         ARRAY(
           SELECT attribute.attname::pg_catalog.text
             FROM pg_catalog.unnest(trigger.tgattr::pg_catalog.int2[])
                  WITH ORDINALITY selected(attnum,position)
             JOIN pg_catalog.pg_attribute attribute
               ON attribute.attrelid=relation.oid
              AND attribute.attnum=selected.attnum
            ORDER BY selected.position
         ) AS update_columns,
         pg_catalog.to_regprocedure(
           pg_catalog.format('%I.',requested_schema)||expected.function_signature
         ) AS expected_function_oid,namespace.nspowner
    FROM namespace CROSS JOIN expected_trigger expected
    LEFT JOIN pg_catalog.pg_class relation
      ON relation.relnamespace=namespace.oid
     AND relation.relname=expected.table_name AND relation.relkind IN ('r','p')
    LEFT JOIN pg_catalog.pg_trigger trigger
      ON trigger.tgrelid=relation.oid AND trigger.tgname=expected.trigger_name
     AND NOT trigger.tgisinternal
    LEFT JOIN pg_catalog.pg_proc routine ON routine.oid=trigger.tgfoid
), unexpected_trigger AS (
  SELECT 1 FROM namespace
    JOIN pg_catalog.pg_class relation ON relation.relnamespace=namespace.oid
    JOIN pg_catalog.pg_trigger trigger ON trigger.tgrelid=relation.oid
    LEFT JOIN expected_trigger expected
      ON expected.table_name=relation.relname
     AND expected.trigger_name=trigger.tgname
   WHERE relation.relname IN ('deployment_session_leases','sm_resume_sessions')
     AND NOT trigger.tgisinternal AND expected.trigger_name IS NULL
), unexpected_relation_acl AS (
  SELECT 1 FROM protected_relations relation
  CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(
    relation.relacl,pg_catalog.acldefault('r',relation.relowner)
  )) privilege
  WHERE privilege.grantee<>relation.relowner
    AND NOT COALESCE(
      SESSION_USER<>pg_catalog.pg_get_userbyid(relation.nspowner)
      AND privilege.grantor=relation.relowner
      AND privilege.privilege_type='SELECT' AND NOT privilege.is_grantable AND (
        (relation.relname IN (
           'deployment_session_leases','deployment_session_binding_claims'
         ) AND privilege.grantee=(
           SELECT oid FROM pg_catalog.pg_roles WHERE rolname='northstar_runtime'
         ))
        OR (relation.relname IN (
           'deployment_session_leases','deployment_session_binding_claims',
           'sm_resume_sessions'
         ) AND privilege.grantee=(
           SELECT oid FROM pg_catalog.pg_roles WHERE rolname='northstar_backup'
         ))
      ),FALSE
    )
), unexpected_column_acl AS (
  SELECT 1 FROM protected_relations relation
  JOIN pg_catalog.pg_attribute attribute ON attribute.attrelid=relation.oid
    AND attribute.attnum>0 AND NOT attribute.attisdropped
  CROSS JOIN LATERAL pg_catalog.aclexplode(attribute.attacl) privilege
  WHERE privilege.grantee<>relation.relowner
    AND NOT COALESCE(
      SESSION_USER<>pg_catalog.pg_get_userbyid(relation.nspowner)
      AND relation.relname='sm_resume_sessions'
      AND privilege.grantor=relation.relowner
      AND privilege.grantee=(
        SELECT oid FROM pg_catalog.pg_roles WHERE rolname='northstar_runtime'
      ) AND privilege.privilege_type='SELECT' AND NOT privilege.is_grantable
      AND attribute.attname IN (
        'id','user_id','auth_generation','full_jid','resource','connection_id',
        'resume_timeout_seconds','inbound_h','outbound_h','acked_h','available',
        'carbons','priority','blocklist_requested','roster_requested',
        'active_privacy_list','privacy_requested','user_agent_id','joined_rooms',
        'directed_presence','last_presence','resumable','live_lease_until',
        'expires_at','claimed_until','created_at','updated_at'
      ),FALSE
    )
), routine_acl_drift AS (
  SELECT 1 FROM protected_routines routine
   WHERE routine.oid IS NULL OR routine.expected_oid IS NULL
      OR routine.proowner<>routine.nspowner OR NOT routine.prosecdef
      OR routine.prokind<>'f'
      OR routine.proconfig IS DISTINCT FROM ARRAY[
           pg_catalog.format('search_path=pg_catalog, %I, pg_temp',requested_schema)
         ]::pg_catalog.text[]
      OR (SELECT pg_catalog.count(*)
            FROM pg_catalog.aclexplode(COALESCE(
              routine.proacl,pg_catalog.acldefault('f',routine.proowner)
            )) privilege)<>CASE
              WHEN routine.workload='private'
                OR SESSION_USER=pg_catalog.pg_get_userbyid(routine.nspowner)
                THEN 1 ELSE 2 END
      OR EXISTS(
           SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
             routine.proacl,pg_catalog.acldefault('f',routine.proowner)
           )) privilege
            WHERE privilege.privilege_type<>'EXECUTE' OR privilege.is_grantable
               OR privilege.grantor<>routine.proowner
               OR (privilege.grantee<>routine.proowner AND (
                    routine.workload='private'
                    OR SESSION_USER=pg_catalog.pg_get_userbyid(routine.nspowner)
                    OR privilege.grantee IS DISTINCT FROM (
                         SELECT role.oid FROM pg_catalog.pg_roles role
                          WHERE role.rolname='northstar_runtime'
                    )))
      )
      OR NOT EXISTS(
           SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
             routine.proacl,pg_catalog.acldefault('f',routine.proowner)
           )) privilege
            WHERE privilege.grantee=routine.proowner
              AND privilege.grantor=routine.proowner
              AND privilege.privilege_type='EXECUTE'
              AND NOT privilege.is_grantable
      )
      OR (routine.workload='runtime'
          AND SESSION_USER<>pg_catalog.pg_get_userbyid(routine.nspowner)
          AND NOT EXISTS(
            SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
              routine.proacl,pg_catalog.acldefault('f',routine.proowner)
            )) privilege
             WHERE privilege.grantee=(
                     SELECT role.oid FROM pg_catalog.pg_roles role
                      WHERE role.rolname='northstar_runtime'
                   )
               AND privilege.grantor=routine.proowner
               AND privilege.privilege_type='EXECUTE'
               AND NOT privilege.is_grantable
          ))
), runtime_dml_acl AS (
  SELECT 1 FROM protected_relations relation
   WHERE SESSION_USER<>pg_catalog.pg_get_userbyid(relation.relowner)
     AND (pg_catalog.has_table_privilege(SESSION_USER,relation.oid,'INSERT')
       OR pg_catalog.has_table_privilege(SESSION_USER,relation.oid,'UPDATE')
       OR pg_catalog.has_table_privilege(SESSION_USER,relation.oid,'DELETE')
       OR pg_catalog.has_table_privilege(SESSION_USER,relation.oid,'TRUNCATE')
       OR pg_catalog.has_table_privilege(SESSION_USER,relation.oid,'REFERENCES')
       OR pg_catalog.has_table_privilege(SESSION_USER,relation.oid,'TRIGGER')
       OR pg_catalog.has_any_column_privilege(SESSION_USER,relation.oid,'INSERT')
       OR pg_catalog.has_any_column_privilege(SESSION_USER,relation.oid,'UPDATE')
       OR pg_catalog.has_any_column_privilege(SESSION_USER,relation.oid,'REFERENCES'))
), sensitive_sm_acl AS (
  SELECT 1 FROM namespace
   WHERE SESSION_USER<>pg_catalog.pg_get_userbyid(namespace.nspowner)
     AND (pg_catalog.has_column_privilege(
            SESSION_USER,pg_catalog.format('%I.sm_resume_sessions',requested_schema),
            'token_hash','SELECT')
       OR pg_catalog.has_column_privilege(
            SESSION_USER,pg_catalog.format('%I.sm_resume_sessions',requested_schema),
            'claim_token','SELECT')
       OR pg_catalog.has_column_privilege(
            SESSION_USER,pg_catalog.format('%I.sm_resume_sessions',requested_schema),
            'peer_ip','SELECT')
       OR pg_catalog.has_column_privilege(
            SESSION_USER,pg_catalog.format('%I.sm_resume_sessions',requested_schema),
            'state_version','SELECT')
       OR pg_catalog.has_column_privilege(
            SESSION_USER,pg_catalog.format('%I.sm_resume_sessions',requested_schema),
            'claim_purpose','SELECT'))
)
SELECT (SELECT pg_catalog.count(*)=1 FROM namespace)
  AND (SELECT pg_catalog.count(*)=3 AND pg_catalog.bool_and(relowner=nspowner)
         FROM protected_relations)
  AND (SELECT healthy FROM retention_shape)
  AND NOT EXISTS(SELECT 1 FROM unexpected_relation_acl)
  AND NOT EXISTS(SELECT 1 FROM unexpected_column_acl)
  AND NOT EXISTS(SELECT 1 FROM routine_acl_drift)
  AND NOT EXISTS(SELECT 1 FROM unexpected_session_routine)
  AND NOT EXISTS(SELECT 1 FROM runtime_dml_acl)
  AND NOT EXISTS(SELECT 1 FROM sensitive_sm_acl)
  AND NOT EXISTS(SELECT 1 FROM unexpected_trigger)
  AND (SELECT pg_catalog.count(*)=8 AND pg_catalog.bool_and(
         oid IS NOT NULL AND expected_function_oid IS NOT NULL
          AND tgfoid=expected_function_oid AND tgtype=expected_tgtype
          AND update_columns=expected_update_columns
          AND tgenabled='O' AND tgqual IS NULL
          AND tgnargs=0 AND pg_catalog.octet_length(tgargs)=0
          AND tgconstraint=0 AND NOT tgdeferrable AND NOT tginitdeferred
          AND tgparentid=0 AND proowner=nspowner AND prokind='f'
          AND prosecdef=security_definer
          AND proconfig IS NOT DISTINCT FROM ARRAY[
            pg_catalog.format('search_path=pg_catalog, %I, pg_temp',requested_schema)
          ]::pg_catalog.text[]
          AND prorettype='pg_catalog.trigger'::pg_catalog.regtype
          AND pronargs=0 AND provariadic=0
       ) FROM protected_triggers)
  AND (SELECT pg_catalog.count(*)=(SELECT pg_catalog.count(*) FROM expected_routine)
         AND pg_catalog.bool_and(oid IS NOT NULL) FROM protected_routines)
$$;

DO $northstar_sm_suspended_helpers_private$
DECLARE
    migration_schema TEXT:=pg_catalog.current_schema();
    routine_signature TEXT;
    routine_oid OID;
BEGIN
    IF migration_schema IS NULL THEN
        RAISE EXCEPTION 'session capability migration requires a current schema'
          USING ERRCODE='3F000';
    END IF;
    FOREACH routine_signature IN ARRAY ARRAY[
      'northstar_sm_lock_suspended(uuid)',
      'northstar_sm_advance_suspended(uuid,int8,int8)',
      'northstar_sm_expire_before_generation(uuid,int8)',
      'northstar_session_capability_catalog_healthy(text)'
    ] LOOP
      routine_oid:=pg_catalog.to_regprocedure(
        pg_catalog.format('%I.%s',migration_schema,routine_signature));
      IF routine_oid IS NULL THEN
        RAISE EXCEPTION 'session capability % is absent',routine_signature
          USING ERRCODE='42883';
      END IF;
      EXECUTE pg_catalog.format(
        'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp',
        migration_schema,routine_signature,migration_schema);
      EXECUTE pg_catalog.format(
        'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC',
        migration_schema,routine_signature);
      IF NOT EXISTS(
        SELECT 1 FROM pg_catalog.pg_proc routine
         WHERE routine.oid=routine_oid AND routine.prosecdef
           AND routine.prokind='f'
           AND routine.proowner=(SELECT namespace.nspowner
             FROM pg_catalog.pg_namespace namespace
            WHERE namespace.nspname=migration_schema)
           AND routine.proconfig=ARRAY[
             pg_catalog.format('search_path=pg_catalog, %I, pg_temp',migration_schema)
           ]::TEXT[]
      ) THEN
        RAISE EXCEPTION 'session capability % has unsafe owner/security/search_path',
          routine_signature USING ERRCODE='55000';
      END IF;
      IF EXISTS(
        SELECT 1 FROM pg_catalog.pg_proc routine
        CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(
          routine.proacl,pg_catalog.acldefault('f',routine.proowner))) privilege
         WHERE routine.oid=routine_oid AND privilege.grantee=0
           AND privilege.privilege_type='EXECUTE'
      ) THEN
        RAISE EXCEPTION 'PUBLIC can execute session capability %',routine_signature
          USING ERRCODE='42501';
      END IF;
    END LOOP;
END;
$northstar_sm_suspended_helpers_private$;
