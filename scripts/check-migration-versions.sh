#!/usr/bin/env sh
set -eu

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$project_dir"

# Text of a Rust module (repository-relative path): the file plus its child
# module files, read with the module reader so a source contract keeps holding
# after the module is split. `--production` leaves out test-only child files.
module_source() {
    node scripts/lib/source-module.mjs cat "$@" || {
        echo "cannot read Rust module source: $*" >&2
        exit 1
    }
}

# One item of a Rust module's production files, found by its declaration text,
# which must occur exactly once in the module.
module_item() {
    node scripts/lib/source-module.mjs item --production "$1" "$2" || {
        echo "cannot read Rust item from module $1: $2" >&2
        exit 1
    }
}

invalid=$(find migrations -maxdepth 1 -type f -name '*.sql' -print \
    | grep -Ev '^migrations/[0-9]{4}_[a-z0-9_]+\.sql$' || true)
if [ -n "$invalid" ]; then
    echo "database migrations must use NNNN_lowercase_name.sql:" >&2
    printf '%s\n' "$invalid" >&2
    exit 1
fi

duplicates=$(find migrations -maxdepth 1 -type f -name '*.sql' -print \
    | sed -n 's#^.*/\([0-9][0-9]*\)_.*\.sql$#\1#p' \
    | sort \
    | uniq -d)
if [ -n "$duplicates" ]; then
    echo "database migration version prefixes are duplicated:" >&2
    printf '%s\n' "$duplicates" >&2
    exit 1
fi

# Version 0021 was intentionally never assigned.  Keep that reservation
# explicit so a missing migration cannot be confused with the historical gap,
# and never add a late low-number migration that may run after newer releases.
reserved_versions="21"
versions=$(find migrations -maxdepth 1 -type f -name '*.sql' -print \
    | sed -n 's#^.*/\([0-9][0-9]*\)_.*\.sql$#\1#p' \
    | sed 's/^0*//; s/^$/0/' \
    | sort -n)
latest=$(printf '%s\n' "$versions" | tail -n 1)
[ -n "$latest" ] || {
    echo "database migrations are missing" >&2
    exit 1
}
if printf '%s\n' "$versions" | grep -qx 0; then
    echo "database migration version 0000 is invalid" >&2
    exit 1
fi

missing=""
version=1
while [ "$version" -le "$latest" ]; do
    case " $reserved_versions " in
        *" $version "*) ;;
        *)
            if ! printf '%s\n' "$versions" | grep -qx "$version"; then
                missing="$missing $version"
            fi
            ;;
    esac
    version=$((version + 1))
done
if [ -n "$missing" ]; then
    echo "database migration sequence has an unreserved gap:$missing" >&2
    exit 1
fi

for reserved in $reserved_versions; do
    if printf '%s\n' "$versions" | grep -qx "$reserved"; then
        echo "database migration version $(printf '%04d' "$reserved") is reserved and must remain unused" >&2
        exit 1
    fi
done

echo "database migration versions are unique and continuous (0021 is reserved)"

# PostgreSQL SQL aliases such as BIGINT and BOOLEAN are rewritten by the
# parser only when they are unqualified. Once a schema is specified PostgreSQL
# performs a catalog lookup, where the real type names are int8 and bool. Keep
# every migration from reintroducing an alias that will fail while a PL/pgSQL
# function body is parsed on a fresh database.
invalid_catalog_type_aliases=$(grep -Ein \
    'pg_catalog\.(bigint|boolean|integer|smallint|int|float|real|decimal|dec|serial|bigserial|smallserial|character([[:space:]]+varying)?|double[[:space:]]+precision|bit[[:space:]]+varying)([^[:alnum:]_]|$)' \
    migrations/*.sql || true)
if [ -n "$invalid_catalog_type_aliases" ]; then
    echo "database migrations use schema-qualified PostgreSQL type aliases; use catalog typnames such as int8, bool, int4, int2, float4, float8, numeric, varchar or varbit:" >&2
    printf '%s\n' "$invalid_catalog_type_aliases" >&2
    exit 1
fi
echo "schema-qualified PostgreSQL migration types use real catalog names"

# SQL context values such as CURRENT_USER are parser keywords, not catalog
# functions or columns. Qualifying them makes PostgreSQL parse `pg_catalog` as
# a table alias and fails a fresh migration with a missing-FROM error.
invalid_catalog_context_keywords=$(grep -Ein \
    'pg_catalog\.(current_user|session_user|current_role|current_catalog)([^[:alnum:]_]|$)' \
    migrations/*.sql || true)
if [ -n "$invalid_catalog_context_keywords" ]; then
    echo "database migrations must not schema-qualify SQL context keywords such as CURRENT_USER:" >&2
    printf '%s\n' "$invalid_catalog_context_keywords" >&2
    exit 1
fi
echo "SQL context keywords are not misqualified as pg_catalog relations"

# PL/pgSQL reads IF conditions up to a zero-parenthesis-depth THEN token. An
# unparenthesized CASE operand can therefore make its inner THEN terminate the
# surrounding IF expression. Requiring parentheses is harmless in plain SQL
# and prevents this parser ambiguity in procedural bodies.
unparenthesized_case_operands=$(grep -Ein \
    '(^|[[:space:]])(AND|OR)[[:space:]]+CASE([[:space:]]|$)' \
    migrations/*.sql || true)
if [ -n "$unparenthesized_case_operands" ]; then
    echo "database migrations must parenthesize CASE operands after AND/OR:" >&2
    printf '%s\n' "$unparenthesized_case_operands" >&2
    exit 1
fi
echo "CASE operands cannot terminate PL/pgSQL IF parsing at an inner THEN"

# Every migration must honor the connection's selected application schema.
# An explicit public qualifier bypasses isolated test/deployment schemas and
# can read or mutate an unrelated tenant's historical objects.
# Scan SQL code rather than raw text. Comments may document the PUBLIC role
# or an unsafe public-schema example, but they are not executable references.
# Quoted text remains visible: a dynamic SQL literal that names that schema is
# still an authority violation.
hardcoded_public_migration_refs=$(awk '
    BEGIN {
        single_quote = sprintf("%c", 39)
        double_quote = sprintf("%c", 34)
    }
    function code_without_sql_comments(line,    output, cursor, character, following) {
        output = ""
        cursor = 1
        while (cursor <= length(line)) {
            character = substr(line, cursor, 1)
            following = substr(line, cursor + 1, 1)
            if (inside_block_comment) {
                if (character == "*" && following == "/") {
                    inside_block_comment = 0
                    cursor += 2
                } else {
                    cursor++
                }
                continue
            }
            if (inside_single_quote) {
                output = output character
                if (character == single_quote) {
                    if (following == single_quote) {
                        output = output following
                        cursor += 2
                        continue
                    }
                    inside_single_quote = 0
                }
                cursor++
                continue
            }
            if (inside_double_quote) {
                output = output character
                if (character == double_quote) {
                    inside_double_quote = 0
                }
                cursor++
                continue
            }
            if (character == "-" && following == "-") {
                break
            }
            if (character == "/" && following == "*") {
                inside_block_comment = 1
                cursor += 2
                continue
            }
            output = output character
            if (character == single_quote) {
                inside_single_quote = 1
            } else if (character == double_quote) {
                inside_double_quote = 1
            }
            cursor++
        }
        return output
    }
    {
        code = code_without_sql_comments($0)
        if (code ~ /(^|[^[:alnum:]_])public[[:space:]]*\./) {
            print FILENAME ":" FNR ":" code
        }
    }
' migrations/*.sql)
if [ -n "$hardcoded_public_migration_refs" ]; then
    echo "database migrations must not hard-code the public schema:" >&2
    printf '%s\n' "$hardcoded_public_migration_refs" >&2
    exit 1
fi
# Check complete routine identities, grants and hardening against the reviewed
# manifest. Counting single-line declarations misses multiline and SQL routines.
python3 scripts/check-database-capability-manifest.py
echo "database migrations contain no hard-coded public schema references; SECURITY DEFINER set is exact"

database_capability_migration="migrations/0107_database_capability_hardening.sql"
[ -f "$database_capability_migration" ] || {
    echo "database capability hardening migration is missing: $database_capability_migration" >&2
    exit 1
}
for required_fragment in \
    "current_user <> pg_catalog.pg_get_userbyid(" \
    "relation.oid=TG_RELID" \
    "untrusted audit cleanup marker" \
    "untrusted legal-hold snapshot cleanup marker" \
    "untrusted governance-export cleanup marker" \
    "untrusted cluster MUC cleanup marker" \
    "CREATE OR REPLACE FUNCTION northstar_release_legal_hold(" \
    "SECURITY DEFINER" \
    "ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp" \
    "REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC" \
    "migration_schema pg_catalog.text := pg_catalog.current_schema()"
do
    grep -Fq "$required_fragment" "$database_capability_migration" || {
        echo "migration 0107 is missing database capability invariant: $required_fragment" >&2
        exit 1
    }
done
if [ "$(grep -Fc 'relation.oid=TG_RELID' "$database_capability_migration")" -ne 4 ]; then
    echo "migration 0107 must bind all four marker guards to their exact relation owner" >&2
    exit 1
fi
for capability in \
    northstar_purge_released_hold_offline_snapshots \
    northstar_purge_audit_log \
    northstar_purge_governance_export_leases \
    northstar_purge_cluster_muc_history \
    northstar_release_legal_hold
do
    grep -Fq "'$capability(" "$database_capability_migration" || {
        echo "migration 0107 capability manifest omits $capability" >&2
        exit 1
    }
done
echo "migration 0107 binds cleanup provenance to owner-held, schema-pinned capabilities"

user_capability_migration="migrations/0108_user_command_capabilities.sql"
[ -f "$user_capability_migration" ] || {
    echo "user command capability migration is missing: $user_capability_migration" >&2
    exit 1
}
if [ "$(grep -Eic 'LANGUAGE[[:space:]]+plpgsql[[:space:]]+SECURITY[[:space:]]+DEFINER' "$user_capability_migration")" -ne 35 ]; then
    echo "migration 0108 must define exactly 35 typed PL/pgSQL SECURITY DEFINER commands" >&2
    exit 1
fi
for required_fragment in \
    "migration_schema pg_catalog.text := pg_catalog.current_schema()" \
    "ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp" \
    "REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC" \
    "SELECT COALESCE(" \
    "requested_actor_id=requested_target_id" \
    "auth_generation=expected_actor_generation" \
    "CREATE TABLE admin_command_capability_authority" \
    "ADD COLUMN bearer_hash BYTEA NOT NULL" \
    "ADD COLUMN claim_hash BYTEA" \
    "northstar_admin_command_claim_hash(" \
    "northstar_admin_command_complete_locked(" \
    "northstar_admin_service_control_poll("
do
    grep -Fq "$required_fragment" "$user_capability_migration" || {
        echo "migration 0108 is missing user-command invariant: $required_fragment" >&2
        exit 1
    }
done
echo "migration 0108 binds 35 fail-closed account/XEP-0133 commands to its owner and installation schema"

admin_cleanup_migration="migrations/0111_admin_session_cleanup_effects.sql"
[ -f "$admin_cleanup_migration" ] || {
    echo "administrator session cleanup migration is missing: $admin_cleanup_migration" >&2
    exit 1
}
if [ "$(grep -Eic 'LANGUAGE[[:space:]]+(sql[[:space:]]+STABLE[[:space:]]+|plpgsql[[:space:]]+)SECURITY[[:space:]]+DEFINER' "$admin_cleanup_migration")" -ne 9 ]; then
    echo "migration 0111 must define exactly nine owner-held cleanup issuer/claimant capabilities" >&2
    exit 1
fi
for required_fragment in \
    "CREATE TABLE admin_session_cleanup_effects" \
    "CHECK(queued BETWEEN 0 AND 100000)" \
    "CONSTRAINT admin_session_cleanup_effect_identity UNIQUE(command_operation_id,effect_key)" \
    "deployment_session_leases lease" \
    "FOR UPDATE SKIP LOCKED" \
    "lease_expires_at>pg_catalog.clock_timestamp()" \
    "northstar_enqueue_admin_generation_cleanup(" \
    "northstar_enqueue_admin_exact_session_cleanup(" \
    "northstar_admin_command_issue_delete_cleanup(" \
    "DROP FUNCTION northstar_admin_command_reset_user_password(" \
    "DROP FUNCTION northstar_admin_command_user_lifecycle(" \
    "ALTER FUNCTION %I.%s SET search_path TO pg_catalog, %I, pg_temp" \
    "REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC"
do
    grep -Fq "$required_fragment" "$admin_cleanup_migration" || {
        echo "migration 0111 is missing administrator cleanup invariant: $required_fragment" >&2
        exit 1
    }
done
if grep -Eiq 'REFERENCES[[:space:]]+users' "$admin_cleanup_migration"; then
    echo "migration 0111 cleanup effects must survive account deletion and cannot reference users" >&2
    exit 1
fi
echo "migration 0111 transactionally issues bounded, replay-safe administrator session cleanup effects"

# Migration 0091 is deliberately portable to a caller-selected application
# schema. A SECURITY DEFINER function must never fall back to a stale public
# table in a shared development database, and the checked offline function
# must be created only after all of its referenced queues exist.
shared_upload_migration="migrations/0091_shared_upload_storage.sql"
[ -f "$shared_upload_migration" ] || {
    echo "shared upload migration is missing: $shared_upload_migration" >&2
    exit 1
}
hardcoded_shared_upload_schema=$(grep -Ein '(^|[^[:alnum:]_])public\.' "$shared_upload_migration" || true)
if [ -n "$hardcoded_shared_upload_schema" ]; then
    echo "migration 0091 must resolve application objects only through its captured migration schema:" >&2
    printf '%s\n' "$hardcoded_shared_upload_schema" >&2
    exit 1
fi
fail_closed_definer_paths=$(grep -Ec \
    'SECURITY DEFINER SET search_path=pg_catalog,pg_temp' "$shared_upload_migration")
if [ "$fail_closed_definer_paths" -ne 3 ]; then
    echo "migration 0091 must create all three SECURITY DEFINER functions with a fail-closed temporary search_path" >&2
    exit 1
fi
if grep -Fq 'SET search_path FROM CURRENT' "$shared_upload_migration"; then
    echo "migration 0091 must not persist a transaction-local or caller-controlled search_path" >&2
    exit 1
fi
if [ "$(grep -Ec "SET search_path TO pg_catalog, %I, pg_temp'" "$shared_upload_migration")" -ne 3 ]; then
    echo "migration 0091 must bind all three definer functions to a quoted, catalog-first installation schema" >&2
    exit 1
fi
for secured_function in \
    offline_upgrade_upload_storage_authority_v1_to_v2 \
    account_upload_storage_job_capacity \
    account_upload_cleanup_capacity
do
    if ! grep -Eq "ALTER FUNCTION %I\.${secured_function}\(" "$shared_upload_migration"; then
        echo "migration 0091 does not safely bind ${secured_function} to its installation schema" >&2
        exit 1
    fi
done
for unsafe_schema_guard in \
    "'pg_catalog','information_schema'" \
    "LIKE 'pg_temp_%'" \
    "LIKE 'pg_toast_temp_%'"
do
    if ! grep -Fq "$unsafe_schema_guard" "$shared_upload_migration"; then
        echo "migration 0091 does not reject unsafe schema class: $unsafe_schema_guard" >&2
        exit 1
    fi
done
for prerequisite in upload_slots upload_cleanup_queue upload_cleanup_queue_order_idx; do
    if ! grep -Fq "pg_catalog.to_regclass(pg_catalog.format('%I.%I',target_schema,'${prerequisite}'))" "$shared_upload_migration"; then
        echo "migration 0091 does not require ${prerequisite} in its selected installation schema" >&2
        exit 1
    fi
done
jobs_line=$(grep -n -m1 '^CREATE TABLE upload_storage_jobs (' "$shared_upload_migration" | cut -d: -f1)
cleanup_line=$(grep -n -m1 '^ALTER TABLE upload_cleanup_queue ADD CONSTRAINT upload_cleanup_queue_state_check' "$shared_upload_migration" | cut -d: -f1)
offline_function_line=$(grep -n -m1 '^CREATE FUNCTION offline_upgrade_upload_storage_authority_v1_to_v2(' "$shared_upload_migration" | cut -d: -f1)
if [ -z "$jobs_line" ] || [ -z "$cleanup_line" ] || [ -z "$offline_function_line" ] \
   || [ "$offline_function_line" -le "$jobs_line" ] \
   || [ "$offline_function_line" -le "$cleanup_line" ]; then
    echo "migration 0091 creates its checked offline authority function before all referenced relations" >&2
    exit 1
fi
fixed_path_line=$(grep -n -m1 '^\$northstar_upload_function_paths\$;$' "$shared_upload_migration" | cut -d: -f1)
[ -n "$fixed_path_line" ] || {
    echo "migration 0091 fixed SECURITY DEFINER path block is incomplete" >&2
    exit 1
}
for capacity_trigger in \
    upload_job_capacity_insert \
    upload_job_capacity_delete \
    upload_cleanup_capacity_insert \
    upload_cleanup_capacity_delete
do
    trigger_line=$(grep -n -m1 "^CREATE TRIGGER ${capacity_trigger}" "$shared_upload_migration" | cut -d: -f1)
    if [ -z "$trigger_line" ] || [ "$trigger_line" -le "$fixed_path_line" ]; then
        echo "migration 0091 attaches ${capacity_trigger} before fixing its definer function schema" >&2
        exit 1
    fi
done
echo "migration 0091 SECURITY DEFINER functions are isolated-schema safe"

# Migration 0105 repairs account-cascade cleanup without treating trigger
# nesting alone as authority.  Only the reviewed upload_slots delete trigger
# may assert the immutable provenance bit; direct queue writers retain 0091's
# exact slot update and capacity behavior.
upload_cascade_capacity_migration="migrations/0105_upload_cascade_cleanup_capacity.sql"
[ -f "$upload_cascade_capacity_migration" ] || {
    echo "upload cascade capacity migration is missing: $upload_cascade_capacity_migration" >&2
    exit 1
}
for required_fragment in \
    'ADD COLUMN slot_delete_projection pg_catalog.bool NOT NULL DEFAULT FALSE' \
    'ADD COLUMN recovery_retained_files pg_catalog.int8 NOT NULL DEFAULT 0' \
    'ADD COLUMN recovery_retained_bytes pg_catalog.int8 NOT NULL DEFAULT 0' \
    'ADD COLUMN configured_retained_files_limit pg_catalog.int8' \
    'ADD COLUMN configured_retained_bytes_limit pg_catalog.int8' \
    'ALTER TABLE upload_storage_jobs ALTER COLUMN expected_size SET NOT NULL' \
    "trigger_row.tgname='upload_storage_delete_queue'" \
    "function_row.proname='queue_upload_storage_delete'" \
    'matching_triggers<>1' \
    "trigger_row.tgenabled IN ('O','A')" \
    'trigger_row.tgqual IS NULL' \
    "'upload_slot_cleanup_debt_reserve'" \
    "'upload_slot_capacity_insert'" \
    "'upload_slot_capacity_delete'" \
    "'upload_job_capacity_insert'" \
    "'upload_job_capacity_delete'" \
    "'upload_cleanup_capacity_insert'" \
    "'upload_cleanup_capacity_delete'" \
    "'upload_storage_job_identity_guard'" \
    "'upload_cleanup_identity_guard'" \
    "'upload_capacity_policy_guard'" \
    "'protect_upload_storage_job_identity'" \
    "'protect_upload_cleanup_identity'" \
    "'protect_upload_capacity_policy'" \
    'must have one exact attachment in the installation schema' \
    'must have exactly one INSERT and one DELETE attachment' \
    'ON CONFLICT(object_id) DO NOTHING' \
    'IF OLD.storage_cleanup_debt_reserved THEN' \
    'NEW.slot_delete_projection IS DISTINCT FROM OLD.slot_delete_projection' \
    'IF pg_catalog.pg_trigger_depth()<=1 THEN' \
    'IF NOT converts_debt THEN' \
    'IF converts_debt AND NOT NEW.slot_delete_projection THEN' \
    'CREATE OR REPLACE FUNCTION account_upload_slot_capacity()' \
    'last upload storage projection has unknown retained size' \
    'recovery_retained_files=recovery_retained_files+1' \
    'recovery_retained_files=recovery_retained_files+locator_units' \
    'recovery_retained_files=recovery_retained_files-1' \
    'recovery_retained_files=recovery_retained_files-locator_units' \
    'hand ownership back to' \
    'requested_retained_files_limit pg_catalog.int8' \
    'requested_retained_bytes_limit pg_catalog.int8' \
    'COALESCE(OLD.storage_object_version,OLD.storage_stage_version)' \
    'NOT EXISTS(SELECT 1 FROM upload_cleanup_queue' \
    'NOT EXISTS(SELECT 1 FROM upload_storage_jobs' \
    'SET search_path TO pg_catalog, %I, pg_temp'
do
    if ! grep -Fq "$required_fragment" "$upload_cascade_capacity_migration"; then
        echo "migration 0105 lacks explicit cascade provenance invariant: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -Fc 'ADD COLUMN slot_delete_projection' "$upload_cascade_capacity_migration")" -ne 1 ] \
   || [ "$(grep -Fc 'NEW.slot_delete_projection IS DISTINCT FROM OLD.slot_delete_projection' "$upload_cascade_capacity_migration")" -ne 1 ] \
   || [ "$(grep -Fc 'IF pg_catalog.pg_trigger_depth()<=1 THEN' "$upload_cascade_capacity_migration")" -ne 1 ] \
   || [ "$(grep -Ec '^[[:space:]]*TRUE[[:space:]]*$' "$upload_cascade_capacity_migration")" -ne 1 ]; then
    echo "migration 0105 provenance must exist only on the unified cleanup tombstone" >&2
    exit 1
fi
delete_trigger_body=$(sed -n \
    '/^CREATE OR REPLACE FUNCTION queue_upload_storage_delete()/,/^\$\$ LANGUAGE plpgsql;$/p' \
    "$upload_cascade_capacity_migration")
if [ "$(printf '%s\n' "$delete_trigger_body" | grep -Fc 'GET DIAGNOSTICS inserted_count=ROW_COUNT')" -ne 1 ] \
   || printf '%s\n' "$delete_trigger_body" | grep -Fq 'DO UPDATE SET' \
   || printf '%s\n' "$delete_trigger_body" | grep -Fq 'INSERT INTO upload_storage_jobs'; then
    echo "migration 0105 cascade conflicts must fail closed after exact DO NOTHING inspection" >&2
    exit 1
fi
echo "migration 0105 upload cascade provenance and capacity conversion are explicit"

# Migration 0094 installs SECURITY DEFINER functions into the connection's
# active migration schema. They must never escape an isolated schema by naming
# shared `public` relations, nor inherit the caller's search_path. The migration
# captures its installation schema as a quoted identifier and fixes both
# functions to a catalog-first, application-schema, pg_temp-last path.
cluster_muc_delivery_migration="migrations/0094_cluster_muc_delivery_receipts.sql"
[ -f "$cluster_muc_delivery_migration" ] || {
    echo "cluster MUC delivery migration is missing: $cluster_muc_delivery_migration" >&2
    exit 1
}
if grep -Ein '(^|[^[:alnum:]_])public\.' "$cluster_muc_delivery_migration" >/dev/null; then
    echo "migration 0094 SECURITY DEFINER code must not address shared public relations" >&2
    grep -Ein '(^|[^[:alnum:]_])public\.' "$cluster_muc_delivery_migration" >&2
    exit 1
fi
if [ "$(grep -Ec 'SECURITY DEFINER SET search_path=pg_catalog,pg_temp' "$cluster_muc_delivery_migration")" -ne 2 ]; then
    echo "migration 0094 must create both SECURITY DEFINER functions with a fail-closed temporary search_path" >&2
    exit 1
fi
if [ "$(grep -Ec "SET search_path TO pg_catalog, %I, pg_temp'" "$cluster_muc_delivery_migration")" -ne 2 ]; then
    echo "migration 0094 must bind both SECURITY DEFINER functions to a quoted, catalog-first installation schema" >&2
    exit 1
fi
for secured_function in \
    northstar_transfer_cluster_muc_outbox \
    fence_cluster_muc_outbox_identity
do
    if ! grep -Eq "ALTER FUNCTION %I\.${secured_function}\(" "$cluster_muc_delivery_migration"; then
        echo "migration 0094 does not safely bind ${secured_function} to its installation schema" >&2
        exit 1
    fi
done
if ! grep -Fq 'migration_schema pg_catalog.text := pg_catalog.current_schema()' "$cluster_muc_delivery_migration"; then
    echo "migration 0094 must capture its active installation schema through pg_catalog" >&2
    exit 1
fi
if ! grep -Fq "USING ERRCODE = '3F000'" "$cluster_muc_delivery_migration"; then
    echo "migration 0094 must fail closed when its installation schema is unsafe" >&2
    exit 1
fi
for prerequisite in cluster_muc_event_outbox cluster_muc_occupancies; do
    if ! grep -Fq "migration_schema, '$prerequisite'" "$cluster_muc_delivery_migration"; then
        echo "migration 0094 does not bind prerequisite $prerequisite to its exact installation schema" >&2
        exit 1
    fi
done
prerequisite_guard_line=$(grep -n -m1 '^DO \$cluster_muc_delivery_prerequisites\$' "$cluster_muc_delivery_migration" | cut -d: -f1)
first_delivery_table_line=$(grep -n -m1 '^CREATE TABLE cluster_muc_event_delivery_items (' "$cluster_muc_delivery_migration" | cut -d: -f1)
if [ -z "$prerequisite_guard_line" ] || [ -z "$first_delivery_table_line" ] \
   || [ "$prerequisite_guard_line" -ge "$first_delivery_table_line" ]; then
    echo "migration 0094 must validate schema-local prerequisites before creating foreign keys" >&2
    exit 1
fi
if ! grep -Fq "USING ERRCODE = '42P01'" "$cluster_muc_delivery_migration"; then
    echo "migration 0094 must fail closed when schema-local prerequisites are absent" >&2
    exit 1
fi
echo "migration 0094 SECURITY DEFINER functions are isolated to their quoted installation schema"

# Migration 0098 repairs migration 0087's BEFORE UPDATE return value and pins
# every lifecycle routine to its installation schema without introducing an
# elevated routine or changing ACLs.
data_lifecycle_safety_migration="migrations/0098_data_lifecycle_trigger_safety.sql"
[ -f "$data_lifecycle_safety_migration" ] || {
    echo "data lifecycle trigger safety migration is missing: $data_lifecycle_safety_migration" >&2
    exit 1
}
for required_fragment in \
    "CREATE OR REPLACE FUNCTION protect_held_data_record()" \
    "IF TG_OP='DELETE' THEN" \
    'RETURN OLD;' \
    'RETURN NEW;' \
    'migration_schema pg_catalog.text := pg_catalog.current_schema()' \
    "ALTER FUNCTION %I.%s SET search_path TO pg_catalog, %I, pg_temp"
do
    if ! grep -Fq "$required_fragment" "$data_lifecycle_safety_migration"; then
        echo "migration 0098 is missing required lifecycle guard: $required_fragment" >&2
        exit 1
    fi
done
for lifecycle_routine in \
    release_offline_message_admission_capacity \
    detach_delivered_offline_message_admission \
    preserve_held_offline_message \
    protect_held_data_record \
    protect_legal_hold_subject_delete \
    enforce_legal_hold_history \
    prevent_legal_hold_link_mutation \
    enforce_audit_log_immutability \
    northstar_purge_released_hold_offline_snapshots \
    northstar_purge_audit_log
do
    if ! grep -Fq "'$lifecycle_routine(" "$data_lifecycle_safety_migration"; then
        echo "migration 0098 does not bind lifecycle routine: $lifecycle_routine" >&2
        exit 1
    fi
done
if grep -Eiq 'SECURITY[[:space:]]+DEFINER|(^|[[:space:]])(GRANT|REVOKE)([[:space:]]|$)|ALTER[[:space:]]+(FUNCTION|ROUTINE)[^;]*OWNER' \
    "$data_lifecycle_safety_migration"; then
    echo "migration 0098 must not elevate lifecycle routines or change their ACL/owner" >&2
    exit 1
fi
echo "migration 0098 preserves UPDATE rows and pins lifecycle invokers without ACL expansion"

application_function_path_migration="migrations/0099_application_function_search_path.sql"
[ -f "$application_function_path_migration" ] || {
    echo "application function path migration is missing: $application_function_path_migration" >&2
    exit 1
}
for required_fragment in \
    'migration_schema pg_catalog.text := pg_catalog.current_schema()' \
    'FROM pg_catalog.pg_proc proc_row' \
    "proc_language.lanname IN ('plpgsql','sql')" \
    "dependency.deptype='e'" \
    'pg_catalog.pg_get_function_identity_arguments(proc_row.oid)' \
    'routine.proowner<>migration_owner' \
    'ALTER FUNCTION %I.%I(%s) SET search_path TO pg_catalog, %I, pg_temp' \
    'proc_row.proowner=routine.proowner' \
    'proc_row.prosecdef=routine.prosecdef' \
    'proc_row.proacl IS NOT DISTINCT FROM routine.proacl'
do
    if ! grep -Fq "$required_fragment" "$application_function_path_migration"; then
        echo "migration 0099 is missing application-function invariant: $required_fragment" >&2
        exit 1
    fi
done
if grep -Eiq '(^|[[:space:]])(GRANT|REVOKE)([[:space:]]|$)|ALTER[[:space:]]+(FUNCTION|ROUTINE)[^;]*OWNER' \
    "$application_function_path_migration"; then
    echo "migration 0099 must not change application function ACLs or owners" >&2
    exit 1
fi
echo "migration 0099 pins every owned non-extension application function without authority changes"

# Migration 0113 is the sole runtime boundary for the five upload authority
# and recovery tables.  Keep this check independent of the global role
# manifest so adding unrelated capabilities cannot silently widen upload ACLs.
upload_authority_migration="migrations/0113_upload_authority_capabilities.sql"
[ -f "$upload_authority_migration" ] || {
    echo "upload authority capability migration is missing: $upload_authority_migration" >&2
    exit 1
}
if grep -Ein '(^|[^[:alnum:]_])public\.' "$upload_authority_migration" >/dev/null; then
    echo "migration 0113 must remain isolated-schema safe" >&2
    exit 1
fi
if grep -Eiq 'pg_catalog\.(bigint|boolean|integer|smallint|coalesce|greatest|least|extract|session_user)' \
    "$upload_authority_migration"; then
    echo "migration 0113 contains an invalid schema-qualified PostgreSQL alias/special form" >&2
    exit 1
fi
if [ "$(grep -Ec '^CREATE FUNCTION northstar_upload_[a-z0-9_]+\(' "$upload_authority_migration")" -ne 42 ]; then
    echo "migration 0113 must expose exactly 42 reviewed typed upload capabilities" >&2
    exit 1
fi
for required_fragment in \
    'existing upload locators have no namespace authority; use the offline namespace bootstrap procedure' \
    'ALL_NORTHSTAR_NODES_STOPPED_AND_EXISTING_UPLOAD_NAMESPACE_VERIFIED' \
    'configured_pending_limit IS NOT NULL' \
    'configured_retained_files_limit IS NOT NULL' \
    'configured_retained_bytes_limit IS NOT NULL' \
    'northstar_upload_begin_promotion(uuid,uuid,int8,uuid)' \
    'northstar_upload_complete_promotion(uuid,uuid,uuid,text,text,text,bytea,int8,int8,int8)' \
    'claim_expires_at=pg_catalog.clock_timestamp()+INTERVAL '\''240 seconds'\''' \
    'claim_token=requested_promotion_claim_token' \
    'runtime_routine_acl_mismatch AS (' \
    "routine.proname<>'northstar_upload_offline_bootstrap_authority'" \
    'FOR UPDATE SKIP LOCKED LIMIT 32' \
    'REVOKE ALL ON TABLE upload_storage_authority,'
do
    if ! grep -Fq "$required_fragment" "$upload_authority_migration"; then
        echo "migration 0113 is missing upload authority invariant: $required_fragment" >&2
        exit 1
    fi
done
# A marked multi-table JOIN lets PostgreSQL choose a row-lock order; bearer
# capabilities deliberately lock users and api_sessions in separate statements.
if grep -Fq 'FOR SHARE OF actor,session' "$upload_authority_migration"; then
    echo "migration 0113 must lock administrator bearer rows in users -> api_sessions order" >&2
    exit 1
fi
if grep -Eq 'after_(storage_job_id|cleanup_recovery_id) IS NULL[[:space:]]+OR' \
    "$upload_authority_migration"; then
    echo "migration 0113 dead-letter keysets must branch instead of using nullable-OR scans" >&2
    exit 1
fi
if grep -Fq 'northstar_upload_offline_bootstrap_authority' \
    deploy/postgres-init/lib/apply-northstar-grants.sql; then
    echo "offline upload namespace bootstrap must never be granted to runtime/command roles" >&2
    exit 1
fi
echo "migration 0113 upload authority capabilities are typed, fenced, bounded, and isolated-schema safe"

session_authority_migration="migrations/0114_session_authority_capabilities.sql"
[ -f "$session_authority_migration" ] || {
    echo "session authority capability migration is missing: $session_authority_migration" >&2
    exit 1
}
if grep -Ein '(^|[^[:alnum:]_])public\.' "$session_authority_migration" >/dev/null; then
    echo "migration 0114 must remain isolated-schema safe" >&2
    exit 1
fi
if [ "$(grep -Ec '^CREATE FUNCTION northstar_(session|sm)_[a-z0-9_]+\(' "$session_authority_migration")" -ne 29 ]; then
    echo "migration 0114 must expose exactly 29 reviewed session capabilities" >&2
    exit 1
fi
for required_fragment in \
    'northstar_session_capacity_reconcile_lock()' \
    'northstar_session_reserve_live(uuid,uuid,text,int8,bool)' \
    'northstar_session_transfer_sm(uuid,uuid,uuid,uuid,uuid,text,int8)' \
    'northstar_sm_claim(bytea,uuid,inet,uuid,text,bool,uuid,int8)' \
    'northstar_sm_take_teardown(text,uuid,uuid,int8,text,uuid,int8)' \
    'northstar_session_capability_catalog_healthy(text)' \
    'requested_claim_token' \
    'stream.auth_generation=account.auth_generation' \
    'stream.user_agent_id IS NULL' \
    'requested_device IS NULL' \
    'FOR UPDATE SKIP LOCKED' \
    'REVOKE ALL ON TABLE deployment_session_leases,'
do
    if ! grep -Fq "$required_fragment" "$session_authority_migration"; then
        echo "migration 0114 is missing session authority invariant: $required_fragment" >&2
        exit 1
    fi
done
echo "migration 0114 session authorities are capability-only, secret-private, bounded, and isolated-schema safe"

upload_runtime_bounds_migration="migrations/0115_upload_runtime_reconciliation_bounds.sql"
[ -f "$upload_runtime_bounds_migration" ] || {
    echo "upload runtime reconciliation bounds migration is missing: $upload_runtime_bounds_migration" >&2
    exit 1
}
if grep -Ein '(^|[^[:alnum:]_])public\.' "$upload_runtime_bounds_migration" >/dev/null; then
    echo "migration 0115 must remain isolated-schema safe" >&2
    exit 1
fi
for required_fragment in \
    'CREATE INDEX IF NOT EXISTS upload_storage_jobs_dead_idx' \
    'CREATE INDEX IF NOT EXISTS upload_cleanup_queue_recovery_dead_idx' \
    'CREATE INDEX IF NOT EXISTS upload_slots_storage_scrub_failures_idx' \
    "storage_backend='s3' AND storage_state='committed'" \
    'CREATE OR REPLACE FUNCTION northstar_upload_queue_snapshot()' \
    'bounded_dead_letters' \
    'bounded_scrub_failures' \
    'ALTER FUNCTION %I.northstar_upload_queue_snapshot() SECURITY DEFINER' \
    'SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.northstar_upload_queue_snapshot() FROM PUBLIC' \
    'routine.proowner=migration_owner' \
    '1001 means at least 1001'
do
    if ! grep -Fq "$required_fragment" "$upload_runtime_bounds_migration"; then
        echo "migration 0115 is missing upload runtime-bound invariant: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -Fc 'LIMIT 1001' "$upload_runtime_bounds_migration")" -ne 4 ]; then
    echo "migration 0115 must cap exactly the dead-letter, scrub-failure, scrub-due, and cleanup-due probes at 1001" >&2
    exit 1
fi
if [ "$(grep -Ec '^CREATE OR REPLACE FUNCTION northstar_upload_queue_snapshot\(\)' "$upload_runtime_bounds_migration")" -ne 1 ]; then
    echo "migration 0115 must replace exactly one existing upload snapshot capability without changing its signature" >&2
    exit 1
fi
echo "migration 0115 bounds high-frequency upload health probes and preserves exact low-frequency reconciliation"

# Migration 0126 removes capacity-ledger contention from the post-socket MIX
# ACK path. Keep the release journal and stopped-writer cut-over explicit: an
# old trigger body or a direct capacity mutation here would recreate either
# silent overcommit or the original 55P03 delivery stall.
mix_delivery_release_migration="migrations/0126_mix_delivery_release_journal.sql"
[ -f "$mix_delivery_release_migration" ] || {
    echo "MIX delivery release-journal migration is missing: $mix_delivery_release_migration" >&2
    exit 1
}
for required_fragment in \
    'CREATE TABLE mix_delivery_capacity_releases (' \
    'release_id UUID PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid()' \
    'parent_event_id UUID' \
    'CREATE INDEX mix_delivery_capacity_releases_parent_idx' \
    'migration 0126 is intentionally a stopped-writer upgrade' \
    'MIX delivery capacity cut-over audit failed' \
    'ledger_rows NOT BETWEEN 0 AND 100000' \
    'ledger_bytes NOT BETWEEN 0 AND 268435456' \
    'CREATE OR REPLACE FUNCTION northstar_mix_delivery_recipient_capacity_delete()' \
    'CREATE OR REPLACE FUNCTION northstar_mix_delivery_event_capacity_delete()' \
    'CREATE FUNCTION northstar_mix_delivery_capacity_drain()' \
    'SECURITY DEFINER SET search_path TO pg_catalog' \
    'REVOKE ALL ON TABLE mix_delivery_capacity_releases FROM PUBLIC' \
    'INSERT INTO mix_delivery_capacity_releases(' \
    'DELETE FROM mix_delivery_events event'
do
    if ! grep -Fq "$required_fragment" "$mix_delivery_release_migration"; then
        echo "migration 0126 is missing MIX release-journal invariant: $required_fragment" >&2
        exit 1
    fi
done
if ! grep -Fq 'UNIQUE (event_id, recipient_jid)' migrations/0120_mix_delivery_normalization.sql; then
    echo "MIX release drain requires the existing event-leading recipient access path" >&2
    exit 1
fi
if [ "$(grep -Fc 'INSERT INTO mix_delivery_capacity_releases(' "$mix_delivery_release_migration")" -ne 2 ]; then
    echo "migration 0126 must journal exactly the recipient and event physical-delete credits" >&2
    exit 1
fi
if grep -Fq 'pg_try_advisory_xact_lock' "$mix_delivery_release_migration"; then
    echo "migration 0126 delete triggers must not acquire the producer capacity fence" >&2
    exit 1
fi
# The MIX repository and protocol modules may be split into child module files,
# so their source contracts read whole modules: required fragments must occur in
# the production files, forbidden fragments must not occur in any file of the
# module (tests included), and single functions are read by their own
# declaration rather than up to whichever declaration follows them.
mix_db_production_source=$(module_source --production crates/contexts/room/northstar-room-postgres/src/mix.rs) || exit 1
mix_db_module_source=$(module_source crates/contexts/room/northstar-room-postgres/src/mix.rs) || exit 1
mix_protocol_production_source=$(module_source --production crates/contexts/room/northstar-mix-xmpp/src/lib.rs) || exit 1
mix_service_production_source=$(module_source --production crates/contexts/room/northstar-room-application/src/mix_service.rs) || exit 1
mix_repository_production_source=$(module_source --production crates/contexts/room/northstar-room-postgres/src/mix_repository.rs) || exit 1
replay_db_production_source=$(module_source --production crates/contexts/session/northstar-session-postgres/src/replay.rs) || exit 1
sm_db_production_source=$(module_source --production crates/contexts/workflows/northstar-workflows/src/sm.rs) || exit 1
mix_ack_source=$(module_item crates/contexts/room/northstar-room-postgres/src/mix.rs 'async fn remove_mix_delivery_tx(') || exit 1
for forbidden_fragment in \
    'mix_delivery_events' \
    'mix_delivery_capacity' \
    'mix_delivery_recipient_sequences' \
    'pg_try_advisory_xact_lock'
do
    if printf '%s\n' "$mix_ack_source" | grep -Fq "$forbidden_fragment"; then
        echo "MIX completion must not touch shared event/sequence/capacity authority: $forbidden_fragment" >&2
        exit 1
    fi
done
for required_source_fragment in \
    "'mix-delivery-capacity-v3:'" \
    "('mix_delivery_capacity'::regclass)::oid::text" \
    'SELECT pg_advisory_xact_lock(' \
    'begin_mix_delivery_admission(pool).await?' \
    'SELECT northstar_mix_delivery_event_insert($1,$2,$3,$4,$5,$6,$7,$8)' \
    'FROM northstar_mix_delivery_sequences_allocate($1)' \
    'SELECT northstar_mix_delivery_capacity_reserve($1,$2,$3)' \
    'SELECT northstar_mix_delivery_events_prune($1)' \
    'SELECT northstar_mix_delivery_dead_letter_requeue($1)'
do
    if ! printf '%s\n' "$mix_db_production_source" | grep -Fq "$required_source_fragment"; then
        echo "MIX capacity implementation is missing concurrency invariant: $required_source_fragment" >&2
        exit 1
    fi
done
# Since migration 0230 the event, sequence, capacity, requeue and event
# garbage-collection statements run inside capabilities; the same
# concurrency invariants must hold there.
for required_capability_fragment in \
    'FOR UPDATE OF event SKIP LOCKED' \
    'ON CONFLICT (event_id) DO NOTHING' \
    'ORDER BY supplied.jid' \
    'WHERE event.event_id = letter.event_id' \
    'PERFORM northstar_mix_delivery_capacity_drain();'
do
    if ! grep -Fq -- "$required_capability_fragment" migrations/0230_mix_delivery_capabilities.sql; then
        echo "MIX capacity capabilities are missing concurrency invariant: $required_capability_fragment" >&2
        exit 1
    fi
done
mix_capacity_fence_source=
for mix_capacity_fence_function in \
    acquire_mix_delivery_admission_fence_tx \
    begin_mix_delivery_fenced_transaction \
    reconcile_mix_delivery_capacity_committed \
    begin_mix_delivery_admission
do
    mix_capacity_fence_item=$(module_item crates/contexts/room/northstar-room-postgres/src/mix.rs "async fn $mix_capacity_fence_function(") || exit 1
    mix_capacity_fence_source="$mix_capacity_fence_source
$mix_capacity_fence_item"
done
if printf '%s\n' "$mix_capacity_fence_source" | grep -Fq 'pg_try_advisory_xact_lock'; then
    echo "MIX producer authority must block at transaction start, not reject ordinary contention" >&2
    exit 1
fi
echo "migration 0126 journals physical releases, audits a stopped cut-over, keeps ACKs lock-independent, and serializes producer admission before PgPool checkout"

# Migration 0127 turns competing XEP-0198 resume ownership into a committed,
# versioned event stream.  The event is only a wake hint: every consumer must
# subscribe and then immediately re-read the authority row, while the database
# remains the sole source of the retry boundary and claim decision.
sm_authority_event_migration="migrations/0127_sm_resume_authority_notifications.sql"
[ -f "$sm_authority_event_migration" ] || {
    echo "SM resume authority-event migration is missing: $sm_authority_event_migration" >&2
    exit 1
}
for required_fragment in \
    'ADD COLUMN state_version BIGINT NOT NULL DEFAULT 1' \
    'CREATE FUNCTION northstar_sm_state_version()' \
    'NEW.state_version := OLD.state_version + 1' \
    'CREATE FUNCTION northstar_sm_state_notify()' \
    "'northstar_sm_authority_v1'" \
    "'schema', TG_TABLE_SCHEMA" \
    "'session_id', changed_id" \
    "'state_version', changed_version" \
    'CREATE TRIGGER sm_resume_sessions_authority_version' \
    'CREATE TRIGGER sm_resume_sessions_authority_notify' \
    'old_connection_id UUID,state_version BIGINT,pending_reason TEXT' \
    'retry_at TIMESTAMPTZ,authority_now TIMESTAMPTZ,claimed_until TIMESTAMPTZ' \
    "WHEN live_pending AND claim_pending THEN 'live-and-claim-owner'" \
    "WHEN live_pending THEN 'live-owner'" \
    "ELSE 'claim-owner'" \
    'IF stream.expires_at<=authority_now THEN' \
    'retry_at := least(' \
    'stream.expires_at' \
    'stream.live_lease_until' \
    'stream.claimed_until' \
    "'northstar_sm_state_version()','private'" \
    "'northstar_sm_state_notify()','private'" \
    "'state_version','SELECT'" \
    'SM claim event projection ABI is inconsistent'
do
    if ! grep -Fq "$required_fragment" "$sm_authority_event_migration"; then
        echo "migration 0127 is missing SM event-authority invariant: $required_fragment" >&2
        exit 1
    fi
done
sm_notify_body=$(sed -n '/^CREATE FUNCTION northstar_sm_state_notify()/,/^\$\$;/p' "$sm_authority_event_migration")
if [ "$(printf '%s\n' "$sm_notify_body" | grep -Fc 'pg_catalog.json_build_object(')" -ne 1 ] \
   || [ "$(printf '%s\n' "$sm_notify_body" | grep -Ec "^[[:space:]]*'(schema|session_id|state_version)',")" -ne 3 ]; then
    echo "migration 0127 notification payload must contain exactly schema/session_id/state_version" >&2
    exit 1
fi
for forbidden_fragment in \
    "'full_jid'" \
    "'old_connection_id'" \
    "'peer_ip'" \
    "'token_hash'" \
    "'claim_token'"
do
    if printf '%s\n' "$sm_notify_body" | grep -Fq "$forbidden_fragment"; then
        echo "migration 0127 notification leaks an authority secret or identity: $forbidden_fragment" >&2
        exit 1
    fi
done

sm_resume_source=$(sed -n '/pub(crate) async fn resume_values_with_fast(/,/let claimed_bytes =/p' crates/edges/northstar-stream/src/protocol/sm/resume.rs)
for forbidden_fragment in \
    'from_millis(10)' \
    'from_millis(500)' \
    'tokio::time::interval' \
    'tokio::time::timeout'
do
    if printf '%s\n' "$sm_resume_source" | grep -Fq "$forbidden_fragment"; then
        echo "SM resume Pending handling reintroduced fixed application polling/timeout: $forbidden_fragment" >&2
        exit 1
    fi
done
for required_source_fragment in \
    'try_reserve_claim()' \
    'drop(claim_capacity);' \
    '.subscribe_authority(pending.session_id)' \
    'continue;' \
    'subscription.acknowledge_probe(' \
    'wait_for_pending_authority(' \
    'pending.retry_at.min(ownership_horizon)' \
    '.sm_pending_route_removal_signal('
do
    if ! printf '%s\n' "$sm_resume_source" | grep -Fq "$required_source_fragment"; then
        echo "SM resume Pending path is missing event-driven ownership invariant: $required_source_fragment" >&2
        exit 1
    fi
done
for required_broker_fragment in \
    'SM_AUTHORITY_NOTIFICATION_CHANNEL: &str = "northstar_sm_authority_v1"' \
    'SM_AUTHORITY_LISTENER_MAX_CONNECTIONS' \
    'PgListener::connect_with(&listener_pool)' \
    'notification = listener.try_recv()' \
    'authority.publish_listener_transition();' \
    'MIX_DELIVERY_WAKE_NOTIFICATION_CHANNEL' \
    '.listen_all([' \
    'mix_delivery_wake.publish_listener_transition();' \
    '.accept_committed_notification(notification.payload())' \
    'notification_sequence' \
    'borrow_and_update()' \
    'participants.fetch_sub(1, Ordering::AcqRel)' \
    '.participants' \
    '.fetch_add(1, Ordering::AcqRel)' \
    'Arc::ptr_eq(entry.get(), slot)' \
    'WorkerCriticality::Restartable'
do
    if ! grep -Fq "$required_broker_fragment" crates/contexts/session/northstar-session-application/src/sm.rs crates/contexts/workflows/northstar-workflows/src/authority_listener.rs; then
        echo "SM authority broker/listener is missing lifecycle invariant: $required_broker_fragment" >&2
        exit 1
    fi
done
echo "migration 0127 provides versioned commit notifications and SM Pending waits use exact event, route, cancellation, and database retry boundaries"

# Migration 0128 removes two false-busy/false-full correctness dependencies.
# Delivery orphan reclamation commits before producer admission, and MIX-PAM
# capacity is an exact owner-maintained global/per-account authority rather than
# COUNT(*) guarded by a non-waiting advisory lock.
mix_capacity_authority_migration="migrations/0128_mix_capacity_authorities.sql"
[ -f "$mix_capacity_authority_migration" ] || {
    echo "MIX capacity-authority migration is missing: $mix_capacity_authority_migration" >&2
    exit 1
}
for required_fragment in \
    'CREATE TABLE mix_pam_operation_capacity (' \
    'CREATE TABLE mix_pam_operation_user_capacity (' \
    'operation_count BIGINT NOT NULL CHECK (operation_count BETWEEN 0 AND max_operations)' \
    'max_operations BIGINT NOT NULL CHECK (max_operations = 10000)' \
    'max_per_user BIGINT NOT NULL CHECK (max_per_user = 64)' \
    'CREATE FUNCTION northstar_mix_pam_capacity_lock()' \
    'CREATE FUNCTION northstar_mix_pam_account_capacity_lock(' \
    'CREATE FUNCTION northstar_mix_pam_operation_capacity_insert()' \
    'CREATE FUNCTION northstar_mix_pam_operation_capacity_delete()' \
    'CREATE FUNCTION northstar_mix_pam_user_predelete_lock()' \
    'CREATE FUNCTION northstar_mix_pam_operation_insert(' \
    'expected_username TEXT' \
    'IF northstar_mix_pam_account_capacity_lock(' \
    'AND username = expected_username' \
    'FOR UPDATE;' \
    'expected_membership_state := CASE requested_operation' \
    'AND request_id = requested_remote_request_id' \
    'AND client_request_id = requested_client_request_id' \
    'AND requester_full_jid = requested_requester_full_jid' \
    'AND target_domain = requested_remote_domain' \
    'AND expires_at > clock_timestamp()' \
    'CREATE FUNCTION northstar_mix_pam_operation_prune(requested_limit BIGINT)' \
    'CREATE FUNCTION northstar_mix_pam_capacity_reconcile()' \
    'CREATE FUNCTION northstar_mix_delivery_capacity_reconcile()' \
    'UPDATE mix_pam_operation_capacity' \
    'INSERT INTO mix_pam_operation_user_capacity(user_id, operation_count)' \
    'PERFORM northstar_mix_pam_capacity_lock();' \
    'DELETE FROM mix_delivery_events event' \
    'PERFORM northstar_mix_delivery_capacity_drain();' \
    'SECURITY DEFINER SET search_path TO pg_catalog' \
    'REVOKE ALL ON TABLE mix_pam_operation_capacity,'
do
    if ! grep -Fq "$required_fragment" "$mix_capacity_authority_migration"; then
        echo "migration 0128 is missing MIX capacity invariant: $required_fragment" >&2
        exit 1
    fi
done
if grep -Fq 'pg_try_advisory_xact_lock' "$mix_capacity_authority_migration" \
   || printf '%s\n' "$mix_db_module_source" | grep -Fq 'mix-pam-operation-capacity-v1'; then
    echo "MIX-PAM capacity must wait behind exact authority, not reject ordinary contention" >&2
    exit 1
fi
echo "migration 0128 commits delivery reclamation independently and gives MIX-PAM exact owner-maintained counters with pre-pool FIFO admission"

# Migration 0129 keeps collection-child quota enforcement at the database
# boundary without treating timestamp/no-op updates as a second child.  Actual
# edge moves are checked against the prospective graph, so a raw maintenance
# UPDATE cannot bypass quota, cycle, or depth invariants.
pubsub_edge_update_migration="migrations/0129_pubsub_collection_edge_update_semantics.sql"
[ -f "$pubsub_edge_update_migration" ] || {
    echo "PubSub collection-edge update migration is missing: $pubsub_edge_update_migration" >&2
    exit 1
}
for required_fragment in \
    'CREATE OR REPLACE FUNCTION check_pubsub_collection_edge()' \
    "IF TG_OP = 'UPDATE' THEN" \
    'old_collection_id := OLD.collection_node_id;' \
    'old_child_id := OLD.child_node_id;' \
    'old_collection_id = NEW.collection_node_id' \
    'old_child_id = NEW.child_node_id' \
    'WITH RECURSIVE graph_edges(collection_node_id, child_node_id) AS (' \
    'IS DISTINCT FROM (old_collection_id, old_child_id)' \
    'BEFORE INSERT OR UPDATE OF collection_node_id, child_node_id' \
    'pubsub collection child limit exceeded'
do
    if ! grep -Fq "$required_fragment" "$pubsub_edge_update_migration"; then
        echo "migration 0129 is missing PubSub collection-edge update invariant: $required_fragment" >&2
        exit 1
    fi
done
echo "migration 0129 preserves collection quota semantics for metadata updates and prospective edge moves"

# Migration 0130 bounds the physical unique-index tuple for canonical JID
# scopes without making a fixed-width digest authoritative.  Collision safety
# remains in the archive/account-deletion exact comparisons; the database index
# is solely an efficient candidate discriminator.
personal_admission_scope_lookup_migration="migrations/0130_personal_message_admission_scope_lookup.sql"
[ -f "$personal_admission_scope_lookup_migration" ] || {
    echo "personal-message admission scope lookup migration is missing: $personal_admission_scope_lookup_migration" >&2
    exit 1
}
for required_fragment in \
    'DROP INDEX personal_message_admission_identity_key;' \
    'CREATE UNIQUE INDEX personal_message_admission_identity_key' \
    "'northstar:personal-admission-actor-scope:v1:'" \
    "'northstar:personal-admission-target-scope:v1:'" \
    "'northstar:personal-admission-scope:v1:'" \
    'CREATE INDEX personal_message_admission_actor_scope_lookup_idx' \
    'CREATE INDEX personal_message_admission_target_scope_lookup_idx' \
    'identity_digest);'
do
    if ! grep -Fq "$required_fragment" "$personal_admission_scope_lookup_migration"; then
        echo "migration 0130 is missing bounded personal-admission identity invariant: $required_fragment" >&2
        exit 1
    fi
done
personal_admission_unique_index=$(sed -n \
    '/^CREATE UNIQUE INDEX personal_message_admission_identity_key/,/^        identity_digest);$/p' \
    "$personal_admission_scope_lookup_migration")
if ! printf '%s\n' "$personal_admission_unique_index" | grep -Fq 'pg_catalog.md5(' \
   || ! printf '%s\n' "$personal_admission_unique_index" | grep -Fq 'actor_scope::pg_catalog.text' \
   || ! printf '%s\n' "$personal_admission_unique_index" | grep -Fq 'target_scope::pg_catalog.text'; then
    echo "migration 0130 must use fixed-width actor and target scope discriminators in its identity index" >&2
    exit 1
fi
echo "migration 0130 bounds personal-admission identity and account-deletion lookup keys without making a digest authoritative"

# Migration 0131 moves generic upload-capacity contention into the database
# authority itself.  Do not reintroduce a caller-side wait or turn a held
# ledger into a stale/no-op result: the private primitive must return 55P03
# through NOWAIT and both direct capability and implicit trigger paths must
# acquire it before legacy capacity accounting.
upload_capacity_nowait_migration="migrations/0131_upload_capacity_nowait.sql"
[ -f "$upload_capacity_nowait_migration" ] || {
    echo "upload capacity NOWAIT migration is missing: $upload_capacity_nowait_migration" >&2
    exit 1
}
for required_fragment in \
    'CREATE FUNCTION northstar_upload_require_capacity_lock()' \
    'FOR UPDATE NOWAIT;' \
    'CREATE FUNCTION guard_upload_capacity_nowait()' \
    'BEFORE INSERT OR DELETE ON upload_slots' \
    'BEFORE UPDATE OF storage_object_key,storage_stage_key ON upload_slots' \
    'BEFORE INSERT OR DELETE ON upload_storage_jobs' \
    'BEFORE INSERT OR DELETE ON upload_cleanup_queue' \
    'PERFORM northstar_upload_require_capacity_lock();' \
    'REVOKE ALL ON FUNCTION %I.northstar_upload_require_capacity_lock() FROM %I' \
    'REVOKE ALL ON FUNCTION %I.guard_upload_capacity_nowait() FROM %I'
do
    if ! grep -Fq "$required_fragment" "$upload_capacity_nowait_migration"; then
        echo "migration 0131 is missing SQL-native upload capacity NOWAIT invariant: $required_fragment" >&2
        exit 1
    fi
done
if grep -Fq "SET LOCAL lock_timeout='50ms'" "$upload_capacity_nowait_migration"; then
    echo "migration 0131 must not reintroduce a caller-side timeout as generic capacity admission" >&2
    exit 1
fi
echo "migration 0131 makes generic upload-capacity contention owner-held, NOWAIT, and owner-only"

# Migration 0132 is deliberately forward-only: 0129 is already an immutable
# history entry, so its caller-selected search_path is repaired by pinning the
# installed invoker trigger helper in whatever application schema the migrator
# selected.  Keep the security mode invoker-scoped; this graph guard is not a
# privileged database capability.
pubsub_edge_path_migration="migrations/0132_pubsub_collection_edge_path.sql"
[ -f "$pubsub_edge_path_migration" ] || {
    echo "PubSub collection-edge search-path migration is missing: $pubsub_edge_path_migration" >&2
    exit 1
}
for required_fragment in \
    'current_schema()' \
    'check_pubsub_collection_edge() SECURITY INVOKER' \
    'SET search_path TO pg_catalog, %I, pg_temp' \
    'routine.proconfig=ARRAY[expected_path]::pg_catalog.text[]' \
    'AND NOT routine.prosecdef'
do
    if ! grep -Fq "$required_fragment" "$pubsub_edge_path_migration"; then
        echo "migration 0132 is missing PubSub collection-edge path invariant: $required_fragment" >&2
        exit 1
    fi
done
pubsub_edge_path_set_call="$(awk '
  /SET search_path TO pg_catalog, %I, pg_temp/ { capture=1 }
  capture { print }
  capture && /^[[:space:]]*\);[[:space:]]*$/ { exit }
' "$pubsub_edge_path_migration")"
pubsub_edge_path_argument_count="$(printf '%s\n' "$pubsub_edge_path_set_call" \
  | grep -Ec '^[[:space:]]*migration_schema,?[[:space:]]*$')"
if [ "$pubsub_edge_path_argument_count" -ne 2 ]; then
    echo "migration 0132 must pass both schema identifiers to its two-placeholder format call" >&2
    exit 1
fi
echo "migration 0132 pins the PubSub collection-edge trigger helper as a schema-local invoker routine"

# Migration 0133 is intentionally an invoker-only trigger, not a new database
# capability.  It turns a committed durable MIX recipient INSERT/DELETE into a
# bounded schema-only wake hint.  The listener and workers must still make the
# normal fenced PostgreSQL claim, which keeps the notification channel from
# becoming either a delivery authority or a cross-schema data leak.
mix_delivery_wake_migration="migrations/0133_mix_delivery_wake_notifications.sql"
[ -f "$mix_delivery_wake_migration" ] || {
    echo "MIX delivery wake migration is missing: $mix_delivery_wake_migration" >&2
    exit 1
}
for required_fragment in \
    'CREATE FUNCTION northstar_mix_delivery_notify()' \
    'SECURITY INVOKER' \
    'SET search_path FROM CURRENT' \
    "'northstar_mix_delivery_v1'" \
    'TG_TABLE_SCHEMA' \
    'CREATE TRIGGER mix_delivery_recipients_wake' \
    'AFTER INSERT OR DELETE ON mix_delivery_recipients' \
    'FOR EACH STATEMENT EXECUTE FUNCTION northstar_mix_delivery_notify();' \
    'SECURITY INVOKER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.northstar_mix_delivery_notify() FROM PUBLIC' \
    'NOT routine.prosecdef' \
    'routine.proconfig=ARRAY[expected_path]::pg_catalog.text[]' \
    'privilege.grantee=0'
do
    if ! grep -Fq "$required_fragment" "$mix_delivery_wake_migration"; then
        echo "migration 0133 is missing MIX delivery wake invariant: $required_fragment" >&2
        exit 1
    fi
done
mix_delivery_notify_body=$(sed -n '/^CREATE FUNCTION northstar_mix_delivery_notify()/,/^\$\$;/p' "$mix_delivery_wake_migration")
if [ "$(printf '%s\n' "$mix_delivery_notify_body" | grep -Fc 'pg_catalog.pg_notify(')" -ne 1 ] \
   || [ "$(printf '%s\n' "$mix_delivery_notify_body" | grep -Fc 'TG_TABLE_SCHEMA')" -ne 1 ] \
   || [ "$(printf '%s\n' "$mix_delivery_notify_body" | grep -Fc "'northstar_mix_delivery_v1'")" -ne 1 ]; then
    echo "migration 0133 must emit exactly one schema-only MIX delivery notification" >&2
    exit 1
fi
if printf '%s\n' "$mix_delivery_notify_body" | grep -Eq '(^|[^[:alnum:]_])(NEW|OLD)[[:space:]]*\.'; then
    echo "migration 0133 notification body must not expose row data" >&2
    exit 1
fi
if grep -Fq 'SECURITY DEFINER' "$mix_delivery_wake_migration"; then
    echo "migration 0133 wake trigger must remain SECURITY INVOKER" >&2
    exit 1
fi
for required_source_fragment in \
    'MixDeliveryWakeBroker' \
    'MIX_DELIVERY_WAKE_NOTIFICATION_CHANNEL: &str = "northstar_mix_delivery_v1"' \
    'watch::Sender<u64>' \
    'pub fn subscribe_delivery_wake' \
    'accept_committed_notification' \
    'publish_listener_transition'
do
    if ! printf '%s\n' "$mix_service_production_source" | grep -F "$required_source_fragment" >/dev/null; then
        echo "MIX delivery wake broker is missing source invariant: $required_source_fragment" >&2
        exit 1
    fi
done
for required_source_fragment in \
    'let mut delivery_wake = matches!(queue, MixOutboxQueue::Delivery)' \
    'subscribe_delivery_wake()' \
    'wait_for_mix_delivery_wake(&mut delivery_wake)' \
    'claim_schedule.record_progress(tokio::time::Instant::now());'
do
    if ! grep -Fq "$required_source_fragment" crates/contexts/room/northstar-mix-xmpp/src/worker.rs; then
        echo "MIX durable delivery lane is missing lossless wake invariant: $required_source_fragment" >&2
        exit 1
    fi
done
echo "migration 0133 emits schema-only committed MIX delivery wakes and the delivery lane consumes retained typed notifications"

# Migration 0134 adds a durable, row-local route epoch to the ordered MIX
# recipient projection. A verified route can appear after claim but before a
# no-route worker clears its lease; defer and retry must compare the captured
# epoch so neither recovery delay can overwrite that committed availability.
# Keeping the epoch on the exact recipient row deliberately avoids introducing
# a new sequence-authority lock order into the completion path.
mix_delivery_route_epoch_migration="migrations/0134_mix_delivery_route_wake_generation.sql"
[ -f "$mix_delivery_route_epoch_migration" ] || {
    echo "MIX delivery route-wake epoch migration is missing: $mix_delivery_route_epoch_migration" >&2
    exit 1
}
for required_fragment in \
    'ADD COLUMN route_wake_generation BIGINT NOT NULL DEFAULT 0' \
    'CHECK (route_wake_generation >= 0)' \
    'CREATE TRIGGER mix_delivery_recipients_route_wake' \
    'AFTER UPDATE OF route_wake_generation ON mix_delivery_recipients' \
    'FOR EACH ROW' \
    'WHEN (OLD.route_wake_generation IS DISTINCT FROM NEW.route_wake_generation)' \
    'EXECUTE FUNCTION northstar_mix_delivery_notify();'
do
    if ! grep -Fq "$required_fragment" "$mix_delivery_route_epoch_migration"; then
        echo "migration 0134 is missing MIX route-wake epoch invariant: $required_fragment" >&2
        exit 1
    fi
done
if grep -Fq 'SECURITY DEFINER' "$mix_delivery_route_epoch_migration"; then
    echo "migration 0134 must reuse the invoker-only MIX wake helper" >&2
    exit 1
fi
for required_source_fragment in \
    'route_wake_generation: i64' \
    'route_wake_generation: delivery.route_wake_generation' \
    'delivery.route_wake_generation,'
do
    if ! printf '%s\n' "$mix_db_production_source" "$mix_protocol_production_source" "$mix_repository_production_source" "$mix_service_production_source" | grep -F "$required_source_fragment" >/dev/null; then
        echo "MIX route-wake epoch source invariant is missing: $required_source_fragment" >&2
        exit 1
    fi
done
# Since migration 0196 the defer, retry and wake statements run inside the
# runtime MIX delivery capabilities.
for required_fragment in \
    'WHEN recipient.route_wake_generation <> observed_wake_generation' \
    'SET route_wake_generation = recipient.route_wake_generation + 1,'
do
    if ! grep -Fq "$required_fragment" migrations/0196_mix_delivery_recipient_capabilities.sql; then
        echo "MIX route-wake epoch capability invariant is missing: $required_fragment" >&2
        exit 1
    fi
done

# Migration 0135 adds typed MIX ownership at the two resumable transport
# boundaries.  C2S and MIX sources intentionally have disjoint identities;
# accepting a bare message id here would let an old acknowledgement consume a
# recipient lease which was transferred to SM or BOSH.
mix_transport_handoff_migration="migrations/0135_mix_transport_handoffs.sql"
[ -f "$mix_transport_handoff_migration" ] || {
    echo "MIX transport hand-off migration is missing: $mix_transport_handoff_migration" >&2
    exit 1
}
for required_fragment in \
    'ADD COLUMN mix_delivery_id UUID' \
    'ADD COLUMN mix_delivery_lease_token UUID' \
    'sm_resume_stanza_mix_delivery_fk' \
    'ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED' \
    'CREATE UNIQUE INDEX sm_resume_stanza_mix_delivery_owner' \
    'CREATE TABLE mix_bosh_delivery_fences' \
    'delivery_id UUID PRIMARY KEY' \
    'lease_token UUID NOT NULL' \
    'CHECK (expires_at <= first_owned_at + INTERVAL '\''5 minutes'\'')' \
    'CREATE INDEX mix_bosh_delivery_fence_session_ack'
do
    if ! grep -Fq "$required_fragment" "$mix_transport_handoff_migration"; then
        echo "migration 0135 is missing typed MIX transport-ownership invariant: $required_fragment" >&2
        exit 1
    fi
done
if grep -Fq 'SECURITY DEFINER' "$mix_transport_handoff_migration"; then
    echo "migration 0135 must not add a broad database capability for transport ownership" >&2
    exit 1
fi
bosh_production_files=$(node scripts/lib/source-module.mjs files --production crates/edges/northstar-bosh/src/lib.rs) || {
    echo "cannot read Rust production module files: crates/edges/northstar-bosh/src/lib.rs" >&2
    exit 1
}
for required_source_fragment in \
    'transfer_mix_delivery_to_bosh(' \
    'mix_bosh_delivery_fences' \
    'checkpoint_sm_session_with_ownership_resolution' \
    'TransportOwnershipSource::Mix' \
    'BoshResponseOwnership'
do
    if ! printf '%s\n' "$mix_db_production_source" "$replay_db_production_source" "$sm_db_production_source" "$mix_service_production_source" | grep -F "$required_source_fragment" >/dev/null \
       && ! grep -Fq "$required_source_fragment" crates/contexts/session/northstar-session-application/src/replay.rs crates/contexts/session/northstar-session-application/src/sm.rs $bosh_production_files; then
        echo "MIX transport ownership source invariant is missing: $required_source_fragment" >&2
        exit 1
    fi
done
echo "migration 0135 keeps MIX leases typed and recoverable across SM and BOSH hand-offs"

# Parent session teardown cascades the SM queue.  The invoker-only BEFORE
# trigger in 0136 must first release each exact rotated MIX lease, otherwise
# a terminated resumable stream would strand an ordered recipient head until
# a lease timeout.  It is deliberately not SECURITY DEFINER: the existing
# session owner is the only authority allowed to delete the parent row.
sm_mix_teardown_migration="migrations/0136_sm_mix_teardown_release.sql"
[ -f "$sm_mix_teardown_migration" ] || {
    echo "MIX SM teardown migration is missing: $sm_mix_teardown_migration" >&2
    exit 1
}
for required_fragment in \
    'CREATE FUNCTION northstar_release_sm_session_mix_delivery_owners()' \
    'SECURITY INVOKER' \
    'BEFORE DELETE ON sm_resume_sessions' \
    'sm_resume_sessions_release_mix_delivery_owners' \
    'recipient.lease_token=stanza.mix_delivery_lease_token' \
    'SET search_path FROM CURRENT' \
    'SECURITY INVOKER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.northstar_release_sm_session_mix_delivery_owners() FROM PUBLIC' \
    'NOT routine.prosecdef'
do
    if ! grep -Fq "$required_fragment" "$sm_mix_teardown_migration"; then
        echo "migration 0136 is missing MIX SM teardown invariant: $required_fragment" >&2
        exit 1
    fi
done
if grep -Fq 'SECURITY DEFINER' "$sm_mix_teardown_migration"; then
    echo "migration 0136 teardown helper must remain SECURITY INVOKER" >&2
    exit 1
fi
echo "migration 0136 releases exact SM-owned MIX leases before parent queue cascade"

# Migration 0137 adds the third typed MIX boundary: a signed cluster command
# cannot itself own a recipient row.  The destination must first rotate that
# exact lease into a bounded database fence, then consume the fence only while
# creating its socket/SM/BOSH owner.  This keeps Redis advisory and prevents a
# lost acknowledgement from producing two active writers.
mix_cluster_handoff_migration="migrations/0137_mix_cluster_transport_handoffs.sql"
[ -f "$mix_cluster_handoff_migration" ] || {
    echo "MIX cluster hand-off migration is missing: $mix_cluster_handoff_migration" >&2
    exit 1
}
for required_fragment in \
    'CREATE TABLE mix_cluster_delivery_fences' \
    'delivery_id UUID PRIMARY KEY' \
    'lease_token UUID NOT NULL' \
    'node_id TEXT NOT NULL' \
    'request_id UUID NOT NULL' \
    'CREATE UNIQUE INDEX mix_cluster_delivery_fence_request' \
    'CHECK (expires_at <= first_owned_at + INTERVAL '\''5 minutes'\'')'
do
    if ! grep -Fq "$required_fragment" "$mix_cluster_handoff_migration"; then
        echo "migration 0137 is missing MIX cluster ownership invariant: $required_fragment" >&2
        exit 1
    fi
done
if grep -Eq 'SECURITY DEFINER|public\.' "$mix_cluster_handoff_migration"; then
    echo "migration 0137 must not use public schema or a broad database capability" >&2
    exit 1
fi
# crates/edges/northstar-cluster/src/lib.rs may be split into child module files: read its production module.
cluster_production_source=$(module_source --production crates/edges/northstar-cluster/src/lib.rs) || exit 1
for required_source_fragment in \
    'NodeDeliveryContract::DurableMix' \
    'ClusterMixHandoff' \
    'transfer_mix_delivery_to_cluster(' \
    'release_mix_cluster_delivery(' \
    'consume_mix_cluster_delivery_fence_tx' \
    'SocketFenced'
do
    if ! printf '%s\n' "$mix_db_production_source" "$mix_protocol_production_source" "$cluster_production_source" "$sm_db_production_source" "$mix_service_production_source" | grep -F "$required_source_fragment" >/dev/null \
       && ! grep -Fq "$required_source_fragment" crates/edges/northstar-c2s/src/lib.rs; then
        echo "MIX cluster ownership source invariant is missing: $required_source_fragment" >&2
        exit 1
    fi
done
echo "migration 0137 keeps remote MIX delivery typed, fenced, and recoverable before local transport hand-off"

# Migration 0136 intentionally installed a BEFORE DELETE SM trigger so an
# exact MIX lease is released before the parent-session cascade destroys the
# source queue.  The strict 0127 catalog verifier initially classified that
# reviewed trigger as unknown.  Migration 0138 must extend the exact trigger
# manifest rather than exempting it or weakening the unknown-trigger guard.
sm_mix_teardown_catalog_migration="migrations/0138_sm_mix_teardown_catalog.sql"
[ -f "$sm_mix_teardown_catalog_migration" ] || {
    echo "SM MIX teardown catalog migration is missing: $sm_mix_teardown_catalog_migration" >&2
    exit 1
}
for required_fragment in \
    'CREATE OR REPLACE FUNCTION northstar_session_capability_catalog_healthy(' \
    "('sm_resume_sessions','sm_resume_sessions_release_mix_delivery_owners'," \
    "'northstar_release_sm_session_mix_delivery_owners()',11::pg_catalog.int2," \
    'AND NOT EXISTS(SELECT 1 FROM unexpected_trigger)' \
    'pg_catalog.count(*)=8' \
    "tgenabled='O' AND tgqual IS NULL" \
    'tgnargs=0 AND pg_catalog.octet_length(tgargs)=0' \
    'tgconstraint=0 AND NOT tgdeferrable AND NOT tginitdeferred' \
    "prorettype='pg_catalog.trigger'::pg_catalog.regtype" \
    'proconfig IS NOT DISTINCT FROM ARRAY[' \
    'SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.northstar_session_capability_catalog_healthy(text) FROM PUBLIC'
do
    if ! grep -Fq "$required_fragment" "$sm_mix_teardown_catalog_migration"; then
        echo "migration 0138 is missing exact SM MIX teardown catalog invariant: $required_fragment" >&2
        exit 1
    fi
done
if grep -Fq 'public.' "$sm_mix_teardown_catalog_migration"; then
    echo "migration 0138 must remain installation-schema-local" >&2
    exit 1
fi
echo "migration 0138 makes the exact session authority manifest recognize the reviewed SM-to-MIX BEFORE DELETE hook"

# Migration 0140 fixes a multi-row release bug in the upload-capacity ledger.
# A row-level AFTER DELETE trigger sees all rows removed by the statement, so
# each physical locator could claim it released the one logical object. The
# repaired triggers must instead test the last-owner condition before each row
# disappears, while retaining the same owner-held functions and no public
# schema fallback.
upload_projection_release_migration="migrations/0140_upload_projection_release_order.sql"
[ -f "$upload_projection_release_migration" ] || {
    echo "upload projection release migration is missing: $upload_projection_release_migration" >&2
    exit 1
}
for required_fragment in \
    'BEFORE DELETE ON upload_storage_jobs' \
    'BEFORE DELETE ON upload_cleanup_queue' \
    'WHERE object_id=OLD.object_id AND id<>OLD.id' \
    'upload projection delete triggers were not converted to exact BEFORE DELETE authority' \
    'SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'
do
    if ! grep -Fq "$required_fragment" "$upload_projection_release_migration"; then
        echo "migration 0140 is missing upload projection release invariant: $required_fragment" >&2
        exit 1
    fi
done
if grep -Eq 'public\.|AFTER DELETE ON upload_storage_jobs|AFTER DELETE ON upload_cleanup_queue' "$upload_projection_release_migration"; then
    echo "migration 0140 must use installation-schema-local BEFORE DELETE accounting" >&2
    exit 1
fi
echo "migration 0140 releases a logical upload owner once across multi-row physical deletion"

# This is a source-contract guard, not an executed PostgreSQL retention proof.
# Keep the historical 0114/0138 exact-count guards above unchanged.
sm_retention_migration="migrations/0157_sm_recovery_retention.sql"
[ -f "$sm_retention_migration" ] || {
    echo "SM recovery retention migration is missing" >&2
    exit 1
}
for required_fragment in \
    'STOPPED-WRITER ROLLOUT REQUIRED: stop claim writers AND old startup binaries.' \
    'old startup reconciliation remains forbidden after' \
    'SELECT pg_catalog.pg_advisory_xact_lock(1314079572,3);' \
    'LOCK TABLE sm_resume_sessions IN ACCESS EXCLUSIVE MODE;' \
    'WHERE claim_token IS NOT NULL OR claimed_until IS NOT NULL' \
    'ADD COLUMN claim_purpose TEXT' \
    'CHECK ((claim_purpose IS NULL) = (claim_token IS NULL))' \
    "CHECK (claim_purpose IS NULL OR claim_purpose IN ('resume','teardown'))" \
    'ON sm_resume_sessions(connection_id,id);' \
    'CREATE FUNCTION northstar_session_recovery_retention(' \
    'requested_lease UUID,observed_at TIMESTAMPTZ' \
    'malformed durable SM claim purpose' \
    "THEN RETURN 'resume_claim'; END IF;" \
    "THEN RETURN 'opportunity'; END IF;" \
    "claim_token=requested_claim_token,claim_purpose='resume'," \
    "claim_token=requested_token,claim_purpose='teardown'," \
    'claim_token=NULL,claimed_until=NULL,claim_purpose=NULL,' \
    'AND (SELECT healthy FROM retention_shape)' \
    'pg_catalog.pg_get_expr(constraint_row.conbin,constraint_row.conrelid)=expected.expression' \
    "AND NOT routine.proretset AND routine.provolatile='v'" \
    'SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'
do
    if ! grep -Fq "$required_fragment" "$sm_retention_migration"; then
        echo "migration 0157 is missing SM retention source invariant: $required_fragment" >&2
        exit 1
    fi
done
if grep -Fq 'public.' "$sm_retention_migration"; then
    echo "migration 0157 must remain installation-schema-local" >&2
    exit 1
fi
if [ "$(grep -Fc "current_setting('transaction_isolation')<>'read committed'" "$sm_retention_migration")" -ne 2 ]; then
    echo "both migration 0157 cleanup capabilities must reject unchecked isolation" >&2
    exit 1
fi
sm_runtime_cleanup=$(sed -n '/^CREATE OR REPLACE FUNCTION northstar_session_cleanup_live(/,/^\$\$;/p' "$sm_retention_migration")
for required_fragment in \
    "scan_at := pg_catalog.clock_timestamp();" \
    "northstar_session_recovery_retention(lease.lease_id,scan_at)='none'" \
    'FOR UPDATE OF lease SKIP LOCKED' \
    'FOR SHARE NOWAIT;' \
    'ORDER BY stream.id FOR UPDATE NOWAIT;' \
    'EXCEPTION WHEN lock_not_available THEN' \
    'decision_at := pg_catalog.clock_timestamp();' \
    'current_binding IS DISTINCT FROM candidate' \
    "northstar_session_recovery_retention(candidate.lease_id,decision_at)<>'none'" \
    'northstar_capacity_lock_batch(entries)<>pg_catalog.cardinality(doomed)' \
    'ORDER BY counter.owner_id FOR UPDATE;' \
    'counter.owner_id IS NULL OR counter.used<expected.required' \
    'WHERE shard.used<expected.required OR shard.used>shard.capacity' \
    'AND lease.lease_until=doomed_binding.lease_until' \
    'IF affected<>1 THEN'
do
    if ! printf '%s\n' "$sm_runtime_cleanup" | grep -Fq "$required_fragment"; then
        echo "migration 0157 runtime cleanup is missing exact lock/revalidation invariant: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(printf '%s\n' "$sm_runtime_cleanup" | grep -c 'EXCEPTION WHEN')" -ne 1 ]; then
    echo "migration 0157 runtime cleanup must only catch the account/SM NOWAIT block" >&2
    exit 1
fi
sm_startup_cleanup=$(sed -n '/^CREATE OR REPLACE FUNCTION northstar_session_delete_expired_live_leases(/,/^\$\$;/p' "$sm_retention_migration")
for required_fragment in \
    'PERFORM northstar_session_capacity_reconcile_lock();' \
    'lease.lease_until<=pg_catalog.transaction_timestamp()' \
    "lease.lease_id,pg_catalog.transaction_timestamp())='none'"
do
    if ! printf '%s\n' "$sm_startup_cleanup" | grep -Fq "$required_fragment"; then
        echo "migration 0157 startup cleanup lacks trusted-time/table-lock invariant: $required_fragment" >&2
        exit 1
    fi
done
sm_activation=$(sed -n '/^CREATE OR REPLACE FUNCTION northstar_sm_activate(/,/^\$\$;/p' "$sm_retention_migration")
for required_fragment in \
    'INTO hinted_user,hinted_full_jid' \
    'SELECT lease.lease_id INTO target_lease' \
    'FOR SHARE;' \
    'stream.user_id=hinted_user AND stream.full_jid=hinted_full_jid' \
    "AND stream.claim_purpose='resume'" \
    'lease.lease_id=target_lease AND lease.connection_id=requested_connection' \
    'lease.user_id=hinted_user AND lease.full_jid=hinted_full_jid' \
    'AND lease.lease_until>clock_timestamp()'
do
    if ! printf '%s\n' "$sm_activation" | grep -Fq "$required_fragment"; then
        echo "migration 0157 activation lacks exact target-binding invariant: $required_fragment" >&2
        exit 1
    fi
done
if printf '%s\n' "$sm_activation" | grep -Eq 'stream\.expires_at[[:space:]]*>'; then
    echo "migration 0157 must preserve activation of a live Resume claim across original TTL" >&2
    exit 1
fi
for routine in northstar_sm_claim_authority northstar_session_transfer_sm; do
    if ! sed -n "/^CREATE OR REPLACE FUNCTION $routine(/,/^\$\$;/p" "$sm_retention_migration" \
        | grep -Fq "AND stream.claim_purpose='resume'"; then
        echo "migration 0157 claim authority/transfer must require Resume purpose: $routine" >&2
        exit 1
    fi
done
echo "migration 0157 source contract preserves exact recovery bindings; real SQL/clock/rollout qualification remains required"

# The capability checker above enforces byte-for-byte equality of the 0158
# replacement CREATE statement to 0157 modulo the first subquery alias fix.
# Reapply every historical runtime cleanup assertion to the final body too.
sm_cleanup_alias_migration="migrations/0158_sm_cleanup_claim_alias.sql"
[ -f "$sm_cleanup_alias_migration" ] || {
    echo "SM cleanup alias forward migration is missing" >&2
    exit 1
}
sm_runtime_cleanup=$(sed -n '/^CREATE OR REPLACE FUNCTION northstar_session_cleanup_live(/,/^\$\$;/p' "$sm_cleanup_alias_migration")
for required_fragment in \
    "scan_at := pg_catalog.clock_timestamp();" \
    "northstar_session_recovery_retention(lease.lease_id,scan_at)='none'" \
    'FOR UPDATE OF lease SKIP LOCKED' \
    'FOR SHARE NOWAIT;' \
    'ORDER BY stream.id FOR UPDATE NOWAIT;' \
    'EXCEPTION WHEN lock_not_available THEN' \
    'decision_at := pg_catalog.clock_timestamp();' \
    'current_binding IS DISTINCT FROM candidate' \
    "northstar_session_recovery_retention(candidate.lease_id,decision_at)<>'none'" \
    'northstar_capacity_lock_batch(entries)<>pg_catalog.cardinality(doomed)' \
    'ORDER BY counter.owner_id FOR UPDATE;' \
    'counter.owner_id IS NULL OR counter.used<expected.required' \
    'WHERE shard.used<expected.required OR shard.used>shard.capacity' \
    'AND lease.lease_until=doomed_binding.lease_until' \
    'IF affected<>1 THEN'
do
    if ! printf '%s\n' "$sm_runtime_cleanup" | grep -Fq "$required_fragment"; then
        echo "migration 0158 runtime cleanup is missing exact lock/revalidation invariant: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(printf '%s\n' "$sm_runtime_cleanup" | grep -c 'EXCEPTION WHEN')" -ne 1 ]; then
    echo "migration 0158 runtime cleanup must only catch the account/SM NOWAIT block" >&2
    exit 1
fi
for required_fragment in \
    "current_setting('transaction_isolation')<>'read committed'" \
    'candidate deployment_session_leases%ROWTYPE;' \
    'SELECT expired_claim.connection_id' \
    'FROM deployment_session_binding_claims expired_claim' \
    'WHERE expired_claim.expires_at<=clock_timestamp()' \
    'ORDER BY expired_claim.expires_at,expired_claim.connection_id' \
    'LIMIT LEAST(GREATEST(requested_limit,1),10000)' \
    'FOR UPDATE SKIP LOCKED' \
    'FOR candidate IN'
do
    if ! printf '%s\n' "$sm_runtime_cleanup" | grep -Fq "$required_fragment"; then
        echo "migration 0158 cleanup lost its disjoint claim alias/lease record or original bound: $required_fragment" >&2
        exit 1
    fi
done
if printf '%s\n' "$sm_runtime_cleanup" | grep -Eq 'deployment_session_binding_claims[[:space:]]+(AS[[:space:]]+)?candidate([[:space:]]|$)'; then
    echo "migration 0158 must not reuse the candidate lease record as a binding-claims alias" >&2
    exit 1
fi
echo "migration 0158 fixes only the cleanup claim alias and preserves the historical runtime authority gates"

mix_source_retractions_migration="migrations/0159_mix_source_retractions.sql"
for required_fragment in \
    'CREATE TABLE mix_source_retractions (' \
    'PRIMARY KEY (source_by, action_stanza_id)' \
    'CHECK (target_stanza_id <> action_stanza_id)' \
    'CREATE UNIQUE INDEX mix_source_retractions_first_target_key' \
    'ON mix_source_retractions (source_by, target_stanza_id)' \
    'WHERE first_for_target;' \
    'REVOKE ALL ON TABLE mix_source_retractions FROM PUBLIC;'; do
    if ! grep -Fq "$required_fragment" "$mix_source_retractions_migration"; then
        echo "migration 0159 is missing its append-only source-fence invariant: $required_fragment" >&2
        exit 1
    fi
done
if grep -Eiq '\b(REFERENCES|FOREIGN|TRIGGER|FUNCTION|PROCEDURE|DO|INSERT|UPDATE|DELETE|COPY|ALTER|TRUNCATE)\b' "$mix_source_retractions_migration"; then
    echo 'migration 0159 must add only the independent source-fence relation and index, without backfill' >&2
    exit 1
fi
outbox_generation_migration="migrations/0160_s2s_outbox_enqueue_generation.sql"
outbox_generation_sql=$(tr -s '[:space:]' ' ' < "$outbox_generation_migration")
for required_fragment in \
    'CREATE TABLE IF NOT EXISTS s2s_outbox_enqueue_generation (' \
    'singleton BOOLEAN PRIMARY KEY DEFAULT TRUE,' \
    'generation BIGINT NOT NULL DEFAULT 0,' \
    'CONSTRAINT s2s_outbox_enqueue_generation_singleton CHECK (singleton),' \
    'CONSTRAINT s2s_outbox_enqueue_generation_nonnegative CHECK (generation >= 0)' \
    'INSERT INTO s2s_outbox_enqueue_generation (singleton, generation) VALUES (TRUE, 0) ON CONFLICT (singleton) DO NOTHING;' \
    'REVOKE ALL ON TABLE s2s_outbox_enqueue_generation FROM PUBLIC;'
do
    if ! printf '%s\n' "$outbox_generation_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0160 outbox generation is missing: $required_fragment" >&2
        exit 1
    fi
done
if printf '%s\n' "$outbox_generation_sql" | grep -Eiq 'DO UPDATE|CREATE (OR REPLACE )?(CONSTRAINT )?TRIGGER'; then
    echo "migration 0160 must not reset the outbox generation or install a trigger" >&2
    exit 1
fi
echo "migration 0160 seeds a protected singleton without resetting its generation"

display_overlay_migration="migrations/0161_archive_display_overlays.sql"
display_overlay_sql=$(tr -s '[:space:]' ' ' < "$display_overlay_migration")
for required_fragment in \
    'CREATE SEQUENCE archive_display_change_seq AS BIGINT INCREMENT BY 1 START WITH 1 CACHE 1 NO CYCLE;' \
    'archive_id UUID PRIMARY KEY REFERENCES message_archive(id) ON DELETE CASCADE' \
    'message_id UUID PRIMARY KEY REFERENCES muc_messages(id) ON DELETE CASCADE' \
    'export_id UUID PRIMARY KEY REFERENCES governance_export_leases(id) ON DELETE CASCADE' \
    "change_kind IN ('personal_retraction')" \
    "change_kind IN ('muc_retraction', 'muc_moderation')" \
    "ALTER TABLE mix_source_retractions ADD COLUMN display_sequence BIGINT NOT NULL DEFAULT pg_catalog.nextval('archive_display_change_seq'::pg_catalog.regclass)" \
    'REVOKE ALL ON TABLE personal_archive_display_changes, muc_archive_display_changes, legal_hold_export_display_cutoffs FROM PUBLIC;' \
    'REVOKE ALL ON SEQUENCE archive_display_change_seq FROM PUBLIC;' \
    'WHERE id=requested_hold FOR UPDATE;' \
    'IF first_page AND released IS NULL THEN LOCK TABLE mix_source_retractions IN SHARE MODE;' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$display_overlay_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0161 display overlays are missing: $required_fragment" >&2
        exit 1
    fi
done
if grep -Eiq '^(ALTER|DROP|TRUNCATE)[[:space:]]+TABLE[[:space:]]+(message_archive|muc_messages)([[:space:]]|;)|^CREATE.*(TRIGGER|PROCEDURE)' "$display_overlay_migration"; then
    echo "migration 0161 must preserve raw archives and their guard triggers" >&2
    exit 1
fi
if [ "$(grep -Fc "DEFAULT pg_catalog.nextval('archive_display_change_seq'::pg_catalog.regclass)" "$display_overlay_migration")" -ne 3 ]; then
    echo "migration 0161 must sequence both overlays and MIX source facts" >&2
    exit 1
fi

user_row_lock_migration="migrations/0162_user_row_lock_capabilities.sql"
user_row_lock_sql=$(tr -s '[:space:]' ' ' < "$user_row_lock_migration")
for required_fragment in \
    'CREATE FUNCTION northstar_lock_user_rows_key_share(requested_users UUID[])' \
    'CREATE FUNCTION northstar_lock_user_rows_share(requested_users UUID[])' \
    'CREATE FUNCTION northstar_lock_user_rows_update(requested_users UUID[])' \
    'WHERE account.id = ANY(requested_users) ORDER BY account.id FOR KEY SHARE OF account;' \
    'WHERE account.id = ANY(requested_users) ORDER BY account.id FOR SHARE OF account;' \
    'WHERE account.id = ANY(requested_users) ORDER BY account.id FOR UPDATE OF account;' \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$user_row_lock_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0162 user row locks are missing: $required_fragment" >&2
        exit 1
    fi
done
# The capabilities only lock rows: no data change, DDL on users, or grant.
if grep -Eiq '^[[:space:]]*(INSERT|UPDATE|DELETE|TRUNCATE|GRANT|ALTER[[:space:]]+TABLE|CREATE[[:space:]]+(TABLE|TRIGGER|PROCEDURE))\b' "$user_row_lock_migration"; then
    echo "migration 0162 must only add row-lock capabilities" >&2
    exit 1
fi
if [ "$(grep -Ec '^ +FOR (KEY SHARE|SHARE|UPDATE) OF account;$' "$user_row_lock_migration")" -ne 3 ]; then
    echo "migration 0162 must take exactly one row lock per capability" >&2
    exit 1
fi
echo "migration 0162 adds read-only-account row-lock capabilities"

recipient_account_migration="migrations/0163_mix_delivery_recipient_account.sql"
recipient_account_sql=$(tr -s '[:space:]' ' ' < "$recipient_account_migration")
for required_fragment in \
    'ALTER TABLE mix_delivery_recipients ADD COLUMN recipient_local_user_id UUID NULL;' \
    'ALTER TABLE mix_delivery_dead_letters ADD COLUMN recipient_local_user_id UUID NULL;' \
    'UPDATE mix_delivery_recipients AS recipient SET recipient_local_user_id = account.id' \
    "AND split_part(event.channel_jid, '@', 2) = 'mix.' || split_part(recipient.recipient_jid, '@', 2)" \
    "AND account.username = split_part(recipient.recipient_jid, '@', 1);"
do
    if ! printf '%s\n' "$recipient_account_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0163 recipient account binding is missing: $required_fragment" >&2
        exit 1
    fi
done
# Nullable columns only: legacy and remote rows keep NULL, dead letters are
# not backfilled, and nothing is granted, dropped or constrained.
if grep -Eiq 'NOT NULL|DEFAULT|REFERENCES|^[[:space:]]*(GRANT|REVOKE|DROP|DELETE|INSERT|TRUNCATE|CREATE)\b|UPDATE[[:space:]]+mix_delivery_dead_letters' "$recipient_account_migration"; then
    echo "migration 0163 must only add nullable account columns and backfill live recipients" >&2
    exit 1
fi
echo "migration 0163 binds local MIX recipients to their account at migration time"

retraction_account_migration="migrations/0164_retraction_intent_account_incarnation.sql"
retraction_account_sql=$(tr -s '[:space:]' ' ' < "$retraction_account_migration")
for required_fragment in \
    'ALTER TABLE personal_retraction_intents ADD COLUMN sender_account_id UUID REFERENCES users(id) ON DELETE CASCADE;' \
    'WHERE id IN (SELECT id FROM sender_candidates GROUP BY id HAVING count(*) = 1)' \
    'DROP INDEX personal_retraction_intent_identity_key;' \
    'ON personal_retraction_intents(sender_account_id, action_digest) WHERE sender_account_id IS NOT NULL;' \
    'ON personal_retraction_intents(sender_bare_jid, action_digest) WHERE sender_account_id IS NULL;'
do
    if ! printf '%s\n' "$retraction_account_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0164 retraction intent account scope is missing: $required_fragment" >&2
        exit 1
    fi
done
# A nullable account column, an unambiguous backfill and the two partial
# identity indexes only: unproven rows stay address-scoped and nothing is
# granted, deleted or constrained NOT NULL.
if grep -Eiq '^[[:space:]]*(GRANT|REVOKE|DELETE|INSERT|TRUNCATE)\b|DROP[[:space:]]+(TABLE|COLUMN)|SET[[:space:]]+NOT[[:space:]]+NULL' "$retraction_account_migration"; then
    echo "migration 0164 must only add the nullable sender account and its partial indexes" >&2
    exit 1
fi
echo "migration 0164 scopes local retraction intents to the sender account"

lifecycle_floor_migration="migrations/0166_account_lifecycle_floors.sql"
lifecycle_floor_sql=$(tr -s '[:space:]' ' ' < "$lifecycle_floor_migration")
for required_fragment in \
    'DELETE FROM account_deletion_requests request USING users account WHERE account.id=request.user_id AND NOT account.is_disabled;' \
    'IF target_disabled AND requested_disabled IS FALSE AND EXISTS(SELECT 1 FROM account_deletion_requests WHERE user_id=requested_target_id) THEN RETURN -5;' \
    "IF requested_action='reenable' AND target_disabled AND EXISTS(SELECT 1 FROM account_deletion_requests WHERE user_id=requested_target_id) THEN RETURN 'pending_deletion';" \
    "USING ERRCODE='55000',CONSTRAINT='northstar_last_enabled_administrator';" \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$lifecycle_floor_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0166 lifecycle floors are missing: $required_fragment" >&2
        exit 1
    fi
done
# The self-deletion floor is race-free only behind the administrator gate,
# taken before the account row like every administrator mutation.
if ! printf '%s\n' "$lifecycle_floor_sql" | grep -Fq 'PERFORM pg_catalog.pg_advisory_xact_lock(5645368709120101); SELECT is_disabled,is_admin,auth_generation INTO disabled,administrator,current_generation FROM users WHERE id=requested_id FOR UPDATE;'; then
    echo "migration 0166 quiesce must take the administrator gate before the account row" >&2
    exit 1
fi
# Same identities, owners and grants: no new routine, table or grant.
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|ALTER[[:space:]]+TABLE|DROP)\b|CREATE[[:space:]]+(FUNCTION|TABLE|TRIGGER|PROCEDURE)\b' "$lifecycle_floor_migration"; then
    echo "migration 0166 must only replace existing lifecycle routines" >&2
    exit 1
fi
echo "migration 0166 makes deletion irreversible and keeps one enabled administrator"

mix_role_migration="migrations/0167_mix_role_account_incarnation.sql"
mix_role_sql=$(tr -s '[:space:]' ' ' < "$mix_role_migration")
for required_fragment in \
    'ALTER TABLE mix_channels ADD COLUMN owner_frozen_at TIMESTAMPTZ NULL;' \
    'ALTER TABLE mix_channel_roles ADD COLUMN local_user_id UUID NULL REFERENCES users(id) ON DELETE CASCADE;' \
    "AND channel.service_domain = 'mix.' || split_part(role.jid, '@', 2) AND account.username = split_part(role.jid, '@', 1) AND account.created_at <= role.updated_at;" \
    "AND channel.service_domain = 'mix.' || split_part(role.jid, '@', 2) AND role.local_user_id IS NULL;"
do
    if ! printf '%s\n' "$mix_role_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0167 MIX role incarnation is missing: $required_fragment" >&2
        exit 1
    fi
done
# The runtime role already reads users and writes every MIX table involved.
if grep -Eiq '^[[:space:]]*(GRANT|REVOKE|TRUNCATE|DROP)\b|CREATE[[:space:]]+(FUNCTION|TABLE|TRIGGER|PROCEDURE)\b|SET[[:space:]]+NOT[[:space:]]+NULL' "$mix_role_migration"; then
    echo "migration 0167 must only add the role account binding and the owner freeze" >&2
    exit 1
fi
echo "migration 0167 binds local MIX roles to one account incarnation"

pep_incarnation_migration="migrations/0168_pep_subscription_account_incarnation.sql"
pep_incarnation_sql=$(tr -s '[:space:]' ' ' < "$pep_incarnation_migration")
for required_fragment in \
    'ALTER TABLE pep_subscriptions ADD COLUMN subscriber_user_id UUID NULL REFERENCES users(id) ON DELETE CASCADE;' \
    'CREATE INDEX pep_subscriptions_subscriber_user_idx ON pep_subscriptions(subscriber_user_id) WHERE subscriber_user_id IS NOT NULL;'
do
    if ! printf '%s\n' "$pep_incarnation_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0168 PEP subscription incarnation is missing: $required_fragment" >&2
        exit 1
    fi
done
# The runtime role already reads users and writes pep_subscriptions.
if grep -Eiq '^[[:space:]]*(GRANT|REVOKE|TRUNCATE|DROP|UPDATE|DELETE|INSERT)\b|CREATE[[:space:]]+(FUNCTION|TABLE|TRIGGER|PROCEDURE)\b|SET[[:space:]]+NOT[[:space:]]+NULL' "$pep_incarnation_migration"; then
    echo "migration 0168 must only add the PEP subscriber account binding" >&2
    exit 1
fi
echo "migration 0168 binds local PEP subscriptions to one account incarnation"

registration_ledger_migration="migrations/0169_public_registration_admissions.sql"
registration_ledger_sql=$(tr -s '[:space:]' ' ' < "$registration_ledger_migration")
for required_fragment in \
    'CREATE TABLE public_registration_admissions ( account_id UUID PRIMARY KEY, admitted_at TIMESTAMPTZ NOT NULL );' \
    'REVOKE ALL ON TABLE public_registration_admissions FROM PUBLIC;' \
    "admission_time := pg_catalog.clock_timestamp(); DELETE FROM public_registration_admissions admission WHERE admission.admitted_at<=admission_time-INTERVAL '1 hour'; IF (SELECT pg_catalog.count(*) FROM public_registration_admissions) >= registration_rate_per_hour THEN RETURN 'rate_limited';" \
    'admission_time := pg_catalog.clock_timestamp(); IF invitation_revoked_at IS NOT NULL OR (invitation_expires_at IS NOT NULL AND invitation_expires_at<=admission_time) OR invitation_use_count>=invitation_max_uses THEN' \
    'INSERT INTO public_registration_admissions(account_id,admitted_at) VALUES(requested_id,admission_time);' \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$registration_ledger_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0169 registration ledger is missing: $required_fragment" >&2
        exit 1
    fi
done
# Admissions outlive their accounts, and only the capability writes them.
if grep -Eiq 'REFERENCES|^[[:space:]]*(GRANT|TRUNCATE|DROP)\b|CREATE[[:space:]]+(TRIGGER|PROCEDURE)\b' "$registration_ledger_migration" \
    || grep -Fq 'expires_at>pg_catalog.now()' "$registration_ledger_migration"; then
    echo "migration 0169 must keep the ledger unreferenced, ungranted and on clock time" >&2
    exit 1
fi
echo "migration 0169 records public registrations and judges invitations when held"

compromise_migration="migrations/0170_account_compromise_revocation.sql"
compromise_sql=$(tr -s '[:space:]' ' ' < "$compromise_migration")
for required_fragment in \
    'CREATE FUNCTION northstar_user_revoke_compromised_credentials_api( requested_actor_id UUID, expected_actor_generation BIGINT, requested_session_hash BYTEA, requested_target_id UUID ) RETURNS BIGINT LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'PERFORM pg_catalog.pg_advisory_xact_lock(5645368709120101); PERFORM id FROM users WHERE id=ANY(ARRAY[requested_actor_id,requested_target_id]) ORDER BY id FOR UPDATE;' \
    'AND actor.is_admin AND NOT actor.is_disabled AND session.token_hash=requested_session_hash AND session.expires_at>pg_catalog.clock_timestamp()' \
    'IF requested_actor_id=requested_target_id THEN RETURN -3; END IF;' \
    'UPDATE users SET auth_generation=auth_generation+1 WHERE id=requested_target_id;' \
    'DELETE FROM webauthn_challenges WHERE user_id=requested_target_id; DELETE FROM webauthn_credentials WHERE user_id=requested_target_id;' \
    "WHERE user_id=requested_target_id AND state IN ('preparing','prepared')" \
    "SET expires_at=LEAST(capability.expires_at, pg_catalog.clock_timestamp()+INTERVAL '24 hours')" \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$compromise_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0170 compromise revocation is missing: $required_fragment" >&2
        exit 1
    fi
done
# The password, the account flags and consumed transfers are not touched, and
# runtime gains no table privilege.
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP)\b|CREATE[[:space:]]+(TABLE|TRIGGER|PROCEDURE)\b|password_hash|is_disabled=|is_admin=' "$compromise_migration" \
    || grep -Fq "state='consumed'" "$compromise_migration"; then
    echo "migration 0170 must revoke only retained credentials and grant nothing" >&2
    exit 1
fi
echo "migration 0170 revokes a compromised account's retained credentials"

fence_migration="migrations/0171_session_live_binding_fence.sql"
fence_sql=$(tr -s '[:space:]' ' ' < "$fence_migration")
for required_fragment in \
    'CREATE FUNCTION northstar_session_check_live_binding( requested_connection UUID, requested_user UUID, requested_full_jid TEXT ) RETURNS BOOLEAN LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'PERFORM pg_catalog.pg_advisory_xact_lock( 1314079573,pg_catalog.hashtext(requested_full_jid));' \
    'AND lease_until>pg_catalog.clock_timestamp() FOR SHARE; RETURN FOUND;' \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$fence_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0171 live binding fence is missing: $required_fragment" >&2
        exit 1
    fi
done
# The fence only reads and share-locks the exact lease; it never writes a
# session table and grants nothing.
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP)\b|CREATE[[:space:]]+(TABLE|TRIGGER|PROCEDURE)\b|\b(UPDATE|INSERT|DELETE)\b|FOR[[:space:]]+(NO[[:space:]]+KEY[[:space:]]+)?UPDATE' "$fence_migration"; then
    echo "migration 0171 must stay a read-only share-lock fence" >&2
    exit 1
fi
echo "migration 0171 keeps the live binding fence read-only"

owner_active_migration="migrations/0172_upload_owner_active_admission.sql"
owner_active_sql=$(tr -s '[:space:]' ' ' < "$owner_active_migration")
for required_fragment in \
    'SELECT owner.is_disabled INTO owner_disabled FROM users owner WHERE id=requested_user_id FOR UPDATE NOWAIT;' \
    "RAISE EXCEPTION 'northstar_upload_reserve_owner_inactive' USING ERRCODE='P0001';" \
    "RAISE EXCEPTION 'upload reservation is contended; retry' USING ERRCODE='55P03';" \
    'WHERE owner.id=slot_row.user_id AND owner.is_disabled' \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$owner_active_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0172 owner-active upload admission is missing: $required_fragment" >&2
        exit 1
    fi
done
# Only the two existing capabilities are replaced; no grant or schema change.
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP)\b|CREATE[[:space:]]+(TABLE|TRIGGER|PROCEDURE)\b|ALTER[[:space:]]+TABLE\b' "$owner_active_migration"; then
    echo "migration 0172 must only replace the reserve and claim capabilities" >&2
    exit 1
fi
echo "migration 0172 refuses upload writes for disabled owners"

fast_migration="migrations/0173_fast_token_capabilities.sql"
fast_sql=$(tr -s '[:space:]' ' ' < "$fast_migration")
for required_fragment in \
    'CREATE FUNCTION northstar_fast_issue( requested_id UUID, requested_user UUID, requested_device UUID, requested_mechanism TEXT, requested_nonce BYTEA, requested_token_hash BYTEA, expected_generation BIGINT, ttl_days INTEGER, strong_reauth_max_days INTEGER, inherited_strong_auth_at TIMESTAMPTZ, inherited_chain_expires_at TIMESTAMPTZ ) RETURNS TIMESTAMPTZ LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'OR ttl_days NOT BETWEEN 1 AND 3650 OR strong_reauth_max_days NOT BETWEEN 1 AND 3650' \
    'WHERE account.id=requested_user AND account.auth_generation=expected_generation AND NOT account.is_disabled FOR SHARE;' \
    "'northstar.fast-device:' || requested_user::TEXT || ':' || requested_device::TEXT, 0));" \
    'AND token.auth_generation=expected_generation AND token.strong_auth_at=inherited_strong_auth_at AND token.chain_expires_at=inherited_chain_expires_at;' \
    'IF strong_at > issued_at OR chain_until <= issued_at THEN RETURN NULL;' \
    'LEAST(chain_until, issued_at + pg_catalog.make_interval(days => ttl_days))' \
    'ON CONFLICT (user_id, device_id, slot) DO UPDATE SET id = EXCLUDED.id,' \
    'OR rotate_within_days NOT BETWEEN 0 AND 3650 THEN' \
    'FOR UPDATE OF token;' \
    'OR expected_generation IS NULL OR presented_counter < 0 THEN RETURN FALSE;' \
    'AND ((presented_counter IS NULL AND token.last_counter < 9223372036854775807) OR (presented_counter IS NOT NULL AND token.last_counter < presented_counter));' \
    "IF token_slot='new' THEN" \
    'IF batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 10000 THEN' \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$fast_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0173 FAST capability is missing: $required_fragment" >&2
        exit 1
    fi
done
# A revoked token never returns: the only write that clears revoked_at is the
# pending-slot upsert, which installs a fresh id, nonce and digest.
if [ "$(grep -Eoi 'revoked_at[[:space:]]*=[[:space:]]*NULL' "$fast_migration" | wc -l)" -ne 1 ]; then
    echo "migration 0173 may clear revoked_at only in the pending-slot upsert" >&2
    exit 1
fi
# The capabilities grant nothing and change no schema; grant reconciliation
# removes the runtime table privileges.
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP)\b|CREATE[[:space:]]+(TABLE|TRIGGER|PROCEDURE)\b|ALTER[[:space:]]+TABLE\b' "$fast_migration"; then
    echo "migration 0173 must only add the FAST capabilities" >&2
    exit 1
fi
echo "migration 0173 moves FAST credential writes behind typed capabilities"
session_migration="migrations/0174_api_session_capabilities.sql"
session_sql=$(tr -s '[:space:]' ' ' < "$session_migration")
for required_fragment in \
    'CREATE FUNCTION northstar_api_session_create( requested_id UUID, requested_user UUID, expected_generation BIGINT, requested_token_hash BYTEA, ttl_hours INTEGER, audit_request_id UUID ) RETURNS TIMESTAMPTZ LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'OR pg_catalog.octet_length(requested_token_hash) <> 32 OR ttl_hours IS NULL OR ttl_hours NOT BETWEEN 1 AND 8760 THEN' \
    'WHERE account.id=requested_user AND account.auth_generation=expected_generation AND NOT account.is_disabled FOR SHARE;' \
    'pg_catalog.hashtextextended(requested_user::TEXT, 0));' \
    'ORDER BY kept.created_at DESC, kept.id DESC LIMIT 31' \
    "VALUES (requested_user, 'user.session.login', requested_user::TEXT, '{}'::jsonb, audit_request_id);" \
    'CREATE FUNCTION northstar_api_session_hold( requested_user UUID, requested_token_hash BYTEA, exclusive_hold BOOLEAN ) RETURNS BOOLEAN' \
    'PERFORM 1 FROM users AS account WHERE account.id=session_owner FOR SHARE;' \
    "VALUES (session_owner, 'user.session.logout', session_owner::TEXT, '{}'::jsonb, audit_request_id);" \
    'CREATE FUNCTION northstar_api_session_revoke_account(requested_user UUID) RETURNS BIGINT' \
    'CREATE FUNCTION northstar_api_session_cleanup() RETURNS BIGINT' \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$session_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0174 API session capability is missing: $required_fragment" >&2
        exit 1
    fi
done
# Every created session is audited: the creation capability has exactly one
# session INSERT and one audit INSERT, and no branch returns between them.
if [ "$(grep -Eoi 'INSERT[[:space:]]+INTO[[:space:]]+api_sessions' "$session_migration" | wc -l)" -ne 1 ] \
    || [ "$(grep -Eoi 'INSERT[[:space:]]+INTO[[:space:]]+audit_log' "$session_migration" | wc -l)" -ne 2 ]; then
    echo "migration 0174 must audit every session creation and logout" >&2
    exit 1
fi
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP)\b|CREATE[[:space:]]+(TABLE|TRIGGER|PROCEDURE)\b|ALTER[[:space:]]+TABLE\b|\bUPDATE[[:space:]]+api_sessions\b' "$session_migration"; then
    echo "migration 0174 must only add the API session capabilities" >&2
    exit 1
fi
echo "migration 0174 moves API session writes behind typed capabilities"
epoch_migration="migrations/0175_login_epoch_capabilities.sql"
epoch_sql=$(tr -s '[:space:]' ' ' < "$epoch_migration")
for required_fragment in \
    'CREATE FUNCTION northstar_login_epoch_stage( requested_user UUID, requested_device UUID, expected_generation BIGINT, requested_connection UUID, requested_operation UUID, ttl_seconds INTEGER ) RETURNS BIGINT LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'OR ttl_seconds IS NULL OR ttl_seconds NOT BETWEEN 1 AND 3600 THEN' \
    'WHERE account.id=requested_user AND account.auth_generation=expected_generation AND NOT account.is_disabled FOR SHARE;' \
    'SET allocated_epoch=allocation.allocated_epoch + 1,' \
    'CREATE FUNCTION northstar_login_epoch_publish( requested_operation UUID, requested_connection UUID, requested_user UUID, requested_device UUID, expected_generation BIGINT, allow_binding_claim BOOLEAN ) RETURNS BIGINT' \
    'WHERE account.id=requested_user FOR UPDATE OF account;' \
    'AND lease.lease_until > pg_catalog.clock_timestamp()' \
    'OR (allow_binding_claim AND EXISTS (' \
    'FOR UPDATE OF stage;' \
    'WHERE durable.epoch < EXCLUDED.epoch' \
    "RAISE EXCEPTION 'staged login epoch publication fence was lost';" \
    'CREATE FUNCTION northstar_login_epoch_stage_cleanup(batch_limit INTEGER) RETURNS BIGINT' \
    'IF batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 10000 THEN' \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$epoch_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0175 login epoch capability is missing: $required_fragment" >&2
        exit 1
    fi
done
# The published epoch only advances and the allocation sequence only grows:
# no capability may lower or delete either.
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP)\b|CREATE[[:space:]]+(TABLE|TRIGGER|PROCEDURE)\b|ALTER[[:space:]]+TABLE\b|\bUPDATE[[:space:]]+user_agent_login_epoch|DELETE[[:space:]]+FROM[[:space:]]+user_agent_login_epoch(s|_sequences)\b' "$epoch_migration"; then
    echo "migration 0175 must only add the login epoch capabilities" >&2
    exit 1
fi
echo "migration 0175 moves login epoch writes behind typed capabilities"
deletion_migration="migrations/0176_account_deletion_lease_capabilities.sql"
deletion_sql=$(tr -s '[:space:]' ' ' < "$deletion_migration")
for required_fragment in \
    'CREATE FUNCTION northstar_account_deletion_claim( requested_user UUID, requested_token UUID, lease_seconds INTEGER ) RETURNS TABLE(claimed BOOLEAN, username TEXT, attempts INTEGER) LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'OR lease_seconds IS NULL OR lease_seconds NOT BETWEEN 30 AND 3600 THEN' \
    'attempts=request.attempts + 1' \
    'CREATE FUNCTION northstar_account_deletion_renew( requested_user UUID, requested_token UUID, lease_seconds INTEGER ) RETURNS BOOLEAN' \
    'AND request.claim_until > pg_catalog.clock_timestamp(); RETURN FOUND;' \
    'CREATE FUNCTION northstar_account_deletion_claim_due( batch_limit INTEGER, requested_token UUID, lease_seconds INTEGER ) RETURNS TABLE(user_id UUID, username TEXT, attempts INTEGER)' \
    'IF batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 128' \
    'FOR UPDATE SKIP LOCKED' \
    'CREATE FUNCTION northstar_account_deletion_release( requested_user UUID, requested_token UUID, error_code TEXT ) RETURNS BOOLEAN' \
    'pg_catalog.power(2, LEAST(GREATEST(request.attempts, 1), 10))),' \
    'CREATE FUNCTION northstar_account_deletion_hold( requested_user UUID, requested_token UUID ) RETURNS BOOLEAN' \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$deletion_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0176 account deletion lease capability is missing: $required_fragment" >&2
        exit 1
    fi
done
# A pending deletion is created by quiesce and removed only by the account
# cascade: no lease capability may insert or delete a request, and only the
# claims may count an attempt.
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP)\b|CREATE[[:space:]]+(TABLE|TRIGGER|PROCEDURE)\b|ALTER[[:space:]]+TABLE\b|INSERT[[:space:]]+INTO[[:space:]]+account_deletion_requests|DELETE[[:space:]]+FROM[[:space:]]+account_deletion_requests' "$deletion_migration" \
    || [ "$(grep -Fo 'attempts=request.attempts + 1' "$deletion_migration" | wc -l)" -ne 2 ]; then
    echo "migration 0176 must only add the account deletion lease capabilities" >&2
    exit 1
fi
echo "migration 0176 moves account deletion leases behind typed capabilities"
invitation_migration="migrations/0177_invitation_capabilities.sql"
invitation_sql=$(tr -s '[:space:]' ' ' < "$invitation_migration")
for required_fragment in \
    'CREATE FUNCTION northstar_invitation_create( requested_actor UUID, requested_id UUID, requested_token_hash BYTEA, requested_label TEXT, requested_max_uses INTEGER, expires_in_hours INTEGER, audit_request_id UUID ) RETURNS BOOLEAN LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'OR pg_catalog.octet_length(requested_token_hash) <> 32' \
    "OR requested_label ~ '[\u0001-\u001f\u007f-\u009f‪-‮]'" \
    'OR requested_max_uses NOT BETWEEN 1 AND 100000' \
    'AND expires_in_hours NOT BETWEEN 1 AND 8760) THEN' \
    'AND actor.is_admin AND NOT actor.is_disabled FOR SHARE;' \
    "VALUES (requested_actor, 'admin.invitation.create', requested_id::TEXT," \
    'CREATE FUNCTION northstar_invitation_revoke( requested_actor UUID, requested_id UUID, audit_request_id UUID ) RETURNS TEXT' \
    "VALUES (requested_actor, 'admin.invitation.revoke', requested_id::TEXT," \
    'CREATE FUNCTION northstar_invitation_hold_active(requested_id UUID) RETURNS BOOLEAN' \
    'AND invitation.use_count < invitation.max_uses FOR SHARE; RETURN FOUND;' \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$invitation_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0177 invitation capability is missing: $required_fragment" >&2
        exit 1
    fi
done
# Registration consumes invitations through its own definers: these
# capabilities never delete an invitation, change its use count or limit,
# or clear a revocation.
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP)\b|CREATE[[:space:]]+(TABLE|TRIGGER|PROCEDURE)\b|ALTER[[:space:]]+TABLE\b|DELETE[[:space:]]+FROM[[:space:]]+invitation_tokens|use_count[[:space:]]*=|max_uses[[:space:]]*=|revoked_at[[:space:]]*=[[:space:]]*NULL' "$invitation_migration" \
    || [ "$(grep -Fo 'UPDATE invitation_tokens' "$invitation_migration" | wc -l)" -ne 1 ]; then
    echo "migration 0177 must only add the invitation capabilities" >&2
    exit 1
fi
echo "migration 0177 moves invitation writes behind typed capabilities"

omemo_recovery_migration="migrations/0178_omemo_recovery_capabilities.sql"
omemo_recovery_sql=$(tr -s '[:space:]' ' ' < "$omemo_recovery_migration")
for required_fragment in \
    'CREATE FUNCTION northstar_omemo_recovery_prepare( requested_user UUID, expected_generation BIGINT, requested_session_hash BYTEA, requested_transfer UUID, requested_source_device BIGINT, requested_poll_hash BYTEA ) RETURNS TEXT LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'CREATE FUNCTION northstar_omemo_recovery_seal( requested_user UUID, expected_generation BIGINT, requested_session_hash BYTEA, requested_transfer UUID, requested_package_sha256 BYTEA ) RETURNS TEXT LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'CREATE FUNCTION northstar_omemo_recovery_consume( requested_user UUID, expected_generation BIGINT, requested_session_hash BYTEA, requested_transfer UUID, requested_commitment BYTEA, requested_package_sha256 BYTEA ) RETURNS TEXT LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'CREATE FUNCTION northstar_omemo_recovery_revoke( requested_user UUID, expected_generation BIGINT, requested_session_hash BYTEA, requested_transfer UUID ) RETURNS TEXT LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'CREATE FUNCTION northstar_omemo_recovery_cleanup(batch_limit INTEGER) RETURNS BIGINT LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'OR requested_source_device NOT BETWEEN 1 AND 2147483647' \
    "PERFORM pg_catalog.pg_advisory_xact_lock( ('x' || pg_catalog.left( pg_catalog.replace(requested_transfer::TEXT, '-', ''), 16 ))::BIT(64)::BIGINT );" \
    'WHERE counter.user_id=requested_user FOR UPDATE;' \
    'ORDER BY history.generation DESC OFFSET 63' \
    "issued_at + INTERVAL '7 days' + INTERVAL '1 day'" \
    'consumed_generation := northstar_user_consume_recovery_generation( requested_user, expected_generation, requested_session_hash);' \
    'PERFORM northstar_fast_revoke_account(requested_user); PERFORM northstar_api_session_revoke_account(requested_user); PERFORM northstar_sm_expire_before_generation(requested_user, consumed_generation);' \
    'AND counter.latest_consumed_generation < transfer_generation; GET DIAGNOSTICS advanced = ROW_COUNT; IF advanced <> 1 THEN RAISE EXCEPTION' \
    "VALUES (requested_user, 'user.omemo_recovery.prepare', requested_transfer::TEXT," \
    "VALUES (requested_user, 'user.omemo_recovery.seal', requested_transfer::TEXT," \
    "VALUES (requested_user, 'user.omemo_recovery.consume', requested_transfer::TEXT," \
    "VALUES (requested_user, 'user.omemo_recovery.revoke', requested_transfer::TEXT," \
    'IF batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 10000 THEN RETURN 0; END IF;' \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$omemo_recovery_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0178 OMEMO recovery capability is missing: $required_fragment" >&2
        exit 1
    fi
done
# Every one of the four mutations relocks the account at the expected
# generation and then its live API session before it reads a transfer.
for repeated_fragment in \
    'AND account.auth_generation=expected_generation AND NOT account.is_disabled FOR UPDATE; IF NOT FOUND THEN RETURN NULL; END IF;' \
    'AND session.token_hash=requested_session_hash AND session.expires_at > pg_catalog.clock_timestamp() FOR UPDATE; IF NOT FOUND THEN RETURN NULL; END IF;'
do
    if [ "$(printf '%s\n' "$omemo_recovery_sql" | grep -Fo "$repeated_fragment" | wc -l)" -ne 4 ]; then
        echo "migration 0178 OMEMO recovery mutations must each hold: $repeated_fragment" >&2
        exit 1
    fi
done
# A consume tears authorization down only through the typed account,
# FAST, API session and stream capabilities; no capability rolls the
# counter back or reopens a transfer, and only preparation inserts and
# compaction and cleanup delete.
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP)\b|CREATE[[:space:]]+(TABLE|TRIGGER|PROCEDURE)\b|ALTER[[:space:]]+TABLE\b|UPDATE[[:space:]]+(users|api_sessions|fast_tokens|sm_)|DELETE[[:space:]]+FROM[[:space:]]+(omemo_recovery_counters|api_sessions|users)\b|state[[:space:]]*=[[:space:]]*'"'"'preparing'"'"'[[:space:]]*,' "$omemo_recovery_migration" \
    || [ "$(grep -Fo 'INSERT INTO omemo_recovery_transfers' "$omemo_recovery_migration" | wc -l)" -ne 1 ] \
    || [ "$(grep -Fo 'DELETE FROM omemo_recovery_transfers' "$omemo_recovery_migration" | wc -l)" -ne 2 ] \
    || [ "$(grep -Fo 'DELETE FROM omemo_recovery_poll_capabilities' "$omemo_recovery_migration" | wc -l)" -ne 1 ]; then
    echo "migration 0178 must only add the OMEMO recovery capabilities" >&2
    exit 1
fi
echo "migration 0178 moves OMEMO recovery writes behind typed capabilities"

push_migration="migrations/0179_push_capabilities.sql"
push_sql=$(tr -s '[:space:]' ' ' < "$push_migration")
for required_fragment in \
    'CREATE FUNCTION northstar_push_enable( requested_user UUID, expected_generation BIGINT, requested_service TEXT, requested_node TEXT, requested_options TEXT ) RETURNS TEXT LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'CREATE FUNCTION northstar_push_disable_owned( requested_user UUID, expected_generation BIGINT, requested_service TEXT, requested_node TEXT ) RETURNS BIGINT LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'CREATE FUNCTION northstar_push_disable_for_account( requested_user UUID, requested_service TEXT, requested_node TEXT ) RETURNS BIGINT LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'CREATE FUNCTION northstar_push_expire_attempts(requested_limit INTEGER) RETURNS BIGINT LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'CREATE FUNCTION northstar_push_claim(requested_user UUID) RETURNS TABLE( claimed_at TIMESTAMPTZ, pending_messages BIGINT, pending_subscriptions BIGINT, delivery_request UUID, delivery_service TEXT, delivery_node TEXT, delivery_options TEXT ) LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'CREATE FUNCTION northstar_push_mark_unroutable(requested_request UUID) RETURNS BOOLEAN LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'CREATE FUNCTION northstar_push_complete( requested_request UUID, requested_sender TEXT, requested_success BOOLEAN ) RETURNS TEXT LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    "IF enable_attempts > 30 THEN RETURN 'rate-limited'; END IF;" \
    "IF registration_count >= 16 THEN RETURN 'quota-exceeded'; END IF;" \
    "SET next_notification_at = claimed_at + INTERVAL '15 seconds'" \
    'delivery_request := pg_catalog.gen_random_uuid();' \
    "eligible.node, claimed_at + INTERVAL '300 seconds', claimed_at);" \
    "IF attempt_service <> requested_sender THEN RETURN 'sender-mismatch'; END IF;" \
    'IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 1024 THEN RETURN 0; END IF;' \
    'LIMIT requested_limit FOR UPDATE SKIP LOCKED' \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$push_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0179 push capability is missing: $required_fragment" >&2
        exit 1
    fi
done
# An owner's enable and disable hold the account at the expected
# generation; every function takes the account's push advisory lock after
# the account row, the order the adapter used.
for repeated_fragment in \
    'AND account.auth_generation=expected_generation AND NOT account.is_disabled FOR SHARE;:2' \
    'PERFORM pg_catalog.pg_advisory_xact_lock( pg_catalog.hashtextextended(requested_user::TEXT, 7) );:4' \
    'PERFORM pg_catalog.pg_advisory_xact_lock( pg_catalog.hashtextextended(attempt_user::TEXT, 7) );:2'
do
    fragment=${repeated_fragment%:*}
    expected=${repeated_fragment##*:}
    if [ "$(printf '%s\n' "$push_sql" | grep -Fo "$fragment" | wc -l)" -ne "$expected" ]; then
        echo "migration 0179 push capabilities must hold $expected times: $fragment" >&2
        exit 1
    fi
done
# Only enable and claim insert, and the functions never touch an account.
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP)\b|CREATE[[:space:]]+(TABLE|TRIGGER|PROCEDURE)\b|ALTER[[:space:]]+TABLE\b|(UPDATE|DELETE[[:space:]]+FROM)[[:space:]]+users\b' "$push_migration" \
    || [ "$(grep -Fo 'INSERT INTO push_subscriptions' "$push_migration" | wc -l)" -ne 1 ] \
    || [ "$(grep -Fo 'INSERT INTO push_delivery_attempts' "$push_migration" | wc -l)" -ne 1 ] \
    || [ "$(grep -Fo 'INSERT INTO push_enable_rate_limits' "$push_migration" | wc -l)" -ne 1 ] \
    || [ "$(grep -Fo 'DELETE FROM push_subscriptions' "$push_migration" | wc -l)" -ne 3 ] \
    || [ "$(grep -Fo 'DELETE FROM push_delivery_attempts' "$push_migration" | wc -l)" -ne 5 ]; then
    echo "migration 0179 must only add the push capabilities" >&2
    exit 1
fi
echo "migration 0179 moves push registration writes behind typed capabilities"

mam_preference_migration="migrations/0180_mam_preference_capabilities.sql"
mam_preference_sql=$(tr -s '[:space:]' ' ' < "$mam_preference_migration")
for required_fragment in \
    'CREATE FUNCTION northstar_mam_preferences_replace( requested_user UUID, requested_username TEXT, expected_generation BIGINT, requested_default TEXT, requested_always TEXT[], requested_never TEXT[] ) RETURNS BOOLEAN LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    "OR requested_default NOT IN ('always', 'never', 'roster')" \
    'OR pg_catalog.cardinality(requested_always) + pg_catalog.cardinality(requested_never) > 500 THEN RETURN NULL; END IF;' \
    'OR pg_catalog.char_length(listed_jid.jid) NOT BETWEEN 1 AND 3071' \
    'IF malformed <> 0 OR distinct_listed <> listed THEN RETURN NULL; END IF;' \
    'AND account.username=requested_username AND account.auth_generation=expected_generation AND NOT account.is_disabled FOR SHARE; IF NOT FOUND THEN RETURN FALSE; END IF;' \
    'DELETE FROM mam_preference_jids AS preference_jid WHERE preference_jid.user_id=requested_user;' \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$mam_preference_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0180 MAM preference capability is missing: $required_fragment" >&2
        exit 1
    fi
done
# The capability replaces one account's preferences and never touches an
# account or another table.
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP)\b|CREATE[[:space:]]+(TABLE|TRIGGER|PROCEDURE)\b|ALTER[[:space:]]+TABLE\b|(UPDATE|DELETE[[:space:]]+FROM)[[:space:]]+users\b' "$mam_preference_migration" \
    || [ "$(grep -Fo 'INSERT INTO mam_preferences ' "$mam_preference_migration" | wc -l)" -ne 1 ] \
    || [ "$(grep -Fo 'INSERT INTO mam_preference_jids ' "$mam_preference_migration" | wc -l)" -ne 1 ] \
    || [ "$(grep -Fo 'DELETE FROM mam_preference_jids ' "$mam_preference_migration" | wc -l)" -ne 1 ] \
    || [ "$(grep -v '^[[:space:]]*--' "$mam_preference_migration" | grep -Eo '(INSERT INTO|UPDATE|DELETE FROM) [a-z_]+' | wc -l)" -ne 3 ]; then
    echo "migration 0180 must only add the MAM preference capability" >&2
    exit 1
fi
echo "migration 0180 moves MAM preference writes behind a typed capability"
replay_lease_migration="migrations/0181_offline_replay_lease_capabilities.sql"
replay_lease_sql=$(tr -s '[:space:]' ' ' < "$replay_lease_migration")
for required_fragment in \
    'CREATE FUNCTION northstar_offline_replay_lease_acquire( requested_recipient UUID, requested_resource TEXT, requested_owner UUID, lease_seconds BIGINT ) RETURNS TABLE ( acquired_at TIMESTAMPTZ, busy_until TIMESTAMPTZ, retry_after_ms BIGINT ) LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'CREATE FUNCTION northstar_offline_replay_lease_renew( requested_recipient UUID, requested_resource TEXT, requested_owner UUID, lease_seconds BIGINT ) RETURNS BOOLEAN LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'CREATE FUNCTION northstar_offline_replay_lease_release( requested_recipient UUID, requested_resource TEXT, requested_owner UUID ) RETURNS BOOLEAN LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'OR pg_catalog.octet_length(requested_resource) NOT BETWEEN 1 AND 1023' \
    'OR lease_seconds IS NULL OR lease_seconds NOT BETWEEN 75 AND 300 THEN RETURN; END IF;' \
    'OR lease_seconds IS NULL OR lease_seconds NOT BETWEEN 75 AND 300 THEN RETURN NULL; END IF;' \
    'WHERE lease.expires_at <= observed RETURNING lease.acquired_at INTO acquired;' \
    'AND lease.owner_token = requested_owner AND lease.expires_at > pg_catalog.clock_timestamp(); RETURN FOUND;' \
    'AND lease.owner_token = requested_owner; RETURN FOUND;' \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$replay_lease_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0181 offline replay lease capability is missing: $required_fragment" >&2
        exit 1
    fi
done
# The capabilities write only the lease table: one acquisition, one renewal
# and one release.
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP)\b|CREATE[[:space:]]+(TABLE|TRIGGER|PROCEDURE)\b|ALTER[[:space:]]+TABLE\b' "$replay_lease_migration" \
    || [ "$(grep -Fo 'INSERT INTO offline_replay_leases ' "$replay_lease_migration" | wc -l)" -ne 1 ] \
    || [ "$(grep -Fo 'UPDATE offline_replay_leases ' "$replay_lease_migration" | wc -l)" -ne 1 ] \
    || [ "$(grep -Fo 'DELETE FROM offline_replay_leases ' "$replay_lease_migration" | wc -l)" -ne 1 ] \
    || [ "$(grep -v '^[[:space:]]*--' "$replay_lease_migration" | grep -Eo '(INSERT INTO|UPDATE|DELETE FROM) [a-z_]+' | wc -l)" -ne 3 ]; then
    echo "migration 0181 must only add the offline replay lease capabilities" >&2
    exit 1
fi
echo "migration 0181 moves offline replay leases behind typed capabilities"

sm_queue_migration="migrations/0182_sm_resume_queue_capabilities.sql"
sm_queue_sql=$(tr -s '[:space:]' ' ' < "$sm_queue_migration")
for required_fragment in \
    'CREATE FUNCTION northstar_sm_queue_append_suspended( requested_session UUID, requested_source UUID, requested_stanza TEXT, max_stanzas BIGINT, max_bytes BIGINT ) RETURNS BOOLEAN LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'CREATE FUNCTION northstar_sm_queue_replace( requested_session UUID, requested_connection UUID, requested_stanzas TEXT[], requested_recipients UUID[], requested_messages UUID[], requested_claims UUID[], requested_mix_deliveries UUID[], requested_mix_leases UUID[] ) RETURNS BOOLEAN LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'OR max_stanzas IS NULL OR max_stanzas NOT BETWEEN 1 AND 16384 OR max_bytes IS NULL OR max_bytes NOT BETWEEN 1 AND 67108864 THEN RETURN NULL; END IF;' \
    'outbound := northstar_sm_lock_suspended(requested_session); IF outbound IS NULL THEN RETURN FALSE; END IF;' \
    'RETURN stored = requested_stanza;' \
    'IF queued_count >= max_stanzas OR queued_bytes + pg_catalog.octet_length(requested_stanza) > max_bytes THEN RETURN FALSE; END IF;' \
    'IF NOT northstar_sm_advance_suspended( requested_session, outbound, (outbound + 1) % 4294967296 ) THEN' \
    'IF malformed <> 0 OR total_bytes > 67108864 THEN RETURN NULL; END IF;' \
    'WHERE stream.id = requested_session AND stream.connection_id = requested_connection FOR UPDATE; IF NOT FOUND THEN RETURN FALSE; END IF;' \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$sm_queue_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0182 SM resumption queue capability is missing: $required_fragment" >&2
        exit 1
    fi
done
# The capabilities write only the queue table: one suspended append, and
# one delete and one insert for a replacement.
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP)\b|CREATE[[:space:]]+(TABLE|TRIGGER|PROCEDURE)\b|ALTER[[:space:]]+TABLE\b' "$sm_queue_migration" \
    || [ "$(grep -Fo 'INSERT INTO sm_resume_stanzas ' "$sm_queue_migration" | wc -l)" -ne 2 ] \
    || [ "$(grep -Fo 'DELETE FROM sm_resume_stanzas ' "$sm_queue_migration" | wc -l)" -ne 1 ] \
    || [ "$(grep -v '^[[:space:]]*--' "$sm_queue_migration" | grep -Eo '(INSERT INTO|UPDATE|DELETE FROM) [a-z_]+' | wc -l)" -ne 3 ]; then
    echo "migration 0182 must only add the SM resumption queue capabilities" >&2
    exit 1
fi
echo "migration 0182 moves SM resumption queue writes behind typed capabilities"
bosh_fence_migration="migrations/0183_bosh_delivery_fence_capabilities.sql"
bosh_fence_sql=$(tr -s '[:space:]' ' ' < "$bosh_fence_migration")
for required_fragment in \
    'CREATE FUNCTION northstar_bosh_fence_bind( requested_session UUID, requested_rid BIGINT, requested_recipient UUID, requested_message UUID, requested_claim UUID, ttl_seconds BIGINT ) RETURNS TEXT LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'CREATE FUNCTION northstar_bosh_fences_lock_session(requested_session UUID) RETURNS TABLE (message_id UUID, response_rid BIGINT, active BOOLEAN) LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'CREATE FUNCTION northstar_bosh_fences_renew( requested_session UUID, ttl_seconds BIGINT ) RETURNS BIGINT LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'CREATE FUNCTION northstar_bosh_fence_acknowledge( requested_session UUID, requested_rid BIGINT, requested_recipient UUID, requested_message UUID ) RETURNS BOOLEAN LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'CREATE FUNCTION northstar_bosh_fences_release(requested_session UUID) RETURNS BIGINT LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'CREATE FUNCTION northstar_bosh_fences_expire(requested_recipient UUID) RETURNS BIGINT LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'OR ttl_seconds IS NULL OR ttl_seconds NOT BETWEEN 1 AND 300 THEN RETURN NULL; END IF;' \
    'IF stored_claim IS DISTINCT FROM requested_claim THEN RETURN '"'"'superseded'"'"'; END IF;' \
    'AND fence.expires_at > pg_catalog.clock_timestamp() AND fence.first_owned_at > pg_catalog.clock_timestamp() - INTERVAL '"'"'5 minutes'"'"'; GET DIAGNOSTICS renewed = ROW_COUNT;' \
    'AND fence.response_rid <= requested_rid AND fence.expires_at > pg_catalog.clock_timestamp() FOR UPDATE;' \
    'FOR UPDATE OF message SKIP LOCKED LIMIT 256' \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$bosh_fence_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0183 BOSH delivery fence capability is missing: $required_fragment" >&2
        exit 1
    fi
done
# The capabilities write the fence table (one insertion, two renewals and
# three removals) and the spooled message only to consume the bound claim
# and the acknowledged message.
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP)\b|CREATE[[:space:]]+(TABLE|TRIGGER|PROCEDURE)\b|ALTER[[:space:]]+TABLE\b' "$bosh_fence_migration" \
    || [ "$(grep -Fo 'INSERT INTO bosh_delivery_fences ' "$bosh_fence_migration" | wc -l)" -ne 1 ] \
    || [ "$(grep -Fo 'UPDATE bosh_delivery_fences ' "$bosh_fence_migration" | wc -l)" -ne 2 ] \
    || [ "$(grep -Fo 'DELETE FROM bosh_delivery_fences ' "$bosh_fence_migration" | wc -l)" -ne 3 ] \
    || [ "$(grep -Fo 'UPDATE offline_messages ' "$bosh_fence_migration" | wc -l)" -ne 1 ] \
    || [ "$(grep -Fo 'DELETE FROM offline_messages ' "$bosh_fence_migration" | wc -l)" -ne 1 ] \
    || [ "$(grep -v '^[[:space:]]*--' "$bosh_fence_migration" | grep -Eo '(INSERT INTO|UPDATE|DELETE FROM) [a-z_]+' | wc -l)" -ne 8 ]; then
    echo "migration 0183 must only add the BOSH delivery fence capabilities" >&2
    exit 1
fi
echo "migration 0183 moves BOSH delivery fences behind typed capabilities"
ledger_trigger_migration="migrations/0184_admission_ledger_trigger_definers.sql"
ledger_trigger_sql=$(tr -s '[:space:]' ' ' < "$ledger_trigger_migration")
for required_fragment in \
    "'release_offline_message_admission_capacity()', 'detach_delivered_offline_message_admission()', 'preserve_personal_message_archive_identity()', 'preserve_personal_message_delivery_identity()', 'preserve_personal_message_s2s_identity()' ] LOOP" \
    "'ALTER FUNCTION %I.%s RESET ALL', migration_schema, routine_signature" \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp', migration_schema, routine_signature, migration_schema" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC', migration_schema, routine_signature" \
    "AND routine.prorettype = 'pg_catalog.trigger'::pg_catalog.regtype AND routine.prosecdef"
do
    if ! printf '%s\n' "$ledger_trigger_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0184 admission ledger trigger definer is missing: $required_fragment" >&2
        exit 1
    fi
done
# The migration only changes the five trigger functions' security and path;
# their bodies and triggers stay as 0079-0098 left them.
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP)\b|CREATE[[:space:]]+(OR[[:space:]]+REPLACE[[:space:]]+)?(TABLE|TRIGGER|PROCEDURE|FUNCTION)\b|ALTER[[:space:]]+TABLE\b' "$ledger_trigger_migration" \
    || [ "$(grep -v '^[[:space:]]*--' "$ledger_trigger_migration" | grep -Eo '(INSERT INTO|UPDATE|DELETE FROM) [a-z_]+' | wc -l)" -ne 0 ]; then
    echo "migration 0184 must only pin the admission ledger trigger definers" >&2
    exit 1
fi
echo "migration 0184 runs the admission ledger triggers as private definers"
offline_admission_migration="migrations/0185_offline_message_admission_capabilities.sql"
offline_admission_sql=$(tr -s '[:space:]' ' ' < "$offline_admission_migration")
for required_fragment in \
    'CREATE FUNCTION northstar_offline_admission_lock(requested_identity BYTEA) RETURNS TABLE (recipient_id UUID, payload_key_id TEXT, payload_mac BYTEA) LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'CREATE FUNCTION northstar_offline_admission_reserve( requested_identity BYTEA, requested_key_id TEXT, requested_recipient UUID, requested_message UUID, requested_mac BYTEA, ttl_days BIGINT ) RETURNS TEXT LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'CREATE FUNCTION northstar_offline_admissions_expire(batch_limit BIGINT) RETURNS BIGINT LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'OR ttl_days IS NULL OR ttl_days NOT BETWEEN 0 AND 3650 THEN RETURN NULL; END IF;' \
    'WHERE message.id = requested_message AND message.recipient_id = requested_recipient FOR UPDATE;' \
    'LIMIT 128 FOR UPDATE SKIP LOCKED' \
    'IF recipient_active >= 4096 THEN RETURN '"'"'quota'"'"'; END IF;' \
    'AND capacity.active_records < 32768;' \
    'IF batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 1000 THEN RETURN NULL; END IF;' \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$offline_admission_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0185 offline message admission capability is missing: $required_fragment" >&2
        exit 1
    fi
done
# The capabilities insert one admission, take one capacity slot and remove
# expired admissions in three places; the capacity triggers free the slots.
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP)\b|CREATE[[:space:]]+(TABLE|TRIGGER|PROCEDURE)\b|ALTER[[:space:]]+TABLE\b' "$offline_admission_migration" \
    || [ "$(grep -Fo 'INSERT INTO offline_message_admissions ' "$offline_admission_migration" | wc -l)" -ne 1 ] \
    || [ "$(grep -Fo 'UPDATE offline_message_admission_capacity ' "$offline_admission_migration" | wc -l)" -ne 1 ] \
    || [ "$(grep -Fo 'DELETE FROM offline_message_admissions ' "$offline_admission_migration" | wc -l)" -ne 3 ] \
    || [ "$(grep -v '^[[:space:]]*--' "$offline_admission_migration" | grep -Eo '(INSERT INTO|UPDATE|DELETE FROM) [a-z_]+' | wc -l)" -ne 5 ]; then
    echo "migration 0185 must only add the offline message admission capabilities" >&2
    exit 1
fi
echo "migration 0185 moves offline message admissions behind typed capabilities"
lease_instant_migration="migrations/0186_offline_replay_lease_renew_instant.sql"
lease_instant_sql=$(tr -s '[:space:]' ' ' < "$lease_instant_migration")
for required_fragment in \
    'CREATE OR REPLACE FUNCTION northstar_offline_replay_lease_renew( requested_recipient UUID, requested_resource TEXT, requested_owner UUID, lease_seconds BIGINT ) RETURNS BOOLEAN LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'renewed_at_instant := pg_catalog.clock_timestamp();' \
    'SET renewed_at = renewed_at_instant, expires_at = renewed_at_instant + lease_seconds * INTERVAL '"'"'1 second'"'"'' \
    'AND lease.expires_at > renewed_at_instant;' \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$lease_instant_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0186 offline replay lease renewal is missing: $required_fragment" >&2
        exit 1
    fi
done
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP)\b|CREATE[[:space:]]+(TABLE|TRIGGER|PROCEDURE)\b|ALTER[[:space:]]+TABLE\b' "$lease_instant_migration" \
    || [ "$(grep -v '^[[:space:]]*--' "$lease_instant_migration" | grep -Fo 'clock_timestamp()' | wc -l)" -ne 1 ] \
    || [ "$(grep -v '^[[:space:]]*--' "$lease_instant_migration" | grep -Eo '(INSERT INTO|UPDATE|DELETE FROM) [a-z_]+' | wc -l)" -ne 1 ]; then
    echo "migration 0186 must only replace the offline replay lease renewal" >&2
    exit 1
fi
echo "migration 0186 renews an offline replay lease at one instant"
personal_admission_migration="migrations/0187_personal_message_admission_capabilities.sql"
personal_admission_sql=$(tr -s '[:space:]' ' ' < "$personal_admission_migration")
for required_fragment in \
    'CREATE FUNCTION northstar_personal_admission_claim( requested_id UUID, requested_kind TEXT, requested_actor_raw TEXT, requested_actor TEXT, requested_target TEXT, requested_value TEXT, requested_digest BYTEA, requested_key_id TEXT, requested_mac BYTEA, requested_sender_archive UUID, requested_recipient_archive UUID, requested_offline_message UUID, requested_s2s_outbox UUID ) RETURNS TABLE (' \
    ') LANGUAGE plpgsql VOLATILE SECURITY DEFINER AS $northstar_personal_admission_claim$' \
    'CREATE FUNCTION northstar_personal_admission_upgrade_legacy( requested_id UUID, requested_legacy_digest BYTEA, requested_key_id TEXT, requested_mac BYTEA ) RETURNS BOOLEAN LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'CREATE FUNCTION northstar_personal_admissions_release_account( requested_user UUID, requested_account TEXT, admin_claim_token TEXT, admin_actor UUID, admin_actor_username TEXT, admin_generation BIGINT, admin_target_digest BYTEA ) RETURNS BOOLEAN LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'CREATE FUNCTION northstar_personal_admissions_expire( requested_cutoff TIMESTAMPTZ, batch_limit BIGINT ) RETURNS BIGINT LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'OR requested_key_id !~ '"'"'^[A-Za-z0-9_-]{16}$'"'"'' \
    'AND requested_offline_message IS NULL AND requested_s2s_outbox IS NULL) THEN RETURN; END IF;' \
    'DO NOTHING RETURNING admission.id INTO inserted_id;' \
    'AND admission.payload_digest = requested_legacy_digest;' \
    'IF NOT locked_disabled OR NOT EXISTS ( SELECT 1 FROM account_deletion_requests request WHERE request.user_id = requested_user ) THEN RETURN FALSE;' \
    ''"'"'http://jabber.org/protocol/admin#delete-user'"'"',admin_target_digest);' \
    'AND effect.kind = '"'"'account_generation'"'"' AND effect.user_id = requested_user AND effect.bare_jid = requested_account;' \
    'ORDER BY admission.id FOR UPDATE )' \
    'pg_catalog.clock_timestamp() - INTERVAL '"'"'720 hours'"'"'' \
    'OR batch_limit NOT BETWEEN 1 AND 10000 THEN RETURN NULL;' \
    'LIMIT batch_limit FOR UPDATE SKIP LOCKED' \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$personal_admission_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0187 personal message admission capability is missing: $required_fragment" >&2
        exit 1
    fi
done
# The capabilities insert one admission, upgrade one legacy authenticator and
# remove admissions for an account deletion and for retention.
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP)\b|CREATE[[:space:]]+(TABLE|TRIGGER|PROCEDURE)\b|ALTER[[:space:]]+TABLE\b' "$personal_admission_migration" \
    || [ "$(grep -Fo 'INSERT INTO personal_message_admissions ' "$personal_admission_migration" | wc -l)" -ne 1 ] \
    || [ "$(grep -Fo 'UPDATE personal_message_admissions ' "$personal_admission_migration" | wc -l)" -ne 1 ] \
    || [ "$(grep -Fo 'DELETE FROM personal_message_admissions ' "$personal_admission_migration" | wc -l)" -ne 2 ] \
    || [ "$(grep -v '^[[:space:]]*--' "$personal_admission_migration" | grep -Eo '(INSERT INTO|UPDATE|DELETE FROM) [a-z_]+' | wc -l)" -ne 4 ]; then
    echo "migration 0187 must only add the personal message admission capabilities" >&2
    exit 1
fi
echo "migration 0187 moves personal message admissions behind typed capabilities"
service_delivery_migration="migrations/0188_admin_service_message_delivery_capabilities.sql"
service_delivery_sql=$(tr -s '[:space:]' ' ' < "$service_delivery_migration")
for required_fragment in \
    'CREATE FUNCTION northstar_admin_service_messages_claim( requested_user UUID, expected_generation BIGINT ) RETURNS TABLE ( message_kind TEXT, message_body TEXT, message_revision UUID, message_date DATE, message_claim UUID ) LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'AND NOT account.is_disabled AND account.auth_generation = expected_generation; IF NOT FOUND THEN RETURN; END IF;' \
    'pg_catalog.statement_timestamp() + INTERVAL '"'"'30 seconds'"'"'' \
    'ON CONFLICT (kind,revision,user_id,delivery_date) DO UPDATE' \
    'WHERE delivery.delivered_at IS NULL AND delivery.claim_expires_at <= pg_catalog.statement_timestamp()' \
    '< pg_catalog.clock_timestamp() - INTERVAL '"'"'90 days'"'"'' \
    'LIMIT 1000 FOR UPDATE SKIP LOCKED' \
    'CREATE FUNCTION northstar_admin_service_message_complete( requested_kind TEXT, requested_revision UUID, requested_user UUID, requested_date DATE, requested_claim UUID ) RETURNS BOOLEAN LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'AND delivery.claim_id = requested_claim AND delivery.delivered_at IS NULL; RETURN FOUND;' \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$service_delivery_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0188 service message delivery capability is missing: $required_fragment" >&2
        exit 1
    fi
done
# The claim inserts a welcome or a message-of-the-day lease, reclaims an
# expired welcome lease and purges old deliveries; completion marks one
# delivery.
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP)\b|CREATE[[:space:]]+(TABLE|TRIGGER|PROCEDURE)\b|ALTER[[:space:]]+TABLE\b' "$service_delivery_migration" \
    || [ "$(grep -Eo 'INSERT INTO admin_service_message_deliveries([^a-z_]|$)' "$service_delivery_migration" | wc -l)" -ne 2 ] \
    || [ "$(grep -Eo 'UPDATE admin_service_message_deliveries([^a-z_]|$)' "$service_delivery_migration" | wc -l)" -ne 2 ] \
    || [ "$(grep -Eo 'DELETE FROM admin_service_message_deliveries([^a-z_]|$)' "$service_delivery_migration" | wc -l)" -ne 1 ] \
    || [ "$(grep -v '^[[:space:]]*--' "$service_delivery_migration" | grep -Eo '(INSERT INTO|UPDATE|DELETE FROM) [a-z_]+' | wc -l)" -ne 5 ]; then
    echo "migration 0188 must only add the service message delivery capabilities" >&2
    exit 1
fi
echo "migration 0188 moves service message deliveries behind typed capabilities"
service_claim_cutoff_migration="migrations/0189_admin_service_message_claim_purge_index.sql"
service_claim_cutoff_sql=$(tr -s '[:space:]' ' ' < "$service_claim_cutoff_migration")
for required_fragment in \
    'CREATE INDEX IF NOT EXISTS admin_service_message_deliveries_motd_retention_idx ON admin_service_message_deliveries (COALESCE(delivered_at, claim_expires_at)) WHERE kind = '"'"'motd'"'"';' \
    'CREATE OR REPLACE FUNCTION northstar_admin_service_messages_claim( requested_user UUID, expected_generation BIGINT ) RETURNS TABLE ( message_kind TEXT, message_body TEXT, message_revision UUID, message_date DATE, message_claim UUID ) LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'AND NOT account.is_disabled AND account.auth_generation = expected_generation; IF NOT FOUND THEN RETURN; END IF;' \
    'purge_cutoff := pg_catalog.clock_timestamp() - INTERVAL '"'"'90 days'"'"';' \
    'AND COALESCE(delivery.delivered_at,delivery.claim_expires_at) < purge_cutoff' \
    'LIMIT 1000 FOR UPDATE SKIP LOCKED' \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$service_claim_cutoff_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0189 service message claim purge index is missing: $required_fragment" >&2
        exit 1
    fi
done
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP)\b|CREATE[[:space:]]+(TABLE|TRIGGER|PROCEDURE)\b|ALTER[[:space:]]+TABLE\b' "$service_claim_cutoff_migration" \
    || [ "$(grep -v '^[[:space:]]*--' "$service_claim_cutoff_migration" | grep -Eo '(INSERT INTO|UPDATE|DELETE FROM) [a-z_]+' | wc -l)" -ne 4 ]; then
    echo "migration 0189 must only replace the service message claim and add its purge index" >&2
    exit 1
fi
echo "migration 0189 purges old service message deliveries through a partial index"
foreign_key_index_migration="migrations/0190_foreign_key_referencing_indexes.sql"
foreign_key_index_sql=$(tr -s '[:space:]' ' ' < "$foreign_key_index_migration")
for required_fragment in \
    'CREATE INDEX IF NOT EXISTS personal_retraction_intents_s2s_outbox_idx ON personal_retraction_intents (s2s_outbox_id) WHERE s2s_outbox_id IS NOT NULL;' \
    'CREATE INDEX IF NOT EXISTS admin_service_message_deliveries_user_idx ON admin_service_message_deliveries (user_id);' \
    'CREATE INDEX IF NOT EXISTS deployment_session_binding_claims_user_idx ON deployment_session_binding_claims (user_id);' \
    'CREATE INDEX IF NOT EXISTS direct_spool_wake_outbox_recipient_idx ON direct_spool_wake_outbox (recipient_id);' \
    'CREATE INDEX IF NOT EXISTS push_delivery_attempts_subscription_idx ON push_delivery_attempts (user_id, service_jid, node);'
do
    if ! printf '%s\n' "$foreign_key_index_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0190 foreign key index is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -v '^[[:space:]]*--' "$foreign_key_index_migration" | grep -Ec '[^[:space:]]')" -ne "$(grep -v '^[[:space:]]*--' "$foreign_key_index_migration" | grep -Ec '^(CREATE INDEX IF NOT EXISTS [a-z0-9_]+|    (ON|WHERE) [A-Za-z0-9_ (),]+;?)$')" ]; then
    echo "migration 0190 must only add foreign key indexes" >&2
    exit 1
fi
echo "migration 0190 indexes the referencing side of five foreign keys"
redundant_index_migration="migrations/0191_drop_redundant_message_indexes.sql"
redundant_index_statements=$(grep -v '^[[:space:]]*--' "$redundant_index_migration" | grep -E '[^[:space:]]')
expected_redundant_index_statements='DROP INDEX IF EXISTS message_archive_owner_retention_v2_idx;
DROP INDEX IF EXISTS message_archive_owner_time_idx;
DROP INDEX IF EXISTS message_archive_owner_peer_idx;
DROP INDEX IF EXISTS idx_muc_messages_room_sender_created_id;
DROP INDEX IF EXISTS offline_messages_recipient_idx;
DROP INDEX IF EXISTS offline_messages_recipient_retention_v2_idx;'
if [ "$redundant_index_statements" != "$expected_redundant_index_statements" ]; then
    echo "migration 0191 must only drop the six redundant message indexes" >&2
    exit 1
fi
echo "migration 0191 drops six message indexes that other indexes already serve"
pep_bare_index_migration="migrations/0192_pep_subscriber_bare_index.sql"
pep_bare_index_statements=$(grep -v '^[[:space:]]*--' "$pep_bare_index_migration" | grep -E '[^[:space:]]')
expected_pep_bare_index_statements='CREATE INDEX IF NOT EXISTS pep_subscriptions_subscriber_bare_idx
    ON pep_subscriptions (split_part(subscriber_jid, '"'"'/'"'"', 1));'
if [ "$pep_bare_index_statements" != "$expected_pep_bare_index_statements" ]; then
    echo "migration 0192 must only index the bare PEP subscriber JID" >&2
    exit 1
fi
echo "migration 0192 indexes the bare PEP subscriber JID"
outbox_usage_migration="migrations/0193_s2s_outbox_usage_counters.sql"
outbox_usage_sql=$(tr -s '[:space:]' ' ' < "$outbox_usage_migration")
for required_fragment in \
    'LOCK TABLE s2s_outbox IN SHARE ROW EXCLUSIVE MODE;' \
    'REVOKE ALL ON TABLE s2s_outbox_usage FROM PUBLIC;' \
    'REVOKE ALL ON TABLE s2s_outbox_usage_deltas FROM PUBLIC;' \
    'CREATE FUNCTION record_s2s_outbox_usage() RETURNS TRIGGER LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'AFTER INSERT ON s2s_outbox REFERENCING NEW TABLE AS s2s_outbox_added_rows FOR EACH STATEMENT' \
    'AFTER DELETE ON s2s_outbox REFERENCING OLD TABLE AS s2s_outbox_removed_rows FOR EACH STATEMENT' \
    'AFTER UPDATE OF target_domain, stanza ON s2s_outbox FOR EACH ROW' \
    'AFTER TRUNCATE ON s2s_outbox FOR EACH STATEMENT' \
    'CREATE FUNCTION northstar_s2s_outbox_usage( requested_domain TEXT ) RETURNS TABLE ( global_rows BIGINT, global_bytes BIGINT, domain_rows BIGINT, domain_bytes BIGINT ) LANGUAGE plpgsql VOLATILE SECURITY DEFINER' \
    'PERFORM pg_catalog.pg_advisory_xact_lock(5643946233636541780); WITH folded AS ( DELETE FROM s2s_outbox_usage_deltas' \
    "'record_s2s_outbox_usage()', 'northstar_s2s_outbox_usage(text)' ] LOOP" \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$outbox_usage_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0193 S2S outbox usage counter is missing: $required_fragment" >&2
        exit 1
    fi
done
# The migration adds the two usage tables, their trigger and fold routines
# and the backfill; it neither grants nor drops anything.
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP)\b|ALTER[[:space:]]+TABLE\b' "$outbox_usage_migration" \
    || [ "$(grep -c '^CREATE TABLE ' "$outbox_usage_migration")" -ne 2 ] \
    || [ "$(grep -c '^CREATE TRIGGER ' "$outbox_usage_migration")" -ne 4 ]; then
    echo "migration 0193 must only add the S2S outbox usage counters" >&2
    exit 1
fi
echo "migration 0193 keeps S2S outbox usage in counters"
retraction_capability_migration="migrations/0194_personal_retraction_capabilities.sql"
retraction_capability_sql=$(tr -s '[:space:]' ' ' < "$retraction_capability_migration")
for required_fragment in \
    'CREATE FUNCTION northstar_personal_retraction_intent_record(' \
    'CREATE FUNCTION northstar_personal_retraction_intent_lock(' \
    'CREATE FUNCTION northstar_personal_retraction_projections_lock(' \
    'CREATE FUNCTION northstar_personal_retraction_intent_upgrade_legacy(' \
    'CREATE FUNCTION northstar_personal_retraction_projections_record(' \
    'CREATE FUNCTION northstar_personal_retraction_intent_bind_c2s(' \
    'CREATE FUNCTION northstar_personal_retraction_intent_bind_s2s(' \
    'CREATE FUNCTION northstar_personal_retraction_intents_expire(' \
    'OR pg_catalog.cardinality(requested_owners) NOT BETWEEN 1 AND 2' \
    'AND intent.c2s_delivery_requested AND intent.c2s_delivery_id IS NULL;' \
    'AND intent.outbound_requested AND intent.s2s_outbox_id IS NULL;' \
    'IF requested_limit IS NULL OR requested_limit NOT BETWEEN 1 AND 10000 THEN' \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$retraction_capability_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0194 personal retraction capability is missing: $required_fragment" >&2
        exit 1
    fi
done
# The migration only adds the eight capabilities; the runtime table grants
# narrow through the grant script, never through the migration.
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$retraction_capability_migration" \
    || [ "$(grep -c '^CREATE FUNCTION ' "$retraction_capability_migration")" -ne 8 ]; then
    echo "migration 0194 must only add the personal retraction capabilities" >&2
    exit 1
fi
echo "migration 0194 moves personal retraction writes behind capabilities"
nick_key_migration="migrations/0195_muc_nick_comparison_keys.sql"
nick_key_sql=$(grep -v '^[[:space:]]*--' "$nick_key_migration" | tr -s '[:space:]' ' ')
for required_fragment in \
    'ALTER TABLE muc_affiliations ADD COLUMN reserved_nick_key BYTEA,' \
    'ALTER TABLE muc_external_affiliations ADD COLUMN reserved_nick_key BYTEA,' \
    'ALTER TABLE cluster_muc_occupancies ADD COLUMN nick_key BYTEA,' \
    'CREATE UNIQUE INDEX muc_affiliations_reserved_nick_key_idx ON muc_affiliations (room_id, reserved_nick_key) WHERE reserved_nick IS NOT NULL;' \
    'CREATE UNIQUE INDEX muc_external_affiliations_reserved_nick_key_idx ON muc_external_affiliations (room_id, reserved_nick_key) WHERE reserved_nick IS NOT NULL;' \
    "CREATE UNIQUE INDEX cluster_muc_live_nick_key_unique ON cluster_muc_occupancies (room_id, nick_key) WHERE state IN ('active', 'suspended');"
do
    if ! printf '%s\n' "$nick_key_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0195 MUC nickname key is missing: $required_fragment" >&2
        exit 1
    fi
done
# Keys are computed by the server, never by a SQL function or trigger, and the
# migration changes no grant.
if grep -Eiq '^[[:space:]]*(GRANT|REVOKE|TRUNCATE|DROP|UPDATE|INSERT|DELETE|CREATE[[:space:]]+(TABLE|TRIGGER|FUNCTION))\b' "$nick_key_migration"; then
    echo "migration 0195 must only add MUC nickname comparison keys" >&2
    exit 1
fi
echo "migration 0195 adds MUC nickname comparison keys"
mix_capability_migration="migrations/0196_mix_delivery_recipient_capabilities.sql"
mix_capability_sql=$(tr -s '[:space:]' ' ' < "$mix_capability_migration")
for required_fragment in \
    'CREATE FUNCTION northstar_mix_delivery_recipients_insert(' \
    'CREATE FUNCTION northstar_mix_delivery_lock(' \
    'CREATE FUNCTION northstar_mix_delivery_remove(' \
    'CREATE FUNCTION northstar_mix_delivery_renew(' \
    'CREATE FUNCTION northstar_mix_delivery_rotate(' \
    'CREATE FUNCTION northstar_mix_delivery_release(' \
    'CREATE FUNCTION northstar_mix_delivery_retry(' \
    'CREATE FUNCTION northstar_mix_delivery_defer(' \
    'CREATE FUNCTION northstar_mix_delivery_wake(' \
    'CREATE FUNCTION northstar_mix_delivery_claim(' \
    'CREATE FUNCTION northstar_mix_delivery_lease_expired(' \
    'CREATE FUNCTION northstar_mix_bosh_fence_lock(' \
    'CREATE FUNCTION northstar_mix_bosh_fence_create(' \
    'CREATE FUNCTION northstar_mix_bosh_fence_bind(' \
    'CREATE FUNCTION northstar_mix_bosh_fence_remove_expired(' \
    'CREATE FUNCTION northstar_mix_bosh_fence_release(' \
    'CREATE FUNCTION northstar_mix_bosh_fences_lock_session(' \
    'CREATE FUNCTION northstar_mix_bosh_fences_renew(' \
    'OR authority.next_sequence IS DISTINCT FROM supplied.sequence + 1' \
    'OR replacement_token IS NULL OR replacement_token = requested_token' \
    'AND recipient.attempt_count = requested_attempt - 1;' \
    'AND (fence.response_rid IS NULL OR fence.response_rid = requested_rid);' \
    'AND fence.expires_at <= pg_catalog.clock_timestamp();' \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$mix_capability_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0196 MIX delivery capability is missing: $required_fragment" >&2
        exit 1
    fi
done
# The migration only adds the eighteen capabilities; the runtime table grants
# narrow through the grant script, never through the migration.
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$mix_capability_migration" \
    || [ "$(grep -c '^CREATE FUNCTION ' "$mix_capability_migration")" -ne 18 ]; then
    echo "migration 0196 must only add the MIX delivery recipient capabilities" >&2
    exit 1
fi
echo "migration 0196 moves MIX delivery recipient writes behind capabilities"
offline_capability_migration="migrations/0197_offline_message_capabilities.sql"
offline_capability_sql=$(tr -s '[:space:]' ' ' < "$offline_capability_migration")
for required_fragment in \
    'CREATE FUNCTION northstar_offline_message_store(' \
    'CREATE FUNCTION northstar_offline_message_expire_recipient(' \
    'CREATE FUNCTION northstar_offline_message_reserve_live(' \
    'CREATE FUNCTION northstar_offline_message_release(' \
    'CREATE FUNCTION northstar_offline_message_claim_page(' \
    'CREATE FUNCTION northstar_offline_message_renew_claims(' \
    'CREATE FUNCTION northstar_offline_message_release_claims(' \
    'CREATE FUNCTION northstar_offline_message_lock(' \
    'CREATE FUNCTION northstar_offline_message_lock_nowait(' \
    'CREATE FUNCTION northstar_offline_message_lock_claimed(' \
    'CREATE FUNCTION northstar_offline_message_lock_record(' \
    'CREATE FUNCTION northstar_offline_message_acknowledge(' \
    'CREATE FUNCTION northstar_offline_message_complete(' \
    'CREATE FUNCTION northstar_offline_message_set_claim(' \
    'CREATE FUNCTION northstar_offline_message_remove_claimed(' \
    'CREATE FUNCTION northstar_offline_message_retract(' \
    'CREATE FUNCTION northstar_offline_messages_clear(' \
    'CREATE FUNCTION northstar_offline_messages_expire_before(' \
    'CREATE FUNCTION northstar_offline_messages_expire_by_policy(' \
    'OR message.delivery_claim_expires_at<=pg_catalog.clock_timestamp())' \
    'SELECT 1 FROM sm_resume_stanzas sm' \
    'SELECT 1 FROM bosh_delivery_fences bosh' \
    "AND scope_link.scope_type='offline_message_recipient'" \
    'OR page_limit IS NULL OR page_limit NOT BETWEEN 1 AND 256' \
    'OR ttl_seconds IS NULL OR ttl_seconds NOT BETWEEN 1 AND 300' \
    'AND message.delivery_claim_id IS NOT DISTINCT FROM requested_claim;' \
    'FOR UPDATE OF message SKIP LOCKED' \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$offline_capability_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0197 offline message capability is missing: $required_fragment" >&2
        exit 1
    fi
done
# The migration only adds the nineteen capabilities; the runtime table grants
# narrow through the grant script, never through the migration.
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$offline_capability_migration" \
    || [ "$(grep -c '^CREATE FUNCTION ' "$offline_capability_migration")" -ne 19 ]; then
    echo "migration 0197 must only add the offline message capabilities" >&2
    exit 1
fi
echo "migration 0197 moves offline message writes behind capabilities"
archive_capability_migration="migrations/0198_personal_archive_capabilities.sql"
archive_capability_sql=$(tr -s '[:space:]' ' ' < "$archive_capability_migration")
for required_fragment in \
    'CREATE FUNCTION northstar_personal_archive_store(' \
    'CREATE FUNCTION northstar_personal_archive_store_mix_source(' \
    'CREATE FUNCTION northstar_personal_archive_lock_mix_source(' \
    'CREATE FUNCTION northstar_personal_archive_lock_original(' \
    'CREATE FUNCTION northstar_personal_archive_replace_display(' \
    'CREATE FUNCTION northstar_personal_archive_lock_record(' \
    'CREATE FUNCTION northstar_personal_archive_lock_report_evidence(' \
    'CREATE FUNCTION northstar_personal_archive_mam_proofs(' \
    'CREATE FUNCTION northstar_personal_archive_lock_retraction_projection(' \
    'CREATE FUNCTION northstar_personal_archive_lock_retraction_originals(' \
    'CREATE FUNCTION northstar_personal_archive_expire_before(' \
    'CREATE FUNCTION northstar_personal_archive_expire_by_policy(' \
    "AND scope_link.scope_type='personal_archive_owner'" \
    'AND archive.source_stanza_id IS NULL' \
    'SELECT 1 FROM personal_archive_display_changes display' \
    'ON CONFLICT (owner_id,source_by,source_stanza_id)' \
    'OR pg_catalog.cardinality(requested_archives) NOT BETWEEN 1 AND 20' \
    'OR pg_catalog.cardinality(requested_messages) NOT BETWEEN 1 AND 256' \
    'OR batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 10000' \
    'FOR UPDATE OF archive SKIP LOCKED' \
    'FOR SHARE OF archive SKIP LOCKED' \
    'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp' \
    'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'
do
    if ! printf '%s\n' "$archive_capability_sql" | grep -Fq "$required_fragment"; then
        echo "migration 0198 personal archive capability is missing: $required_fragment" >&2
        exit 1
    fi
done
# The migration only adds the twelve capabilities; the runtime table grants
# narrow through the grant script, never through the migration.
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$archive_capability_migration" \
    || [ "$(grep -c '^CREATE FUNCTION ' "$archive_capability_migration")" -ne 12 ]; then
    echo "migration 0198 must only add the personal archive capabilities" >&2
    exit 1
fi
echo "migration 0198 moves personal archive writes behind capabilities"
# Migration 0199 republishes the 0157 session catalog with the three
# suspended-session helpers as private definers.  Every other byte of the
# catalog body must stay identical to 0157, so the change cannot quietly loosen
# any other session capability.
private_helper_migration="migrations/0199_sm_suspended_helpers_private.sql"
private_helper_catalog=$(awk '/^CREATE OR REPLACE FUNCTION northstar_session_capability_catalog_healthy\(/,/^\$\$;/' "$private_helper_migration")
previous_session_catalog=$(awk '/^CREATE OR REPLACE FUNCTION northstar_session_capability_catalog_healthy\(/,/^\$\$;/' migrations/0157_sm_recovery_retention.sql \
    | sed -e "s/('northstar_sm_lock_suspended(uuid)','runtime')/('northstar_sm_lock_suspended(uuid)','private')/" \
          -e "s/('northstar_sm_advance_suspended(uuid,int8,int8)','runtime')/('northstar_sm_advance_suspended(uuid,int8,int8)','private')/" \
          -e "s/('northstar_sm_expire_before_generation(uuid,int8)','runtime')/('northstar_sm_expire_before_generation(uuid,int8)','private')/")
if [ -z "$private_helper_catalog" ] || [ "$private_helper_catalog" != "$previous_session_catalog" ]; then
    echo "migration 0199 must republish the 0157 session catalog with only the three helpers made private" >&2
    exit 1
fi
for required_fragment in \
    "('northstar_sm_lock_suspended(uuid)','private')" \
    "('northstar_sm_advance_suspended(uuid,int8,int8)','private')" \
    "('northstar_sm_expire_before_generation(uuid,int8)','private')"
do
    if ! grep -Fq "$required_fragment" "$private_helper_migration"; then
        echo "migration 0199 does not make a suspended-session helper private: $required_fragment" >&2
        exit 1
    fi
done
if grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX|FUNCTION))\b|ALTER[[:space:]]+TABLE\b' "$private_helper_migration" \
    || [ "$(grep -c '^CREATE OR REPLACE FUNCTION ' "$private_helper_migration")" -ne 1 ]; then
    echo "migration 0199 must only republish the session capability catalog" >&2
    exit 1
fi
echo "migration 0199 makes the suspended-session helpers private"
# Migration 0200 adds exactly six table-lock capabilities. Each body takes
# one fixed lock on one table and does nothing else, so runtime gains a
# barrier and no read or write.
table_lock_migration="migrations/0200_table_lock_capabilities.sql"
for required_lock in \
    "northstar_personal_archive_lock_table_share|message_archive IN SHARE MODE" \
    "northstar_personal_archive_lock_table_row_exclusive|message_archive IN ROW EXCLUSIVE MODE" \
    "northstar_offline_messages_lock_table_share|offline_messages IN SHARE MODE" \
    "northstar_offline_messages_lock_table_row_exclusive|offline_messages IN ROW EXCLUSIVE MODE" \
    "northstar_offline_messages_lock_table_share_row_exclusive|offline_messages IN SHARE ROW EXCLUSIVE MODE" \
    "northstar_audit_log_lock_table_share|audit_log IN SHARE MODE"
do
    lock_function="${required_lock%%|*}"
    lock_statement="${required_lock#*|}"
    lock_body=$(awk -v start="AS \$${lock_function}\$" -v end="\$${lock_function}\$;" \
        '$0 == start { inside = 1; next } $0 == end { inside = 0 } inside' "$table_lock_migration")
    expected_body=$(printf 'BEGIN\n    LOCK TABLE %s;\nEND;' "$lock_statement")
    if ! grep -Fxq "CREATE FUNCTION ${lock_function}()" "$table_lock_migration" \
        || [ "$lock_body" != "$expected_body" ]; then
        echo "migration 0200 must define ${lock_function}() as exactly: LOCK TABLE ${lock_statement}" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$table_lock_migration")" -ne 6 ] \
    || [ "$(grep -c '^    LOCK TABLE ' "$table_lock_migration")" -ne 6 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|INSERT|UPDATE|DELETE|CREATE[[:space:]]+(OR[[:space:]]+REPLACE|TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$table_lock_migration"; then
    echo "migration 0200 must only add the six table-lock capabilities" >&2
    exit 1
fi
echo "migration 0200 adds the six table-lock capabilities"
# Migration 0201 clamps retention cutoffs to the database clock, makes the
# offline clear and the three SHARE barriers administrator-only under new
# identities, and merges the personal display lock, overlay and rewrite.
tightening_migration="migrations/0201_message_capability_tightening.sql"
for required_fragment in \
    "effective_cutoff := LEAST(cutoff, pg_catalog.clock_timestamp() - INTERVAL '1 day');" \
    "effective_now := LEAST(policy_now, pg_catalog.clock_timestamp());" \
    "       OR default_days IS NULL OR default_days NOT BETWEEN 0 AND 36500" \
    'DROP FUNCTION northstar_offline_messages_clear();' \
    'DROP FUNCTION northstar_personal_archive_lock_table_share();' \
    'DROP FUNCTION northstar_offline_messages_lock_table_share();' \
    'DROP FUNCTION northstar_audit_log_lock_table_share();' \
    'DROP FUNCTION northstar_personal_archive_lock_original(UUID, UUID);' \
    'DROP FUNCTION northstar_personal_archive_replace_display(UUID, UUID, TEXT, TEXT);' \
    'CREATE FUNCTION northstar_personal_archive_apply_display('
do
    if ! grep -Fq -- "$required_fragment" "$tightening_migration"; then
        echo "migration 0201 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c "effective_cutoff := LEAST(cutoff, pg_catalog.clock_timestamp() - INTERVAL '1 day');" "$tightening_migration")" -ne 2 ] \
    || [ "$(grep -c 'effective_now := LEAST(policy_now, pg_catalog.clock_timestamp());' "$tightening_migration")" -ne 2 ] \
    || [ "$(grep -c 'WHERE actor.id=requested_actor AND actor.is_admin AND NOT actor.is_disabled' "$tightening_migration")" -ne 4 ] \
    || [ "$(grep -c '^CREATE FUNCTION ' "$tightening_migration")" -ne 5 ] \
    || [ "$(grep -c '^CREATE OR REPLACE FUNCTION ' "$tightening_migration")" -ne 5 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$tightening_migration"; then
    echo "migration 0201 must only clamp retention, add the administrator checks and merge the display capability" >&2
    exit 1
fi
echo "migration 0201 tightens the retention, administrator and display capabilities"
# Migration 0202 moves every runtime write and lock on the first eight MUC
# relations behind SECURITY DEFINER capabilities.  It only adds functions; the
# grant reconciler withdraws the table privileges from the manifest.
muc_migration="migrations/0202_muc_capabilities.sql"
for required_fragment in \
    "effective_cutoff := LEAST(cutoff, pg_catalog.clock_timestamp() - INTERVAL '1 day');" \
    "effective_now := LEAST(policy_now, pg_catalog.clock_timestamp());" \
    'CREATE FUNCTION northstar_muc_archive_apply_retraction(' \
    'CREATE FUNCTION northstar_muc_destroy_intent_record(' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'"
do
    if ! grep -Fq -- "$required_fragment" "$muc_migration"; then
        echo "migration 0202 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$muc_migration")" -ne 40 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(OR[[:space:]]+REPLACE|TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$muc_migration"; then
    echo "migration 0202 must only add the forty MUC capabilities" >&2
    exit 1
fi
echo "migration 0202 adds the forty MUC capabilities"
# Migration 0203 moves every runtime write and lock on the cluster MUC
# operation journal, audience outbox and capacity ledgers behind SECURITY
# DEFINER capabilities.  It only adds functions.
cluster_muc_outbox_migration="migrations/0203_cluster_muc_outbox_capabilities.sql"
for required_fragment in \
    "IF requested_digest <> pg_catalog.sha256(pg_catalog.convert_to(requested_payload, 'UTF8'))" \
    "OR requested_shard <> (pg_catalog.get_byte(pg_catalog.uuid_send(requested_delivery), 0) & 63)" \
    'AND room.next_event_sequence > requested_event_sequence' \
    'RETURN parent.claim_token = requested_token' \
    'WHERE dead.purge_after <= pg_catalog.clock_timestamp()' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'"
do
    if ! grep -Fq -- "$required_fragment" "$cluster_muc_outbox_migration"; then
        echo "migration 0203 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$cluster_muc_outbox_migration")" -ne 15 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(OR[[:space:]]+REPLACE|TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$cluster_muc_outbox_migration"; then
    echo "migration 0203 must only add the fifteen cluster MUC outbox capabilities" >&2
    exit 1
fi
echo "migration 0203 adds the fifteen cluster MUC outbox capabilities"
# Migration 0204 moves every runtime write and lock on cluster MUC occupancies
# behind SECURITY DEFINER capabilities.  It only adds functions.
cluster_muc_occupancy_migration="migrations/0204_cluster_muc_occupancy_capabilities.sql"
for required_fragment in \
    'OR requested_occupancy_epoch >= room.next_occupancy_epoch THEN' \
    "IF durable IS DISTINCT FROM requested_affiliation OR durable = 'outcast'" \
    'AND occupancy.lease_until <= pg_catalog.clock_timestamp();' \
    "AND operation.operation_kind IN ('destroy', 'locked_expiry')) THEN" \
    'OR pg_catalog.jsonb_array_length(requested_targets) > 128' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'"
do
    if ! grep -Fq -- "$required_fragment" "$cluster_muc_occupancy_migration"; then
        echo "migration 0204 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$cluster_muc_occupancy_migration")" -ne 21 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(OR[[:space:]]+REPLACE|TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$cluster_muc_occupancy_migration"; then
    echo "migration 0204 must only add the twenty-one cluster MUC occupancy capabilities" >&2
    exit 1
fi
echo "migration 0204 adds the twenty-one cluster MUC occupancy capabilities"
# Migration 0205 fixes two 0204 capabilities forward: join locks the room row
# FOR UPDATE before it counts capacity, and applying a configuration revokes
# an outcast's occupancy.  It only replaces those two functions.
cluster_muc_occupancy_fix_migration="migrations/0205_cluster_muc_occupancy_fixes.sql"
for required_fragment in \
    'CREATE OR REPLACE FUNCTION northstar_cluster_muc_occupancy_join(' \
    'CREATE OR REPLACE FUNCTION northstar_cluster_muc_occupancy_apply_configuration(' \
    "OR (room.members_only AND COALESCE(durable.affiliation, 'none') = 'none'))" \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$cluster_muc_occupancy_fix_migration"; then
        echo "migration 0205 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE OR REPLACE FUNCTION ' "$cluster_muc_occupancy_fix_migration")" -ne 2 ] \
    || [ "$(grep -v '^[[:space:]]*--' "$cluster_muc_occupancy_fix_migration" | grep -c 'FOR SHARE')" -ne 1 ] \
    || [ "$(grep -Pzo "FROM muc_rooms\n     WHERE id = requested_room AND destroyed_at IS NULL\n       FOR UPDATE;" "$cluster_muc_occupancy_fix_migration" | tr -d '\0' | grep -c 'FOR UPDATE')" -ne 1 ] \
    || [ "$(grep -c "THEN 'revoked' ELSE occupancy.state END" "$cluster_muc_occupancy_fix_migration")" -ne 2 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(FUNCTION|TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$cluster_muc_occupancy_fix_migration"; then
    echo "migration 0205 must only replace the cluster MUC occupancy join and configuration capabilities" >&2
    exit 1
fi
echo "migration 0205 locks the room for a cluster MUC join and revokes outcasts on configuration"
# Migration 0206 moves every runtime write and lock on PEP nodes, items and
# subscriptions behind SECURITY DEFINER capabilities.  It only adds functions.
pep_migration="migrations/0206_pep_capabilities.sql"
for required_fragment in \
    'WHERE account.id = requested_owner AND NOT account.is_disabled' \
    'IF stored_node.persist_items THEN' \
    'LIMIT stored_node.max_items)' \
    'AND sub.subscriber_user_id IS NULL;' \
    'IF node_subscriptions >= 10000 THEN' \
    "(pep_node.access_model = 'presence' AND NOT EXISTS (" \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$pep_migration"; then
        echo "migration 0206 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$pep_migration")" -ne 16 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(OR[[:space:]]+REPLACE|TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$pep_migration"; then
    echo "migration 0206 must only add the sixteen PEP capabilities" >&2
    exit 1
fi
echo "migration 0206 adds the sixteen PEP capabilities"
# Migration 0207 fixes one 0206 capability forward: inserting a PEP
# subscription takes the node's audience advisory lock before any row lock,
# so the 10,000-subscription count cannot race.  It only replaces that
# function and does not lock the node FOR UPDATE.
pep_subscription_fix_migration="migrations/0207_pep_subscription_fixes.sql"
for required_fragment in \
    'CREATE OR REPLACE FUNCTION northstar_pep_subscription_insert(' \
    "PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(" \
    "requested_owner::pg_catalog.text || ':' || requested_node, 5));" \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$pep_subscription_fix_migration"; then
        echo "migration 0207 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE OR REPLACE FUNCTION ' "$pep_subscription_fix_migration")" -ne 1 ] \
    || [ "$(grep -v '^[[:space:]]*--' "$pep_subscription_fix_migration" | grep -c 'FOR UPDATE')" -ne 0 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(FUNCTION|TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$pep_subscription_fix_migration"; then
    echo "migration 0207 must only replace the PEP subscription insert capability" >&2
    exit 1
fi
echo "migration 0207 serializes PEP subscription inserts on the node's audience lock"
# Migration 0208 moves every runtime write and lock on abuse reports, report
# evidence and appeals behind SECURITY DEFINER capabilities.  It only adds
# functions.
abuse_report_migration="migrations/0208_abuse_report_capabilities.sql"
for required_fragment in \
    'WHERE account.id = requested_reporter AND NOT account.is_disabled' \
    "pg_catalog.sha256(pg_catalog.convert_to(ma.stanza, 'UTF8'))," \
    "AND report.status IN ('actioned', 'rejected', 'closed')" \
    'WHERE actor.id = requested_actor AND actor.is_admin AND NOT actor.is_disabled' \
    'FOR UPDATE OF report SKIP LOCKED;' \
    'AND northstar_abuse_moderation_purge_eligible(report.id, retention_days)' \
    'LOCK TABLE abuse_report_evidence IN SHARE MODE;' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$abuse_report_migration"; then
        echo "migration 0208 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$abuse_report_migration")" -ne 11 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(OR[[:space:]]+REPLACE|TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$abuse_report_migration"; then
    echo "migration 0208 must only add the eleven abuse report capabilities" >&2
    exit 1
fi
echo "migration 0208 adds the eleven abuse report capabilities"
# Migration 0209 moves every runtime write and lock on account retention
# policies, legal holds and their targets behind SECURITY DEFINER
# capabilities.  It only adds functions.
legal_hold_retention_migration="migrations/0209_legal_hold_retention_capabilities.sql"
for required_fragment in \
    'FROM user_retention_policies policy' \
    'IF requested_user <> requested_actor AND NOT actor_is_admin THEN' \
    'ON CONFLICT (created_request_id) DO NOTHING;' \
    'AND northstar_abuse_report_evidence_lock_table_share(requested_actor) IS NOT TRUE THEN' \
    'FROM northstar_abuse_report_evidence_lock_record(target_id) locked;' \
    'FROM northstar_abuse_report_key_share(target_id) locked;' \
    "RAISE EXCEPTION USING ERRCODE = 'P0002';" \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$legal_hold_retention_migration"; then
        echo "migration 0209 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$legal_hold_retention_migration")" -ne 2 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(OR[[:space:]]+REPLACE|TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$legal_hold_retention_migration"; then
    echo "migration 0209 must only add the two legal hold and retention capabilities" >&2
    exit 1
fi
echo "migration 0209 adds the legal hold and account retention capabilities"
# Migration 0210 moves every runtime write and row lock on governance export
# leases and legal hold export display cutoffs behind SECURITY DEFINER
# capabilities, and replaces the 0209 retention capability so writers of one
# account's policy serialize before reading it.  It adds four functions and
# replaces exactly that one.
governance_export_lease_migration="migrations/0210_governance_export_lease_capabilities.sql"
for required_fragment in \
    'PERFORM pg_catalog.pg_advisory_xact_lock(1314079572, 2);' \
    'IF northstar_audit_log_lock_table_share(requested_actor) IS NOT TRUE THEN' \
    'IF northstar_personal_archive_lock_table_share(requested_actor) IS NOT TRUE' \
    'OR northstar_abuse_report_evidence_lock_table_share(requested_actor) IS NOT TRUE THEN' \
    'INSERT INTO legal_hold_export_display_cutoffs(export_id, max_display_sequence)' \
    'FOR UPDATE OF lease;' \
    "pg_catalog.hashtextextended('user_retention_policy:' || requested_user::TEXT, 0)" \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$governance_export_lease_migration"; then
        echo "migration 0210 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$governance_export_lease_migration")" -ne 4 ] \
    || [ "$(grep -c '^CREATE OR REPLACE FUNCTION northstar_user_retention_policy_apply($' "$governance_export_lease_migration")" -ne 1 ] \
    || [ "$(grep -c '^CREATE OR REPLACE FUNCTION ' "$governance_export_lease_migration")" -ne 1 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$governance_export_lease_migration"; then
    echo "migration 0210 must only add the four export lease capabilities and replace the retention capability" >&2
    exit 1
fi
echo "migration 0210 adds the governance export lease capabilities and serializes retention policy writers"
# Migration 0218 moves every runtime write and lock on anti-abuse actor
# states, proof-of-work challenges and challenge issue windows behind
# SECURITY DEFINER capabilities, and replaces the 0208 purge candidate
# selection with one that filters on status and resolution first.
abuse_challenge_migration="migrations/0218_abuse_challenge_capabilities.sql"
for required_fragment in \
    'IF NOT pg_catalog.pg_try_advisory_xact_lock(' \
    "USING ERRCODE = '55P03';" \
    'FOR UPDATE NOWAIT' \
    'WHERE NOT northstar_abuse_actor_state_lock_held(candidate)) THEN' \
    'PERFORM pg_catalog.pg_advisory_xact_lock(5640963765310692929);' \
    'IF active_count >= 50000 THEN' \
    "WHERE report.status IN ('actioned', 'rejected', 'closed')" \
    'AND report.resolved_at IS NOT NULL' \
    'OR retention_days BETWEEN 1 AND 29' \
    'ALTER FUNCTION northstar_abuse_moderation_purge_eligible(uuid, int8) VOLATILE;' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$abuse_challenge_migration"; then
        echo "migration 0218 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$abuse_challenge_migration")" -ne 9 ] \
    || [ "$(grep -c '^CREATE OR REPLACE FUNCTION ' "$abuse_challenge_migration")" -ne 2 ] \
    || ! grep -Fq 'CREATE OR REPLACE FUNCTION northstar_abuse_moderation_purge_candidates(' "$abuse_challenge_migration" \
    || ! grep -Fq 'CREATE OR REPLACE FUNCTION northstar_abuse_moderation_purge_delete(' "$abuse_challenge_migration" \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$abuse_challenge_migration"; then
    echo "migration 0218 must only add the nine abuse challenge capabilities and replace the 0208 purge candidates and delete" >&2
    exit 1
fi

# Migration 0222 moves every runtime write and row lock on rated-message
# proof admissions and their shard capacity counters behind capabilities.
# The per-account count must be serialized by its own advisory lock and the
# shard limit by the conditional counter UPDATE, never by a shared lock.
abuse_admission_migration="migrations/0222_abuse_message_admission_capabilities.sql"
for required_fragment in \
    'PERFORM pg_catalog.pg_advisory_xact_lock(lock_id);' \
    'pg_catalog.hashtextextended(requested_actor::pg_catalog.text, 6418170372940258117));' \
    'IF active_for_actor >= 4096 THEN' \
    'AND capacity.active_records < 32768' \
    'IF NOT northstar_abuse_message_admission_lock_held(requested_key) THEN' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$abuse_admission_migration"; then
        echo "migration 0222 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$abuse_admission_migration")" -ne 7 ] \
    || grep -Eiq 'FOR (NO KEY UPDATE|SHARE|KEY SHARE)\b' "$abuse_admission_migration" \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(OR[[:space:]]+REPLACE|TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$abuse_admission_migration"; then
    echo "migration 0222 must only add the seven abuse message admission capabilities and must not use shared row locks" >&2
    exit 1
fi

# Migration 0223 moves every runtime write and row lock on the anti-abuse key
# deployment authority behind capabilities.  Each one takes the deployment
# advisory lock the runtime took, and retirement re-counts the previous key's
# live references under it.
abuse_key_migration="migrations/0223_abuse_key_deployment_capabilities.sql"
for required_fragment in \
    'PERFORM pg_catalog.pg_advisory_xact_lock(4741070036074865761);' \
    'OR retiring.retire_not_before > database_now THEN' \
    'IF references_left <> 0 THEN' \
    'AND deployment.epoch = requested_epoch - 1' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$abuse_key_migration"; then
        echo "migration 0223 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$abuse_key_migration")" -ne 5 ] \
    || [ "$(grep -c 'PERFORM pg_catalog.pg_advisory_xact_lock(4741070036074865761);' "$abuse_key_migration")" -ne 5 ] \
    || grep -Eiq 'FOR (NO KEY UPDATE|SHARE|KEY SHARE)\b' "$abuse_key_migration" \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(OR[[:space:]]+REPLACE|TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$abuse_key_migration"; then
    echo "migration 0223 must only add the five abuse key deployment capabilities, each under the deployment lock" >&2
    exit 1
fi

# Migration 0224 moves the runtime audit_log append behind one capability.
# It validates the action name and the details object, lets the column
# defaults set id and created_at, and takes no lock of its own.
audit_log_migration="migrations/0224_audit_log_capabilities.sql"
for required_fragment in \
    "OR requested_action !~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+\$'" \
    "OR pg_catalog.jsonb_typeof(requested_details) <> 'object' THEN" \
    'INSERT INTO audit_log(actor_id, action, target, details, request_id, operation_id)' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$audit_log_migration"; then
        echo "migration 0224 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$audit_log_migration")" -ne 1 ] \
    || grep -v '^[[:space:]]*--' "$audit_log_migration" \
        | grep -Eiq 'FOR (UPDATE|NO KEY UPDATE|SHARE|KEY SHARE)\b|LOCK TABLE|pg_advisory|created_at|ip_address' \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(OR[[:space:]]+REPLACE|TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$audit_log_migration"; then
    echo "migration 0224 must only add the audit log append capability" >&2
    exit 1
fi
echo "migration 0218 adds the nine abuse challenge capabilities"

# Migration 0228 moves every runtime write and row lock on PubSub
# affiliations, subscriptions and the digest queue behind SECURITY DEFINER
# capabilities.  The per-account subscription limit is counted under the
# runtime's bare-JID subscribe lock, a node's subscription limit and its last
# owner under FOR UPDATE on the node row, and the digest queue limits under
# the digest recipient lock.  The definer routines use no temporary tables.
pubsub_subscription_migration="migrations/0228_pubsub_subscription_capabilities.sql"
for required_fragment in \
    'pg_catalog.hashtextextended(requested_requester, 2));' \
    'pg_catalog.hashtextextended(requested_subscriber, 3));' \
    "pg_catalog.hashtextextended('pubsub-collection-graph', 0));" \
    'IF live_count + additions - live_changed > 10000 THEN' \
    'IF queued_rows >= 10000 OR queued_bytes + event_bytes > 64 * 1048576 THEN' \
    'northstar_pubsub_account_deletion_authorized(' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$pubsub_subscription_migration"; then
        echo "migration 0228 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$pubsub_subscription_migration")" -ne 18 ] \
    || [ "$(grep -v '^[[:space:]]*--' "$pubsub_subscription_migration" | grep -Ec 'FOR (SHARE|KEY SHARE|NO KEY UPDATE)')" -ne 3 ] \
    || grep -Eiq '\bTEMP(ORARY)?[[:space:]]+TABLE\b' "$pubsub_subscription_migration" \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(OR[[:space:]]+REPLACE|TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$pubsub_subscription_migration"; then
    echo "migration 0228 must only add the eighteen PubSub subscription capabilities" >&2
    exit 1
fi
echo "migration 0228 adds the eighteen PubSub subscription capabilities"

# Migration 0211 moves every runtime write and lock on MIX channels, their
# roles, access lists, invitations and MUC mirrors behind SECURITY DEFINER
# capabilities.  It only adds functions.
mix_channel_migration="migrations/0211_mix_channel_capabilities.sql"
for required_fragment in \
    'pg_catalog.hashtextextended(requested_creator, 0));' \
    'IF created_count >= requested_max_channels THEN' \
    "OR resolved_owners && resolved_administrators THEN" \
    "'http://jabber.org/protocol/admin#delete-user', admin_target_digest);" \
    'IF NOT FOUND OR (NOT requested_banned AND locked_frozen) OR NOT EXISTS (' \
    'GREATEST(60, LEAST(86400, requested_lifetime_seconds))' \
    'FOR UPDATE OF c, r;' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$mix_channel_migration"; then
        echo "migration 0211 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$mix_channel_migration")" -ne 14 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(OR[[:space:]]+REPLACE|TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$mix_channel_migration"; then
    echo "migration 0211 must only add the fourteen MIX channel routines" >&2
    exit 1
fi
echo "migration 0211 adds the fourteen MIX channel routines"
# Migration 0212 moves every runtime write and lock on rosters and pending
# presence behind SECURITY DEFINER capabilities.  It only adds functions; the
# roster limit and the pending caps are counted under the users row lock.
roster_presence_migration="migrations/0212_roster_presence_capabilities.sql"
for required_fragment in \
    'PERFORM 1 FROM users owner WHERE owner.id = requested_owner FOR UPDATE OF owner;' \
    'next_version := northstar_user_bump_roster_version(requested_owner);' \
    'entry.version <= next_version - 10000;' \
    'FOR UPDATE OF recipient;' \
    'IF pending_from_domain >= 50 THEN' \
    'IF pending_total >= 500 THEN' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$roster_presence_migration"; then
        echo "migration 0212 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$roster_presence_migration")" -ne 17 ] \
    || [ "$(grep -v '^[[:space:]]*--' "$roster_presence_migration" | grep -c 'FOR KEY SHARE')" -ne 0 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(OR[[:space:]]+REPLACE|TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$roster_presence_migration"; then
    echo "migration 0212 must only add the seventeen roster and presence capabilities" >&2
    exit 1
fi
echo "migration 0212 adds the seventeen roster and presence capabilities"

# Migration 0213 moves every runtime write and row lock on API idempotency
# records and the admission capacity row behind capabilities. Admission keeps
# the non-waiting capacity lock, and its limits are fixed in the migration.
api_idempotency_migration="migrations/0213_api_idempotency_capabilities.sql"
for required_fragment in \
    'FROM api_idempotency_capacity capacity' \
    'FOR UPDATE SKIP LOCKED;' \
    'IF active_count >= 32 THEN' \
    'IF active_count >= 128 OR capacity_count >= 100000 THEN' \
    'ON CONFLICT (scope_hash) DO NOTHING' \
    'AND reservation.attempts < 1000' \
    'EXCEPTION WHEN unique_violation THEN' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$api_idempotency_migration"; then
        echo "migration 0213 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$api_idempotency_migration")" -ne 12 ] \
    || grep -q '^CREATE OR REPLACE FUNCTION ' "$api_idempotency_migration" \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$api_idempotency_migration"; then
    echo "migration 0213 must only add the twelve API idempotency capabilities" >&2
    exit 1
fi
echo "migration 0213 adds the API idempotency capabilities"

# Migration 0214 moves every runtime write and lock on MIX participants, their
# identities, subscriptions, preferences and registered nicks behind SECURITY
# DEFINER capabilities, and replaces the 0211 configuration capability so a
# role grant that lost its account fails the transaction.  It adds eleven
# functions and replaces exactly that one.
mix_participant_migration="migrations/0214_mix_participant_capabilities.sql"
for required_fragment in \
    'pg_catalog.hashtextextended(requested_channel::TEXT, 0));' \
    'IF participant_count >= locked.max_participants THEN' \
    "'mix-nick:' || requested_service || ':' || requested_nick, 0));" \
    'FOR UPDATE OF participant, stored;' \
    "RAISE EXCEPTION 'MIX channel owner lost its account during configuration'" \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$mix_participant_migration"; then
        echo "migration 0214 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$mix_participant_migration")" -ne 11 ] \
    || [ "$(grep -c '^CREATE OR REPLACE FUNCTION northstar_mix_channel_configure($' "$mix_participant_migration")" -ne 1 ] \
    || [ "$(grep -c '^CREATE OR REPLACE FUNCTION ' "$mix_participant_migration")" -ne 1 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$mix_participant_migration"; then
    echo "migration 0214 must only add the eleven MIX participant routines and replace the configuration capability" >&2
    exit 1
fi
echo "migration 0214 adds the eleven MIX participant routines and checks configuration role grants"

# Migration 0215 moves every runtime write and row lock on PubSub nodes,
# items, collection edges and node redirects behind SECURITY DEFINER
# capabilities.  Each count or quota check takes the runtime's own lock: the
# creator's node-quota and storage-quota advisory locks, the collection-graph
# lock with the node rows FOR UPDATE, and the edge trigger's child limit.
pubsub_node_migration="migrations/0215_pubsub_node_capabilities.sql"
for required_fragment in \
    'pg_catalog.hashtextextended(requested_creator, 0));' \
    'PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(creator, 1));' \
    "pg_catalog.hashtextextended('pubsub-collection-graph', 0));" \
    'IF stored_bytes > requested_max_storage_bytes THEN' \
    'LIMIT current_row.max_items);' \
    'EXCEPTION WHEN check_violation THEN' \
    'northstar_pubsub_account_deletion_authorized(' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$pubsub_node_migration"; then
        echo "migration 0215 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$pubsub_node_migration")" -ne 15 ] \
    || [ "$(grep -v '^[[:space:]]*--' "$pubsub_node_migration" | grep -Ec 'FOR (SHARE|KEY SHARE|NO KEY UPDATE)')" -ne 1 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(OR[[:space:]]+REPLACE|TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$pubsub_node_migration"; then
    echo "migration 0215 must only add the fifteen PubSub node capabilities" >&2
    exit 1
fi
echo "migration 0215 adds the fifteen PubSub node capabilities"

# Migration 0216 moves every runtime write and row lock on the API operation
# journal, its kind registry and its targets behind capabilities. Claims keep
# their non-waiting single-winner lock, and every write checks the lease token.
api_operation_migration="migrations/0216_api_operation_capabilities.sql"
for required_fragment in \
    'FOR UPDATE SKIP LOCKED' \
    'FOR UPDATE OF operation SKIP LOCKED' \
    'lease_token = pg_catalog.gen_random_uuid()' \
    'requested_lease_seconds NOT BETWEEN 5 AND 300' \
    'ON CONFLICT (operation_id, target_key) DO UPDATE' \
    "'^[a-z0-9_-]{1,128}$'" \
    "RAISE EXCEPTION 'parent operation lease changed while recording indeterminate effect'" \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$api_operation_migration"; then
        echo "migration 0216 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$api_operation_migration")" -ne 27 ] \
    || grep -q '^CREATE OR REPLACE FUNCTION ' "$api_operation_migration" \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$api_operation_migration"; then
    echo "migration 0216 must only add the twenty-seven API operation capabilities" >&2
    exit 1
fi
echo "migration 0216 adds the API operation capabilities"

# Migration 0217 moves every runtime write and lock on XEP-0191 blocklists and
# their revision journal behind SECURITY DEFINER capabilities.  It only adds
# functions; the 1,024-pattern quota is counted under the owner's users row
# FOR UPDATE and the same block policy advisory lock the runtime takes.
blocklist_migration="migrations/0217_blocklist_capabilities.sql"
for required_fragment in \
    'FOR UPDATE OF owner;' \
    'pg_catalog.hashtextextended(requested_owner::pg_catalog.text, 0));' \
    'IF NOT northstar_blocklist_lock_owner(requested_owner) THEN' \
    'IF added_count > 0 AND stored_count + added_count > 1024 THEN' \
    'entry.revision <= next_revision - 10000;' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$blocklist_migration"; then
        echo "migration 0217 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$blocklist_migration")" -ne 7 ] \
    || [ "$(grep -v '^[[:space:]]*--' "$blocklist_migration" | grep -c 'FOR KEY SHARE')" -ne 0 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(OR[[:space:]]+REPLACE|TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$blocklist_migration"; then
    echo "migration 0217 must only add the seven blocklist capabilities" >&2
    exit 1
fi
echo "migration 0217 adds the seven blocklist capabilities"



# Migration 0219 moves every runtime write and lock on XEP-0016 privacy lists,
# default lists and active selections behind SECURITY DEFINER capabilities.  It
# only adds functions; the 64-list quota is counted under the owner's users row
# FOR UPDATE, the lock the runtime list commands take, and a renewal extends only
# unexpired selections.
privacy_migration="migrations/0219_privacy_capabilities.sql"
for required_fragment in \
    'FOR UPDATE OF account;' \
    'FOR SHARE OF account;' \
    'IF stored_lists >= 64 THEN' \
    'IF item_count NOT BETWEEN 1 AND 256' \
    'OR northstar_sm_privacy_list_in_use(requested_owner, requested_name) THEN' \
    'AND live.expires_at > pg_catalog.statement_timestamp()' \
    'AND locked.expires_at > observed.at;' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$privacy_migration"; then
        echo "migration 0219 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$privacy_migration")" -ne 12 ] \
    || [ "$(grep -v '^[[:space:]]*--' "$privacy_migration" | grep -c 'FOR KEY SHARE')" -ne 0 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(OR[[:space:]]+REPLACE|TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$privacy_migration"; then
    echo "migration 0219 must only add the twelve privacy-list capabilities" >&2
    exit 1
fi
echo "migration 0219 adds the twelve privacy-list capabilities"

# Migration 0220 moves every runtime write and row lock on MIX channel events
# behind SECURITY DEFINER capabilities, and replaces the 0214 nick change so it
# takes the nick lock and checks registered nicks.  It adds ten functions and
# replaces exactly that one.
mix_event_migration="migrations/0220_mix_event_capabilities.sql"
for required_fragment in \
    'LIMIT locked_max_events);' \
    'FOR UPDATE SKIP LOCKED' \
    'LIMIT LEAST(requested_budget, 128)' \
    'LEAST(requested_cutoff, pg_catalog.clock_timestamp())' \
    'FOR UPDATE OF item;' \
    "'mix-nick:' || channel_service || ':' || requested_nick, 0));" \
    "outcome := 'registered_nick_required';" \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$mix_event_migration"; then
        echo "migration 0220 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$mix_event_migration")" -ne 10 ] \
    || [ "$(grep -c '^CREATE OR REPLACE FUNCTION northstar_mix_participant_set_nick($' "$mix_event_migration")" -ne 1 ] \
    || [ "$(grep -c '^CREATE OR REPLACE FUNCTION ' "$mix_event_migration")" -ne 1 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$mix_event_migration"; then
    echo "migration 0220 must only add the ten MIX event capabilities and replace the nick change" >&2
    exit 1
fi
echo "migration 0220 adds the ten MIX event capabilities and checks registered nicks on nick changes"

# Migration 0221 moves every runtime write and lock on XEP-0054 vCards and
# XEP-0049 private XML behind SECURITY DEFINER capabilities.  It only adds
# functions; the private XML budget is summed under the owner's users row FOR
# UPDATE, the lock the runtime takes for it, and may not exceed 8 MiB.
profile_storage_migration="migrations/0221_profile_storage_capabilities.sql"
for required_fragment in \
    'FOR UPDATE OF account;' \
    'FOR SHARE OF account;' \
    'OR requested_max_bytes NOT BETWEEN 0 AND 8388608 THEN' \
    'IF existing_bytes - replaced_bytes + added_bytes > requested_max_bytes THEN' \
    'FOR UPDATE OF stored;' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$profile_storage_migration"; then
        echo "migration 0221 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$profile_storage_migration")" -ne 3 ] \
    || [ "$(grep -v '^[[:space:]]*--' "$profile_storage_migration" | grep -c 'FOR KEY SHARE')" -ne 0 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(OR[[:space:]]+REPLACE|TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$profile_storage_migration"; then
    echo "migration 0221 must only add the three vCard and private XML capabilities" >&2
    exit 1
fi
echo "migration 0221 adds the three vCard and private XML capabilities"

# Migration 0225 moves every runtime write and lock on the PubSub event outbox,
# its ordering streams, capacity counters and dead letters behind SECURITY
# DEFINER capabilities.  It only adds functions; an enqueue counts the shard
# and the target domain under the capacity rows FOR UPDATE that the 0085
# trigger locks, and a claim draws its lease token in the database.
pubsub_outbox_migration="migrations/0225_pubsub_outbox_capabilities.sql"
for required_fragment in \
    'FOR UPDATE OF capacity;' \
    'FOR UPDATE OF domain_capacity;' \
    'IF NOT FOUND OR shard_rows + 1 > 10000 OR shard_bytes + payload_bytes > 67108864 THEN' \
    'IF NOT FOUND OR domain_rows + 1 > 781 THEN' \
    'SELECT pg_catalog.gen_random_uuid() AS value' \
    'FOR UPDATE OF current SKIP LOCKED' \
    'AND queued.lease_until > pg_catalog.clock_timestamp()' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$pubsub_outbox_migration"; then
        echo "migration 0225 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$pubsub_outbox_migration")" -ne 9 ] \
    || [ "$(grep -v '^[[:space:]]*--' "$pubsub_outbox_migration" | grep -Ec 'FOR (KEY )?SHARE')" -ne 0 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(OR[[:space:]]+REPLACE|TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$pubsub_outbox_migration"; then
    echo "migration 0225 must only add the nine PubSub outbox capabilities" >&2
    exit 1
fi
echo "migration 0225 adds the nine PubSub outbox capabilities"

# Migration 0226 moves every runtime write and row lock on the S2S and component
# outbox and its enqueue generation row behind SECURITY DEFINER capabilities.
# It only adds functions; admission takes the outbox advisory lock, then the
# generation row, counts under both, advances the generation in the inserting
# statement, and a claim draws its lease token in the database.
s2s_outbox_migration="migrations/0226_s2s_outbox_capabilities.sql"
for required_fragment in \
    'PERFORM pg_catalog.pg_advisory_xact_lock(5643946233636541780);' \
    'FOR NO KEY UPDATE OF fence;' \
    'SET generation = fence.generation + 1' \
    'pg_catalog.sha256(pg_catalog.uuid_send(requested_id))' \
    'SELECT pg_catalog.gen_random_uuid() AS value' \
    'FOR UPDATE OF current SKIP LOCKED' \
    'FOR UPDATE OF queued SKIP LOCKED' \
    'AND (queued.locked_until IS NULL OR queued.locked_until <= pg_catalog.now())' \
    "AND operation.state IN ('pending', 'reconciliation')" \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$s2s_outbox_migration"; then
        echo "migration 0226 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$s2s_outbox_migration")" -ne 8 ] \
    || [ "$(grep -v '^[[:space:]]*--' "$s2s_outbox_migration" | grep -Ec 'FOR (KEY )?SHARE')" -ne 0 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(OR[[:space:]]+REPLACE|TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$s2s_outbox_migration"; then
    echo "migration 0226 must only add the eight S2S outbox capabilities" >&2
    exit 1
fi
echo "migration 0226 adds the eight S2S outbox capabilities"

# Migration 0227 moves administrator runtime settings behind capabilities. A
# setting changes only for an enabled administrator under the per-setting lock,
# together with its audit row.
admin_runtime_setting_migration="migrations/0227_admin_runtime_setting_capabilities.sql"
for required_fragment in \
    "'northstar:admin-runtime-setting:' || requested_key" \
    'AND actor.is_admin AND NOT actor.is_disabled' \
    "requested_key NOT IN ('island_mode', 'registration_closed')" \
    "'admin.runtime_setting.set'" \
    'WHERE requested_registration_must_remain_closed' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$admin_runtime_setting_migration"; then
        echo "migration 0227 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$admin_runtime_setting_migration")" -ne 2 ] \
    || grep -q '^CREATE OR REPLACE FUNCTION ' "$admin_runtime_setting_migration" \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$admin_runtime_setting_migration"; then
    echo "migration 0227 must only add the two admin runtime setting capabilities" >&2
    exit 1
fi
echo "migration 0227 adds the admin runtime setting capabilities"

# Migration 0229 moves cluster signing-key authority and node-instance leases
# behind capabilities. Reconciliation and claims keep the cluster key authority
# advisory lock, the history tables stay append-only, and the only shared row
# locks are the direct-commit fences the runtime took before.
cluster_authority_migration="migrations/0229_cluster_authority_capabilities.sql"
for required_fragment in \
    'PERFORM pg_catalog.pg_advisory_xact_lock(4741070036074865762);' \
    'requested_lease_seconds NOT BETWEEN 90 AND 3600' \
    "INTERVAL '20 seconds'" \
    "'claim');" \
    "'release');" \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$cluster_authority_migration"; then
        echo "migration 0229 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$cluster_authority_migration")" -ne 6 ] \
    || [ "$(grep -v '^[[:space:]]*--' "$cluster_authority_migration" | grep -Ec 'FOR (KEY )?SHARE')" -ne 2 ] \
    || grep -q '^CREATE OR REPLACE FUNCTION ' "$cluster_authority_migration" \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|DELETE|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b|UPDATE[[:space:]]+cluster_(key_deployment|node_instance)_history\b' "$cluster_authority_migration"; then
    echo "migration 0229 must only add the six cluster authority capabilities" >&2
    exit 1
fi
echo "migration 0229 adds the six cluster authority capabilities"
# Migration 0230 moves every runtime write and row lock on the MIX delivery
# queue (events, recipient sequences, the capacity ledger, dead letters and
# remote-node hand-off fences) behind SECURITY DEFINER capabilities.  The
# capacity check takes the producer admission fence in the same call that
# charges the ledger.  It adds twelve functions and replaces none.
mix_delivery_migration="migrations/0230_mix_delivery_capabilities.sql"
for required_fragment in \
    "'mix-delivery-capacity-v3:' ||" \
    'PERFORM northstar_mix_delivery_capacity_drain();' \
    'OR queued_bytes + added_bytes > 268435456 THEN' \
    "pg_catalog.current_setting('transaction_isolation') <> 'read committed'" \
    'FOR UPDATE OF event SKIP LOCKED' \
    'OFFSET 10000' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$mix_delivery_migration"; then
        echo "migration 0230 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$mix_delivery_migration")" -ne 12 ] \
    || [ "$(grep -c "PERFORM pg_catalog.pg_advisory_xact_lock(" "$mix_delivery_migration")" -ne 4 ] \
    || grep -q '^CREATE OR REPLACE FUNCTION ' "$mix_delivery_migration" \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$mix_delivery_migration"; then
    echo "migration 0230 must only add the twelve MIX delivery capabilities" >&2
    exit 1
fi
echo "migration 0230 adds the twelve MIX delivery capabilities"

# Migration 0231 moves every runtime write and row lock on the MIX business
# intent replay journal, the federated IQ result journal and the source
# retraction facts behind SECURITY DEFINER capabilities.  The federated result
# key keeps the runtime's transaction advisory lock, and a retraction fact is
# recorded only while both exclusive source locks are held.  It adds seven
# functions and replaces none.
mix_replay_migration="migrations/0231_mix_replay_capabilities.sql"
for required_fragment in \
    "requested_domain || E'\n' || requested_actor || E'\n' || requested_id, 0));" \
    'ON CONFLICT (channel_id, actor_jid, client_id, operation) DO NOTHING;' \
    'FOR SHARE OF intent;' \
    "AND held.mode = 'ExclusiveLock'" \
    'ON CONFLICT (source_by, action_stanza_id) DO NOTHING;' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$mix_replay_migration"; then
        echo "migration 0231 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$mix_replay_migration")" -ne 7 ] \
    || [ "$(grep -c "PERFORM pg_catalog.pg_advisory_xact_lock(" "$mix_replay_migration")" -ne 2 ] \
    || grep -q '^CREATE OR REPLACE FUNCTION ' "$mix_replay_migration" \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$mix_replay_migration"; then
    echo "migration 0231 must only add the seven MIX replay capabilities" >&2
    exit 1
fi
echo "migration 0231 adds the seven MIX replay capabilities"

# Migration 0232 moves startup deployment capacity reconciliation behind one
# capability. Every usage count and per-account maximum runs under the startup
# advisory lock and the 0114 reconcile table lock, the epoch rules run in the
# database, and a refusal rolls back every write before it is reported.
deployment_capacity_migration="migrations/0232_deployment_capacity_capabilities.sql"
for required_fragment in \
    'PERFORM pg_catalog.pg_advisory_xact_lock(1314079572,3);' \
    'PERFORM northstar_session_capacity_reconcile_lock();' \
    'deleted_count := northstar_session_delete_expired_live_leases();' \
    'FROM deployment_capacity_limits limits WHERE limits.singleton FOR UPDATE;' \
    "EXCEPTION WHEN SQLSTATE 'NSC01' THEN" \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$deployment_capacity_migration"; then
        echo "migration 0232 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$deployment_capacity_migration")" -ne 1 ] \
    || [ "$(grep -v '^[[:space:]]*--' "$deployment_capacity_migration" | grep -Ec 'FOR (KEY )?SHARE|SKIP LOCKED|NOWAIT')" -ne 0 ] \
    || grep -q '^CREATE OR REPLACE FUNCTION ' "$deployment_capacity_migration" \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$deployment_capacity_migration"; then
    echo "migration 0232 must only add the deployment capacity reconcile capability" >&2
    exit 1
fi
echo "migration 0232 adds the deployment capacity reconcile capability"
# Migration 0233 moves every runtime write and row lock on the hosted PAM
# membership projection and its subscription rows behind SECURITY DEFINER
# capabilities.  Join and leave take the account capacity lock and the same
# per-membership advisory lock the runtime took before it locks the row.  It
# adds ten functions and replaces none.
mix_pam_membership_migration="migrations/0233_mix_pam_membership_capabilities.sql"
for required_fragment in \
    'IF northstar_mix_pam_account_capacity_lock(requested_user, expected_username)' \
    "'pam-membership:' || requested_user::pg_catalog.text || ':'" \
    "AND role.role = 'owner'" \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$mix_pam_membership_migration"; then
        echo "migration 0233 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$mix_pam_membership_migration")" -ne 10 ] \
    || [ "$(grep -c "PERFORM pg_catalog.pg_advisory_xact_lock(" "$mix_pam_membership_migration")" -ne 3 ] \
    || grep -q '^CREATE OR REPLACE FUNCTION ' "$mix_pam_membership_migration" \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$mix_pam_membership_migration"; then
    echo "migration 0233 must only add the ten MIX PAM membership capabilities" >&2
    exit 1
fi
echo "migration 0233 adds the ten MIX PAM membership capabilities"

# Migration 0234 moves every runtime write and row lock on the MIX-PAM
# operation journal behind SECURITY DEFINER capabilities.  An operation
# becomes terminal only while its membership is resolved, the result lease is
# fixed at 90 seconds and a retry counts from the stored attempt count.  It
# adds eleven functions and replaces none.
mix_pam_operation_migration="migrations/0234_mix_pam_operation_capabilities.sql"
for required_fragment in \
    "AND membership.state IN ('pending_join', 'pending_leave')" \
    'AND journal.deadline_at <= pg_catalog.clock_timestamp()' \
    'lease_until = pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => 90)' \
    'SELECT journal.delivery_attempt_count + 1 INTO next_attempt' \
    'IF next_attempt >= 20 THEN' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$mix_pam_operation_migration"; then
        echo "migration 0234 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$mix_pam_operation_migration")" -ne 11 ] \
    || grep -q '^CREATE OR REPLACE FUNCTION ' "$mix_pam_operation_migration" \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$mix_pam_operation_migration"; then
    echo "migration 0234 must only add the eleven MIX PAM operation capabilities" >&2
    exit 1
fi
echo "migration 0234 adds the eleven MIX PAM operation capabilities"
# Migration 0235 fixes one 0228 capability forward: an entity subscribing
# itself is refused once the node holds 10,000 live subscriptions, counted
# under the node row lock the function already takes FOR UPDATE.  It only
# replaces that function, adds no lock and keeps the lock order node FOR
# UPDATE, subscribe advisory lock, subscription row lock.
pubsub_node_subscription_limit_migration="migrations/0235_pubsub_node_subscription_limit.sql"
for required_fragment in \
    'CREATE OR REPLACE FUNCTION northstar_pubsub_subscribe(' \
    'SELECT * INTO node_row FROM pubsub_nodes node WHERE node.id = requested_node FOR UPDATE;' \
    'IF live_count >= 10000 THEN' \
    'pg_catalog.hashtextextended(requested_requester, 2));' \
    "'ALTER FUNCTION %I.%s RESET ALL'" \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$pubsub_node_subscription_limit_migration"; then
        echo "migration 0235 is missing: $required_fragment" >&2
        exit 1
    fi
done
pubsub_node_subscription_limit_code=$(grep -v '^[[:space:]]*--' "$pubsub_node_subscription_limit_migration")
node_lock_line=$(printf "%s\n" "$pubsub_node_subscription_limit_code" | grep -n 'FROM pubsub_nodes node WHERE node.id = requested_node FOR UPDATE;' | cut -d: -f1)
advisory_lock_line=$(printf "%s\n" "$pubsub_node_subscription_limit_code" | grep -n 'pg_catalog.pg_advisory_xact_lock(' | cut -d: -f1)
node_limit_line=$(printf "%s\n" "$pubsub_node_subscription_limit_code" | grep -n 'IF live_count >= 10000 THEN' | cut -d: -f1)
if [ "$(grep -c '^CREATE OR REPLACE FUNCTION ' "$pubsub_node_subscription_limit_migration")" -ne 1 ] \
    || [ "$(printf "%s\n" "$pubsub_node_subscription_limit_code" | grep -c 'FOR UPDATE')" -ne 2 ] \
    || [ "$(printf "%s\n" "$pubsub_node_subscription_limit_code" | grep -c 'pg_advisory')" -ne 1 ] \
    || [ -z "$node_lock_line" ] || [ -z "$advisory_lock_line" ] || [ -z "$node_limit_line" ] \
    || [ "$node_lock_line" -ge "$advisory_lock_line" ] \
    || [ "$advisory_lock_line" -ge "$node_limit_line" ] \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|DROP|CREATE[[:space:]]+(FUNCTION|TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$pubsub_node_subscription_limit_migration"; then
    echo "migration 0235 must only replace the PubSub subscribe capability and keep its lock order" >&2
    exit 1
fi
echo "migration 0235 makes PubSub self-subscription keep the node's 10,000-subscription limit"

# Migration 0236 binds the REST administrator and account-owner capabilities
# to the caller's own API session bearer.  A private helper hashes the bearer
# like migration 0174, locks the actor FOR KEY SHARE and the live session FOR
# SHARE.  It drops the ten actor-only identities and recreates each with a
# trailing bearer argument; nothing else changes.
admin_session_binding_migration="migrations/0236_admin_session_bearer_binding.sql"
for required_fragment in \
    "pg_catalog.sha256(pg_catalog.convert_to(presented_bearer, 'UTF8'))" \
    'AND session.expires_at > pg_catalog.clock_timestamp()' \
    'AND (account.is_admin OR NOT require_admin)' \
    'DROP FUNCTION northstar_offline_messages_clear(UUID);' \
    'DROP FUNCTION northstar_release_legal_hold(UUID, UUID, TEXT, UUID);' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$admin_session_binding_migration"; then
        echo "migration 0236 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$admin_session_binding_migration")" -ne 11 ] \
    || [ "$(grep -c '^DROP FUNCTION ' "$admin_session_binding_migration")" -ne 10 ] \
    || [ "$(grep -c 'northstar_api_session_bind_actor(requested_actor' "$admin_session_binding_migration")" -ne 10 ] \
    || grep -q '^CREATE OR REPLACE FUNCTION ' "$admin_session_binding_migration" \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$admin_session_binding_migration"; then
    echo "migration 0236 must only bind the ten REST administrator capabilities to the API session bearer" >&2
    exit 1
fi
echo "migration 0236 binds ten REST administrator and owner capabilities to the API session bearer"

# Migration 0237 binds the remaining REST administrator capabilities to the
# caller's own API session bearer.  The invitation, moderation, runtime
# setting and reconciliation capabilities call the 0236 helper; the account
# status, credential revocation and upload dead-letter capabilities take the
# bearer in place of its digest and hash it themselves.  It drops the nine
# old identities and recreates each; nothing else changes.
admin_session_binding_rest_migration="migrations/0237_admin_session_bearer_binding_rest.sql"
for required_fragment in \
    "session.token_hash=pg_catalog.sha256(pg_catalog.convert_to(presented_bearer,'UTF8'))" \
    "presented_bearer !~ '^[0-9A-Za-z]{64}\$'" \
    'DROP FUNCTION northstar_invitation_revoke(UUID, UUID, UUID);' \
    'DROP FUNCTION northstar_user_set_status_api(UUID, BIGINT, BYTEA, UUID, BOOLEAN, BOOLEAN);' \
    'DROP FUNCTION northstar_upload_retry_dead_letter(UUID, BIGINT, BYTEA, TEXT, BIGINT, UUID, UUID);' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$admin_session_binding_rest_migration"; then
        echo "migration 0237 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$admin_session_binding_rest_migration")" -ne 9 ] \
    || [ "$(grep -c '^DROP FUNCTION ' "$admin_session_binding_rest_migration")" -ne 9 ] \
    || [ "$(grep -c 'northstar_api_session_bind_actor(requested_' "$admin_session_binding_rest_migration")" -ne 6 ] \
    || [ "$(grep -c "pg_catalog.sha256(pg_catalog.convert_to(presented_bearer,'UTF8'))" "$admin_session_binding_rest_migration")" -ne 3 ] \
    || grep -q '^CREATE OR REPLACE FUNCTION ' "$admin_session_binding_rest_migration" \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$admin_session_binding_rest_migration"; then
    echo "migration 0237 must only bind the nine remaining REST administrator capabilities to the API session bearer" >&2
    exit 1
fi
echo "migration 0237 binds the nine remaining REST administrator capabilities to the API session bearer"

# Migration 0238 binds the account owner's REST capabilities to the caller's
# own API session bearer: the API password change, the recovery generation,
# the three passkey capabilities, the session hold and the four OMEMO
# recovery mutations take the bearer in place of its digest and hash it
# themselves. It drops the ten old identities and recreates each; nothing
# else changes.
owner_session_binding_migration="migrations/0238_owner_session_bearer_binding.sql"
for required_fragment in \
    "session.token_hash=pg_catalog.sha256(pg_catalog.convert_to(presented_bearer,'UTF8'))" \
    "requested_session_hash:=pg_catalog.sha256(pg_catalog.convert_to(presented_bearer,'UTF8'));" \
    "token_hash=pg_catalog.sha256(pg_catalog.convert_to(p_bearer,'UTF8'))" \
    "presented_bearer !~ '^[0-9A-Za-z]{64}\$'" \
    "p_bearer !~ '^[0-9A-Za-z]{64}\$'" \
    'DROP FUNCTION northstar_api_session_hold(UUID, BYTEA, BOOLEAN);' \
    'DROP FUNCTION northstar_user_consume_recovery_generation(UUID, BIGINT, BYTEA);' \
    'DROP FUNCTION northstar_omemo_recovery_consume(UUID, BIGINT, BYTEA, UUID, BYTEA, BYTEA);' \
    'requested_user, expected_generation, presented_bearer);' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$owner_session_binding_migration"; then
        echo "migration 0238 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$owner_session_binding_migration")" -ne 10 ] \
    || [ "$(grep -c '^DROP FUNCTION ' "$owner_session_binding_migration")" -ne 10 ] \
    || [ "$(grep -c 'requested_session_hash:=pg_catalog.sha256' "$owner_session_binding_migration")" -ne 4 ] \
    || [ "$(grep -c "sha256(pg_catalog.convert_to(" "$owner_session_binding_migration")" -ne 11 ] \
    || grep -q '^CREATE OR REPLACE FUNCTION ' "$owner_session_binding_migration" \
    || grep -Eiq '^[[:space:]]*(GRANT|TRUNCATE|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX))\b|ALTER[[:space:]]+TABLE\b' "$owner_session_binding_migration"; then
    echo "migration 0238 must only bind the ten account owner REST capabilities to the API session bearer" >&2
    exit 1
fi
echo "migration 0238 binds the ten account owner REST capabilities to the API session bearer"

# Migration 0239 moves the decision to issue authentication material to the
# northstar_auth login: it issues one-time grants bound to a purpose, an
# account, its generation and a material digest, and API session creation,
# FAST issuance and SCRAM login upgrades consume a matching grant. The grant
# table has no foreign key and issuance takes no row lock on users, so a
# runtime transaction holding the account row cannot wait on the auth pool.
auth_grant_migration="migrations/0239_auth_issuance_grants.sql"
for required_fragment in \
    'CREATE TABLE auth_issuance_grants (' \
    "CHECK (purpose IN ('api_session', 'fast_token', 'scram_upgrade'))" \
    'REVOKE ALL ON TABLE auth_issuance_grants FROM PUBLIC;' \
    'FOR UPDATE SKIP LOCKED' \
    "pg_catalog.clock_timestamp() + INTERVAL '60 seconds')" \
    "issuance_grant, 'api_session', requested_user," \
    "issuance_grant, 'fast_token', requested_user," \
    "issuance_grant, 'scram_upgrade', requested_id," \
    "pg_catalog.convert_to('northstar/scram-verifiers/v1', 'UTF8')" \
    'DROP FUNCTION northstar_api_session_create(UUID, UUID, BIGINT, BYTEA, INTEGER, UUID);' \
    'DROP FUNCTION northstar_fast_issue(UUID, UUID, UUID, TEXT, BYTEA, BYTEA, BIGINT, INTEGER, INTEGER, TIMESTAMPTZ, TIMESTAMPTZ);' \
    'DROP FUNCTION northstar_user_apply_login(UUID, TEXT, BIGINT, BYTEA, INTEGER, BYTEA, BYTEA, BYTEA, INTEGER, BYTEA, BYTEA);' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$auth_grant_migration"; then
        echo "migration 0239 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$auth_grant_migration")" -ne 5 ] \
    || [ "$(grep -c '^DROP FUNCTION ' "$auth_grant_migration")" -ne 3 ] \
    || grep -q '^CREATE OR REPLACE FUNCTION ' "$auth_grant_migration" \
    || grep -Eiq 'REFERENCES[[:space:]]+users|^[[:space:]]*GRANT\b' "$auth_grant_migration"; then
    echo "migration 0239 must only add the authentication grant table and its five capabilities" >&2
    exit 1
fi
echo "migration 0239 makes authentication material issuance consume northstar_auth grants"

# Migration 0240 adds stream credentials: the northstar_auth login records the
# digest of a stream's credential for its live-session lease, XEP-0133
# command sessions need a live credential of the owner's stream, and the
# claim lock every runtime XEP-0133 capability takes refuses a claim whose
# stream credential is gone.
stream_credential_migration="migrations/0240_stream_credentials.sql"
for required_fragment in \
    'CREATE TABLE stream_credentials (' \
    'REFERENCES deployment_session_leases(lease_id) ON DELETE CASCADE,' \
    'REVOKE ALL ON TABLE stream_credentials FROM PUBLIC;' \
    'ADD COLUMN stream_lease_id UUID,' \
    'FOR KEY SHARE;' \
    'FOR SHARE OF lease, credential;' \
    "presented_credential !~ '^[0-9A-Za-z]{64}\$'" \
    'DROP FUNCTION northstar_admin_command_create_session(UUID, TEXT, UUID, TEXT, TEXT, TEXT, BIGINT, TEXT, TEXT);' \
    'CREATE OR REPLACE FUNCTION northstar_admin_command_lock_claim(' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$stream_credential_migration"; then
        echo "migration 0240 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$stream_credential_migration")" -ne 4 ] \
    || [ "$(grep -c '^CREATE OR REPLACE FUNCTION ' "$stream_credential_migration")" -ne 1 ] \
    || [ "$(grep -c '^DROP FUNCTION ' "$stream_credential_migration")" -ne 1 ] \
    || grep -Eiq '^[[:space:]]*GRANT\b' "$stream_credential_migration"; then
    echo "migration 0240 must only add stream credentials and bind XEP-0133 command sessions to them" >&2
    exit 1
fi
echo "migration 0240 binds XEP-0133 command sessions to stream credentials from northstar_auth"

# Migration 0241 binds the API operation journal's actor: enqueue proves the
# administrator with its API session bearer and records the database's
# generation, and both cancels prove the canceling administrator the same way.
operation_actor_migration="migrations/0241_api_operation_actor_binding.sql"
for required_fragment in \
    'DROP FUNCTION northstar_api_operation_enqueue(UUID, UUID, UUID, BIGINT, TEXT, TEXT, TEXT, SMALLINT, JSONB, INTEGER, BIGINT, UUID);' \
    'DROP FUNCTION northstar_api_operation_cancel_pending(UUID, UUID);' \
    'DROP FUNCTION northstar_api_operation_cancel_request(UUID, UUID);' \
    'IF NOT northstar_api_session_bind_actor(requested_actor, presented_bearer, TRUE) THEN' \
    'requested_actor, requested_actor, proven_generation,' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$operation_actor_migration"; then
        echo "migration 0241 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$operation_actor_migration")" -ne 3 ] \
    || [ "$(grep -c '^DROP FUNCTION ' "$operation_actor_migration")" -ne 3 ] \
    || [ "$(grep -c 'northstar_api_session_bind_actor(' "$operation_actor_migration")" -ne 3 ] \
    || grep -q 'requested_generation' "$operation_actor_migration" \
    || grep -Eiq '^[[:space:]]*GRANT\b' "$operation_actor_migration"; then
    echo "migration 0241 must only bind the API operation journal's enqueue and cancels to the bearer" >&2
    exit 1
fi
echo "migration 0241 binds the API operation journal's actor to the administrator's bearer"

# Migration 0242 takes the registration decision away from the runtime: the
# invitation requirement and the hourly limit live in registration_policy,
# which only the authentication login sets, and registration consumes a
# one-time grant from that login and hashes the invitation itself.
registration_authority_migration="migrations/0242_registration_authority.sql"
for required_fragment in \
    "CHECK (purpose IN ('api_session', 'fast_token', 'scram_upgrade', 'registration'));" \
    'CREATE TABLE registration_policy (' \
    'REVOKE ALL ON TABLE registration_policy FROM PUBLIC;' \
    'DROP FUNCTION northstar_user_register(UUID, TEXT, TEXT, BYTEA, INTEGER, BYTEA, BYTEA, BYTEA, INTEGER, BYTEA, BYTEA, BYTEA, BOOLEAN, INTEGER, UUID);' \
    "issuance_grant, 'registration', requested_id, 0," \
    'FROM registration_policy policy' \
    "pg_catalog.convert_to(requested_invitation_token,'UTF8'));" \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$registration_authority_migration"; then
        echo "migration 0242 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$registration_authority_migration")" -ne 4 ] \
    || [ "$(grep -c '^DROP FUNCTION ' "$registration_authority_migration")" -ne 1 ] \
    || grep -q '^    invitation_required BOOLEAN,$' "$registration_authority_migration" \
    || grep -q 'registration_rate_per_hour' "$registration_authority_migration" \
    || grep -Eiq '^[[:space:]]*GRANT\b' "$registration_authority_migration"; then
    echo "migration 0242 must only move the registration decision to the database and the authentication login" >&2
    exit 1
fi
echo "migration 0242 makes registration consume a northstar_auth grant and the database's policy"

# Migration 0243 binds C2S MUC actors to stream credentials: the hosted
# domain lives in a migrator-owned row, MUC changes need an authority recorded
# in the same transaction (a stream actor proven by its credential, a remote
# actor of another domain, or a lifecycle or administrator authority checked
# by the database), and the 0240 helpers lock lease and credential rows
# FOR KEY SHARE so a lease renewal no longer waits.
muc_actor_migration="migrations/0243_muc_actor_stream_binding.sql"
for required_fragment in \
    'CREATE TABLE deployment_xmpp_domain (' \
    'CREATE TABLE muc_transaction_authorities (' \
    'REVOKE ALL ON TABLE deployment_xmpp_domain FROM PUBLIC;' \
    'REVOKE ALL ON TABLE muc_transaction_authorities FROM PUBLIC;' \
    'DEFERRABLE INITIALLY DEFERRED' \
    'FOR KEY SHARE OF lease, credential, account;' \
    'FOR KEY SHARE OF lease, credential;' \
    "presented_credential !~ '^[0-9A-Za-z]{64}\$'" \
    'CREATE OR REPLACE FUNCTION northstar_admin_command_lock_claim(' \
    'CREATE OR REPLACE FUNCTION northstar_stream_credential_bind_actor(' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$muc_actor_migration"; then
        echo "migration 0243 is missing: $required_fragment" >&2
        exit 1
    fi
done
if grep -Fq 'FOR SHARE OF lease, credential;' "$muc_actor_migration" \
    || [ "$(grep -c '^CREATE FUNCTION ' "$muc_actor_migration")" -ne 8 ] \
    || [ "$(grep -c '^CREATE OR REPLACE FUNCTION ' "$muc_actor_migration")" -ne 22 ] \
    || grep -Eq '^DROP FUNCTION ' "$muc_actor_migration" \
    || grep -Eiq '^[[:space:]]*GRANT\b' "$muc_actor_migration"; then
    echo "migration 0243 must only add the MUC transaction authority and re-pin the replaced capabilities" >&2
    exit 1
fi
echo "migration 0243 binds C2S MUC actors to stream credentials"

# Migration 0244 binds C2S PEP and PubSub actors to stream credentials: each
# capability that changes a node, its items, affiliations or subscriptions
# drops its caller-trusted signature and takes the actor's credential last.
pubsub_actor_migration="migrations/0244_pubsub_pep_actor_stream_binding.sql"
for required_fragment in \
    'CREATE FUNCTION northstar_pep_owner_require(' \
    'CREATE FUNCTION northstar_pep_subscriber_require(' \
    'CREATE FUNCTION northstar_pep_subscription_actor_require(' \
    'CREATE FUNCTION northstar_stream_jid_require(' \
    'FROM northstar_stream_credential_actor(presented_credential) proven' \
    "USING ERRCODE = '42501';" \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$pubsub_actor_migration"; then
        echo "migration 0244 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$pubsub_actor_migration")" -ne 28 ] \
    || [ "$(grep -c '^DROP FUNCTION ' "$pubsub_actor_migration")" -ne 24 ] \
    || [ "$(grep -c '^    presented_credential TEXT$' "$pubsub_actor_migration")" -ne 28 ] \
    || [ "$(grep -c '^    PERFORM northstar_\(pep_owner_require\|pep_subscriber_require\|pep_subscription_actor_require\|stream_jid_require\)(' "$pubsub_actor_migration")" -ne 24 ] \
    || grep -q '^CREATE OR REPLACE FUNCTION ' "$pubsub_actor_migration" \
    || grep -Eiq '^[[:space:]]*GRANT\b' "$pubsub_actor_migration"; then
    echo "migration 0244 must only bind the PEP and PubSub actors to stream credentials" >&2
    exit 1
fi
echo "migration 0244 binds C2S PEP and PubSub actors to stream credentials"

# Migration 0245 binds C2S MIX actors to stream credentials: each capability
# that changes a channel, its access lists, its participants or a PAM
# membership drops its caller-trusted signature and takes the actor's
# credential last.
mix_actor_migration="migrations/0245_mix_actor_stream_binding.sql"
for required_fragment in \
    'CREATE FUNCTION northstar_mix_participant_require(' \
    'CREATE FUNCTION northstar_stream_account_require(' \
    'FROM northstar_stream_credential_actor(presented_credential) proven' \
    "USING ERRCODE = '42501';" \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$mix_actor_migration"; then
        echo "migration 0245 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$mix_actor_migration")" -ne 20 ] \
    || [ "$(grep -c '^DROP FUNCTION ' "$mix_actor_migration")" -ne 18 ] \
    || [ "$(grep -c '^    presented_credential TEXT$' "$mix_actor_migration")" -ne 20 ] \
    || [ "$(grep -c '^    PERFORM northstar_\(stream_jid_require\|mix_participant_require\|stream_account_require\)(' "$mix_actor_migration")" -ne 19 ] \
    || grep -q '^CREATE OR REPLACE FUNCTION ' "$mix_actor_migration" \
    || grep -Eiq '^[[:space:]]*GRANT\b' "$mix_actor_migration"; then
    echo "migration 0245 must only bind the MIX actors to stream credentials" >&2
    exit 1
fi
echo "migration 0245 binds C2S MIX actors to stream credentials"

# Migration 0246 binds the abuse report and appeal actors to the caller's API
# session bearer: both drop their caller-trusted signature, take the bearer
# last and prove the actor with the private 0236 helper.
report_bearer_migration="migrations/0246_abuse_report_bearer_binding.sql"
for required_fragment in \
    'DROP FUNCTION northstar_abuse_report_create(UUID, UUID, TEXT, TEXT, TEXT, UUID[], TEXT[], TEXT[], UUID);' \
    'DROP FUNCTION northstar_abuse_appeal_create(UUID, UUID, UUID, TEXT, UUID);' \
    'IF NOT northstar_api_session_bind_actor(requested_reporter, presented_bearer, FALSE) THEN' \
    'IF NOT northstar_api_session_bind_actor(requested_appellant, presented_bearer, FALSE) THEN' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$report_bearer_migration"; then
        echo "migration 0246 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$report_bearer_migration")" -ne 2 ] \
    || [ "$(grep -c '^DROP FUNCTION ' "$report_bearer_migration")" -ne 2 ] \
    || [ "$(grep -c '^    presented_bearer TEXT$' "$report_bearer_migration")" -ne 2 ] \
    || grep -q 'FROM users account' "$report_bearer_migration" \
    || grep -q '^CREATE OR REPLACE FUNCTION ' "$report_bearer_migration" \
    || grep -Eiq '^[[:space:]]*GRANT\b' "$report_bearer_migration"; then
    echo "migration 0246 must only bind the report and appeal actors to the API session bearer" >&2
    exit 1
fi
echo "migration 0246 binds the report and appeal actors to API session bearers"

# Migration 0247 folds spellings of the hosted domain (case, NFKC, a final
# dot or ideographic full stop) before deciding that an actor is remote, and
# refuses remote domains the database cannot see are canonical.
hosted_fold_migration="migrations/0247_hosted_domain_fold.sql"
for required_fragment in \
    'DROP FUNCTION northstar_jid_is_hosted(text);' \
    "pg_catalog.lower(folded)" \
    "pg_catalog.normalize(folded, 'NFKC')" \
    "pg_catalog.normalize(requested_domain, 'NFC')" \
    "IF NOT northstar_xmpp_domain_canonical(domain) THEN" \
    "pg_catalog.substr(label, 3, 2) = '--'" \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$hosted_fold_migration"; then
        echo "migration 0247 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$hosted_fold_migration")" -ne 3 ] \
    || [ "$(grep -c '^DROP FUNCTION ' "$hosted_fold_migration")" -ne 1 ] \
    || grep -q 'RETURN bare = hosted' "$hosted_fold_migration" \
    || grep -q '^CREATE OR REPLACE FUNCTION ' "$hosted_fold_migration" \
    || grep -Eiq '^[[:space:]]*GRANT\b' "$hosted_fold_migration"; then
    echo "migration 0247 must only replace the hosted-domain predicate and add its private helpers" >&2
    exit 1
fi
echo "migration 0247 folds hosted-domain spellings and refuses non-canonical remote domains"

# Migration 0248 records the peer-domain credential the authentication login
# issues for a verified S2S or component connection, and makes the MUC
# remote-actor branches require it. The hosted domain is never a peer domain.
peer_credential_migration="migrations/0248_federation_peer_credentials.sql"
for required_fragment in \
    'CREATE TABLE federation_peer_leases (' \
    'CREATE TABLE federation_peer_domains (' \
    'RETURN COALESCE(northstar_jid_is_hosted(requested_domain) = FALSE, FALSE);' \
    "OR requested_lease_seconds NOT BETWEEN 30 AND 600" \
    "WHERE lease.credential_digest = pg_catalog.sha256(" \
    "AND lease.lease_until > pg_catalog.clock_timestamp()" \
    "FOR KEY SHARE OF lease, peer;" \
    "AND authority.source = 'remote'" \
    "northstar_jid_domain(requested_bare_jid) THEN" \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$peer_credential_migration"; then
        echo "migration 0248 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$peer_credential_migration")" -ne 10 ] \
    || [ "$(grep -c '^CREATE OR REPLACE FUNCTION ' "$peer_credential_migration")" -ne 3 ] \
    || [ "$(grep -c '^CREATE TABLE ' "$peer_credential_migration")" -ne 2 ] \
    || grep -q '^DROP ' "$peer_credential_migration" \
    || grep -Eiq '^[[:space:]]*GRANT\b' "$peer_credential_migration"; then
    echo "migration 0248 must only add the peer leases, their capabilities and the three MUC remote branches" >&2
    exit 1
fi
echo "migration 0248 requires a verified peer connection's credential for remote MUC actors"

# Migration 0249 makes the four private PubSub, PEP and MIX actor proofs ask
# for the peer-domain credential of a remote actor.
peer_proof_migration="migrations/0249_federation_peer_credentials_pubsub_mix.sql"
for required_fragment in \
    'CREATE OR REPLACE FUNCTION northstar_stream_jid_require(' \
    'CREATE OR REPLACE FUNCTION northstar_mix_participant_require(' \
    'CREATE OR REPLACE FUNCTION northstar_pep_subscriber_require(' \
    'CREATE OR REPLACE FUNCTION northstar_pep_subscription_actor_require(' \
    'ELSIF northstar_remote_actor_connection(requested_actor_jid, presented_credential) IS NULL THEN' \
    'ELSIF northstar_remote_actor_connection(requested_subscriber_jid, presented_credential) IS NULL THEN' \
    'SELECT 1 FROM northstar_peer_credential_domains(presented_credential))' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$peer_proof_migration"; then
        echo "migration 0249 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE OR REPLACE FUNCTION ' "$peer_proof_migration")" -ne 4 ] \
    || grep -q '^CREATE FUNCTION \|^CREATE TABLE \|^DROP ' "$peer_proof_migration" \
    || grep -q 'a remote actor presents no stream credential' "$peer_proof_migration" \
    || grep -Eiq '^[[:space:]]*GRANT\b' "$peer_proof_migration"; then
    echo "migration 0249 must only replace the four private PubSub, PEP and MIX actor proofs" >&2
    exit 1
fi
echo "migration 0249 requires a verified peer connection's credential for remote PubSub, PEP and MIX actors"

# Migration 0250 gives each MUC room a groupchat sequence and a short ledger
# that names the archive row of each sequence, so a node can refill a lost
# cross-node groupchat. It adds no content and changes no existing routine.
groupchat_sequence_migration="migrations/0250_muc_groupchat_sequence.sql"
for required_fragment in \
    'CREATE TABLE muc_groupchat_sequences (' \
    'CREATE TABLE muc_groupchat_ledger (' \
    'AND message.xmin = pg_catalog.pg_current_xact_id()::xid) THEN' \
    'SET last_sequence = counter.last_sequence + 1' \
    'AND ledger.sequence <= allocated - 10000;' \
    '       FOR SHARE;' \
    'OR pg_catalog.cardinality(requested_rooms) > 256 THEN' \
    'OR requested_through - requested_after > 256 THEN' \
    'AND message.retracted_at IS NULL' \
    "OR requested_limit NOT BETWEEN 1 AND 5000 THEN" \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$groupchat_sequence_migration"; then
        echo "migration 0250 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$groupchat_sequence_migration")" -ne 5 ] \
    || [ "$(grep -c '^CREATE TABLE ' "$groupchat_sequence_migration")" -ne 2 ] \
    || grep -q '^CREATE OR REPLACE \|^DROP \|^ALTER TABLE ' "$groupchat_sequence_migration" \
    || grep -Eiq '^[[:space:]]*GRANT\b' "$groupchat_sequence_migration"; then
    echo "migration 0250 must only add the groupchat sequence tables and their five capabilities" >&2
    exit 1
fi
echo "migration 0250 sequences MUC groupchat per room and bounds its ledger"

# Migration 0251 adds one bounded runtime read for the roster and
# subscription reconcile worker. It adds no table and changes no routine.
roster_reconcile_migration="migrations/0251_roster_reconcile_heads.sql"
for required_fragment in \
    'CREATE FUNCTION northstar_roster_reconcile_heads(' \
    'OR pg_catalog.cardinality(requested_accounts) > 512' \
    '- pg_catalog.make_interval(secs => 60);' \
    'AND requested.generation = account.auth_generation' \
    'WHERE NOT account.is_disabled;' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$roster_reconcile_migration"; then
        echo "migration 0251 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$roster_reconcile_migration")" -ne 1 ] \
    || grep -q '^CREATE TABLE \|^CREATE OR REPLACE \|^DROP \|^ALTER TABLE ' "$roster_reconcile_migration" \
    || grep -Eiq '^[[:space:]]*GRANT\b' "$roster_reconcile_migration"; then
    echo "migration 0251 must only add the roster reconcile read" >&2
    exit 1
fi
echo "migration 0251 bounds the roster and subscription reconcile read"

# Migration 0252 adds the bounded MUC private delivery outbox, its receiver
# list and one index on the occupancy incarnation. It changes no routine.
private_outbox_migration="migrations/0252_muc_private_outbox.sql"
for required_fragment in \
    'CREATE TABLE cluster_muc_private_receivers (' \
    'CREATE TABLE cluster_muc_private_outbox (' \
    'CREATE INDEX cluster_muc_occupancies_incarnation_idx' \
    "AND occupancy.state IN ('active', 'suspended');" \
    'SELECT 1 FROM cluster_muc_private_outbox LIMIT 20000) total) >= 20000' \
    'WHERE pending.target_node_id = owner_node LIMIT 5000) per_node) >= 5000 THEN' \
    'now_at + pg_catalog.make_interval(secs => 120),' \
    'OR pg_catalog.cardinality(requested_ids) > 256 THEN' \
    'OR requested_limit NOT BETWEEN 1 AND 256 THEN' \
    'FOR UPDATE SKIP LOCKED' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$private_outbox_migration"; then
        echo "migration 0252 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$private_outbox_migration")" -ne 5 ] \
    || [ "$(grep -c '^CREATE TABLE ' "$private_outbox_migration")" -ne 2 ] \
    || grep -q '^CREATE OR REPLACE \|^DROP \|^ALTER TABLE ' "$private_outbox_migration" \
    || grep -Eiq '^[[:space:]]*GRANT\b' "$private_outbox_migration"; then
    echo "migration 0252 must only add the private outbox tables and their five capabilities" >&2
    exit 1
fi
echo "migration 0252 bounds the MUC private delivery outbox"

# Migration 0253 adds one bounded runtime read of session lease liveness
# for the presence liveness worker. It adds no table and changes no routine.
presence_liveness_migration="migrations/0253_presence_liveness.sql"
for required_fragment in \
    'CREATE FUNCTION northstar_session_leases_alive(' \
    'OR pg_catalog.cardinality(requested_jids) > 2048 THEN' \
    'AND lease.lease_until > pg_catalog.statement_timestamp();' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$presence_liveness_migration"; then
        echo "migration 0253 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$presence_liveness_migration")" -ne 1 ] \
    || grep -q '^CREATE TABLE \|^CREATE OR REPLACE \|^DROP \|^ALTER TABLE ' "$presence_liveness_migration" \
    || grep -Eiq '^[[:space:]]*GRANT\b' "$presence_liveness_migration"; then
    echo "migration 0253 must only add the session liveness read" >&2
    exit 1
fi
echo "migration 0253 bounds the session lease liveness read"

# Migration 0254 records which roster version a resumable stream had
# received. It adds one ungranted column and two exact-stream capabilities.
sm_roster_version_migration="migrations/0254_sm_roster_version.sql"
for required_fragment in \
    'ADD COLUMN roster_version BIGINT' \
    'CONSTRAINT sm_resume_sessions_roster_version_range CHECK (roster_version >= 0);' \
    'AND stream.connection_id = requested_connection' \
    'AND stream.claim_token IS NULL' \
    'AND stream.claim_token = requested_claim;' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$sm_roster_version_migration"; then
        echo "migration 0254 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$sm_roster_version_migration")" -ne 2 ] \
    || [ "$(grep -c '^ALTER TABLE ' "$sm_roster_version_migration")" -ne 1 ] \
    || grep -q '^CREATE TABLE \|^CREATE OR REPLACE \|^DROP ' "$sm_roster_version_migration" \
    || grep -Eiq '^[[:space:]]*GRANT\b' "$sm_roster_version_migration"; then
    echo "migration 0254 must only add the stream roster version" >&2
    exit 1
fi
echo "migration 0254 records the roster version of a resumable stream"

# Migration 0255 adds the REST password reset of another account. It takes
# the administrator's own bearer and refuses the authorizing account.
admin_password_reset_migration="migrations/0255_admin_password_reset.sql"
for required_fragment in \
    'IF NOT northstar_user_credentials_valid(' \
    "presented_bearer !~ '^[0-9A-Za-z]{64}\$'" \
    'PERFORM pg_catalog.pg_advisory_xact_lock(5645368709120101);' \
    "AND session.token_hash=pg_catalog.sha256(pg_catalog.convert_to(presented_bearer,'UTF8'))" \
    'IF requested_actor_id=requested_target_id THEN RETURN -3; END IF;' \
    'auth_generation=auth_generation+1' \
    "'admin.user.password.change'" \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$admin_password_reset_migration"; then
        echo "migration 0255 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$admin_password_reset_migration")" -ne 1 ] \
    || grep -q '^ALTER TABLE \|^CREATE TABLE \|^CREATE OR REPLACE \|^DROP ' "$admin_password_reset_migration" \
    || grep -Eiq '^[[:space:]]*GRANT\b' "$admin_password_reset_migration"; then
    echo "migration 0255 must only add the administrator password reset" >&2
    exit 1
fi
echo "migration 0255 lets an administrator reset the password of another account"

# Migration 0256 lets a live stream change the password of its own account.
# The credential write of 0108 stays closed to the runtime.
own_password_change_migration="migrations/0256_own_password_change.sql"
for required_fragment in \
    'PERFORM northstar_stream_account_require(requested_id, NULL, presented_credential);' \
    'RETURN northstar_user_change_password_stream(' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$own_password_change_migration"; then
        echo "migration 0256 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$own_password_change_migration")" -ne 1 ] \
    || grep -q '^ALTER TABLE \|^CREATE TABLE \|^CREATE OR REPLACE \|^DROP ' "$own_password_change_migration" \
    || grep -Eiq '^[[:space:]]*GRANT\b' "$own_password_change_migration"; then
    echo "migration 0256 must only add the password change of a live stream" >&2
    exit 1
fi
echo "migration 0256 lets a live stream change the password of its own account"

# Migration 0257 ends the session leases of a stopped process. It keeps the
# rows, so the recovery rules of 0157 still decide about each stream.
abandoned_leases_migration="migrations/0257_abandoned_session_leases.sql"
for required_fragment in \
    'CREATE FUNCTION northstar_session_end_abandoned_leases()' \
    'SET lease_until = pg_catalog.clock_timestamp(),' \
    'WHERE lease.lease_until > pg_catalog.clock_timestamp();' \
    'SET live_lease_until = LEAST(stream.live_lease_until, pg_catalog.clock_timestamp()),' \
    'CREATE FUNCTION northstar_cluster_muc_occupancy_end_abandoned()' \
    "WHERE occupancy.state = 'active'" \
    'AND occupancy.sm_session_id IS NULL' \
    'CREATE FUNCTION northstar_s2s_outbox_end_abandoned_claims()' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$abandoned_leases_migration"; then
        echo "migration 0257 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$abandoned_leases_migration")" -ne 3 ] \
    || grep -q '^CREATE TABLE \|^CREATE OR REPLACE \|^DROP \|^ALTER TABLE \|DELETE FROM' "$abandoned_leases_migration" \
    || grep -Eiq '^[[:space:]]*GRANT\b' "$abandoned_leases_migration"; then
    echo "migration 0257 must only add the end of abandoned leases" >&2
    exit 1
fi
echo "migration 0257 ends the session leases of a stopped process"

# Migration 0258 replaces the authority check of 0243 only to keep registration
# from opening a members-only room.
members_only_registration_migration="migrations/0258_muc_members_only_registration.sql"
for required_fragment in \
    'CREATE OR REPLACE FUNCTION northstar_muc_authority_require(' \
    'SELECT room.allow_registration AND NOT room.members_only,' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$members_only_registration_migration"; then
        echo "migration 0258 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE OR REPLACE FUNCTION ' "$members_only_registration_migration")" -ne 1 ] \
    || grep -q '^CREATE TABLE \|^CREATE FUNCTION \|^DROP \|^ALTER TABLE \|DELETE FROM' "$members_only_registration_migration" \
    || grep -Eiq '^[[:space:]]*GRANT\b' "$members_only_registration_migration"; then
    echo "migration 0258 must only replace the authority check" >&2
    exit 1
fi
echo "migration 0258 keeps registration from opening a members-only room"

# Migration 0259 records the remote creator of a room and limits what one
# remote user, one remote domain and all remote users can create.
remote_room_limits_migration="migrations/0259_remote_muc_room_limits.sql"
for required_fragment in \
    'ALTER TABLE muc_rooms ADD COLUMN remote_creator_jid TEXT;' \
    'CREATE INDEX muc_rooms_remote_creator_idx' \
    'CREATE OR REPLACE FUNCTION northstar_muc_room_reserve(' \
    "AND authority.source = 'remote'" \
    'PERFORM pg_catalog.pg_advisory_xact_lock(1314079572, 5);' \
    'GREATEST(limits.muc_rooms_per_owner_limit, limits.muc_room_limit / 10),' \
    'limits.muc_room_limit / 2' \
    "RAISE EXCEPTION '% capacity exhausted for muc_room', exhausted" \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$remote_room_limits_migration"; then
        echo "migration 0259 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE OR REPLACE FUNCTION ' "$remote_room_limits_migration")" -ne 1 ] \
    || [ "$(grep -c '^ALTER TABLE ' "$remote_room_limits_migration")" -ne 1 ] \
    || grep -q '^CREATE TABLE \|^CREATE FUNCTION \|^DROP \|DELETE FROM' "$remote_room_limits_migration" \
    || grep -Eiq '^[[:space:]]*GRANT\b' "$remote_room_limits_migration"; then
    echo "migration 0259 must only record the remote creator and replace the room reservation" >&2
    exit 1
fi
echo "migration 0259 limits the rooms that remote users can create"

# Migration 0260 stores an anti-abuse actor state only when something is
# charged to it: the lock inserts nothing, and persist skips an uncharged
# state without a row. The advisory lock of each actor stays the gate.
charged_states_migration="migrations/0260_abuse_actor_states_on_charge.sql"
for required_fragment in \
    'CREATE OR REPLACE FUNCTION northstar_abuse_actor_states_lock(' \
    'CREATE OR REPLACE FUNCTION northstar_abuse_actor_states_persist(' \
    "RAISE EXCEPTION 'anti-abuse actor state is busy' USING ERRCODE = '55P03';" \
    'LEFT JOIN abuse_actor_states state ON state.state_key = requested.state_key' \
    'northstar_abuse_actor_state_lock_held(' \
    'WHERE incoming.sequence > 0' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$charged_states_migration"; then
        echo "migration 0260 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE OR REPLACE FUNCTION ' "$charged_states_migration")" -ne 2 ] \
    || [ "$(grep -c 'INSERT INTO ' "$charged_states_migration")" -ne 1 ] \
    || grep -q '^CREATE FUNCTION \|^CREATE TABLE \|^DROP \|^ALTER TABLE ' "$charged_states_migration" \
    || grep -Eiq '^[[:space:]]*GRANT\b' "$charged_states_migration"; then
    echo "migration 0260 must only replace the two actor state capabilities" >&2
    exit 1
fi
echo "migration 0260 stores an anti-abuse actor state only when something is charged to it"

# Migration 0261 replaces two passkey capabilities and the registration under
# their signatures. The registration judges the invitation before the name.
account_authority_migration="migrations/0261_account_enumeration_and_passkey_authority.sql"
for required_fragment in \
    'CREATE OR REPLACE FUNCTION northstar_passkey_accept(' \
    "(stored #- '{cred,counter}' #- '{cred,backup_state}' #- '{cred,backup_eligible}')" \
    'CREATE OR REPLACE FUNCTION northstar_passkey_challenge(' \
    "WHERE user_id=p_user AND kind='register')>=4 THEN" \
    'CREATE OR REPLACE FUNCTION northstar_user_register(' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$account_authority_migration"; then
        echo "migration 0261 is missing: $required_fragment" >&2
        exit 1
    fi
done
last_invitation_line=$(grep -n "RETURN 'invitation_rejected';" "$account_authority_migration" | tail -n 1 | cut -d: -f1)
username_line=$(grep -n 'FROM users WHERE username=requested_username' "$account_authority_migration" | cut -d: -f1)
if [ "$(grep -c '^CREATE OR REPLACE FUNCTION ' "$account_authority_migration")" -ne 3 ] \
    || [ -z "$last_invitation_line" ] || [ -z "$username_line" ] \
    || [ "$username_line" -le "$last_invitation_line" ] \
    || grep -Eiq '^[[:space:]]*(GRANT|DROP|CREATE[[:space:]]+(FUNCTION|TABLE|TRIGGER|INDEX)|ALTER[[:space:]]+TABLE)\b' "$account_authority_migration"; then
    echo "migration 0261 must only replace the passkey and registration capabilities" >&2
    exit 1
fi
echo "migration 0261 closes the passkey and registration gaps"

# Migration 0262 gives each publisher a share of the PubSub event outbox, lets
# an owner add only the owner's own JIDs, and limits the places of one remote
# domain and the affiliations of a node. Every path locks the shard rows in
# ascending order, and the shard row comes before the stream row.
publisher_shares_migration="migrations/0262_pubsub_publisher_shares.sql"
for required_fragment in \
    'CREATE TABLE pubsub_event_outbox_publisher_capacity (' \
    'CREATE FUNCTION northstar_pubsub_outbox_publisher(' \
    'CREATE FUNCTION northstar_pubsub_outbox_shards_lock(' \
    'CREATE FUNCTION account_pubsub_event_outbox_deletions()' \
    'CREATE OR REPLACE FUNCTION northstar_pubsub_outbox_enqueue(' \
    'CREATE OR REPLACE FUNCTION northstar_pubsub_affiliations_apply(' \
    'CREATE OR REPLACE FUNCTION northstar_pubsub_subscriptions_owner_set(' \
    'CREATE OR REPLACE FUNCTION northstar_pubsub_subscribe(' \
    'CREATE OR REPLACE FUNCTION northstar_pep_subscription_insert(' \
    'IF publisher_row.earlier_rows >= 97' \
    'OR publisher_row.earlier_bytes >= 8388608' \
    'OR generic * (domain_row.generic_rows + 1) > 390 THEN' \
    "AND pg_catalog.split_part(change.jid, '/', 1) <> requested_requester" \
    'IF live_count >= 2500 THEN' \
    'IF node_subscriptions >= 2500 THEN' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$publisher_shares_migration"; then
        echo "migration 0262 is missing: $required_fragment" >&2
        exit 1
    fi
done
shard_lock_line=$(grep -n 'SELECT \* INTO shard_row' "$publisher_shares_migration" | cut -d: -f1)
stream_row_line=$(grep -n 'INSERT INTO pubsub_event_streams AS stream' "$publisher_shares_migration" | cut -d: -f1)
if [ "$(grep -c 'ORDER BY capacity.shard' "$publisher_shares_migration")" -ne 2 ] \
    || [ -z "$shard_lock_line" ] || [ -z "$stream_row_line" ] \
    || [ "$stream_row_line" -le "$shard_lock_line" ] \
    || grep -q '^DROP FUNCTION \|^DROP TABLE ' "$publisher_shares_migration" \
    || grep -Eiq '^[[:space:]]*GRANT\b' "$publisher_shares_migration"; then
    echo "migration 0262 must keep the outbox lock order, the signatures and the grants" >&2
    exit 1
fi
echo "migration 0262 shares the PubSub event outbox and a node's places between publishers"

# Migration 0263 records the sender of a MIX delivery for the block lists of
# the recipients, removes participants with a withdrawn allowance, and limits
# the access lists and open invitations of a channel. The functions it takes
# over from 0230 keep the concurrency invariants checked there.
mix_peer_controls_migration="migrations/0263_mix_peer_controls.sql"
for required_fragment in \
    'ALTER TABLE mix_delivery_events ADD COLUMN sender_jid VARCHAR(3071);' \
    'ALTER TABLE mix_delivery_dead_letters ADD COLUMN sender_jid VARCHAR(3071);' \
    'DROP FUNCTION northstar_mix_delivery_event_insert(uuid,uuid,text,text,uuid,bool,bool);' \
    'CREATE FUNCTION northstar_mix_delivery_event_insert(' \
    'ON CONFLICT (event_id) DO NOTHING' \
    'WHERE event.event_id = letter.event_id' \
    'OR existing.sender_jid IS DISTINCT FROM letter.sender_jid' \
    'CREATE FUNCTION northstar_mix_disallowed_participants_remove(' \
    "AND channel.access_model = 'allowlist'" \
    'PERFORM northstar_stream_jid_require(requested_actor, presented_credential);' \
    'AND invitation.consumed_at IS NULL) >= 1000 THEN' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$mix_peer_controls_migration"; then
        echo "migration 0263 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE OR REPLACE FUNCTION ' "$mix_peer_controls_migration")" -ne 5 ] \
    || [ "$(grep -c '^CREATE FUNCTION ' "$mix_peer_controls_migration")" -ne 2 ] \
    || [ "$(grep -c '>= 10000 THEN' "$mix_peer_controls_migration")" -ne 3 ] \
    || [ "$(grep -c '^DROP ' "$mix_peer_controls_migration")" -ne 1 ] \
    || [ "$(grep -c '^ALTER TABLE ' "$mix_peer_controls_migration")" -ne 2 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX))\b' "$mix_peer_controls_migration"; then
    echo "migration 0263 must only record the sender and change the MIX capabilities it names" >&2
    exit 1
fi
echo "migration 0263 closes the MIX gaps for blocked, withdrawn and unlimited peers"

# Migration 0264 bounds the roster change log of one account by its size. The
# trigger runs as the writer and must never remove the version just written.
roster_log_migration="migrations/0264_roster_log_size.sql"
for required_fragment in \
    'ADD COLUMN entry_bytes INTEGER NOT NULL GENERATED ALWAYS AS (' \
    'AFTER INSERT ON roster_change_log' \
    'AND entry.version < NEW.version' \
    'AND since.bytes >= 8388608' \
    "'ALTER FUNCTION %I.northstar_roster_log_trim() SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.northstar_roster_log_trim() FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$roster_log_migration"; then
        echo "migration 0264 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE FUNCTION ' "$roster_log_migration")" -ne 1 ] \
    || grep -q 'SECURITY DEFINER\|^CREATE OR REPLACE FUNCTION \|^CREATE TABLE \|^DROP ' "$roster_log_migration" \
    || grep -Eiq '^[[:space:]]*GRANT\b' "$roster_log_migration"; then
    echo "migration 0264 must only add the size limit of the roster change log" >&2
    exit 1
fi
echo "migration 0264 bounds the roster change log of one account by its size"

# Migration 0265 checks the lease of a PubSub delivery on the row it locked. It
# replaces one capability and changes nothing else.
pubsub_claim_once_migration="migrations/0265_pubsub_outbox_claim_once.sql"
if [ "$(grep -c '^CREATE OR REPLACE FUNCTION northstar_pubsub_outbox_claim($' "$pubsub_claim_once_migration")" -ne 1 ] \
    || [ "$(grep -c 'FUNCTION ' "$pubsub_claim_once_migration")" -ne 4 ] \
    || [ "$(grep -Fc 'AND (current.lease_until IS NULL OR current.lease_until <= pg_catalog.clock_timestamp())' "$pubsub_claim_once_migration")" -ne 2 ] \
    || [ "$(grep -c 'SECURITY DEFINER' "$pubsub_claim_once_migration")" -ne 1 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|DROP|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX))\b' "$pubsub_claim_once_migration"; then
    echo "migration 0265 must only check the lease of a PubSub delivery on the locked row" >&2
    exit 1
fi
echo "migration 0265 leases a PubSub delivery to one worker only"

# Migration 0266 gives strangers their own part of the offline queue, the
# event outbox and the open invitations of a MIX channel.
stranger_shares_migration="migrations/0266_stranger_shares.sql"
for required_fragment in \
    'CREATE FUNCTION northstar_offline_queue_share(' \
    "AND contact.subscription IN ('to', 'from', 'both')" \
    'CREATE FUNCTION northstar_offline_queue_admits(' \
    'IF held_messages >= max_messages OR held_bytes > max_bytes - requested_bytes THEN' \
    'OR (held_messages < max_messages / 4' \
    'CREATE FUNCTION northstar_pubsub_outbox_subscriber(' \
    "RETURN 'subscriber-domain:' || CASE" \
    'DROP FUNCTION northstar_pubsub_outbox_enqueue(' \
    'CREATE FUNCTION northstar_pubsub_outbox_enqueue(' \
    'ELSE northstar_pubsub_outbox_subscriber(requested_payer_jid) END;' \
    'IF publisher_row.earlier_rows >= 97' \
    'PERFORM northstar_stream_jid_require(requested_inviter, presented_credential);' \
    'AND invitation.consumed_at IS NULL) >= 1000 THEN' \
    'AND invitation.consumed_at IS NULL) >= 50' \
    "AND role.role IN ('owner', 'administrator'))) >= 750" \
    "pg_catalog.split_part(requested_inviter, '@', 2))" \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$stranger_shares_migration"; then
        echo "migration 0266 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE OR REPLACE FUNCTION ' "$stranger_shares_migration")" -ne 2 ] \
    || [ "$(grep -c '^CREATE FUNCTION ' "$stranger_shares_migration")" -ne 4 ] \
    || [ "$(grep -c '^DROP ' "$stranger_shares_migration")" -ne 1 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|ALTER[[:space:]]+TABLE|CREATE[[:space:]]+(TABLE|TRIGGER|INDEX))\b' "$stranger_shares_migration"; then
    echo "migration 0266 must only add the shares of strangers" >&2
    exit 1
fi
echo "migration 0266 keeps strangers from using up what others need"

# Migration 0267 corrects two functions of 0266 and adds nothing.
share_corrections_migration="migrations/0267_stranger_share_corrections.sql"
for required_fragment in \
    'IF hosted IS NULL OR northstar_jid_is_hosted(requested_address) IS TRUE OR EXISTS (' \
    "IF address_domain IN ('conference.' || hosted, 'mix.' || hosted, 'pubsub.' || hosted) THEN" \
    "RETURN 'stranger';" \
    "pg_catalog.split_part(invitation.inviter_jid, '@', 2))));" \
    'AND invitation.consumed_at IS NULL) >= 50' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$share_corrections_migration"; then
        echo "migration 0267 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE OR REPLACE FUNCTION ' "$share_corrections_migration")" -ne 2 ] \
    || [ "$(grep -c '^CREATE ' "$share_corrections_migration")" -ne 2 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|DROP|ALTER[[:space:]]+TABLE)\b' "$share_corrections_migration"; then
    echo "migration 0267 must only correct the shares of 0266" >&2
    exit 1
fi
echo "migration 0267 corrects the parts of an offline queue and void invitations"

# Migration 0268 adds one scope to a function, ends a stream whose queue is
# full, and adds two functions.
replaced_stream_migration="migrations/0268_replaced_and_suspended_streams.sql"
for required_fragment in \
    "('single','user','before_generation','full','all','expired','replaced')" \
    'AND stream.connection_id<>requested_id' \
    'WHERE successor.connection_id=requested_id' \
    'AND successor.lease_until>clock_timestamp())' \
    'CREATE FUNCTION northstar_sm_queue_append_resource(' \
    'CREATE FUNCTION northstar_sm_account_streams(' \
    "AND stream.claim_purpose IS DISTINCT FROM 'teardown'" \
    "AND northstar_offline_queue_share(requested_user, sender_bare) = 'stranger'" \
    'HAVING pg_catalog.count(*) >= max_stanzas / 4' \
    'appended := northstar_sm_queue_append_suspended(' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$replaced_stream_migration"; then
        echo "migration 0268 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE ' "$replaced_stream_migration")" -ne 4 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|DROP|ALTER[[:space:]]+TABLE)\b' "$replaced_stream_migration"; then
    echo "migration 0268 must only replace two functions and add two" >&2
    exit 1
fi
echo "migration 0268 ends replaced streams and keeps what a suspended one is sent"

# Migration 0269 adds the takeover of suspended room occupants after a restart.
suspended_occupants_migration="migrations/0269_suspended_room_occupants.sql"
for required_fragment in \
    'CREATE FUNCTION northstar_cluster_muc_occupancy_adopt_suspended(' \
    "WHERE occupancy.state = 'suspended'" \
    'AND stream.full_jid = occupancy.full_jid' \
    'AND stream.resumable' \
    'AND stream.expires_at > pg_catalog.clock_timestamp();' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$suspended_occupants_migration"; then
        echo "migration 0269 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE ' "$suspended_occupants_migration")" -ne 1 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|DROP|ALTER[[:space:]]+TABLE)\b' "$suspended_occupants_migration"; then
    echo "migration 0269 must only add the takeover of suspended room occupants" >&2
    exit 1
fi
echo "migration 0269 keeps suspended room occupants over a restart"

# Migration 0270 replaces one function of 0268 and adds nothing.
streams_lookup_migration="migrations/0270_account_streams_lookup.sql"
for required_fragment in \
    'CREATE OR REPLACE FUNCTION northstar_sm_account_streams(' \
    'AND NOT EXISTS (SELECT 1 FROM pg_catalog.unnest(known_connections) AS known(id)' \
    'WHERE known.id = stream.connection_id)' \
    "'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp'" \
    "'REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC'"
do
    if ! grep -Fq -- "$required_fragment" "$streams_lookup_migration"; then
        echo "migration 0270 is missing: $required_fragment" >&2
        exit 1
    fi
done
if [ "$(grep -c '^CREATE ' "$streams_lookup_migration")" -ne 1 ] \
    || grep -Eiq '^[[:space:]]*(GRANT|DROP|ALTER[[:space:]]+TABLE)\b' "$streams_lookup_migration"; then
    echo "migration 0270 must only replace the stream lookup of 0268" >&2
    exit 1
fi
echo "migration 0270 finds the streams of an account by hash"

# Versions 0001-0013 form the published 0.1.0 baseline that predates the 0.2.0
# development line. They are immutable: SQLx will reject changed content in an
# existing database, and this repository-side manifest catches the same mistake
# before a database is touched.
baseline_manifest="scripts/fixtures/migrations-0001-0013.sha256"
[ -f "$baseline_manifest" ] || {
    echo "published migration checksum manifest is missing: $baseline_manifest" >&2
    exit 1
}
manifest_paths=$(awk 'NF == 2 { print $2 }' "$baseline_manifest" | sort)
baseline_paths=$(find migrations -maxdepth 1 -type f -name '*.sql' -print \
    | awk -F/ '{ name=$NF; version=substr(name,1,4)+0; if (version >= 1 && version <= 13) print }' \
    | sort)
if [ "$manifest_paths" != "$baseline_paths" ]; then
    echo "published migration manifest must name exactly versions 0001-0013" >&2
    exit 1
fi
sha256sum --check --strict "$baseline_manifest"
echo "published migration 0001-0013 checksums match the immutable baseline"
