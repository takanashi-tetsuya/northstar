#!/usr/bin/env bash
set -Eeuo pipefail
set +x

# Destructive, database-backed acceptance test for the PostgreSQL role boundary.
# This is intentionally restricted to an empty, loopback-only CI service. It
# exercises the legacy-volume reconciliation path, the real migration binary,
# post-migration ACL reconciliation, and negative privilege probes.

umask 077

readonly project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly database_host="${PGHOST:-127.0.0.1}"
readonly database_port="${PGPORT:-5432}"
readonly control_role='northstar_ci_control'
readonly legacy_role='xmpp'
readonly bootstrap_role='northstar_bootstrap'
readonly migrator_role='northstar_migrator'
readonly runtime_role='northstar_runtime'
readonly storage_role='northstar_storage'
readonly command_role='northstar_commands'
readonly auth_role='northstar_auth'
readonly backup_role='northstar_backup'
readonly stale_grantee_role='northstar_ci_stale_grantee'
readonly delegated_grantee_role='northstar_ci_delegated_grantee'
readonly database_name='xmpp'
readonly phase_fixture_database='northstar_ci_grant_phase_fixture'

readonly control_password="${NORTHSTAR_CI_CONTROL_PASSWORD:-}"
readonly legacy_password='northstar-ci-legacy-password-00000001'
readonly bootstrap_password='northstar-ci-bootstrap-password-00000001'
readonly migrator_password='northstar-ci-migrator-password-00000001'
readonly runtime_password='northstar-ci-runtime-password-00000001'
readonly storage_password='northstar-ci-storage-password-00000001'
readonly command_password='northstar-ci-command-password-00000001'
readonly auth_password='northstar-ci-auth-password-00000001'
readonly backup_password='northstar-ci-backup-password-00000001'

runtime_dir=''
tmp_root="${TMPDIR:-/tmp}"
tmp_root=${tmp_root%/}
database_is_managed=false
phase_fixture_database_created=false
denial_probe=0

fail() {
  printf 'database role CI acceptance failed: %s\n' "$1" >&2
  exit 1
}

# The cleanup marker comes from a privileged control query.  Treat it as a
# small wire protocol, rather than as a best-effort shell split: cleanup may
# mutate cluster-global roles and databases only after a successful query has
# returned exactly one six-bit record.  In particular, do not let an erroring
# query with a stale-looking stdout line authorize teardown.
read_cleanup_marker_state() {
  local output_file=$1
  shift
  local -a marker_lines=()

  "$@" >"$output_file" || return 1
  mapfile -t marker_lines <"$output_file"
  (( ${#marker_lines[@]} == 1 )) || return 1
  [[ "${marker_lines[0]}" =~ ^[01]:[01]:[01]:[01]:[01]:[01]$ ]] || return 1
  printf '%s\n' "${marker_lines[0]}"
}

cleanup_marker_authorizes() {
  local marker_state=$1
  local control_marked=''
  local database_exists=''
  local database_marked=''
  local database_owned_by_legacy=''
  local role_exists=''
  local role_marked=''
  local extra=''

  IFS=: read -r control_marked database_exists database_marked \
    database_owned_by_legacy role_exists role_marked extra <<<"$marker_state"
  # The controller marker is the root of teardown authority.  Check it
  # independently before considering the mutable fixture-resource fields, so
  # the authorization boundary is obvious and cannot be weakened by a later
  # edit to the resource-state predicate below.
  [[ "$control_marked" == 1 ]] || return 1
  [[ -z "$extra" && "$database_exists" =~ ^[01]$ && "$database_marked" =~ ^[01]$ \
    && "$database_owned_by_legacy" =~ ^[01]$ && "$role_exists" =~ ^[01]$ \
    && "$role_marked" =~ ^[01]$ ]] \
    || return 1

  # A database may have been transferred away from the legacy owner during
  # reconciliation, but an existing database must still carry this fixture's
  # marker unless it remains owned by the explicitly scoped legacy role.
  # Likewise, an existing legacy role must carry the fixture marker.  Do not
  # require all six fields to be one: a prior safe cleanup may already have
  # removed either object.
  (( database_exists == 0 || database_marked == 1 || database_owned_by_legacy == 1 )) \
    && (( role_exists == 0 || role_marked == 1 ))
}

run_cleanup_marker_parser_self_test() {
  local test_dir=''
  local output_file=''
  test_dir="$(mktemp -d "$tmp_root/northstar-cleanup-marker-self-test.XXXXXX")"
  output_file="$test_dir/marker-state"

  emit_valid_marker() { printf '%s\n' '1:1:1:1:1:1'; }
  emit_extra_line() { printf '%s\n%s\n' '1:1:1:1:1:1' '0:0:0:0:0:0'; }
  emit_extra_blank_line() { printf '%s\n\n' '1:1:1:1:1:1'; }
  emit_trailing_delimiter() { printf '%s\n' '1:1:1:1:1:1:'; }
  emit_valid_then_fail() { printf '%s\n' '1:1:1:1:1:1'; return 23; }

  if ! read_cleanup_marker_state "$output_file" emit_valid_marker >/dev/null; then
    rm -rf -- "$test_dir"
    fail 'cleanup marker parser rejected the canonical six-field record'
  fi
  if read_cleanup_marker_state "$output_file" emit_extra_line >/dev/null; then
    rm -rf -- "$test_dir"
    fail 'cleanup marker parser accepted an extra output line'
  fi
  if read_cleanup_marker_state "$output_file" emit_extra_blank_line >/dev/null; then
    rm -rf -- "$test_dir"
    fail 'cleanup marker parser accepted an extra blank output line'
  fi
  if read_cleanup_marker_state "$output_file" emit_trailing_delimiter >/dev/null; then
    rm -rf -- "$test_dir"
    fail 'cleanup marker parser accepted a trailing delimiter'
  fi
  if read_cleanup_marker_state "$output_file" emit_valid_then_fail >/dev/null; then
    rm -rf -- "$test_dir"
    fail 'cleanup marker parser accepted stdout from a failed query'
  fi
  if cleanup_marker_authorizes '0:1:1:1:1:1'; then
    rm -rf -- "$test_dir"
    fail 'cleanup marker authorization accepted a missing or mismatched control marker'
  fi
  if cleanup_marker_authorizes '1:1:0:0:1:1'; then
    rm -rf -- "$test_dir"
    fail 'cleanup marker authorization accepted an unmarked non-legacy database'
  fi
  if ! cleanup_marker_authorizes '1:1:0:1:1:1'; then
    rm -rf -- "$test_dir"
    fail 'cleanup marker authorization rejected the scoped legacy-owner state'
  fi
  rm -rf -- "$test_dir"
  printf '%s\n' 'cleanup marker parser self-test passed'
}

if [[ "${1:-}" == '--self-test-cleanup-marker' ]]; then
  run_cleanup_marker_parser_self_test
  exit 0
fi

[[ "${CI:-}" == 'true' && "${NORTHSTAR_DATABASE_ROLE_CI:-}" == 'true' ]] \
  || fail 'refusing destructive test outside an explicitly enabled CI job'
case "$database_host" in
  127.0.0.1|localhost|::1)
    database_transport='loopback-tcp'
    ;;
  /tmp/northstar-database-role-wsl.[A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9]/socket)
    # The local wrapper creates this directory with mode 0700 and starts
    # PostgreSQL with TCP disabled.  Keep the allow-list exact: accepting an
    # arbitrary socket path here would make this intentionally destructive
    # fixture too easy to point at a developer's shared database.
    database_transport='private-unix-socket'
    ;;
  *) fail 'the destructive CI fixture must use its loopback service or its private Unix socket' ;;
esac
[[ "$database_port" =~ ^[1-9][0-9]{0,4}$ ]] \
  && (( database_port <= 65535 )) || fail 'invalid PostgreSQL port'
[[ ${#control_password} -ge 32 ]] \
  || fail 'NORTHSTAR_CI_CONTROL_PASSWORD must contain at least 32 characters'

for command in bash cargo chmod grep install mktemp node psql python3 rm sed sha384sum; do
  command -v "$command" >/dev/null || fail "required command is unavailable: $command"
done

runtime_dir="$(mktemp -d "$tmp_root/northstar-database-role-ci.XXXXXX")"
chmod 0700 "$runtime_dir"
readonly marker="northstar-database-role-ci-$PPID-$$-$RANDOM-$RANDOM"

control_psql() {
  PGPASSWORD="$control_password" psql \
    --no-psqlrc --no-password --set=ON_ERROR_STOP=1 \
    --host "$database_host" --port "$database_port" \
    --username "$control_role" "$@"
}

psql_as() {
  local role=$1
  local password=$2
  shift 2
  PGPASSWORD="$password" psql \
    --no-psqlrc --no-password --set=ON_ERROR_STOP=1 \
    --host "$database_host" --port "$database_port" \
    --username "$role" --dbname "$database_name" "$@"
}

query_cleanup_marker_state() {
  control_psql --dbname=postgres --tuples-only --no-align \
    --set=expected_marker="$marker" <<'PSQL'
WITH fixture AS (
  SELECT
    COALESCE((
      SELECT pg_catalog.shobj_description(control.oid,'pg_authid')=:'expected_marker'
        FROM pg_catalog.pg_roles AS control
       WHERE control.rolname='northstar_ci_control'
    ),false) AS control_marked,
    EXISTS (SELECT 1 FROM pg_catalog.pg_database WHERE datname='xmpp') AS database_exists,
    COALESCE((
      SELECT pg_catalog.shobj_description(database.oid,'pg_database')=:'expected_marker'
        FROM pg_catalog.pg_database AS database WHERE database.datname='xmpp'
    ),false) AS database_marked,
    COALESCE((
      SELECT owner.rolname='xmpp'
        FROM pg_catalog.pg_database AS database
        JOIN pg_catalog.pg_roles AS owner ON owner.oid=database.datdba
       WHERE database.datname='xmpp'
    ),false) AS database_owned_by_legacy,
    EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='xmpp') AS role_exists,
    COALESCE((
      SELECT pg_catalog.shobj_description(role.oid,'pg_authid')=:'expected_marker'
        FROM pg_catalog.pg_roles AS role WHERE role.rolname='xmpp'
    ),false) AS role_marked
)
SELECT CASE WHEN control_marked THEN '1' ELSE '0' END || ':' ||
       CASE WHEN database_exists THEN '1' ELSE '0' END || ':' ||
       CASE WHEN database_marked THEN '1' ELSE '0' END || ':' ||
       CASE WHEN database_owned_by_legacy THEN '1' ELSE '0' END || ':' ||
       CASE WHEN role_exists THEN '1' ELSE '0' END || ':' ||
       CASE WHEN role_marked THEN '1' ELSE '0' END
  FROM fixture;
PSQL
}

cleanup() {
  local original_status=$?
  local cleanup_status=0
  local marker_state=''
  local control_marked=''
  local database_exists=''
  local database_marked=''
  local database_owned_by_legacy=''
  local role_exists=''
  local role_marked=''
  local marker_state_extra=''
  local marker_state_file=''

  trap - EXIT
  set +e
  if [[ "$database_is_managed" == true ]]; then
    marker_state_file="$runtime_dir/cleanup-marker-state"
    if marker_state=$(read_cleanup_marker_state "$marker_state_file" query_cleanup_marker_state); then
      IFS=: read -r control_marked database_exists database_marked \
        database_owned_by_legacy role_exists role_marked marker_state_extra <<<"$marker_state"
    else
      cleanup_status=1
    fi
    if (( cleanup_status == 0 )) && cleanup_marker_authorizes "$marker_state"; then
      if [[ "$phase_fixture_database_created" == true ]]; then
        if control_psql --dbname=postgres \
          --command="DROP DATABASE IF EXISTS northstar_ci_grant_phase_fixture WITH (FORCE);"; then
          phase_fixture_database_created=false
        else
          cleanup_status=1
        fi
      fi
      control_psql --dbname=postgres <<'PSQL' || cleanup_status=1
-- The fixture deliberately transfers the maintenance database to bootstrap
-- and grants migrator its only maintenance capability.  Return those
-- cluster-global objects to the external CI controller before dropping the
-- fixture roles; otherwise cleanup either leaks ACLs or fails on ownership.
ALTER DATABASE postgres OWNER TO northstar_ci_control;
ALTER DATABASE postgres WITH ALLOW_CONNECTIONS true CONNECTION LIMIT -1 IS_TEMPLATE false;
REVOKE ALL PRIVILEGES ON DATABASE postgres FROM PUBLIC;
SELECT pg_catalog.format(
         'REVOKE ALL PRIVILEGES ON DATABASE postgres FROM %I CASCADE',
         grantee.rolname
       )
  FROM pg_catalog.pg_database AS database
 CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(
   database.datacl,pg_catalog.acldefault('d',database.datdba)
 )) AS privilege
  JOIN pg_catalog.pg_roles AS grantee ON grantee.oid=privilege.grantee
 WHERE database.datname='postgres'
   AND privilege.grantee<>database.datdba
 GROUP BY grantee.rolname
 ORDER BY grantee.rolname
\gexec
GRANT CONNECT, TEMPORARY ON DATABASE postgres TO PUBLIC;
SELECT (
  database_owner.rolname='northstar_ci_control'
  AND database.datallowconn
  AND database.datconnlimit=-1
  AND NOT database.datistemplate
  AND pg_catalog.count(*) FILTER (
        WHERE privilege.grantee=database.datdba
          AND privilege.grantor=database.datdba
          AND privilege.privilege_type IN ('CONNECT','CREATE','TEMPORARY')
          AND NOT privilege.is_grantable
      )=3
  AND pg_catalog.count(*) FILTER (
        WHERE privilege.grantee=0
          AND privilege.grantor=database.datdba
          AND privilege.privilege_type IN ('CONNECT','TEMPORARY')
          AND NOT privilege.is_grantable
      )=2
  AND pg_catalog.count(*)=5
) AS northstar_maintenance_database_restored
  FROM pg_catalog.pg_database AS database
  JOIN pg_catalog.pg_roles AS database_owner ON database_owner.oid=database.datdba
 CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(
   database.datacl,pg_catalog.acldefault('d',database.datdba)
 )) AS privilege
 WHERE database.datname='postgres'
 GROUP BY database.oid,database_owner.rolname
\gset
\if :northstar_maintenance_database_restored
\else
  \echo 'failed to restore the disposable CI maintenance database boundary'
  \quit 41
\endif
-- Preserve the ownership marker until the cluster-global maintenance state
-- has been restored and verified. A failed cleanup can then be retried safely.
DROP DATABASE IF EXISTS xmpp WITH (FORCE);
DROP ROLE IF EXISTS northstar_backup;
DROP ROLE IF EXISTS northstar_runtime;
DROP ROLE IF EXISTS northstar_storage;
DROP ROLE IF EXISTS northstar_commands;
DROP ROLE IF EXISTS northstar_auth;
DROP ROLE IF EXISTS northstar_migrator;
DROP ROLE IF EXISTS northstar_bootstrap;
DROP ROLE IF EXISTS northstar_ci_stale_grantee;
DROP ROLE IF EXISTS northstar_ci_delegated_grantee;
DROP ROLE IF EXISTS xmpp;
-- The controller marker is the cleanup authority.  It is deliberately
-- cleared last, so a failed teardown remains attributable and retryable.
COMMENT ON ROLE northstar_ci_control IS NULL;
PSQL
    else
      printf '%s\n' \
        "refusing database cleanup because the isolated CI control marker is absent or inconsistent (control=${control_marked:-invalid} database_exists=${database_exists:-invalid} database_marked=${database_marked:-invalid} database_owned_by_legacy=${database_owned_by_legacy:-invalid} role_exists=${role_exists:-invalid} role_marked=${role_marked:-invalid})" >&2
      cleanup_status=1
    fi
  fi

  case "$runtime_dir" in
    "$tmp_root"/northstar-database-role-ci.*)
      rm -rf -- "$runtime_dir" || cleanup_status=1
      ;;
    *)
      printf 'refusing cleanup of unexpected temporary path: %s\n' "$runtime_dir" >&2
      cleanup_status=1
      ;;
  esac

  unset PGPASSWORD NORTHSTAR_CI_LEGACY_PASSWORD NORTHSTAR_CI_DATABASE_MARKER
  if (( original_status != 0 )); then
    exit "$original_status"
  fi
  exit "$cleanup_status"
}
trap cleanup EXIT

write_secret() {
  local path=$1
  local value=$2
  install -m 0600 /dev/null "$path"
  printf '%s\n' "$value" >"$path"
}

readonly privilege_matrix_file="$runtime_dir/privilege-matrix.jsonl"
: >"$privilege_matrix_file"

record_privilege_probe() {
  local role="$1" database="$2" schema="$3" object="$4" privilege="$5" expected="$6" actual="$7" sqlstate="$8" classification="$9"
  printf '{"role":"%s","database":"%s","schema":"%s","object":"%s","privilege":"%s","expected":"%s","actual":"%s","sqlstate":"%s","classification":"%s"}\n' \
    "$role" "$database" "$schema" "$object" "$privilege" "$expected" "$actual" "$sqlstate" "$classification" >>"$privilege_matrix_file"
}

print_role_diagnostic() {
  local classification="$1" role="$2" database="$3" schema="$4" object="$5" privilege="$6" expected="$7" actual="$8" sqlstate="$9"
  printf '[WORKLOAD_ROLE_DIAGNOSTIC]\n' >&2
  printf '  role: %s\n' "$role" >&2
  printf '  database: %s\n' "$database" >&2
  printf '  schema: %s\n' "$schema" >&2
  printf '  object: %s\n' "$object" >&2
  printf '  privilege: %s\n' "$privilege" >&2
  printf '  expected: %s\n' "$expected" >&2
  printf '  actual: %s\n' "$actual" >&2
  printf '  SQLSTATE: %s\n' "$sqlstate" >&2
  printf '  classification: %s\n' "$classification" >&2
}

parse_sql_metadata() {
  local sql="$1"
  local schema="public" object="unknown" privilege="UNKNOWN"
  if [[ "$sql" =~ FROM[[:space:]]+([a-zA-Z0-9_]+)\.([a-zA-Z0-9_]+).*[[:space:]]FOR[[:space:]]+(KEY[[:space:]]+SHARE|SHARE|NO[[:space:]]+KEY[[:space:]]+UPDATE|UPDATE)$ ]]; then
    schema="${BASH_REMATCH[1]}"
    object="${BASH_REMATCH[2]}"
    privilege="ROW_LOCK"
  elif [[ "$sql" =~ LOCK[[:space:]]+TABLE[[:space:]]+([a-zA-Z0-9_]+)\.([a-zA-Z0-9_]+) ]]; then
    schema="${BASH_REMATCH[1]}"
    object="${BASH_REMATCH[2]}"
    privilege="TABLE_LOCK"
  elif [[ "$sql" =~ ALTER[[:space:]]+TABLE[[:space:]]+([a-zA-Z0-9_]+)\.([a-zA-Z0-9_]+) ]]; then
    schema="${BASH_REMATCH[1]}"
    object="${BASH_REMATCH[2]}"
    privilege="ALTER"
  elif [[ "$sql" =~ UPDATE[[:space:]]+([a-zA-Z0-9_]+)\.([a-zA-Z0-9_]+) ]]; then
    schema="${BASH_REMATCH[1]}"
    object="${BASH_REMATCH[2]}"
    privilege="UPDATE"
  elif [[ "$sql" =~ DELETE[[:space:]]+FROM[[:space:]]+([a-zA-Z0-9_]+)\.([a-zA-Z0-9_]+) ]]; then
    schema="${BASH_REMATCH[1]}"
    object="${BASH_REMATCH[2]}"
    privilege="DELETE"
  elif [[ "$sql" =~ INSERT[[:space:]]+INTO[[:space:]]+([a-zA-Z0-9_]+)\.([a-zA-Z0-9_]+) ]]; then
    schema="${BASH_REMATCH[1]}"
    object="${BASH_REMATCH[2]}"
    privilege="INSERT"
  elif [[ "$sql" =~ CREATE[[:space:]]+TEMPORARY ]]; then
    schema="pg_temp"
    object="temp_table"
    privilege="CREATE_TEMP"
  elif [[ "$sql" =~ CREATE[[:space:]]+TABLE ]]; then
    schema="public"
    object="table"
    privilege="CREATE"
  elif [[ "$sql" =~ SELECT[[:space:]]+([a-zA-Z0-9_]+)\.([a-zA-Z0-9_]+) ]]; then
    schema="${BASH_REMATCH[1]}"
    object="${BASH_REMATCH[2]}"
    privilege="EXECUTE"
  elif [[ "$sql" =~ SET[[:space:]]+ROLE ]]; then
    schema="pg_catalog"
    object="role"
    privilege="SET_ROLE"
  fi
  # `read` is executed under `set -e`; terminate the metadata record so a
  # valid parser result is not reported as an EOF failure after populating all
  # three fields.  This preserves fail-closed handling for an actual parser
  # command failure while avoiding a silent harness exit during a denial probe.
  printf '%s\t%s\t%s\n' "$schema" "$object" "$privilege"
}

expect_insufficient_privilege() {
  local role=$1
  local password=$2
  local label=$3
  local sql=$4
  local output
  local status
  local schema object privilege
  IFS=$'\t' read -r schema object privilege < <(parse_sql_metadata "$sql")

  denial_probe=$((denial_probe + 1))
  output="$runtime_dir/denial-$denial_probe.log"
  set +e
  PGPASSWORD="$password" psql \
    --no-psqlrc --no-password --set=ON_ERROR_STOP=1 --set=VERBOSITY=verbose \
    --host "$database_host" --port "$database_port" \
    --username "$role" --dbname "$database_name" \
    --command "$sql" >"$output" 2>&1
  status=$?
  set -e
  if (( status == 0 )); then
    print_role_diagnostic "SHOULD_DENY_BUT_ALLOWED" "$role" "$database_name" "$schema" "$object" "$privilege" "DENY (42501)" "ALLOWED (00000)" "00000"
    record_privilege_probe "$role" "$database_name" "$schema" "$object" "$privilege" "42501" "00000" "00000" "SHOULD_DENY_BUT_ALLOWED"
    fail "$label unexpectedly succeeded as $role"
  fi
  local actual_sqlstate
  actual_sqlstate="$(sed -nE 's/.*ERROR:[[:space:]]+([0-9A-Z]{5}):.*/\1/p' "$output" | head -n 1)"
  [[ -n "$actual_sqlstate" ]] || actual_sqlstate="UNKNOWN"

  if ! grep -Eq 'ERROR:[[:space:]]+42501:' "$output"; then
    print_role_diagnostic "UNEXPECTED_SQLSTATE" "$role" "$database_name" "$schema" "$object" "$privilege" "42501" "$actual_sqlstate" "$actual_sqlstate"
    record_privilege_probe "$role" "$database_name" "$schema" "$object" "$privilege" "42501" "$actual_sqlstate" "$actual_sqlstate" "UNEXPECTED_SQLSTATE"
    printf 'unexpected denial result for %s:\n' "$label" >&2
    sed -E 's/(password=)[^[:space:]]+/\1[REDACTED]/gi' "$output" >&2
    fail "$label failed for a reason other than insufficient_privilege"
  fi
  record_privilege_probe "$role" "$database_name" "$schema" "$object" "$privilege" "42501" "42501" "42501" "DENIED_AS_EXPECTED"
}

expect_sqlstate() {
  local role=$1
  local password=$2
  local expected_state=$3
  local label=$4
  local sql=$5
  local output
  local status
  local schema object privilege
  IFS=$'\t' read -r schema object privilege < <(parse_sql_metadata "$sql")

  denial_probe=$((denial_probe + 1))
  output="$runtime_dir/sqlstate-$denial_probe.log"
  set +e
  PGPASSWORD="$password" psql \
    --no-psqlrc --no-password --set=ON_ERROR_STOP=1 --set=VERBOSITY=verbose \
    --host "$database_host" --port "$database_port" \
    --username "$role" --dbname "$database_name" \
    --command "$sql" >"$output" 2>&1
  status=$?
  set -e
  if (( status == 0 )); then
    print_role_diagnostic "SHOULD_DENY_BUT_ALLOWED" "$role" "$database_name" "$schema" "$object" "$privilege" "DENY ($expected_state)" "ALLOWED (00000)" "00000"
    record_privilege_probe "$role" "$database_name" "$schema" "$object" "$privilege" "$expected_state" "00000" "00000" "SHOULD_DENY_BUT_ALLOWED"
    fail "$label unexpectedly succeeded as $role"
  fi
  local actual_sqlstate
  actual_sqlstate="$(sed -nE 's/.*ERROR:[[:space:]]+([0-9A-Z]{5}):.*/\1/p' "$output" | head -n 1)"
  [[ -n "$actual_sqlstate" ]] || actual_sqlstate="UNKNOWN"

  if ! grep -Eq "ERROR:[[:space:]]+${expected_state}:" "$output"; then
    print_role_diagnostic "UNEXPECTED_SQLSTATE" "$role" "$database_name" "$schema" "$object" "$privilege" "$expected_state" "$actual_sqlstate" "$actual_sqlstate"
    record_privilege_probe "$role" "$database_name" "$schema" "$object" "$privilege" "$expected_state" "$actual_sqlstate" "$actual_sqlstate" "UNEXPECTED_SQLSTATE"
    printf 'unexpected SQLSTATE result for %s:\n' "$label" >&2
    sed -E 's/(password=)[^[:space:]]+/\1[REDACTED]/gi' "$output" >&2
    fail "$label failed with an unexpected SQLSTATE"
  fi
  record_privilege_probe "$role" "$database_name" "$schema" "$object" "$privilege" "$expected_state" "$expected_state" "$expected_state" "DENIED_AS_EXPECTED"
}

cd "$project_dir"

# Refuse the destructive, relatively expensive database fixture before it
# starts if a migration changed without regenerating the repository authority.
# Otherwise the eventual exact-grant error misleadingly looks like a database
# ACL defect even though its expected ledger was stale at checkout time.
python3 scripts/generate-database-migration-ledger.py --check \
  || fail 'repository migration ledger is stale'

# The service owns only database postgres. Refuse to reuse any cluster that
# already has fixture/application identities or the target database.
fixture_conflicts=$(control_psql --dbname=postgres --tuples-only --no-align <<'PSQL'
SELECT
  (SELECT pg_catalog.count(*) FROM pg_catalog.pg_database
    WHERE datname IN ('xmpp','northstar_ci_grant_phase_fixture'))
  +
  (
    SELECT pg_catalog.count(*)
      FROM pg_catalog.pg_roles
     WHERE rolname IN (
       'xmpp', 'northstar_bootstrap', 'northstar_migrator',
       'northstar_runtime', 'northstar_storage', 'northstar_commands', 'northstar_auth', 'northstar_backup',
       'northstar_ci_stale_grantee', 'northstar_ci_delegated_grantee'
     )
  );
PSQL
)
[[ "$fixture_conflicts" == '0' ]] \
  || fail 'the CI PostgreSQL service is not empty; refusing role/database collision'

# This fixture rewrites cluster-global owner/config/ACL state on the standard
# maintenance database. It is safe only on the disposable official-image
# service whose exact semantic default is restored during cleanup; absence of
# Northstar role names alone does not make an arbitrary shared cluster safe.
maintenance_database_is_disposable=$(control_psql --dbname=postgres \
  --tuples-only --no-align <<'PSQL'
SELECT (
  database_owner.rolname='northstar_ci_control'
  AND database.datallowconn
  AND database.datconnlimit=-1
  AND NOT database.datistemplate
  AND pg_catalog.count(*) FILTER (
        WHERE privilege.grantee=database.datdba
          AND privilege.grantor=database.datdba
          AND privilege.privilege_type IN ('CONNECT','CREATE','TEMPORARY')
          AND NOT privilege.is_grantable
      )=3
  AND pg_catalog.count(*) FILTER (
        WHERE privilege.grantee=0
          AND privilege.grantor=database.datdba
          AND privilege.privilege_type IN ('CONNECT','TEMPORARY')
          AND NOT privilege.is_grantable
      )=2
  AND pg_catalog.count(*)=5
  AND (
    SELECT pg_catalog.shobj_description(control.oid,'pg_authid') IS NULL
      FROM pg_catalog.pg_roles AS control
     WHERE control.rolname='northstar_ci_control'
  )
)
  FROM pg_catalog.pg_database AS database
  JOIN pg_catalog.pg_roles AS database_owner ON database_owner.oid=database.datdba
 CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(
   database.datacl,pg_catalog.acldefault('d',database.datdba)
 )) AS privilege
 WHERE database.datname='postgres'
 GROUP BY database.oid,database_owner.rolname;
PSQL
)
[[ "$maintenance_database_is_disposable" == 't' ]] \
  || fail 'the CI PostgreSQL maintenance database is not the disposable canonical service; refusing cluster-global mutation'

# Build a legacy Compose-like state: xmpp is both login superuser and database
# owner. Password values enter psql only through environment variables.
export NORTHSTAR_CI_LEGACY_PASSWORD="$legacy_password"
export NORTHSTAR_CI_DATABASE_MARKER="$marker"
# The service roles and database are intentionally mutated by the role
# reconciliation fixture.  Anchor teardown authority on the external control
# role instead, after proving it is the pristine disposable controller above.
# Mark before CREATE DATABASE so a lost client acknowledgement still leaves a
# recoverable ownership record; clear it only after a complete teardown.
database_is_managed=true
control_psql --dbname=postgres <<'PSQL'
\getenv database_marker NORTHSTAR_CI_DATABASE_MARKER
BEGIN;
COMMENT ON ROLE northstar_ci_control IS :'database_marker';
COMMIT;
PSQL
control_psql --dbname=postgres <<'PSQL'
\getenv legacy_password NORTHSTAR_CI_LEGACY_PASSWORD
\getenv database_marker NORTHSTAR_CI_DATABASE_MARKER
BEGIN;
SELECT pg_catalog.format(
  'CREATE ROLE xmpp LOGIN SUPERUSER CREATEDB CREATEROLE PASSWORD %L',
  :'legacy_password'
) \gexec
COMMENT ON ROLE xmpp IS :'database_marker';
COMMIT;
CREATE DATABASE xmpp OWNER xmpp;
COMMENT ON DATABASE xmpp IS :'database_marker';
PSQL
unset NORTHSTAR_CI_LEGACY_PASSWORD NORTHSTAR_CI_DATABASE_MARKER

# Reconstruct a genuine stopped pre-capability-upgrade database.  The phase
# gate intentionally rejects an arbitrary populated schema without an sqlx
# ledger: that shape cannot be distinguished from a partial/tampered install.
# Checksums use sqlx's SHA-384 migration checksum so the real migration command
# can subsequently verify 0001..0113 and apply the remainder.
psql_as "$legacy_role" "$legacy_password" <<'PSQL'
CREATE TABLE public._sqlx_migrations (
  version BIGINT PRIMARY KEY,
  description TEXT NOT NULL,
  installed_on TIMESTAMPTZ NOT NULL DEFAULT now(),
  success BOOLEAN NOT NULL,
  checksum BYTEA NOT NULL,
  execution_time BIGINT NOT NULL
);
PSQL
for migration_path in "$project_dir"/migrations/[0-9][0-9][0-9][0-9]_*.sql; do
  migration_name=${migration_path##*/}
  migration_version=${migration_name%%_*}
  (( 10#$migration_version <= 113 )) || continue
  migration_description=${migration_name#*_}
  migration_description=${migration_description%.sql}
  migration_description=${migration_description//_/ }
  migration_checksum=$(sha384sum "$migration_path")
  migration_checksum=${migration_checksum%% *}
  psql_as "$legacy_role" "$legacy_password" \
    --set=migration_path="$migration_path" \
    --set=migration_version="$((10#$migration_version))" \
    --set=migration_description="$migration_description" \
    --set=migration_checksum="$migration_checksum" <<'PSQL'
\i :migration_path
INSERT INTO public._sqlx_migrations(
  version,description,success,checksum,execution_time
) VALUES (
  :'migration_version'::pg_catalog.int8,:'migration_description',true,
  pg_catalog.decode(:'migration_checksum','hex'),0
);
PSQL
done

# Include additional owner-coupled legacy objects so reconciliation proves
# more than role creation. The SERIAL sequence also exercises
# table-before-sequence transfer.
psql_as "$legacy_role" "$legacy_password" <<'PSQL'
CREATE TABLE public.northstar_ci_legacy_probe (
  id BIGSERIAL PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE FUNCTION public.northstar_ci_legacy_probe_function()
RETURNS INTEGER LANGUAGE sql AS $$ SELECT 1 $$;
PSQL

readonly legacy_password_file="$runtime_dir/legacy-password"
readonly bootstrap_password_file="$runtime_dir/bootstrap-password"
readonly migrator_password_file="$runtime_dir/migrator-password"
readonly runtime_password_file="$runtime_dir/runtime-password"
readonly storage_password_file="$runtime_dir/storage-password"
readonly command_password_file="$runtime_dir/command-password"
readonly auth_password_file="$runtime_dir/auth-password"
readonly backup_password_file="$runtime_dir/backup-password"
readonly migrator_url_file="$runtime_dir/migrator-database-url"

write_secret "$legacy_password_file" "$legacy_password"
write_secret "$bootstrap_password_file" "$bootstrap_password"
write_secret "$migrator_password_file" "$migrator_password"
write_secret "$runtime_password_file" "$runtime_password"
write_secret "$storage_password_file" "$storage_password"
write_secret "$command_password_file" "$command_password"
write_secret "$auth_password_file" "$auth_password"
write_secret "$backup_password_file" "$backup_password"
if [[ "$database_transport" == 'private-unix-socket' ]]; then
  # SQLx/libpq use a URL query parameter for a Unix-domain PostgreSQL host.
  # Keep a syntactically nonempty authority host as well: SQLx validates that
  # component before applying the query-host socket override.  `localhost` is
  # never used as a TCP destination here because the percent-encoded, exact
  # private socket path below remains the effective host.  The directory is
  # generated by the wrapper above and the exact allow-list prevents this
  # destructive fixture from following a caller-supplied path.
  encoded_database_host="${database_host//\//%2F}"
  migrator_database_url="postgresql://northstar_migrator:${migrator_password}@localhost/xmpp?host=${encoded_database_host}"
else
  migrator_database_url="postgres://northstar_migrator:${migrator_password}@${database_host}:${database_port}/xmpp"
fi
write_secret "$migrator_url_file" "$migrator_database_url"

# Exercise the explicit existing-volume upgrade using the old superuser, then
# reconnect through the new bootstrap boundary before the guarded legacy cutover.
bash scripts/reconcile-database-roles.sh --apply \
  --allow-external-superuser "$control_role" \
  --host "$database_host" --port "$database_port" --connect-as "$legacy_role" \
  --connection-password-file "$legacy_password_file" \
  --bootstrap-password-file "$bootstrap_password_file" \
  --migrator-password-file "$migrator_password_file" \
  --runtime-password-file "$runtime_password_file" \
  --storage-password-file "$storage_password_file" \
  --command-password-file "$command_password_file" \
  --auth-password-file "$auth_password_file" \
  --backup-password-file "$backup_password_file"

bash scripts/reconcile-database-roles.sh --apply --demote-legacy-xmpp \
  --allow-external-superuser "$control_role" \
  --host "$database_host" --port "$database_port" --connect-as "$bootstrap_role" \
  --connection-password-file "$bootstrap_password_file" \
  --bootstrap-password-file "$bootstrap_password_file" \
  --migrator-password-file "$migrator_password_file" \
  --runtime-password-file "$runtime_password_file" \
  --storage-password-file "$storage_password_file" \
  --command-password-file "$command_password_file" \
  --auth-password-file "$auth_password_file" \
  --backup-password-file "$backup_password_file"

# Auto/prepare must leave every workload at zero capability until the boundary
# migrations commit.  Catalog inspection is performed through the isolated
# control connection because those workloads intentionally cannot connect yet.
pre_boundary_workloads_are_unprivileged=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT NOT EXISTS (
  SELECT 1
    FROM pg_catalog.pg_roles role
    JOIN pg_catalog.pg_database database ON database.datname=current_database()
    JOIN pg_catalog.pg_namespace namespace ON namespace.nspname='public'
   WHERE role.rolname IN ('northstar_runtime','northstar_storage','northstar_commands','northstar_auth','northstar_backup')
     AND (pg_catalog.has_database_privilege(role.oid,database.oid,'CONNECT')
       OR pg_catalog.has_schema_privilege(role.oid,namespace.oid,'USAGE'))
) AND NOT EXISTS (
  SELECT 1
    FROM pg_catalog.pg_class relation
    JOIN pg_catalog.pg_namespace namespace ON namespace.oid=relation.relnamespace
    CROSS JOIN pg_catalog.pg_roles role
   WHERE namespace.nspname='public'
     AND role.rolname IN ('northstar_runtime','northstar_storage','northstar_commands','northstar_auth','northstar_backup')
     AND CASE
           WHEN relation.relkind='S' THEN
             pg_catalog.has_sequence_privilege(role.oid,relation.oid,'SELECT')
           ELSE
             pg_catalog.has_any_column_privilege(
               role.oid,relation.oid,'SELECT,INSERT,UPDATE,REFERENCES'
             )
         END
) AND NOT EXISTS (
  SELECT 1
    FROM pg_catalog.pg_proc routine
    JOIN pg_catalog.pg_namespace namespace ON namespace.oid=routine.pronamespace
    CROSS JOIN pg_catalog.pg_roles role
   WHERE namespace.nspname='public'
     AND role.rolname IN ('northstar_runtime','northstar_storage','northstar_commands','northstar_auth','northstar_backup')
     AND pg_catalog.has_function_privilege(role.oid,routine.oid,'EXECUTE')
);
PSQL
)
[[ "$pre_boundary_workloads_are_unprivileged" == t ]] \
  || fail 'legacy prepare phase exposed a workload capability before migrations 0114/0115'

# Exercise a genuinely empty bootstrap database, then poison its ledger with a
# one-sided and a post-boundary-without-boundary state. Both malformed shapes
# must fail before any grant can be installed.
# Mark cleanup ownership before issuing CREATE DATABASE.  PostgreSQL can commit
# the command even if the client loses the acknowledgement; DROP IF EXISTS is
# therefore the only crash-safe cleanup contract for this fixed fixture name.
phase_fixture_database_created=true
control_psql --dbname=postgres \
  --command="CREATE DATABASE northstar_ci_grant_phase_fixture OWNER northstar_migrator;"
PGPASSWORD="$migrator_password" psql --no-psqlrc --no-password --set=ON_ERROR_STOP=1 \
  --host "$database_host" --port "$database_port" --username "$migrator_role" \
  --dbname="$phase_fixture_database" \
  --command="ALTER SCHEMA public OWNER TO northstar_migrator;"
PGPASSWORD="$migrator_password" psql --no-psqlrc --no-password --set=ON_ERROR_STOP=1 \
  --host "$database_host" --port "$database_port" --username "$migrator_role" \
  --dbname="$phase_fixture_database" \
  --set=database_name="$phase_fixture_database" \
  --set=migrator_role="$migrator_role" --set=runtime_role="$runtime_role" --set=storage_role="$storage_role" \
  --set=command_role="$command_role" --set=auth_role="$auth_role" --set=backup_role="$backup_role" \
  --set=allow_bootstrap=false --set=grant_phase=bootstrap \
  --file="$project_dir/deploy/postgres-init/lib/reconcile-northstar-grants.sql"
fresh_bootstrap_is_owner_only=$(control_psql --dbname="$phase_fixture_database" \
  --tuples-only --no-align <<'PSQL'
SELECT NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_roles role
  JOIN pg_catalog.pg_database database ON database.datname=current_database()
  JOIN pg_catalog.pg_namespace namespace ON namespace.nspname='public'
  WHERE role.rolname IN ('northstar_runtime','northstar_storage','northstar_commands','northstar_auth','northstar_backup')
    AND (pg_catalog.has_database_privilege(role.oid,database.oid,'CONNECT')
      OR pg_catalog.has_schema_privilege(role.oid,namespace.oid,'USAGE'))
);
PSQL
)
[[ "$fresh_bootstrap_is_owner_only" == t ]] \
  || fail 'fresh bootstrap phase granted a workload capability'
PGPASSWORD="$migrator_password" psql --no-psqlrc --no-password --set=ON_ERROR_STOP=1 \
  --host "$database_host" --port "$database_port" --username "$migrator_role" \
  --dbname="$phase_fixture_database" <<'PSQL'
CREATE TABLE public._sqlx_migrations (
  version BIGINT PRIMARY KEY, description TEXT NOT NULL,
  installed_on TIMESTAMPTZ NOT NULL DEFAULT now(), success BOOLEAN NOT NULL,
  checksum BYTEA NOT NULL, execution_time BIGINT NOT NULL
);
INSERT INTO public._sqlx_migrations
VALUES (114,'partial boundary',now(),true,'\x00',0);
PSQL
set +e
PGPASSWORD="$migrator_password" psql --no-psqlrc --no-password --set=ON_ERROR_STOP=1 \
  --host "$database_host" --port "$database_port" --username "$migrator_role" \
  --dbname="$phase_fixture_database" \
  --set=database_name="$phase_fixture_database" \
  --set=migrator_role="$migrator_role" --set=runtime_role="$runtime_role" --set=storage_role="$storage_role" \
  --set=command_role="$command_role" --set=auth_role="$auth_role" --set=backup_role="$backup_role" \
  --set=allow_bootstrap=false --set=grant_phase=auto \
  --file="$project_dir/deploy/postgres-init/lib/reconcile-northstar-grants.sql" \
  >"$runtime_dir/partial-boundary.log" 2>&1
partial_boundary_status=$?
set -e
(( partial_boundary_status != 0 )) \
  || fail 'one-sided migration 0114/0115 boundary was accepted'
PGPASSWORD="$migrator_password" psql --no-psqlrc --no-password --set=ON_ERROR_STOP=1 \
  --host "$database_host" --port "$database_port" --username "$migrator_role" \
  --dbname="$phase_fixture_database" \
  --command="UPDATE public._sqlx_migrations SET version=116, description='tampered post-boundary';"
set +e
PGPASSWORD="$migrator_password" psql --no-psqlrc --no-password --set=ON_ERROR_STOP=1 \
  --host "$database_host" --port "$database_port" --username "$migrator_role" \
  --dbname="$phase_fixture_database" \
  --set=database_name="$phase_fixture_database" \
  --set=migrator_role="$migrator_role" --set=runtime_role="$runtime_role" --set=storage_role="$storage_role" \
  --set=command_role="$command_role" --set=auth_role="$auth_role" --set=backup_role="$backup_role" \
  --set=allow_bootstrap=false --set=grant_phase=auto \
  --file="$project_dir/deploy/postgres-init/lib/reconcile-northstar-grants.sql" \
  >"$runtime_dir/tampered-boundary.log" 2>&1
tampered_boundary_status=$?
set -e
(( tampered_boundary_status != 0 )) \
  || fail 'post-0115 ledger row without the capability boundary was accepted'
control_psql --dbname=postgres \
  --command="DROP DATABASE northstar_ci_grant_phase_fixture WITH (FORCE);"
phase_fixture_database_created=false

legacy_ownership_transferred=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT
  (
    SELECT pg_catalog.count(*) = 2
       AND pg_catalog.bool_and(owner.rolname = 'northstar_migrator')
      FROM pg_catalog.pg_class AS relation
      JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = relation.relnamespace
      JOIN pg_catalog.pg_roles AS owner ON owner.oid = relation.relowner
     WHERE namespace.nspname = 'public'
       AND relation.relname IN (
         'northstar_ci_legacy_probe', 'northstar_ci_legacy_probe_id_seq'
       )
  )
  AND (
    SELECT owner.rolname = 'northstar_migrator'
      FROM pg_catalog.pg_proc AS routine
      JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = routine.pronamespace
      JOIN pg_catalog.pg_roles AS owner ON owner.oid = routine.proowner
     WHERE namespace.nspname = 'public'
       AND routine.proname = 'northstar_ci_legacy_probe_function'
  );
PSQL
)
[[ "$legacy_ownership_transferred" == 't' ]] \
  || fail 'legacy relation, owned sequence, or routine ownership was not transferred'
psql_as "$migrator_role" "$migrator_password" <<'PSQL'
DROP FUNCTION public.northstar_ci_legacy_probe_function();
DROP TABLE public.northstar_ci_legacy_probe;
PSQL

# The real Northstar migration command must apply the complete on-disk chain as
# northstar_migrator. It also runs the domain-scoped identity canonicalization.
NORTHSTAR_DISABLE_DOTENV=true \
XMPP_DOMAIN=ci.northstar.invalid \
MIGRATOR_DATABASE_URL_FILE="$migrator_url_file" \
  cargo run --quiet --locked --bin northstar-server -- migrate

control_psql --dbname=postgres <<'PSQL'
CREATE ROLE northstar_ci_stale_grantee NOLOGIN NOINHERIT NOSUPERUSER
  NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE northstar_ci_delegated_grantee NOLOGIN NOINHERIT NOSUPERUSER
  NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
PSQL

# Seed representative historical drift. Reconciliation must remove direct and
# default privileges rather than merely layering the current grants on top.
psql_as "$migrator_role" "$migrator_password" <<'PSQL'
GRANT CONNECT, TEMPORARY ON DATABASE xmpp
  TO northstar_ci_stale_grantee WITH GRANT OPTION;
GRANT USAGE, CREATE ON SCHEMA public
  TO northstar_ci_stale_grantee WITH GRANT OPTION;
GRANT EXECUTE ON FUNCTION public.northstar_user_clear_scram_sha1()
  TO northstar_ci_stale_grantee WITH GRANT OPTION;
GRANT UPDATE ON TABLE public.deployment_session_leases
  TO northstar_ci_stale_grantee WITH GRANT OPTION;
GRANT SELECT(token_hash,peer_ip) ON TABLE public.sm_resume_sessions
  TO northstar_ci_stale_grantee WITH GRANT OPTION;
GRANT INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
  ON public._sqlx_migrations, public.jid_identity_migrations TO northstar_runtime;
GRANT TRUNCATE, REFERENCES, TRIGGER ON public.audit_log TO northstar_runtime;
GRANT INSERT(username), UPDATE(is_admin), REFERENCES(id)
  ON public.users TO northstar_runtime;
GRANT INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
  ON public.admin_service_messages,
     public.federation_runtime_rules,
     public.admin_service_control
  TO northstar_runtime;
GRANT UPDATE(body) ON public.admin_service_messages TO northstar_runtime;
GRANT UPDATE(domain) ON public.federation_runtime_rules TO northstar_runtime;
GRANT UPDATE(execute_at) ON public.admin_service_control TO northstar_runtime;
GRANT SELECT(bearer_hash)
  ON public.admin_command_sessions TO northstar_runtime, northstar_commands;
GRANT UPDATE ON ALL SEQUENCES IN SCHEMA public TO northstar_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE northstar_migrator IN SCHEMA public
  GRANT UPDATE ON SEQUENCES TO northstar_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE northstar_migrator IN SCHEMA public
  GRANT UPDATE ON TABLES TO northstar_ci_stale_grantee WITH GRANT OPTION;
ALTER DEFAULT PRIVILEGES FOR ROLE northstar_migrator IN SCHEMA public
  GRANT UPDATE ON SEQUENCES TO northstar_ci_stale_grantee WITH GRANT OPTION;
ALTER DEFAULT PRIVILEGES FOR ROLE northstar_migrator IN SCHEMA public
  GRANT EXECUTE ON FUNCTIONS TO northstar_ci_stale_grantee WITH GRANT OPTION;
ALTER DEFAULT PRIVILEGES FOR ROLE northstar_migrator IN SCHEMA public
  GRANT USAGE ON TYPES TO northstar_ci_stale_grantee WITH GRANT OPTION;
ALTER DEFAULT PRIVILEGES FOR ROLE northstar_migrator
  GRANT UPDATE ON TABLES TO northstar_ci_stale_grantee WITH GRANT OPTION;
ALTER DEFAULT PRIVILEGES FOR ROLE northstar_migrator
  GRANT UPDATE ON SEQUENCES TO northstar_ci_stale_grantee WITH GRANT OPTION;
ALTER DEFAULT PRIVILEGES FOR ROLE northstar_migrator
  GRANT EXECUTE ON FUNCTIONS TO northstar_ci_stale_grantee WITH GRANT OPTION;
ALTER DEFAULT PRIVILEGES FOR ROLE northstar_migrator
  GRANT USAGE ON TYPES TO northstar_ci_stale_grantee WITH GRANT OPTION;
ALTER DEFAULT PRIVILEGES FOR ROLE northstar_migrator
  GRANT CREATE ON SCHEMAS TO northstar_ci_stale_grantee WITH GRANT OPTION;
CREATE DOMAIN public.northstar_ci_acl_domain AS pg_catalog.text;
CREATE TYPE public.northstar_ci_acl_composite AS (value pg_catalog.text);
GRANT USAGE ON DOMAIN public.northstar_ci_acl_domain
  TO northstar_ci_stale_grantee WITH GRANT OPTION;
GRANT USAGE ON TYPE public.northstar_ci_acl_composite
  TO northstar_ci_stale_grantee WITH GRANT OPTION;
-- CREATE OR REPLACE preserves ACLs. Simulate a historical owner REVOKE so the
-- reconciler must explicitly recreate the canonical owner EXECUTE row.
REVOKE ALL PRIVILEGES ON FUNCTION public.northstar_upload_queue_snapshot()
  FROM northstar_migrator CASCADE;
PSQL

# A dependent grant is the critical CASCADE regression: REVOKE ... RESTRICT
# would abort the whole transaction rather than converge the catalog. Cover
# both object ACL dependencies and PostgreSQL 16+ role-membership grant chains.
control_psql --dbname="$database_name" <<'PSQL'
GRANT northstar_runtime TO northstar_ci_stale_grantee WITH ADMIN OPTION;
SET ROLE northstar_ci_stale_grantee;
GRANT northstar_runtime TO northstar_ci_delegated_grantee;
RESET ROLE;
SET ROLE northstar_ci_stale_grantee;
GRANT CONNECT ON DATABASE xmpp TO northstar_ci_delegated_grantee;
GRANT USAGE ON SCHEMA public TO northstar_ci_delegated_grantee;
GRANT EXECUTE ON FUNCTION public.northstar_user_clear_scram_sha1()
  TO northstar_ci_delegated_grantee;
GRANT UPDATE ON TABLE public.deployment_session_leases
  TO northstar_ci_delegated_grantee;
GRANT SELECT(token_hash) ON TABLE public.sm_resume_sessions
  TO northstar_ci_delegated_grantee;
GRANT USAGE ON DOMAIN public.northstar_ci_acl_domain
  TO northstar_ci_delegated_grantee;
GRANT USAGE ON TYPE public.northstar_ci_acl_composite
  TO northstar_ci_delegated_grantee;
RESET ROLE;
PSQL

pre_reconcile_audit="$runtime_dir/pre-reconcile-audit.log"
set +e
bash scripts/reconcile-database-roles.sh --audit \
  --allow-external-superuser "$control_role" \
  --host "$database_host" --port "$database_port" --connect-as "$bootstrap_role" \
  --connection-password-file "$bootstrap_password_file" \
  >"$pre_reconcile_audit" 2>&1
pre_reconcile_status=$?
set -e
if (( pre_reconcile_status != 4 )); then
  sed -E 's/(password=)[^[:space:]]+/\1[REDACTED]/gi' \
    "$pre_reconcile_audit" >&2
  fail 'role audit failed as infrastructure instead of reporting canonical drift'
fi
if ! grep -Fq 'canonical SECURITY DEFINER capability manifest drifted' \
  "$pre_reconcile_audit"; then
  sed -E 's/(password=)[^[:space:]]+/\1[REDACTED]/gi' \
    "$pre_reconcile_audit" >&2
  fail 'canonical verifier did not report the seeded stale routine grantee'
fi
if ! grep -Eq 'unexpected explicit (relation|column) ACL grantee' \
  "$pre_reconcile_audit"; then
  sed -E 's/(password=)[^[:space:]]+/\1[REDACTED]/gi' \
    "$pre_reconcile_audit" >&2
  fail 'canonical verifier did not report the seeded stale relation grantee'
fi

bash scripts/reconcile-database-roles.sh --apply \
  --allow-external-superuser "$control_role" \
  --host "$database_host" --port "$database_port" --connect-as "$bootstrap_role" \
  --connection-password-file "$bootstrap_password_file" \
  --bootstrap-password-file "$bootstrap_password_file" \
  --migrator-password-file "$migrator_password_file" \
  --runtime-password-file "$runtime_password_file" \
  --storage-password-file "$storage_password_file" \
  --command-password-file "$command_password_file" \
  --auth-password-file "$auth_password_file" \
  --backup-password-file "$backup_password_file"

# The ordinary grants job remains independently idempotent after role-policy
# convergence, while only the role reconciler is allowed to repair membership.
MIGRATOR_DATABASE_URL_FILE="$migrator_url_file" \
  bash scripts/reconcile-database-grants.sh

# Runtime cannot take a row lock on users directly. Its narrow generation
# capability must hold the current transaction's lock and reject stale or
# disabled accounts without giving runtime UPDATE on the account table.
control_psql --dbname="$database_name" <<'PSQL'
BEGIN;
INSERT INTO users (id, username, password_hash)
VALUES ('11111111-1111-4111-8111-111111111150',
        'northstar_ci_generation_lock', 'ci-only-placeholder');
SET LOCAL ROLE northstar_runtime;
DO $check_generation_lock$
BEGIN
  IF NOT northstar_lock_auth_generation(
      '11111111-1111-4111-8111-111111111150', 0) THEN
    RAISE EXCEPTION 'runtime generation lock rejected an enabled account';
  END IF;
  IF northstar_lock_auth_generation(
      '11111111-1111-4111-8111-111111111150', 1) THEN
    RAISE EXCEPTION 'runtime generation lock accepted a stale generation';
  END IF;
  IF NOT northstar_lock_enabled_user_name(
      '11111111-1111-4111-8111-111111111150',
      'northstar_ci_generation_lock') THEN
    RAISE EXCEPTION 'runtime name lock rejected an enabled matching account';
  END IF;
  IF northstar_lock_enabled_user_name(
      '11111111-1111-4111-8111-111111111150', 'another_user') THEN
    RAISE EXCEPTION 'runtime name lock accepted a different account name';
  END IF;
  IF pg_catalog.has_table_privilege('northstar_runtime', 'users', 'UPDATE') THEN
    RAISE EXCEPTION 'runtime acquired direct account mutation rights';
  END IF;
  -- Room admin lists read affiliations and the immutable account name through
  -- the runtime role's SELECT grants; migration 0202 withdrew the direct
  -- affiliation row lock.
  PERFORM users.username FROM muc_affiliations AS affiliation
    JOIN users ON users.id=affiliation.user_id
   WHERE affiliation.room_id='00000000-0000-0000-0000-000000000000'
   ORDER BY users.username;
END;
$check_generation_lock$;
RESET ROLE;
UPDATE users SET is_disabled = TRUE
WHERE id = '11111111-1111-4111-8111-111111111150';
SET LOCAL ROLE northstar_runtime;
DO $check_disabled_generation_lock$
BEGIN
  IF northstar_lock_auth_generation(
      '11111111-1111-4111-8111-111111111150', 0) THEN
    RAISE EXCEPTION 'runtime generation lock accepted a disabled account';
  END IF;
  IF northstar_lock_enabled_user_name(
      '11111111-1111-4111-8111-111111111150',
      'northstar_ci_generation_lock') THEN
    RAISE EXCEPTION 'runtime name lock accepted a disabled account';
  END IF;
END;
$check_disabled_generation_lock$;
ROLLBACK;
PSQL

protected_membership_removed=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT NOT EXISTS (
  SELECT 1
    FROM pg_catalog.pg_auth_members AS membership
    JOIN pg_catalog.pg_roles AS granted ON granted.oid=membership.roleid
    JOIN pg_catalog.pg_roles AS member ON member.oid=membership.member
   WHERE granted.rolname IN (
     'northstar_bootstrap','northstar_migrator','northstar_runtime','northstar_storage',
     'northstar_commands','northstar_auth','northstar_backup'
   ) OR member.rolname IN (
     'northstar_bootstrap','northstar_migrator','northstar_runtime','northstar_storage',
     'northstar_commands','northstar_auth','northstar_backup'
   )
);
PSQL
)
[[ "$protected_membership_removed" == 't' ]] \
  || fail 'role reconciliation retained a protected role membership or delegated grant chain'

stale_definer_grant_removed=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT NOT pg_catalog.has_function_privilege(
  'northstar_ci_stale_grantee',
  'public.northstar_user_clear_scram_sha1()','EXECUTE'
)
 AND NOT pg_catalog.has_function_privilege(
   'northstar_ci_delegated_grantee',
   'public.northstar_user_clear_scram_sha1()','EXECUTE'
 );
PSQL
)
[[ "$stale_definer_grant_removed" == 't' ]] \
  || fail 'grant reconciliation retained a stale SECURITY DEFINER grantee'
stale_relation_grants_removed=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT NOT pg_catalog.has_table_privilege(
         'northstar_ci_stale_grantee','public.deployment_session_leases','UPDATE'
       )
   AND NOT pg_catalog.has_column_privilege(
         'northstar_ci_stale_grantee','public.sm_resume_sessions',
         'token_hash','SELECT'
       )
   AND NOT pg_catalog.has_column_privilege(
         'northstar_ci_stale_grantee','public.sm_resume_sessions',
         'peer_ip','SELECT'
       )
   AND NOT pg_catalog.has_table_privilege(
         'northstar_ci_delegated_grantee','public.deployment_session_leases','UPDATE'
       )
   AND NOT pg_catalog.has_column_privilege(
         'northstar_ci_delegated_grantee','public.sm_resume_sessions','token_hash','SELECT'
       )
   AND NOT pg_catalog.has_type_privilege(
         'northstar_ci_stale_grantee','public.northstar_ci_acl_domain','USAGE'
       )
   AND NOT pg_catalog.has_type_privilege(
         'northstar_ci_delegated_grantee','public.northstar_ci_acl_domain','USAGE'
       )
   AND NOT pg_catalog.has_type_privilege(
         'northstar_ci_stale_grantee','public.northstar_ci_acl_composite','USAGE'
       )
   AND NOT pg_catalog.has_type_privilege(
         'northstar_ci_delegated_grantee','public.northstar_ci_acl_composite','USAGE'
       );
PSQL
)
[[ "$stale_relation_grants_removed" == 't' ]] \
  || fail 'grant reconciliation retained a stale relation or sensitive-column grantee'
database_schema_defaults_converged=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_roles role
  JOIN pg_catalog.pg_database database ON database.datname=current_database()
  JOIN pg_catalog.pg_namespace namespace ON namespace.nspname='public'
  WHERE role.rolname IN ('northstar_ci_stale_grantee','northstar_ci_delegated_grantee')
    AND (pg_catalog.has_database_privilege(role.oid,database.oid,'CONNECT')
      OR pg_catalog.has_database_privilege(role.oid,database.oid,'CREATE')
      OR pg_catalog.has_database_privilege(role.oid,database.oid,'TEMPORARY')
      OR pg_catalog.has_schema_privilege(role.oid,namespace.oid,'USAGE')
      OR pg_catalog.has_schema_privilege(role.oid,namespace.oid,'CREATE'))
) AND NOT EXISTS (
  SELECT 1
    FROM pg_catalog.pg_default_acl default_acl
    JOIN pg_catalog.pg_roles owner ON owner.oid=default_acl.defaclrole
    LEFT JOIN pg_catalog.pg_namespace namespace
      ON namespace.oid=default_acl.defaclnamespace
   WHERE (default_acl.defaclnamespace=0 OR namespace.nspname='public')
     AND (owner.rolname<>'northstar_migrator'
       OR default_acl.defaclobjtype NOT IN ('r','S','f','T','n')
       OR EXISTS (
         SELECT 1 FROM pg_catalog.aclexplode(default_acl.defaclacl) privilege
          WHERE privilege.grantee<>default_acl.defaclrole
             OR privilege.grantor<>default_acl.defaclrole
             OR privilege.is_grantable
       ))
);
PSQL
)
[[ "$database_schema_defaults_converged" == t ]] \
  || fail 'database/schema/default ACL reconciliation retained a stale or delegated chain'

canonical_acl_rebuilt=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
WITH snapshot_acl AS (
  SELECT routine.proowner,privilege.*
    FROM pg_catalog.pg_proc routine
   CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(
     routine.proacl,pg_catalog.acldefault('f',routine.proowner)
   )) privilege
   WHERE routine.oid='public.northstar_upload_queue_snapshot()'::pg_catalog.regprocedure
), domain_acl AS (
  SELECT data_type.typowner,privilege.*
    FROM pg_catalog.pg_type data_type
   CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(
     data_type.typacl,pg_catalog.acldefault('T',data_type.typowner)
   )) privilege
   WHERE data_type.oid='public.northstar_ci_acl_domain'::pg_catalog.regtype
), composite_acl AS (
  SELECT data_type.typowner,privilege.*
    FROM pg_catalog.pg_type data_type
   CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(
     data_type.typacl,pg_catalog.acldefault('T',data_type.typowner)
   )) privilege
   WHERE data_type.oid='public.northstar_ci_acl_composite'::pg_catalog.regtype
)
SELECT (SELECT pg_catalog.count(*)=2 AND pg_catalog.bool_and(
                 privilege_type='EXECUTE' AND NOT is_grantable
                 AND grantor=proowner
                 AND grantee IN (
                   proowner,
                   (SELECT oid FROM pg_catalog.pg_roles WHERE rolname='northstar_storage')
                 )
               )
               AND pg_catalog.bool_or(grantee=proowner)
               AND pg_catalog.bool_or(grantee=(
                 SELECT oid FROM pg_catalog.pg_roles WHERE rolname='northstar_storage'
               ))
          FROM snapshot_acl)
   AND (SELECT pg_catalog.count(*)=4 AND pg_catalog.bool_and(
                 privilege_type='USAGE' AND NOT is_grantable
                 AND grantor=typowner
                 AND grantee IN (
                   typowner,
                   (SELECT oid FROM pg_catalog.pg_roles WHERE rolname='northstar_runtime'),
                   (SELECT oid FROM pg_catalog.pg_roles WHERE rolname='northstar_storage'),
                   (SELECT oid FROM pg_catalog.pg_roles WHERE rolname='northstar_backup')
                 )
               )
               AND pg_catalog.bool_or(grantee=typowner)
               AND pg_catalog.bool_or(grantee=(
                 SELECT oid FROM pg_catalog.pg_roles WHERE rolname='northstar_runtime'
               ))
               AND pg_catalog.bool_or(grantee=(
                 SELECT oid FROM pg_catalog.pg_roles WHERE rolname='northstar_storage'
               ))
               AND pg_catalog.bool_or(grantee=(
                 SELECT oid FROM pg_catalog.pg_roles WHERE rolname='northstar_backup'
               ))
          FROM domain_acl)
   AND (SELECT pg_catalog.count(*)=4 AND pg_catalog.bool_and(
                 privilege_type='USAGE' AND NOT is_grantable
                 AND grantor=typowner
                 AND grantee IN (
                   typowner,
                   (SELECT oid FROM pg_catalog.pg_roles WHERE rolname='northstar_runtime'),
                   (SELECT oid FROM pg_catalog.pg_roles WHERE rolname='northstar_storage'),
                   (SELECT oid FROM pg_catalog.pg_roles WHERE rolname='northstar_backup')
                 )
               )
               AND pg_catalog.bool_or(grantee=typowner)
               AND pg_catalog.bool_or(grantee=(
                 SELECT oid FROM pg_catalog.pg_roles WHERE rolname='northstar_runtime'
               ))
               AND pg_catalog.bool_or(grantee=(
                 SELECT oid FROM pg_catalog.pg_roles WHERE rolname='northstar_storage'
               ))
               AND pg_catalog.bool_or(grantee=(
                 SELECT oid FROM pg_catalog.pg_roles WHERE rolname='northstar_backup'
               ))
          FROM composite_acl);
PSQL
)
[[ "$canonical_acl_rebuilt" == 't' ]] \
  || fail 'grant reconciliation did not rebuild canonical owner/runtime/type ACLs'

# Objects created after reconciliation remain owner-only.  Migrations execute
# while workloads are stopped; a subsequent exact reconciliation grants each
# current object explicitly.  No global/schema default may pre-authorize a
# future object or preserve a retired/delegated chain.
psql_as "$migrator_role" "$migrator_password" <<'PSQL'
CREATE TABLE public.northstar_ci_default_table(id pg_catalog.int8 GENERATED BY DEFAULT AS IDENTITY);
CREATE FUNCTION public.northstar_ci_default_function()
RETURNS pg_catalog.int4 LANGUAGE sql AS $$ SELECT 1 $$;
CREATE DOMAIN public.northstar_ci_default_domain AS pg_catalog.text;
CREATE TYPE public.northstar_ci_default_composite AS (value pg_catalog.text);
CREATE SCHEMA northstar_ci_default_schema;
PSQL
default_acl_converged=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT NOT pg_catalog.has_table_privilege(
         'northstar_ci_stale_grantee','public.northstar_ci_default_table','UPDATE')
   AND NOT pg_catalog.has_sequence_privilege(
         'northstar_ci_stale_grantee','public.northstar_ci_default_table_id_seq','UPDATE')
   AND NOT pg_catalog.has_function_privilege(
         'northstar_ci_stale_grantee','public.northstar_ci_default_function()','EXECUTE')
   AND NOT pg_catalog.has_type_privilege(
         'northstar_ci_stale_grantee','public.northstar_ci_default_domain','USAGE')
   AND NOT pg_catalog.has_type_privilege(
         'northstar_ci_stale_grantee','public.northstar_ci_default_composite','USAGE')
   AND NOT pg_catalog.has_function_privilege(
         'northstar_runtime','public.northstar_ci_default_function()','EXECUTE')
   AND NOT EXISTS (
     SELECT 1 FROM pg_catalog.pg_proc routine
     CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(
       routine.proacl,pg_catalog.acldefault('f',routine.proowner)
     )) privilege
     WHERE routine.oid='public.northstar_ci_default_function()'::pg_catalog.regprocedure
       AND privilege.grantee=0 AND privilege.privilege_type='EXECUTE'
   )
   AND NOT pg_catalog.has_table_privilege(
         'northstar_runtime','public.northstar_ci_default_table','SELECT')
   AND NOT pg_catalog.has_table_privilege(
         'northstar_runtime','public.northstar_ci_default_table','INSERT')
   AND NOT pg_catalog.has_table_privilege(
         'northstar_backup','public.northstar_ci_default_table','SELECT')
   AND NOT pg_catalog.has_sequence_privilege(
         'northstar_runtime','public.northstar_ci_default_table_id_seq','USAGE')
   AND NOT pg_catalog.has_sequence_privilege(
         'northstar_backup','public.northstar_ci_default_table_id_seq','SELECT')
   AND NOT pg_catalog.has_type_privilege(
         'northstar_runtime','public.northstar_ci_default_domain','USAGE')
   AND NOT pg_catalog.has_type_privilege(
         'northstar_backup','public.northstar_ci_default_domain','USAGE')
   AND NOT EXISTS (
     SELECT 1 FROM pg_catalog.pg_type data_type
     CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(
       data_type.typacl,pg_catalog.acldefault('T',data_type.typowner)
     )) privilege
     WHERE data_type.oid='public.northstar_ci_default_domain'::pg_catalog.regtype
       AND privilege.grantee=0 AND privilege.privilege_type='USAGE'
   )
   AND NOT pg_catalog.has_type_privilege(
         'northstar_runtime','public.northstar_ci_default_composite','USAGE')
   AND NOT pg_catalog.has_type_privilege(
         'northstar_backup','public.northstar_ci_default_composite','USAGE')
   AND NOT EXISTS (
     SELECT 1 FROM pg_catalog.pg_type data_type
     CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(
       data_type.typacl,pg_catalog.acldefault('T',data_type.typowner)
     )) privilege
      WHERE data_type.oid='public.northstar_ci_default_composite'::pg_catalog.regtype
        AND privilege.grantee=0 AND privilege.privilege_type='USAGE'
   )
   AND NOT pg_catalog.has_schema_privilege(
         'northstar_ci_stale_grantee','northstar_ci_default_schema','USAGE')
   AND NOT pg_catalog.has_schema_privilege(
         'northstar_ci_stale_grantee','northstar_ci_default_schema','CREATE');
PSQL
)
[[ "$default_acl_converged" == 't' ]] \
  || fail 'future objects inherited a workload, PUBLIC, stale, or delegated default ACL'
psql_as "$migrator_role" "$migrator_password" <<'PSQL'
DROP FUNCTION public.northstar_ci_default_function();
DROP TABLE public.northstar_ci_default_table;
DROP DOMAIN public.northstar_ci_default_domain;
DROP TYPE public.northstar_ci_default_composite;
DROP SCHEMA northstar_ci_default_schema;
DROP DOMAIN public.northstar_ci_acl_domain;
DROP TYPE public.northstar_ci_acl_composite;
PSQL

# PostgreSQL omits pg_default_acl rows whose ACL is exactly the built-in
# default. For routines and types that means PUBLIC regains EXECUTE/USAGE. An
# audit which inspects only rows that happen to exist therefore fails open.
# Deliberately restore both built-ins, prove the protective rows disappear,
# require the audit to reject the catalog, then reconcile them back.
psql_as "$migrator_role" "$migrator_password" <<'PSQL'
ALTER DEFAULT PRIVILEGES FOR ROLE northstar_migrator
  GRANT EXECUTE ON FUNCTIONS TO PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE northstar_migrator
  GRANT USAGE ON TYPES TO PUBLIC;
PSQL
built_in_override_rows_disappeared=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=0
  FROM pg_catalog.pg_default_acl default_acl
  JOIN pg_catalog.pg_roles owner ON owner.oid=default_acl.defaclrole
 WHERE owner.rolname='northstar_migrator'
   AND default_acl.defaclnamespace=0
   AND default_acl.defaclobjtype IN ('f','T');
PSQL
)
[[ "$built_in_override_rows_disappeared" == t ]] \
  || fail 'fixture could not restore PostgreSQL built-in routine/type defaults'
missing_default_audit="$runtime_dir/missing-default-overrides-audit.log"
set +e
bash scripts/reconcile-database-roles.sh --audit \
  --allow-external-superuser "$control_role" \
  --host "$database_host" --port "$database_port" --connect-as "$bootstrap_role" \
  --connection-password-file "$bootstrap_password_file" \
  >"$missing_default_audit" 2>&1
missing_default_audit_status=$?
set -e
(( missing_default_audit_status != 0 )) \
  || fail 'audit accepted disappeared owner-only routine/type default ACL overrides'
grep -Fq 'missing owner-only global default ACL override' "$missing_default_audit" \
  || fail 'audit did not identify disappeared built-in-default override rows'
MIGRATOR_DATABASE_URL_FILE="$migrator_url_file" \
  bash scripts/reconcile-database-grants.sh
safe_default_overrides_restored=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=2 AND pg_catalog.bool_and(NOT EXISTS (
         SELECT 1 FROM pg_catalog.aclexplode(default_acl.defaclacl) privilege
          WHERE privilege.grantee<>default_acl.defaclrole
             OR privilege.grantor<>default_acl.defaclrole
             OR privilege.is_grantable
       ))
  FROM pg_catalog.pg_default_acl default_acl
  JOIN pg_catalog.pg_roles owner ON owner.oid=default_acl.defaclrole
 WHERE owner.rolname='northstar_migrator'
   AND default_acl.defaclnamespace=0
   AND default_acl.defaclobjtype IN ('f','T');
PSQL
)
[[ "$safe_default_overrides_restored" == t ]] \
  || fail 'reconciliation did not restore owner-only routine/type default ACL overrides'

# An invoker trigger executes because it is attached to a table the caller may
# mutate; it is not a directly callable runtime capability.  Check the
# catalog-derived policy after the real post-migration reconciliation rather
# than relying on a migration-local REVOKE that a later reconciliation could
# silently replace.  Preserve a positive directly-callable invoker witness so
# the trigger exclusion cannot accidentally become a blanket invoker revoke.
trigger_only_invoker_execute_policy=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT NOT pg_catalog.has_function_privilege(
         'northstar_runtime','public.check_pubsub_collection_edge()','EXECUTE'
       )
   AND NOT pg_catalog.has_function_privilege(
         'northstar_runtime','public.northstar_mix_delivery_notify()','EXECUTE'
       )
   AND NOT EXISTS (
     SELECT 1
       FROM pg_catalog.pg_proc AS routine
       JOIN pg_catalog.pg_namespace AS namespace
         ON namespace.oid=routine.pronamespace
       CROSS JOIN (VALUES
         ('northstar_runtime'),
         ('northstar_commands'),
         ('northstar_auth'),
         ('northstar_backup')
       ) AS workload(role_name)
       JOIN pg_catalog.pg_roles AS role ON role.rolname=workload.role_name
      WHERE namespace.nspname='public'
        AND routine.prokind='f'
        AND NOT routine.prosecdef
        AND routine.prorettype='pg_catalog.trigger'::pg_catalog.regtype
        AND pg_catalog.has_function_privilege(role.oid,routine.oid,'EXECUTE')
   )
   AND EXISTS (
     SELECT 1
       FROM pg_catalog.pg_proc AS routine
       JOIN pg_catalog.pg_namespace AS namespace
         ON namespace.oid=routine.pronamespace
      WHERE namespace.nspname='public'
        AND routine.prokind='f'
        AND NOT routine.prosecdef
        AND routine.prorettype<>'pg_catalog.trigger'::pg_catalog.regtype
        AND pg_catalog.has_function_privilege(
              'northstar_runtime',routine.oid,'EXECUTE'
            )
   );
PSQL
)
[[ "$trigger_only_invoker_execute_policy" == t ]] \
  || fail 'runtime direct EXECUTE was not denied for trigger-only invoker helpers'

# Exercise the real PubSub graph guard through the runtime's edge capability
# (migration 0215).  The first edge is valid, while the second exceeds the
# collection's database-enforced limit; the capability's FALSE and the edge
# count read in a later statement prove that the owner-only trigger helper
# still fires on that path rather than merely having a hardened ACL.
psql_as "$migrator_role" "$migrator_password" >/dev/null <<'PSQL'
INSERT INTO public.pubsub_nodes(
  id,node,creator_jid,node_type,children_max
) VALUES
  ('00000000-0000-0000-0000-00000000d201',
   'role-ci-trigger-collection-d201','trigger-owner@remote.invalid',
   'collection',1),
  ('00000000-0000-0000-0000-00000000d202',
   'role-ci-trigger-child-d202','trigger-owner@remote.invalid',
   'leaf',1000),
  ('00000000-0000-0000-0000-00000000d203',
   'role-ci-trigger-child-d203','trigger-owner@remote.invalid',
   'leaf',1000);
INSERT INTO public.pubsub_affiliations(node_id,jid,affiliation) VALUES
  ('00000000-0000-0000-0000-00000000d201','trigger-owner@remote.invalid','owner'),
  ('00000000-0000-0000-0000-00000000d202','trigger-owner@remote.invalid','owner'),
  ('00000000-0000-0000-0000-00000000d203','trigger-owner@remote.invalid','owner');
PSQL
# Since migration 0249 the remote owner is proven by the peer-domain
# credential the authentication login issued for its connection.
trigger_peer_credential='DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD'
trigger_peer_connection='00000000-0000-4000-8000-00000000d2ff'
[[ "$(psql_as "$auth_role" "$auth_password" --tuples-only --no-align \
  --command="SELECT public.northstar_peer_credential_issue('${trigger_peer_connection}','s2s','role-ci','remote.invalid','dialback',pg_catalog.sha256(pg_catalog.convert_to('${trigger_peer_credential}','UTF8')),600) IS NOT NULL")" == 't' ]] \
  || fail 'the authentication login could not issue the PubSub trigger peer credential'
pubsub_trigger_edges=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<PSQL
SELECT public.northstar_pubsub_collection_edge_insert(
  '00000000-0000-0000-0000-00000000d201','00000000-0000-0000-0000-00000000d202',
  'trigger-owner@remote.invalid',pg_catalog.clock_timestamp(),'${trigger_peer_credential}');
SELECT public.northstar_pubsub_collection_edge_insert(
  '00000000-0000-0000-0000-00000000d201','00000000-0000-0000-0000-00000000d203',
  'trigger-owner@remote.invalid',pg_catalog.clock_timestamp(),'${trigger_peer_credential}') IS FALSE;
SELECT pg_catalog.count(*)=1 FROM public.pubsub_collection_members
 WHERE collection_node_id='00000000-0000-0000-0000-00000000d201';
SELECT public.northstar_peer_credential_release('${trigger_peer_connection}');
PSQL
)
[[ "$pubsub_trigger_edges" == $'t\nt\nt\nt' ]] \
  || fail "runtime PubSub invoker trigger enforces the collection child limit: the edge capability returned $pubsub_trigger_edges"
psql_as "$migrator_role" "$migrator_password" --command="
  DELETE FROM public.pubsub_nodes
   WHERE id IN (
     '00000000-0000-0000-0000-00000000d201',
     '00000000-0000-0000-0000-00000000d202',
     '00000000-0000-0000-0000-00000000d203'
   );" >/dev/null

# The MIX wake helper is also trigger-only.  Pre-account the disposable
# recipient/event projection exactly, then let runtime insert, claim and delete
# it through the 0196 and 0230 capabilities.
# Its two commit notifications prove both INSERT and DELETE DML paths execute
# after direct EXECUTE has been removed; the reviewed drain returns the
# authority ledger to its starting state.
psql_as "$migrator_role" "$migrator_password" >/dev/null <<'PSQL'
UPDATE public.mix_delivery_capacity
   SET queued_rows=queued_rows+1,
       queued_bytes=queued_bytes
         + pg_catalog.octet_length('<message/>')
         + pg_catalog.octet_length('mix-trigger-runtime@ci.northstar.invalid')
         + 128,
       updated_at=clock_timestamp()
 WHERE bucket=0;
PSQL
mix_delivery_wake_runtime_log="$runtime_dir/mix-delivery-trigger-runtime.log"
psql_as "$runtime_role" "$runtime_password" --tuples-only --no-align \
  >"$mix_delivery_wake_runtime_log" <<'PSQL'
BEGIN;
LISTEN northstar_mix_delivery_v1;
COMMIT;
BEGIN;
SELECT public.northstar_mix_delivery_event_insert(
  '00000000-0000-0000-0000-00000000d133',
  '00000000-0000-0000-0000-00000000d134',
  'mix-trigger@ci.northstar.invalid','<message/>',NULL,FALSE,FALSE,NULL
);
SELECT pg_catalog.count(*) FROM public.northstar_mix_delivery_sequences_allocate(
  ARRAY['mix-trigger-runtime@ci.northstar.invalid']::text[]
);
SELECT public.northstar_mix_delivery_recipients_insert(
  '00000000-0000-0000-0000-00000000d133',
  ARRAY['00000000-0000-0000-0000-00000000d135']::uuid[],
  ARRAY['00000000-0000-0000-0000-00000000d136']::uuid[],
  ARRAY['mix-trigger-runtime@ci.northstar.invalid']::text[],
  ARRAY[1]::int8[],ARRAY[NULL]::uuid[],NULL
);
COMMIT;
SELECT 1;
BEGIN;
SELECT lease_token AS mix_trigger_lease
  FROM public.northstar_mix_delivery_claim(128,65536,90)
 WHERE delivery_id='00000000-0000-0000-0000-00000000d135' \gset
SELECT pg_catalog.count(*) FROM public.northstar_mix_delivery_remove(
  '00000000-0000-0000-0000-00000000d135',:'mix_trigger_lease'
);
SELECT pg_catalog.count(*) FROM public.northstar_mix_delivery_sequences_prune(1024);
SELECT pg_catalog.count(*) FROM public.northstar_mix_delivery_events_prune(4096);
SELECT public.northstar_mix_delivery_capacity_drain();
COMMIT;
SELECT 1;
PSQL
mix_delivery_wake_notifications=$(grep -Fc \
  'Asynchronous notification "northstar_mix_delivery_v1" with payload "public"' \
  "$mix_delivery_wake_runtime_log" || true)
(( mix_delivery_wake_notifications >= 2 )) \
  || fail 'runtime MIX DML did not fire both committed trigger-only wake paths'
mix_trigger_fixture_cleaned=$(psql_as "$migrator_role" "$migrator_password" \
  --tuples-only --no-align <<'PSQL'
SELECT NOT EXISTS (
         SELECT 1 FROM public.mix_delivery_events
          WHERE event_id='00000000-0000-0000-0000-00000000d133'
       )
   AND NOT EXISTS (
         SELECT 1 FROM public.mix_delivery_recipient_sequences
          WHERE recipient_jid='mix-trigger-runtime@ci.northstar.invalid'
       )
   AND NOT EXISTS (
         SELECT 1 FROM public.mix_delivery_recipients
          WHERE delivery_id='00000000-0000-0000-0000-00000000d135'
       )
   AND NOT EXISTS (
         SELECT 1 FROM public.mix_delivery_capacity_releases
          WHERE object_id IN (
            '00000000-0000-0000-0000-00000000d133',
            '00000000-0000-0000-0000-00000000d135'
          )
       );
PSQL
)
[[ "$mix_trigger_fixture_cleaned" == t ]] \
  || fail 'runtime MIX trigger fixture left a durable delivery or capacity release artifact'

# The repository ledger is a release trust root, not a best-effort migration
# counter. Exercise each fail-closed class independently and restore the exact
# version-1 row between probes so a later failure cannot mask another class.
ledger_v1_checksum=$(sha384sum "$project_dir/migrations/0001_initial.sql")
ledger_v1_checksum=${ledger_v1_checksum%% *}
expect_ledger_audit_failure() {
  local label="$1" log="$runtime_dir/ledger-$1-audit.log" status
  set +e
  bash scripts/reconcile-database-roles.sh --audit \
    --allow-external-superuser "$control_role" \
    --host "$database_host" --port "$database_port" --connect-as "$bootstrap_role" \
    --connection-password-file "$bootstrap_password_file" >"$log" 2>&1
  status=$?
  set -e
  (( status != 0 )) || fail "$label migration-ledger corruption was accepted"
  grep -Fq 'repository migration ledger differs by version, description, success, or SHA-384 checksum' \
    "$log" || fail "$label migration-ledger corruption was not identified by the audit"
}

psql_as "$migrator_role" "$migrator_password" \
  --command="DELETE FROM public._sqlx_migrations WHERE version=1"
expect_ledger_audit_failure missing
psql_as "$migrator_role" "$migrator_password" \
  --set=ledger_checksum="$ledger_v1_checksum" <<'PSQL'
INSERT INTO public._sqlx_migrations(version,description,success,checksum,execution_time)
VALUES (1,'initial',true,pg_catalog.decode(:'ledger_checksum','hex'),0);
PSQL

psql_as "$migrator_role" "$migrator_password" <<'PSQL'
INSERT INTO public._sqlx_migrations(version,description,success,checksum,execution_time)
VALUES (9223372036854775807,'unknown migration',true,pg_catalog.decode(repeat('44',48),'hex'),0);
PSQL
expect_ledger_audit_failure unknown
psql_as "$migrator_role" "$migrator_password" \
  --command="DELETE FROM public._sqlx_migrations WHERE version=9223372036854775807"

psql_as "$migrator_role" "$migrator_password" \
  --command="UPDATE public._sqlx_migrations SET success=false WHERE version=1"
expect_ledger_audit_failure failed
psql_as "$migrator_role" "$migrator_password" \
  --command="UPDATE public._sqlx_migrations SET success=true WHERE version=1"

psql_as "$migrator_role" "$migrator_password" <<'PSQL'
UPDATE public._sqlx_migrations
   SET description='tampered initial',checksum=pg_catalog.decode(repeat('55',48),'hex')
 WHERE version=1;
PSQL
expect_ledger_audit_failure tampered
psql_as "$migrator_role" "$migrator_password" \
  --set=ledger_checksum="$ledger_v1_checksum" <<'PSQL'
UPDATE public._sqlx_migrations
   SET description='initial',checksum=pg_catalog.decode(:'ledger_checksum','hex')
 WHERE version=1;
PSQL

session_catalog_healthy=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align --command \
  "SELECT public.northstar_session_capability_catalog_healthy('public')")
[[ "$session_catalog_healthy" == 't' ]] \
  || fail 'session authority catalog reports non-canonical relation/column ACLs'

# Startup health must inspect direct ACL rows, not only the current workload's
# effective privilege. An alien role with EXECUTE (especially WITH GRANT
# OPTION) invalidates the capability boundary until the grant is removed.
psql_as "$migrator_role" "$migrator_password" <<'PSQL'
GRANT EXECUTE ON FUNCTION public.northstar_sm_privacy_state(uuid)
  TO northstar_ci_stale_grantee WITH GRANT OPTION;
PSQL
alien_execute_rejected=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align --command \
  "SELECT NOT public.northstar_session_capability_catalog_healthy('public')")
[[ "$alien_execute_rejected" == 't' ]] \
  || fail 'alien EXECUTE grant did not make startup capability health fail closed'
psql_as "$migrator_role" "$migrator_password" <<'PSQL'
REVOKE ALL PRIVILEGES ON FUNCTION public.northstar_sm_privacy_state(uuid)
  FROM northstar_ci_stale_grantee;
PSQL

# Migration 0199: the suspended-session helpers are private definers that only
# other migrator-owned capabilities call. Runtime must not hold EXECUTE on any
# of them, and a stale runtime grant must make startup health fail closed.
private_sm_helpers_withheld=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align --command \
  "SELECT NOT pg_catalog.has_function_privilege(
            'public.northstar_sm_lock_suspended(uuid)'::pg_catalog.regprocedure,'EXECUTE')
      AND NOT pg_catalog.has_function_privilege(
            'public.northstar_sm_advance_suspended(uuid,int8,int8)'::pg_catalog.regprocedure,'EXECUTE')
      AND NOT pg_catalog.has_function_privilege(
            'public.northstar_sm_expire_before_generation(uuid,int8)'::pg_catalog.regprocedure,'EXECUTE')")
[[ "$private_sm_helpers_withheld" == 't' ]] \
  || fail 'runtime still holds EXECUTE on a private suspended-session helper'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime calls a private suspended-session helper' \
  "SELECT public.northstar_sm_lock_suspended('00000000-0000-0000-0000-000000000001')"
psql_as "$migrator_role" "$migrator_password" \
  --set=runtime_role="$runtime_role" <<'PSQL'
GRANT EXECUTE ON FUNCTION public.northstar_sm_advance_suspended(uuid,int8,int8)
  TO :"runtime_role";
PSQL
stale_private_helper_rejected=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align --command \
  "SELECT NOT public.northstar_session_capability_catalog_healthy('public')")
[[ "$stale_private_helper_rejected" == 't' ]] \
  || fail 'a runtime grant on a private suspended-session helper passed startup health'
psql_as "$migrator_role" "$migrator_password" \
  --set=runtime_role="$runtime_role" <<'PSQL'
REVOKE ALL PRIVILEGES ON FUNCTION public.northstar_sm_advance_suspended(uuid,int8,int8)
  FROM :"runtime_role";
PSQL

# Trigger health is an exact manifest: preserving the name while substituting
# another function must be rejected, just like a disabled/conditional/extra
# trigger. Restore the canonical trigger before continuing the fixture.
psql_as "$migrator_role" "$migrator_password" <<'PSQL'
CREATE FUNCTION public.northstar_ci_substitute_session_capacity()
RETURNS trigger LANGUAGE plpgsql
SET search_path TO pg_catalog, public, pg_temp AS $$
BEGIN
  RETURN NEW;
END
$$;
DROP TRIGGER deployment_session_leases_capacity_insert
  ON public.deployment_session_leases;
CREATE TRIGGER deployment_session_leases_capacity_insert
AFTER INSERT ON public.deployment_session_leases FOR EACH ROW
EXECUTE FUNCTION public.northstar_ci_substitute_session_capacity();
PSQL
substituted_trigger_rejected=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align --command \
  "SELECT NOT public.northstar_session_capability_catalog_healthy('public')")
[[ "$substituted_trigger_rejected" == 't' ]] \
  || fail 'same-name session trigger function substitution was not rejected'
psql_as "$migrator_role" "$migrator_password" <<'PSQL'
DROP TRIGGER deployment_session_leases_capacity_insert
  ON public.deployment_session_leases;
CREATE TRIGGER deployment_session_leases_capacity_insert
AFTER INSERT ON public.deployment_session_leases FOR EACH ROW
EXECUTE FUNCTION public.northstar_session_capacity_insert();
DROP FUNCTION public.northstar_ci_substitute_session_capacity();
PSQL
session_catalog_restored=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align --command \
  "SELECT public.northstar_session_capability_catalog_healthy('public')")
[[ "$session_catalog_restored" == 't' ]] \
  || fail 'canonical session trigger manifest was not restored'

# A same-name/same-function trigger is still not canonical when UPDATE OF,
# arguments, constraint metadata or deferral semantics drift.
psql_as "$migrator_role" "$migrator_password" <<'PSQL'
DROP TRIGGER deployment_session_leases_capacity_update
  ON public.deployment_session_leases;
CREATE TRIGGER deployment_session_leases_capacity_update
AFTER UPDATE OF connection_id ON public.deployment_session_leases
FOR EACH ROW EXECUTE FUNCTION public.northstar_session_capacity_update();
PSQL
update_column_manifest_rejected=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align --command \
  "SELECT NOT public.northstar_session_capability_catalog_healthy('public')")
[[ "$update_column_manifest_rejected" == 't' ]] \
  || fail 'same-name trigger with a reduced UPDATE OF column set was not rejected'
psql_as "$migrator_role" "$migrator_password" <<'PSQL'
DROP TRIGGER deployment_session_leases_capacity_update
  ON public.deployment_session_leases;
CREATE TRIGGER deployment_session_leases_capacity_update
AFTER UPDATE OF lease_id,connection_id,user_id,full_jid
ON public.deployment_session_leases
FOR EACH ROW EXECUTE FUNCTION public.northstar_session_capacity_update();
DROP TRIGGER deployment_session_leases_capacity_insert
  ON public.deployment_session_leases;
CREATE TRIGGER deployment_session_leases_capacity_insert
AFTER INSERT ON public.deployment_session_leases FOR EACH ROW
EXECUTE FUNCTION public.northstar_session_capacity_insert('unexpected');
PSQL
trigger_argument_manifest_rejected=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align --command \
  "SELECT NOT public.northstar_session_capability_catalog_healthy('public')")
[[ "$trigger_argument_manifest_rejected" == 't' ]] \
  || fail 'same-name trigger with TG_ARGV data was not rejected'
psql_as "$migrator_role" "$migrator_password" <<'PSQL'
DROP TRIGGER deployment_session_leases_capacity_insert
  ON public.deployment_session_leases;
CREATE CONSTRAINT TRIGGER deployment_session_leases_capacity_insert
AFTER INSERT ON public.deployment_session_leases
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
EXECUTE FUNCTION public.northstar_session_capacity_insert();
PSQL
constraint_trigger_manifest_rejected=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align --command \
  "SELECT NOT public.northstar_session_capability_catalog_healthy('public')")
[[ "$constraint_trigger_manifest_rejected" == 't' ]] \
  || fail 'constraint/deferrable trigger substitution was not rejected'
psql_as "$migrator_role" "$migrator_password" <<'PSQL'
DROP TRIGGER deployment_session_leases_capacity_insert
  ON public.deployment_session_leases;
CREATE TRIGGER deployment_session_leases_capacity_insert
AFTER INSERT ON public.deployment_session_leases FOR EACH ROW
EXECUTE FUNCTION public.northstar_session_capacity_insert();
PSQL
exact_trigger_catalog_restored=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align --command \
  "SELECT public.northstar_session_capability_catalog_healthy('public')")
[[ "$exact_trigger_catalog_restored" == 't' ]] \
  || fail 'exact trigger catalog was not restored after malicious fixtures'

# Trigger-function authority is part of the trigger manifest too.  These
# capacity guards deliberately remain SECURITY INVOKER: they run inside an
# owner-held capability statement and must not become independently elevated.
# Their fixed path is equally important because the body calls schema-local
# capacity helpers by unqualified name.
psql_as "$migrator_role" "$migrator_password" <<'PSQL'
ALTER FUNCTION public.northstar_session_capacity_insert() SECURITY DEFINER;
PSQL
trigger_function_mode_rejected=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align --command \
  "SELECT NOT public.northstar_session_capability_catalog_healthy('public')")
[[ "$trigger_function_mode_rejected" == 't' ]] \
  || fail 'SECURITY DEFINER promotion of an invoker capacity trigger was not rejected'
psql_as "$migrator_role" "$migrator_password" <<'PSQL'
ALTER FUNCTION public.northstar_session_capacity_insert() SECURITY INVOKER;
ALTER FUNCTION public.northstar_session_capacity_insert() RESET search_path;
PSQL
trigger_function_path_rejected=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align --command \
  "SELECT NOT public.northstar_session_capability_catalog_healthy('public')")
[[ "$trigger_function_path_rejected" == 't' ]] \
  || fail 'unfixed capacity trigger search_path was not rejected'
psql_as "$migrator_role" "$migrator_password" <<'PSQL'
ALTER FUNCTION public.northstar_session_capacity_insert()
  SET search_path TO pg_catalog, public, pg_temp;
PSQL
exact_trigger_function_catalog_restored=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align --command \
  "SELECT public.northstar_session_capability_catalog_healthy('public')")
[[ "$exact_trigger_function_catalog_restored" == 't' ]] \
  || fail 'exact trigger-function authority catalog was not restored'

# Execute the real migration chain in a schema containing both whitespace and
# an embedded quote while the fully-populated public installation remains as a
# decoy. Formatting-only tests cannot detect an accidental public. reference.
quoted_migration_driver="$runtime_dir/quoted-schema-migration.sql"
psql_as "$migrator_role" "$migrator_password" <<'PSQL'
CREATE SCHEMA "northstar ci ""quoted" AUTHORIZATION northstar_migrator;
PSQL
for migration_path in "$project_dir"/migrations/[0-9][0-9][0-9][0-9]_*.sql; do
  {
    printf '%s\n' '\set ON_ERROR_STOP on'
    printf '%s\n' 'SET search_path TO "northstar ci ""quoted";'
    printf '%s\n' '\i :migration_path'
  } >"$quoted_migration_driver"
  if [[ "$(sed -n '1p' "$migration_path")" == '-- no-transaction' ]]; then
    psql_as "$migrator_role" "$migrator_password" \
      --set=migration_path="$migration_path" --file "$quoted_migration_driver"
  else
    # Match SQLx's per-migration transaction boundary.  In particular, the
    # 0126/0128 accounting cut-overs require their table locks and authority
    # replacement to commit atomically, while explicitly non-transactional
    # concurrent-index migrations above remain outside a transaction block.
    psql_as "$migrator_role" "$migrator_password" --single-transaction \
      --set=migration_path="$migration_path" --file "$quoted_migration_driver"
  fi
done
quoted_schema_chain_ok=$(psql_as "$migrator_role" "$migrator_password" \
  --tuples-only --no-align <<'PSQL'
WITH probes AS (
  SELECT pg_catalog.to_regclass('"northstar ci ""quoted".users') IS NOT NULL
           AND pg_catalog.to_regclass('"northstar ci ""quoted".users')
                 IS DISTINCT FROM pg_catalog.to_regclass('public.users')
           AS users_isolated,
    (
     SELECT routine.proconfig=ARRAY[
              'search_path=pg_catalog, "northstar ci ""quoted", pg_temp'
            ]::pg_catalog.text[]
       FROM pg_catalog.pg_proc routine
      WHERE routine.oid=pg_catalog.to_regprocedure(
        '"northstar ci ""quoted".northstar_upload_queue_snapshot()'
      )
    ) AS upload_path_isolated,
    (
     SELECT pg_catalog.count(*)=5 AND pg_catalog.bool_and(
              trigger.tgenabled='O' AND NOT trigger.tgisinternal
              AND function_namespace.nspname='northstar ci "quoted'
              AND routine.prokind='f' AND NOT routine.prosecdef
              AND routine.proconfig=ARRAY[
                    'search_path=pg_catalog, "northstar ci ""quoted", pg_temp'
                  ]::pg_catalog.text[]
            )
       FROM pg_catalog.pg_trigger trigger
       JOIN pg_catalog.pg_class relation ON relation.oid=trigger.tgrelid
       JOIN pg_catalog.pg_namespace relation_namespace
         ON relation_namespace.oid=relation.relnamespace
       JOIN pg_catalog.pg_proc routine ON routine.oid=trigger.tgfoid
       JOIN pg_catalog.pg_namespace function_namespace
         ON function_namespace.oid=routine.pronamespace
      WHERE relation_namespace.nspname='northstar ci "quoted'
        AND trigger.tgname IN (
          'deployment_session_leases_capacity_insert',
          'deployment_session_leases_capacity_delete',
          'deployment_session_leases_capacity_update',
          'sm_resume_sessions_deployment_capacity_insert',
          'sm_resume_sessions_deployment_capacity_delete'
        )
    ) AS trigger_catalog_isolated
)
SELECT CASE
         WHEN users_isolated AND upload_path_isolated
              AND trigger_catalog_isolated THEN 't'
         ELSE pg_catalog.format(
           'f users=%s upload_path=%s triggers=%s',
           users_isolated,upload_path_isolated,
           trigger_catalog_isolated
         )
       END
  FROM probes;
PSQL
)
if [[ "$quoted_schema_chain_ok" != 't' ]]; then
  printf 'quoted-schema migration diagnostics: %s\n' "$quoted_schema_chain_ok" >&2
  fail 'real quoted-schema migration chain escaped into the populated public decoy'
fi
# The catalog health capability deliberately treats an owner session as the
# single-owner development profile.  Query the production-shaped public decoy
# through the runtime identity, not the migrator used to inspect the private
# quoted schema, so its exact runtime grants are evaluated in the right mode.
public_decoy_healthy=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align \
  --command="SELECT public.northstar_session_capability_catalog_healthy('public')")
[[ "$public_decoy_healthy" == 't' ]] \
  || fail 'quoted-schema migration changed the production public authority catalog'
psql_as "$migrator_role" "$migrator_password" <<'PSQL'
DROP SCHEMA "northstar ci ""quoted" CASCADE;
PSQL

bash scripts/reconcile-database-roles.sh --audit \
  --allow-external-superuser "$control_role" \
  --host "$database_host" --port "$database_port" --connect-as "$bootstrap_role" \
  --connection-password-file "$bootstrap_password_file"

# Compare the successful sqlx ledger to every checked-in migration rather than
# assuming contiguous numbering (version 0021 is intentionally absent).
expected_versions=''
for migration_path in migrations/[0-9][0-9][0-9][0-9]_*.sql; do
  migration_name=${migration_path##*/}
  migration_version=${migration_name%%_*}
  expected_versions+="$((10#$migration_version))"$'\n'
done
expected_versions=${expected_versions%$'\n'}
actual_versions=$(psql_as "$migrator_role" "$migrator_password" \
  --tuples-only --no-align --command \
  'SELECT version FROM public._sqlx_migrations WHERE success ORDER BY version')
[[ "$actual_versions" == "$expected_versions" ]] \
  || fail 'the successful sqlx ledger does not exactly match migrations on disk'
expected_latest="${expected_versions##*$'\n'}"
[[ "${actual_versions%%$'\n'*}" == '1' && "${actual_versions##*$'\n'}" == "$expected_latest" ]] \
  || fail "the real migration chain did not span versions 0001 through $(printf '%04d' "$expected_latest")"

# Cluster attributes, ownership, and role-membership invariants are checked by
# an independent control connection rather than by the roles under test.
role_boundary_ok=$(control_psql --dbname="$database_name" --tuples-only --no-align <<'PSQL'
WITH workload AS (
  SELECT *
    FROM pg_catalog.pg_roles
   WHERE rolname IN ('northstar_migrator', 'northstar_runtime', 'northstar_storage', 'northstar_commands', 'northstar_auth', 'northstar_backup')
), protected_role AS (
  SELECT oid,rolname FROM pg_catalog.pg_roles
   WHERE rolname IN (
     'northstar_bootstrap','northstar_migrator','northstar_runtime','northstar_storage',
     'northstar_commands','northstar_auth','northstar_backup'
   )
), forbidden_membership AS (
  SELECT 1
    FROM pg_catalog.pg_auth_members AS membership
    JOIN pg_catalog.pg_roles AS granted ON granted.oid = membership.roleid
    JOIN pg_catalog.pg_roles AS member ON member.oid = membership.member
   WHERE granted.oid IN (SELECT oid FROM protected_role)
      OR member.oid IN (SELECT oid FROM protected_role)
)
SELECT
  (SELECT pg_catalog.count(*) = 6 FROM workload)
  AND (SELECT pg_catalog.count(*) = 7 FROM protected_role)
  AND NOT EXISTS (
    SELECT 1 FROM workload
     WHERE NOT rolcanlogin OR rolsuper OR rolinherit OR rolcreatedb OR rolcreaterole
        OR rolreplication OR rolbypassrls
        OR rolvaliduntil IS DISTINCT FROM 'infinity'::pg_catalog.timestamptz
        OR (rolconfig IS NOT NULL AND rolname <> 'northstar_runtime')
  )
  -- The role reconciler keeps bound parameters, among them API bearers, out
  -- of the runtime role's statement logs, and sets nothing else.
  AND (
    SELECT rolconfig @> ARRAY[
             'log_parameter_max_length=0','log_parameter_max_length_on_error=0'
           ]::pg_catalog.text[]
       AND rolconfig <@ ARRAY[
             'log_parameter_max_length=0','log_parameter_max_length_on_error=0'
           ]::pg_catalog.text[]
      FROM workload WHERE rolname = 'northstar_runtime'
  )
  AND NOT EXISTS (SELECT 1 FROM forbidden_membership)
  AND (SELECT rolconnlimit = 4 FROM workload WHERE rolname = 'northstar_migrator')
  AND (SELECT rolconnlimit = 64 FROM workload WHERE rolname = 'northstar_runtime')
  AND (SELECT rolconnlimit = 16 FROM workload WHERE rolname = 'northstar_storage')
  AND (SELECT rolconnlimit = 8 FROM workload WHERE rolname = 'northstar_commands')
  AND (SELECT rolconnlimit = 16 FROM workload WHERE rolname = 'northstar_auth')
  AND (SELECT rolconnlimit = 2 FROM workload WHERE rolname = 'northstar_backup')
  AND (
    SELECT pg_catalog.pg_get_userbyid(datdba) = 'northstar_migrator'
      FROM pg_catalog.pg_database WHERE datname = current_database()
  )
  AND (
    SELECT pg_catalog.pg_get_userbyid(nspowner) = 'northstar_migrator'
      FROM pg_catalog.pg_namespace WHERE nspname = 'public'
  )
  AND NOT EXISTS (
    SELECT 1
      FROM pg_catalog.pg_class AS relation
      JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = relation.relnamespace
     WHERE namespace.nspname = 'public'
       AND relation.relkind IN ('r', 'p', 'v', 'm', 'S', 'f', 'i', 'I')
       AND pg_catalog.pg_get_userbyid(relation.relowner) <> 'northstar_migrator'
       AND NOT EXISTS (
         SELECT 1 FROM pg_catalog.pg_depend dependency
          WHERE dependency.classid='pg_catalog.pg_class'::pg_catalog.regclass
            AND dependency.objid=relation.oid AND dependency.deptype='e'
       )
  )
  AND NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_proc routine
    JOIN pg_catalog.pg_namespace namespace ON namespace.oid=routine.pronamespace
     WHERE namespace.nspname='public'
       AND pg_catalog.pg_get_userbyid(routine.proowner)<>'northstar_migrator'
       AND NOT EXISTS (
         SELECT 1 FROM pg_catalog.pg_depend dependency
          WHERE dependency.classid='pg_catalog.pg_proc'::pg_catalog.regclass
            AND dependency.objid=routine.oid AND dependency.deptype='e'
       )
  )
  AND NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_type data_type
    JOIN pg_catalog.pg_namespace namespace ON namespace.oid=data_type.typnamespace
     WHERE namespace.nspname='public'
       AND data_type.typelem=0
       AND (
         (data_type.typrelid=0 AND data_type.typtype IN ('b','d','e','r','m'))
         OR (data_type.typtype='c' AND EXISTS (
           SELECT 1 FROM pg_catalog.pg_class composite_relation
            WHERE composite_relation.oid=data_type.typrelid
              AND composite_relation.relkind='c'
         ))
       )
       AND pg_catalog.pg_get_userbyid(data_type.typowner)<>'northstar_migrator'
       AND NOT EXISTS (
         SELECT 1 FROM pg_catalog.pg_depend dependency
          WHERE dependency.classid='pg_catalog.pg_type'::pg_catalog.regclass
            AND dependency.objid=data_type.oid
            AND (dependency.deptype='e'
              OR (dependency.deptype='i' AND data_type.typtype<>'c'))
       )
  )
  AND EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
     WHERE rolname = 'xmpp' AND NOT rolcanlogin AND NOT rolsuper
  );
PSQL
)
[[ "$role_boundary_ok" == 't' ]] || fail 'role attributes or ownership boundary drifted'

# A runtime session starts with both parameter-logging limits at 0, so a
# statement log never writes the API bearers the runtime binds (migrations
# 0236-0238), and the runtime cannot raise the superuser-only limit itself.
runtime_parameter_logging=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.current_setting('log_parameter_max_length') || ',' ||
       pg_catalog.current_setting('log_parameter_max_length_on_error');
PSQL
)
[[ "$runtime_parameter_logging" == '0,0' ]] \
  || fail "runtime sessions log bound parameters: $runtime_parameter_logging"
if psql_as "$runtime_role" "$runtime_password" --quiet \
    --command 'SET log_parameter_max_length = -1' >/dev/null 2>&1; then
  fail 'the runtime role raised its own log_parameter_max_length'
fi

# Both role scripts carry the same settings block. Run it as a control role
# that is not a superuser: it must warn, leave the role without settings and
# not fail the deployment.
extract_parameter_logging_block() {
  awk '/^DO \$northstar_runtime_parameter_logging\$$/,/^\$northstar_runtime_parameter_logging\$;$/' "$1"
}
parameter_logging_block=$(extract_parameter_logging_block scripts/reconcile-database-roles.sh)
[[ -n "$parameter_logging_block" ]] \
  || fail 'the role reconciler lost the runtime parameter-logging block'
[[ "$parameter_logging_block" == "$(extract_parameter_logging_block deploy/postgres-init/010-northstar-roles.sh)" ]] \
  || fail 'the role reconciler and the init script set different parameter-logging limits'
readonly parameter_logging_controller='northstar_ci_parameter_logging_controller'
readonly parameter_logging_target='northstar_ci_parameter_logging_target'
readonly parameter_logging_password='northstar-ci-parameter-logging-00000001'
control_psql --dbname="$database_name" --quiet \
  --set=controller="$parameter_logging_controller" \
  --set=controller_password="$parameter_logging_password" <<'PSQL'
SELECT pg_catalog.format(
  'CREATE ROLE %I LOGIN NOSUPERUSER CREATEROLE NOINHERIT PASSWORD %L',
  :'controller', :'controller_password'
) \gexec
SELECT pg_catalog.format('GRANT CONNECT ON DATABASE postgres TO %I', :'controller') \gexec
PSQL
parameter_logging_output=$(
  {
    printf 'BEGIN;\n'
    printf "CREATE ROLE %s NOLOGIN;\n" "$parameter_logging_target"
    printf "SET LOCAL northstar.runtime_role TO '%s';\n" "$parameter_logging_target"
    printf '%s\n' "$parameter_logging_block"
    printf 'COMMIT;\n'
  } | PGPASSWORD="$parameter_logging_password" psql \
        --no-psqlrc --no-password --set=ON_ERROR_STOP=1 --quiet \
        --host "$database_host" --port "$database_port" \
        --username "$parameter_logging_controller" --dbname postgres 2>&1
) || fail "the parameter-logging block failed for a non-superuser control role: $parameter_logging_output"
grep -Fq 'WARNING:  could not set log_parameter_max_length and log_parameter_max_length_on_error to 0' \
  <<<"$parameter_logging_output" \
  || fail "the parameter-logging block did not warn a non-superuser control role: $parameter_logging_output"
parameter_logging_target_config=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align \
  --command "SELECT rolconfig IS NULL FROM pg_catalog.pg_roles WHERE rolname='$parameter_logging_target'")
[[ "$parameter_logging_target_config" == 't' ]] \
  || fail 'a refused parameter-logging block left a partial role setting'
control_psql --dbname="$database_name" --quiet \
  --command "DROP ROLE $parameter_logging_target" \
  --command "REVOKE CONNECT ON DATABASE postgres FROM $parameter_logging_controller" \
  --command "DROP ROLE $parameter_logging_controller"

# Load the independent, version-controlled capability manifest.  The database
# catalog and all three workload grant sets are compared as sets; no numeric
# count is allowed to become a second, stale source of truth.
security_definer_boundary_ok=$(control_psql --dbname="$database_name" \
  --quiet --tuples-only --no-align <<'PSQL'
\i deploy/postgres-init/lib/northstar-capability-manifest.sql
WITH expected(signature) AS (
  SELECT signature FROM pg_temp.northstar_capability_manifest
), resolved AS (
  SELECT signature,
         pg_catalog.to_regprocedure('public.' || signature) AS oid
    FROM expected
), all_routines AS (
  SELECT routine.*
    FROM pg_catalog.pg_proc AS routine
    JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = routine.pronamespace
   WHERE namespace.nspname = 'public'
), actual AS (
  SELECT * FROM all_routines WHERE prosecdef
), public_execute AS (
  SELECT DISTINCT routine.oid
    FROM all_routines AS routine
    CROSS JOIN LATERAL pg_catalog.aclexplode(
      COALESCE(
        routine.proacl,
        pg_catalog.acldefault('f', routine.proowner)
      )
    ) AS privilege
   WHERE privilege.grantee = 0 AND privilege.privilege_type = 'EXECUTE'
)
SELECT (SELECT pg_catalog.count(oid) FROM resolved) =
         (SELECT pg_catalog.count(*) FROM expected)
   AND (SELECT pg_catalog.count(*) FROM actual) =
         (SELECT pg_catalog.count(*) FROM expected)
   AND NOT EXISTS (
     SELECT 1 FROM resolved
      WHERE oid IS NULL OR NOT EXISTS (SELECT 1 FROM actual WHERE actual.oid = resolved.oid)
   )
   AND NOT EXISTS (
     SELECT 1 FROM actual
      WHERE pg_catalog.pg_get_userbyid(proowner) <> 'northstar_migrator'
         OR NOT (
           proconfig = ARRAY['search_path=pg_catalog, public, pg_temp']
         )
   )
   AND NOT EXISTS (
     SELECT 1 FROM all_routines
      WHERE pg_catalog.has_function_privilege('northstar_backup', oid, 'EXECUTE')
   )
   AND NOT EXISTS (
     SELECT 1 FROM all_routines AS routine
      WHERE pg_catalog.has_function_privilege(
              'northstar_commands',routine.oid,'EXECUTE'
            )
        AND NOT EXISTS (
          SELECT 1
            FROM pg_temp.northstar_capability_manifest AS expected_capability
           WHERE expected_capability.workload='command'
             AND pg_catalog.to_regprocedure(
                   'public.' || expected_capability.signature
                 )=routine.oid
        )
   )
   AND NOT EXISTS (
     SELECT 1 FROM all_routines AS routine
      WHERE pg_catalog.has_function_privilege(
              'northstar_auth',routine.oid,'EXECUTE'
            )
        AND NOT EXISTS (
          SELECT 1
            FROM pg_temp.northstar_capability_manifest AS expected_capability
           WHERE expected_capability.workload='auth'
             AND pg_catalog.to_regprocedure(
                   'public.' || expected_capability.signature
                 )=routine.oid
        )
   )
   AND NOT EXISTS (
     SELECT 1
       FROM pg_temp.northstar_capability_manifest AS expected_capability
       JOIN resolved ON resolved.signature=expected_capability.signature
      WHERE pg_catalog.has_function_privilege(
              'northstar_runtime',resolved.oid,'EXECUTE'
            ) IS DISTINCT FROM (expected_capability.workload='runtime')
         OR pg_catalog.has_function_privilege(
              'northstar_storage',resolved.oid,'EXECUTE'
            ) IS DISTINCT FROM (expected_capability.workload='storage')
         OR pg_catalog.has_function_privilege(
              'northstar_commands',resolved.oid,'EXECUTE'
            ) IS DISTINCT FROM (expected_capability.workload='command')
         OR pg_catalog.has_function_privilege(
              'northstar_auth',resolved.oid,'EXECUTE'
            ) IS DISTINCT FROM (expected_capability.workload='auth')
         OR pg_catalog.has_function_privilege(
              'northstar_backup',resolved.oid,'EXECUTE'
            )
   )
   AND NOT EXISTS (
     SELECT 1
       FROM pg_temp.northstar_capability_manifest AS expected_capability
       JOIN resolved ON resolved.signature=expected_capability.signature
       JOIN actual AS routine ON routine.oid=resolved.oid
      WHERE (SELECT pg_catalog.count(*)
               FROM pg_catalog.aclexplode(COALESCE(
                 routine.proacl,pg_catalog.acldefault('f',routine.proowner)
               )) privilege)
              <>CASE WHEN expected_capability.workload='private' THEN 1 ELSE 2 END
         OR EXISTS (
           SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
             routine.proacl,pg_catalog.acldefault('f',routine.proowner)
           )) privilege
            WHERE privilege.privilege_type<>'EXECUTE'
               OR privilege.is_grantable
         )
         OR NOT EXISTS (
           SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
             routine.proacl,pg_catalog.acldefault('f',routine.proowner)
           )) privilege
            WHERE privilege.grantee=routine.proowner
              AND privilege.privilege_type='EXECUTE'
              AND NOT privilege.is_grantable
         )
   )
   AND NOT EXISTS (
     SELECT 1
       FROM actual AS routine
      CROSS JOIN LATERAL pg_catalog.aclexplode(
        COALESCE(routine.proacl,pg_catalog.acldefault('f',routine.proowner))
      ) AS privilege
      LEFT JOIN pg_temp.northstar_capability_manifest AS expected_capability
        ON pg_catalog.to_regprocedure(
             'public.' || expected_capability.signature
           )=routine.oid
      WHERE privilege.grantee<>routine.proowner
        AND NOT COALESCE((
          (expected_capability.workload='runtime' AND NOT privilege.is_grantable
           AND privilege.grantee=(SELECT oid FROM pg_catalog.pg_roles
             WHERE rolname='northstar_runtime'))
          OR
          (expected_capability.workload='storage' AND NOT privilege.is_grantable
            AND privilege.grantee=(SELECT oid FROM pg_catalog.pg_roles
              WHERE rolname='northstar_storage'))
          OR
          (expected_capability.workload='command' AND NOT privilege.is_grantable
            AND privilege.grantee=(SELECT oid FROM pg_catalog.pg_roles
              WHERE rolname='northstar_commands'))
          OR
          (expected_capability.workload='auth' AND NOT privilege.is_grantable
            AND privilege.grantee=(SELECT oid FROM pg_catalog.pg_roles
              WHERE rolname='northstar_auth'))
        ),FALSE)
   )
   AND NOT EXISTS (SELECT 1 FROM public_execute);
PSQL
)
if [[ "$security_definer_boundary_ok" != 't' ]]; then
  control_psql --dbname="$database_name" --quiet --tuples-only --no-align <<'PSQL' >&2
\i deploy/postgres-init/lib/northstar-capability-manifest.sql
WITH expected AS (
  SELECT signature,workload,
         pg_catalog.to_regprocedure('public.' || signature) AS oid
    FROM pg_temp.northstar_capability_manifest
), all_routines AS (
  SELECT routine.*
    FROM pg_catalog.pg_proc routine
    JOIN pg_catalog.pg_namespace namespace ON namespace.oid=routine.pronamespace
   WHERE namespace.nspname='public'
), findings AS (
  SELECT 'missing/unsafe definer: ' || expected.signature AS finding
    FROM expected LEFT JOIN all_routines routine ON routine.oid=expected.oid
   WHERE routine.oid IS NULL OR NOT routine.prosecdef
      OR pg_catalog.pg_get_userbyid(routine.proowner)<>'northstar_migrator'
      OR routine.proconfig IS DISTINCT FROM
           ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
  UNION ALL
  SELECT 'unexpected definer: ' || routine.oid::pg_catalog.regprocedure::pg_catalog.text
    FROM all_routines routine
   WHERE routine.prosecdef
     AND NOT EXISTS (SELECT 1 FROM expected WHERE expected.oid=routine.oid)
  UNION ALL
  SELECT 'unexpected PUBLIC routine execute: ' ||
         routine.oid::pg_catalog.regprocedure::pg_catalog.text
    FROM all_routines routine
   WHERE EXISTS (
     SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
       routine.proacl,pg_catalog.acldefault('f',routine.proowner)
     )) privilege
      WHERE privilege.grantee=0 AND privilege.privilege_type='EXECUTE'
   )
  UNION ALL
  SELECT 'definer ACL cardinality mismatch: ' || expected.signature
    FROM expected JOIN all_routines routine ON routine.oid=expected.oid
   WHERE (
     SELECT pg_catalog.count(*) FROM pg_catalog.aclexplode(COALESCE(
       routine.proacl,pg_catalog.acldefault('f',routine.proowner)
     ))
   )<>CASE WHEN expected.workload='private' THEN 1 ELSE 2 END
  UNION ALL
  SELECT 'definer ACL contains non-EXECUTE or grant option: ' || expected.signature
    FROM expected JOIN all_routines routine ON routine.oid=expected.oid
   WHERE EXISTS (
     SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
       routine.proacl,pg_catalog.acldefault('f',routine.proowner)
     )) privilege
      WHERE privilege.privilege_type<>'EXECUTE' OR privilege.is_grantable
   )
  UNION ALL
  SELECT 'definer ACL lacks owner EXECUTE: ' || expected.signature
    FROM expected JOIN all_routines routine ON routine.oid=expected.oid
   WHERE NOT EXISTS (
     SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
       routine.proacl,pg_catalog.acldefault('f',routine.proowner)
     )) privilege
      WHERE privilege.grantee=routine.proowner
        AND privilege.privilege_type='EXECUTE'
        AND NOT privilege.is_grantable
   )
  UNION ALL
  SELECT 'definer execution grant mismatch: ' || expected.signature
    FROM expected JOIN all_routines routine ON routine.oid=expected.oid
   WHERE pg_catalog.has_function_privilege(
           'northstar_runtime',routine.oid,'EXECUTE'
         ) IS DISTINCT FROM (expected.workload='runtime')
      OR pg_catalog.has_function_privilege(
           'northstar_storage',routine.oid,'EXECUTE'
         ) IS DISTINCT FROM (expected.workload='storage')
      OR pg_catalog.has_function_privilege(
           'northstar_commands',routine.oid,'EXECUTE'
         ) IS DISTINCT FROM (expected.workload='command')
      OR pg_catalog.has_function_privilege(
           'northstar_auth',routine.oid,'EXECUTE'
         ) IS DISTINCT FROM (expected.workload='auth')
      OR pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
)
SELECT finding FROM findings ORDER BY finding;
PSQL
  fail 'SECURITY DEFINER schema, owner, or execution allowlist drifted'
fi

handoff_history_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.has_table_privilege(
         'northstar_runtime', 'public.cluster_muc_delivery_handoffs', 'SELECT'
       )
   AND NOT pg_catalog.has_table_privilege(
         'northstar_runtime', 'public.cluster_muc_delivery_handoffs', 'INSERT'
       )
   AND NOT pg_catalog.has_table_privilege(
         'northstar_runtime', 'public.cluster_muc_delivery_handoffs', 'UPDATE'
       )
   AND NOT pg_catalog.has_table_privilege(
         'northstar_runtime', 'public.cluster_muc_delivery_handoffs', 'DELETE'
       )
   AND NOT pg_catalog.has_table_privilege(
         'northstar_runtime', 'public.cluster_muc_delivery_handoffs', 'TRUNCATE'
       )
   AND NOT pg_catalog.has_table_privilege(
         'northstar_runtime', 'public.cluster_muc_delivery_handoffs', 'REFERENCES'
       )
   AND NOT pg_catalog.has_table_privilege(
         'northstar_runtime', 'public.cluster_muc_delivery_handoffs', 'TRIGGER'
       );
PSQL
)
[[ "$handoff_history_acl_ok" == 't' ]] \
  || fail 'cluster MUC handoff history is not runtime read-only'

# Migration 0231 removed the runtime INSERT: facts are recorded only through
# northstar_mix_source_retraction_record.
mix_source_retraction_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.has_table_privilege('northstar_runtime','public.mix_source_retractions','SELECT')
   AND pg_catalog.has_table_privilege('northstar_backup','public.mix_source_retractions','SELECT')
   AND NOT pg_catalog.has_table_privilege('northstar_runtime','public.mix_source_retractions',
                                         'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
   AND NOT pg_catalog.has_table_privilege('northstar_backup','public.mix_source_retractions',
                                         'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
   AND NOT pg_catalog.has_any_column_privilege('northstar_runtime','public.mix_source_retractions',
                                              'INSERT,UPDATE,REFERENCES')
   AND NOT pg_catalog.has_any_column_privilege('northstar_backup','public.mix_source_retractions',
                                              'INSERT,UPDATE,REFERENCES')
   AND NOT EXISTS (
     SELECT 1 FROM pg_catalog.pg_class AS relation
     CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(
       relation.relacl, pg_catalog.acldefault('r', relation.relowner)
     )) AS privilege
     WHERE relation.oid='public.mix_source_retractions'::regclass AND privilege.grantee=0
   )
   AND NOT EXISTS (
     SELECT 1 FROM pg_catalog.pg_attribute AS attribute
     CROSS JOIN LATERAL pg_catalog.aclexplode(attribute.attacl) AS privilege
     WHERE attribute.attrelid='public.mix_source_retractions'::regclass AND privilege.grantee=0
   );
PSQL
)
[[ "$mix_source_retraction_acl_ok" == 't' ]] \
  || fail 'MIX source retractions are not runtime and backup read-only (0231 records them through a capability)'

# Only northstar_user_register writes the public registration ledger; runtime
# reads it for the HTTP pre-check (migration 0169).
registration_admission_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.has_table_privilege('northstar_runtime','public.public_registration_admissions','SELECT')
   AND pg_catalog.has_table_privilege('northstar_backup','public.public_registration_admissions','SELECT')
   AND NOT pg_catalog.has_table_privilege('northstar_runtime','public.public_registration_admissions',
                                         'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
   AND NOT pg_catalog.has_table_privilege('northstar_backup','public.public_registration_admissions',
                                         'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
   AND NOT pg_catalog.has_any_column_privilege('northstar_runtime','public.public_registration_admissions',
                                              'INSERT,UPDATE,REFERENCES')
   AND NOT EXISTS (
     SELECT 1 FROM pg_catalog.pg_class AS relation
     CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(
       relation.relacl, pg_catalog.acldefault('r', relation.relowner)
     )) AS privilege
     WHERE relation.oid='public.public_registration_admissions'::regclass AND privilege.grantee=0
   );
PSQL
)
[[ "$registration_admission_acl_ok" == 't' ]] \
  || fail 'the public registration ledger is not runtime and backup read-only'

# Migration 0170: only runtime executes the compromise revocation capability,
# which the migrator owns, pinned to the installation schema.
compromise_revocation_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=1
   AND pg_catalog.bool_and(
         routine.prosecdef
     AND routine.provolatile='v'
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     )
   )
   AND NOT pg_catalog.has_table_privilege('northstar_runtime','public.webauthn_credentials','DELETE')
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid='public.northstar_user_revoke_compromised_credentials_api(uuid,int8,text,uuid)'::pg_catalog.regprocedure;
PSQL
)
[[ "$compromise_revocation_acl_ok" == 't' ]] \
  || fail '0170 compromise revocation is not an exact runtime-only definer'

# Migration 0171: only runtime executes the read-only live binding fence,
# which the migrator owns, pinned to the installation schema. Runtime still
# cannot lock or write the lease table itself.
live_binding_fence_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=1
   AND pg_catalog.bool_and(
         routine.prosecdef
     AND routine.provolatile='v'
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     )
   )
   AND NOT pg_catalog.has_table_privilege('northstar_runtime','public.deployment_session_leases','UPDATE')
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid='public.northstar_session_check_live_binding(uuid,uuid,text)'::pg_catalog.regprocedure;
PSQL
)
[[ "$live_binding_fence_acl_ok" == 't' ]] \
  || fail '0171 live binding fence is not an exact runtime-only definer'

# Migration 0173: only runtime executes the six FAST capabilities, which the
# migrator owns, pinned to the installation schema; runtime holds no table or
# column privilege on fast_tokens.
fast_capabilities_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=6
   AND pg_catalog.bool_and(
         routine.prosecdef
     AND routine.provolatile='v'
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     )
   )
   AND NOT EXISTS (
     SELECT 1
       FROM pg_catalog.unnest(ARRAY[
         'SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
       ]::pg_catalog.text[]) AS privilege(name)
      WHERE pg_catalog.has_table_privilege(
        'northstar_runtime','public.fast_tokens',privilege.name)
   )
   AND NOT EXISTS (
     SELECT 1
       FROM pg_catalog.unnest(ARRAY[
         'SELECT','INSERT','UPDATE','REFERENCES'
       ]::pg_catalog.text[]) AS privilege(name)
      WHERE pg_catalog.has_any_column_privilege(
        'northstar_runtime','public.fast_tokens',privilege.name)
   )
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_fast_issue(uuid,uuid,uuid,text,bytea,bytea,int8,int4,int4,timestamptz,timestamptz,uuid)'::pg_catalog.regprocedure,
   'public.northstar_fast_candidates(uuid,uuid,text,int8,int4)'::pg_catalog.regprocedure,
   'public.northstar_fast_advance(uuid,uuid,uuid,int8,int8)'::pg_catalog.regprocedure,
   'public.northstar_fast_finalize(uuid,uuid,uuid,int8,bool)'::pg_catalog.regprocedure,
   'public.northstar_fast_revoke_account(uuid)'::pg_catalog.regprocedure,
   'public.northstar_fast_cleanup(int4)'::pg_catalog.regprocedure
 );
PSQL
)
[[ "$fast_capabilities_acl_ok" == 't' ]] \
  || fail '0173 FAST capabilities are not exact runtime-only definers'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw fast_tokens read' \
  'SELECT 1 FROM public.fast_tokens LIMIT 1'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw fast_tokens mutation' \
  'DELETE FROM public.fast_tokens WHERE false'
# Runtime reaches the capabilities, and they refuse out-of-bounds lifetimes,
# unknown accounts, negative counters and unbounded cleanup batches.
fast_capability_bounds_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align <<'PSQL'
SELECT public.northstar_fast_issue(
         '00000000-0000-0000-0000-0000000f0001','00000000-0000-0000-0000-0000000f0002',
         '00000000-0000-0000-0000-0000000f0003','HT-SHA-256-NONE',
         decode(repeat('01',32),'hex'),decode(repeat('02',32),'hex'),0,30,90,NULL,NULL,NULL
       ) IS NULL
   AND public.northstar_fast_issue(
         '00000000-0000-0000-0000-0000000f0001','00000000-0000-0000-0000-0000000f0002',
         '00000000-0000-0000-0000-0000000f0003','HT-SHA-256-NONE',
         decode(repeat('01',32),'hex'),decode(repeat('02',32),'hex'),0,0,90,NULL,NULL,NULL
       ) IS NULL
   AND NOT public.northstar_fast_advance(
         '00000000-0000-0000-0000-0000000f0001','00000000-0000-0000-0000-0000000f0002',
         '00000000-0000-0000-0000-0000000f0003',0,-1)
   AND NOT EXISTS (SELECT 1 FROM public.northstar_fast_candidates(
         '00000000-0000-0000-0000-0000000f0002','00000000-0000-0000-0000-0000000f0003',
         'HT-SHA-256-NONE',0,7))
   AND public.northstar_fast_cleanup(0)=0;
PSQL
)
[[ "$fast_capability_bounds_ok" == 't' ]] \
  || fail '0173 FAST capabilities accepted an invalid request'

# Migration 0174: only runtime executes the five API session capabilities,
# which the migrator owns, pinned to the installation schema; runtime keeps
# SELECT on api_sessions for owner discovery and login replay, and no other
# table or column privilege.
api_session_capabilities_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=5
   AND pg_catalog.bool_and(
         routine.prosecdef
     AND routine.provolatile='v'
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     )
   )
   AND pg_catalog.has_table_privilege(
     'northstar_runtime','public.api_sessions','SELECT')
   AND NOT EXISTS (
     SELECT 1
       FROM pg_catalog.unnest(ARRAY[
         'INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
       ]::pg_catalog.text[]) AS privilege(name)
      WHERE pg_catalog.has_table_privilege(
        'northstar_runtime','public.api_sessions',privilege.name)
   )
   AND NOT EXISTS (
     SELECT 1
       FROM pg_catalog.unnest(ARRAY[
         'INSERT','UPDATE','REFERENCES'
       ]::pg_catalog.text[]) AS privilege(name)
      WHERE pg_catalog.has_any_column_privilege(
        'northstar_runtime','public.api_sessions',privilege.name)
   )
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_api_session_create(uuid,uuid,int8,bytea,int4,uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_api_session_hold(uuid,text,bool)'::pg_catalog.regprocedure,
   'public.northstar_api_session_logout(bytea,uuid)'::pg_catalog.regprocedure,
   'public.northstar_api_session_revoke_account(uuid)'::pg_catalog.regprocedure,
   'public.northstar_api_session_cleanup()'::pg_catalog.regprocedure
 );
PSQL
)
[[ "$api_session_capabilities_acl_ok" == 't' ]] \
  || fail '0174 API session capabilities are not exact runtime-only definers'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw api_sessions insert' \
  "INSERT INTO public.api_sessions(id,user_id,token_hash,expires_at) SELECT id,user_id,token_hash,expires_at FROM public.api_sessions WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw api_sessions mutation' \
  'DELETE FROM public.api_sessions WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw api_sessions row lock' \
  'SELECT 1 FROM public.api_sessions WHERE false FOR SHARE'
# Runtime reaches the capabilities, and they refuse a malformed digest, an
# out-of-bounds lifetime, an unknown account and an unaudited logout.
api_session_capability_bounds_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align <<'PSQL'
SELECT public.northstar_api_session_create(
         '00000000-0000-0000-0000-0000000a0001','00000000-0000-0000-0000-0000000a0002',
         0,decode(repeat('01',31),'hex'),1,NULL,NULL
       ) IS NULL
   AND public.northstar_api_session_create(
         '00000000-0000-0000-0000-0000000a0001','00000000-0000-0000-0000-0000000a0002',
         0,decode(repeat('01',32),'hex'),0,NULL,NULL
       ) IS NULL
   AND public.northstar_api_session_create(
         '00000000-0000-0000-0000-0000000a0001','00000000-0000-0000-0000-0000000a0002',
         0,decode(repeat('01',32),'hex'),1,NULL,NULL
       ) IS NULL
   AND NOT public.northstar_api_session_hold(
         '00000000-0000-0000-0000-0000000a0002',repeat('A',64),TRUE)
   AND NOT public.northstar_api_session_hold(
         '00000000-0000-0000-0000-0000000a0002',repeat('01',32),FALSE)
   AND NOT public.northstar_api_session_hold(
         '00000000-0000-0000-0000-0000000a0002',repeat('A',63),FALSE)
   AND NOT public.northstar_api_session_logout(decode(repeat('01',32),'hex'),NULL)
   AND public.northstar_api_session_revoke_account(
         '00000000-0000-0000-0000-0000000a0002')=0;
PSQL
)
[[ "$api_session_capability_bounds_ok" == 't' ]] \
  || fail '0174 API session capabilities accepted an invalid request'

# Migration 0175: only runtime executes the three login epoch capabilities,
# which the migrator owns, pinned to the installation schema; runtime keeps
# SELECT on user_agent_login_epochs for the replacement projection and no
# privilege on the allocation sequences or the stages.
login_epoch_capabilities_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=3
   AND pg_catalog.bool_and(
         routine.prosecdef
     AND routine.provolatile='v'
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     )
   )
   AND pg_catalog.has_table_privilege(
     'northstar_runtime','public.user_agent_login_epochs','SELECT')
   AND NOT EXISTS (
     SELECT 1
       FROM pg_catalog.unnest(ARRAY[
         'INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
       ]::pg_catalog.text[]) AS privilege(name)
      WHERE pg_catalog.has_table_privilege(
        'northstar_runtime','public.user_agent_login_epochs',privilege.name)
   )
   AND NOT EXISTS (
     SELECT 1
       FROM pg_catalog.unnest(ARRAY[
         'INSERT','UPDATE','REFERENCES'
       ]::pg_catalog.text[]) AS privilege(name)
      WHERE pg_catalog.has_any_column_privilege(
        'northstar_runtime','public.user_agent_login_epochs',privilege.name)
   )
   AND NOT EXISTS (
     SELECT 1
       FROM pg_catalog.unnest(ARRAY[
         'public.user_agent_login_epoch_sequences',
         'public.user_agent_login_epoch_stages'
       ]::pg_catalog.text[]) AS relation(name)
      CROSS JOIN pg_catalog.unnest(ARRAY[
         'SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
       ]::pg_catalog.text[]) AS privilege(name)
      WHERE pg_catalog.has_table_privilege(
        'northstar_runtime',relation.name,privilege.name)
   )
   AND NOT EXISTS (
     SELECT 1
       FROM pg_catalog.unnest(ARRAY[
         'public.user_agent_login_epoch_sequences',
         'public.user_agent_login_epoch_stages'
       ]::pg_catalog.text[]) AS relation(name)
      CROSS JOIN pg_catalog.unnest(ARRAY[
         'SELECT','INSERT','UPDATE','REFERENCES'
       ]::pg_catalog.text[]) AS privilege(name)
      WHERE pg_catalog.has_any_column_privilege(
        'northstar_runtime',relation.name,privilege.name)
   )
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_login_epoch_stage(uuid,uuid,int8,uuid,uuid,int4)'::pg_catalog.regprocedure,
   'public.northstar_login_epoch_publish(uuid,uuid,uuid,uuid,int8,bool)'::pg_catalog.regprocedure,
   'public.northstar_login_epoch_stage_cleanup(int4)'::pg_catalog.regprocedure
 );
PSQL
)
[[ "$login_epoch_capabilities_acl_ok" == 't' ]] \
  || fail '0175 login epoch capabilities are not exact runtime-only definers'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw login epoch write' \
  'DELETE FROM public.user_agent_login_epochs WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw login epoch row lock' \
  'SELECT 1 FROM public.user_agent_login_epochs WHERE false FOR UPDATE'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw login epoch stage read' \
  'SELECT 1 FROM public.user_agent_login_epoch_stages LIMIT 1'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw login epoch sequence read' \
  'SELECT 1 FROM public.user_agent_login_epoch_sequences LIMIT 1'
# Runtime reaches the capabilities, and they refuse an out-of-bounds stage
# lifetime, an unknown account, a missing stage and an unbounded cleanup.
login_epoch_capability_bounds_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align <<'PSQL'
SELECT public.northstar_login_epoch_stage(
         '00000000-0000-0000-0000-0000000e0001','00000000-0000-0000-0000-0000000e0002',
         0,'00000000-0000-0000-0000-0000000e0003','00000000-0000-0000-0000-0000000e0004',0
       ) IS NULL
   AND public.northstar_login_epoch_stage(
         '00000000-0000-0000-0000-0000000e0001','00000000-0000-0000-0000-0000000e0002',
         0,'00000000-0000-0000-0000-0000000e0003','00000000-0000-0000-0000-0000000e0004',120
       ) IS NULL
   AND public.northstar_login_epoch_publish(
         '00000000-0000-0000-0000-0000000e0004','00000000-0000-0000-0000-0000000e0003',
         '00000000-0000-0000-0000-0000000e0001','00000000-0000-0000-0000-0000000e0002',
         0,TRUE
       ) IS NULL
   AND public.northstar_login_epoch_stage_cleanup(0)=0;
PSQL
)
[[ "$login_epoch_capability_bounds_ok" == 't' ]] \
  || fail '0175 login epoch capabilities accepted an invalid request'

# Migration 0176: only runtime executes the five account deletion lease
# capabilities, which the migrator owns, pinned to the installation schema;
# runtime keeps SELECT on account_deletion_requests for the pending-deletion
# checks and no other table or column privilege.
deletion_lease_capabilities_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=5
   AND pg_catalog.bool_and(
         routine.prosecdef
     AND routine.provolatile='v'
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     )
   )
   AND pg_catalog.has_table_privilege(
     'northstar_runtime','public.account_deletion_requests','SELECT')
   AND NOT EXISTS (
     SELECT 1
       FROM pg_catalog.unnest(ARRAY[
         'INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
       ]::pg_catalog.text[]) AS privilege(name)
      WHERE pg_catalog.has_table_privilege(
        'northstar_runtime','public.account_deletion_requests',privilege.name)
   )
   AND NOT EXISTS (
     SELECT 1
       FROM pg_catalog.unnest(ARRAY[
         'INSERT','UPDATE','REFERENCES'
       ]::pg_catalog.text[]) AS privilege(name)
      WHERE pg_catalog.has_any_column_privilege(
        'northstar_runtime','public.account_deletion_requests',privilege.name)
   )
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_account_deletion_claim(uuid,uuid,int4)'::pg_catalog.regprocedure,
   'public.northstar_account_deletion_renew(uuid,uuid,int4)'::pg_catalog.regprocedure,
   'public.northstar_account_deletion_claim_due(int4,uuid,int4)'::pg_catalog.regprocedure,
   'public.northstar_account_deletion_release(uuid,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_account_deletion_hold(uuid,uuid)'::pg_catalog.regprocedure
 );
PSQL
)
[[ "$deletion_lease_capabilities_acl_ok" == 't' ]] \
  || fail '0176 account deletion lease capabilities are not exact runtime-only definers'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw account deletion request write' \
  "UPDATE public.account_deletion_requests SET recovery_after='infinity' WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw account deletion request removal' \
  'DELETE FROM public.account_deletion_requests WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw account deletion request row lock' \
  'SELECT 1 FROM public.account_deletion_requests WHERE false FOR UPDATE'
# Runtime reaches the capabilities, and they refuse out-of-bounds leases and
# batches, an unknown request and a malformed error code.
deletion_lease_capability_bounds_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align <<'PSQL'
SELECT NOT EXISTS (SELECT 1 FROM public.northstar_account_deletion_claim(
         '00000000-0000-0000-0000-0000000d0001','00000000-0000-0000-0000-0000000d0002',29))
   AND NOT EXISTS (SELECT 1 FROM public.northstar_account_deletion_claim(
         '00000000-0000-0000-0000-0000000d0001','00000000-0000-0000-0000-0000000d0002',60))
   AND NOT public.northstar_account_deletion_renew(
         '00000000-0000-0000-0000-0000000d0001','00000000-0000-0000-0000-0000000d0002',3601)
   AND NOT EXISTS (SELECT 1 FROM public.northstar_account_deletion_claim_due(
         129,'00000000-0000-0000-0000-0000000d0002',60))
   AND NOT public.northstar_account_deletion_release(
         '00000000-0000-0000-0000-0000000d0001','00000000-0000-0000-0000-0000000d0002',E'bad\ncode')
   AND NOT public.northstar_account_deletion_hold(
         '00000000-0000-0000-0000-0000000d0001','00000000-0000-0000-0000-0000000d0002');
PSQL
)
[[ "$deletion_lease_capability_bounds_ok" == 't' ]] \
  || fail '0176 account deletion lease capabilities accepted an invalid request'

# Migration 0177: only runtime executes the three invitation capabilities,
# which the migrator owns, pinned to the installation schema; runtime keeps
# SELECT on invitation_tokens for listings, metrics and replay expiry and no
# other table or column privilege.
invitation_capabilities_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=3
   AND pg_catalog.bool_and(
         routine.prosecdef
     AND routine.provolatile='v'
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     )
   )
   AND pg_catalog.has_table_privilege(
     'northstar_runtime','public.invitation_tokens','SELECT')
   AND NOT EXISTS (
     SELECT 1
       FROM pg_catalog.unnest(ARRAY[
         'INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
       ]::pg_catalog.text[]) AS privilege(name)
      WHERE pg_catalog.has_table_privilege(
        'northstar_runtime','public.invitation_tokens',privilege.name)
   )
   AND NOT EXISTS (
     SELECT 1
       FROM pg_catalog.unnest(ARRAY[
         'INSERT','UPDATE','REFERENCES'
       ]::pg_catalog.text[]) AS privilege(name)
      WHERE pg_catalog.has_any_column_privilege(
        'northstar_runtime','public.invitation_tokens',privilege.name)
   )
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_invitation_create(uuid,uuid,bytea,text,int4,int4,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_invitation_revoke(uuid,uuid,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_invitation_hold_active(uuid)'::pg_catalog.regprocedure
 );
PSQL
)
[[ "$invitation_capabilities_acl_ok" == 't' ]] \
  || fail '0177 invitation capabilities are not exact runtime-only definers'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw invitation creation' \
  "INSERT INTO public.invitation_tokens(id,token_hash,label,max_uses) SELECT '00000000-0000-0000-0000-0000000e0003',decode(repeat('25',32),'hex'),'raw',1 WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw invitation reinstatement' \
  'UPDATE public.invitation_tokens SET revoked_at=NULL,use_count=0 WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw invitation removal' \
  'DELETE FROM public.invitation_tokens WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw invitation row lock' \
  'SELECT 1 FROM public.invitation_tokens WHERE false FOR SHARE'
# Runtime reaches the capabilities, and they refuse a malformed token hash,
# label, use limit or expiry, an actor that is not an enabled administrator
# and an unknown invitation.
invitation_capability_bounds_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align <<'PSQL'
SELECT NOT public.northstar_invitation_create(
         '00000000-0000-0000-0000-0000000e0001','00000000-0000-0000-0000-0000000e0002',
         decode(repeat('25',31),'hex'),'bounded',1,1,NULL,repeat('R',64))
   AND NOT public.northstar_invitation_create(
         '00000000-0000-0000-0000-0000000e0001','00000000-0000-0000-0000-0000000e0002',
         decode(repeat('25',32),'hex'),E'bad\nlabel',1,1,NULL,repeat('R',64))
   AND NOT public.northstar_invitation_create(
         '00000000-0000-0000-0000-0000000e0001','00000000-0000-0000-0000-0000000e0002',
         decode(repeat('25',32),'hex'),'bounded',0,1,NULL,repeat('R',64))
   AND NOT public.northstar_invitation_create(
         '00000000-0000-0000-0000-0000000e0001','00000000-0000-0000-0000-0000000e0002',
         decode(repeat('25',32),'hex'),'bounded',1,8761,NULL,repeat('R',64))
   AND NOT public.northstar_invitation_create(
         '00000000-0000-0000-0000-0000000e0001','00000000-0000-0000-0000-0000000e0002',
         decode(repeat('25',32),'hex'),'bounded',1,1,NULL,repeat('R',64))
   AND public.northstar_invitation_revoke(
         '00000000-0000-0000-0000-0000000e0001','00000000-0000-0000-0000-0000000e0002',NULL,
         repeat('R',64)) IS NULL
   AND NOT public.northstar_invitation_hold_active('00000000-0000-0000-0000-0000000e0002');
PSQL
)
[[ "$invitation_capability_bounds_ok" == 't' ]] \
  || fail '0177 invitation capabilities accepted an invalid request'

# Migration 0178: only runtime executes the five OMEMO recovery
# capabilities, which the migrator owns, pinned to the installation schema;
# runtime keeps SELECT on the recovery counters, transfers and poll
# capabilities for the authority read, the transfer read and the source
# poll, and no other table or column privilege.
omemo_recovery_capabilities_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=5
   AND pg_catalog.bool_and(
         routine.prosecdef
     AND routine.provolatile='v'
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     )
   )
   AND (
     SELECT pg_catalog.bool_and(
              pg_catalog.has_table_privilege('northstar_runtime',relation.name,'SELECT')
          AND NOT EXISTS (
            SELECT 1
              FROM pg_catalog.unnest(ARRAY[
                'INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
              ]::pg_catalog.text[]) AS privilege(name)
             WHERE pg_catalog.has_table_privilege(
               'northstar_runtime',relation.name,privilege.name)
          )
          AND NOT EXISTS (
            SELECT 1
              FROM pg_catalog.unnest(ARRAY[
                'INSERT','UPDATE','REFERENCES'
              ]::pg_catalog.text[]) AS privilege(name)
             WHERE pg_catalog.has_any_column_privilege(
               'northstar_runtime',relation.name,privilege.name)
          ))
       FROM pg_catalog.unnest(ARRAY[
         'public.omemo_recovery_counters',
         'public.omemo_recovery_transfers',
         'public.omemo_recovery_poll_capabilities'
       ]::pg_catalog.text[]) AS relation(name)
   )
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_omemo_recovery_prepare(uuid,int8,text,uuid,int8,bytea)'::pg_catalog.regprocedure,
   'public.northstar_omemo_recovery_seal(uuid,int8,text,uuid,bytea)'::pg_catalog.regprocedure,
   'public.northstar_omemo_recovery_consume(uuid,int8,text,uuid,bytea,bytea)'::pg_catalog.regprocedure,
   'public.northstar_omemo_recovery_revoke(uuid,int8,text,uuid)'::pg_catalog.regprocedure,
   'public.northstar_omemo_recovery_cleanup(int4)'::pg_catalog.regprocedure
 );
PSQL
)
[[ "$omemo_recovery_capabilities_acl_ok" == 't' ]] \
  || fail '0178 OMEMO recovery capabilities are not exact runtime-only definers'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw OMEMO recovery counter rollback' \
  'UPDATE public.omemo_recovery_counters SET latest_consumed_generation=0 WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw OMEMO recovery transfer creation' \
  "INSERT INTO public.omemo_recovery_transfers(id,user_id,generation,source_device_id,state,expires_at) SELECT '00000000-0000-0000-0000-0000000f0002','00000000-0000-0000-0000-0000000f0001',1,1,'preparing',pg_catalog.clock_timestamp()+INTERVAL '1 day' WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw OMEMO recovery transfer removal' \
  'DELETE FROM public.omemo_recovery_transfers WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw OMEMO recovery poll capability extension' \
  'UPDATE public.omemo_recovery_poll_capabilities SET expires_at=expires_at WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw OMEMO recovery transfer row lock' \
  'SELECT 1 FROM public.omemo_recovery_transfers WHERE false FOR UPDATE'
# Runtime reaches the capabilities, and they refuse a malformed session
# bearer (migration 0238 takes the bearer, not its digest), source device,
# poll digest, package digest or commitment, an unknown account and an
# out-of-range cleanup batch.
omemo_recovery_capability_bounds_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align <<'PSQL'
SELECT public.northstar_omemo_recovery_prepare(
         '00000000-0000-0000-0000-0000000f0001',0,repeat('A',63),
         '00000000-0000-0000-0000-0000000f0002',1,decode(repeat('26',32),'hex')) IS NULL
   AND public.northstar_omemo_recovery_prepare(
         '00000000-0000-0000-0000-0000000f0001',0,repeat('A',64),
         '00000000-0000-0000-0000-0000000f0002',0,decode(repeat('26',32),'hex')) IS NULL
   AND public.northstar_omemo_recovery_prepare(
         '00000000-0000-0000-0000-0000000f0001',0,repeat('A',64),
         '00000000-0000-0000-0000-0000000f0002',1,decode(repeat('26',33),'hex')) IS NULL
   AND public.northstar_omemo_recovery_prepare(
         '00000000-0000-0000-0000-0000000f0001',0,repeat('A',64),
         '00000000-0000-0000-0000-0000000f0002',1,decode(repeat('26',32),'hex')) IS NULL
   AND public.northstar_omemo_recovery_seal(
         '00000000-0000-0000-0000-0000000f0001',0,repeat('A',64),
         '00000000-0000-0000-0000-0000000f0002',decode(repeat('27',31),'hex')) IS NULL
   AND public.northstar_omemo_recovery_seal(
         '00000000-0000-0000-0000-0000000f0001',0,repeat('A',64),
         '00000000-0000-0000-0000-0000000f0002',decode(repeat('27',32),'hex')) IS NULL
   AND public.northstar_omemo_recovery_consume(
         '00000000-0000-0000-0000-0000000f0001',0,repeat('A',64),
         '00000000-0000-0000-0000-0000000f0002',decode(repeat('28',31),'hex'),
         decode(repeat('27',32),'hex')) IS NULL
   AND public.northstar_omemo_recovery_consume(
         '00000000-0000-0000-0000-0000000f0001',9223372036854775807,
         repeat('A',64),'00000000-0000-0000-0000-0000000f0002',
         decode(repeat('28',32),'hex'),decode(repeat('27',32),'hex')) IS NULL
   AND public.northstar_omemo_recovery_consume(
         '00000000-0000-0000-0000-0000000f0001',0,repeat('A',64),
         '00000000-0000-0000-0000-0000000f0002',decode(repeat('28',32),'hex'),
         decode(repeat('27',32),'hex')) IS NULL
   AND public.northstar_omemo_recovery_revoke(
         '00000000-0000-0000-0000-0000000f0001',-1,repeat('A',64),
         '00000000-0000-0000-0000-0000000f0002') IS NULL
   AND public.northstar_omemo_recovery_revoke(
         '00000000-0000-0000-0000-0000000f0001',0,repeat('A',64),
         '00000000-0000-0000-0000-0000000f0002') IS NULL
   AND public.northstar_omemo_recovery_cleanup(0)=0
   AND public.northstar_omemo_recovery_cleanup(10001)=0;
PSQL
)
[[ "$omemo_recovery_capability_bounds_ok" == 't' ]] \
  || fail '0178 OMEMO recovery capabilities accepted an invalid request'

# Migration 0179: only runtime executes the seven push capabilities, which
# the migrator owns, pinned to the installation schema; runtime keeps
# SELECT on the push registrations and correlations for the hand-off check,
# and no privilege at all on the enable rate limits.
push_capabilities_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=7
   AND pg_catalog.bool_and(
         routine.prosecdef
     AND routine.provolatile='v'
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     )
   )
   AND (
     SELECT pg_catalog.bool_and(
              pg_catalog.has_table_privilege('northstar_runtime',relation.name,'SELECT')
          AND NOT EXISTS (
            SELECT 1
              FROM pg_catalog.unnest(ARRAY[
                'INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
              ]::pg_catalog.text[]) AS privilege(name)
             WHERE pg_catalog.has_table_privilege(
               'northstar_runtime',relation.name,privilege.name)
          )
          AND NOT EXISTS (
            SELECT 1
              FROM pg_catalog.unnest(ARRAY[
                'INSERT','UPDATE','REFERENCES'
              ]::pg_catalog.text[]) AS privilege(name)
             WHERE pg_catalog.has_any_column_privilege(
               'northstar_runtime',relation.name,privilege.name)
          ))
       FROM pg_catalog.unnest(ARRAY[
         'public.push_subscriptions',
         'public.push_delivery_attempts'
       ]::pg_catalog.text[]) AS relation(name)
   )
   AND NOT EXISTS (
     SELECT 1
       FROM pg_catalog.unnest(ARRAY[
         'SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
       ]::pg_catalog.text[]) AS privilege(name)
      WHERE pg_catalog.has_table_privilege(
        'northstar_runtime','public.push_enable_rate_limits',privilege.name)
         OR (privilege.name IN ('SELECT','INSERT','UPDATE','REFERENCES')
             AND pg_catalog.has_any_column_privilege(
               'northstar_runtime','public.push_enable_rate_limits',privilege.name))
   )
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_push_enable(uuid,int8,text,text,text)'::pg_catalog.regprocedure,
   'public.northstar_push_disable_owned(uuid,int8,text,text)'::pg_catalog.regprocedure,
   'public.northstar_push_disable_for_account(uuid,text,text)'::pg_catalog.regprocedure,
   'public.northstar_push_expire_attempts(int4)'::pg_catalog.regprocedure,
   'public.northstar_push_claim(uuid)'::pg_catalog.regprocedure,
   'public.northstar_push_mark_unroutable(uuid)'::pg_catalog.regprocedure,
   'public.northstar_push_complete(uuid,text,bool)'::pg_catalog.regprocedure
 );
PSQL
)
[[ "$push_capabilities_acl_ok" == 't' ]] \
  || fail '0179 push capabilities are not exact runtime-only definers'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw push registration creation' \
  "INSERT INTO public.push_subscriptions(user_id,service_jid,node) SELECT '00000000-0000-0000-0000-0000000f0101','push.example','node' WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw push registration removal' \
  'DELETE FROM public.push_subscriptions WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw push correlation creation' \
  "INSERT INTO public.push_delivery_attempts(request_id,user_id,service_jid,node,expires_at) SELECT '00000000-0000-0000-0000-0000000f0102','00000000-0000-0000-0000-0000000f0101','push.example','node',pg_catalog.clock_timestamp() WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw push correlation row lock' \
  'SELECT 1 FROM public.push_delivery_attempts WHERE false FOR UPDATE'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw push rate limit read' \
  'SELECT 1 FROM public.push_enable_rate_limits WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw push rate limit reset' \
  'UPDATE public.push_enable_rate_limits SET attempts=0 WHERE false'
# Runtime reaches the capabilities, and they refuse a full or empty service
# JID, an oversized node, a negative generation, an unknown account, an
# out-of-range expiry batch and an unknown correlation.
push_capability_bounds_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align <<'PSQL'
SELECT public.northstar_push_enable(
         '00000000-0000-0000-0000-0000000f0101',0,'push.example/resource','node',NULL) IS NULL
   AND public.northstar_push_enable(
         '00000000-0000-0000-0000-0000000f0101',0,'','node',NULL) IS NULL
   AND public.northstar_push_enable(
         '00000000-0000-0000-0000-0000000f0101',0,'push.example',repeat('n',1025),NULL) IS NULL
   AND public.northstar_push_enable(
         '00000000-0000-0000-0000-0000000f0101',-1,'push.example','node',NULL) IS NULL
   AND public.northstar_push_enable(
         '00000000-0000-0000-0000-0000000f0101',0,'push.example','node',NULL)
       ='account-unavailable'
   AND public.northstar_push_disable_owned(
         '00000000-0000-0000-0000-0000000f0101',0,'push.example',NULL) IS NULL
   AND public.northstar_push_disable_for_account(
         '00000000-0000-0000-0000-0000000f0101','',NULL) IS NULL
   AND public.northstar_push_disable_for_account(
         '00000000-0000-0000-0000-0000000f0101','push.example',NULL)=0
   AND public.northstar_push_expire_attempts(0)=0
   AND public.northstar_push_expire_attempts(1025)=0
   AND NOT EXISTS (SELECT 1 FROM public.northstar_push_claim(NULL))
   AND (SELECT pg_catalog.count(*)=1
           AND pg_catalog.bool_and(claim.delivery_request IS NULL
                                   AND claim.pending_messages=0)
          FROM public.northstar_push_claim('00000000-0000-0000-0000-0000000f0101') AS claim)
   AND NOT public.northstar_push_mark_unroutable('00000000-0000-0000-0000-0000000f0102')
   AND public.northstar_push_complete(
         '00000000-0000-0000-0000-0000000f0102','push.example',TRUE)='unknown'
   AND public.northstar_push_complete(
         '00000000-0000-0000-0000-0000000f0102','',TRUE) IS NULL;
PSQL
)
[[ "$push_capability_bounds_ok" == 't' ]] \
  || fail '0179 push capabilities accepted an invalid request'

# Migration 0180: only runtime executes the MAM preference capability,
# which the migrator owns, pinned to the installation schema; runtime keeps
# SELECT on the preferences and their JID lists for the archive admission
# and the preference query, and no other table or column privilege.
mam_preference_capability_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=1
   AND pg_catalog.bool_and(
         routine.prosecdef
     AND routine.provolatile='v'
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     )
   )
   AND (
     SELECT pg_catalog.bool_and(
              pg_catalog.has_table_privilege('northstar_runtime',relation.name,'SELECT')
          AND NOT EXISTS (
            SELECT 1
              FROM pg_catalog.unnest(ARRAY[
                'INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
              ]::pg_catalog.text[]) AS privilege(name)
             WHERE pg_catalog.has_table_privilege(
               'northstar_runtime',relation.name,privilege.name)
          )
          AND NOT EXISTS (
            SELECT 1
              FROM pg_catalog.unnest(ARRAY[
                'INSERT','UPDATE','REFERENCES'
              ]::pg_catalog.text[]) AS privilege(name)
             WHERE pg_catalog.has_any_column_privilege(
               'northstar_runtime',relation.name,privilege.name)
          ))
       FROM pg_catalog.unnest(ARRAY[
         'public.mam_preferences',
         'public.mam_preference_jids'
       ]::pg_catalog.text[]) AS relation(name)
   )
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_mam_preferences_replace(uuid,text,int8,text,text[],text[])'::pg_catalog.regprocedure
 );
PSQL
)
[[ "$mam_preference_capability_acl_ok" == 't' ]] \
  || fail '0180 MAM preference capability is not an exact runtime-only definer'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw MAM default policy change' \
  "UPDATE public.mam_preferences SET default_policy='never' WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw MAM preference JID insertion' \
  "INSERT INTO public.mam_preference_jids(user_id,jid,policy) SELECT '00000000-0000-0000-0000-0000000f0201','alice@example.test','always' WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw MAM preference JID removal' \
  'DELETE FROM public.mam_preference_jids WHERE false'
# Runtime reaches the capability through the account lock it cannot take
# itself, and the capability refuses an unknown policy, a duplicate or
# oversized list, a malformed JID and an unknown account.
mam_preference_capability_bounds_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align <<'PSQL'
SELECT public.northstar_mam_preferences_replace(
         '00000000-0000-0000-0000-0000000f0201','nobody',0,'sometimes',
         ARRAY[]::TEXT[],ARRAY[]::TEXT[]) IS NULL
   AND public.northstar_mam_preferences_replace(
         '00000000-0000-0000-0000-0000000f0201','nobody',0,'always',
         ARRAY['a@example.test'],ARRAY['a@example.test']) IS NULL
   AND public.northstar_mam_preferences_replace(
         '00000000-0000-0000-0000-0000000f0201','nobody',0,'always',
         ARRAY(SELECT 'c'||n||'@example.test' FROM pg_catalog.generate_series(1,501) AS n),
         ARRAY[]::TEXT[]) IS NULL
   AND public.northstar_mam_preferences_replace(
         '00000000-0000-0000-0000-0000000f0201','nobody',0,'always',
         ARRAY[''],ARRAY[]::TEXT[]) IS NULL
   AND public.northstar_mam_preferences_replace(
         '00000000-0000-0000-0000-0000000f0201','nobody',0,'always',
         ARRAY[NULL]::TEXT[],ARRAY[]::TEXT[]) IS NULL
   AND NOT public.northstar_mam_preferences_replace(
         '00000000-0000-0000-0000-0000000f0201','nobody',0,'always',
         ARRAY['a@example.test'],ARRAY[]::TEXT[]);
PSQL
)
[[ "$mam_preference_capability_bounds_ok" == 't' ]] \
  || fail '0180 MAM preference capability accepted an invalid request'

# Migration 0181: only runtime executes the three offline replay lease
# capabilities, which the migrator owns, pinned to the installation schema;
# runtime holds no privilege on offline_replay_leases, so it cannot read an
# owner token or write a lease directly.
replay_lease_capability_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=3
   AND pg_catalog.bool_and(
         routine.prosecdef
     AND routine.provolatile='v'
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     )
   )
   AND NOT EXISTS (
     SELECT 1
       FROM pg_catalog.unnest(ARRAY[
         'SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
       ]::pg_catalog.text[]) AS privilege(name)
      WHERE pg_catalog.has_table_privilege(
        'northstar_runtime','public.offline_replay_leases',privilege.name)
   )
   AND NOT EXISTS (
     SELECT 1
       FROM pg_catalog.unnest(ARRAY[
         'SELECT','INSERT','UPDATE','REFERENCES'
       ]::pg_catalog.text[]) AS privilege(name)
      WHERE pg_catalog.has_any_column_privilege(
        'northstar_runtime','public.offline_replay_leases',privilege.name)
   )
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_offline_replay_lease_acquire(uuid,text,uuid,int8)'::pg_catalog.regprocedure,
   'public.northstar_offline_replay_lease_renew(uuid,text,uuid,int8)'::pg_catalog.regprocedure,
   'public.northstar_offline_replay_lease_release(uuid,text,uuid)'::pg_catalog.regprocedure
 );
PSQL
)
[[ "$replay_lease_capability_acl_ok" == 't' ]] \
  || fail '0181 offline replay lease capabilities are not exact runtime-only definers'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw offline replay owner token read' \
  'SELECT owner_token FROM public.offline_replay_leases LIMIT 1'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw offline replay lease insertion' \
  "INSERT INTO public.offline_replay_leases(recipient_id,resource,owner_token,expires_at) SELECT '00000000-0000-0000-0000-0000000f0301','phone','00000000-0000-0000-0000-0000000f0302',pg_catalog.now() WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw offline replay lease extension' \
  "UPDATE public.offline_replay_leases SET expires_at=expires_at+INTERVAL '1 day' WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw offline replay lease removal' \
  'DELETE FROM public.offline_replay_leases WHERE false'
# Runtime reaches the capabilities, and they refuse a lease outside 75 to
# 300 seconds and an empty resource, and renew or release no unknown owner.
replay_lease_capability_bounds_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align <<'PSQL'
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_offline_replay_lease_acquire(
          '00000000-0000-0000-0000-0000000f0301','phone',
          '00000000-0000-0000-0000-0000000f0302',74))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_offline_replay_lease_acquire(
          '00000000-0000-0000-0000-0000000f0301','phone',
          '00000000-0000-0000-0000-0000000f0302',301))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_offline_replay_lease_acquire(
          '00000000-0000-0000-0000-0000000f0301','',
          '00000000-0000-0000-0000-0000000f0302',75))=0
   AND public.northstar_offline_replay_lease_renew(
          '00000000-0000-0000-0000-0000000f0301','phone',
          '00000000-0000-0000-0000-0000000f0302',301) IS NULL
   AND NOT public.northstar_offline_replay_lease_renew(
          '00000000-0000-0000-0000-0000000f0301','phone',
          '00000000-0000-0000-0000-0000000f0302',75)
   AND NOT public.northstar_offline_replay_lease_release(
          '00000000-0000-0000-0000-0000000f0301','phone',
          '00000000-0000-0000-0000-0000000f0302');
PSQL
)
[[ "$replay_lease_capability_bounds_ok" == 't' ]] \
  || fail '0181 offline replay lease capabilities accepted an invalid request'

# Migration 0182: only runtime executes the two SM resumption queue
# capabilities, which the migrator owns, pinned to the installation schema;
# runtime keeps only SELECT on sm_resume_stanzas, so it cannot write or lock
# a queue directly.
sm_queue_capability_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=2
   AND pg_catalog.bool_and(
         routine.prosecdef
     AND routine.provolatile='v'
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     )
   )
   AND pg_catalog.has_table_privilege(
         'northstar_runtime','public.sm_resume_stanzas','SELECT')
   AND NOT EXISTS (
     SELECT 1
       FROM pg_catalog.unnest(ARRAY[
         'INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
       ]::pg_catalog.text[]) AS privilege(name)
      WHERE pg_catalog.has_table_privilege(
        'northstar_runtime','public.sm_resume_stanzas',privilege.name)
   )
   AND NOT EXISTS (
     SELECT 1
       FROM pg_catalog.unnest(ARRAY[
         'INSERT','UPDATE','REFERENCES'
       ]::pg_catalog.text[]) AS privilege(name)
      WHERE pg_catalog.has_any_column_privilege(
        'northstar_runtime','public.sm_resume_stanzas',privilege.name)
   )
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_sm_queue_append_suspended(uuid,uuid,text,int8,int8)'::pg_catalog.regprocedure,
   'public.northstar_sm_queue_replace(uuid,uuid,text[],uuid[],uuid[],uuid[],uuid[],uuid[])'::pg_catalog.regprocedure
 );
PSQL
)
[[ "$sm_queue_capability_acl_ok" == 't' ]] \
  || fail '0182 SM resumption queue capabilities are not exact runtime-only definers'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw SM resumption queue insertion' \
  "INSERT INTO public.sm_resume_stanzas(session_id,position,stanza) SELECT '00000000-0000-0000-0000-0000000f0401',0,'<message/>' WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw SM resumption queue rewrite' \
  "UPDATE public.sm_resume_stanzas SET stanza='<message/>' WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw SM resumption queue removal' \
  'DELETE FROM public.sm_resume_stanzas WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime SM resumption queue row lock' \
  'SELECT position FROM public.sm_resume_stanzas WHERE false FOR UPDATE'
# Runtime reaches the capabilities, and they refuse a nil source, limits
# beyond 16384 stanzas or 64 MiB, unequal arrays and an empty stanza, and
# change no unknown session.
sm_queue_capability_bounds_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align <<'PSQL'
SELECT public.northstar_sm_queue_append_suspended(
          '00000000-0000-0000-0000-0000000f0401',
          '00000000-0000-0000-0000-000000000000','<message/>',16,65536) IS NULL
   AND public.northstar_sm_queue_append_suspended(
          '00000000-0000-0000-0000-0000000f0401',
          '00000000-0000-0000-0000-0000000f0402','<message/>',16385,65536) IS NULL
   AND public.northstar_sm_queue_append_suspended(
          '00000000-0000-0000-0000-0000000f0401',
          '00000000-0000-0000-0000-0000000f0402','<message/>',16,67108865) IS NULL
   AND NOT public.northstar_sm_queue_append_suspended(
          '00000000-0000-0000-0000-0000000f0401',
          '00000000-0000-0000-0000-0000000f0402','<message/>',16,65536)
   AND public.northstar_sm_queue_replace(
          '00000000-0000-0000-0000-0000000f0401',
          '00000000-0000-0000-0000-0000000f0403',
          ARRAY['<a/>','<b/>'],ARRAY[NULL]::uuid[],ARRAY[NULL,NULL]::uuid[],
          ARRAY[NULL,NULL]::uuid[],ARRAY[NULL,NULL]::uuid[],
          ARRAY[NULL,NULL]::uuid[]) IS NULL
   AND public.northstar_sm_queue_replace(
          '00000000-0000-0000-0000-0000000f0401',
          '00000000-0000-0000-0000-0000000f0403',
          ARRAY['']::text[],ARRAY[NULL]::uuid[],ARRAY[NULL]::uuid[],
          ARRAY[NULL]::uuid[],ARRAY[NULL]::uuid[],ARRAY[NULL]::uuid[]) IS NULL
   AND NOT public.northstar_sm_queue_replace(
          '00000000-0000-0000-0000-0000000f0401',
          '00000000-0000-0000-0000-0000000f0403',
          ARRAY[]::text[],ARRAY[]::uuid[],ARRAY[]::uuid[],
          ARRAY[]::uuid[],ARRAY[]::uuid[],ARRAY[]::uuid[]);
PSQL
)
[[ "$sm_queue_capability_bounds_ok" == 't' ]] \
  || fail '0182 SM resumption queue capabilities accepted an invalid request'

# Migration 0183: only runtime executes the six BOSH delivery fence
# capabilities, which the migrator owns, pinned to the installation schema;
# runtime keeps only SELECT on bosh_delivery_fences, so it cannot write or
# lock a fence directly.
bosh_fence_capability_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=6
   AND pg_catalog.bool_and(
         routine.prosecdef
     AND routine.provolatile='v'
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     )
   )
   AND pg_catalog.has_table_privilege(
         'northstar_runtime','public.bosh_delivery_fences','SELECT')
   AND NOT EXISTS (
     SELECT 1
       FROM pg_catalog.unnest(ARRAY[
         'INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
       ]::pg_catalog.text[]) AS privilege(name)
      WHERE pg_catalog.has_table_privilege(
        'northstar_runtime','public.bosh_delivery_fences',privilege.name)
   )
   AND NOT EXISTS (
     SELECT 1
       FROM pg_catalog.unnest(ARRAY[
         'INSERT','UPDATE','REFERENCES'
       ]::pg_catalog.text[]) AS privilege(name)
      WHERE pg_catalog.has_any_column_privilege(
        'northstar_runtime','public.bosh_delivery_fences',privilege.name)
   )
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_bosh_fence_bind(uuid,int8,uuid,uuid,uuid,int8)'::pg_catalog.regprocedure,
   'public.northstar_bosh_fences_lock_session(uuid)'::pg_catalog.regprocedure,
   'public.northstar_bosh_fences_renew(uuid,int8)'::pg_catalog.regprocedure,
   'public.northstar_bosh_fence_acknowledge(uuid,int8,uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_bosh_fences_release(uuid)'::pg_catalog.regprocedure,
   'public.northstar_bosh_fences_expire(uuid)'::pg_catalog.regprocedure
 );
PSQL
)
[[ "$bosh_fence_capability_acl_ok" == 't' ]] \
  || fail '0183 BOSH delivery fence capabilities are not exact runtime-only definers'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw BOSH delivery fence insertion' \
  "INSERT INTO public.bosh_delivery_fences(message_id,recipient_id,session_id,response_rid,expires_at) SELECT '00000000-0000-0000-0000-0000000f0501','00000000-0000-0000-0000-0000000f0502','00000000-0000-0000-0000-0000000f0503',0,pg_catalog.now() WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw BOSH delivery fence extension' \
  "UPDATE public.bosh_delivery_fences SET expires_at=expires_at+INTERVAL '1 minute' WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw BOSH delivery fence removal' \
  'DELETE FROM public.bosh_delivery_fences WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime BOSH delivery fence row lock' \
  'SELECT message_id FROM public.bosh_delivery_fences WHERE false FOR UPDATE'
# Runtime reaches the capabilities, and they refuse a lifetime outside 1 to
# 300 seconds and a negative RID, bind no unknown message and change no
# unknown session.
bosh_fence_capability_bounds_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align <<'PSQL'
SELECT public.northstar_bosh_fence_bind(
          '00000000-0000-0000-0000-0000000f0503',1,
          '00000000-0000-0000-0000-0000000f0502',
          '00000000-0000-0000-0000-0000000f0501',NULL,301) IS NULL
   AND public.northstar_bosh_fence_bind(
          '00000000-0000-0000-0000-0000000f0503',-1,
          '00000000-0000-0000-0000-0000000f0502',
          '00000000-0000-0000-0000-0000000f0501',NULL,60) IS NULL
   AND public.northstar_bosh_fence_bind(
          '00000000-0000-0000-0000-0000000f0503',1,
          '00000000-0000-0000-0000-0000000f0502',
          '00000000-0000-0000-0000-0000000f0501',NULL,60)='superseded'
   AND public.northstar_bosh_fences_renew(
          '00000000-0000-0000-0000-0000000f0503',0) IS NULL
   AND public.northstar_bosh_fences_renew(
          '00000000-0000-0000-0000-0000000f0503',60)=0
   AND NOT public.northstar_bosh_fence_acknowledge(
          '00000000-0000-0000-0000-0000000f0503',1,
          '00000000-0000-0000-0000-0000000f0502',
          '00000000-0000-0000-0000-0000000f0501')
   AND public.northstar_bosh_fences_release(
          '00000000-0000-0000-0000-0000000f0503')=0
   AND public.northstar_bosh_fences_expire(
          '00000000-0000-0000-0000-0000000f0502')=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_bosh_fences_lock_session(
          '00000000-0000-0000-0000-0000000f0503'))=0;
PSQL
)
[[ "$bosh_fence_capability_bounds_ok" == 't' ]] \
  || fail '0183 BOSH delivery fence capabilities accepted an invalid request'

# Migration 0184: the five triggers that maintain the message admission
# ledgers run as private definers the migrator owns, pinned to the
# installation schema. No role but the owner holds EXECUTE on them.
admission_ledger_trigger_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=5
   AND pg_catalog.bool_and(
         routine.prosecdef
     AND routine.prokind='f'
     AND routine.prorettype='pg_catalog.trigger'::pg_catalog.regtype
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND NOT pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee<>routine.proowner
     )
   )
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.release_offline_message_admission_capacity()'::pg_catalog.regprocedure,
   'public.detach_delivered_offline_message_admission()'::pg_catalog.regprocedure,
   'public.preserve_personal_message_archive_identity()'::pg_catalog.regprocedure,
   'public.preserve_personal_message_delivery_identity()'::pg_catalog.regprocedure,
   'public.preserve_personal_message_s2s_identity()'::pg_catalog.regprocedure
 );
PSQL
)
[[ "$admission_ledger_trigger_acl_ok" == 't' ]] \
  || fail '0184 admission ledger triggers are not owner-only private definers'

# Migration 0185: only runtime executes the three offline message admission
# capabilities, which the migrator owns, pinned to the installation schema;
# runtime keeps only SELECT on offline_message_admissions and nothing on
# offline_message_admission_capacity.
offline_admission_capability_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=3
   AND pg_catalog.bool_and(
         routine.prosecdef
     AND routine.provolatile='v'
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     )
   )
   AND pg_catalog.has_table_privilege(
         'northstar_runtime','public.offline_message_admissions','SELECT')
   AND NOT EXISTS (
     SELECT 1
       FROM pg_catalog.unnest(ARRAY[
         'INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
       ]::pg_catalog.text[]) AS privilege(name)
      WHERE pg_catalog.has_table_privilege(
        'northstar_runtime','public.offline_message_admissions',privilege.name)
   )
   AND NOT EXISTS (
     SELECT 1
       FROM pg_catalog.unnest(ARRAY[
         'SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
       ]::pg_catalog.text[]) AS privilege(name)
      WHERE pg_catalog.has_table_privilege(
        'northstar_runtime','public.offline_message_admission_capacity',privilege.name)
   )
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_offline_admission_lock(bytea)'::pg_catalog.regprocedure,
   'public.northstar_offline_admission_reserve(bytea,text,uuid,uuid,bytea,int8)'::pg_catalog.regprocedure,
   'public.northstar_offline_admissions_expire(int8)'::pg_catalog.regprocedure
 );
PSQL
)
[[ "$offline_admission_capability_acl_ok" == 't' ]] \
  || fail '0185 offline message admission capabilities are not exact runtime-only definers'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw offline admission insertion' \
  "INSERT INTO public.offline_message_admissions(identity_digest,payload_key_id,recipient_id,capacity_shard,payload_mac) SELECT pg_catalog.decode(pg_catalog.repeat('00',32),'hex'),'ci','00000000-0000-0000-0000-0000000f0601',0,pg_catalog.decode(pg_catalog.repeat('00',32),'hex') WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw offline admission extension' \
  'UPDATE public.offline_message_admissions SET expires_at=NULL WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw offline admission removal' \
  'DELETE FROM public.offline_message_admissions WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime offline admission row lock' \
  'SELECT identity_digest FROM public.offline_message_admissions WHERE false FOR UPDATE'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime offline admission capacity read' \
  'SELECT shard FROM public.offline_message_admission_capacity WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime offline admission capacity change' \
  'UPDATE public.offline_message_admission_capacity SET active_records=0 WHERE false'
# Runtime spools a message, admits its identity through the capability, and
# deleting the message still detaches the admission through the 0184
# private definer trigger although runtime cannot update admissions itself.
control_psql --dbname="$database_name" --quiet <<'PSQL'
INSERT INTO public.users(id,username,password_hash) VALUES
  ('11111111-1111-4111-8111-111111111185','northstar_ci_offline_admission','ci-only-placeholder');
PSQL
offline_admission_capability_flow_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
SELECT public.northstar_offline_message_store(
          '11111111-1111-4111-8111-111111118501','11111111-1111-4111-8111-111111111185',
          'ci@ci.northstar.invalid','<message/>',NULL,false,false)
   AND public.northstar_offline_message_store(
          '11111111-1111-4111-8111-111111118502','11111111-1111-4111-8111-111111111185',
          'ci@ci.northstar.invalid','<message/>',NULL,false,false) AS offline_stored \gset
SELECT public.northstar_offline_admission_reserve(
          pg_catalog.decode(pg_catalog.repeat('85',32),'hex'),'ci',
          '11111111-1111-4111-8111-111111111185',
          '11111111-1111-4111-8111-111111118501',
          pg_catalog.decode(pg_catalog.repeat('01',32),'hex'),7)='reserved'
   AND public.northstar_offline_admission_reserve(
          pg_catalog.decode(pg_catalog.repeat('85',32),'hex'),'ci',
          '11111111-1111-4111-8111-111111111185',
          '11111111-1111-4111-8111-111111118502',
          pg_catalog.decode(pg_catalog.repeat('01',32),'hex'),7)='conflict'
   AND public.northstar_offline_admission_reserve(
          pg_catalog.decode(pg_catalog.repeat('86',32),'hex'),'ci',
          '11111111-1111-4111-8111-111111111185',
          '11111111-1111-4111-8111-111111118503',
          pg_catalog.decode(pg_catalog.repeat('01',32),'hex'),7)='unknown'
   AND public.northstar_offline_admission_reserve(
          pg_catalog.decode(pg_catalog.repeat('86',32),'hex'),'ci',
          '11111111-1111-4111-8111-111111111185',
          '11111111-1111-4111-8111-111111118502',
          pg_catalog.decode(pg_catalog.repeat('01',31),'hex'),7) IS NULL
   AND public.northstar_offline_admission_reserve(
          pg_catalog.decode(pg_catalog.repeat('86',32),'hex'),'ci',
          '11111111-1111-4111-8111-111111111185',
          '11111111-1111-4111-8111-111111118502',
          pg_catalog.decode(pg_catalog.repeat('01',32),'hex'),3651) IS NULL
   AND (SELECT pg_catalog.count(*) FROM public.northstar_offline_admission_lock(
          pg_catalog.decode(pg_catalog.repeat('85',31),'hex')))=0
   AND (SELECT admission.recipient_id='11111111-1111-4111-8111-111111111185'
               AND admission.payload_key_id='ci'
          FROM public.northstar_offline_admission_lock(
               pg_catalog.decode(pg_catalog.repeat('85',32),'hex')) AS admission)
   AND public.northstar_offline_admissions_expire(0) IS NULL
   AND public.northstar_offline_admissions_expire(1001) IS NULL
   AND public.northstar_offline_admissions_expire(1000)>=0;
SELECT public.northstar_offline_message_complete(
          '11111111-1111-4111-8111-111111111185','11111111-1111-4111-8111-111111118501')
   AND public.northstar_offline_message_complete(
          '11111111-1111-4111-8111-111111111185','11111111-1111-4111-8111-111111118502')
       AS offline_completed \gset
SELECT admission.offline_message_id IS NULL
   AND admission.expires_at>pg_catalog.clock_timestamp()+INTERVAL '29 days'
   AND admission.expires_at<=pg_catalog.clock_timestamp()+INTERVAL '30 days'
  FROM public.offline_message_admissions AS admission
 WHERE admission.identity_digest=pg_catalog.decode(pg_catalog.repeat('85',32),'hex');
PSQL
)
[[ "$offline_admission_capability_flow_ok" == $'t\nt' ]] \
  || fail '0185 offline message admission capabilities or the 0184 delivery trigger misbehaved'

# Migration 0187: only runtime executes the four personal message admission
# capabilities, which the migrator owns, pinned to the installation schema;
# runtime keeps only SELECT on personal_message_admissions.
personal_admission_capability_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=4
   AND pg_catalog.bool_and(
         routine.prosecdef
     AND routine.provolatile='v'
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     )
   )
   AND pg_catalog.has_table_privilege(
         'northstar_runtime','public.personal_message_admissions','SELECT')
   AND NOT EXISTS (
     SELECT 1
       FROM pg_catalog.unnest(ARRAY[
         'INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
       ]::pg_catalog.text[]) AS privilege(name)
      WHERE pg_catalog.has_table_privilege(
        'northstar_runtime','public.personal_message_admissions',privilege.name)
   )
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_personal_admission_claim(uuid,text,text,text,text,text,bytea,text,bytea,uuid,uuid,uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_personal_admission_upgrade_legacy(uuid,bytea,text,bytea)'::pg_catalog.regprocedure,
   'public.northstar_personal_admissions_release_account(uuid,text,text,uuid,text,int8,bytea)'::pg_catalog.regprocedure,
   'public.northstar_personal_admissions_expire(timestamptz,int8)'::pg_catalog.regprocedure
 );
PSQL
)
[[ "$personal_admission_capability_acl_ok" == 't' ]] \
  || fail '0187 personal message admission capabilities are not exact runtime-only definers'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw personal admission insertion' \
  "INSERT INTO public.personal_message_admissions(id,identity_kind,actor_scope_raw,actor_scope,target_scope,identity_value,identity_digest,delivery_completed_at,payload_digest) SELECT '00000000-0000-0000-0000-0000000f0701','local-origin','a@ci.invalid','a@ci.invalid','b@ci.invalid','ci',pg_catalog.decode(pg_catalog.repeat('00',32),'hex'),pg_catalog.clock_timestamp(),pg_catalog.decode(pg_catalog.repeat('00',32),'hex') WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw personal admission rewrite' \
  'UPDATE public.personal_message_admissions SET delivery_completed_at=NULL WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw personal admission removal' \
  'DELETE FROM public.personal_message_admissions WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime personal admission row lock' \
  'SELECT id FROM public.personal_message_admissions WHERE false FOR UPDATE'
# Runtime spools a message and admits a personal identity for it; a replay
# returns the locked original, malformed requests are refused, an account
# that is not being deleted keeps its admissions, and the retention grace
# outlives the 0184 delivery trigger that detaches the spooled message.
control_psql --dbname="$database_name" --quiet <<'PSQL'
INSERT INTO public.users(id,username,password_hash) VALUES
  ('11111111-1111-4111-8111-111111111187','northstar_ci_personal_admission','ci-only-placeholder');
PSQL
personal_admission_capability_flow_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
SELECT public.northstar_offline_message_store(
          '11111111-1111-4111-8111-111111118701','11111111-1111-4111-8111-111111111187',
          'ci@ci.northstar.invalid','<message/>',NULL,false,false) AS offline_stored \gset
SELECT (SELECT claim.admitted
          FROM public.northstar_personal_admission_claim(
               '11111111-1111-4111-8111-111111118711','local-origin',
               'ci@ci.northstar.invalid','ci@ci.northstar.invalid',
               'northstar_ci_personal_admission@ci.northstar.invalid','ci-origin',
               pg_catalog.decode(pg_catalog.repeat('87',32),'hex'),'ci_key_012345678',
               pg_catalog.decode(pg_catalog.repeat('01',32),'hex'),
               NULL,NULL,'11111111-1111-4111-8111-111111118701',NULL) AS claim)
   AND (SELECT NOT claim.admitted
               AND claim.admission_id='11111111-1111-4111-8111-111111118711'
               AND claim.stored_value='ci-origin'
               AND claim.stored_key_id='ci_key_012345678'
          FROM public.northstar_personal_admission_claim(
               '11111111-1111-4111-8111-111111118712','local-origin',
               'ci@ci.northstar.invalid','ci@ci.northstar.invalid',
               'northstar_ci_personal_admission@ci.northstar.invalid','ci-origin',
               pg_catalog.decode(pg_catalog.repeat('87',32),'hex'),'ci_key_012345678',
               pg_catalog.decode(pg_catalog.repeat('02',32),'hex'),
               NULL,NULL,'11111111-1111-4111-8111-111111118701',NULL) AS claim)
   AND (SELECT pg_catalog.count(*) FROM public.northstar_personal_admission_claim(
               '11111111-1111-4111-8111-111111118713','local-origin',
               'ci@ci.northstar.invalid','ci@ci.northstar.invalid',
               'northstar_ci_personal_admission@ci.northstar.invalid','ci-other',
               pg_catalog.decode(pg_catalog.repeat('88',32),'hex'),'ci_key_012345678',
               pg_catalog.decode(pg_catalog.repeat('01',32),'hex'),
               NULL,NULL,NULL,NULL))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_personal_admission_claim(
               '11111111-1111-4111-8111-111111118713','local-origin',
               'ci@ci.northstar.invalid','ci@ci.northstar.invalid',
               'northstar_ci_personal_admission@ci.northstar.invalid','ci-other',
               pg_catalog.decode(pg_catalog.repeat('88',32),'hex'),'short',
               pg_catalog.decode(pg_catalog.repeat('01',32),'hex'),
               NULL,NULL,'11111111-1111-4111-8111-111111118701',NULL))=0
   AND NOT public.northstar_personal_admission_upgrade_legacy(
               '11111111-1111-4111-8111-111111118711',
               pg_catalog.decode(pg_catalog.repeat('87',32),'hex'),'ci_key_012345678',
               pg_catalog.decode(pg_catalog.repeat('01',32),'hex'))
   AND public.northstar_personal_admission_upgrade_legacy(
               '11111111-1111-4111-8111-111111118711',
               pg_catalog.decode(pg_catalog.repeat('87',31),'hex'),'ci_key_012345678',
               pg_catalog.decode(pg_catalog.repeat('01',32),'hex')) IS NULL
   AND NOT public.northstar_personal_admissions_release_account(
               '11111111-1111-4111-8111-111111111187',
               'northstar_ci_personal_admission@ci.northstar.invalid',
               NULL,NULL,NULL,NULL,NULL)
   AND public.northstar_personal_admissions_release_account(
               '11111111-1111-4111-8111-111111111187',
               'northstar_ci_personal_admission@ci.northstar.invalid/res',
               NULL,NULL,NULL,NULL,NULL) IS NULL
   AND public.northstar_personal_admissions_expire(pg_catalog.clock_timestamp(),0) IS NULL
   AND public.northstar_personal_admissions_expire(pg_catalog.clock_timestamp(),10001) IS NULL;
SELECT public.northstar_offline_message_complete(
          '11111111-1111-4111-8111-111111111187','11111111-1111-4111-8111-111111118701')
       AS offline_completed \gset
SELECT public.northstar_personal_admissions_expire(pg_catalog.clock_timestamp(),10000)=0
   AND (SELECT admission.offline_message_id IS NULL
               AND admission.delivery_completed_at IS NOT NULL
          FROM public.personal_message_admissions AS admission
         WHERE admission.id='11111111-1111-4111-8111-111111118711');
PSQL
)
[[ "$personal_admission_capability_flow_ok" == $'t\nt' ]] \
  || fail '0187 personal message admission capabilities or the 0184 delivery trigger misbehaved'
# Once the account is quiesced for deletion, runtime releases its admissions.
control_psql --dbname="$database_name" --quiet <<'PSQL'
UPDATE public.users SET is_disabled=TRUE
 WHERE id='11111111-1111-4111-8111-111111111187';
INSERT INTO public.account_deletion_requests(user_id)
VALUES ('11111111-1111-4111-8111-111111111187');
PSQL
personal_admission_release_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
SELECT public.northstar_personal_admissions_release_account(
         '11111111-1111-4111-8111-111111111187',
         'northstar_ci_personal_admission@ci.northstar.invalid',
         NULL,NULL,NULL,NULL,NULL);
-- A separate statement: one statement's snapshot still sees the row that
-- the definer function deleted.
SELECT NOT EXISTS (
     SELECT 1 FROM public.personal_message_admissions
      WHERE id='11111111-1111-4111-8111-111111118711');
PSQL
)
[[ "$personal_admission_release_ok" == $'t\nt' ]] \
  || fail '0187 personal admission release refused a quiesced account deletion'

# Migration 0188: only runtime executes the two administrator service message
# delivery capabilities, which the migrator owns, pinned to the installation
# schema; runtime keeps only SELECT on admin_service_message_deliveries.
service_message_capability_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=2
   AND pg_catalog.bool_and(
         routine.prosecdef
     AND routine.provolatile='v'
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     )
   )
   AND pg_catalog.has_table_privilege(
         'northstar_runtime','public.admin_service_message_deliveries','SELECT')
   AND NOT EXISTS (
     SELECT 1
       FROM pg_catalog.unnest(ARRAY[
         'INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
       ]::pg_catalog.text[]) AS privilege(name)
      WHERE pg_catalog.has_table_privilege(
        'northstar_runtime','public.admin_service_message_deliveries',privilege.name)
   )
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_admin_service_messages_claim(uuid,int8)'::pg_catalog.regprocedure,
   'public.northstar_admin_service_message_complete(text,uuid,uuid,date,uuid)'::pg_catalog.regprocedure
 );
PSQL
)
[[ "$service_message_capability_acl_ok" == 't' ]] \
  || fail '0188 service message delivery capabilities are not exact runtime-only definers'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw service message delivery insertion' \
  "INSERT INTO public.admin_service_message_deliveries(kind,revision,user_id,delivery_date,delivered_at) SELECT 'motd','00000000-0000-0000-0000-0000000f0801','00000000-0000-0000-0000-0000000f0802',CURRENT_DATE,pg_catalog.clock_timestamp() WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw service message delivery rewrite' \
  'UPDATE public.admin_service_message_deliveries SET delivered_at=NULL WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw service message delivery removal' \
  'DELETE FROM public.admin_service_message_deliveries WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime service message delivery row lock' \
  'SELECT user_id FROM public.admin_service_message_deliveries WHERE false FOR UPDATE'
# Runtime leases both service messages once for an enabled account at its
# current generation, and completes each only under its exact claim.
control_psql --dbname="$database_name" --quiet <<'PSQL'
INSERT INTO public.users(id,username,password_hash) VALUES
  ('11111111-1111-4111-8111-111111111188','northstar_ci_service_message','ci-only-placeholder');
INSERT INTO public.admin_service_messages(kind,body,revision) VALUES
  ('motd','CI notice','11111111-1111-4111-8111-111111118801'),
  ('welcome','CI welcome','11111111-1111-4111-8111-111111118802')
ON CONFLICT (kind) DO UPDATE SET body=EXCLUDED.body,revision=EXCLUDED.revision;
PSQL
service_message_capability_flow_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_admin_service_messages_claim(
               '11111111-1111-4111-8111-111111111188',1))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_admin_service_messages_claim(
               '11111111-1111-4111-8111-111111111188',-1))=0;
SELECT pg_catalog.array_agg(claim.message_kind ORDER BY claim.message_kind)
       =ARRAY['motd','welcome']::pg_catalog.text[]
  FROM public.northstar_admin_service_messages_claim(
       '11111111-1111-4111-8111-111111111188',0) AS claim;
SELECT pg_catalog.count(*)=0
  FROM public.northstar_admin_service_messages_claim(
       '11111111-1111-4111-8111-111111111188',0);
SELECT pg_catalog.bool_and(NOT public.northstar_admin_service_message_complete(
               delivery.kind,delivery.revision,delivery.user_id,
               delivery.delivery_date,pg_catalog.gen_random_uuid()))
   AND public.northstar_admin_service_message_complete(
               'banner','11111111-1111-4111-8111-111111118801',
               '11111111-1111-4111-8111-111111111188',CURRENT_DATE,
               pg_catalog.gen_random_uuid()) IS NULL
  FROM public.admin_service_message_deliveries AS delivery
 WHERE delivery.user_id='11111111-1111-4111-8111-111111111188';
SELECT pg_catalog.bool_and(public.northstar_admin_service_message_complete(
               delivery.kind,delivery.revision,delivery.user_id,
               delivery.delivery_date,delivery.claim_id))
  FROM public.admin_service_message_deliveries AS delivery
 WHERE delivery.user_id='11111111-1111-4111-8111-111111111188';
SELECT pg_catalog.count(*)=2
   AND pg_catalog.bool_and(delivery.delivered_at IS NOT NULL AND delivery.claim_id IS NULL)
  FROM public.admin_service_message_deliveries AS delivery
 WHERE delivery.user_id='11111111-1111-4111-8111-111111111188';
PSQL
)
[[ "$service_message_capability_flow_ok" == $'t\nt\nt\nt\nt\nt' ]] \
  || fail '0188 service message delivery capabilities misbehaved'
# The bootstrap administrator probe below needs an empty users table, so
# remove the accounts that the 0184, 0187 and 0188 probes created.
control_psql --dbname="$database_name" --quiet <<'PSQL'
DELETE FROM public.users
 WHERE id IN ('11111111-1111-4111-8111-111111111185',
              '11111111-1111-4111-8111-111111111187',
              '11111111-1111-4111-8111-111111111188');
PSQL

users_acl_ok=$(control_psql --dbname="$database_name" --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.has_table_privilege('northstar_runtime','public.users','SELECT')
   AND NOT pg_catalog.has_table_privilege('northstar_runtime','public.users','INSERT')
   AND NOT pg_catalog.has_table_privilege('northstar_runtime','public.users','UPDATE')
   AND NOT pg_catalog.has_table_privilege('northstar_runtime','public.users','DELETE')
   AND NOT pg_catalog.has_table_privilege('northstar_runtime','public.users','TRUNCATE')
   AND NOT pg_catalog.has_table_privilege('northstar_runtime','public.users','REFERENCES')
   AND NOT pg_catalog.has_table_privilege('northstar_runtime','public.users','TRIGGER')
   AND NOT pg_catalog.has_any_column_privilege('northstar_runtime','public.users','INSERT')
   AND NOT pg_catalog.has_any_column_privilege('northstar_runtime','public.users','UPDATE')
   AND NOT pg_catalog.has_any_column_privilege('northstar_runtime','public.users','REFERENCES');
PSQL
)
[[ "$users_acl_ok" == 't' ]] || fail 'users table is not runtime read-only'

upload_authority_acl_ok=$(control_psql --dbname="$database_name" --tuples-only --no-align <<'PSQL'
SELECT NOT EXISTS (
  SELECT 1
    FROM (VALUES
      ('upload_storage_authority'),
      ('upload_storage_capacity_ledger'),
      ('upload_slots'),
      ('upload_storage_jobs'),
      ('upload_cleanup_queue')
    ) AS protected(name)
    CROSS JOIN LATERAL (
      SELECT pg_catalog.to_regclass('public.' || protected.name) AS oid
    ) relation
   WHERE relation.oid IS NULL
      OR pg_catalog.has_table_privilege('northstar_runtime',relation.oid,'SELECT')
      OR pg_catalog.has_table_privilege('northstar_runtime',relation.oid,'INSERT')
      OR pg_catalog.has_table_privilege('northstar_runtime',relation.oid,'UPDATE')
      OR pg_catalog.has_table_privilege('northstar_runtime',relation.oid,'DELETE')
      OR pg_catalog.has_table_privilege('northstar_runtime',relation.oid,'TRUNCATE')
      OR pg_catalog.has_table_privilege('northstar_runtime',relation.oid,'REFERENCES')
      OR pg_catalog.has_table_privilege('northstar_runtime',relation.oid,'TRIGGER')
      OR pg_catalog.has_any_column_privilege('northstar_runtime',relation.oid,'SELECT')
      OR pg_catalog.has_any_column_privilege('northstar_runtime',relation.oid,'INSERT')
      OR pg_catalog.has_any_column_privilege('northstar_runtime',relation.oid,'UPDATE')
      OR pg_catalog.has_any_column_privilege('northstar_runtime',relation.oid,'REFERENCES')
      OR pg_catalog.has_table_privilege('northstar_commands',relation.oid,'SELECT')
      OR pg_catalog.has_table_privilege('northstar_commands',relation.oid,'INSERT')
      OR pg_catalog.has_table_privilege('northstar_commands',relation.oid,'UPDATE')
      OR pg_catalog.has_table_privilege('northstar_commands',relation.oid,'DELETE')
      OR pg_catalog.has_table_privilege('northstar_commands',relation.oid,'TRUNCATE')
      OR pg_catalog.has_table_privilege('northstar_commands',relation.oid,'REFERENCES')
      OR pg_catalog.has_table_privilege('northstar_commands',relation.oid,'TRIGGER')
      OR pg_catalog.has_any_column_privilege('northstar_commands',relation.oid,'SELECT')
      OR pg_catalog.has_any_column_privilege('northstar_commands',relation.oid,'INSERT')
      OR pg_catalog.has_any_column_privilege('northstar_commands',relation.oid,'UPDATE')
      OR pg_catalog.has_any_column_privilege('northstar_commands',relation.oid,'REFERENCES')
);
PSQL
)
[[ "$upload_authority_acl_ok" == 't' ]] \
  || fail 'upload authority/recovery tables are not capability-only'

# Migrations 0112-0114 add three owner-held authority families.  Validate
# relation and column ACLs as sets, including the intentionally narrow SM
# snapshot projection.  This is independent of routine EXECUTE verification.
cluster_session_authority_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
WITH protected(name,runtime_read) AS (
  VALUES
    ('upload_storage_authority','none'),
    ('upload_storage_capacity_ledger','none'),
    ('upload_slots','none'),
    ('upload_storage_jobs','none'),
    ('upload_cleanup_queue','none'),
    ('cluster_signed_envelope_replays','none'),
    ('cluster_signed_envelope_replay_capacity','none'),
    ('cluster_session_routes','none'),
    ('deployment_session_leases','table'),
    ('deployment_session_binding_claims','table'),
    ('sm_resume_sessions','columns')
), resolved AS (
  SELECT protected.*,
         pg_catalog.to_regclass('public.' || protected.name) AS oid
    FROM protected
), expected_sm_column(name) AS (
  VALUES
    ('id'),('user_id'),('auth_generation'),('full_jid'),('resource'),
    ('connection_id'),('resume_timeout_seconds'),('inbound_h'),('outbound_h'),
    ('acked_h'),('available'),('carbons'),('priority'),
    ('blocklist_requested'),('roster_requested'),('active_privacy_list'),
    ('privacy_requested'),('user_agent_id'),('joined_rooms'),
    ('directed_presence'),('last_presence'),('resumable'),('live_lease_until'),
    ('expires_at'),('claimed_until'),('created_at'),('updated_at')
), actual_sm_column(name) AS (
  SELECT attribute.attname::pg_catalog.text
    FROM pg_catalog.pg_attribute AS attribute
   WHERE attribute.attrelid='public.sm_resume_sessions'::pg_catalog.regclass
     AND attribute.attnum>0 AND NOT attribute.attisdropped
     AND pg_catalog.has_column_privilege(
           'northstar_runtime',attribute.attrelid,attribute.attnum,'SELECT'
         )
)
SELECT NOT EXISTS (
  SELECT 1 FROM resolved
   WHERE oid IS NULL
      OR pg_catalog.has_table_privilege('northstar_runtime',oid,'INSERT')
      OR pg_catalog.has_table_privilege('northstar_runtime',oid,'UPDATE')
      OR pg_catalog.has_table_privilege('northstar_runtime',oid,'DELETE')
      OR pg_catalog.has_table_privilege('northstar_runtime',oid,'TRUNCATE')
      OR pg_catalog.has_table_privilege('northstar_runtime',oid,'REFERENCES')
      OR pg_catalog.has_table_privilege('northstar_runtime',oid,'TRIGGER')
      OR pg_catalog.has_any_column_privilege('northstar_runtime',oid,'INSERT')
      OR pg_catalog.has_any_column_privilege('northstar_runtime',oid,'UPDATE')
      OR pg_catalog.has_any_column_privilege('northstar_runtime',oid,'REFERENCES')
      OR (runtime_read='none' AND (
            pg_catalog.has_table_privilege('northstar_runtime',oid,'SELECT')
            OR pg_catalog.has_any_column_privilege(
                 'northstar_runtime',oid,'SELECT'
               )))
      OR (runtime_read='table' AND NOT pg_catalog.has_table_privilege(
            'northstar_runtime',oid,'SELECT'
          ))
      OR (runtime_read='columns' AND pg_catalog.has_table_privilege(
            'northstar_runtime',oid,'SELECT'
          ))
      OR pg_catalog.has_table_privilege('northstar_commands',oid,'SELECT')
      OR pg_catalog.has_table_privilege('northstar_commands',oid,'INSERT')
      OR pg_catalog.has_table_privilege('northstar_commands',oid,'UPDATE')
      OR pg_catalog.has_table_privilege('northstar_commands',oid,'DELETE')
      OR pg_catalog.has_table_privilege('northstar_commands',oid,'TRUNCATE')
      OR pg_catalog.has_table_privilege('northstar_commands',oid,'REFERENCES')
      OR pg_catalog.has_table_privilege('northstar_commands',oid,'TRIGGER')
      OR pg_catalog.has_any_column_privilege('northstar_commands',oid,'SELECT')
      OR pg_catalog.has_any_column_privilege('northstar_commands',oid,'INSERT')
      OR pg_catalog.has_any_column_privilege('northstar_commands',oid,'UPDATE')
      OR pg_catalog.has_any_column_privilege('northstar_commands',oid,'REFERENCES')
      OR NOT pg_catalog.has_table_privilege('northstar_backup',oid,'SELECT')
      OR pg_catalog.has_table_privilege('northstar_backup',oid,'INSERT')
      OR pg_catalog.has_table_privilege('northstar_backup',oid,'UPDATE')
      OR pg_catalog.has_table_privilege('northstar_backup',oid,'DELETE')
      OR pg_catalog.has_table_privilege('northstar_backup',oid,'TRUNCATE')
      OR pg_catalog.has_table_privilege('northstar_backup',oid,'REFERENCES')
      OR pg_catalog.has_table_privilege('northstar_backup',oid,'TRIGGER')
      OR pg_catalog.has_any_column_privilege('northstar_backup',oid,'INSERT')
      OR pg_catalog.has_any_column_privilege('northstar_backup',oid,'UPDATE')
      OR pg_catalog.has_any_column_privilege('northstar_backup',oid,'REFERENCES')
) AND NOT EXISTS (
  SELECT name FROM expected_sm_column
  EXCEPT SELECT name FROM actual_sm_column
) AND NOT EXISTS (
  SELECT name FROM actual_sm_column
  EXCEPT SELECT name FROM expected_sm_column
) AND NOT pg_catalog.has_column_privilege(
  'northstar_runtime','public.sm_resume_sessions','token_hash','SELECT'
) AND NOT pg_catalog.has_column_privilege(
  'northstar_runtime','public.sm_resume_sessions','claim_token','SELECT'
) AND NOT pg_catalog.has_column_privilege(
  'northstar_runtime','public.sm_resume_sessions','peer_ip','SELECT'
) AND NOT EXISTS (
  SELECT 1
    FROM resolved
    JOIN pg_catalog.pg_class AS relation ON relation.oid=resolved.oid
   CROSS JOIN LATERAL pg_catalog.aclexplode(
     COALESCE(relation.relacl,pg_catalog.acldefault('r',relation.relowner))
   ) AS privilege
   WHERE privilege.grantee=0
) AND NOT EXISTS (
  SELECT 1
    FROM resolved
    JOIN pg_catalog.pg_attribute AS attribute
      ON attribute.attrelid=resolved.oid
     AND attribute.attnum>0 AND NOT attribute.attisdropped
   CROSS JOIN LATERAL pg_catalog.aclexplode(attribute.attacl) AS privilege
   WHERE privilege.grantee=0
);
PSQL
)
[[ "$cluster_session_authority_acl_ok" == 't' ]] \
  || fail '0112-0114 authority table/column ACL manifest drifted'
for secret_column in token_hash claim_token peer_ip; do
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime SM ${secret_column} column read" \
    "SELECT ${secret_column} FROM public.sm_resume_sessions LIMIT 1"
done

for ip_policy in exact subnet; do
  null_ip_claim_status=$(psql_as "$runtime_role" "$runtime_password" \
    --tuples-only --no-align --command="
      SELECT status FROM public.northstar_sm_claim(
        decode(repeat('00',32),'hex'),
        '00000000-0000-0000-0000-000000000001'::pg_catalog.uuid,
        NULL::pg_catalog.inet,
        NULL::pg_catalog.uuid,
        '${ip_policy}',FALSE,
        '00000000-0000-0000-0000-000000000002'::pg_catalog.uuid,
        30
      )")
  [[ "$null_ip_claim_status" == 'rejected' ]] \
    || fail "SM ${ip_policy} IP policy accepted a NULL claimant address"
done

# The storage pool gets typed upload facts, while runtime retains only the
# account/admin transaction entry points and the disabled-upload probe.
psql_as "$storage_role" "$storage_password" --tuples-only --no-align <<'PSQL' >/dev/null
SELECT pg_catalog.count(*) FROM public.northstar_upload_capacity_reconciliation();
SELECT pg_catalog.count(*) FROM public.northstar_upload_queue_snapshot();
SELECT pg_catalog.count(*) FROM public.northstar_upload_public_file(
  '00000000-0000-0000-0000-000000000000'::pg_catalog.uuid
);
PSQL
storage_catalog_healthy=$(psql_as "$storage_role" "$storage_password" \
  --tuples-only --no-align \
  --command="SELECT public.northstar_upload_capability_catalog_healthy('public')")
[[ "$storage_catalog_healthy" == t ]] \
  || fail 'storage upload capability catalog did not match the role split'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime storage queue snapshot' \
  'SELECT * FROM public.northstar_upload_queue_snapshot()'
expect_insufficient_privilege "$storage_role" "$storage_password" \
  'storage runtime durable-state probe' \
  'SELECT public.northstar_upload_durable_state_exists()'
expect_insufficient_privilege "$storage_role" "$storage_password" \
  'storage runtime capacity lock' \
  'SELECT public.northstar_upload_capacity_lock()'
upload_state_expected=$(control_psql --dbname="$database_name" --tuples-only --no-align <<'PSQL'
SELECT EXISTS(SELECT 1 FROM public.upload_slots LIMIT 1)
    OR EXISTS(SELECT 1 FROM public.upload_storage_jobs LIMIT 1)
    OR EXISTS(SELECT 1 FROM public.upload_cleanup_queue LIMIT 1);
PSQL
)
upload_state_observed=$(psql_as "$runtime_role" "$runtime_password" --tuples-only --no-align \
  --command='SELECT public.northstar_upload_durable_state_exists()')
[[ "$upload_state_observed" == "$upload_state_expected" ]] \
  || fail 'runtime upload-state probe disagrees with owner-visible durable state'
for upload_relation in \
  upload_storage_authority upload_storage_capacity_ledger upload_slots \
  upload_storage_jobs upload_cleanup_queue
do
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw ${upload_relation} read" \
    "SELECT 1 FROM public.${upload_relation} LIMIT 1"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw ${upload_relation} mutation" \
    "DELETE FROM public.${upload_relation} WHERE false"
  expect_insufficient_privilege "$storage_role" "$storage_password" \
    "storage raw ${upload_relation} read" \
    "SELECT 1 FROM public.${upload_relation} LIMIT 1"
  expect_insufficient_privilege "$storage_role" "$storage_password" \
    "storage raw ${upload_relation} mutation" \
    "DELETE FROM public.${upload_relation} WHERE false"
done
expect_insufficient_privilege "$storage_role" "$storage_password" \
  'storage unrelated users read' \
  'SELECT id FROM public.users LIMIT 1'

outbox_generation_acl_ok=$(control_psql --dbname="$database_name" --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.pg_get_userbyid(relation.relowner) = 'northstar_migrator'
   AND pg_catalog.has_table_privilege('northstar_runtime',relation.oid,'SELECT')
   -- Migration 0226: runtime advances the generation only through the
   -- enqueue capability.
   AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation.oid,'UPDATE')
   AND pg_catalog.has_table_privilege('northstar_backup',relation.oid,'SELECT')
   AND NOT EXISTS (
     SELECT 1 FROM pg_catalog.aclexplode(relation.relacl) AS acl
      WHERE acl.grantee=0 OR (acl.grantee<>relation.relowner AND NOT (
        (pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='SELECT' AND NOT acl.is_grantable)
        OR (pg_catalog.pg_get_userbyid(acl.grantee)='northstar_backup'
          AND acl.privilege_type='SELECT' AND NOT acl.is_grantable)
      ))
   )
  FROM pg_catalog.pg_class AS relation
 WHERE relation.oid='public.s2s_outbox_enqueue_generation'::pg_catalog.regclass;
PSQL
)
[[ "$outbox_generation_acl_ok" == 't' ]] || fail '0160 S2S outbox generation table ACL drifted'
for role_and_password in storage command; do
  if [[ "$role_and_password" == storage ]]; then
    generation_probe_role="$storage_role"
    generation_probe_password="$storage_password"
  else
    generation_probe_role="$command_role"
    generation_probe_password="$command_password"
  fi
  expect_insufficient_privilege "$generation_probe_role" "$generation_probe_password" \
    "$role_and_password outbox generation read" \
    'SELECT generation FROM public.s2s_outbox_enqueue_generation WHERE singleton'
  expect_insufficient_privilege "$generation_probe_role" "$generation_probe_password" \
    "$role_and_password outbox generation update" \
    'UPDATE public.s2s_outbox_enqueue_generation SET generation=generation WHERE false'
done

# Migration 0193: the S2S outbox usage tables are owner-only, the trigger
# that records usage is a private definer, and only runtime executes the
# fold that admission reads.
outbox_usage_acl_ok=$(control_psql --dbname="$database_name" --tuples-only --no-align <<'PSQL'
SELECT (SELECT pg_catalog.bool_and(
           pg_catalog.pg_get_userbyid(relation.relowner)='northstar_migrator'
       AND NOT EXISTS (
         SELECT 1 FROM pg_catalog.aclexplode(relation.relacl) AS acl
          WHERE acl.grantee=0 OR (acl.grantee<>relation.relowner AND NOT (
            pg_catalog.pg_get_userbyid(acl.grantee)='northstar_backup'
            AND acl.privilege_type='SELECT' AND NOT acl.is_grantable
          ))
       ))
          FROM pg_catalog.pg_class AS relation
         WHERE relation.oid IN ('public.s2s_outbox_usage'::pg_catalog.regclass,
                                'public.s2s_outbox_usage_deltas'::pg_catalog.regclass))
   AND (SELECT routine.prosecdef
           AND routine.prorettype='pg_catalog.trigger'::pg_catalog.regtype
           AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
           AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
           AND NOT pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
           AND NOT EXISTS (
             SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
              WHERE acl.grantee<>routine.proowner
           )
          FROM pg_catalog.pg_proc routine
         WHERE routine.oid='public.record_s2s_outbox_usage()'::pg_catalog.regprocedure)
   AND (SELECT routine.prosecdef
           AND routine.provolatile='v'
           AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
           AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
           AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
           AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
           AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
           AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
           AND NOT EXISTS (
             SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
              WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
                pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
                AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
              ))
           )
          FROM pg_catalog.pg_proc routine
         WHERE routine.oid='public.northstar_s2s_outbox_usage(text)'::pg_catalog.regprocedure);
PSQL
)
[[ "$outbox_usage_acl_ok" == 't' ]] \
  || fail '0193 S2S outbox usage tables or routines are not owner-only or runtime-only'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw S2S outbox usage read' \
  'SELECT row_count FROM public.s2s_outbox_usage WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw S2S outbox usage delta insertion' \
  "INSERT INTO public.s2s_outbox_usage_deltas(target_domain,row_delta,byte_delta) SELECT 'ci.invalid',-1,-1 WHERE false"
outbox_usage_flow_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=1 FROM public.northstar_s2s_outbox_usage('ci.northstar.invalid');
PSQL
)
[[ "$outbox_usage_flow_ok" == 't' ]] \
  || fail '0193 runtime could not read the S2S outbox usage'

retraction_capability_acl_ok=$(control_psql --dbname="$database_name" --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.bool_and(
         routine.prosecdef
     AND routine.provolatile='v'
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND pg_catalog.has_table_privilege('northstar_runtime','public.personal_retraction_intents','SELECT')
   AND pg_catalog.has_table_privilege('northstar_runtime','public.personal_retraction_action_projections','SELECT')
   AND NOT pg_catalog.has_table_privilege('northstar_runtime','public.personal_retraction_intents','INSERT,UPDATE,DELETE,TRUNCATE')
   AND NOT pg_catalog.has_table_privilege('northstar_runtime','public.personal_retraction_action_projections','INSERT,UPDATE,DELETE,TRUNCATE')
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_personal_retraction_intent_record(uuid,text,text,bytea,text,text,bytea,text,bytea,bool,bool,text,bytea,uuid)'::pg_catalog.regprocedure,
   'public.northstar_personal_retraction_intent_lock(text,bytea,uuid)'::pg_catalog.regprocedure,
   'public.northstar_personal_retraction_projections_lock(uuid)'::pg_catalog.regprocedure,
   'public.northstar_personal_retraction_intent_upgrade_legacy(uuid,text,bytea,text,bytea)'::pg_catalog.regprocedure,
   'public.northstar_personal_retraction_projections_record(uuid,uuid[],uuid[])'::pg_catalog.regprocedure,
   'public.northstar_personal_retraction_intent_bind_c2s(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_personal_retraction_intent_bind_s2s(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_personal_retraction_intents_expire(int8)'::pg_catalog.regprocedure);
PSQL
)
[[ "$retraction_capability_acl_ok" == 't' ]] \
  || fail '0194 personal retraction capabilities or table grants are not runtime-only and read-only'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw personal retraction intent insertion' \
  "INSERT INTO public.personal_retraction_intents(id) SELECT '00000000-0000-4000-8000-000000000194'::uuid WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw personal retraction intent binding' \
  'UPDATE public.personal_retraction_intents SET s2s_outbox_id=NULL WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw personal retraction intent lock' \
  'SELECT id FROM public.personal_retraction_intents WHERE false FOR UPDATE'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw personal retraction projection deletion' \
  'DELETE FROM public.personal_retraction_action_projections WHERE false'
retraction_capability_flow_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_personal_retraction_intent_record(
         '00000000-0000-4000-8000-000000000194','ci@northstar.invalid','ci-action',
         pg_catalog.decode(pg_catalog.repeat('ab',32),'hex'),'ci-target',
         'AAAAAAAAAAAAAAAA',pg_catalog.decode(pg_catalog.repeat('cd',32),'hex'),
         'BBBBBBBBBBBBBBBB',pg_catalog.decode(pg_catalog.repeat('ef',32),'hex'),
         TRUE,FALSE,NULL,NULL,NULL)
   AND (SELECT pg_catalog.count(*)=1
          FROM public.northstar_personal_retraction_intent_lock(
                 'ci@northstar.invalid',pg_catalog.decode(pg_catalog.repeat('ab',32),'hex'),NULL))
   AND NOT public.northstar_personal_retraction_intent_bind_c2s(
             '00000000-0000-4000-8000-000000000194','00000000-0000-4000-8000-0000000001c2')
   AND public.northstar_personal_retraction_intents_expire(1)=0;
ROLLBACK;
PSQL
)
[[ "$retraction_capability_flow_ok" == 't' ]] \
  || fail '0194 runtime could not record and lock personal retraction evidence through its capabilities'

mix_recipient_capability_acl_ok=$(control_psql --dbname="$database_name" --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.bool_and(
         routine.prosecdef
     AND routine.provolatile='v'
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND pg_catalog.has_table_privilege('northstar_runtime','public.mix_delivery_recipients','SELECT')
   AND pg_catalog.has_table_privilege('northstar_runtime','public.mix_bosh_delivery_fences','SELECT')
   AND NOT pg_catalog.has_table_privilege('northstar_runtime','public.mix_delivery_recipients','INSERT,UPDATE,DELETE,TRUNCATE')
   AND NOT pg_catalog.has_table_privilege('northstar_runtime','public.mix_bosh_delivery_fences','INSERT,UPDATE,DELETE,TRUNCATE')
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_mix_delivery_recipients_insert(uuid,uuid[],uuid[],text[],int8[],uuid[],timestamptz[])'::pg_catalog.regprocedure,
   'public.northstar_mix_delivery_lock(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_mix_delivery_remove(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_mix_delivery_renew(uuid,uuid,int8)'::pg_catalog.regprocedure,
   'public.northstar_mix_delivery_rotate(uuid,uuid,uuid,int8)'::pg_catalog.regprocedure,
   'public.northstar_mix_delivery_release(uuid,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_delivery_retry(uuid,uuid,int4,int8,int8,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_delivery_defer(uuid,uuid,int8,int8)'::pg_catalog.regprocedure,
   'public.northstar_mix_delivery_wake(text)'::pg_catalog.regprocedure,
   'public.northstar_mix_delivery_claim(int8,int8,int8)'::pg_catalog.regprocedure,
   'public.northstar_mix_delivery_lease_expired(int8,int8)'::pg_catalog.regprocedure,
   'public.northstar_mix_bosh_fence_lock(uuid,uuid,uuid,int8)'::pg_catalog.regprocedure,
   'public.northstar_mix_bosh_fence_create(uuid,uuid,uuid,int8)'::pg_catalog.regprocedure,
   'public.northstar_mix_bosh_fence_bind(uuid,uuid,int8,int8)'::pg_catalog.regprocedure,
   'public.northstar_mix_bosh_fence_remove_expired(uuid)'::pg_catalog.regprocedure,
   'public.northstar_mix_bosh_fence_release(uuid,uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_mix_bosh_fences_lock_session(uuid)'::pg_catalog.regprocedure,
   'public.northstar_mix_bosh_fences_renew(uuid,int8)'::pg_catalog.regprocedure);
PSQL
)
[[ "$mix_recipient_capability_acl_ok" == 't' ]] \
  || fail '0196 MIX delivery capabilities or table grants are not runtime-only and read-only'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw MIX recipient insertion' \
  "INSERT INTO public.mix_delivery_recipients(delivery_id) SELECT '00000000-0000-4000-8000-000000000196'::uuid WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw MIX recipient lease update' \
  'UPDATE public.mix_delivery_recipients SET lease_token=NULL WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw MIX recipient lock' \
  'SELECT delivery_id FROM public.mix_delivery_recipients WHERE false FOR UPDATE'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw MIX BOSH fence deletion' \
  'DELETE FROM public.mix_bosh_delivery_fences WHERE false'
mix_recipient_capability_flow_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_mix_delivery_wake('nobody@ci.northstar.invalid')=0
   AND NOT public.northstar_mix_delivery_renew(
             '00000000-0000-4000-8000-000000000196','00000000-0000-4000-8000-0000000001a6',90)
   AND (SELECT pg_catalog.count(*)=0
          FROM public.northstar_mix_delivery_lock('00000000-0000-4000-8000-000000000196',NULL))
   AND (SELECT pg_catalog.count(*)=0
          FROM public.northstar_mix_bosh_fence_lock('00000000-0000-4000-8000-000000000196',NULL,NULL,NULL))
   AND NOT public.northstar_mix_bosh_fence_create(
             '00000000-0000-4000-8000-000000000196','00000000-0000-4000-8000-0000000001a6',
             '00000000-0000-4000-8000-0000000001b6',30)
   AND public.northstar_mix_bosh_fences_renew('00000000-0000-4000-8000-0000000001b6',30)=0;
ROLLBACK;
PSQL
)
[[ "$mix_recipient_capability_flow_ok" == 't' ]] \
  || fail '0196 runtime could not use the MIX delivery capabilities'

# Migration 0197: only runtime executes the nineteen offline message
# capabilities, pinned to the installation schema, and runtime keeps only
# SELECT on offline_messages.
offline_message_capability_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=19
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND routine.provolatile='v'
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND pg_catalog.has_table_privilege('northstar_runtime','public.offline_messages','SELECT')
   AND NOT pg_catalog.has_table_privilege('northstar_runtime','public.offline_messages','INSERT,UPDATE,DELETE,TRUNCATE')
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_offline_message_store(uuid,uuid,text,text,text,bool,bool)'::pg_catalog.regprocedure,
   'public.northstar_offline_message_expire_recipient(uuid,int8,int8)'::pg_catalog.regprocedure,
   'public.northstar_offline_message_reserve_live(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_offline_message_release(uuid,uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_offline_message_claim_page(uuid,uuid,int8,int8,timestamptz,text)'::pg_catalog.regprocedure,
   'public.northstar_offline_message_renew_claims(uuid,uuid,uuid[],int8)'::pg_catalog.regprocedure,
   'public.northstar_offline_message_release_claims(uuid,uuid,uuid[])'::pg_catalog.regprocedure,
   'public.northstar_offline_message_lock(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_offline_message_lock_nowait(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_offline_message_lock_claimed(uuid,uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_offline_message_lock_record(uuid)'::pg_catalog.regprocedure,
   'public.northstar_offline_message_acknowledge(uuid,uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_offline_message_complete(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_offline_message_set_claim(uuid,uuid,uuid,int8)'::pg_catalog.regprocedure,
   'public.northstar_offline_message_remove_claimed(uuid,uuid,uuid[])'::pg_catalog.regprocedure,
   'public.northstar_offline_message_retract(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_offline_messages_clear(uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_offline_messages_expire_before(timestamptz,int8)'::pg_catalog.regprocedure,
   'public.northstar_offline_messages_expire_by_policy(timestamptz,int8,int8)'::pg_catalog.regprocedure);
PSQL
)
[[ "$offline_message_capability_acl_ok" == 't' ]] \
  || fail '0197 offline message capabilities or table grants are not runtime-only and read-only'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw offline message insertion' \
  "INSERT INTO public.offline_messages(id) SELECT '00000000-0000-4000-8000-000000000197'::uuid WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw offline claim update' \
  'UPDATE public.offline_messages SET delivery_claim_id=NULL WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw offline message lock' \
  'SELECT id FROM public.offline_messages WHERE false FOR UPDATE'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw offline message deletion' \
  'DELETE FROM public.offline_messages WHERE false'
offline_message_capability_flow_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT NOT public.northstar_offline_message_reserve_live(
             '00000000-0000-4000-8000-000000000197','00000000-0000-4000-8000-0000000001a7')
   AND (SELECT pg_catalog.count(*)=0
          FROM public.northstar_offline_message_lock(
               '00000000-0000-4000-8000-000000000197','00000000-0000-4000-8000-0000000001a7'))
   AND public.northstar_offline_message_expire_recipient(
             '00000000-0000-4000-8000-000000000197',30,NULL)=0
   AND public.northstar_offline_messages_expire_before(
             pg_catalog.clock_timestamp()-INTERVAL '36500 days',1)=0
   AND NOT public.northstar_offline_message_retract(
             '00000000-0000-4000-8000-000000000197','00000000-0000-4000-8000-0000000001a7')
   AND public.northstar_offline_queue_admits(
             '00000000-0000-4000-8000-000000000197','peer@remote.example',10,1,10)
   AND NOT public.northstar_offline_queue_admits(
             '00000000-0000-4000-8000-000000000197','peer@remote.example',11,1,10);
ROLLBACK;
PSQL
)
[[ "$offline_message_capability_flow_ok" == 't' ]] \
  || fail '0197 runtime could not use the offline message capabilities'

# Migration 0198: only runtime executes the ten remaining personal archive
# capabilities, pinned to the installation schema, and runtime keeps only
# SELECT on message_archive.
personal_archive_capability_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=10
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND routine.provolatile='v'
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND pg_catalog.has_table_privilege('northstar_runtime','public.message_archive','SELECT')
   AND NOT pg_catalog.has_table_privilege('northstar_runtime','public.message_archive','INSERT,UPDATE,DELETE,TRUNCATE')
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_personal_archive_store(uuid,uuid,text,text,text,bool,text)'::pg_catalog.regprocedure,
   'public.northstar_personal_archive_store_mix_source(uuid,uuid,text,text,bool,text,uuid,bytea)'::pg_catalog.regprocedure,
   'public.northstar_personal_archive_lock_mix_source(uuid,text,uuid)'::pg_catalog.regprocedure,
   'public.northstar_personal_archive_lock_record(uuid)'::pg_catalog.regprocedure,
   'public.northstar_personal_archive_lock_report_evidence(uuid,uuid[])'::pg_catalog.regprocedure,
   'public.northstar_personal_archive_mam_proofs(uuid,uuid[],bool[],uuid,bool)'::pg_catalog.regprocedure,
   'public.northstar_personal_archive_lock_retraction_projection(uuid,uuid,text,text)'::pg_catalog.regprocedure,
   'public.northstar_personal_archive_lock_retraction_originals(uuid[],text[],text)'::pg_catalog.regprocedure,
   'public.northstar_personal_archive_expire_before(timestamptz,int8)'::pg_catalog.regprocedure,
   'public.northstar_personal_archive_expire_by_policy(timestamptz,int8,int8)'::pg_catalog.regprocedure);
PSQL
)
[[ "$personal_archive_capability_acl_ok" == 't' ]] \
  || fail '0198 personal archive capabilities or table grants are not runtime-only and read-only'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw personal archive insertion' \
  "INSERT INTO public.message_archive(id) SELECT '00000000-0000-4000-8000-000000000198'::uuid WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw personal archive rewrite' \
  "UPDATE public.message_archive SET stanza='' WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw personal archive lock' \
  'SELECT id FROM public.message_archive WHERE false FOR SHARE'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw personal archive deletion' \
  'DELETE FROM public.message_archive WHERE false'
personal_archive_capability_flow_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_personal_archive_apply_display(
             '00000000-0000-4000-8000-000000000198','00000000-0000-4000-8000-0000000001a8',
             '<message/>','<retracted/>','peer@ci.northstar.invalid','ci-action')='missing'
   AND (SELECT pg_catalog.count(*)=0
          FROM public.northstar_personal_archive_lock_record('00000000-0000-4000-8000-0000000001a8'))
   AND (SELECT pg_catalog.count(*)=0
          FROM public.northstar_personal_archive_mam_proofs(
               '00000000-0000-4000-8000-000000000198',
               ARRAY['00000000-0000-4000-8000-0000000001a8']::uuid[],ARRAY[true],NULL,true))
   AND (SELECT pg_catalog.count(*)=0
          FROM public.northstar_personal_archive_lock_retraction_originals(
               ARRAY['00000000-0000-4000-8000-000000000198']::uuid[],
               ARRAY['peer@ci.northstar.invalid'],'ci-target'))
   AND public.northstar_personal_archive_expire_before(
             pg_catalog.clock_timestamp()-INTERVAL '36500 days',1)=0;
ROLLBACK;
PSQL
)
[[ "$personal_archive_capability_flow_ok" == 't' ]] \
  || fail '0198 runtime could not use the personal archive capabilities'

# Migration 0200: runtime cannot take these whole-table locks directly, since
# PostgreSQL needs a write privilege for ROW EXCLUSIVE and UPDATE, DELETE or
# TRUNCATE for SHARE and stronger. Only runtime executes the three remaining
# definers that take them, and each lock stays with the caller's transaction.
# Migration 0201 replaced the three SHARE barriers with administrator-only
# identities; they are checked after the role CI administrator exists.
table_lock_capability_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=3
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND routine.provolatile='v'
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND NOT pg_catalog.has_table_privilege('northstar_runtime','public.audit_log','UPDATE,DELETE,TRUNCATE')
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_personal_archive_lock_table_row_exclusive()'::pg_catalog.regprocedure,
   'public.northstar_offline_messages_lock_table_row_exclusive()'::pg_catalog.regprocedure,
   'public.northstar_offline_messages_lock_table_share_row_exclusive()'::pg_catalog.regprocedure);
PSQL
)
[[ "$table_lock_capability_acl_ok" == 't' ]] \
  || fail '0200 table-lock capabilities are not runtime-only pinned definers'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw personal archive table lock' \
  'BEGIN; LOCK TABLE public.message_archive IN SHARE MODE; ROLLBACK'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw offline queue table lock' \
  'BEGIN; LOCK TABLE public.offline_messages IN ROW EXCLUSIVE MODE; ROLLBACK'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw audit log table lock' \
  'BEGIN; LOCK TABLE public.audit_log IN SHARE MODE; ROLLBACK'
table_lock_capability_flow_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_personal_archive_lock_table_row_exclusive();
SELECT public.northstar_offline_messages_lock_table_row_exclusive();
SELECT public.northstar_offline_messages_lock_table_share_row_exclusive();
SELECT pg_catalog.count(DISTINCT (lock.relation, lock.mode))=3
  FROM pg_catalog.pg_locks lock
 WHERE lock.pid=pg_catalog.pg_backend_pid()
   AND lock.locktype='relation'
   AND lock.granted
   AND (lock.relation, lock.mode) IN (
     ('public.message_archive'::pg_catalog.regclass::pg_catalog.oid,'RowExclusiveLock'),
     ('public.offline_messages'::pg_catalog.regclass::pg_catalog.oid,'RowExclusiveLock'),
     ('public.offline_messages'::pg_catalog.regclass::pg_catalog.oid,'ShareRowExclusiveLock'));
ROLLBACK;
PSQL
)
[[ "$(printf '%s\n' "$table_lock_capability_flow_ok" | grep -v '^$' | tail -n 1)" == 't' ]] \
  || fail '0200 runtime could not hold the table locks through its capabilities'

xep0133_state_acl_ok=$(control_psql --dbname="$database_name" --tuples-only --no-align <<'PSQL'
SELECT NOT EXISTS (
  SELECT 1
    FROM (VALUES
      ('admin_service_messages'),
      ('federation_runtime_rules'),
      ('admin_service_control')
    ) AS protected(name)
    CROSS JOIN LATERAL (
      SELECT pg_catalog.to_regclass('public.' || protected.name) AS oid
    ) relation
   WHERE relation.oid IS NULL
      OR NOT pg_catalog.has_table_privilege('northstar_runtime',relation.oid,'SELECT')
      OR pg_catalog.has_table_privilege('northstar_runtime',relation.oid,'INSERT')
      OR pg_catalog.has_table_privilege('northstar_runtime',relation.oid,'UPDATE')
      OR pg_catalog.has_table_privilege('northstar_runtime',relation.oid,'DELETE')
      OR pg_catalog.has_table_privilege('northstar_runtime',relation.oid,'TRUNCATE')
      OR pg_catalog.has_table_privilege('northstar_runtime',relation.oid,'REFERENCES')
      OR pg_catalog.has_table_privilege('northstar_runtime',relation.oid,'TRIGGER')
      OR pg_catalog.has_any_column_privilege('northstar_runtime',relation.oid,'INSERT')
      OR pg_catalog.has_any_column_privilege('northstar_runtime',relation.oid,'UPDATE')
      OR pg_catalog.has_any_column_privilege('northstar_runtime',relation.oid,'REFERENCES')
);
PSQL
)
[[ "$xep0133_state_acl_ok" == 't' ]] \
  || fail 'XEP-0133 service/federation/control state is not runtime read-only'

expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime direct users INSERT' \
  "INSERT INTO public.users(id,username,password_hash) VALUES('00000000-0000-0000-0000-000000000011','runtime-insert-forbidden','invalid')"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime direct users UPDATE' \
  'UPDATE public.users SET is_admin=TRUE WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime direct users DELETE' \
  'DELETE FROM public.users WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime direct service-message INSERT' \
  "INSERT INTO public.admin_service_messages(kind,body,revision) VALUES('motd','forbidden','00000000-0000-0000-0000-000000000040')"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime direct service-message UPDATE' \
  'UPDATE public.admin_service_messages SET body=body WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime direct service-message DELETE' \
  'DELETE FROM public.admin_service_messages WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime direct federation-rule INSERT' \
  "INSERT INTO public.federation_runtime_rules(kind,domain) VALUES('blacklist','forbidden.invalid')"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime direct federation-rule UPDATE' \
  'UPDATE public.federation_runtime_rules SET domain=domain WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime direct federation-rule DELETE' \
  'DELETE FROM public.federation_runtime_rules WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime direct service-control INSERT' \
  "INSERT INTO public.admin_service_control(singleton,generation,action,status,execute_at,expires_at,requested_generation) VALUES(TRUE,'00000000-0000-0000-0000-000000000041','restart','scheduled',clock_timestamp(),clock_timestamp()+INTERVAL '1 minute',0)"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime direct service-control UPDATE' \
  'UPDATE public.admin_service_control SET execute_at=execute_at WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime direct service-control DELETE' \
  'DELETE FROM public.admin_service_control WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime command-session read' \
  'SELECT id FROM public.admin_command_sessions LIMIT 1'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime command-session INSERT' \
  "INSERT INTO public.admin_command_sessions(id,owner_id,owner_full_jid,owner_auth_generation,node,stage,expires_at,bearer_hash) VALUES('00000000-0000-0000-0000-000000000099','00000000-0000-0000-0000-000000000099','x@ci.northstar.invalid/r',0,'x','form',clock_timestamp(),decode(repeat('00',32),'hex'))"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime command-session UPDATE' \
  'UPDATE public.admin_command_sessions SET stage=stage WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime command-session DELETE' \
  'DELETE FROM public.admin_command_sessions WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime command authority read' \
  'SELECT hmac_key FROM public.admin_command_capability_authority'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime cleanup effect direct read' \
  'SELECT id FROM public.admin_session_cleanup_effects LIMIT 1'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime cleanup effect direct mutation' \
  'UPDATE public.admin_session_cleanup_effects SET status=status WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime cleanup capacity direct mutation' \
  'UPDATE public.admin_session_cleanup_capacity SET queued=queued WHERE false'
expect_insufficient_privilege "$command_role" "$command_password" \
  'command issuer direct session read' \
  'SELECT id FROM public.admin_command_sessions LIMIT 1'
expect_insufficient_privilege "$command_role" "$command_password" \
  'command issuer direct user read' \
  'SELECT id FROM public.users LIMIT 1'
expect_insufficient_privilege "$command_role" "$command_password" \
  'command issuer direct registration setting update' \
  "UPDATE public.admin_runtime_settings SET enabled=FALSE WHERE key='registration_closed'"
expect_insufficient_privilege "$command_role" "$command_password" \
  'command issuer direct registration audit insert' \
  "INSERT INTO public.audit_log(actor_id,action,target,details) VALUES('00000000-0000-0000-0000-000000000012','admin.runtime_setting.set','registration_closed','{}'::jsonb)"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime REST TLS reload command' \
  "SELECT * FROM public.northstar_admin_tls_reload_admit('00000000-0000-0000-0000-000000000012',0,decode(repeat('c1',32),'hex'),decode(repeat('a1',32),'hex'),NULL,decode(repeat('b1',32),'hex'),NULL,decode(repeat('d1',32),'hex'),NULL,'0123456789abcdef','00000000-0000-0000-0000-000000000116',180,3600)"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime REST panic-disconnect command' \
  "SELECT * FROM public.northstar_admin_panic_disconnect_admit('00000000-0000-0000-0000-000000000012',0,decode(repeat('c1',32),'hex'),decode(repeat('e1',32),'hex'),NULL,decode(repeat('f1',32),'hex'),NULL,decode(repeat('d1',32),'hex'),NULL,'0123456789abcdef','00000000-0000-0000-0000-000000000126',180,3600)"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime REST registration command' \
  "SELECT * FROM public.northstar_admin_registration_admit('00000000-0000-0000-0000-000000000012',0,decode(repeat('c1',32),'hex'),decode(repeat('91',32),'hex'),NULL,decode(repeat('92',32),'hex'),NULL,decode(repeat('93',32),'hex'),NULL,'0123456789abcdef','00000000-0000-0000-0000-000000000136',180,3600)"
expect_insufficient_privilege "$command_role" "$command_password" \
  'command issuer cleanup effect direct read' \
  'SELECT id FROM public.admin_session_cleanup_effects LIMIT 1'
expect_insufficient_privilege "$command_role" "$command_password" \
  'command issuer private cleanup helper' \
  "SELECT public.northstar_enqueue_admin_generation_cleanup(
     '00000000-0000-0000-0000-000000000001',
     '00000000-0000-0000-0000-000000000002',1,'role-ci-user@example.invalid')"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime legacy unclaimed administrator mutation' \
  "SELECT public.northstar_admin_user_lifecycle('00000000-0000-0000-0000-000000000012','role-ci-admin',0,'00000000-0000-0000-0000-000000000013','role-ci-user','disable')"

# Harmless positive command probe: the runtime can execute a reviewed user
# capability even though the underlying table is read-only.  The promotion
# probe proves that merely knowing an account UUID/generation cannot replace
# the exact REST administrator bearer fence.
[[ "$(psql_as "$runtime_role" "$runtime_password" --tuples-only --no-align \
  --command='SELECT public.northstar_user_clear_scram_sha1() >= 0')" == 't' ]] \
  || fail 'reviewed user command capability is unavailable to runtime'

# Build an administrator through the owner-only bootstrap capability, then a
# non-administrator through the real two-role XEP-0133 bearer -> claim ->
# atomic business-command path. Credential bytes are disposable test data.
bootstrap_created=$(psql_as "$migrator_role" "$migrator_password" \
  --tuples-only --no-align <<'PSQL'
SELECT public.northstar_user_create_bootstrap_admin(
  '00000000-0000-0000-0000-000000000012','role-ci-admin',
  '$argon2id$northstar-ci-bootstrap-credential',
  decode(repeat('11',16),'hex'),4096,
  decode(repeat('12',32),'hex'),decode(repeat('13',32),'hex'),
  NULL,NULL,NULL,NULL
);
PSQL
)
[[ "$bootstrap_created" == 't' ]] || fail 'bootstrap account command did not create its fixture'

# The command login can issue only the fixed TLS reload intent through its
# three reviewed routines. Admission, operation, audit and encrypted replay
# must commit together; an invalid generation cannot reserve a request.
psql_as "$migrator_role" "$migrator_password" >/dev/null <<'PSQL'
INSERT INTO public.api_sessions(id,user_id,token_hash,expires_at)
VALUES ('00000000-0000-0000-0000-000000000115',
        '00000000-0000-0000-0000-000000000012',
        decode(repeat('c1',32),'hex'),clock_timestamp()+INTERVAL '1 hour');
PSQL
psql_as "$command_role" "$command_password" --quiet >/dev/null <<'PSQL'
BEGIN;
DO $tls_reload_command$
DECLARE
    admitted RECORD;
    replayed RECORD;
BEGIN
    SELECT * INTO admitted FROM public.northstar_admin_tls_reload_admit(
        '00000000-0000-0000-0000-000000000012',0,
        decode(repeat('c1',32),'hex'),decode(repeat('a1',32),'hex'),NULL,
        decode(repeat('b1',32),'hex'),NULL,decode(repeat('d1',32),'hex'),NULL,
        '0123456789abcdef','00000000-0000-0000-0000-000000000116',180,3600
    );
    IF admitted.outcome<>'acquired' OR admitted.record_id IS NULL OR
       admitted.lease_token IS NULL THEN
        RAISE EXCEPTION 'TLS reload admission did not reserve a fenced request';
    END IF;
    IF NOT public.northstar_admin_tls_reload_commit(
        admitted.record_id,admitted.lease_token,
        '00000000-0000-0000-0000-000000000012',0,
        decode(repeat('c1',32),'hex'),
        '00000000-0000-0000-0000-000000000117',
        '0123456789abcdef',decode(repeat('01',12),'hex'),
        decode(repeat('02',32),'hex'),3600
    ) THEN
        RAISE EXCEPTION 'TLS reload operation and replay did not commit';
    END IF;
    SELECT * INTO replayed FROM public.northstar_admin_tls_reload_admit(
        '00000000-0000-0000-0000-000000000012',0,
        decode(repeat('c1',32),'hex'),decode(repeat('a1',32),'hex'),NULL,
        decode(repeat('b1',32),'hex'),NULL,decode(repeat('d1',32),'hex'),NULL,
        '0123456789abcdef','00000000-0000-0000-0000-000000000118',180,3600
    );
    IF replayed.outcome<>'replay' OR replayed.record_id<>admitted.record_id OR
       replayed.request_id<>admitted.request_id OR
       replayed.response_status<>202 OR replayed.response_ciphertext IS NULL THEN
        RAISE EXCEPTION 'TLS reload replay lost its original response';
    END IF;
    IF public.northstar_admin_tls_reload_commit(
        admitted.record_id,admitted.lease_token,
        '00000000-0000-0000-0000-000000000012',0,
        decode(repeat('c1',32),'hex'),
        '00000000-0000-0000-0000-000000000119',
        '0123456789abcdef',decode(repeat('01',12),'hex'),
        decode(repeat('02',32),'hex'),3600
    ) THEN
        RAISE EXCEPTION 'completed TLS reload lease was reusable';
    END IF;
END;
$tls_reload_command$;
COMMIT;
PSQL
[[ "$(psql_as "$command_role" "$command_password" --tuples-only --no-align \
  --command="SELECT outcome FROM public.northstar_admin_tls_reload_admit('00000000-0000-0000-0000-000000000012',1,decode(repeat('c1',32),'hex'),decode(repeat('a3',32),'hex'),NULL,decode(repeat('b3',32),'hex'),NULL,decode(repeat('d3',32),'hex'),NULL,'0123456789abcdef','00000000-0000-0000-0000-000000000120',180,3600)")" == 'forbidden' ]] \
  || fail 'stale administrator generation reserved a TLS reload'
# The nonterminal-operation guard retains an expired completed reservation.
# Rotation must preserve its exact replay instead of turning it into 409.
psql_as "$migrator_role" "$migrator_password" >/dev/null <<'PSQL'
UPDATE public.api_idempotency_records
   SET expires_at=created_at+INTERVAL '1 microsecond'
 WHERE request_id='00000000-0000-0000-0000-000000000116';
PSQL
[[ "$(control_psql --dbname="$database_name" --tuples-only --no-align \
  --command="SELECT count(*)=1 FROM public.api_idempotency_records WHERE request_id='00000000-0000-0000-0000-000000000116' AND expires_at<=clock_timestamp()")" == 't' ]] \
  || fail 'pending TLS operation did not retain its expired replay reservation'
psql_as "$command_role" "$command_password" --quiet >/dev/null <<'PSQL'
BEGIN;
DO $tls_reload_rotation$
DECLARE replayed RECORD;
BEGIN
    SELECT * INTO replayed FROM public.northstar_admin_tls_reload_admit(
        '00000000-0000-0000-0000-000000000012',0,
        decode(repeat('c1',32),'hex'),decode(repeat('a2',32),'hex'),
        decode(repeat('a1',32),'hex'),decode(repeat('b2',32),'hex'),
        decode(repeat('b1',32),'hex'),decode(repeat('d2',32),'hex'),
        decode(repeat('d1',32),'hex'),'fedcba9876543210',
        '00000000-0000-0000-0000-000000000121',180,3600
    );
    IF replayed.outcome<>'replay' OR NOT replayed.needs_rotation OR
       replayed.request_id<>'00000000-0000-0000-0000-000000000116'::uuid THEN
        RAISE EXCEPTION 'TLS reload replay did not identify key rotation';
    END IF;
    IF public.northstar_admin_tls_reload_rekey(
        replayed.record_id,'00000000-0000-0000-0000-000000000012',1,
        decode(repeat('c1',32),'hex'),replayed.stored_scope_hash,
        replayed.stored_fingerprint,decode(repeat('a2',32),'hex'),
        decode(repeat('b2',32),'hex'),decode(repeat('d2',32),'hex'),
        'fedcba9876543210',decode(repeat('03',12),'hex'),
        decode(repeat('04',32),'hex')
    ) THEN
        RAISE EXCEPTION 'stale generation rekeyed TLS replay';
    END IF;
    IF NOT public.northstar_admin_tls_reload_rekey(
        replayed.record_id,'00000000-0000-0000-0000-000000000012',0,
        decode(repeat('c1',32),'hex'),replayed.stored_scope_hash,
        replayed.stored_fingerprint,decode(repeat('a2',32),'hex'),
        decode(repeat('b2',32),'hex'),decode(repeat('d2',32),'hex'),
        'fedcba9876543210',decode(repeat('03',12),'hex'),
        decode(repeat('04',32),'hex')
    ) THEN
        RAISE EXCEPTION 'authorized TLS replay rekey was rejected';
    END IF;
END;
$tls_reload_rotation$;
COMMIT;
PSQL
[[ "$(psql_as "$command_role" "$command_password" --tuples-only --no-align \
  --command="SELECT outcome || ':' || needs_rotation::text || ':' || response_key_id FROM public.northstar_admin_tls_reload_admit('00000000-0000-0000-0000-000000000012',0,decode(repeat('c1',32),'hex'),decode(repeat('a2',32),'hex'),decode(repeat('a1',32),'hex'),decode(repeat('b2',32),'hex'),decode(repeat('b1',32),'hex'),decode(repeat('d2',32),'hex'),decode(repeat('d1',32),'hex'),'fedcba9876543210','00000000-0000-0000-0000-000000000122',180,3600)")" == 'replay:false:fedcba9876543210' ]] \
  || fail 'TLS reload replay rotation did not survive a new transaction'
[[ "$(control_psql --dbname="$database_name" --tuples-only --no-align \
  --command="SELECT (SELECT count(*) FROM public.api_operation_journal WHERE id='00000000-0000-0000-0000-000000000117' AND kind='admin.tls_reload' AND status='pending')=1 AND (SELECT count(*) FROM public.audit_log WHERE operation_id='00000000-0000-0000-0000-000000000117' AND action='api.operation.transition')=1 AND (SELECT count(*) FROM public.api_idempotency_records WHERE request_id='00000000-0000-0000-0000-000000000116' AND state='completed' AND response_status=202)=1")" == 't' ]] \
  || fail 'TLS reload command did not atomically persist operation, audit and replay'
psql_as "$migrator_role" "$migrator_password" >/dev/null <<'PSQL'
DELETE FROM public.api_operation_journal WHERE id='00000000-0000-0000-0000-000000000117';
DELETE FROM public.api_idempotency_records WHERE request_id='00000000-0000-0000-0000-000000000116';
PSQL

# Panic-disconnect has a separate route-bound capability. It must preserve
# admission, encrypted replay and audit in one command-role transaction.
psql_as "$command_role" "$command_password" --quiet >/dev/null <<'PSQL'
BEGIN;
DO $panic_command$
DECLARE admitted RECORD; replayed RECORD; conflict RECORD;
BEGIN
    SELECT * INTO admitted FROM public.northstar_admin_panic_disconnect_admit(
        '00000000-0000-0000-0000-000000000012',0,
        decode(repeat('c1',32),'hex'),decode(repeat('e1',32),'hex'),NULL,
        decode(repeat('f1',32),'hex'),NULL,decode(repeat('d1',32),'hex'),NULL,
        '0123456789abcdef','00000000-0000-0000-0000-000000000126',180,3600
    );
    IF admitted.outcome<>'acquired' OR admitted.record_id IS NULL OR
       admitted.lease_token IS NULL THEN
        RAISE EXCEPTION 'panic-disconnect admission did not reserve a request';
    END IF;
    IF NOT public.northstar_admin_panic_disconnect_commit(
        admitted.record_id,admitted.lease_token,
        '00000000-0000-0000-0000-000000000012',0,
        decode(repeat('c1',32),'hex'),
        '00000000-0000-0000-0000-000000000127',
        '0123456789abcdef',decode(repeat('05',12),'hex'),
        decode(repeat('06',32),'hex'),3600
    ) THEN
        RAISE EXCEPTION 'panic-disconnect operation and replay did not commit';
    END IF;
    SELECT * INTO replayed FROM public.northstar_admin_panic_disconnect_admit(
        '00000000-0000-0000-0000-000000000012',0,
        decode(repeat('c1',32),'hex'),decode(repeat('e1',32),'hex'),NULL,
        decode(repeat('f1',32),'hex'),NULL,decode(repeat('d1',32),'hex'),NULL,
        '0123456789abcdef','00000000-0000-0000-0000-000000000128',180,3600
    );
    IF replayed.outcome<>'replay' OR replayed.record_id<>admitted.record_id OR
       replayed.request_id<>admitted.request_id OR replayed.response_status<>202 OR
       replayed.response_ciphertext IS NULL THEN
        RAISE EXCEPTION 'panic-disconnect replay lost its response';
    END IF;
    SELECT * INTO conflict FROM public.northstar_admin_tls_reload_admit(
        '00000000-0000-0000-0000-000000000012',0,
        decode(repeat('c1',32),'hex'),decode(repeat('e1',32),'hex'),NULL,
        decode(repeat('f1',32),'hex'),NULL,decode(repeat('d1',32),'hex'),NULL,
        '0123456789abcdef','00000000-0000-0000-0000-000000000129',180,3600
    );
    IF conflict.outcome<>'idempotency_conflict' THEN
        RAISE EXCEPTION 'panic-disconnect replay crossed the TLS route boundary';
    END IF;
    IF public.northstar_admin_panic_disconnect_commit(
        admitted.record_id,admitted.lease_token,
        '00000000-0000-0000-0000-000000000012',0,
        decode(repeat('c1',32),'hex'),
        '00000000-0000-0000-0000-000000000130',
        '0123456789abcdef',decode(repeat('05',12),'hex'),
        decode(repeat('06',32),'hex'),3600
    ) THEN
        RAISE EXCEPTION 'completed panic-disconnect lease was reusable';
    END IF;
END;
$panic_command$;
COMMIT;
PSQL
[[ "$(psql_as "$command_role" "$command_password" --tuples-only --no-align \
  --command="SELECT outcome FROM public.northstar_admin_panic_disconnect_admit('00000000-0000-0000-0000-000000000012',1,decode(repeat('c1',32),'hex'),decode(repeat('e3',32),'hex'),NULL,decode(repeat('f3',32),'hex'),NULL,decode(repeat('d3',32),'hex'),NULL,'0123456789abcdef','00000000-0000-0000-0000-000000000131',180,3600)")" == 'forbidden' ]] \
  || fail 'stale administrator generation reserved a panic-disconnect request'
[[ "$(psql_as "$command_role" "$command_password" --tuples-only --no-align \
  --command="SELECT outcome FROM public.northstar_admin_panic_disconnect_admit('00000000-0000-0000-0000-000000000012',0,decode(repeat('c2',32),'hex'),decode(repeat('e3',32),'hex'),NULL,decode(repeat('f3',32),'hex'),NULL,decode(repeat('d3',32),'hex'),NULL,'0123456789abcdef','00000000-0000-0000-0000-000000000131',180,3600)")" == 'forbidden' ]] \
  || fail 'invalid administrator bearer reserved a panic-disconnect request'
[[ "$(control_psql --dbname="$database_name" --tuples-only --no-align \
  --command="SELECT (SELECT count(*) FROM public.api_operation_journal WHERE id='00000000-0000-0000-0000-000000000127' AND kind='admin.panic_disconnect' AND status='pending' AND payload='{\"reason\":\"administrator request\"}'::jsonb)=1 AND (SELECT count(*) FROM public.audit_log WHERE operation_id='00000000-0000-0000-0000-000000000127' AND action='api.operation.transition' AND details->>'phase'='requested')=1 AND (SELECT count(*) FROM public.api_idempotency_records WHERE request_id='00000000-0000-0000-0000-000000000126' AND state='completed' AND response_status=202)=1")" == 't' ]] \
  || fail 'panic-disconnect command did not atomically persist fixed operation, audit and replay'
psql_as "$migrator_role" "$migrator_password" >/dev/null <<'PSQL'
UPDATE public.api_idempotency_records
   SET expires_at=created_at+INTERVAL '1 microsecond'
 WHERE request_id='00000000-0000-0000-0000-000000000126';
PSQL
psql_as "$command_role" "$command_password" --quiet >/dev/null <<'PSQL'
BEGIN;
DO $panic_rotation$
DECLARE replayed RECORD;
BEGIN
    SELECT * INTO replayed FROM public.northstar_admin_panic_disconnect_admit(
        '00000000-0000-0000-0000-000000000012',0,
        decode(repeat('c1',32),'hex'),decode(repeat('e2',32),'hex'),
        decode(repeat('e1',32),'hex'),decode(repeat('f2',32),'hex'),
        decode(repeat('f1',32),'hex'),decode(repeat('d2',32),'hex'),
        decode(repeat('d1',32),'hex'),'fedcba9876543210',
        '00000000-0000-0000-0000-000000000132',180,3600
    );
    IF replayed.outcome<>'replay' OR NOT replayed.needs_rotation OR
       replayed.request_id<>'00000000-0000-0000-0000-000000000126'::uuid THEN
        RAISE EXCEPTION 'expired pending panic-disconnect replay was not retained';
    END IF;
    IF public.northstar_admin_panic_disconnect_rekey(
        replayed.record_id,'00000000-0000-0000-0000-000000000012',1,
        decode(repeat('c1',32),'hex'),replayed.stored_scope_hash,
        replayed.stored_fingerprint,decode(repeat('e2',32),'hex'),
        decode(repeat('f2',32),'hex'),decode(repeat('d2',32),'hex'),
        'fedcba9876543210',decode(repeat('07',12),'hex'),
        decode(repeat('08',32),'hex')
    ) THEN
        RAISE EXCEPTION 'stale generation rekeyed panic-disconnect replay';
    END IF;
    IF NOT public.northstar_admin_panic_disconnect_rekey(
        replayed.record_id,'00000000-0000-0000-0000-000000000012',0,
        decode(repeat('c1',32),'hex'),replayed.stored_scope_hash,
        replayed.stored_fingerprint,decode(repeat('e2',32),'hex'),
        decode(repeat('f2',32),'hex'),decode(repeat('d2',32),'hex'),
        'fedcba9876543210',decode(repeat('07',12),'hex'),
        decode(repeat('08',32),'hex')
    ) THEN
        RAISE EXCEPTION 'authorized panic-disconnect replay rekey was rejected';
    END IF;
END;
$panic_rotation$;
COMMIT;
PSQL
[[ "$(psql_as "$command_role" "$command_password" --tuples-only --no-align \
  --command="SELECT outcome || ':' || needs_rotation::text || ':' || response_key_id FROM public.northstar_admin_panic_disconnect_admit('00000000-0000-0000-0000-000000000012',0,decode(repeat('c1',32),'hex'),decode(repeat('e2',32),'hex'),decode(repeat('e1',32),'hex'),decode(repeat('f2',32),'hex'),decode(repeat('f1',32),'hex'),decode(repeat('d2',32),'hex'),decode(repeat('d1',32),'hex'),'fedcba9876543210','00000000-0000-0000-0000-000000000133',180,3600)")" == 'replay:false:fedcba9876543210' ]] \
  || fail 'panic-disconnect replay rotation did not survive a new transaction'
psql_as "$migrator_role" "$migrator_password" >/dev/null <<'PSQL'
DELETE FROM public.api_operation_journal WHERE id='00000000-0000-0000-0000-000000000127';
DELETE FROM public.api_idempotency_records WHERE request_id='00000000-0000-0000-0000-000000000126';
PSQL

# Registration changes one fixed setting and records its audit and encrypted
# 200 replay in the same command-role transaction.
psql_as "$command_role" "$command_password" --quiet >/dev/null <<'PSQL'
BEGIN;
DO $registration_command$
DECLARE admitted RECORD; replayed RECORD; conflict RECORD;
BEGIN
    SELECT * INTO admitted FROM public.northstar_admin_registration_admit(
        '00000000-0000-0000-0000-000000000012',0,
        decode(repeat('c1',32),'hex'),decode(repeat('91',32),'hex'),NULL,
        decode(repeat('92',32),'hex'),NULL,decode(repeat('93',32),'hex'),NULL,
        '0123456789abcdef','00000000-0000-0000-0000-000000000136',180,3600
    );
    IF admitted.outcome<>'acquired' OR admitted.record_id IS NULL OR
       admitted.lease_token IS NULL THEN
        RAISE EXCEPTION 'registration command did not reserve a request';
    END IF;
    IF NOT public.northstar_admin_registration_commit(
        admitted.record_id,admitted.lease_token,
        '00000000-0000-0000-0000-000000000012',0,
        decode(repeat('c1',32),'hex'),FALSE,
        '0123456789abcdef',decode(repeat('09',12),'hex'),
        decode(repeat('0a',32),'hex'),3600
    ) THEN
        RAISE EXCEPTION 'registration setting and replay did not commit';
    END IF;
    SELECT * INTO replayed FROM public.northstar_admin_registration_admit(
        '00000000-0000-0000-0000-000000000012',0,
        decode(repeat('c1',32),'hex'),decode(repeat('91',32),'hex'),NULL,
        decode(repeat('92',32),'hex'),NULL,decode(repeat('93',32),'hex'),NULL,
        '0123456789abcdef','00000000-0000-0000-0000-000000000137',180,3600
    );
    IF replayed.outcome<>'replay' OR replayed.request_id<>admitted.request_id
       OR replayed.response_status<>200 OR
       replayed.response_ciphertext<>decode(repeat('0a',32),'hex') THEN
        RAISE EXCEPTION 'registration command lost its 200 replay';
    END IF;
    SELECT * INTO conflict FROM public.northstar_admin_tls_reload_admit(
        '00000000-0000-0000-0000-000000000012',0,
        decode(repeat('c1',32),'hex'),decode(repeat('91',32),'hex'),NULL,
        decode(repeat('92',32),'hex'),NULL,decode(repeat('93',32),'hex'),NULL,
        '0123456789abcdef','00000000-0000-0000-0000-000000000138',180,3600
    );
    IF conflict.outcome<>'idempotency_conflict' THEN
        RAISE EXCEPTION 'registration replay crossed the TLS command boundary';
    END IF;
END;
$registration_command$;
COMMIT;
PSQL
[[ "$(psql_as "$command_role" "$command_password" --tuples-only --no-align \
  --command="SELECT outcome FROM public.northstar_admin_registration_admit('00000000-0000-0000-0000-000000000012',1,decode(repeat('c1',32),'hex'),decode(repeat('94',32),'hex'),NULL,decode(repeat('95',32),'hex'),NULL,decode(repeat('96',32),'hex'),NULL,'0123456789abcdef','00000000-0000-0000-0000-000000000139',180,3600)")" == 'forbidden' ]] \
  || fail 'stale administrator generation reserved a registration command'
[[ "$(psql_as "$command_role" "$command_password" --tuples-only --no-align \
  --command="SELECT outcome FROM public.northstar_admin_registration_admit('00000000-0000-0000-0000-000000000012',0,decode(repeat('c2',32),'hex'),decode(repeat('94',32),'hex'),NULL,decode(repeat('95',32),'hex'),NULL,decode(repeat('96',32),'hex'),NULL,'0123456789abcdef','00000000-0000-0000-0000-000000000139',180,3600)")" == 'forbidden' ]] \
  || fail 'invalid administrator bearer reserved a registration command'
[[ "$(control_psql --dbname="$database_name" --tuples-only --no-align \
  --command="SELECT (SELECT enabled FROM public.admin_runtime_settings WHERE key='registration_closed') AND (SELECT count(*) FROM public.audit_log WHERE request_id='00000000-0000-0000-0000-000000000136' AND action='admin.runtime_setting.set' AND target='registration_closed' AND details->>'enabled'='true')=1 AND (SELECT count(*) FROM public.api_idempotency_records WHERE request_id='00000000-0000-0000-0000-000000000136' AND state='completed' AND response_status=200)=1")" == 't' ]] \
  || fail 'registration command did not atomically persist setting, audit and 200 replay'
psql_as "$command_role" "$command_password" --quiet >/dev/null <<'PSQL'
BEGIN;
DO $registration_rotation$
DECLARE replayed RECORD;
BEGIN
    SELECT * INTO replayed FROM public.northstar_admin_registration_admit(
        '00000000-0000-0000-0000-000000000012',0,
        decode(repeat('c1',32),'hex'),decode(repeat('97',32),'hex'),
        decode(repeat('91',32),'hex'),decode(repeat('98',32),'hex'),
        decode(repeat('92',32),'hex'),decode(repeat('99',32),'hex'),
        decode(repeat('93',32),'hex'),'fedcba9876543210',
        '00000000-0000-0000-0000-000000000140',180,3600
    );
    IF replayed.outcome<>'replay' OR NOT replayed.needs_rotation OR
       replayed.response_status<>200 OR
       replayed.request_id<>'00000000-0000-0000-0000-000000000136'::uuid THEN
        RAISE EXCEPTION 'registration replay did not request key rotation';
    END IF;
    IF public.northstar_admin_registration_rekey(
        replayed.record_id,'00000000-0000-0000-0000-000000000012',1,
        decode(repeat('c1',32),'hex'),replayed.stored_scope_hash,
        replayed.stored_fingerprint,decode(repeat('97',32),'hex'),
        decode(repeat('98',32),'hex'),decode(repeat('99',32),'hex'),
        'fedcba9876543210',decode(repeat('0b',12),'hex'),
        decode(repeat('0c',32),'hex')
    ) THEN
        RAISE EXCEPTION 'stale generation rekeyed registration replay';
    END IF;
    IF NOT public.northstar_admin_registration_rekey(
        replayed.record_id,'00000000-0000-0000-0000-000000000012',0,
        decode(repeat('c1',32),'hex'),replayed.stored_scope_hash,
        replayed.stored_fingerprint,decode(repeat('97',32),'hex'),
        decode(repeat('98',32),'hex'),decode(repeat('99',32),'hex'),
        'fedcba9876543210',decode(repeat('0b',12),'hex'),
        decode(repeat('0c',32),'hex')
    ) THEN
        RAISE EXCEPTION 'authorized registration replay rekey was rejected';
    END IF;
END;
$registration_rotation$;
COMMIT;
PSQL
[[ "$(psql_as "$command_role" "$command_password" --tuples-only --no-align \
  --command="SELECT outcome || ':' || needs_rotation::text || ':' || response_status::text || ':' || response_key_id FROM public.northstar_admin_registration_admit('00000000-0000-0000-0000-000000000012',0,decode(repeat('c1',32),'hex'),decode(repeat('97',32),'hex'),decode(repeat('91',32),'hex'),decode(repeat('98',32),'hex'),decode(repeat('92',32),'hex'),decode(repeat('99',32),'hex'),decode(repeat('93',32),'hex'),'fedcba9876543210','00000000-0000-0000-0000-000000000141',180,3600)")" == 'replay:false:200:fedcba9876543210' ]] \
  || fail 'registration 200 replay rotation did not survive a new transaction'
[[ "$(control_psql --dbname="$database_name" --tuples-only --no-align \
  --command="SELECT (SELECT enabled FROM public.admin_runtime_settings WHERE key='registration_closed') AND (SELECT count(*) FROM public.audit_log WHERE request_id='00000000-0000-0000-0000-000000000136' AND action='admin.runtime_setting.set')=1")" == 't' ]] \
  || fail 'registration replay rotation changed the durable setting or duplicated its audit'
psql_as "$migrator_role" "$migrator_password" >/dev/null <<'PSQL'
DELETE FROM public.api_idempotency_records WHERE request_id='00000000-0000-0000-0000-000000000136';
PSQL

# A legacy or partially recovered snapshot may have no stored peer address.
# Under exact/subnet policy that absence must fail closed rather than acting as
# a wildcard.  Two independent rows avoid one buggy claim masking the second
# policy behind an already-held claim token. A third, active row exercises the
# SQL capability's snapshot-size boundary without relying on Rust validation.
psql_as "$migrator_role" "$migrator_password" >/dev/null <<'PSQL'
INSERT INTO public.sm_resume_sessions(
  id,token_hash,user_id,auth_generation,full_jid,resource,connection_id,
  resume_timeout_seconds,resumable,peer_ip,live_lease_until,expires_at
) VALUES
  ('00000000-0000-0000-0000-000000000050',decode(repeat('a1',32),'hex'),
   '00000000-0000-0000-0000-000000000012',0,
   'role-ci-admin@ci.northstar.invalid/null-ip-exact','null-ip-exact',
   '00000000-0000-0000-0000-000000000051',300,TRUE,NULL,
   clock_timestamp()-INTERVAL '1 second',clock_timestamp()+INTERVAL '5 minutes'),
  ('00000000-0000-0000-0000-000000000052',decode(repeat('a2',32),'hex'),
   '00000000-0000-0000-0000-000000000012',0,
   'role-ci-admin@ci.northstar.invalid/null-ip-subnet','null-ip-subnet',
   '00000000-0000-0000-0000-000000000053',300,TRUE,NULL,
   clock_timestamp()-INTERVAL '1 second',clock_timestamp()+INTERVAL '5 minutes'),
  ('00000000-0000-0000-0000-000000000056',decode(repeat('a3',32),'hex'),
   '00000000-0000-0000-0000-000000000012',0,
   'role-ci-admin@ci.northstar.invalid/snapshot-bounds','snapshot-bounds',
   '00000000-0000-0000-0000-000000000057',300,FALSE,
   '198.51.100.20'::pg_catalog.inet,
   clock_timestamp()+INTERVAL '5 minutes',clock_timestamp()+INTERVAL '5 minutes'),
  ('00000000-0000-0000-0000-000000000058',decode(repeat('a5',32),'hex'),
   '00000000-0000-0000-0000-000000000012',0,
   'role-ci-admin@ci.northstar.invalid/legacy-null-device','legacy-null-device',
   '00000000-0000-0000-0000-000000000059',300,TRUE,
   '198.51.100.22'::pg_catalog.inet,
   clock_timestamp()-INTERVAL '1 second',clock_timestamp()+INTERVAL '5 minutes');
INSERT INTO public.sm_resume_sessions(
  id,token_hash,user_id,auth_generation,full_jid,resource,connection_id,
  resume_timeout_seconds,resumable,peer_ip,user_agent_id,
  live_lease_until,expires_at
) VALUES (
  '00000000-0000-0000-0000-000000000064',decode(repeat('a6',32),'hex'),
  '00000000-0000-0000-0000-000000000012',0,
  'role-ci-admin@ci.northstar.invalid/bound-device','bound-device',
  '00000000-0000-0000-0000-000000000065',300,TRUE,
  '198.51.100.23'::pg_catalog.inet,
  '00000000-0000-0000-0000-000000000066'::pg_catalog.uuid,
  clock_timestamp()-INTERVAL '1 second',clock_timestamp()+INTERVAL '5 minutes'
);
PSQL
stored_null_ip_claims_rejected=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align <<'PSQL'
WITH outcomes AS (
  SELECT status FROM public.northstar_sm_claim(
    decode(repeat('a1',32),'hex'),
    '00000000-0000-0000-0000-000000000012',
    '198.51.100.10'::pg_catalog.inet,NULL,'exact',FALSE,
    '00000000-0000-0000-0000-000000000054',30
  )
  UNION ALL
  SELECT status FROM public.northstar_sm_claim(
    decode(repeat('a2',32),'hex'),
    '00000000-0000-0000-0000-000000000012',
    '198.51.100.11'::pg_catalog.inet,NULL,'subnet',FALSE,
    '00000000-0000-0000-0000-000000000055',30
  )
)
SELECT pg_catalog.count(*)=2 AND pg_catalog.bool_and(status='rejected')
  FROM outcomes;
PSQL
)
[[ "$stored_null_ip_claims_rejected" == 't' ]] \
  || fail 'SM exact/subnet policy accepted a snapshot with NULL stored peer_ip'

legacy_null_device_status=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align --command="
    SELECT status FROM public.northstar_sm_claim(
      decode(repeat('a5',32),'hex'),
      '00000000-0000-0000-0000-000000000012',NULL::pg_catalog.inet,
      '00000000-0000-0000-0000-000000000062','none',TRUE,
      '00000000-0000-0000-0000-000000000063',30
    )")
[[ "$legacy_null_device_status" == 'rejected' ]] \
  || fail 'SM strict same-device policy accepted a legacy NULL stored device ID'

null_claimant_device_status=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align --command="
    SELECT status FROM public.northstar_sm_claim(
      decode(repeat('a6',32),'hex'),
      '00000000-0000-0000-0000-000000000012',NULL::pg_catalog.inet,
      NULL::pg_catalog.uuid,'none',TRUE,
      '00000000-0000-0000-0000-000000000067',30
    )")
[[ "$null_claimant_device_status" == 'rejected' ]] \
  || fail 'SM strict same-device policy accepted a NULL claimant device ID'

legacy_compatibility_status=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align --command="
    SELECT status FROM public.northstar_sm_claim(
      decode(repeat('a5',32),'hex'),
      '00000000-0000-0000-0000-000000000012',NULL::pg_catalog.inet,
      NULL::pg_catalog.uuid,'none',FALSE,
      '00000000-0000-0000-0000-000000000068',30
    )")
[[ "$legacy_compatibility_status" == 'claimed' ]] \
  || fail 'SM compatibility mode rejected a legacy NULL stored device ID'

expect_sqlstate "$runtime_role" "$runtime_password" '22023' \
  'runtime SM create capability oversized joined-room snapshot' \
  "SELECT public.northstar_sm_create(
     '00000000-0000-0000-0000-000000000060',decode(repeat('a4',32),'hex'),
     '00000000-0000-0000-0000-000000000012',0,
     'role-ci-admin@ci.northstar.invalid/oversized-create','oversized-create',
     'ci.northstar.invalid','00000000-0000-0000-0000-000000000061',
     300,0,0,0,FALSE,FALSE,0::pg_catalog.int2,FALSE,FALSE,NULL,FALSE,
     '198.51.100.21'::pg_catalog.inet,NULL,
     (SELECT pg_catalog.jsonb_agg('{}'::pg_catalog.jsonb)
        FROM pg_catalog.generate_series(1,257)),
     '[]'::pg_catalog.jsonb,NULL,300,300)"

oversized_snapshot_updates=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align <<'PSQL'
SELECT NOT public.northstar_sm_update_snapshot(
  '00000000-0000-0000-0000-000000000056',
  '00000000-0000-0000-0000-000000000057',0,0,0,FALSE,FALSE,0::pg_catalog.int2,
  FALSE,FALSE,NULL,FALSE,'198.51.100.20'::pg_catalog.inet,NULL,
  (SELECT pg_catalog.jsonb_agg('{}'::pg_catalog.jsonb)
     FROM pg_catalog.generate_series(1,257)),
  '[]'::pg_catalog.jsonb,NULL,FALSE,300,300
);
SELECT NOT public.northstar_sm_update_snapshot(
  '00000000-0000-0000-0000-000000000056',
  '00000000-0000-0000-0000-000000000057',0,0,0,FALSE,FALSE,0::pg_catalog.int2,
  FALSE,FALSE,NULL,FALSE,'198.51.100.20'::pg_catalog.inet,NULL,
  '[]'::pg_catalog.jsonb,
  (SELECT pg_catalog.jsonb_agg('"room@example.invalid"'::pg_catalog.jsonb)
     FROM pg_catalog.generate_series(1,1025)),
  NULL,FALSE,300,300
);
SELECT NOT public.northstar_sm_update_snapshot(
  '00000000-0000-0000-0000-000000000056',
  '00000000-0000-0000-0000-000000000057',0,0,0,FALSE,FALSE,0::pg_catalog.int2,
  FALSE,FALSE,NULL,FALSE,'198.51.100.20'::pg_catalog.inet,NULL,
  '[]'::pg_catalog.jsonb,'[]'::pg_catalog.jsonb,
  pg_catalog.repeat('x',1048577),FALSE,300,300
);
SELECT joined_rooms='[]'::pg_catalog.jsonb
   AND directed_presence='[]'::pg_catalog.jsonb
   AND last_presence IS NULL
  FROM public.sm_resume_sessions
 WHERE id='00000000-0000-0000-0000-000000000056';
PSQL
)
[[ "$oversized_snapshot_updates" == $'t\nt\nt\nt' ]] \
  || fail 'runtime SM snapshot capability accepted or persisted oversized state'
psql_as "$migrator_role" "$migrator_password" --command="
  DELETE FROM public.sm_resume_sessions
   WHERE id IN(
     '00000000-0000-0000-0000-000000000050',
     '00000000-0000-0000-0000-000000000052',
     '00000000-0000-0000-0000-000000000056',
     '00000000-0000-0000-0000-000000000058'
   )" >/dev/null

# The runtime watcher can only advance a migrator/typed-command-created row at
# its database-clock deadline.  It cannot retain UPDATE on the control table.
psql_as "$migrator_role" "$migrator_password" >/dev/null <<'PSQL'
INSERT INTO public.admin_service_control(
  singleton,generation,action,status,execute_at,expires_at,
  requested_by,requested_generation
) VALUES(
  TRUE,'00000000-0000-0000-0000-000000000041','restart','scheduled',
  clock_timestamp()-INTERVAL '1 second',clock_timestamp()+INTERVAL '5 minutes',
  '00000000-0000-0000-0000-000000000012',0
);
PSQL
[[ "$(psql_as "$runtime_role" "$runtime_password" --tuples-only --no-align \
  --command="SELECT action='restart' AND fired_at IS NOT NULL FROM public.northstar_admin_service_control_poll()")" == 't' ]] \
  || fail 'typed runtime service-control poll did not atomically fire a due generation'
psql_as "$migrator_role" "$migrator_password" \
  --command="DELETE FROM public.admin_service_control WHERE generation='00000000-0000-0000-0000-000000000041'" \
  >/dev/null

# Migration 0240: an XEP-0133 command session needs the stream credential the
# authentication login issued for a live lease of the owner's full JID. The
# fixture plays the stream: the migrator writes the lease, and the auth login
# records the credential digest.
issue_ci_stream_credential() {
  local user_id=$1 full_jid=$2 generation=$3 credential=$4 connection_id
  connection_id=$(psql_as "$migrator_role" "$migrator_password" --tuples-only --no-align \
    --command="INSERT INTO public.deployment_session_leases(lease_id,connection_id,user_id,full_jid,lease_until) VALUES(pg_catalog.gen_random_uuid(),pg_catalog.gen_random_uuid(),'${user_id}','${full_jid}',clock_timestamp()+INTERVAL '10 minutes') ON CONFLICT (full_jid) DO UPDATE SET lease_until=EXCLUDED.lease_until RETURNING connection_id" | head -n 1)
  [[ "$connection_id" =~ ^[0-9a-f-]{36}$ ]] || fail 'the role CI stream lease was not written'
  [[ "$(psql_as "$auth_role" "$auth_password" --tuples-only --no-align \
    --command="SELECT public.northstar_stream_credential_issue('${connection_id}','${user_id}','${full_jid}',${generation},pg_catalog.sha256(pg_catalog.convert_to('${credential}','UTF8')))")" == 't' ]] \
    || fail 'the authentication login could not issue a stream credential'
}
# Migration 0249: role CI's remote actors (`@remote.invalid`) present the
# peer-domain credential the authentication login issued for one S2S
# connection that verified remote.invalid. Issuing it again on the live lease
# renews it, and after a lapse starts a new lease.
issue_ci_remote_peer() {
  [[ "$(psql_as "$auth_role" "$auth_password" --tuples-only --no-align \
    --command="SELECT public.northstar_peer_credential_issue('00000000-0000-4000-8000-0000000000ee','s2s','role-ci','remote.invalid','dialback',pg_catalog.sha256(pg_catalog.convert_to('RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo','UTF8')),600) IS NOT NULL")" == 't' ]] \
    || fail 'the authentication login could not issue the role CI remote peer credential'
}
console_credential='SSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSSS'
issue_ci_stream_credential '00000000-0000-0000-0000-000000000012' \
  'role-ci-admin@ci.northstar.invalid/console' 0 "$console_credential"
command_bearer='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
command_claim='BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB'
[[ "$(psql_as "$command_role" "$command_password" --tuples-only --no-align \
  --command="SELECT public.northstar_admin_command_create_session('00000000-0000-0000-0000-000000000020','${command_bearer}','00000000-0000-0000-0000-000000000012','role-ci-admin','role-ci-admin@ci.northstar.invalid/console','ci.northstar.invalid',0,'http://jabber.org/protocol/admin#add-user','form','${console_credential}')")" == 't' ]] \
  || fail 'command issuer could not create the bounded XEP-0133 session'
[[ "$(psql_as "$command_role" "$command_password" --tuples-only --no-align \
  --command="SELECT outcome FROM public.northstar_admin_command_begin_execution('${command_bearer}','${command_claim}','00000000-0000-0000-0000-000000000021','00000000-0000-0000-0000-000000000012','role-ci-admin','role-ci-admin@ci.northstar.invalid/console',0,'http://jabber.org/protocol/admin#add-user',decode(repeat('ab',32),'hex'))")" == 'started' ]] \
  || fail 'command issuer could not mint the exact bound execution claim'
non_admin_created=$(psql_as "$runtime_role" "$runtime_password" \
  --tuples-only --no-align <<'PSQL'
SELECT public.northstar_admin_command_create_user(
  repeat('B',64),'00000000-0000-0000-0000-000000000012','role-ci-admin',0,
  'http://jabber.org/protocol/admin#add-user',decode(repeat('ab',32),'hex'),
  '00000000-0000-0000-0000-000000000013','role-ci-user',
  '$argon2id$northstar-ci-user-credential',
  decode(repeat('21',16),'hex'),4096,
  decode(repeat('22',32),'hex'),decode(repeat('23',32),'hex'),
  NULL,NULL,NULL,NULL,
  '<x xmlns="jabber:x:data" type="result"/>'
);
PSQL
)
[[ "$non_admin_created" == 'created' ]] \
  || fail 'reviewed administrative account-create command was unavailable'
[[ "$(psql_as "$command_role" "$command_password" --tuples-only --no-align \
  --command="SELECT outcome FROM public.northstar_admin_command_begin_execution('${command_bearer}','CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC','00000000-0000-0000-0000-000000000022','00000000-0000-0000-0000-000000000012','role-ci-admin','role-ci-admin@ci.northstar.invalid/console',0,'http://jabber.org/protocol/admin#add-user',decode(repeat('ab',32),'hex'))")" == 'completed' ]] \
  || fail 'completed XEP-0133 submission was not idempotently replayed'
[[ "$(psql_as "$runtime_role" "$runtime_password" --tuples-only --no-align \
  --command="SELECT public.northstar_admin_command_create_user(repeat('B',64),'00000000-0000-0000-0000-000000000012','role-ci-admin',0,'http://jabber.org/protocol/admin#add-user',decode(repeat('ab',32),'hex'),'00000000-0000-0000-0000-000000000023','claim-replay','\$argon2id\$claim-replay',decode(repeat('31',16),'hex'),4096,decode(repeat('32',32),'hex'),decode(repeat('33',32),'hex'),NULL,NULL,NULL,NULL,'<x/>')")" == 'unauthorized' ]] \
  || fail 'completed claim was replayable'
[[ "$(psql_as "$runtime_role" "$runtime_password" --tuples-only --no-align \
  --command="SELECT public.northstar_admin_command_create_user(repeat('Z',64),'00000000-0000-0000-0000-000000000012','role-ci-admin',0,'http://jabber.org/protocol/admin#add-user',decode(repeat('ab',32),'hex'),'00000000-0000-0000-0000-000000000024','fake-claim','\$argon2id\$fake-claim',decode(repeat('41',16),'hex'),4096,decode(repeat('42',32),'hex'),decode(repeat('43',32),'hex'),NULL,NULL,NULL,NULL,'<x/>')")" == 'unauthorized' ]] \
  || fail 'forged claim token was accepted'
[[ "$(psql_as "$runtime_role" "$runtime_password" --tuples-only --no-align \
  --command="SELECT public.northstar_admin_command_create_user(repeat('B',64),'00000000-0000-0000-0000-000000000012','role-ci-admin',0,'http://jabber.org/protocol/admin#add-user',decode(repeat('cd',32),'hex'),'00000000-0000-0000-0000-000000000025','cross-target','\$argon2id\$cross-target',decode(repeat('51',16),'hex'),4096,decode(repeat('52',32),'hex'),decode(repeat('53',32),'hex'),NULL,NULL,NULL,NULL,'<x/>')")" == 'unauthorized' ]] \
  || fail 'cross-target claim substitution was accepted'
[[ "$(psql_as "$runtime_role" "$runtime_password" --tuples-only --no-align \
  --command="SELECT public.northstar_admin_command_set_service_message(repeat('B',64),'00000000-0000-0000-0000-000000000012','role-ci-admin',0,'http://jabber.org/protocol/admin#set-motd',decode(repeat('ab',32),'hex'),'motd','forbidden','<x/>')")" == 'f' ]] \
  || fail 'cross-command claim substitution was accepted'

# Mint a generation-0 claim now; the concurrent password fence below advances
# the actor to generation 1 and must make this otherwise-valid claim unusable.
stale_bearer='DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD'
stale_claim='EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE'
[[ "$(psql_as "$command_role" "$command_password" --tuples-only --no-align \
  --command="SELECT public.northstar_admin_command_create_session('00000000-0000-0000-0000-000000000026','${stale_bearer}','00000000-0000-0000-0000-000000000012','role-ci-admin','role-ci-admin@ci.northstar.invalid/console','ci.northstar.invalid',0,'http://jabber.org/protocol/admin#announce','form','${console_credential}')")" == 't' ]]
[[ "$(psql_as "$command_role" "$command_password" --tuples-only --no-align \
  --command="SELECT outcome FROM public.northstar_admin_command_begin_execution('${stale_bearer}','${stale_claim}','00000000-0000-0000-0000-000000000027','00000000-0000-0000-0000-000000000012','role-ci-admin','role-ci-admin@ci.northstar.invalid/console',0,'http://jabber.org/protocol/admin#announce',decode(repeat('de',32),'hex'))")" == 'started' ]]
# Migration 0239: the bearer digest must first be granted by the separate
# authentication login; runtime then consumes that one-time grant.
bearer_grant=$(psql_as "$auth_role" "$auth_password" --tuples-only --no-align \
  --command="SELECT public.northstar_auth_grant_issue('api_session','00000000-0000-0000-0000-000000000013',0,decode(repeat('24',32),'hex'))")
[[ "$bearer_grant" =~ ^[0-9a-f-]{36}$ ]] \
  || fail 'the authentication login could not grant an API session digest'
[[ "$(psql_as "$runtime_role" "$runtime_password" --tuples-only --no-align \
  --command="SELECT public.northstar_api_session_create('00000000-0000-0000-0000-000000000014','00000000-0000-0000-0000-000000000013',0,decode(repeat('24',32),'hex'),1,NULL,'${bearer_grant}') IS NOT NULL")" == 't' ]] \
  || fail 'runtime could not create a bearer through the 0239 capability'

# Migration 0239: only the separate authentication login issues the one-time
# grants that API session creation, FAST issuance and SCRAM login upgrades
# consume. Runtime cannot issue, read or consume a grant itself, cannot change
# a password, and cannot store authentication material without a grant.
auth_issuance_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.has_function_privilege('northstar_auth',
         'public.northstar_auth_grant_issue(text,uuid,int8,bytea)','EXECUTE')
   AND pg_catalog.has_function_privilege('northstar_auth',
         'public.northstar_user_change_password_stream(uuid,int8,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea)','EXECUTE')
   AND NOT EXISTS (
     SELECT 1 FROM pg_catalog.unnest(ARRAY[
       'northstar_runtime','northstar_storage','northstar_commands','northstar_backup'
     ]::pg_catalog.text[]) AS workload(name)
      WHERE pg_catalog.has_function_privilege(workload.name,
              'public.northstar_auth_grant_issue(text,uuid,int8,bytea)','EXECUTE')
         OR pg_catalog.has_function_privilege(workload.name,
              'public.northstar_auth_grant_consume(uuid,text,uuid,int8,bytea)','EXECUTE')
         OR pg_catalog.has_function_privilege(workload.name,
              'public.northstar_user_change_password_stream(uuid,int8,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea)','EXECUTE')
   )
   AND NOT pg_catalog.has_function_privilege('northstar_auth',
         'public.northstar_auth_grant_consume(uuid,text,uuid,int8,bytea)','EXECUTE')
   AND pg_catalog.has_function_privilege('northstar_runtime',
         'public.northstar_api_session_create(uuid,uuid,int8,bytea,int4,uuid,uuid)','EXECUTE')
   AND pg_catalog.has_function_privilege('northstar_runtime',
         'public.northstar_user_apply_login(uuid,text,int8,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,uuid)','EXECUTE')
   AND NOT pg_catalog.has_function_privilege('northstar_auth',
         'public.northstar_api_session_create(uuid,uuid,int8,bytea,int4,uuid,uuid)','EXECUTE')
   AND pg_catalog.to_regprocedure('public.northstar_api_session_create(uuid,uuid,int8,bytea,int4,uuid)') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_fast_issue(uuid,uuid,uuid,text,bytea,bytea,int8,int4,int4,timestamptz,timestamptz)') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_user_apply_login(uuid,text,int8,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea)') IS NULL
   AND NOT EXISTS (
     SELECT 1 FROM pg_catalog.aclexplode(
       (SELECT relacl FROM pg_catalog.pg_class
         WHERE oid='public.auth_issuance_grants'::pg_catalog.regclass)) AS acl
      WHERE acl.grantee=0 OR pg_catalog.pg_get_userbyid(acl.grantee) IN (
        'northstar_runtime','northstar_storage','northstar_commands','northstar_auth'))
   AND NOT pg_catalog.has_table_privilege('northstar_auth','public.users','SELECT');
PSQL
)
[[ "$auth_issuance_acl_ok" == 't' ]] \
  || fail '0239 authentication issuance capabilities are not exactly partitioned'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime authentication grant issuance' \
  "SELECT public.northstar_auth_grant_issue('api_session','00000000-0000-0000-0000-000000000013',0,decode(repeat('25',32),'hex'))"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime authentication grant consumption' \
  "SELECT public.northstar_auth_grant_consume(pg_catalog.gen_random_uuid(),'api_session','00000000-0000-0000-0000-000000000013',0,decode(repeat('25',32),'hex'))"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw authentication grant read' \
  'SELECT 1 FROM public.auth_issuance_grants LIMIT 1'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw authentication grant insert' \
  "INSERT INTO public.auth_issuance_grants(id,purpose,user_id,auth_generation,material_digest,expires_at) VALUES (pg_catalog.gen_random_uuid(),'api_session','00000000-0000-0000-0000-000000000013',0,decode(repeat('25',32),'hex'),pg_catalog.now()+INTERVAL '1 minute')"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime password change' \
  "SELECT public.northstar_user_change_password_stream('00000000-0000-0000-0000-000000000013',0,'\$argon2id\$northstar-ci-runtime-forged',decode(repeat('51',16),'hex'),4096,decode(repeat('52',32),'hex'),decode(repeat('53',32),'hex'),NULL,NULL,NULL,NULL)"
expect_insufficient_privilege "$auth_role" "$auth_password" \
  'auth raw account read' \
  'SELECT 1 FROM public.users LIMIT 1'
expect_insufficient_privilege "$auth_role" "$auth_password" \
  'auth API session creation' \
  "SELECT public.northstar_api_session_create(pg_catalog.gen_random_uuid(),'00000000-0000-0000-0000-000000000013',0,decode(repeat('25',32),'hex'),1,NULL,NULL)"
# Runtime cannot create an API session or issue a FAST token with no grant,
# a forged grant, a grant for other material, or a grant already consumed.
[[ "$(psql_as "$runtime_role" "$runtime_password" --tuples-only --no-align <<'PSQL'
SELECT public.northstar_api_session_create(
         pg_catalog.gen_random_uuid(),'00000000-0000-0000-0000-000000000013',0,
         decode(repeat('25',32),'hex'),1,NULL,NULL) IS NULL
   AND public.northstar_api_session_create(
         pg_catalog.gen_random_uuid(),'00000000-0000-0000-0000-000000000013',0,
         decode(repeat('25',32),'hex'),1,NULL,pg_catalog.gen_random_uuid()) IS NULL
   AND public.northstar_fast_issue(
         pg_catalog.gen_random_uuid(),'00000000-0000-0000-0000-000000000013',
         pg_catalog.gen_random_uuid(),'HT-SHA-256-NONE',
         decode(repeat('26',32),'hex'),decode(repeat('27',32),'hex'),0,30,90,NULL,NULL,
         pg_catalog.gen_random_uuid()) IS NULL
   AND NOT EXISTS (SELECT 1 FROM public.api_sessions
                    WHERE token_hash=decode(repeat('25',32),'hex'));
PSQL
)" == 't' ]] || fail 'runtime stored authentication material without an authentication grant'
mismatched_grant=$(psql_as "$auth_role" "$auth_password" --tuples-only --no-align \
  --command="SELECT public.northstar_auth_grant_issue('api_session','00000000-0000-0000-0000-000000000013',0,decode(repeat('28',32),'hex'))")
[[ "$mismatched_grant" =~ ^[0-9a-f-]{36}$ ]] || fail 'the authentication login could not issue a grant'
[[ "$(psql_as "$runtime_role" "$runtime_password" --tuples-only --no-align \
  --command="SELECT public.northstar_api_session_create(pg_catalog.gen_random_uuid(),'00000000-0000-0000-0000-000000000013',0,decode(repeat('29',32),'hex'),1,NULL,'${mismatched_grant}') IS NULL AND public.northstar_fast_issue(pg_catalog.gen_random_uuid(),'00000000-0000-0000-0000-000000000013',pg_catalog.gen_random_uuid(),'HT-SHA-256-NONE',decode(repeat('28',32),'hex'),decode(repeat('27',32),'hex'),0,30,90,NULL,NULL,'${mismatched_grant}') IS NULL")" == 't' ]] \
  || fail 'a grant for other material or another purpose was accepted'
[[ "$(psql_as "$runtime_role" "$runtime_password" --tuples-only --no-align \
  --command="SELECT public.northstar_api_session_create(pg_catalog.gen_random_uuid(),'00000000-0000-0000-0000-000000000013',0,decode(repeat('24',32),'hex'),1,NULL,'${bearer_grant}') IS NULL")" == 't' ]] \
  || fail 'a consumed authentication grant was accepted twice'
[[ "$(psql_as "$auth_role" "$auth_password" --tuples-only --no-align \
  --command="SELECT public.northstar_auth_grant_issue('api_session','00000000-0000-0000-0000-000000000013',7,decode(repeat('28',32),'hex')) IS NULL AND public.northstar_auth_grant_issue('api_session','00000000-0000-0000-0000-0000000000ff',0,decode(repeat('28',32),'hex')) IS NULL AND public.northstar_auth_grant_issue('forged','00000000-0000-0000-0000-000000000013',0,decode(repeat('28',32),'hex')) IS NULL")" == 't' ]] \
  || fail 'the authentication login granted for a stale generation, an unknown account or an unknown purpose'
# A SCRAM login upgrade without a grant for exactly that verifier set fails
# closed; with one, it is written once.
control_psql --dbname="$database_name" --quiet <<'PSQL' >/dev/null
INSERT INTO public.users(id,username,password_hash) VALUES
  ('00000000-0000-0000-0000-000000000039','role-ci-scram-upgrade','$argon2id$northstar-ci-scram-upgrade');
PSQL
scram_upgrade_sql="SELECT public.northstar_user_apply_login('00000000-0000-0000-0000-000000000039','\$argon2id\$northstar-ci-scram-upgrade',0,decode(repeat('61',16),'hex'),4096,decode(repeat('62',32),'hex'),decode(repeat('63',32),'hex'),NULL,NULL,NULL,NULL,"
set +e
scram_without_grant=$(PGPASSWORD="$runtime_password" psql --no-psqlrc --no-password \
  --set=ON_ERROR_STOP=1 --set=VERBOSITY=verbose \
  --host "$database_host" --port "$database_port" \
  --username "$runtime_role" --dbname "$database_name" \
  --command "${scram_upgrade_sql}pg_catalog.gen_random_uuid())" 2>&1)
scram_without_grant_status=$?
set -e
(( scram_without_grant_status != 0 )) && grep -Eq 'ERROR:[[:space:]]+28000:' <<<"$scram_without_grant" \
  || fail 'runtime replaced SCRAM verifiers without an authentication grant'
scram_grant=$(psql_as "$auth_role" "$auth_password" --tuples-only --no-align <<'PSQL'
SELECT public.northstar_auth_grant_issue('scram_upgrade','00000000-0000-0000-0000-000000000039',0,
  pg_catalog.sha256(pg_catalog.convert_to('northstar/scram-verifiers/v1','UTF8')
    || pg_catalog.int4send(16) || decode(repeat('61',16),'hex')
    || pg_catalog.int4send(4096)
    || pg_catalog.int4send(32) || decode(repeat('62',32),'hex')
    || pg_catalog.int4send(32) || decode(repeat('63',32),'hex')
    || '\x00'::bytea));
PSQL
)
[[ "$scram_grant" =~ ^[0-9a-f-]{36}$ ]] || fail 'the authentication login could not grant a SCRAM upgrade'
[[ "$(psql_as "$runtime_role" "$runtime_password" --tuples-only --no-align \
  --command="${scram_upgrade_sql}'${scram_grant}')")" == 't' ]] \
  || fail 'runtime could not apply a granted SCRAM upgrade'
[[ "$(control_psql --dbname="$database_name" --tuples-only --no-align \
  --command="SELECT scram_sha256_stored_key=decode(repeat('62',32),'hex') AND NOT EXISTS (SELECT 1 FROM public.auth_issuance_grants WHERE user_id='00000000-0000-0000-0000-000000000039') FROM public.users WHERE id='00000000-0000-0000-0000-000000000039'")" == 't' ]] \
  || fail 'a granted SCRAM upgrade was not written exactly once'
[[ "$(psql_as "$runtime_role" "$runtime_password" --tuples-only --no-align \
  --command="SELECT public.northstar_user_set_status_api('00000000-0000-0000-0000-000000000013',0,repeat('R',64),'00000000-0000-0000-0000-000000000013',NULL,TRUE)")" == '-2' ]] \
  || fail 'non-administrator promotion was not rejected by the command capability'
[[ "$(control_psql --dbname="$database_name" --tuples-only --no-align \
  --command="SELECT NOT is_admin FROM public.users WHERE id='00000000-0000-0000-0000-000000000013'")" == 't' ]] \
  || fail 'non-administrator promotion changed account authority'

# Two transactions racing the same observed generation must produce exactly
# one winner. This is the executable lost-update proof for password/SCRAM and
# auth-generation replacement: the loser observes a stale fence, never a
# second increment or a last-writer-wins credential overwrite.
generation_a="$runtime_dir/generation-a.out"
generation_b="$runtime_dir/generation-b.out"
psql_as "$auth_role" "$auth_password" --tuples-only --no-align \
  --command="SELECT public.northstar_user_change_password_stream('00000000-0000-0000-0000-000000000012',0,'\$argon2id\$northstar-ci-generation-a-credential',decode(repeat('31',16),'hex'),4096,decode(repeat('32',32),'hex'),decode(repeat('33',32),'hex'),NULL,NULL,NULL,NULL)" \
  >"$generation_a" &
generation_a_pid=$!
psql_as "$auth_role" "$auth_password" --tuples-only --no-align \
  --command="SELECT public.northstar_user_change_password_stream('00000000-0000-0000-0000-000000000012',0,'\$argon2id\$northstar-ci-generation-b-credential',decode(repeat('41',16),'hex'),4096,decode(repeat('42',32),'hex'),decode(repeat('43',32),'hex'),NULL,NULL,NULL,NULL)" \
  >"$generation_b" &
generation_b_pid=$!
wait "$generation_a_pid"
wait "$generation_b_pid"
generation_a_result=$(<"$generation_a")
generation_b_result=$(<"$generation_b")
[[ ( "$generation_a_result" == 't' && "$generation_b_result" == 'f' ) \
   || ( "$generation_a_result" == 'f' && "$generation_b_result" == 't' ) ]] \
  || fail 'concurrent auth-generation command did not produce one exact winner'
[[ "$(control_psql --dbname="$database_name" --tuples-only --no-align \
  --command="SELECT auth_generation=1 FROM public.users WHERE id='00000000-0000-0000-0000-000000000012'")" == 't' ]] \
  || fail 'concurrent auth-generation command lost or duplicated an update'
# Migration 0236: the role CI administrator's REST bearer is 64 'R'
# characters; the REST administrator capabilities find its session by the
# SHA-256 digest the runtime stores. The password changes above ended the
# administrator's earlier sessions.
psql_as "$migrator_role" "$migrator_password" >/dev/null <<'PSQL'
INSERT INTO public.api_sessions(id,user_id,token_hash,expires_at)
VALUES ('00000000-0000-0000-0000-000000000236',
        '00000000-0000-0000-0000-000000000012',
        pg_catalog.sha256(pg_catalog.convert_to(repeat('R',64),'UTF8')),
        clock_timestamp()+INTERVAL '1 day');
PSQL
[[ "$(psql_as "$command_role" "$command_password" --tuples-only --no-align \
  --command="SELECT outcome FROM public.northstar_admin_command_begin_execution('${command_bearer}','JJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJJ','00000000-0000-0000-0000-000000000032','00000000-0000-0000-0000-000000000012','role-ci-admin','role-ci-admin@ci.northstar.invalid/console',0,'http://jabber.org/protocol/admin#add-user',decode(repeat('ab',32),'hex'))")" == 'invalid' ]] \
  || fail 'old-generation completed command bearer replayed a cached result'
[[ "$(psql_as "$runtime_role" "$runtime_password" --tuples-only --no-align \
  --command="SELECT public.northstar_admin_command_record_announcement('${stale_claim}','00000000-0000-0000-0000-000000000012','role-ci-admin',0,'http://jabber.org/protocol/admin#announce',decode(repeat('de',32),'hex'),1,1,'<x/>')")" == 'f' ]] \
  || fail 'old-generation XEP-0133 claim survived credential rotation'

# The password change advanced the administrator to generation 1, which
# ended the generation-0 stream credential; the stream gets a new one.
[[ "$(psql_as "$command_role" "$command_password" --tuples-only --no-align \
  --command="SELECT public.northstar_admin_command_create_session('00000000-0000-0000-0000-000000000040','KKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKK','00000000-0000-0000-0000-000000000012','role-ci-admin','role-ci-admin@ci.northstar.invalid/console','ci.northstar.invalid',1,'http://jabber.org/protocol/admin#announce','form','${console_credential}')")" == 'f' ]] \
  || fail 'a stream credential survived the password change of its account'
console_credential='TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT'
issue_ci_stream_credential '00000000-0000-0000-0000-000000000012' \
  'role-ci-admin@ci.northstar.invalid/console' 1 "$console_credential"
expired_bearer='FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF'
expired_claim='GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG'
[[ "$(psql_as "$command_role" "$command_password" --tuples-only --no-align \
  --command="SELECT public.northstar_admin_command_create_session('00000000-0000-0000-0000-000000000028','${expired_bearer}','00000000-0000-0000-0000-000000000012','role-ci-admin','role-ci-admin@ci.northstar.invalid/console','ci.northstar.invalid',1,'http://jabber.org/protocol/admin#announce','form','${console_credential}')")" == 't' ]]
[[ "$(psql_as "$command_role" "$command_password" --tuples-only --no-align \
  --command="SELECT outcome FROM public.northstar_admin_command_begin_execution('${expired_bearer}','${expired_claim}','00000000-0000-0000-0000-000000000029','00000000-0000-0000-0000-000000000012','role-ci-admin','role-ci-admin@ci.northstar.invalid/console',1,'http://jabber.org/protocol/admin#announce',decode(repeat('ef',32),'hex'))")" == 'started' ]]
psql_as "$migrator_role" "$migrator_password" --command="UPDATE public.admin_command_sessions SET claim_expires_at=clock_timestamp()-INTERVAL '1 second' WHERE operation_id='00000000-0000-0000-0000-000000000029'" >/dev/null
[[ "$(psql_as "$runtime_role" "$runtime_password" --tuples-only --no-align \
  --command="SELECT public.northstar_admin_command_record_announcement('${expired_claim}','00000000-0000-0000-0000-000000000012','role-ci-admin',1,'http://jabber.org/protocol/admin#announce',decode(repeat('ef',32),'hex'),1,1,'<x/>')")" == 'f' ]] \
  || fail 'expired XEP-0133 claim was accepted'

race_bearer='HHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHH'
race_claim='IIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIII'
[[ "$(psql_as "$command_role" "$command_password" --tuples-only --no-align \
  --command="SELECT public.northstar_admin_command_create_session('00000000-0000-0000-0000-000000000030','${race_bearer}','00000000-0000-0000-0000-000000000012','role-ci-admin','role-ci-admin@ci.northstar.invalid/console','ci.northstar.invalid',1,'http://jabber.org/protocol/admin#announce','form','${console_credential}')")" == 't' ]]
[[ "$(psql_as "$command_role" "$command_password" --tuples-only --no-align \
  --command="SELECT outcome FROM public.northstar_admin_command_begin_execution('${race_bearer}','${race_claim}','00000000-0000-0000-0000-000000000031','00000000-0000-0000-0000-000000000012','role-ci-admin','role-ci-admin@ci.northstar.invalid/console',1,'http://jabber.org/protocol/admin#announce',decode(repeat('fa',32),'hex'))")" == 'started' ]]
race_a="$runtime_dir/command-race-a.out"
race_b="$runtime_dir/command-race-b.out"
psql_as "$runtime_role" "$runtime_password" --tuples-only --no-align \
  --command="SELECT public.northstar_admin_command_record_announcement('${race_claim}','00000000-0000-0000-0000-000000000012','role-ci-admin',1,'http://jabber.org/protocol/admin#announce',decode(repeat('fa',32),'hex'),1,1,'<x/>')" >"$race_a" &
race_a_pid=$!
psql_as "$runtime_role" "$runtime_password" --tuples-only --no-align \
  --command="SELECT public.northstar_admin_command_record_announcement('${race_claim}','00000000-0000-0000-0000-000000000012','role-ci-admin',1,'http://jabber.org/protocol/admin#announce',decode(repeat('fa',32),'hex'),1,1,'<x/>')" >"$race_b" &
race_b_pid=$!
wait "$race_a_pid"
wait "$race_b_pid"
race_a_result=$(<"$race_a")
race_b_result=$(<"$race_b")
[[ ( "$race_a_result" == 't' && "$race_b_result" == 'f' ) \
   || ( "$race_a_result" == 'f' && "$race_b_result" == 't' ) ]] \
  || fail 'concurrent XEP-0133 claim did not produce one exact winner'
[[ "$(control_psql --dbname="$database_name" --tuples-only --no-align \
  --command="SELECT count(*)=1 FROM public.audit_log WHERE actor_id='00000000-0000-0000-0000-000000000012' AND action='admin.announcement.send'")" == 't' ]] \
  || fail 'concurrent XEP-0133 execution produced duplicate audit or mutation'

# Migration 0240: only the authentication login records stream credentials;
# runtime and the command login cannot, and neither can read them. A forged
# credential, another stream's credential, an expired lease and a revoked
# (disconnected) stream are all refused, and a claim stops working once the
# credential of the stream that started it is gone.
stream_credential_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.has_function_privilege('northstar_auth',
         'public.northstar_stream_credential_issue(uuid,uuid,text,int8,bytea)','EXECUTE')
   AND NOT pg_catalog.has_function_privilege('northstar_runtime',
         'public.northstar_stream_credential_issue(uuid,uuid,text,int8,bytea)','EXECUTE')
   AND NOT pg_catalog.has_function_privilege('northstar_commands',
         'public.northstar_stream_credential_issue(uuid,uuid,text,int8,bytea)','EXECUTE')
   AND pg_catalog.has_function_privilege('northstar_runtime',
         'public.northstar_stream_credential_revoke(uuid)','EXECUTE')
   AND NOT EXISTS (
     SELECT 1 FROM pg_catalog.unnest(ARRAY[
       'northstar_runtime','northstar_storage','northstar_commands','northstar_auth','northstar_backup'
     ]::pg_catalog.text[]) AS workload(name)
      WHERE pg_catalog.has_function_privilege(workload.name,
              'public.northstar_stream_credential_bind_actor(text,uuid,text,int8)','EXECUTE')
         OR pg_catalog.has_function_privilege(workload.name,
              'public.northstar_admin_command_lock_claim(text,uuid,text,int8,text,bytea)','EXECUTE')
   )
   AND pg_catalog.to_regprocedure(
         'public.northstar_admin_command_create_session(uuid,text,uuid,text,text,text,int8,text,text)') IS NULL
   AND NOT EXISTS (
     SELECT 1 FROM pg_catalog.aclexplode(
       (SELECT relacl FROM pg_catalog.pg_class
         WHERE oid='public.stream_credentials'::pg_catalog.regclass)) AS acl
      WHERE acl.grantee=0 OR pg_catalog.pg_get_userbyid(acl.grantee) IN (
        'northstar_runtime','northstar_storage','northstar_commands','northstar_auth'));
PSQL
)
[[ "$stream_credential_acl_ok" == 't' ]] \
  || fail '0240 stream credential capabilities are not exactly partitioned'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime stream credential issuance' \
  "SELECT public.northstar_stream_credential_issue(pg_catalog.gen_random_uuid(),'00000000-0000-0000-0000-000000000012','role-ci-admin@ci.northstar.invalid/console',1,decode(repeat('31',32),'hex'))"
expect_insufficient_privilege "$command_role" "$command_password" \
  'command stream credential issuance' \
  "SELECT public.northstar_stream_credential_issue(pg_catalog.gen_random_uuid(),'00000000-0000-0000-0000-000000000012','role-ci-admin@ci.northstar.invalid/console',1,decode(repeat('31',32),'hex'))"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw stream credential read' \
  'SELECT 1 FROM public.stream_credentials LIMIT 1'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime stream credential binding' \
  "SELECT public.northstar_stream_credential_bind_actor(repeat('T',64),'00000000-0000-0000-0000-000000000012','role-ci-admin@ci.northstar.invalid/console',1)"
issue_ci_stream_credential '00000000-0000-0000-0000-000000000012' \
  'role-ci-admin@ci.northstar.invalid/other' 1 \
  'UUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUU'
create_ci_command_session() {
  psql_as "$command_role" "$command_password" --tuples-only --no-align \
    --command="SELECT public.northstar_admin_command_create_session(pg_catalog.gen_random_uuid(),'$1','00000000-0000-0000-0000-000000000012','role-ci-admin','role-ci-admin@ci.northstar.invalid/console','ci.northstar.invalid',1,'http://jabber.org/protocol/admin#announce','form','$2')"
}
[[ "$(create_ci_command_session 'LLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLL' \
  'VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV')" == 'f' ]] \
  || fail 'a forged stream credential created a command session'
[[ "$(create_ci_command_session 'MMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMMM' \
  'UUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUU')" == 'f' ]] \
  || fail "another stream's credential created a command session"
[[ "$(create_ci_command_session 'NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN' '')" == 'f' ]] \
  || fail 'a command session was created without a stream credential'
# A claim minted on the console stream stops working once that stream
# disconnects and the runtime forgets its credential.
revoked_bearer='OOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOOO'
revoked_claim='PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP'
[[ "$(create_ci_command_session "$revoked_bearer" "$console_credential")" == 't' ]] \
  || fail 'a live stream credential could not create a command session'
[[ "$(psql_as "$command_role" "$command_password" --tuples-only --no-align \
  --command="SELECT outcome FROM public.northstar_admin_command_begin_execution('${revoked_bearer}','${revoked_claim}',pg_catalog.gen_random_uuid(),'00000000-0000-0000-0000-000000000012','role-ci-admin','role-ci-admin@ci.northstar.invalid/console',1,'http://jabber.org/protocol/admin#announce',decode(repeat('ab',32),'hex'))")" == 'started' ]] \
  || fail 'the credential-bound command session could not start an execution'
[[ "$(psql_as "$runtime_role" "$runtime_password" --tuples-only --no-align \
  --command="SELECT public.northstar_stream_credential_revoke(connection_id) FROM public.deployment_session_leases WHERE full_jid='role-ci-admin@ci.northstar.invalid/console'")" == 't' ]] \
  || fail 'runtime could not forget a disconnected stream credential'
[[ "$(psql_as "$runtime_role" "$runtime_password" --tuples-only --no-align \
  --command="SELECT public.northstar_admin_command_record_announcement('${revoked_claim}','00000000-0000-0000-0000-000000000012','role-ci-admin',1,'http://jabber.org/protocol/admin#announce',decode(repeat('ab',32),'hex'),1,1,'<x/>')")" == 'f' ]] \
  || fail 'an XEP-0133 claim survived the disconnection of its stream'
[[ "$(create_ci_command_session 'QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ' "$console_credential")" == 'f' ]] \
  || fail 'a revoked stream credential created a command session'
# An expired lease ends its credential.
psql_as "$migrator_role" "$migrator_password" --quiet \
  --command="UPDATE public.deployment_session_leases SET lease_until=clock_timestamp()-INTERVAL '1 second' WHERE full_jid='role-ci-admin@ci.northstar.invalid/other'" >/dev/null
[[ "$(psql_as "$command_role" "$command_password" --tuples-only --no-align \
  --command="SELECT public.northstar_admin_command_create_session(pg_catalog.gen_random_uuid(),'WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW','00000000-0000-0000-0000-000000000012','role-ci-admin','role-ci-admin@ci.northstar.invalid/other','ci.northstar.invalid',1,'http://jabber.org/protocol/admin#announce','form','UUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUU')")" == 'f' ]] \
  || fail 'a stream credential outlived its expired lease'
psql_as "$migrator_role" "$migrator_password" --quiet \
  --command="DELETE FROM public.deployment_session_leases WHERE full_jid IN ('role-ci-admin@ci.northstar.invalid/console','role-ci-admin@ci.northstar.invalid/other')" >/dev/null

# Prove the migrator still has the DDL capability needed by future migrations,
# while remaining a non-superuser according to the independent assertion above.
psql_as "$migrator_role" "$migrator_password" <<'PSQL'
CREATE TABLE public.northstar_ci_migrator_probe (id INTEGER PRIMARY KEY);
DROP TABLE public.northstar_ci_migrator_probe;
PSQL

# Immutable history is a fail-closed manifest.  This deliberately replaces the
# former assertion that runtime must hold unrestricted users DML.
immutable_history_acl_ok=$(control_psql --dbname="$database_name" --tuples-only --no-align <<'PSQL'
SELECT NOT EXISTS (
  SELECT 1 FROM (VALUES
    ('audit_log',TRUE),('legal_holds',FALSE),('legal_hold_personal_archives',FALSE),
    ('legal_hold_muc_archives',FALSE),('legal_hold_offline_messages',FALSE),
    ('legal_hold_report_evidence',FALSE),('legal_hold_scopes',FALSE),
    ('legal_hold_offline_snapshots',FALSE),('cluster_muc_operations',FALSE),
    ('cluster_muc_delivery_handoffs',TRUE)
  ) AS immutable(name,deny_insert)
  WHERE pg_catalog.has_table_privilege(
          'northstar_runtime',pg_catalog.to_regclass('public.' || name),'UPDATE'
        )
     OR pg_catalog.has_table_privilege(
          'northstar_runtime',pg_catalog.to_regclass('public.' || name),'DELETE'
        )
     OR pg_catalog.has_table_privilege(
          'northstar_runtime',pg_catalog.to_regclass('public.' || name),'TRUNCATE'
        )
     OR pg_catalog.has_table_privilege(
          'northstar_runtime',pg_catalog.to_regclass('public.' || name),'REFERENCES'
        )
     OR pg_catalog.has_table_privilege(
          'northstar_runtime',pg_catalog.to_regclass('public.' || name),'TRIGGER'
        )
     OR (deny_insert AND pg_catalog.has_table_privilege(
          'northstar_runtime',pg_catalog.to_regclass('public.' || name),'INSERT'
        ))
) AND NOT pg_catalog.has_table_privilege(
  'northstar_runtime','public.governance_export_leases','DELETE'
 ) AND NOT pg_catalog.has_table_privilege(
  'northstar_runtime','public.governance_export_leases','TRUNCATE'
 ) AND NOT pg_catalog.has_table_privilege(
  'northstar_runtime','public.governance_export_leases','REFERENCES'
 ) AND NOT pg_catalog.has_table_privilege(
  'northstar_runtime','public.governance_export_leases','TRIGGER'
);
PSQL
)
[[ "$immutable_history_acl_ok" == 't' ]] \
  || fail 'runtime immutable-history mutation privilege drifted'

# Migration 0202 withdrew runtime INSERT on muc_archive_display_changes; its
# SELECT-only ACL is checked with the other MUC relations below. Migration
# 0210 withdrew runtime INSERT on legal_hold_export_display_cutoffs, so the
# 0161 relation is now SELECT-only for runtime too.
display_overlay_acl_ok=$(control_psql --dbname="$database_name" --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=1 AND pg_catalog.bool_and(
         pg_catalog.pg_get_userbyid(relowner)='northstar_migrator'
         AND pg_catalog.has_table_privilege('northstar_runtime',oid,'SELECT')
         AND NOT pg_catalog.has_table_privilege('northstar_runtime',oid,'INSERT')
         AND pg_catalog.has_table_privilege('northstar_backup',oid,'SELECT')
         AND NOT EXISTS (
           SELECT 1 FROM pg_catalog.aclexplode(relacl) acl
            WHERE acl.grantee=0 OR (acl.grantee<>relowner AND NOT (
              (pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
                AND acl.privilege_type='SELECT' AND NOT acl.is_grantable)
              OR (pg_catalog.pg_get_userbyid(acl.grantee)='northstar_backup'
                AND acl.privilege_type='SELECT' AND NOT acl.is_grantable)
            ))
         ))
  FROM pg_catalog.pg_class
 WHERE relnamespace='public'::pg_catalog.regnamespace AND relkind='r'
   AND relname='legal_hold_export_display_cutoffs';
PSQL
)
[[ "$display_overlay_acl_ok" == 't' ]] || fail '0161 display overlay relation ACL drifted'
display_sequence_acl_ok=$(control_psql --dbname="$database_name" --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.pg_get_userbyid(relowner)='northstar_migrator'
   AND pg_catalog.has_sequence_privilege('northstar_runtime',oid,'USAGE')
   AND pg_catalog.has_sequence_privilege('northstar_runtime',oid,'SELECT')
   AND pg_catalog.has_sequence_privilege('northstar_backup',oid,'SELECT')
   AND NOT EXISTS (
     SELECT 1 FROM pg_catalog.aclexplode(relacl) acl
      WHERE acl.grantee=0 OR (acl.grantee<>relowner AND NOT (
        (pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type IN ('USAGE','SELECT') AND NOT acl.is_grantable)
        OR (pg_catalog.pg_get_userbyid(acl.grantee)='northstar_backup'
          AND acl.privilege_type='SELECT' AND NOT acl.is_grantable)
      ))
   )
  FROM pg_catalog.pg_class
 WHERE relkind='S' AND oid='public.archive_display_change_seq'::pg_catalog.regclass;
PSQL
)
[[ "$display_sequence_acl_ok" == 't' ]] || fail '0161 display sequence ACL drifted'
display_fact_lock_ok=$(psql_as "$runtime_role" "$runtime_password" --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_legal_hold_create(
  '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000161',
  'Display export','role CI','lock fixture','00000000-0000-0000-0000-000000000162',
  ARRAY['personal_archive_owner'],ARRAY['00000000-0000-0000-0000-000000000012'::uuid],repeat('R',64))='created';
SELECT public.northstar_lock_legal_hold_export(
  '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000161',TRUE,repeat('R',64));
SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_locks
 WHERE pid=pg_catalog.pg_backend_pid() AND relation='public.mix_source_retractions'::pg_catalog.regclass
   AND mode='ShareLock' AND granted);
ROLLBACK;
PSQL
)
[[ "$display_fact_lock_ok" == $'t\nt\nt' ]] || fail '0161 runtime cannot fence MIX display facts'

# Migration 0201: the clear command and the three SHARE barriers act only for
# an enabled administrator, the retention cutoffs are clamped to the database
# clock, and runtime writes personal display overlays only through one
# capability. Every probe runs as runtime inside BEGIN ... ROLLBACK and checks
# each effect in a later statement, since a statement's snapshot predates what
# the volatile functions inside it changed.
message_tightening_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=5
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND routine.provolatile='v'
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     -- The three SHARE barriers have no runtime caller; the manifest keeps
     -- them private (migration 0237's slice).
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
         =(routine.proname NOT LIKE '%\_lock\_table\_share')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND routine.proname NOT LIKE '%\_lock\_table\_share'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND pg_catalog.to_regprocedure('public.northstar_offline_messages_clear()') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_personal_archive_lock_table_share()') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_offline_messages_lock_table_share()') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_audit_log_lock_table_share()') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_personal_archive_lock_original(uuid,uuid)') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_personal_archive_replace_display(uuid,uuid,text,text)') IS NULL
   AND pg_catalog.has_table_privilege('northstar_runtime','public.personal_archive_display_changes','SELECT')
   AND NOT pg_catalog.has_table_privilege('northstar_runtime','public.personal_archive_display_changes','INSERT,UPDATE,DELETE,TRUNCATE')
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_offline_messages_clear(uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_personal_archive_lock_table_share(uuid)'::pg_catalog.regprocedure,
   'public.northstar_offline_messages_lock_table_share(uuid)'::pg_catalog.regprocedure,
   'public.northstar_audit_log_lock_table_share(uuid)'::pg_catalog.regprocedure,
   'public.northstar_personal_archive_apply_display(uuid,uuid,text,text,text,text)'::pg_catalog.regprocedure);
PSQL
)
[[ "$message_tightening_acl_ok" == 't' ]] \
  || fail '0201 capabilities are not pinned definers with private barriers, or the old identities survive'
for message_barrier in personal_archive offline_messages audit_log; do
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime direct $message_barrier SHARE barrier" \
    "SELECT public.northstar_${message_barrier}_lock_table_share('00000000-0000-0000-0000-000000000012')"
done
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw personal display overlay insertion' \
  "INSERT INTO public.personal_archive_display_changes(archive_id) SELECT '00000000-0000-4000-8000-000000000201'::uuid WHERE false"
expect_sqlstate "$runtime_role" "$runtime_password" 22023 \
  'runtime negative offline recipient default' \
  "SELECT public.northstar_offline_message_expire_recipient('00000000-0000-0000-0000-000000000012',-1,NULL)"

# One personal archive row and one offline row from an hour ago, owned by the
# role CI administrator; both are removed again at the end of this block.
control_psql --dbname="$database_name" --quiet <<'PSQL'
INSERT INTO public.message_archive(id,owner_id,peer_jid,peer_full_jid,stanza,encrypted,created_at)
VALUES ('00000000-0000-4000-8000-00000000201a','00000000-0000-0000-0000-000000000012',
        'peer@ci.northstar.invalid','peer@ci.northstar.invalid/ci','<message/>',FALSE,
        pg_catalog.clock_timestamp()-INTERVAL '1 hour');
INSERT INTO public.offline_messages(id,recipient_id,sender_jid,stanza,encrypted,created_at)
VALUES ('00000000-0000-4000-8000-00000000201b','00000000-0000-0000-0000-000000000012',
        'peer@ci.northstar.invalid/ci','<message/>',FALSE,
        pg_catalog.clock_timestamp()-INTERVAL '1 hour');
PSQL
retention_clamp_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_personal_archive_expire_before('infinity',10000) IS NOT NULL;
SELECT public.northstar_personal_archive_expire_by_policy('infinity',1,10000) IS NOT NULL;
SELECT public.northstar_offline_messages_expire_before('infinity',10000) IS NOT NULL;
SELECT public.northstar_offline_messages_expire_by_policy('infinity',1,10000) IS NOT NULL;
SELECT EXISTS (SELECT 1 FROM public.message_archive
                WHERE id='00000000-0000-4000-8000-00000000201a')
   AND EXISTS (SELECT 1 FROM public.offline_messages
                WHERE id='00000000-0000-4000-8000-00000000201b');
ROLLBACK;
PSQL
)
[[ "$retention_clamp_ok" == $'t\nt\nt\nt\nt' ]] \
  || fail '0201 an infinite retention cutoff deleted rows from the last day'
admin_only_denied_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT authorized IS FALSE AND removed=0
  FROM public.northstar_offline_messages_clear('00000000-0000-0000-0000-000000000013',repeat('R',64));
SELECT authorized IS NULL AND removed IS NULL
  FROM public.northstar_offline_messages_clear(NULL,repeat('R',64));
SELECT NOT EXISTS (
         SELECT 1 FROM pg_catalog.pg_locks lock
          WHERE lock.pid=pg_catalog.pg_backend_pid() AND lock.locktype='relation'
            AND lock.mode='ShareLock'
            AND lock.relation IN ('public.message_archive'::pg_catalog.regclass,
                                  'public.offline_messages'::pg_catalog.regclass,
                                  'public.audit_log'::pg_catalog.regclass))
   AND EXISTS (SELECT 1 FROM public.offline_messages
                WHERE id='00000000-0000-4000-8000-00000000201b');
ROLLBACK;
PSQL
)
[[ "$admin_only_denied_ok" == $'t\nt\nt' ]] \
  || fail '0201 a non-administrator took an administrator-only barrier or cleared the queue'
admin_only_allowed_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT authorized AND removed>=1
  FROM public.northstar_offline_messages_clear('00000000-0000-0000-0000-000000000012',repeat('R',64));
SELECT NOT EXISTS (SELECT 1 FROM public.offline_messages
                    WHERE id='00000000-0000-4000-8000-00000000201b');
ROLLBACK;
PSQL
)
[[ "$admin_only_allowed_ok" == $'t\nt' ]] \
  || fail '0201 an enabled administrator could not take the barriers or clear the queue'
display_capability_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_personal_archive_apply_display(
         '00000000-0000-0000-0000-000000000012','00000000-0000-4000-8000-00000000201a',
         '<message/>','',' peer@ci.northstar.invalid','ci-action') IS NULL;
SELECT public.northstar_personal_archive_apply_display(
         '00000000-0000-0000-0000-000000000012','00000000-0000-4000-8000-00000000201a',
         '<other/>','<retracted/>','peer@ci.northstar.invalid','ci-action')='missing';
SELECT public.northstar_personal_archive_apply_display(
         '00000000-0000-0000-0000-000000000012','00000000-0000-4000-8000-00000000201a',
         '<message/>','<retracted/>','peer@ci.northstar.invalid','ci-action')='replaced';
SELECT stanza='<retracted/>' FROM public.message_archive
 WHERE id='00000000-0000-4000-8000-00000000201a';
ROLLBACK;
PSQL
)
[[ "$display_capability_ok" == $'t\nt\nt\nt' ]] \
  || fail '0201 runtime personal display capability misbehaved'
control_psql --dbname="$database_name" --quiet <<'PSQL'
DELETE FROM public.message_archive WHERE id='00000000-0000-4000-8000-00000000201a';
DELETE FROM public.offline_messages WHERE id='00000000-0000-4000-8000-00000000201b';
PSQL

# Migration 0202: runtime keeps SELECT on the first eight MUC relations and
# writes or locks them only through forty pinned capabilities; the origin
# digest helper is private.  Every probe runs as runtime inside
# BEGIN ... ROLLBACK and checks each effect in a later statement.
muc_capability_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=40
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND (routine.provolatile='v')=(routine.proname<>'northstar_muc_origin_digest')
     -- The archive SHARE barrier has no runtime caller and is private too.
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
         =(routine.proname NOT IN ('northstar_muc_origin_digest',
                                   'northstar_muc_archive_lock_table_share'))
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
          AND routine.proname NOT IN ('northstar_muc_origin_digest',
                                      'northstar_muc_archive_lock_table_share')
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY[
            'public.muc_rooms','public.muc_affiliations','public.muc_external_affiliations',
            'public.muc_messages','public.muc_origin_admissions','public.muc_retention_policies',
            'public.muc_archive_display_changes','public.api_muc_destroy_intents'
          ]::pg_catalog.text[]) relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_muc_room_reserve(uuid,text,uuid,text,bytea,text)'::pg_catalog.regprocedure,
   'public.northstar_muc_room_set_occupant_secret(uuid,bytea)'::pg_catalog.regprocedure,
   'public.northstar_muc_room_configure(uuid,text,bool,bool,bool,bool,bool,int4,text,text,bool,bool,bool,bool,bool,text)'::pg_catalog.regprocedure,
   'public.northstar_muc_room_configure_incarnation(uuid,text,bool,bool,bool,bool,bool,int4,text,text,bool,bool,bool,bool,bool,uuid,int8)'::pg_catalog.regprocedure,
   'public.northstar_muc_room_lock_configuration_owner(uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_muc_room_lock_expired_configuration(uuid)'::pg_catalog.regprocedure,
   'public.northstar_muc_room_lock_expired_configurations(int8)'::pg_catalog.regprocedure,
   'public.northstar_muc_room_lock_live(uuid)'::pg_catalog.regprocedure,
   'public.northstar_muc_room_lock_temporary(uuid,uuid,int8)'::pg_catalog.regprocedure,
   'public.northstar_muc_room_lock_live_localpart(text)'::pg_catalog.regprocedure,
   'public.northstar_muc_room_lock_authority(uuid)'::pg_catalog.regprocedure,
   'public.northstar_muc_room_share_archive_view(text,text,uuid)'::pg_catalog.regprocedure,
   'public.northstar_muc_room_key_share(uuid)'::pg_catalog.regprocedure,
   'public.northstar_mix_muc_lock_link(text,text,uuid)'::pg_catalog.regprocedure,
   'public.northstar_muc_room_advance_sequences(uuid,bool)'::pg_catalog.regprocedure,
   'public.northstar_muc_room_set_subject(uuid,text,text,uuid,uuid,int8)'::pg_catalog.regprocedure,
   'public.northstar_muc_room_destroy(uuid,uuid,text,text,text,uuid)'::pg_catalog.regprocedure,
   'public.northstar_muc_affiliation_lock(uuid,uuid,text,bool)'::pg_catalog.regprocedure,
   'public.northstar_muc_affiliation_set(uuid,uuid,text,text,bool)'::pg_catalog.regprocedure,
   'public.northstar_muc_affiliation_remove(uuid,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_muc_affiliation_clear_nick(uuid,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_muc_affiliation_register_nick(uuid,uuid,text,text,bytea)'::pg_catalog.regprocedure,
   'public.northstar_muc_affiliation_admit_member(uuid,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_muc_origin_digest(text,text)'::pg_catalog.regprocedure,
   'public.northstar_muc_message_store_discussion(uuid,uuid,text,text,text,bool,text)'::pg_catalog.regprocedure,
   'public.northstar_muc_origin_admit(uuid,text,text,uuid)'::pg_catalog.regprocedure,
   'public.northstar_muc_message_store_origin_discussion(uuid,uuid,text,text,text,bool,text,text)'::pg_catalog.regprocedure,
   'public.northstar_muc_origin_expire(uuid,int8)'::pg_catalog.regprocedure,
   'public.northstar_muc_origin_share(uuid,text,text)'::pg_catalog.regprocedure,
   'public.northstar_muc_message_store_subject(uuid,uuid,text,text,text,bool,text)'::pg_catalog.regprocedure,
   'public.northstar_muc_archive_apply_retraction(uuid,uuid,text,text,text,text,text,uuid,text,text,text)'::pg_catalog.regprocedure,
   'public.northstar_muc_archive_expire_before(timestamptz,int8)'::pg_catalog.regprocedure,
   'public.northstar_muc_archive_expire_by_policy(timestamptz,int8,int8)'::pg_catalog.regprocedure,
   'public.northstar_muc_archive_lock_record(uuid)'::pg_catalog.regprocedure,
   'public.northstar_muc_archive_lock_table_row_exclusive()'::pg_catalog.regprocedure,
   'public.northstar_muc_archive_lock_table_share(uuid)'::pg_catalog.regprocedure,
   'public.northstar_muc_retention_policy_apply(uuid,uuid,int4,int8,text)'::pg_catalog.regprocedure,
   'public.northstar_muc_destroy_intent_record(text,text,uuid)'::pg_catalog.regprocedure,
   'public.northstar_muc_destroy_intent_lock(text,text,uuid)'::pg_catalog.regprocedure,
   'public.northstar_muc_destroy_intent_remove(uuid)'::pg_catalog.regprocedure);
PSQL
)
[[ "$muc_capability_acl_ok" == 't' ]] \
  || fail '0202 MUC capabilities are not pinned runtime-only definers, or a MUC table is still writable'
for muc_relation_column in muc_rooms:localpart muc_affiliations:affiliation \
  muc_external_affiliations:affiliation muc_messages:nick muc_origin_admissions:room_id \
  muc_retention_policies:room_id muc_archive_display_changes:message_id \
  api_muc_destroy_intents:room_jid; do
  muc_relation=${muc_relation_column%%:*}
  muc_column=${muc_relation_column#*:}
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $muc_relation insertion" \
    "INSERT INTO public.$muc_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $muc_relation update" \
    "UPDATE public.$muc_relation SET $muc_column=$muc_column WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $muc_relation deletion" \
    "DELETE FROM public.$muc_relation WHERE false"
  for muc_row_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $muc_relation FOR $muc_row_lock_strength" \
      "SELECT 1 FROM public.$muc_relation WHERE false FOR $muc_row_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $muc_relation table lock" \
    "BEGIN; LOCK TABLE public.$muc_relation IN ROW EXCLUSIVE MODE; ROLLBACK"
done
# Migration 0243 (C2S MUC actors): a hosted actor's MUC change needs its own
# stream's credential, recorded by northstar_muc_actor_authorize in the same
# transaction. The walks below play role-ci-admin's streams; the migrator
# writes each lease, the authentication login records each credential.
issue_ci_muc_credential() {
  local user_id=$1 full_jid=$2 connection_id=$3 credential=$4 generation
  generation=$(psql_as "$migrator_role" "$migrator_password" --tuples-only --no-align \
    --command="SELECT auth_generation FROM public.users WHERE id='${user_id}'")
  [[ "$generation" =~ ^[0-9]+$ ]] || fail 'the role CI MUC actor has no generation'
  [[ "$(psql_as "$migrator_role" "$migrator_password" --tuples-only --no-align \
    --command="INSERT INTO public.deployment_session_leases(lease_id,connection_id,user_id,full_jid,lease_until) VALUES('${connection_id}','${connection_id}','${user_id}','${full_jid}',clock_timestamp()+INTERVAL '30 minutes') RETURNING connection_id='${connection_id}'" | head -n 1)" == 't' ]] \
    || fail 'the role CI MUC stream lease was not written'
  [[ "$(psql_as "$auth_role" "$auth_password" --tuples-only --no-align \
    --command="SELECT public.northstar_stream_credential_issue('${connection_id}','${user_id}','${full_jid}',${generation},pg_catalog.sha256(pg_catalog.convert_to('${credential}','UTF8')))")" == 't' ]] \
    || fail 'the authentication login could not issue a MUC stream credential'
}
issue_ci_muc_credential '00000000-0000-0000-0000-000000000012' \
  'role-ci-admin@ci.northstar.invalid/ci202' '00000000-0000-4000-8000-0000000202cc' 'Muc0202ActorMuc0202ActorMuc0202ActorMuc0202ActorMuc0202ActorMuc0'
issue_ci_muc_credential '00000000-0000-0000-0000-000000000012' \
  'role-ci-admin@ci.northstar.invalid/ci203' '00000000-0000-4000-8000-0000000203cc' 'Muc0203ActorMuc0203ActorMuc0203ActorMuc0203ActorMuc0203ActorMuc0'
issue_ci_muc_credential '00000000-0000-0000-0000-000000000012' \
  'role-ci-admin@ci.northstar.invalid/ci204' '00000000-0000-4000-8000-00000000204c' 'Muc0204ActorMuc0204ActorMuc0204ActorMuc0204ActorMuc0204ActorMuc0'
muc_capability_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_muc_actor_authorize('00000000-0000-4000-8000-00000000202a',
         'role-ci-admin@ci.northstar.invalid/ci202','Muc0202ActorMuc0202ActorMuc0202ActorMuc0202ActorMuc0202ActorMuc0');
SELECT public.northstar_muc_room_reserve(
         '00000000-0000-4000-8000-00000000202a','ci-0202-room',
         '00000000-0000-0000-0000-000000000012',NULL,
         pg_catalog.decode(pg_catalog.repeat('ab',32),'hex'),'role-ci-admin@ci.northstar.invalid/ci202');
SELECT public.northstar_muc_room_reserve(
         '00000000-0000-4000-8000-00000000202b','ci-0202-room',
         '00000000-0000-0000-0000-000000000012',NULL,
         pg_catalog.decode(pg_catalog.repeat('ab',32),'hex'),'role-ci-admin@ci.northstar.invalid/ci202') IS FALSE;
SELECT public.northstar_muc_room_reserve(
         '00000000-0000-4000-8000-00000000202c','ci-0202-remote',NULL,'a@remote.invalid',
         pg_catalog.decode(pg_catalog.repeat('ab',32),'hex'),'b@remote.invalid/x') IS FALSE;
SELECT public.northstar_muc_room_reserve(
         '00000000-0000-4000-8000-00000000202c','ci-0202-short',
         '00000000-0000-0000-0000-000000000012',NULL,'\x00'::bytea,'role-ci-admin@ci.northstar.invalid/ci202') IS NULL;
SELECT pg_catalog.count(*)=1 FROM public.muc_affiliations
 WHERE room_id='00000000-0000-4000-8000-00000000202a' AND affiliation='owner';
SELECT public.northstar_muc_affiliation_set('00000000-0000-4000-8000-00000000202a',
         '00000000-0000-0000-0000-000000000013',NULL,'member',TRUE);
SELECT public.northstar_muc_affiliation_set('00000000-0000-4000-8000-00000000202a',
         '00000000-0000-0000-0000-000000000013','x@remote.invalid','member',TRUE) IS NULL;
SELECT affiliation='member' FROM public.northstar_muc_affiliation_lock(
         '00000000-0000-4000-8000-00000000202a','00000000-0000-0000-0000-000000000013',NULL,TRUE);
SELECT public.northstar_muc_message_store_discussion('00000000-0000-4000-8000-00000000202d',
         '00000000-0000-4000-8000-00000000202a','ci-0202-room@conference.ci.northstar.invalid/ci',
         'ci','<message/>',FALSE,'admin@ci.northstar.invalid');
SELECT public.northstar_muc_archive_expire_before('infinity',10000) IS NOT NULL;
SELECT EXISTS (SELECT 1 FROM public.muc_messages WHERE id='00000000-0000-4000-8000-00000000202d');
SELECT NOT EXISTS (
         SELECT 1 FROM pg_catalog.pg_locks lock
          WHERE lock.pid=pg_catalog.pg_backend_pid() AND lock.locktype='relation'
            AND lock.mode='ShareLock'
            AND lock.relation='public.muc_messages'::pg_catalog.regclass);
SELECT outcome='forbidden' FROM public.northstar_muc_retention_policy_apply(
         '00000000-0000-0000-0000-000000000013','00000000-0000-4000-8000-00000000202a',30,0,repeat('R',64));
SELECT public.northstar_muc_destroy_intent_record(
         'ci-0202-room@conference.ci.northstar.invalid','ci-0202-room',
         '00000000-0000-4000-8000-00000000202e') IS FALSE;
SELECT localpart='ci-0202-room' FROM public.northstar_muc_room_destroy(
         '00000000-0000-4000-8000-00000000202a','00000000-0000-4000-8000-00000000202e',
         'role-ci-admin@ci.northstar.invalid',NULL,NULL,
         (SELECT room_epoch FROM public.muc_rooms WHERE id='00000000-0000-4000-8000-00000000202a'));
SELECT destroyed_at IS NOT NULL FROM public.muc_rooms
 WHERE id='00000000-0000-4000-8000-00000000202a';
ROLLBACK;
PSQL
)
[[ "$muc_capability_walk_ok" == $'t\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt' ]] \
  || fail "0202 runtime MUC capabilities misbehaved: $muc_capability_walk_ok"

# Migration 0203: runtime keeps SELECT on the cluster MUC operation journal,
# audience outbox, delivery items, dead letters and capacity ledgers, and
# writes or locks them only through twelve pinned capabilities; the claim,
# move and dead-letter capacity helpers are private.  Every probe runs as
# runtime inside BEGIN ... ROLLBACK and checks each effect in a later
# statement.
cluster_muc_outbox_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=15
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
         =(routine.proname NOT IN ('northstar_cluster_muc_dead_letter_capacity_lock',
                                   'northstar_cluster_muc_outbox_lock_claim',
                                   'northstar_cluster_muc_outbox_move_to_dead_letters'))
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
          AND routine.proname NOT IN ('northstar_cluster_muc_dead_letter_capacity_lock',
                                      'northstar_cluster_muc_outbox_lock_claim',
                                      'northstar_cluster_muc_outbox_move_to_dead_letters')
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY[
            'public.cluster_muc_operations','public.cluster_muc_event_outbox',
            'public.cluster_muc_event_delivery_items','public.cluster_muc_event_dead_letters',
            'public.cluster_muc_outbox_capacity','public.cluster_muc_room_outbox_capacity',
            'public.cluster_muc_dead_letter_capacity'
          ]::pg_catalog.text[]) relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_cluster_muc_operation_record(uuid,uuid,uuid,text,bytea,text,text,text,text,jsonb,uuid,int8,text,text,uuid,int8,jsonb,int8,int8,int8,uuid,jsonb,jsonb)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_outbox_enqueue(uuid,uuid,uuid,uuid,int8,uuid,text,text,text,uuid,int8,uuid,int8,text,bytea,int2)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_outbox_capacity_lock(int2[])'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_dead_letter_capacity_lock(int2[])'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_outbox_claim(text,int8,uuid,int4)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_outbox_ack(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_outbox_lock_claim(uuid,uuid,uuid,uuid,text,uuid,uuid,int8,int8)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_outbox_renew(uuid,uuid,int4,uuid,uuid,text,uuid,uuid,int8,int8)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_delivery_item_reserve(uuid,uuid,uuid,uuid,text,uuid,uuid,int8,int8,int4,text)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_delivery_item_complete(uuid,uuid,uuid,uuid,text,uuid,uuid,int8,int8,int4,text)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_outbox_retry(uuid,uuid,text,int4)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_outbox_move_to_dead_letters(uuid[],uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_outbox_dead_letter(uuid,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_outbox_dead_letter_expired(int8)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_dead_letters_cleanup(int8)'::pg_catalog.regprocedure);
PSQL
)
[[ "$cluster_muc_outbox_acl_ok" == 't' ]] \
  || fail '0203 cluster MUC outbox capabilities are not pinned definers, or an outbox table is still writable'
for cluster_relation_column in cluster_muc_operations:operation_kind \
  cluster_muc_event_outbox:payload cluster_muc_event_delivery_items:stable_id \
  cluster_muc_event_dead_letters:terminal_reason cluster_muc_outbox_capacity:queued_rows \
  cluster_muc_room_outbox_capacity:queued_rows cluster_muc_dead_letter_capacity:retained_rows; do
  cluster_relation=${cluster_relation_column%%:*}
  cluster_column=${cluster_relation_column#*:}
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $cluster_relation insertion" \
    "INSERT INTO public.$cluster_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $cluster_relation update" \
    "UPDATE public.$cluster_relation SET $cluster_column=$cluster_column WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $cluster_relation deletion" \
    "DELETE FROM public.$cluster_relation WHERE false"
  for cluster_row_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $cluster_relation FOR $cluster_row_lock_strength" \
      "SELECT 1 FROM public.$cluster_relation WHERE false FOR $cluster_row_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $cluster_relation table lock" \
    "BEGIN; LOCK TABLE public.$cluster_relation IN ROW EXCLUSIVE MODE; ROLLBACK"
done
cluster_muc_outbox_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_muc_actor_authorize('00000000-0000-4000-8000-00000000203a',
         'role-ci-admin@ci.northstar.invalid/ci203','Muc0203ActorMuc0203ActorMuc0203ActorMuc0203ActorMuc0203ActorMuc0');
SELECT public.northstar_muc_room_reserve(
         '00000000-0000-4000-8000-00000000203a','ci-0203-room',
         '00000000-0000-0000-0000-000000000012',NULL,
         pg_catalog.decode(pg_catalog.repeat('ab',32),'hex'),'role-ci-admin@ci.northstar.invalid/ci203');
SELECT event_sequence>=1 FROM public.northstar_muc_room_advance_sequences(
         '00000000-0000-4000-8000-00000000203a',FALSE);
-- An empty temporary room: the lock records the system authority that the
-- system-sourced operations below need.
SELECT pg_catalog.count(*)=1 FROM public.northstar_muc_room_lock_temporary(
         '00000000-0000-4000-8000-00000000203a',
         (SELECT room_epoch FROM public.muc_rooms WHERE id='00000000-0000-4000-8000-00000000203a'),
         NULL);
SELECT public.northstar_cluster_muc_operation_record(
         '00000000-0000-4000-8000-00000000203b','00000000-0000-4000-8000-00000000203a',
         (SELECT room_epoch FROM public.muc_rooms WHERE id='00000000-0000-4000-8000-00000000203a'),
         'subject',pg_catalog.decode(pg_catalog.repeat('cd',32),'hex'),NULL,NULL,NULL,'system',
         '{}',NULL,NULL,NULL,NULL,NULL,NULL,NULL,1,1,
         (SELECT next_event_sequence FROM public.muc_rooms WHERE id='00000000-0000-4000-8000-00000000203a'),
         '00000000-0000-4000-8000-00000000203b','[]','{}') IS FALSE;
SELECT public.northstar_cluster_muc_operation_record(
         '00000000-0000-4000-8000-00000000203b','00000000-0000-4000-8000-00000000203a',
         '00000000-0000-4000-8000-0000000020ff',
         'subject',pg_catalog.decode(pg_catalog.repeat('cd',32),'hex'),NULL,NULL,NULL,'system',
         '{}',NULL,NULL,NULL,NULL,NULL,NULL,NULL,1,1,
         (SELECT next_event_sequence-1 FROM public.muc_rooms WHERE id='00000000-0000-4000-8000-00000000203a'),
         '00000000-0000-4000-8000-00000000203b','[]','{}') IS FALSE;
SELECT public.northstar_cluster_muc_operation_record(
         '00000000-0000-4000-8000-00000000203b','00000000-0000-4000-8000-00000000203a',
         (SELECT room_epoch FROM public.muc_rooms WHERE id='00000000-0000-4000-8000-00000000203a'),
         'subject',pg_catalog.decode(pg_catalog.repeat('cd',32),'hex'),NULL,NULL,NULL,'system',
         '{}',NULL,NULL,NULL,NULL,NULL,NULL,NULL,1,1,
         (SELECT next_event_sequence-1 FROM public.muc_rooms WHERE id='00000000-0000-4000-8000-00000000203a'),
         '00000000-0000-4000-8000-0000000020fe','[]','{}') IS NULL;
SELECT public.northstar_cluster_muc_operation_record(
         '00000000-0000-4000-8000-00000000203b','00000000-0000-4000-8000-00000000203a',
         (SELECT room_epoch FROM public.muc_rooms WHERE id='00000000-0000-4000-8000-00000000203a'),
         'subject',pg_catalog.decode(pg_catalog.repeat('cd',32),'hex'),NULL,NULL,NULL,'system',
         '{}',NULL,NULL,NULL,NULL,NULL,NULL,NULL,1,1,
         (SELECT next_event_sequence-1 FROM public.muc_rooms WHERE id='00000000-0000-4000-8000-00000000203a'),
         '00000000-0000-4000-8000-00000000203b','[]','{}');
SELECT public.northstar_cluster_muc_outbox_enqueue(
         '00000000-0000-4000-8000-00000000203c','00000000-0000-4000-8000-00000000203b',
         '00000000-0000-4000-8000-00000000203a',
         (SELECT room_epoch FROM public.muc_rooms WHERE id='00000000-0000-4000-8000-00000000203a'),
         (SELECT event_sequence FROM public.cluster_muc_operations WHERE operation_id='00000000-0000-4000-8000-00000000203b'),
         '00000000-0000-4000-8000-00000000203b','ci-node','a@ci.northstar.invalid/ci','ci',
         '00000000-0000-4000-8000-00000000203e',1,'00000000-0000-4000-8000-00000000203f',1,
         '<presence/>',pg_catalog.decode(pg_catalog.repeat('00',32),'hex'),0::int2) IS FALSE;
SELECT public.northstar_cluster_muc_outbox_enqueue(
         '00000000-0000-4000-8000-00000000203c','00000000-0000-4000-8000-00000000203b',
         '00000000-0000-4000-8000-00000000203a',
         (SELECT room_epoch FROM public.muc_rooms WHERE id='00000000-0000-4000-8000-00000000203a'),
         (SELECT event_sequence FROM public.cluster_muc_operations WHERE operation_id='00000000-0000-4000-8000-00000000203b'),
         '00000000-0000-4000-8000-00000000203b','ci-node','a@ci.northstar.invalid/ci','ci',
         '00000000-0000-4000-8000-00000000203e',1,'00000000-0000-4000-8000-00000000203f',1,
         '<presence/>',pg_catalog.sha256(pg_catalog.convert_to('<presence/>','UTF8')),1::int2) IS FALSE;
SELECT public.northstar_cluster_muc_outbox_enqueue(
         '00000000-0000-4000-8000-00000000203c','00000000-0000-4000-8000-00000000203b',
         '00000000-0000-4000-8000-00000000203a',
         (SELECT room_epoch FROM public.muc_rooms WHERE id='00000000-0000-4000-8000-00000000203a'),
         (SELECT event_sequence FROM public.cluster_muc_operations WHERE operation_id='00000000-0000-4000-8000-00000000203b'),
         '00000000-0000-4000-8000-00000000203b','ci-node','a@ci.northstar.invalid/ci','ci',
         '00000000-0000-4000-8000-00000000203e',1,'00000000-0000-4000-8000-00000000203f',1,
         '<presence/>',pg_catalog.sha256(pg_catalog.convert_to('<presence/>','UTF8')),0::int2);
SELECT queued_rows>=1 FROM public.cluster_muc_outbox_capacity WHERE shard=0;
SELECT pg_catalog.count(*)=0 FROM public.northstar_cluster_muc_outbox_claim(
         'ci-node',10,'00000000-0000-4000-8000-00000000203d',1);
SELECT pg_catalog.count(*)=1 FROM public.northstar_cluster_muc_outbox_claim(
         'ci-node',10,'00000000-0000-4000-8000-00000000203d',30);
SELECT public.northstar_cluster_muc_outbox_ack(
         '00000000-0000-4000-8000-00000000203c','00000000-0000-4000-8000-0000000020fd') IS FALSE;
SELECT public.northstar_cluster_muc_outbox_renew(
         '00000000-0000-4000-8000-00000000203c','00000000-0000-4000-8000-0000000020fd',30,
         '00000000-0000-4000-8000-00000000203a',
         (SELECT room_epoch FROM public.muc_rooms WHERE id='00000000-0000-4000-8000-00000000203a'),
         'ci-node','00000000-0000-4000-8000-00000000203e','00000000-0000-4000-8000-00000000203f',1,0) IS FALSE;
SELECT public.northstar_cluster_muc_outbox_renew(
         '00000000-0000-4000-8000-00000000203c','00000000-0000-4000-8000-00000000203d',30,
         '00000000-0000-4000-8000-00000000203a',
         (SELECT room_epoch FROM public.muc_rooms WHERE id='00000000-0000-4000-8000-00000000203a'),
         'ci-node','00000000-0000-4000-8000-00000000203e','00000000-0000-4000-8000-00000000203f',1,0);
SELECT pg_catalog.count(*)=0 FROM public.northstar_cluster_muc_delivery_item_reserve(
         '00000000-0000-4000-8000-00000000203c','00000000-0000-4000-8000-0000000020fd',
         '00000000-0000-4000-8000-00000000203a',
         (SELECT room_epoch FROM public.muc_rooms WHERE id='00000000-0000-4000-8000-00000000203a'),
         'ci-node','00000000-0000-4000-8000-00000000203e','00000000-0000-4000-8000-00000000203f',1,0,
         0,'ci-item');
SELECT NOT completed FROM public.northstar_cluster_muc_delivery_item_reserve(
         '00000000-0000-4000-8000-00000000203c','00000000-0000-4000-8000-00000000203d',
         '00000000-0000-4000-8000-00000000203a',
         (SELECT room_epoch FROM public.muc_rooms WHERE id='00000000-0000-4000-8000-00000000203a'),
         'ci-node','00000000-0000-4000-8000-00000000203e','00000000-0000-4000-8000-00000000203f',1,0,
         0,'ci-item');
SELECT public.northstar_cluster_muc_delivery_item_complete(
         '00000000-0000-4000-8000-00000000203c','00000000-0000-4000-8000-00000000203d',
         '00000000-0000-4000-8000-00000000203a',
         (SELECT room_epoch FROM public.muc_rooms WHERE id='00000000-0000-4000-8000-00000000203a'),
         'ci-node','00000000-0000-4000-8000-00000000203e','00000000-0000-4000-8000-00000000203f',1,0,
         0,'ci-item');
SELECT public.northstar_cluster_muc_outbox_retry(
         '00000000-0000-4000-8000-00000000203c','00000000-0000-4000-8000-0000000020fd','ci',2) IS FALSE;
SELECT public.northstar_cluster_muc_outbox_dead_letter(
         '00000000-0000-4000-8000-00000000203c','00000000-0000-4000-8000-0000000020fd','ci') IS FALSE;
SELECT public.northstar_cluster_muc_outbox_dead_letter(
         '00000000-0000-4000-8000-00000000203c','00000000-0000-4000-8000-00000000203d','ci');
SELECT EXISTS (SELECT 1 FROM public.cluster_muc_event_dead_letters
                WHERE delivery_id='00000000-0000-4000-8000-00000000203c' AND terminal_reason='ci')
   AND NOT EXISTS (SELECT 1 FROM public.cluster_muc_event_outbox
                    WHERE delivery_id='00000000-0000-4000-8000-00000000203c');
SELECT public.northstar_cluster_muc_dead_letters_cleanup(10) IS NOT NULL
   AND EXISTS (SELECT 1 FROM public.cluster_muc_event_dead_letters
                WHERE delivery_id='00000000-0000-4000-8000-00000000203c');
SELECT public.northstar_cluster_muc_outbox_capacity_lock(ARRAY[0,1]::int2[])=2
   AND public.northstar_cluster_muc_outbox_dead_letter_expired(0) IS NULL;
ROLLBACK;
PSQL
)
[[ "$cluster_muc_outbox_walk_ok" == $'t\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt' ]] \
  || fail "0203 runtime cluster MUC outbox capabilities misbehaved: $cluster_muc_outbox_walk_ok"

# Migration 0204: runtime keeps SELECT on cluster_muc_occupancies and writes
# or locks it only through twenty pinned capabilities; the durable
# affiliation helper is private.  Every probe runs as runtime inside
# BEGIN ... ROLLBACK and checks each effect in a later statement.
cluster_muc_occupancy_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=21
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
         =(routine.proname<>'northstar_cluster_muc_occupancy_durable_affiliation')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
          AND routine.proname<>'northstar_cluster_muc_occupancy_durable_affiliation'
        ))
     ))
   AND pg_catalog.has_table_privilege('northstar_runtime','public.cluster_muc_occupancies','SELECT')
   AND NOT pg_catalog.has_table_privilege('northstar_runtime','public.cluster_muc_occupancies',
                                          'INSERT,UPDATE,DELETE,TRUNCATE')
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_cluster_muc_occupancy_durable_affiliation(uuid,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_occupancy_lock_exact(uuid,uuid,uuid,int8,text,text,uuid,int8,text,bool,bool)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_occupancy_lock_principal(uuid,uuid,text,bool)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_occupancy_lock_room(uuid,uuid,bool,int8)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_occupancy_lock_expired(uuid)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_occupancy_lock_rooms(uuid[],uuid)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_occupancy_join(uuid,uuid,uuid,int8,int8,text,uuid,text,text,text,bytea,text,text,uuid,int8,uuid,text,text,text,int4)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_occupancy_renew(uuid,uuid,uuid,int8,text,text,uuid,int8,text,int4)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_occupancy_renew_batch(jsonb,text,int4)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_occupancy_refresh_presence(uuid,uuid,uuid,int8,text,text,uuid,int8,text,text,int4)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_occupancy_associate_sm(uuid,uuid,uuid,int8,text,text,uuid,int8,text,uuid)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_occupancy_transition(uuid,uuid,uuid,int8,text,text,uuid,int8,text,text,uuid,int8,uuid,int4)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_occupancy_rename(uuid,uuid,uuid,int8,text,text,uuid,int8,text,text,bytea)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_occupancy_expire(uuid,uuid,int8,uuid,int8)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_occupancy_revoke(uuid,uuid,int8,uuid,int8,bool)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_occupancy_set_affiliation(uuid,uuid,text,text)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_occupancy_set_target_affiliation(uuid,uuid,uuid,int8,text,text,uuid,int8,text)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_occupancy_set_role(uuid,uuid,uuid,int8,text,text,uuid,int8,text)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_occupancy_apply_configuration(uuid,int8)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_occupancy_refresh_activity(text,uuid,uuid,text,text,text,text)'::pg_catalog.regprocedure,
   'public.northstar_cluster_muc_occupancy_revoke_room(uuid,uuid)'::pg_catalog.regprocedure);
PSQL
)
[[ "$cluster_muc_occupancy_acl_ok" == 't' ]] \
  || fail '0204 cluster MUC occupancy capabilities are not pinned definers, or cluster_muc_occupancies is still writable'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  "runtime raw cluster_muc_occupancies insertion" \
  "INSERT INTO public.cluster_muc_occupancies DEFAULT VALUES"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  "runtime raw cluster_muc_occupancies update" \
  "UPDATE public.cluster_muc_occupancies SET lease_until=lease_until WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  "runtime raw cluster_muc_occupancies deletion" \
  "DELETE FROM public.cluster_muc_occupancies WHERE false"
for occupancy_row_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime direct cluster_muc_occupancies FOR $occupancy_row_lock_strength" \
    "SELECT 1 FROM public.cluster_muc_occupancies WHERE false FOR $occupancy_row_lock_strength"
done
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  "runtime cluster_muc_occupancies table lock" \
  "BEGIN; LOCK TABLE public.cluster_muc_occupancies IN ROW EXCLUSIVE MODE; ROLLBACK"
cluster_muc_occupancy_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_muc_actor_authorize('00000000-0000-4000-8000-00000000204a',
         'role-ci-admin@ci.northstar.invalid/ci204','Muc0204ActorMuc0204ActorMuc0204ActorMuc0204ActorMuc0204ActorMuc0');
SELECT public.northstar_muc_room_reserve(
         '00000000-0000-4000-8000-00000000204a','ci-0204-room',
         '00000000-0000-0000-0000-000000000012',NULL,
         pg_catalog.decode(pg_catalog.repeat('ab',32),'hex'),'role-ci-admin@ci.northstar.invalid/ci204');
SELECT occupancy_epoch>=1 FROM public.northstar_muc_room_advance_sequences(
         '00000000-0000-4000-8000-00000000204a',TRUE);
SELECT pg_catalog.count(occupancy.room_id)=0
  FROM public.muc_rooms room
  LEFT JOIN LATERAL public.northstar_cluster_muc_occupancy_join(
         room.id,room.room_epoch,'00000000-0000-4000-8000-00000000204b',
         room.next_occupancy_epoch-1,room.config_version,'local',
         '00000000-0000-0000-0000-000000000012','role-ci-admin@ci.northstar.invalid',
         'role-ci-admin@ci.northstar.invalid/ci204','ci',pg_catalog.decode(pg_catalog.repeat('ef',32),'hex'),
         NULL,'ci-node','00000000-0000-4000-8000-00000000204c',1,NULL,
         'participant','owner','<presence/>',60) occupancy ON TRUE
 WHERE room.id='00000000-0000-4000-8000-00000000204a';
SELECT pg_catalog.count(occupancy.room_id)=0
  FROM public.muc_rooms room
  LEFT JOIN LATERAL public.northstar_cluster_muc_occupancy_join(
         room.id,room.room_epoch,'00000000-0000-4000-8000-00000000204b',
         room.next_occupancy_epoch,room.config_version,'local',
         '00000000-0000-0000-0000-000000000012','role-ci-admin@ci.northstar.invalid',
         'role-ci-admin@ci.northstar.invalid/ci204','ci',pg_catalog.decode(pg_catalog.repeat('ef',32),'hex'),
         NULL,'ci-node','00000000-0000-4000-8000-00000000204c',1,NULL,
         'moderator','owner','<presence/>',60) occupancy ON TRUE
 WHERE room.id='00000000-0000-4000-8000-00000000204a';
SELECT pg_catalog.count(occupancy.room_id)=1
  FROM public.muc_rooms room
  LEFT JOIN LATERAL public.northstar_cluster_muc_occupancy_join(
         room.id,room.room_epoch,'00000000-0000-4000-8000-00000000204b',
         room.next_occupancy_epoch-1,room.config_version,'local',
         '00000000-0000-0000-0000-000000000012','role-ci-admin@ci.northstar.invalid',
         'role-ci-admin@ci.northstar.invalid/ci204','ci',pg_catalog.decode(pg_catalog.repeat('ef',32),'hex'),
         NULL,'ci-node','00000000-0000-4000-8000-00000000204c',1,NULL,
         'moderator','owner','<presence/>',60) occupancy ON TRUE
 WHERE room.id='00000000-0000-4000-8000-00000000204a';
SELECT state='active' AND affiliation='owner' AND role='moderator'
  FROM public.cluster_muc_occupancies
 WHERE room_id='00000000-0000-4000-8000-00000000204a'
   AND occupant_incarnation='00000000-0000-4000-8000-00000000204b';
SELECT public.northstar_cluster_muc_occupancy_renew(
         room_id,room_epoch,occupant_incarnation,occupancy_epoch,full_jid,nick,
         connection_uuid,connection_epoch,'ci-other-node',60) IS FALSE
   AND public.northstar_cluster_muc_occupancy_renew(
         room_id,room_epoch,occupant_incarnation,occupancy_epoch,full_jid,nick,
         connection_uuid,connection_epoch,'ci-node',5) IS NULL
   AND public.northstar_cluster_muc_occupancy_renew(
         room_id,room_epoch,occupant_incarnation,occupancy_epoch,full_jid,nick,
         connection_uuid,connection_epoch,'ci-node',60)
  FROM public.cluster_muc_occupancies
 WHERE room_id='00000000-0000-4000-8000-00000000204a';
SELECT pg_catalog.count(*)=1 FROM public.northstar_cluster_muc_occupancy_lock_exact(
         '00000000-0000-4000-8000-00000000204a',NULL,'00000000-0000-4000-8000-00000000204b',
         (SELECT occupancy_epoch FROM public.cluster_muc_occupancies
           WHERE room_id='00000000-0000-4000-8000-00000000204a'),
         'role-ci-admin@ci.northstar.invalid/ci204','ci','00000000-0000-4000-8000-00000000204c',1,
         'ci-node',FALSE,TRUE);
SELECT public.northstar_cluster_muc_occupancy_set_target_affiliation(
         room_id,room_epoch,occupant_incarnation,occupancy_epoch,full_jid,nick,
         connection_uuid,connection_epoch,'member') IS FALSE
   AND public.northstar_cluster_muc_occupancy_expire(
         room_id,occupant_incarnation,occupancy_epoch,connection_uuid,connection_epoch) IS FALSE
  FROM public.cluster_muc_occupancies
 WHERE room_id='00000000-0000-4000-8000-00000000204a';
SELECT pg_catalog.count(*)=0 FROM public.northstar_cluster_muc_occupancy_revoke_room(
         '00000000-0000-4000-8000-00000000204a','00000000-0000-4000-8000-0000000020fc');
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_cluster_muc_occupancy_renew_batch(
         '{}'::jsonb,'ci-node',60))=0
   AND public.northstar_cluster_muc_occupancy_lock_rooms(ARRAY[NULL]::uuid[],NULL) IS NULL;
SELECT state='active' AND affiliation='owner'
  FROM public.cluster_muc_occupancies
 WHERE room_id='00000000-0000-4000-8000-00000000204a';
SELECT public.northstar_cluster_muc_occupancy_set_role(
         room_id,room_epoch,occupant_incarnation,occupancy_epoch,full_jid,nick,
         connection_uuid,connection_epoch,'none')
  FROM public.cluster_muc_occupancies
 WHERE room_id='00000000-0000-4000-8000-00000000204a';
SELECT state='revoked' AND role='none' AND ended_at IS NOT NULL
  FROM public.cluster_muc_occupancies
 WHERE room_id='00000000-0000-4000-8000-00000000204a';
ROLLBACK;
PSQL
)
[[ "$cluster_muc_occupancy_walk_ok" == $'t\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt' ]] \
  || fail "0204 runtime cluster MUC occupancy capabilities misbehaved: $cluster_muc_occupancy_walk_ok"

# Migration 0243 (C2S MUC actors): without its own stream's credential a
# hosted actor proves nothing, a remote actor may not present one, and a MUC
# change without a proven actor is refused. Every probe rolls back.
muc_actor_refusals_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_muc_actor_authorize('00000000-0000-4000-8000-00000000205a',
         'role-ci-admin@ci.northstar.invalid/ci202',pg_catalog.repeat('F',64)) IS FALSE;
SELECT public.northstar_muc_actor_authorize('00000000-0000-4000-8000-00000000205a',
         'role-ci-admin@ci.northstar.invalid/ci202','Muc0203ActorMuc0203ActorMuc0203ActorMuc0203ActorMuc0203ActorMuc0') IS FALSE;
SELECT public.northstar_muc_actor_authorize('00000000-0000-4000-8000-00000000205a',
         'role-ci-admin@ci.northstar.invalid/ci202',NULL) IS FALSE;
SELECT public.northstar_muc_actor_authorize('00000000-0000-4000-8000-00000000205a',
         'role-ci-admin@ci.northstar.invalid/ci203','Muc0202ActorMuc0202ActorMuc0202ActorMuc0202ActorMuc0202ActorMuc0') IS FALSE;
SELECT public.northstar_muc_actor_authorize('00000000-0000-4000-8000-00000000205a',
         'someone@remote.invalid/x','Muc0202ActorMuc0202ActorMuc0202ActorMuc0202ActorMuc0202ActorMuc0') IS FALSE;
SELECT public.northstar_muc_room_reserve(
         '00000000-0000-4000-8000-00000000205a','ci-0243-room',
         '00000000-0000-0000-0000-000000000012',NULL,
         pg_catalog.decode(pg_catalog.repeat('ab',32),'hex'),
         'role-ci-admin@ci.northstar.invalid/ci202') IS NOT TRUE;
SELECT NOT EXISTS (SELECT 1 FROM public.muc_rooms WHERE id='00000000-0000-4000-8000-00000000205a');
ROLLBACK;
PSQL
)
[[ "$muc_actor_refusals_ok" == $'t\nt\nt\nt\nt\nt\nt' ]] \
  || fail "0243 runtime MUC actor proofs misbehaved: $muc_actor_refusals_ok"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime MUC affiliation change without a proven actor' \
  "BEGIN; SELECT public.northstar_muc_room_reserve('00000000-0000-4000-8000-00000000205b','ci-0243-unproven',NULL,'owner@remote.invalid',pg_catalog.decode(pg_catalog.repeat('ab',32),'hex'),'owner@remote.invalid/x'); SELECT public.northstar_muc_affiliation_set('00000000-0000-4000-8000-00000000205b','00000000-0000-0000-0000-000000000013',NULL,'owner',FALSE); ROLLBACK"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw MUC transaction authority read' \
  'SELECT 1 FROM public.muc_transaction_authorities LIMIT 1'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw MUC transaction authority insertion' \
  "INSERT INTO public.muc_transaction_authorities(transaction_id,room_id,source) VALUES(pg_catalog.pg_current_xact_id(),pg_catalog.gen_random_uuid(),'system')"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime hosted domain change' \
  "UPDATE public.deployment_xmpp_domain SET domain='remote.invalid'"
for muc_actor_helper in \
  "public.northstar_hosted_domain()" \
  "public.northstar_jid_is_hosted('role-ci-admin@ci.northstar.invalid')" \
  "public.northstar_stream_credential_actor(pg_catalog.repeat('F',64))" \
  "public.northstar_muc_authority_record(pg_catalog.gen_random_uuid(),'system',NULL,NULL,NULL,NULL)" \
  "public.northstar_muc_authority_require(pg_catalog.gen_random_uuid(),'owner',NULL,NULL,NULL)" \
  "public.northstar_muc_authority_recorded(pg_catalog.gen_random_uuid(),'system',NULL,NULL)"; do
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime private MUC actor helper $muc_actor_helper" \
    "SELECT $muc_actor_helper"
done
[[ "$(control_psql --dbname="$database_name" --tuples-only --no-align \
  --command="SELECT domain='ci.northstar.invalid' FROM public.deployment_xmpp_domain")" == 't' ]] \
  || fail 'migration did not record the hosted XMPP domain'
psql_as "$migrator_role" "$migrator_password" --quiet \
  --command="DELETE FROM public.deployment_session_leases WHERE full_jid IN ('role-ci-admin@ci.northstar.invalid/ci202','role-ci-admin@ci.northstar.invalid/ci203','role-ci-admin@ci.northstar.invalid/ci204')" >/dev/null

# Migration 0206: runtime keeps SELECT on pep_nodes, pep_items and
# pep_subscriptions and writes or locks them only through sixteen pinned
# capabilities.  Every probe runs as runtime inside BEGIN ... ROLLBACK and
# checks each effect in a later statement.
pep_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=16
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY['public.pep_nodes','public.pep_items',
                                       'public.pep_subscriptions']) relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_pep_node_create(uuid,text,text,int4,bool,text,bool,text[],text[],text)'::pg_catalog.regprocedure,
   'public.northstar_pep_node_configure(uuid,text,text,int4,bool,text,bool,text[],text[],text)'::pg_catalog.regprocedure,
   'public.northstar_pep_node_delete(uuid,text,text)'::pg_catalog.regprocedure,
   'public.northstar_pep_items_publish(uuid,text,text[],text[],text)'::pg_catalog.regprocedure,
   'public.northstar_pep_items_replace(uuid,text,text,int4,bool,text,bool,text[],text[],text[],text[],text)'::pg_catalog.regprocedure,
   'public.northstar_pep_items_purge(uuid,text,text)'::pg_catalog.regprocedure,
   'public.northstar_pep_items_retract(uuid,text,text[],text)'::pg_catalog.regprocedure,
   'public.northstar_pep_subscription_insert(uuid,text,text,text,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_pep_subscription_bind(uuid,text,text,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_pep_subscription_delete(uuid,text,text,text,text)'::pg_catalog.regprocedure,
   'public.northstar_pep_subscriptions_cancel_inaccessible(uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_pep_node_lock(uuid,text,bool)'::pg_catalog.regprocedure,
   'public.northstar_pep_items_lock(uuid,text,text[])'::pg_catalog.regprocedure,
   'public.northstar_pep_item_lock_latest(uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_pep_subscription_lock(uuid,text,text,text)'::pg_catalog.regprocedure,
   'public.northstar_pep_audience_lock(uuid,text,text)'::pg_catalog.regprocedure);
PSQL
)
[[ "$pep_acl_ok" == 't' ]] \
  || fail '0206 PEP capabilities are not pinned definers, or a PEP table is still writable'
for pep_relation in pep_nodes pep_items pep_subscriptions; do
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $pep_relation insertion" \
    "INSERT INTO public.$pep_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $pep_relation update" \
    "UPDATE public.$pep_relation SET owner_id=owner_id WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $pep_relation deletion" \
    "DELETE FROM public.$pep_relation WHERE false"
  for pep_row_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $pep_relation FOR $pep_row_lock_strength" \
      "SELECT 1 FROM public.$pep_relation WHERE false FOR $pep_row_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $pep_relation table lock" \
    "BEGIN; LOCK TABLE public.$pep_relation IN ROW EXCLUSIVE MODE; ROLLBACK"
done
# Migration 0244: every PEP change below runs on role-ci-admin's own stream.
issue_ci_muc_credential '00000000-0000-0000-0000-000000000012' \
  'role-ci-admin@ci.northstar.invalid/ci' '00000000-0000-4000-8000-0000000244cc' 'Pep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0'
pep_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_pep_node_create('00000000-0000-0000-0000-000000000012','ci-0206','open',2,TRUE,'on_sub',TRUE,'{}','{}','Pep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0')
   AND NOT public.northstar_pep_node_create('00000000-0000-0000-0000-000000000012','ci-0206','open',2,TRUE,'on_sub',TRUE,'{}','{}','Pep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0')
   AND public.northstar_pep_node_create('00000000-0000-0000-0000-000000000012','ci-0206-bad','bogus',2,TRUE,'on_sub',TRUE,'{}','{}','Pep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0') IS NULL;
SELECT public.northstar_pep_items_publish('00000000-0000-0000-0000-000000000012','ci-0206',ARRAY['a','b','c'],ARRAY['1','2','3'],'Pep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0')
   AND public.northstar_pep_items_publish('00000000-0000-0000-0000-000000000012','ci-0206-none',ARRAY['a'],ARRAY['1'],'Pep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0') IS FALSE
   AND public.northstar_pep_items_publish('00000000-0000-0000-0000-000000000012','ci-0206',ARRAY['a'],ARRAY[]::text[],'Pep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0') IS NULL;
SELECT pg_catalog.string_agg(item_id,',' ORDER BY item_id)='b,c'
  FROM public.pep_items WHERE owner_id='00000000-0000-0000-0000-000000000012' AND node='ci-0206';
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_pep_node_lock('00000000-0000-0000-0000-000000000012','ci-0206',TRUE) WHERE max_items=2)=1
   AND (SELECT pg_catalog.count(*) FROM public.northstar_pep_node_lock('00000000-0000-0000-0000-000000000012','ci-0206',FALSE))=1
   AND (SELECT pg_catalog.count(*) FROM public.northstar_pep_items_lock('00000000-0000-0000-0000-000000000012','ci-0206',NULL))=2
   AND (SELECT pg_catalog.count(*) FROM public.northstar_pep_items_lock('00000000-0000-0000-0000-000000000012','ci-0206',ARRAY['c']))=1
   AND (SELECT item_id FROM public.northstar_pep_item_lock_latest('00000000-0000-0000-0000-000000000012','ci-0206'))='c';
SELECT public.northstar_pep_node_configure('00000000-0000-0000-0000-000000000012','ci-0206','open',2,FALSE,'on_sub',TRUE,'{}','{}','Pep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0');
SELECT pg_catalog.count(*)=0 FROM public.pep_items WHERE owner_id='00000000-0000-0000-0000-000000000012' AND node='ci-0206';
SELECT public.northstar_pep_items_replace('00000000-0000-0000-0000-000000000012','ci-0206','open',2,TRUE,'on_sub',TRUE,'{}','{}',ARRAY['x','y'],ARRAY['p','q'],'Pep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0')
   AND public.northstar_pep_items_replace('00000000-0000-0000-0000-000000000012','ci-0206','open',2,TRUE,'on_sub',TRUE,'{}','{}',ARRAY['x','y','z'],ARRAY['p','q','r'],'Pep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0') IS FALSE;
SELECT public.northstar_pep_items_retract('00000000-0000-0000-0000-000000000012','ci-0206',ARRAY['x'],'Pep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0')=1;
SELECT public.northstar_pep_items_purge('00000000-0000-0000-0000-000000000012','ci-0206','Pep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0')=1;
SELECT public.northstar_pep_subscription_insert('00000000-0000-0000-0000-000000000012','ci-0206','role-ci-admin@ci.northstar.invalid/ci','ci-0206-sub','00000000-0000-0000-0000-000000000012','Pep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0');
SELECT (SELECT subid FROM public.northstar_pep_subscription_lock('00000000-0000-0000-0000-000000000012','ci-0206','role-ci-admin@ci.northstar.invalid/ci','ci.northstar.invalid'))='ci-0206-sub'
   AND (SELECT pg_catalog.count(*) FROM public.northstar_pep_audience_lock('00000000-0000-0000-0000-000000000012','ci-0206','ci.northstar.invalid'))=1
   AND public.northstar_pep_subscription_bind('00000000-0000-0000-0000-000000000012','ci-0206','role-ci-admin@ci.northstar.invalid/ci','00000000-0000-0000-0000-000000000012','Pep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0') IS FALSE
   AND public.northstar_pep_subscriptions_cancel_inaccessible('00000000-0000-0000-0000-000000000012','role-ci-admin@ci.northstar.invalid')=0;
SELECT public.northstar_pep_subscription_delete('00000000-0000-0000-0000-000000000012','ci-0206','role-ci-admin@ci.northstar.invalid/ci','ci-0206-wrong','Pep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0') IS FALSE
   AND public.northstar_pep_subscription_delete('00000000-0000-0000-0000-000000000012','ci-0206','role-ci-admin@ci.northstar.invalid/ci',NULL,'Pep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0');
SELECT public.northstar_pep_node_delete('00000000-0000-0000-0000-000000000012','ci-0206','Pep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0');
SELECT NOT EXISTS (SELECT 1 FROM public.pep_nodes WHERE owner_id='00000000-0000-0000-0000-000000000012' AND node='ci-0206');
ROLLBACK;
PSQL
)
[[ "$pep_walk_ok" == $'t\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt' ]] \
  || fail "0206 runtime PEP capabilities misbehaved: $pep_walk_ok"

# Migration 0244 (C2S PEP and PubSub actors): the runtime with only an account
# id or a JID proves nothing. A hosted PubSub actor needs its own stream's
# credential, a remote one carries none, and the private proof helpers are not
# callable. Every probe rolls back.
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime PEP node creation with only the owner id' \
  "BEGIN; SELECT public.northstar_pep_node_create('00000000-0000-0000-0000-000000000012','ci-0244','open',2,TRUE,'on_sub',TRUE,'{}','{}',NULL); ROLLBACK"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime PEP node creation with a forged credential' \
  "BEGIN; SELECT public.northstar_pep_node_create('00000000-0000-0000-0000-000000000012','ci-0244','open',2,TRUE,'on_sub',TRUE,'{}','{}',pg_catalog.repeat('F',64)); ROLLBACK"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime PEP subscription for another bare JID' \
  "BEGIN; SELECT public.northstar_pep_subscription_insert('00000000-0000-0000-0000-000000000012','ci-0206','other@ci.northstar.invalid','ci-0244-other','00000000-0000-0000-0000-000000000012','Pep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0'); ROLLBACK"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime hosted PEP subscriber without its account' \
  "BEGIN; SELECT public.northstar_pep_subscription_insert('00000000-0000-0000-0000-000000000012','ci-0206','role-ci-admin@ci.northstar.invalid/ci','ci-0244-unbound',NULL,NULL); ROLLBACK"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime PubSub node creation as a hosted JID without a credential' \
  "BEGIN; SELECT public.northstar_pubsub_node_create('00000000-0000-0000-0000-00000000e244','ci-0244-node','role-ci-admin@ci.northstar.invalid','open','publishers',2,NULL,NULL,TRUE,TRUE,TRUE,TRUE,'never','leaf',TRUE,FALSE,FALSE,NULL,NULL,1024,0,'owner','{}',10,pg_catalog.clock_timestamp(),NULL); ROLLBACK"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime PubSub node creation as a remote JID with a credential' \
  "BEGIN; SELECT public.northstar_pubsub_node_create('00000000-0000-0000-0000-00000000e244','ci-0244-node','someone@remote.invalid','open','publishers',2,NULL,NULL,TRUE,TRUE,TRUE,TRUE,'never','leaf',TRUE,FALSE,FALSE,NULL,NULL,1024,0,'owner','{}',10,pg_catalog.clock_timestamp(),'Pep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0'); ROLLBACK"
pubsub_actor_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_pubsub_node_create('00000000-0000-0000-0000-00000000e244','ci-0244-node','role-ci-admin@ci.northstar.invalid','open','publishers',2,NULL,NULL,TRUE,TRUE,TRUE,TRUE,'never','leaf',TRUE,FALSE,FALSE,NULL,NULL,1024,0,'owner','{}',10,pg_catalog.clock_timestamp(),'Pep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0');
SELECT public.northstar_pubsub_items_publish('00000000-0000-0000-0000-00000000e244','role-ci-admin@ci.northstar.invalid',ARRAY['a'],ARRAY['<a/>'],1000000,pg_catalog.clock_timestamp(),'Pep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0');
SELECT public.northstar_pubsub_node_delete('00000000-0000-0000-0000-00000000e244','role-ci-admin@ci.northstar.invalid',NULL,pg_catalog.clock_timestamp(),'Pep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0');
ROLLBACK;
PSQL
)
[[ "$pubsub_actor_walk_ok" == $'t\nt\nt' ]] \
  || fail "0244 runtime PubSub capabilities refused a proven hosted actor: $pubsub_actor_walk_ok"
for pubsub_actor_helper in \
  "public.northstar_pep_owner_require('00000000-0000-0000-0000-000000000012','Pep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0244ActorPep0')" \
  "public.northstar_pep_subscriber_require('a@remote.invalid',NULL,NULL)" \
  "public.northstar_pep_subscription_actor_require('00000000-0000-0000-0000-000000000012','a@remote.invalid',NULL)" \
  "public.northstar_stream_jid_require('a@remote.invalid',NULL)"; do
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime private PEP/PubSub actor helper $pubsub_actor_helper" \
    "SELECT $pubsub_actor_helper"
done

# Migration 0208: runtime keeps SELECT on abuse_reports, abuse_report_evidence
# and abuse_appeals and writes or locks them only through eight pinned
# capabilities; three more (the purge predicate and the RFC 7622 identity
# lock and rewrite) are private to the migration role.  Every probe runs as
# runtime inside BEGIN ... ROLLBACK.
abuse_report_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=11
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     -- Migration 0218 marked the purge predicate VOLATILE (it reads
     -- clock_timestamp()); every abuse report capability is volatile.
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
         = (routine.proname NOT IN ('northstar_abuse_moderation_purge_eligible',
                                    'northstar_abuse_report_identity_lock',
                                    'northstar_abuse_report_identity_rewrite',
                                    'northstar_abuse_report_evidence_lock_table_share',
                                    'northstar_abuse_report_evidence_lock_record',
                                    'northstar_abuse_report_key_share'))
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY['public.abuse_reports','public.abuse_report_evidence',
                                       'public.abuse_appeals']) relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_abuse_report_create(uuid,uuid,text,text,text,uuid[],text[],text[],uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_abuse_appeal_create(uuid,uuid,uuid,text,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_abuse_moderation_update(text,uuid,uuid,text,text,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_abuse_moderation_purge_eligible(uuid,int8)'::pg_catalog.regprocedure,
   'public.northstar_abuse_moderation_purge_candidates(int8,int8)'::pg_catalog.regprocedure,
   'public.northstar_abuse_moderation_purge_delete(int8,uuid[])'::pg_catalog.regprocedure,
   'public.northstar_abuse_report_evidence_lock_table_share(uuid)'::pg_catalog.regprocedure,
   'public.northstar_abuse_report_evidence_lock_record(uuid)'::pg_catalog.regprocedure,
   'public.northstar_abuse_report_key_share(uuid)'::pg_catalog.regprocedure,
   'public.northstar_abuse_report_identity_lock()'::pg_catalog.regprocedure,
   'public.northstar_abuse_report_identity_rewrite(uuid[],text[],uuid[],text[])'::pg_catalog.regprocedure);
PSQL
)
[[ "$abuse_report_acl_ok" == 't' ]] \
  || fail '0208 abuse report capabilities are not pinned definers, or a report table is still writable'
for abuse_relation in abuse_reports abuse_report_evidence abuse_appeals; do
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $abuse_relation insertion" \
    "INSERT INTO public.$abuse_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $abuse_relation update" \
    "UPDATE public.$abuse_relation SET id=id WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $abuse_relation deletion" \
    "DELETE FROM public.$abuse_relation WHERE false"
  for abuse_row_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $abuse_relation FOR $abuse_row_lock_strength" \
      "SELECT 1 FROM public.$abuse_relation WHERE false FOR $abuse_row_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $abuse_relation table lock" \
    "BEGIN; LOCK TABLE public.$abuse_relation IN SHARE MODE; ROLLBACK"
done
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime abuse report identity lock' \
  'BEGIN; SELECT public.northstar_abuse_report_identity_lock(); ROLLBACK'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime abuse report identity rewrite' \
  "SELECT public.northstar_abuse_report_identity_rewrite('{}','{}','{}','{}')"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime abuse report evidence SHARE barrier' \
  "SELECT public.northstar_abuse_report_evidence_lock_table_share('00000000-0000-0000-0000-000000000012')"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime abuse moderation purge predicate' \
  "SELECT public.northstar_abuse_moderation_purge_eligible('00000000-0000-0000-0000-000000000208',0)"
abuse_report_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_abuse_report_create('00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000208','peer@ci.northstar.invalid','spam','',ARRAY['00000000-0000-0000-0000-000000000209']::uuid[],ARRAY['peer@ci.northstar.invalid/ci'],ARRAY['body'],NULL,repeat('R',64)) IS FALSE
   AND public.northstar_abuse_report_create('00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000208','peer@ci.northstar.invalid','bogus','',ARRAY['00000000-0000-0000-0000-000000000209']::uuid[],ARRAY['peer@ci.northstar.invalid/ci'],ARRAY['body'],NULL,repeat('R',64)) IS NULL;
SELECT public.northstar_abuse_appeal_create('00000000-0000-0000-0000-000000000208','00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000210','A reason that is long enough.',NULL,repeat('R',64)) IS FALSE
   AND public.northstar_abuse_appeal_create('00000000-0000-0000-0000-000000000208','00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000210','short',NULL,repeat('R',64)) IS NULL;
SELECT (SELECT outcome FROM public.northstar_abuse_moderation_update('report','00000000-0000-0000-0000-000000000208','00000000-0000-0000-0000-000000000012','reviewing','',NULL,repeat('R',64)))='not_found'
   AND NOT EXISTS (SELECT 1 FROM public.northstar_abuse_moderation_update('report','00000000-0000-0000-0000-000000000208','00000000-0000-0000-0000-000000000211','reviewing','',NULL,repeat('R',64)));
SELECT pg_catalog.count(*)=1 FROM public.audit_log
 WHERE action='admin.report.update' AND target='00000000-0000-0000-0000-000000000208'
   AND details->>'outcome'='not_found';
SELECT public.northstar_abuse_moderation_purge_delete(0,ARRAY[]::uuid[])=0
   AND public.northstar_abuse_moderation_purge_delete(0,ARRAY[NULL]::uuid[]) IS NULL
   AND (SELECT pg_catalog.count(*) FROM public.northstar_abuse_moderation_purge_candidates(-1,1))=0;
SELECT pg_catalog.count(*)>=0 FROM public.northstar_abuse_moderation_purge_candidates(0,1);
ROLLBACK;
PSQL
)
[[ "$abuse_report_walk_ok" == $'t\nt\nt\nt\nt\nt' ]] \
  || fail "0208 runtime abuse report capabilities misbehaved: $abuse_report_walk_ok"
# Migration 0246: only the legal hold capabilities call the report row
# barriers, inside SQL.
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime abuse report evidence row barrier' \
  "SELECT * FROM public.northstar_abuse_report_evidence_lock_record('00000000-0000-0000-0000-000000000209')"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime abuse report row barrier' \
  "SELECT * FROM public.northstar_abuse_report_key_share('00000000-0000-0000-0000-000000000208')"
# Migration 0209: runtime keeps SELECT on user_retention_policies, legal_holds
# and the six legal hold target tables and writes them only through two
# pinned capabilities.  Every probe runs as runtime inside BEGIN ... ROLLBACK.
legal_hold_retention_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=2
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY[
            'public.user_retention_policies','public.legal_holds',
            'public.legal_hold_personal_archives','public.legal_hold_muc_archives',
            'public.legal_hold_offline_messages','public.legal_hold_report_evidence',
            'public.legal_hold_scopes','public.legal_hold_offline_snapshots']) relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_user_retention_policy_apply(uuid,uuid,int4,int4,int4,int8,int8,int8,text)'::pg_catalog.regprocedure,
   'public.northstar_legal_hold_create(uuid,uuid,text,text,text,uuid,text[],uuid[],text)'::pg_catalog.regprocedure);
PSQL
)
[[ "$legal_hold_retention_acl_ok" == 't' ]] \
  || fail '0209 legal hold capabilities are not pinned definers, or a governance table is still writable'
for legal_hold_relation in user_retention_policies:user_id legal_holds:id \
  legal_hold_personal_archives:hold_id legal_hold_muc_archives:hold_id \
  legal_hold_offline_messages:hold_id legal_hold_report_evidence:hold_id \
  legal_hold_scopes:hold_id legal_hold_offline_snapshots:hold_id; do
  legal_hold_column=${legal_hold_relation#*:}
  legal_hold_relation=${legal_hold_relation%%:*}
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $legal_hold_relation insertion" \
    "INSERT INTO public.$legal_hold_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $legal_hold_relation update" \
    "UPDATE public.$legal_hold_relation SET $legal_hold_column=$legal_hold_column WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $legal_hold_relation deletion" \
    "DELETE FROM public.$legal_hold_relation WHERE false"
  for legal_hold_row_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $legal_hold_relation FOR $legal_hold_row_lock_strength" \
      "SELECT 1 FROM public.$legal_hold_relation WHERE false FOR $legal_hold_row_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $legal_hold_relation table lock" \
    "BEGIN; LOCK TABLE public.$legal_hold_relation IN ROW EXCLUSIVE MODE; ROLLBACK"
done
legal_hold_retention_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT outcome='applied' AND previous_personal_mam_days IS NULL
  FROM public.northstar_user_retention_policy_apply(
    '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000012',
    30,7,90,0,0,0,repeat('R',64));
SELECT personal_mam_days=30 AND updated_by='00000000-0000-0000-0000-000000000012'
  FROM public.user_retention_policies
 WHERE user_id='00000000-0000-0000-0000-000000000012';
SELECT NOT EXISTS (SELECT 1 FROM public.northstar_user_retention_policy_apply(
         '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000012',
         30,7,90,-1,0,0,repeat('R',64)))
   AND (SELECT outcome='forbidden' FROM public.northstar_user_retention_policy_apply(
         '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000012',
         30,7,29,0,0,0,repeat('R',64)))
   AND (SELECT outcome='missing' FROM public.northstar_user_retention_policy_apply(
         '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000209',
         30,7,90,0,0,0,repeat('R',64)))
   AND (SELECT outcome='forbidden' FROM public.northstar_user_retention_policy_apply(
         '00000000-0000-0000-0000-000000000209','00000000-0000-0000-0000-000000000012',
         30,7,90,0,0,0,repeat('R',64)));
SELECT outcome='applied' AND previous_personal_mam_days=30
  FROM public.northstar_user_retention_policy_apply(
    '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000012',
    NULL,NULL,NULL,0,0,0,repeat('R',64));
SELECT NOT EXISTS (SELECT 1 FROM public.user_retention_policies
                    WHERE user_id='00000000-0000-0000-0000-000000000012');
SELECT public.northstar_legal_hold_create(
         '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000209',
         'Role CI hold','role CI','capability walk','00000000-0000-0000-0000-000000000209',
         ARRAY['personal_archive_owner','offline_message_recipient'],
         ARRAY['00000000-0000-0000-0000-000000000012'::uuid,
               '00000000-0000-0000-0000-000000000012'::uuid],repeat('R',64))='created';
SELECT (SELECT pg_catalog.count(*)=2 FROM public.legal_hold_scopes
         WHERE hold_id='00000000-0000-0000-0000-000000000209')
   AND public.northstar_legal_hold_create(
         '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000210',
         'Role CI hold','role CI','capability walk','00000000-0000-0000-0000-000000000209',
         ARRAY['personal_archive_owner'],
         ARRAY['00000000-0000-0000-0000-000000000012'::uuid],repeat('R',64))='conflict'
   AND public.northstar_legal_hold_create(
         '00000000-0000-0000-0000-000000000209','00000000-0000-0000-0000-000000000211',
         'Role CI hold','role CI','capability walk','00000000-0000-0000-0000-000000000211',
         ARRAY['personal_archive_owner'],
         ARRAY['00000000-0000-0000-0000-000000000012'::uuid],repeat('R',64))='forbidden'
   AND public.northstar_legal_hold_create(
         '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000212',
         'Role CI hold','role CI','capability walk','00000000-0000-0000-0000-000000000212',
         ARRAY['personal_archive'],
         ARRAY['00000000-0000-0000-0000-000000000212'::uuid],repeat('R',64))='not_found'
   AND public.northstar_legal_hold_create(
         '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000213',
         ' ','role CI','capability walk','00000000-0000-0000-0000-000000000213',
         ARRAY['personal_archive_owner'],
         ARRAY['00000000-0000-0000-0000-000000000012'::uuid],repeat('R',64)) IS NULL;
SELECT NOT EXISTS (SELECT 1 FROM public.legal_holds
                    WHERE id IN ('00000000-0000-0000-0000-000000000210',
                                 '00000000-0000-0000-0000-000000000211',
                                 '00000000-0000-0000-0000-000000000212',
                                 '00000000-0000-0000-0000-000000000213'));
ROLLBACK;
PSQL
)
[[ "$legal_hold_retention_walk_ok" == $'t\nt\nt\nt\nt\nt\nt\nt' ]] \
  || fail "0209 runtime legal hold and retention capabilities misbehaved: $legal_hold_retention_walk_ok"

# Migration 0210: runtime keeps SELECT on governance_export_leases and
# legal_hold_export_display_cutoffs and opens, locks and completes export
# leases only through four pinned capabilities.  Every probe runs as runtime
# inside BEGIN ... ROLLBACK.
governance_export_lease_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=4
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY[
            'public.governance_export_leases',
            'public.legal_hold_export_display_cutoffs']) relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_governance_export_lease_lock(uuid,uuid,text,text)'::pg_catalog.regprocedure,
   'public.northstar_audit_export_lease_open(uuid,uuid,timestamptz,timestamptz,int4,text)'::pg_catalog.regprocedure,
   'public.northstar_legal_hold_export_lease_open(uuid,uuid,uuid,int4,text)'::pg_catalog.regprocedure,
   'public.northstar_governance_export_lease_complete(uuid,uuid,text,text)'::pg_catalog.regprocedure);
PSQL
)
[[ "$governance_export_lease_acl_ok" == 't' ]] \
  || fail '0210 export lease capabilities are not pinned definers, or a lease table is still writable'
for export_lease_relation in governance_export_leases:id \
  legal_hold_export_display_cutoffs:export_id; do
  export_lease_column=${export_lease_relation#*:}
  export_lease_relation=${export_lease_relation%%:*}
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $export_lease_relation insertion" \
    "INSERT INTO public.$export_lease_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $export_lease_relation update" \
    "UPDATE public.$export_lease_relation SET $export_lease_column=$export_lease_column WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $export_lease_relation deletion" \
    "DELETE FROM public.$export_lease_relation WHERE false"
  for export_lease_row_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $export_lease_relation FOR $export_lease_row_lock_strength" \
      "SELECT 1 FROM public.$export_lease_relation WHERE false FOR $export_lease_row_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $export_lease_relation table lock" \
    "BEGIN; LOCK TABLE public.$export_lease_relation IN ROW EXCLUSIVE MODE; ROLLBACK"
done
governance_export_lease_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_legal_hold_create(
         '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000220',
         'Role CI export hold','role CI','lease walk','00000000-0000-0000-0000-000000000220',
         ARRAY['personal_archive_owner'],
         ARRAY['00000000-0000-0000-0000-000000000012'::uuid],repeat('R',64))='created';
SELECT lease_expires_at=lease_snapshot_at+INTERVAL '900 seconds'
   AND lease_max_display_sequence>=0
  FROM public.northstar_legal_hold_export_lease_open(
    '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000220',
    '00000000-0000-0000-0000-000000000221',900,repeat('R',64));
SELECT NOT EXISTS (SELECT 1 FROM public.northstar_legal_hold_export_lease_open(
         '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000229',
         '00000000-0000-0000-0000-000000000223',900,repeat('R',64)))
   AND NOT EXISTS (SELECT 1 FROM public.northstar_legal_hold_export_lease_open(
         '00000000-0000-0000-0000-000000000209','00000000-0000-0000-0000-000000000220',
         '00000000-0000-0000-0000-000000000223',900,repeat('R',64)))
   AND NOT EXISTS (SELECT 1 FROM public.northstar_legal_hold_export_lease_open(
         '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000220',
         '00000000-0000-0000-0000-000000000223',901,repeat('R',64)));
SELECT (SELECT lease_hold_id='00000000-0000-0000-0000-000000000220'
               AND lease_max_display_sequence IS NOT NULL AND lease_completed_at IS NULL
          FROM public.northstar_governance_export_lease_lock(
            '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000221',
            'legal_hold',repeat('R',64)))
   AND NOT EXISTS (SELECT 1 FROM public.northstar_governance_export_lease_lock(
         '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000221','audit',repeat('R',64)))
   AND NOT EXISTS (SELECT 1 FROM public.northstar_governance_export_lease_lock(
         '00000000-0000-0000-0000-000000000209','00000000-0000-0000-0000-000000000221',
         'legal_hold',repeat('R',64)))
   AND NOT EXISTS (SELECT 1 FROM public.northstar_governance_export_lease_lock(
         '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000221','bogus',repeat('R',64)));
SELECT public.northstar_governance_export_lease_complete(
         '00000000-0000-0000-0000-000000000209','00000000-0000-0000-0000-000000000221',
         'legal_hold',repeat('R',64)) IS FALSE
   AND public.northstar_governance_export_lease_complete(
         '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000221',
         'bogus',repeat('R',64)) IS NULL
   AND public.northstar_governance_export_lease_complete(
         '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000221',
         'legal_hold',repeat('R',64)) IS TRUE
   AND public.northstar_governance_export_lease_complete(
         '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000221',
         'legal_hold',repeat('R',64)) IS FALSE;
SELECT lease_snapshot_max_id>=0
   AND lease_expires_at=lease_snapshot_at+INTERVAL '900 seconds'
  FROM public.northstar_audit_export_lease_open(
    '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000222',
    NULL,NULL,900,repeat('R',64));
SELECT NOT EXISTS (SELECT 1 FROM public.northstar_audit_export_lease_open(
         '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000224',
         '2026-01-02','2026-01-01',900,repeat('R',64)))
   AND NOT EXISTS (SELECT 1 FROM public.northstar_audit_export_lease_open(
         '00000000-0000-0000-0000-000000000209','00000000-0000-0000-0000-000000000224',
         NULL,NULL,900,repeat('R',64)))
   AND (SELECT pg_catalog.count(*)=2 FROM public.governance_export_leases
         WHERE id IN ('00000000-0000-0000-0000-000000000221',
                      '00000000-0000-0000-0000-000000000222',
                      '00000000-0000-0000-0000-000000000223',
                      '00000000-0000-0000-0000-000000000224'))
   AND (SELECT pg_catalog.count(*)=1 FROM public.legal_hold_export_display_cutoffs
         WHERE export_id='00000000-0000-0000-0000-000000000221');
ROLLBACK;
PSQL
)
[[ "$governance_export_lease_walk_ok" == $'t\nt\nt\nt\nt\nt\nt' ]] \
  || fail "0210 runtime export lease capabilities misbehaved: $governance_export_lease_walk_ok"

# Migration 0236: the REST administrator and owner capabilities take the
# caller's API session bearer. Runtime can execute the ten new identities but
# not the private binding helper; the actor-only identities are gone. Every
# probe runs as runtime inside BEGIN ... ROLLBACK.
admin_session_binding_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=11
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
         =(routine.proname<>'northstar_api_session_bind_actor')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND routine.proname<>'northstar_api_session_bind_actor'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND pg_catalog.to_regprocedure('public.northstar_legal_hold_create(uuid,uuid,text,text,text,uuid,text[],uuid[])') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_release_legal_hold(uuid,uuid,text,uuid)') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_lock_legal_hold_export(uuid,uuid,bool)') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_governance_export_lease_lock(uuid,uuid,text)') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_audit_export_lease_open(uuid,uuid,timestamptz,timestamptz,int4)') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_legal_hold_export_lease_open(uuid,uuid,uuid,int4)') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_governance_export_lease_complete(uuid,uuid,text)') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_offline_messages_clear(uuid)') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_muc_retention_policy_apply(uuid,uuid,int4,int8)') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_user_retention_policy_apply(uuid,uuid,int4,int4,int4,int8,int8,int8)') IS NULL
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_api_session_bind_actor(uuid,text,bool)'::pg_catalog.regprocedure,
   'public.northstar_legal_hold_create(uuid,uuid,text,text,text,uuid,text[],uuid[],text)'::pg_catalog.regprocedure,
   'public.northstar_release_legal_hold(uuid,uuid,text,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_lock_legal_hold_export(uuid,uuid,bool,text)'::pg_catalog.regprocedure,
   'public.northstar_governance_export_lease_lock(uuid,uuid,text,text)'::pg_catalog.regprocedure,
   'public.northstar_audit_export_lease_open(uuid,uuid,timestamptz,timestamptz,int4,text)'::pg_catalog.regprocedure,
   'public.northstar_legal_hold_export_lease_open(uuid,uuid,uuid,int4,text)'::pg_catalog.regprocedure,
   'public.northstar_governance_export_lease_complete(uuid,uuid,text,text)'::pg_catalog.regprocedure,
   'public.northstar_offline_messages_clear(uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_muc_retention_policy_apply(uuid,uuid,int4,int8,text)'::pg_catalog.regprocedure,
   'public.northstar_user_retention_policy_apply(uuid,uuid,int4,int4,int4,int8,int8,int8,text)'::pg_catalog.regprocedure);
PSQL
)
[[ "$admin_session_binding_acl_ok" == 't' ]] \
  || fail '0236 bearer-bound capabilities are not pinned definers, the helper is not private, or an actor-only identity survives'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime direct API session binding helper' \
  "SELECT public.northstar_api_session_bind_actor('00000000-0000-0000-0000-000000000012',repeat('R',64),TRUE)"
# The administrator's id with a made-up bearer, with the digest the runtime
# can read, or with no bearer acts for no one; the real bearer does.
admin_session_binding_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT authorized IS FALSE AND removed=0
  FROM public.northstar_offline_messages_clear(
    '00000000-0000-0000-0000-000000000012',repeat('A',64));
SELECT authorized IS FALSE
  FROM public.northstar_offline_messages_clear(
    '00000000-0000-0000-0000-000000000012',
    (SELECT pg_catalog.encode(session.token_hash,'hex') FROM public.api_sessions session
      WHERE session.id='00000000-0000-0000-0000-000000000236'));
SELECT authorized IS FALSE
  FROM public.northstar_offline_messages_clear('00000000-0000-0000-0000-000000000012',NULL);
SELECT outcome='forbidden' FROM public.northstar_user_retention_policy_apply(
         '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000012',
         30,NULL,NULL,0,0,0,repeat('A',64));
SELECT authorized
  FROM public.northstar_offline_messages_clear(
    '00000000-0000-0000-0000-000000000012',repeat('R',64));
SELECT NOT EXISTS (SELECT 1 FROM public.offline_messages);
ROLLBACK;
PSQL
)
[[ "$admin_session_binding_walk_ok" == $'t\nt\nt\nt\nt\nt' ]] \
  || fail '0236 a capability acted without the administrator'"'"'s own live API session bearer'

# Migration 0237: the remaining REST administrator capabilities take the
# caller's API session bearer, through the 0236 helper or, for the three that
# compared the session digest, by hashing it themselves. Runtime executes the
# nine new identities; the old ones are gone. Every probe runs as runtime
# inside BEGIN ... ROLLBACK.
admin_session_binding_rest_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=9
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND pg_catalog.to_regprocedure('public.northstar_invitation_create(uuid,uuid,bytea,text,int4,int4,uuid)') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_invitation_revoke(uuid,uuid,uuid)') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_abuse_moderation_update(text,uuid,uuid,text,text,uuid)') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_admin_runtime_setting_set(uuid,int8,text,bool,uuid,text)') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_api_operation_reconcile(uuid,uuid,int8,bool,jsonb,text)') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_api_operation_target_reconcile(uuid,uuid,int8,bool,jsonb,text)') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_user_set_status_api(uuid,int8,bytea,uuid,bool,bool)') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_user_revoke_compromised_credentials_api(uuid,int8,bytea,uuid)') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_upload_retry_dead_letter(uuid,int8,bytea,text,int8,uuid,uuid)') IS NULL
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_invitation_create(uuid,uuid,bytea,text,int4,int4,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_invitation_revoke(uuid,uuid,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_abuse_moderation_update(text,uuid,uuid,text,text,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_admin_runtime_setting_set(uuid,int8,text,bool,uuid,text,text)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_reconcile(uuid,uuid,int8,bool,jsonb,text,text)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_target_reconcile(uuid,uuid,int8,bool,jsonb,text,text)'::pg_catalog.regprocedure,
   'public.northstar_user_set_status_api(uuid,int8,text,uuid,bool,bool)'::pg_catalog.regprocedure,
   'public.northstar_user_revoke_compromised_credentials_api(uuid,int8,text,uuid)'::pg_catalog.regprocedure,
   'public.northstar_upload_retry_dead_letter(uuid,int8,text,text,int8,uuid,uuid)'::pg_catalog.regprocedure);
PSQL
)
[[ "$admin_session_binding_rest_acl_ok" == 't' ]] \
  || fail '0237 bearer-bound capabilities are not runtime-only pinned definers, or an old identity survives'
# The administrator's id with a made-up bearer or with the digest the runtime
# can read acts for no one; the real bearer does.
admin_session_binding_rest_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT NOT public.northstar_invitation_create('00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-0000000e0237',
         decode(repeat('37',32),'hex'),'binding',1,1,NULL,repeat('A',64))
   AND NOT public.northstar_invitation_create('00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-0000000e0237',
         decode(repeat('37',32),'hex'),'binding',1,1,NULL,(SELECT pg_catalog.encode(session.token_hash,'hex') FROM public.api_sessions session WHERE session.id='00000000-0000-0000-0000-000000000236'))
   AND public.northstar_invitation_create('00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-0000000e0237',
         decode(repeat('37',32),'hex'),'binding',1,1,NULL,repeat('R',64));
SELECT public.northstar_invitation_revoke('00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-0000000e0237',NULL,repeat('A',64)) IS NULL
   AND public.northstar_invitation_revoke('00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-0000000e0237',NULL,repeat('R',64))='revoked';
SELECT NOT EXISTS (SELECT 1 FROM public.northstar_abuse_moderation_update(
         'report','00000000-0000-0000-0000-000000000237','00000000-0000-0000-0000-000000000012','reviewing','',NULL,(SELECT pg_catalog.encode(session.token_hash,'hex') FROM public.api_sessions session WHERE session.id='00000000-0000-0000-0000-000000000236')))
   AND (SELECT outcome FROM public.northstar_abuse_moderation_update(
         'report','00000000-0000-0000-0000-000000000237','00000000-0000-0000-0000-000000000012','reviewing','',NULL,repeat('R',64)))='not_found';
SELECT public.northstar_admin_runtime_setting_set('00000000-0000-0000-0000-000000000012',(SELECT auth_generation FROM public.users WHERE id='00000000-0000-0000-0000-000000000012'),'island_mode',FALSE,NULL,'rest',repeat('A',64)) IS FALSE
   AND public.northstar_admin_runtime_setting_set('00000000-0000-0000-0000-000000000012',(SELECT auth_generation FROM public.users WHERE id='00000000-0000-0000-0000-000000000012'),'island_mode',FALSE,NULL,'rest',repeat('R',64));
SELECT public.northstar_user_set_status_api('00000000-0000-0000-0000-000000000012',(SELECT auth_generation FROM public.users WHERE id='00000000-0000-0000-0000-000000000012'),(SELECT pg_catalog.encode(session.token_hash,'hex') FROM public.api_sessions session WHERE session.id='00000000-0000-0000-0000-000000000236'),'00000000-0000-0000-0000-000000000013',FALSE,NULL)=-2
   AND public.northstar_user_set_status_api('00000000-0000-0000-0000-000000000012',(SELECT auth_generation FROM public.users WHERE id='00000000-0000-0000-0000-000000000012'),repeat('R',64),'00000000-0000-0000-0000-000000000013',FALSE,NULL)>=0;
SELECT public.northstar_upload_retry_dead_letter('00000000-0000-0000-0000-000000000012',(SELECT auth_generation FROM public.users WHERE id='00000000-0000-0000-0000-000000000012'),(SELECT pg_catalog.encode(session.token_hash,'hex') FROM public.api_sessions session WHERE session.id='00000000-0000-0000-0000-000000000236'),'storage_job',9223372036854775807,NULL,gen_random_uuid())='unauthorized'
   AND public.northstar_upload_retry_dead_letter('00000000-0000-0000-0000-000000000012',(SELECT auth_generation FROM public.users WHERE id='00000000-0000-0000-0000-000000000012'),repeat('R',64),'storage_job',9223372036854775807,NULL,gen_random_uuid())='unavailable';
SELECT public.northstar_user_revoke_compromised_credentials_api('00000000-0000-0000-0000-000000000012',(SELECT auth_generation FROM public.users WHERE id='00000000-0000-0000-0000-000000000012'),repeat('A',64),'00000000-0000-0000-0000-000000000013')=-2
   AND public.northstar_user_revoke_compromised_credentials_api('00000000-0000-0000-0000-000000000012',(SELECT auth_generation FROM public.users WHERE id='00000000-0000-0000-0000-000000000012'),repeat('R',64),'00000000-0000-0000-0000-000000000013')>=0;
SELECT pg_catalog.array_agg(public.northstar_user_reset_password_api('00000000-0000-0000-0000-000000000012',(SELECT auth_generation FROM public.users WHERE id='00000000-0000-0000-0000-000000000012'),attempt.bearer,attempt.target::pg_catalog.uuid,'$argon2id$' || repeat('x',64),pg_catalog.decode(repeat('01',16),'hex'),4096,pg_catalog.decode(repeat('02',32),'hex'),pg_catalog.decode(repeat('03',32),'hex'),NULL,NULL,NULL,NULL,NULL)>=0 ORDER BY attempt.step)='{f,f,t}'
  FROM (VALUES
         (1,(SELECT pg_catalog.encode(session.token_hash,'hex') FROM public.api_sessions session WHERE session.id='00000000-0000-0000-0000-000000000236'),'00000000-0000-0000-0000-000000000013'),
         (2,repeat('R',64),'00000000-0000-0000-0000-000000000012'),
         (3,repeat('R',64),'00000000-0000-0000-0000-000000000013')) AS attempt(step,bearer,target);
SELECT public.northstar_api_operation_reconcile(gen_random_uuid(),'00000000-0000-0000-0000-000000000012',(SELECT auth_generation FROM public.users WHERE id='00000000-0000-0000-0000-000000000012'),TRUE,NULL,NULL,repeat('R',64))='not_found'
   AND EXISTS (SELECT 1 FROM public.northstar_api_operation_target_reconcile(
         gen_random_uuid(),'00000000-0000-0000-0000-000000000012',(SELECT auth_generation FROM public.users WHERE id='00000000-0000-0000-0000-000000000012'),TRUE,NULL,NULL,repeat('R',64)) WHERE outcome='not_found');
ROLLBACK;
PSQL
)
[[ "$admin_session_binding_rest_walk_ok" == $'t\nt\nt\nt\nt\nt\nt\nt\nt' ]] \
  || fail "0237 a capability acted without the administrator's own live API session bearer: $admin_session_binding_rest_walk_ok"

# Migration 0216: runtime keeps SELECT on api_operation_journal,
# api_operation_kinds and api_operation_targets and enqueues, claims, leases,
# finishes, cancels, expires and reconciles operations only through
# twenty-seven pinned capabilities.  Every probe runs as runtime inside
# BEGIN ... ROLLBACK.
api_operation_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=27
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY[
            'public.api_operation_journal',
            'public.api_operation_kinds',
            'public.api_operation_targets']) relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_api_operation_lock(uuid)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_lease_lock(uuid,uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_enqueue(uuid,uuid,uuid,text,text,text,int2,jsonb,int4,int8,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_claim(uuid,int8)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_lease_renew(uuid,uuid,uuid,int8)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_point_of_no_return_mark(uuid,uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_succeed(uuid,uuid,uuid,jsonb)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_fail(uuid,uuid,uuid,text,jsonb)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_retry_schedule(uuid,uuid,uuid,text,timestamptz)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_cancel_pending(uuid,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_cancel_request(uuid,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_cancel_acknowledge(uuid,uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_cancel_finalize(uuid)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_authorization_revoke(uuid)'::pg_catalog.regprocedure,
   'public.northstar_api_operations_reject_revoked(int8)'::pg_catalog.regprocedure,
   'public.northstar_api_operations_expire_exhausted(int8)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_reconcile(uuid,uuid,int8,bool,jsonb,text,text)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_target_enqueue(uuid,text,int8,jsonb,int4,int8)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_target_claim(uuid,uuid,int8)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_target_parent_lock(uuid)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_target_lease_lock(uuid,uuid,uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_target_lease_renew(uuid,uuid,uuid,int8)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_target_point_of_no_return_mark(uuid,uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_target_succeed(uuid,uuid,uuid,jsonb)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_target_mark_indeterminate(uuid,uuid,uuid,uuid,uuid,uuid,text,jsonb)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_target_cancel_acknowledge(uuid,uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_api_operation_target_reconcile(uuid,uuid,int8,bool,jsonb,text,text)'::pg_catalog.regprocedure);
PSQL
)
[[ "$api_operation_acl_ok" == 't' ]] \
  || fail '0216 operation capabilities are not pinned definers, or an operation table is still writable'
for api_operation_relation in api_operation_journal:status \
  api_operation_kinds:kind api_operation_targets:status; do
  api_operation_column=${api_operation_relation#*:}
  api_operation_relation=${api_operation_relation%%:*}
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $api_operation_relation insertion" \
    "INSERT INTO public.$api_operation_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $api_operation_relation update" \
    "UPDATE public.$api_operation_relation SET $api_operation_column=$api_operation_column WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $api_operation_relation deletion" \
    "DELETE FROM public.$api_operation_relation WHERE false"
  for api_operation_row_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $api_operation_relation FOR $api_operation_row_lock_strength" \
      "SELECT 1 FROM public.$api_operation_relation WHERE false FOR $api_operation_row_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $api_operation_relation table lock" \
    "BEGIN; LOCK TABLE public.$api_operation_relation IN ROW EXCLUSIVE MODE; ROLLBACK"
done
api_operation_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT NOT EXISTS (SELECT 1 FROM public.northstar_api_operation_enqueue(
         gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),
         'reauthorize_until_effect','admin.broadcast',NULL,1::int2,'{}'::jsonb,
         0,3600,gen_random_uuid(),repeat('R',64)))
   AND NOT EXISTS (SELECT 1 FROM public.northstar_api_operation_enqueue(
         gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),
         'reauthorize_until_effect','admin.broadcast',NULL,1::int2,'{}'::jsonb,
         3,3600,gen_random_uuid(),repeat('R',64)));
SELECT NOT EXISTS (SELECT 1 FROM public.northstar_api_operation_claim(gen_random_uuid(),4))
   AND NOT EXISTS (SELECT 1 FROM public.northstar_api_operation_claim(gen_random_uuid(),30))
   AND NOT EXISTS (SELECT 1 FROM public.northstar_api_operation_target_claim(
         gen_random_uuid(),gen_random_uuid(),30));
SELECT public.northstar_api_operation_lease_renew(
         gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),301) IS NULL
   AND public.northstar_api_operation_lease_renew(
         gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),30) IS FALSE
   AND public.northstar_api_operation_point_of_no_return_mark(
         gen_random_uuid(),gen_random_uuid(),gen_random_uuid()) IS FALSE
   AND public.northstar_api_operation_cancel_request(gen_random_uuid(),gen_random_uuid(),repeat('R',64)) IS FALSE
   AND public.northstar_api_operation_target_succeed(
         gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),'{}'::jsonb) IS FALSE;
SELECT NOT EXISTS (SELECT 1 FROM public.northstar_api_operation_succeed(
         gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),'{}'::jsonb))
   AND NOT EXISTS (SELECT 1 FROM public.northstar_api_operation_fail(
         gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),'Bad Code',NULL))
   AND NOT EXISTS (SELECT 1 FROM public.northstar_api_operation_lock(gen_random_uuid()))
   AND NOT EXISTS (SELECT 1 FROM public.northstar_api_operation_cancel_pending(
         gen_random_uuid(),gen_random_uuid(),repeat('R',64)));
SELECT public.northstar_api_operation_reconcile(
         gen_random_uuid(),gen_random_uuid(),0,FALSE,NULL,NULL,repeat('R',64)) IS NULL
   AND public.northstar_api_operation_reconcile(
         gen_random_uuid(),gen_random_uuid(),0,TRUE,NULL,NULL,repeat('R',64))='not_found'
   AND NOT EXISTS (SELECT 1 FROM public.northstar_api_operations_reject_revoked(0))
   AND NOT EXISTS (SELECT 1 FROM public.northstar_api_operations_expire_exhausted(1001))
   AND (SELECT pg_catalog.count(*) FROM public.northstar_api_operations_expire_exhausted(10)) >= 0;
ROLLBACK;
PSQL
)
[[ "$api_operation_walk_ok" == $'t\nt\nt\nt\nt' ]] \
  || fail "0216 runtime operation capabilities misbehaved: $api_operation_walk_ok"

# Migration 0241: the journal's actor is proven, not chosen. Runtime can read
# the administrator's id, generation and session digest but not the bearer,
# so enqueue and both cancels refuse any bearer but the administrator's own
# live one, and the generation on the row is the database's. The control
# role seeds a started reservation for the role CI administrator (bearer 64
# 'R') and one pending operation; every probe runs as runtime and rolls back.
control_psql --dbname="$database_name" --quiet <<'PSQL' >/dev/null
INSERT INTO public.users(id,username,password_hash) VALUES
  ('00000000-0000-0000-0000-000000000241','role-ci-operation-member','invalid');
INSERT INTO public.api_sessions(id,user_id,token_hash,expires_at) VALUES
  ('00000000-0000-0000-0000-000000000242','00000000-0000-0000-0000-000000000241',
   pg_catalog.sha256(pg_catalog.convert_to(repeat('M',64),'UTF8')),
   clock_timestamp()+INTERVAL '1 hour'),
  ('00000000-0000-0000-0000-000000000243','00000000-0000-0000-0000-000000000012',
   pg_catalog.sha256(pg_catalog.convert_to(repeat('X',64),'UTF8')),
   clock_timestamp()-INTERVAL '1 second');
INSERT INTO public.api_idempotency_records
  (id,scope_hash,principal_hash,scope_key_id,request_actor_id,ownership_actor_id,
   principal_kind,method,route,request_fingerprint,request_id,state,
   lease_token,lease_expires_at,expires_at)
VALUES
  ('00000000-0000-0000-0000-000000000244',decode(repeat('41',32),'hex'),
   decode(repeat('42',32),'hex'),'0011223344556677',
   '00000000-0000-0000-0000-000000000012','00000000-0000-0000-0000-000000000012',
   'admin','POST','/api/v1/admin/broadcast',decode(repeat('43',32),'hex'),
   '00000000-0000-0000-0000-000000000245','started',
   '00000000-0000-0000-0000-000000000246',
   clock_timestamp()+INTERVAL '1 hour',clock_timestamp()+INTERVAL '1 day'),
  ('00000000-0000-0000-0000-000000000247',decode(repeat('44',32),'hex'),
   decode(repeat('45',32),'hex'),'0011223344556677',
   '00000000-0000-0000-0000-000000000241','00000000-0000-0000-0000-000000000241',
   'admin','POST','/api/v1/admin/broadcast',decode(repeat('46',32),'hex'),
   '00000000-0000-0000-0000-000000000248','started',
   '00000000-0000-0000-0000-000000000249',
   clock_timestamp()+INTERVAL '1 hour',clock_timestamp()+INTERVAL '1 day');
PSQL
operation_actor_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
-- A forged bearer, the stored digest written as a bearer, the expired
-- session's bearer, another account's bearer and a member actor with its own
-- live bearer all enqueue nothing.
SELECT pg_catalog.bool_and(NOT EXISTS (SELECT 1 FROM public.northstar_api_operation_enqueue(
         '00000000-0000-0000-0000-000000000244','00000000-0000-0000-0000-000000000245',
         '00000000-0000-0000-0000-000000000012','reauthorize_until_effect',
         'admin.broadcast',NULL,1::int2,'{"message":"forged"}'::jsonb,3,3600,
         '00000000-0000-0000-0000-000000000246',candidate)))
  FROM pg_catalog.unnest(ARRAY[
         repeat('A',64),
         (SELECT pg_catalog.encode(session.token_hash,'hex') FROM public.api_sessions session
           WHERE session.id='00000000-0000-0000-0000-000000000236'),
         repeat('X',64),
         repeat('M',64)]) candidate;
SELECT NOT EXISTS (SELECT 1 FROM public.northstar_api_operation_enqueue(
         '00000000-0000-0000-0000-000000000247','00000000-0000-0000-0000-000000000248',
         '00000000-0000-0000-0000-000000000241','reauthorize_until_effect',
         'admin.broadcast',NULL,1::int2,'{"message":"member"}'::jsonb,3,3600,
         '00000000-0000-0000-0000-000000000249',repeat('M',64)));
-- The administrator's own bearer enqueues once; the row's actor and
-- generation are the database's.
SELECT operation.actor_id='00000000-0000-0000-0000-000000000012'
   AND operation.actor_subject_id='00000000-0000-0000-0000-000000000012'
   AND operation.actor_auth_generation=(SELECT auth_generation FROM public.users
                                         WHERE id='00000000-0000-0000-0000-000000000012')
  FROM public.northstar_api_operation_enqueue(
         '00000000-0000-0000-0000-000000000244','00000000-0000-0000-0000-000000000245',
         '00000000-0000-0000-0000-000000000012','reauthorize_until_effect',
         'admin.broadcast',NULL,1::int2,'{"message":"proven"}'::jsonb,3,3600,
         '00000000-0000-0000-0000-000000000246',repeat('R',64)) operation;
-- Cancels: a forged or member bearer leaves the pending operation alone;
-- the administrator's own bearer cancels it and is recorded.
SELECT NOT EXISTS (SELECT 1 FROM public.northstar_api_operation_cancel_pending(
         (SELECT id FROM public.api_operation_journal WHERE request_id='00000000-0000-0000-0000-000000000245'),
         '00000000-0000-0000-0000-000000000012',repeat('A',64)))
   AND NOT EXISTS (SELECT 1 FROM public.northstar_api_operation_cancel_pending(
         (SELECT id FROM public.api_operation_journal WHERE request_id='00000000-0000-0000-0000-000000000245'),
         '00000000-0000-0000-0000-000000000241',repeat('M',64)))
   AND public.northstar_api_operation_cancel_request(
         (SELECT id FROM public.api_operation_journal WHERE request_id='00000000-0000-0000-0000-000000000245'),
         '00000000-0000-0000-0000-000000000241',repeat('M',64)) IS FALSE
   AND (SELECT status FROM public.api_operation_journal
         WHERE request_id='00000000-0000-0000-0000-000000000245')='pending';
SELECT canceled.status='canceled'
   AND canceled.cancel_requested_by='00000000-0000-0000-0000-000000000012'
  FROM public.northstar_api_operation_cancel_pending(
         (SELECT id FROM public.api_operation_journal WHERE request_id='00000000-0000-0000-0000-000000000245'),
         '00000000-0000-0000-0000-000000000012',repeat('R',64)) canceled;
ROLLBACK;
PSQL
)
[[ "$operation_actor_ok" == $'t\nt\nt\nt\nt' ]] \
  || fail "0241 the API operation journal accepted an actor the database did not prove: $operation_actor_ok"
control_psql --dbname="$database_name" --quiet <<'PSQL' >/dev/null
DELETE FROM public.api_idempotency_records
 WHERE id IN ('00000000-0000-0000-0000-000000000244','00000000-0000-0000-0000-000000000247');
DELETE FROM public.api_sessions
 WHERE id IN ('00000000-0000-0000-0000-000000000242','00000000-0000-0000-0000-000000000243');
DELETE FROM public.users WHERE id='00000000-0000-0000-0000-000000000241';
PSQL

# Migration 0242: registration takes no policy from its caller and writes an
# account only with a one-time registration grant from the authentication
# login, bound to the account id, username, password hash and verifiers. Only
# that login changes registration_policy. The probes open registration for
# the block and restore the setting afterwards.
registration_authority_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.has_function_privilege('northstar_auth',
         'public.northstar_registration_policy_apply(bool,int4)','EXECUTE')
   AND pg_catalog.has_function_privilege('northstar_auth',
         'public.northstar_auth_registration_grant_issue(uuid,text,bytea)','EXECUTE')
   AND pg_catalog.has_function_privilege('northstar_runtime',
         'public.northstar_user_register(uuid,text,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,text,uuid,uuid)','EXECUTE')
   AND NOT EXISTS (
     SELECT 1 FROM pg_catalog.unnest(ARRAY[
       'northstar_runtime','northstar_storage','northstar_commands','northstar_backup'
     ]::pg_catalog.text[]) AS workload(name)
      WHERE pg_catalog.has_function_privilege(workload.name,
              'public.northstar_registration_policy_apply(bool,int4)','EXECUTE')
         OR pg_catalog.has_function_privilege(workload.name,
              'public.northstar_auth_registration_grant_issue(uuid,text,bytea)','EXECUTE')
         OR pg_catalog.has_function_privilege(workload.name,
              'public.northstar_registration_material_digest(text,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea)','EXECUTE'))
   AND NOT pg_catalog.has_function_privilege('northstar_auth',
         'public.northstar_registration_material_digest(text,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea)','EXECUTE')
   AND NOT pg_catalog.has_function_privilege('northstar_auth',
         'public.northstar_user_register(uuid,text,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,text,uuid,uuid)','EXECUTE')
   AND pg_catalog.to_regprocedure('public.northstar_user_register(uuid,text,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,bytea,bool,int4,uuid)') IS NULL
   AND pg_catalog.has_table_privilege('northstar_runtime','public.registration_policy','SELECT')
   AND pg_catalog.has_table_privilege('northstar_backup','public.registration_policy','SELECT')
   AND NOT pg_catalog.has_table_privilege('northstar_runtime','public.registration_policy',
                                         'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
   AND NOT pg_catalog.has_table_privilege('northstar_auth','public.registration_policy','SELECT')
   AND NOT EXISTS (
     SELECT 1 FROM pg_catalog.aclexplode(
       (SELECT relacl FROM pg_catalog.pg_class
         WHERE oid='public.registration_policy'::pg_catalog.regclass)) AS acl
      WHERE acl.grantee=0);
PSQL
)
[[ "$registration_authority_acl_ok" == 't' ]] \
  || fail '0242 registration authority is not exactly partitioned'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime registration policy change' \
  "SELECT public.northstar_registration_policy_apply(false,1000000)"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime registration grant issuance' \
  "SELECT public.northstar_auth_registration_grant_issue(pg_catalog.gen_random_uuid(),'role-ci-forged',decode(repeat('26',32),'hex'))"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime registration policy update' \
  "UPDATE public.registration_policy SET invitation_required=false WHERE false"
registration_closed_before=$(control_psql --dbname="$database_name" --tuples-only --no-align \
  --command="SELECT enabled FROM public.admin_runtime_settings WHERE key='registration_closed'")
control_psql --dbname="$database_name" --quiet <<'PSQL' >/dev/null
UPDATE public.admin_runtime_settings SET enabled=false WHERE key='registration_closed';
INSERT INTO public.invitation_tokens(id,token_hash,label,max_uses)
VALUES ('00000000-0000-0000-0000-000000000250',
        pg_catalog.sha256(pg_catalog.convert_to('role-ci-registration-invitation','UTF8')),
        'role-ci-registration',5);
PSQL
[[ "$(psql_as "$auth_role" "$auth_password" --tuples-only --no-align \
  --command="SELECT public.northstar_registration_policy_apply(true,1000) IS NOT NULL")" == 't' ]] \
  || fail 'the authentication login could not set the registration policy'
registration_digest=$(control_psql --dbname="$database_name" --tuples-only --no-align \
  --command="SELECT pg_catalog.encode(public.northstar_registration_material_digest('role-ci-registrant','\$argon2id\$northstar-ci-registration',decode(repeat('61',16),'hex'),4096,decode(repeat('62',32),'hex'),decode(repeat('63',32),'hex'),NULL,NULL,NULL,NULL),'hex')")
registration_grant=$(psql_as "$auth_role" "$auth_password" --tuples-only --no-align \
  --command="SELECT public.northstar_auth_registration_grant_issue('00000000-0000-0000-0000-000000000251','role-ci-registrant',decode('${registration_digest}','hex'))")
[[ "$registration_grant" =~ ^[0-9a-f-]{36}$ ]] \
  || fail 'the authentication login could not grant a registration'
registration_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<PSQL
BEGIN;
-- Each probe is its own statement, so every call sees the one before it.
-- Invitation-only per the database's policy: no invitation, or the stored
-- invitation digest written as the invitation, is refused before the grant.
SELECT public.northstar_user_register('00000000-0000-0000-0000-000000000251','role-ci-registrant','\$argon2id\$northstar-ci-registration',decode(repeat('61',16),'hex'),4096,decode(repeat('62',32),'hex'),decode(repeat('63',32),'hex'),NULL,NULL,NULL,NULL,NULL,NULL,'${registration_grant}')='invitation_rejected';
SELECT public.northstar_user_register('00000000-0000-0000-0000-000000000251','role-ci-registrant','\$argon2id\$northstar-ci-registration',decode(repeat('61',16),'hex'),4096,decode(repeat('62',32),'hex'),decode(repeat('63',32),'hex'),NULL,NULL,NULL,NULL,(SELECT pg_catalog.encode(token.token_hash,'hex') FROM public.invitation_tokens token WHERE token.id='00000000-0000-0000-0000-000000000250'),NULL,'${registration_grant}')='invitation_rejected';
-- With the invitation: no grant, a forged grant, or the grant for other
-- verifiers writes nothing.
SELECT public.northstar_user_register('00000000-0000-0000-0000-000000000251','role-ci-registrant','\$argon2id\$northstar-ci-registration',decode(repeat('61',16),'hex'),4096,decode(repeat('62',32),'hex'),decode(repeat('63',32),'hex'),NULL,NULL,NULL,NULL,'role-ci-registration-invitation',NULL,NULL)='grant_rejected';
SELECT public.northstar_user_register('00000000-0000-0000-0000-000000000251','role-ci-registrant','\$argon2id\$northstar-ci-registration',decode(repeat('61',16),'hex'),4096,decode(repeat('62',32),'hex'),decode(repeat('63',32),'hex'),NULL,NULL,NULL,NULL,'role-ci-registration-invitation',NULL,pg_catalog.gen_random_uuid())='grant_rejected';
SELECT public.northstar_user_register('00000000-0000-0000-0000-000000000251','role-ci-registrant','\$argon2id\$northstar-ci-forged-password',decode(repeat('61',16),'hex'),4096,decode(repeat('62',32),'hex'),decode(repeat('63',32),'hex'),NULL,NULL,NULL,NULL,'role-ci-registration-invitation',NULL,'${registration_grant}')='grant_rejected';
SELECT NOT EXISTS (SELECT 1 FROM public.users WHERE username='role-ci-registrant');
-- The granted registration is written once; the grant cannot be replayed
-- for another account.
SELECT public.northstar_user_register('00000000-0000-0000-0000-000000000251','role-ci-registrant','\$argon2id\$northstar-ci-registration',decode(repeat('61',16),'hex'),4096,decode(repeat('62',32),'hex'),decode(repeat('63',32),'hex'),NULL,NULL,NULL,NULL,'role-ci-registration-invitation',NULL,'${registration_grant}')='created';
SELECT public.northstar_user_register('00000000-0000-0000-0000-000000000252','role-ci-registrant-two','\$argon2id\$northstar-ci-registration',decode(repeat('61',16),'hex'),4096,decode(repeat('62',32),'hex'),decode(repeat('63',32),'hex'),NULL,NULL,NULL,NULL,'role-ci-registration-invitation',NULL,'${registration_grant}')='grant_rejected';
SELECT use_count=1 FROM public.invitation_tokens WHERE id='00000000-0000-0000-0000-000000000250';
ROLLBACK;
PSQL
)
[[ "$registration_ok" == $'t\nt\nt\nt\nt\nt\nt\nt\nt' ]] \
  || fail "0242 registration wrote an account without the database's policy or a matching grant: $registration_ok"
control_psql --dbname="$database_name" --quiet \
  --set=closed="$registration_closed_before" <<'PSQL' >/dev/null
UPDATE public.admin_runtime_settings SET enabled=(:'closed')::boolean WHERE key='registration_closed';
DELETE FROM public.invitation_tokens WHERE id='00000000-0000-0000-0000-000000000250';
DELETE FROM public.auth_issuance_grants WHERE purpose='registration';
PSQL

# Migration 0227: runtime keeps SELECT on admin_runtime_settings and seeds or
# changes settings only through two pinned capabilities.
# Every probe runs as runtime inside BEGIN ... ROLLBACK.
admin_runtime_setting_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=2
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY[
            'public.admin_runtime_settings']) relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_admin_runtime_settings_initialize(bool,bool,bool)'::pg_catalog.regprocedure,
   'public.northstar_admin_runtime_setting_set(uuid,int8,text,bool,uuid,text,text)'::pg_catalog.regprocedure);
PSQL
)
[[ "$admin_runtime_setting_acl_ok" == 't' ]] \
  || fail '0227 admin runtime setting capabilities are not pinned definers, or a admin runtime setting table is still writable'
for admin_runtime_setting_relation in admin_runtime_settings:enabled; do
  admin_runtime_setting_column=${admin_runtime_setting_relation#*:}
  admin_runtime_setting_relation=${admin_runtime_setting_relation%%:*}
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $admin_runtime_setting_relation insertion" \
    "INSERT INTO public.$admin_runtime_setting_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $admin_runtime_setting_relation update" \
    "UPDATE public.$admin_runtime_setting_relation SET $admin_runtime_setting_column=$admin_runtime_setting_column WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $admin_runtime_setting_relation deletion" \
    "DELETE FROM public.$admin_runtime_setting_relation WHERE false"
  for admin_runtime_setting_row_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $admin_runtime_setting_relation FOR $admin_runtime_setting_row_lock_strength" \
      "SELECT 1 FROM public.$admin_runtime_setting_relation WHERE false FOR $admin_runtime_setting_row_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $admin_runtime_setting_relation table lock" \
    "BEGIN; LOCK TABLE public.$admin_runtime_setting_relation IN ROW EXCLUSIVE MODE; ROLLBACK"
done
admin_runtime_setting_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_admin_runtime_setting_set(NULL,0,'island_mode',TRUE,NULL,'rest',repeat('R',64)) IS NULL
   AND public.northstar_admin_runtime_setting_set(gen_random_uuid(),0,'maintenance',TRUE,NULL,'rest',repeat('R',64)) IS NULL
   AND public.northstar_admin_runtime_setting_set(gen_random_uuid(),0,'island_mode',TRUE,NULL,'cli',repeat('R',64)) IS NULL;
SELECT public.northstar_admin_runtime_setting_set(gen_random_uuid(),0,'island_mode',TRUE,NULL,'rest',repeat('R',64)) IS FALSE;
SELECT public.northstar_admin_runtime_settings_initialize(NULL,FALSE,FALSE) IS NULL
   AND public.northstar_admin_runtime_settings_initialize(FALSE,TRUE,TRUE);
ROLLBACK;
PSQL
)
[[ "$admin_runtime_setting_walk_ok" == $'t\nt\nt' ]] \
  || fail "0227 runtime admin runtime setting capabilities misbehaved: $admin_runtime_setting_walk_ok"

# Migration 0229: runtime keeps SELECT on the cluster key and node-instance
# tables and their history, and writes or locks them only through six pinned
# capabilities.
# Every probe runs as runtime inside BEGIN ... ROLLBACK.
cluster_authority_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=6
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY[
            'public.cluster_key_deployments',
            'public.cluster_key_deployment_history',
            'public.cluster_node_instances',
            'public.cluster_node_instance_history']) relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_cluster_key_authority_lock(text,text,int8,text,text,bool)'::pg_catalog.regprocedure,
   'public.northstar_cluster_node_instance_lock(text,text,uuid,int8,text,int8,bool)'::pg_catalog.regprocedure,
   'public.northstar_cluster_key_deployment_reconcile(text,text,int8,text,text,text,text,text,text,bool,bool)'::pg_catalog.regprocedure,
   'public.northstar_cluster_node_instance_claim(text,text,uuid,text,int8,int8)'::pg_catalog.regprocedure,
   'public.northstar_cluster_node_instance_heartbeat(text,text,uuid,int8,text,int8,int8)'::pg_catalog.regprocedure,
   'public.northstar_cluster_node_instance_release(text,text,uuid,int8,text,int8)'::pg_catalog.regprocedure);
PSQL
)
[[ "$cluster_authority_acl_ok" == 't' ]] \
  || fail '0229 cluster authority capabilities are not pinned definers, or a cluster authority table is still writable'
for cluster_authority_relation in cluster_key_deployments:epoch \
  cluster_key_deployment_history:epoch \
  cluster_node_instances:lease_until \
  cluster_node_instance_history:lease_until; do
  cluster_authority_column=${cluster_authority_relation#*:}
  cluster_authority_relation=${cluster_authority_relation%%:*}
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $cluster_authority_relation insertion" \
    "INSERT INTO public.$cluster_authority_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $cluster_authority_relation update" \
    "UPDATE public.$cluster_authority_relation SET $cluster_authority_column=$cluster_authority_column WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $cluster_authority_relation deletion" \
    "DELETE FROM public.$cluster_authority_relation WHERE false"
  for cluster_authority_row_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $cluster_authority_relation FOR $cluster_authority_row_lock_strength" \
      "SELECT 1 FROM public.$cluster_authority_relation WHERE false FOR $cluster_authority_row_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $cluster_authority_relation table lock" \
    "BEGIN; LOCK TABLE public.$cluster_authority_relation IN ROW EXCLUSIVE MODE; ROLLBACK"
done
cluster_authority_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_cluster_key_deployment_reconcile(NULL,'node-a',1,'AAAAAAAAAAAAAAAA','AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',NULL,NULL,NULL,NULL,TRUE,TRUE) IS NULL
   AND public.northstar_cluster_key_deployment_reconcile('role-ci.invalid','node a',1,'AAAAAAAAAAAAAAAA','AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',NULL,NULL,NULL,NULL,TRUE,TRUE) IS NULL
   AND public.northstar_cluster_key_deployment_reconcile('role-ci.invalid','node-a',1,'short','AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',NULL,NULL,NULL,NULL,TRUE,TRUE) IS NULL;
SELECT public.northstar_cluster_key_authority_lock('role-ci.invalid','node-a',1,'AAAAAAAAAAAAAAAA','AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',FALSE) IS FALSE
   AND public.northstar_cluster_node_instance_lock('role-ci.invalid','node-a',gen_random_uuid(),1,'AAAAAAAAAAAAAAAA',1,TRUE) IS FALSE
   AND NOT EXISTS (SELECT 1 FROM public.northstar_cluster_node_instance_claim('role-ci.invalid','node-a',gen_random_uuid(),'AAAAAAAAAAAAAAAA',1,90))
   AND NOT EXISTS (SELECT 1 FROM public.northstar_cluster_node_instance_claim('role-ci.invalid','node-a',gen_random_uuid(),'AAAAAAAAAAAAAAAA',1,89))
   AND public.northstar_cluster_node_instance_heartbeat('role-ci.invalid','node-a',gen_random_uuid(),1,'AAAAAAAAAAAAAAAA',1,90) IS FALSE
   AND public.northstar_cluster_node_instance_release('role-ci.invalid','node-a',gen_random_uuid(),1,'AAAAAAAAAAAAAAAA',1) IS FALSE;
SELECT public.northstar_cluster_key_deployment_reconcile('role-ci.invalid','node-a',1,'AAAAAAAAAAAAAAAA','AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',NULL,NULL,NULL,NULL,TRUE,TRUE)
   AND public.northstar_cluster_key_deployment_reconcile('role-ci.invalid','node-a',1,'BBBBBBBBBBBBBBBB','AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',NULL,NULL,NULL,NULL,TRUE,TRUE) IS FALSE;
ROLLBACK;
PSQL
)
[[ "$cluster_authority_walk_ok" == $'t\nt\nt' ]] \
  || fail "0229 runtime cluster authority capabilities misbehaved: $cluster_authority_walk_ok"
# Migration 0232: runtime keeps SELECT on the deployment capacity limits,
# shards, allocations and account counters, and rewrites them only through the
# pinned reconcile capability.
# Every probe runs as runtime inside BEGIN ... ROLLBACK.
deployment_capacity_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=1
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY[
            'public.deployment_capacity_limits',
            'public.deployment_capacity_shards',
            'public.deployment_capacity_allocations',
            'public.deployment_account_capacity']) relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_deployment_capacity_reconcile(int8,int8,int8,int8,int8,int8,int8)'::pg_catalog.regprocedure);
PSQL
)
[[ "$deployment_capacity_acl_ok" == 't' ]] \
  || fail '0232 deployment capacity capabilities are not pinned definers, or a deployment capacity table is still writable'
for deployment_capacity_relation in deployment_capacity_limits:configured_at \
  deployment_capacity_shards:used \
  deployment_capacity_allocations:shard \
  deployment_account_capacity:used; do
  deployment_capacity_column=${deployment_capacity_relation#*:}
  deployment_capacity_relation=${deployment_capacity_relation%%:*}
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $deployment_capacity_relation insertion" \
    "INSERT INTO public.$deployment_capacity_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $deployment_capacity_relation update" \
    "UPDATE public.$deployment_capacity_relation SET $deployment_capacity_column=$deployment_capacity_column WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $deployment_capacity_relation deletion" \
    "DELETE FROM public.$deployment_capacity_relation WHERE false"
  for deployment_capacity_row_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $deployment_capacity_relation FOR $deployment_capacity_row_lock_strength" \
      "SELECT 1 FROM public.$deployment_capacity_relation WHERE false FOR $deployment_capacity_row_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $deployment_capacity_relation table lock" \
    "BEGIN; LOCK TABLE public.$deployment_capacity_relation IN ROW EXCLUSIVE MODE; ROLLBACK"
done
deployment_capacity_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT NOT EXISTS (SELECT 1 FROM public.northstar_deployment_capacity_reconcile(NULL,1,1,1,1,1,1))
   AND NOT EXISTS (SELECT 1 FROM public.northstar_deployment_capacity_reconcile(0,1,1,1,1,1,1))
   AND NOT EXISTS (SELECT 1 FROM public.northstar_deployment_capacity_reconcile(1,1,0,1,1,1,1))
   AND EXISTS (SELECT 1 FROM public.northstar_deployment_capacity_reconcile(9223372036854775807,1,1,1,1,1,1) WHERE change_kind='refused');
ROLLBACK;
PSQL
)
[[ "$deployment_capacity_walk_ok" == $'t' ]] \
  || fail "0232 runtime deployment capacity capabilities misbehaved: $deployment_capacity_walk_ok"
# Migration 0213: runtime keeps SELECT on api_idempotency_records and
# api_idempotency_capacity and admits, leases, completes and purges records
# only through twelve pinned capabilities.  Every probe runs as runtime inside
# BEGIN ... ROLLBACK.
api_idempotency_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=12
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY[
            'public.api_idempotency_records',
            'public.api_idempotency_capacity']) relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_api_idempotency_admit(bytea,bytea,bytea,bytea,bytea,text,uuid,text,text,text,uuid,int8,int8)'::pg_catalog.regprocedure,
   'public.northstar_api_idempotency_lease_recover(uuid,int8,bytea,bytea,bytea,text)'::pg_catalog.regprocedure,
   'public.northstar_api_idempotency_replay_rekey(uuid,bytea,bytea,bytea,bytea,bytea,text,bytea,bytea)'::pg_catalog.regprocedure,
   'public.northstar_api_idempotency_lease_renew(uuid,uuid,int8)'::pg_catalog.regprocedure,
   'public.northstar_api_idempotency_reservation_resume(uuid,uuid,int8)'::pg_catalog.regprocedure,
   'public.northstar_api_idempotency_guard_mark(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_api_idempotency_lease_yield(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_api_idempotency_lease_abandon(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_api_idempotency_session_bind(uuid,uuid,uuid,bytea,int8,timestamptz)'::pg_catalog.regprocedure,
   'public.northstar_api_idempotency_actor_bind(uuid,uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_api_idempotency_complete(uuid,uuid,int2,text,bytea,bytea,int8,uuid)'::pg_catalog.regprocedure,
   'public.northstar_api_idempotency_purge_expired(int8)'::pg_catalog.regprocedure);
PSQL
)
[[ "$api_idempotency_acl_ok" == 't' ]] \
  || fail '0213 idempotency capabilities are not pinned definers, or an idempotency table is still writable'
for api_idempotency_relation in api_idempotency_records:id \
  api_idempotency_capacity:active_records; do
  api_idempotency_column=${api_idempotency_relation#*:}
  api_idempotency_relation=${api_idempotency_relation%%:*}
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $api_idempotency_relation insertion" \
    "INSERT INTO public.$api_idempotency_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $api_idempotency_relation update" \
    "UPDATE public.$api_idempotency_relation SET $api_idempotency_column=$api_idempotency_column WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $api_idempotency_relation deletion" \
    "DELETE FROM public.$api_idempotency_relation WHERE false"
  for api_idempotency_row_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $api_idempotency_relation FOR $api_idempotency_row_lock_strength" \
      "SELECT 1 FROM public.$api_idempotency_relation WHERE false FOR $api_idempotency_row_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $api_idempotency_relation table lock" \
    "BEGIN; LOCK TABLE public.$api_idempotency_relation IN ROW EXCLUSIVE MODE; ROLLBACK"
done
api_idempotency_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT outcome='acquired'
   AND pg_catalog.set_config('northstar_role_ci.record',record_id::text,true) IS NOT NULL
   AND pg_catalog.set_config('northstar_role_ci.token',lease_token::text,true) IS NOT NULL
  FROM public.northstar_api_idempotency_admit(
    decode(repeat('e1',32),'hex'),NULL,decode(repeat('e2',32),'hex'),NULL,
    decode(repeat('e3',32),'hex'),'0123456789abcdef',NULL,'anonymous','POST',
    '/api/v1/role-ci',gen_random_uuid(),60,3600);
SELECT NOT EXISTS (SELECT 1 FROM public.northstar_api_idempotency_admit(
         decode(repeat('e1',31),'hex'),NULL,decode(repeat('e2',32),'hex'),NULL,
         decode(repeat('e3',32),'hex'),'0123456789abcdef',NULL,'anonymous','POST',
         '/api/v1/role-ci',gen_random_uuid(),60,3600))
   AND NOT EXISTS (SELECT 1 FROM public.northstar_api_idempotency_admit(
         decode(repeat('e1',32),'hex'),NULL,decode(repeat('e2',32),'hex'),NULL,
         decode(repeat('e3',32),'hex'),'0123456789abcdef',NULL,'anonymous','POST',
         '/api/v1/role-ci',gen_random_uuid(),301,3600));
SELECT public.northstar_api_idempotency_lease_renew(record_id,gen_random_uuid(),60) IS FALSE
   AND public.northstar_api_idempotency_lease_renew(record_id,lease_token,60) IS TRUE
   AND public.northstar_api_idempotency_guard_mark(record_id,lease_token) IS TRUE
   AND public.northstar_api_idempotency_reservation_resume(record_id,lease_token,301) IS NULL
  FROM (SELECT pg_catalog.current_setting('northstar_role_ci.record')::uuid AS record_id,
               pg_catalog.current_setting('northstar_role_ci.token')::uuid AS lease_token) walk;
SELECT public.northstar_api_idempotency_complete(
         record_id,lease_token,200::int2,'0123456789abcdef',decode(repeat('00',12),'hex'),
         '\x00'::bytea,3600,NULL) IS TRUE
   AND public.northstar_api_idempotency_lease_abandon(record_id,lease_token) IS FALSE
  FROM (SELECT pg_catalog.current_setting('northstar_role_ci.record')::uuid AS record_id,
               pg_catalog.current_setting('northstar_role_ci.token')::uuid AS lease_token) walk;
SELECT (SELECT outcome='existing' AND record_id=pg_catalog.current_setting('northstar_role_ci.record')::uuid
          FROM public.northstar_api_idempotency_admit(
            decode(repeat('e1',32),'hex'),NULL,decode(repeat('e2',32),'hex'),NULL,
            decode(repeat('e3',32),'hex'),'0123456789abcdef',NULL,'anonymous','POST',
            '/api/v1/role-ci',gen_random_uuid(),60,3600))
   AND public.northstar_api_idempotency_purge_expired(0) IS NULL
   AND public.northstar_api_idempotency_purge_expired(10) >= 0;
ROLLBACK;
PSQL
)
[[ "$api_idempotency_walk_ok" == $'t\nt\nt\nt\nt' ]] \
  || fail "0213 runtime idempotency capabilities misbehaved: $api_idempotency_walk_ok"


# Migration 0211: runtime keeps SELECT on mix_channels, mix_channel_roles,
# mix_allowed, mix_banned, mix_invitations and mix_muc_mirrors and writes or
# locks them only through twelve pinned capabilities; two helpers stay
# private to the migrator.  Every probe runs as runtime inside
# BEGIN ... ROLLBACK and checks each effect in a later statement.
mix_channel_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=12
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.count(*)=2 AND pg_catalog.bool_and(
          helper.prosecdef
          AND pg_catalog.pg_get_userbyid(helper.proowner)='northstar_migrator'
          AND helper.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
          AND NOT pg_catalog.has_function_privilege('northstar_runtime',helper.oid,'EXECUTE')
          AND NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(helper.proacl) acl
                           WHERE acl.grantee<>helper.proowner))
          FROM pg_catalog.pg_proc helper
         WHERE helper.oid IN (
   'public.northstar_mix_bare_jid_valid(text)'::pg_catalog.regprocedure,
   'public.northstar_mix_channel_role_grant(uuid,text,text)'::pg_catalog.regprocedure))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY['public.mix_channels','public.mix_channel_roles',
                                       'public.mix_allowed','public.mix_banned',
                                       'public.mix_invitations','public.mix_muc_mirrors']) relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_mix_channel_lock(uuid,bool)'::pg_catalog.regprocedure,
   'public.northstar_mix_channel_create(uuid,text,text,text,bool,int8,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_channel_set_info(uuid,text,text,text,jsonb,int8,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_channel_configure(uuid,text,text,text,bool,int4,int4,bool,bool,bool,text,bool,int8,text[],text[],bool,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_channel_destroy(uuid,text,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_channels_freeze_for_account_deletion(uuid,text,text,uuid,text,int8,bytea)'::pg_catalog.regprocedure,
   'public.northstar_mix_access_entry_put(uuid,bool,text,text,text,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_access_entry_remove(uuid,bool,text,text,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_invitation_issue(uuid,uuid,text,text,bytea,int8,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_invitation_consume(uuid,text,text,bytea)'::pg_catalog.regprocedure,
   'public.northstar_mix_muc_mirror_link(uuid,uuid,text,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_muc_mirrors_reconcile(text,text)'::pg_catalog.regprocedure);
PSQL
)
[[ "$mix_channel_acl_ok" == 't' ]] \
  || fail '0211 MIX channel capabilities are not pinned definers, or a MIX channel table is still writable'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime calls the private MIX role grant helper' \
  "SELECT public.northstar_mix_channel_role_grant('00000000-0000-0000-0000-000000000208','role-ci-admin@ci.northstar.invalid','owner')"
for mix_channel_relation in mix_channels mix_channel_roles mix_allowed mix_banned \
                            mix_invitations mix_muc_mirrors; do
  case "$mix_channel_relation" in
    mix_channels) mix_channel_column=id ;;
    mix_muc_mirrors) mix_channel_column=mix_channel_id ;;
    *) mix_channel_column=channel_id ;;
  esac
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $mix_channel_relation insertion" \
    "INSERT INTO public.$mix_channel_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $mix_channel_relation update" \
    "UPDATE public.$mix_channel_relation SET $mix_channel_column=$mix_channel_column WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $mix_channel_relation deletion" \
    "DELETE FROM public.$mix_channel_relation WHERE false"
  for mix_channel_row_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $mix_channel_relation FOR $mix_channel_row_lock_strength" \
      "SELECT 1 FROM public.$mix_channel_relation WHERE false FOR $mix_channel_row_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $mix_channel_relation table lock" \
    "BEGIN; LOCK TABLE public.$mix_channel_relation IN ROW EXCLUSIVE MODE; ROLLBACK"
done
# Migration 0245: the MIX walks act for role-ci-admin through a live stream
# credential; since 0249 an actor of another domain carries the peer-domain
# credential the authentication login issued for its connection.
issue_ci_muc_credential '00000000-0000-0000-0000-000000000012' \
  'role-ci-admin@ci.northstar.invalid/ci245' '00000000-0000-4000-8000-0000000245cc' 'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0'
[[ "$(psql_as "$auth_role" "$auth_password" --tuples-only --no-align \
  --command="SELECT public.northstar_peer_credential_issue('00000000-0000-4000-8000-0000000245dd','s2s','role-ci','remote.invalid','dialback',pg_catalog.sha256(pg_catalog.convert_to('Stranger0249Stranger0249Stranger0249Stranger0249Stranger0249Stra','UTF8')),600) IS NOT NULL")" == 't' ]] \
  || fail 'the authentication login could not issue the MIX walk peer credential'
mix_channel_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_mix_channel_create('00000000-0000-0000-0000-000000000208','mix.ci.northstar.invalid','ci-0208','role-ci-admin@ci.northstar.invalid',TRUE,1,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0')='created'
   AND public.northstar_mix_channel_create('00000000-0000-0000-0000-000000000209','mix.ci.northstar.invalid','ci-0208-b','role-ci-admin@ci.northstar.invalid',TRUE,1,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0')='quota'
   AND public.northstar_mix_channel_create('00000000-0000-0000-0000-000000000209','mix.ci.northstar.invalid','ci-0208','role-ci-admin@ci.northstar.invalid',TRUE,5,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0')='conflict'
   AND public.northstar_mix_channel_create('00000000-0000-0000-0000-000000000209','mix.ci.northstar.invalid','Bad','role-ci-admin@ci.northstar.invalid',TRUE,5,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0') IS NULL;
SELECT role='owner' AND local_user_id='00000000-0000-0000-0000-000000000012'
  FROM public.mix_channel_roles WHERE channel_id='00000000-0000-0000-0000-000000000208' AND jid='role-ci-admin@ci.northstar.invalid';
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_mix_channel_lock('00000000-0000-0000-0000-000000000208',TRUE))=1
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_channel_lock('00000000-0000-0000-0000-000000000208',FALSE))=1
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_channel_lock('00000000-0000-0000-0000-000000000208',NULL))=0;
SELECT public.northstar_mix_channel_set_info('00000000-0000-0000-0000-000000000208','role-ci-admin@ci.northstar.invalid','ci','0208','[]',0,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0')='applied'
   AND public.northstar_mix_channel_set_info('00000000-0000-0000-0000-000000000208','role-ci-admin@ci.northstar.invalid','ci','0208','[]',0,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0')='conflict'
   AND public.northstar_mix_channel_set_info('00000000-0000-0000-0000-000000000208','stranger@remote.invalid','ci','0208','[]',1,'Stranger0249Stranger0249Stranger0249Stranger0249Stranger0249Stra')='forbidden'
   AND public.northstar_mix_channel_set_info('00000000-0000-0000-0000-000000000208','role-ci-admin@ci.northstar.invalid','ci','0208','{}',1,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0') IS NULL;
SELECT public.northstar_mix_channel_configure('00000000-0000-0000-0000-000000000208','role-ci-admin@ci.northstar.invalid','allowlist','visible',FALSE,10,100,TRUE,TRUE,FALSE,'owners',FALSE,1,ARRAY['role-ci-admin@ci.northstar.invalid','peer@remote.invalid'],ARRAY[]::text[],TRUE,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0')='applied'
   AND public.northstar_mix_channel_configure('00000000-0000-0000-0000-000000000208','role-ci-admin@ci.northstar.invalid','allowlist','visible',FALSE,10,100,TRUE,TRUE,FALSE,'owners',FALSE,2,ARRAY[]::text[],NULL,TRUE,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0')='invalid_roles'
   AND public.northstar_mix_channel_configure('00000000-0000-0000-0000-000000000208','role-ci-admin@ci.northstar.invalid','allowlist','visible',FALSE,10,100,TRUE,TRUE,FALSE,'owners',FALSE,2,ARRAY['ghost@ci.northstar.invalid'],NULL,TRUE,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0')='no_account'
   AND public.northstar_mix_channel_configure('00000000-0000-0000-0000-000000000208','stranger@remote.invalid','allowlist','visible',FALSE,10,100,TRUE,TRUE,FALSE,'owners',FALSE,2,NULL,NULL,TRUE,'Stranger0249Stranger0249Stranger0249Stranger0249Stranger0249Stra')='forbidden'
   AND public.northstar_mix_channel_configure('00000000-0000-0000-0000-000000000208','role-ci-admin@ci.northstar.invalid','allowlist','hidden',FALSE,10,100,TRUE,TRUE,FALSE,'owners',FALSE,2,NULL,NULL,TRUE,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0') IS NULL;
SELECT (SELECT pg_catalog.count(*) FROM public.mix_channel_roles WHERE channel_id='00000000-0000-0000-0000-000000000208' AND role='owner')=2
   AND (SELECT access_model FROM public.mix_channels WHERE id='00000000-0000-0000-0000-000000000208')='allowlist';
SELECT public.northstar_mix_access_entry_put('00000000-0000-0000-0000-000000000208',TRUE,'evil.invalid','role-ci-admin@ci.northstar.invalid','spam','Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0')='stored'
   AND public.northstar_mix_access_entry_put('00000000-0000-0000-0000-000000000208',FALSE,'evil.invalid','role-ci-admin@ci.northstar.invalid',NULL,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0')='conflict'
   AND public.northstar_mix_access_entry_put('00000000-0000-0000-0000-000000000208',FALSE,'friend@remote.invalid','role-ci-admin@ci.northstar.invalid',NULL,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0')='stored'
   AND public.northstar_mix_access_entry_put('00000000-0000-0000-0000-000000000208',FALSE,'other@remote.invalid','stranger@remote.invalid',NULL,'Stranger0249Stranger0249Stranger0249Stranger0249Stranger0249Stra')='forbidden'
   AND public.northstar_mix_access_entry_put('00000000-0000-0000-0000-000000000208',FALSE,'Upper@remote.invalid','role-ci-admin@ci.northstar.invalid',NULL,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0') IS NULL
   AND public.northstar_mix_access_entry_remove('00000000-0000-0000-0000-000000000208',TRUE,'evil.invalid','role-ci-admin@ci.northstar.invalid','Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0')='removed'
   AND public.northstar_mix_access_entry_remove('00000000-0000-0000-0000-000000000208',TRUE,'evil.invalid','role-ci-admin@ci.northstar.invalid','Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0')='absent'
   AND public.northstar_mix_access_entry_remove('00000000-0000-0000-0000-000000000208',FALSE,'friend@remote.invalid','stranger@remote.invalid','Stranger0249Stranger0249Stranger0249Stranger0249Stranger0249Stra')='forbidden';
SELECT public.northstar_mix_invitation_issue('00000000-0000-0000-0000-000000000210','00000000-0000-0000-0000-000000000208','role-ci-admin@ci.northstar.invalid','guest@remote.invalid',decode(repeat('ab',32),'hex'),10,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0')
   AND public.northstar_mix_invitation_issue('00000000-0000-0000-0000-000000000211','00000000-0000-0000-0000-000000000208','stranger@remote.invalid','guest2@remote.invalid',decode(repeat('cd',32),'hex'),10,'Stranger0249Stranger0249Stranger0249Stranger0249Stranger0249Stra') IS FALSE
   AND public.northstar_mix_invitation_issue('00000000-0000-0000-0000-000000000211','00000000-0000-0000-0000-000000000208','role-ci-admin@ci.northstar.invalid','guest2@remote.invalid',decode('ab','hex'),10,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0') IS NULL;
SELECT expires_at-created_at=interval '60 seconds'
  FROM public.mix_invitations WHERE id='00000000-0000-0000-0000-000000000210';
SELECT public.northstar_mix_invitation_consume('00000000-0000-0000-0000-000000000208','role-ci-admin@ci.northstar.invalid','guest@remote.invalid',decode(repeat('ab',32),'hex'))
   AND public.northstar_mix_invitation_consume('00000000-0000-0000-0000-000000000208','role-ci-admin@ci.northstar.invalid','guest@remote.invalid',decode(repeat('ab',32),'hex')) IS FALSE;
SELECT EXISTS (SELECT 1 FROM public.mix_allowed WHERE channel_id='00000000-0000-0000-0000-000000000208' AND jid_pattern='guest@remote.invalid');
SELECT public.northstar_mix_muc_mirror_link('00000000-0000-0000-0000-000000000208','00000000-0000-0000-0000-000000000212','role-ci-admin@ci.northstar.invalid','ci.northstar.invalid')='missing'
   AND public.northstar_mix_muc_mirrors_reconcile('mix.ci.northstar.invalid','ci.northstar.invalid')=0
   AND public.northstar_mix_muc_mirrors_reconcile(NULL,'ci.northstar.invalid') IS NULL;
SELECT public.northstar_mix_channels_freeze_for_account_deletion('00000000-0000-0000-0000-000000000012','role-ci-admin@ci.northstar.invalid',NULL,NULL,NULL,NULL,NULL) IS NULL
   AND (SELECT owner_frozen_at IS NULL FROM public.mix_channels WHERE id='00000000-0000-0000-0000-000000000208');
SELECT public.northstar_mix_channel_destroy('00000000-0000-0000-0000-000000000208','stranger@remote.invalid','Stranger0249Stranger0249Stranger0249Stranger0249Stranger0249Stra') IS FALSE
   AND public.northstar_mix_channel_destroy('00000000-0000-0000-0000-000000000208','role-ci-admin@ci.northstar.invalid','Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0');
SELECT NOT EXISTS (SELECT 1 FROM public.mix_channels WHERE id='00000000-0000-0000-0000-000000000208');
ROLLBACK;
PSQL
)
[[ "$mix_channel_walk_ok" == $'t\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt' ]] \
  || fail "0211 runtime MIX channel capabilities misbehaved: $mix_channel_walk_ok"

# Migration 0212: runtime keeps SELECT on roster_items, roster_change_log,
# pending_presence_subscriptions and federated_presence_pending and writes or
# locks them only through twelve pinned capabilities.  Five private
# capabilities serve the XEP-0227 import and the identity migration, which run
# as the migrator.  Every probe runs as runtime inside BEGIN ... ROLLBACK.
roster_presence_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=17
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
         = (routine.oid IN (
   'public.northstar_roster_item_set_client(uuid,text,text,jsonb,int8)'::pg_catalog.regprocedure,
   'public.northstar_roster_item_set_subscription(uuid,text,text,text,bool,int8)'::pg_catalog.regprocedure,
   'public.northstar_roster_item_set_mix(uuid,text,text,bool)'::pg_catalog.regprocedure,
   'public.northstar_roster_item_remove(uuid,text,bool)'::pg_catalog.regprocedure,
   'public.northstar_roster_items_lock(uuid[],text[],bool)'::pg_catalog.regprocedure,
   'public.northstar_roster_owner_items_lock(uuid,bool)'::pg_catalog.regprocedure,
   'public.northstar_pending_presence_request(uuid,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_pending_presence_lock(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_pending_presence_delete(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_federated_presence_admit(uuid,text,text)'::pg_catalog.regprocedure,
   'public.northstar_federated_presence_lock(uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_federated_presence_delete(uuid,text)'::pg_catalog.regprocedure))
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY['public.roster_items','public.roster_change_log',
                                       'public.pending_presence_subscriptions',
                                       'public.federated_presence_pending']) relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_roster_item_set_client(uuid,text,text,jsonb,int8)'::pg_catalog.regprocedure,
   'public.northstar_roster_item_set_subscription(uuid,text,text,text,bool,int8)'::pg_catalog.regprocedure,
   'public.northstar_roster_item_set_mix(uuid,text,text,bool)'::pg_catalog.regprocedure,
   'public.northstar_roster_item_remove(uuid,text,bool)'::pg_catalog.regprocedure,
   'public.northstar_roster_items_lock(uuid[],text[],bool)'::pg_catalog.regprocedure,
   'public.northstar_roster_owner_items_lock(uuid,bool)'::pg_catalog.regprocedure,
   'public.northstar_pending_presence_request(uuid,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_pending_presence_lock(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_pending_presence_delete(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_federated_presence_admit(uuid,text,text)'::pg_catalog.regprocedure,
   'public.northstar_federated_presence_lock(uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_federated_presence_delete(uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_pie_import_roster_item(uuid,text,text,text,text,jsonb,bool)'::pg_catalog.regprocedure,
   'public.northstar_pie_import_pending_presence(uuid,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_pie_import_federated_presence(uuid,text,text)'::pg_catalog.regprocedure,
   'public.northstar_identity_lock_authorization_tables()'::pg_catalog.regprocedure,
   'public.northstar_identity_rewrite_roster_change(uuid,int8,text,text)'::pg_catalog.regprocedure);
PSQL
)
[[ "$roster_presence_acl_ok" == 't' ]] \
  || fail '0212 roster and presence capabilities are not pinned definers, or a roster table is still writable'
for roster_presence_target in roster_items:owner_id roster_change_log:owner_id \
    pending_presence_subscriptions:requester_id federated_presence_pending:recipient_id; do
  roster_presence_relation=${roster_presence_target%%:*}
  roster_presence_column=${roster_presence_target#*:}
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $roster_presence_relation insertion" \
    "INSERT INTO public.$roster_presence_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $roster_presence_relation update" \
    "UPDATE public.$roster_presence_relation SET $roster_presence_column=$roster_presence_column WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $roster_presence_relation deletion" \
    "DELETE FROM public.$roster_presence_relation WHERE false"
  for roster_presence_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $roster_presence_relation FOR $roster_presence_lock_strength" \
      "SELECT 1 FROM public.$roster_presence_relation WHERE false FOR $roster_presence_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $roster_presence_relation table lock" \
    "BEGIN; LOCK TABLE public.$roster_presence_relation IN ROW EXCLUSIVE MODE; ROLLBACK"
done
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  "runtime private northstar_pie_import_roster_item" \
  "SELECT public.northstar_pie_import_roster_item('11111111-1111-4111-8111-111111112081','ci@ci.northstar.invalid',NULL,'none',NULL,'[]'::jsonb,FALSE)"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  "runtime private northstar_pie_import_pending_presence" \
  "SELECT public.northstar_pie_import_pending_presence('11111111-1111-4111-8111-111111112082','11111111-1111-4111-8111-111111112081','<presence/>')"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  "runtime private northstar_pie_import_federated_presence" \
  "SELECT public.northstar_pie_import_federated_presence('11111111-1111-4111-8111-111111112081','ci@remote.invalid','<presence/>')"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  "runtime private northstar_identity_lock_authorization_tables" \
  "SELECT public.northstar_identity_lock_authorization_tables()"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  "runtime private northstar_identity_rewrite_roster_change" \
  "SELECT public.northstar_identity_rewrite_roster_change('11111111-1111-4111-8111-111111112081',1,'a@ci.northstar.invalid','b@ci.northstar.invalid')"
control_psql --dbname="$database_name" --quiet <<'PSQL'
INSERT INTO public.users(id,username,password_hash) VALUES
  ('11111111-1111-4111-8111-111111112081','northstar_ci_roster_a','ci-only-placeholder'),
  ('11111111-1111-4111-8111-111111112082','northstar_ci_roster_b','ci-only-placeholder');
PSQL
roster_presence_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_roster_item_set_client('11111111-1111-4111-8111-111111112081','a@ci.northstar.invalid','A','[]'::jsonb,2))=1
   AND (SELECT pg_catalog.count(*) FROM public.northstar_roster_item_set_client('11111111-1111-4111-8111-111111112081','x@ci.northstar.invalid','X','{}'::jsonb,2))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_roster_item_set_client('00000000-0000-0000-0000-000000002080','a@ci.northstar.invalid','A','[]'::jsonb,2))=0;
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_roster_item_set_client('11111111-1111-4111-8111-111111112081','b@ci.northstar.invalid',NULL,'[]'::jsonb,2))=1
   AND (SELECT pg_catalog.count(*) FROM public.northstar_roster_item_set_client('11111111-1111-4111-8111-111111112081','c@ci.northstar.invalid',NULL,'[]'::jsonb,2))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_roster_item_set_client('11111111-1111-4111-8111-111111112081','b@ci.northstar.invalid','B','[]'::jsonb,2))=1;
SELECT pg_catalog.count(*)=3 AND pg_catalog.max(version)=(SELECT roster_version FROM public.users WHERE id='11111111-1111-4111-8111-111111112081')
  FROM public.roster_change_log WHERE owner_id='11111111-1111-4111-8111-111111112081';
SELECT (SELECT subscription='to' AND approved FROM public.northstar_roster_item_set_subscription('11111111-1111-4111-8111-111111112081','a@ci.northstar.invalid','to',NULL,TRUE,2))
   AND (SELECT pg_catalog.count(*) FROM public.northstar_roster_item_set_subscription('11111111-1111-4111-8111-111111112081','a@ci.northstar.invalid','bogus',NULL,TRUE,2))=0
   AND (SELECT subscription='to' FROM public.northstar_roster_item_set_mix('11111111-1111-4111-8111-111111112081','mix@ci.northstar.invalid','Chan',TRUE));
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_roster_items_lock(ARRAY['11111111-1111-4111-8111-111111112081','11111111-1111-4111-8111-111111112081']::uuid[],ARRAY['a@ci.northstar.invalid','b@ci.northstar.invalid'],TRUE))=2
   AND (SELECT pg_catalog.count(*) FROM public.northstar_roster_owner_items_lock('11111111-1111-4111-8111-111111112081',FALSE))=3;
SELECT (SELECT removed FROM public.northstar_roster_item_remove('11111111-1111-4111-8111-111111112081','b@ci.northstar.invalid',FALSE))
   AND (SELECT pg_catalog.count(*) FROM public.northstar_roster_item_remove('11111111-1111-4111-8111-111111112081','nobody@ci.northstar.invalid',FALSE))=0
   AND (SELECT removed FROM public.northstar_roster_item_remove('11111111-1111-4111-8111-111111112081','nobody@ci.northstar.invalid',TRUE));
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_pending_presence_request('11111111-1111-4111-8111-111111112082','11111111-1111-4111-8111-111111112081','<presence type=''subscribe''/>'))=1
   AND (SELECT pg_catalog.count(*) FROM public.northstar_pending_presence_request('11111111-1111-4111-8111-111111112082','11111111-1111-4111-8111-111111112081','<presence type=''subscribe''/>'))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_pending_presence_request('11111111-1111-4111-8111-111111112081','11111111-1111-4111-8111-111111112081','<presence/>'))=0;
SELECT public.northstar_pending_presence_lock('11111111-1111-4111-8111-111111112082','11111111-1111-4111-8111-111111112081')
   AND public.northstar_pending_presence_delete('11111111-1111-4111-8111-111111112082','11111111-1111-4111-8111-111111112081')
   AND NOT public.northstar_pending_presence_delete('11111111-1111-4111-8111-111111112082','11111111-1111-4111-8111-111111112081');
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_federated_presence_admit('11111111-1111-4111-8111-111111112081','remote@remote.invalid','<presence/>'))=1
   AND (SELECT pg_catalog.count(*) FROM public.northstar_federated_presence_admit('11111111-1111-4111-8111-111111112081','remote@remote.invalid','<presence/>'))=0
   AND public.northstar_federated_presence_lock('11111111-1111-4111-8111-111111112081','remote@remote.invalid')
   AND public.northstar_federated_presence_delete('11111111-1111-4111-8111-111111112081','remote@remote.invalid')
   AND NOT public.northstar_federated_presence_delete('11111111-1111-4111-8111-111111112081','remote@remote.invalid');
ROLLBACK;
PSQL
)
[[ "$roster_presence_walk_ok" == $'t\nt\nt\nt\nt\nt\nt\nt\nt' ]] \
  || fail "0212 runtime roster and presence capabilities misbehaved: $roster_presence_walk_ok"

# Migration 0217: runtime keeps SELECT on blocked_jids, blocklist_revisions
# and blocklist_change_log and writes or locks them only through four pinned
# capabilities.  The journal and owner-lock helpers are reachable only from
# the definers, and the XEP-0227 import runs as the migrator.  Every probe
# runs as runtime inside BEGIN ... ROLLBACK.
blocklist_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=7
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
         = (routine.oid IN (
   'public.northstar_blocklist_block(uuid,text[])'::pg_catalog.regprocedure,
   'public.northstar_blocklist_unblock(uuid,text[])'::pg_catalog.regprocedure,
   'public.northstar_blocklist_unblock_all(uuid)'::pg_catalog.regprocedure,
   'public.northstar_blocked_jids_lock(uuid[])'::pg_catalog.regprocedure))
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY['public.blocked_jids','public.blocklist_revisions',
                                       'public.blocklist_change_log']) relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_blocklist_block(uuid,text[])'::pg_catalog.regprocedure,
   'public.northstar_blocklist_unblock(uuid,text[])'::pg_catalog.regprocedure,
   'public.northstar_blocklist_unblock_all(uuid)'::pg_catalog.regprocedure,
   'public.northstar_blocked_jids_lock(uuid[])'::pg_catalog.regprocedure,
   'public.northstar_blocklist_journal_change(uuid,text,text[])'::pg_catalog.regprocedure,
   'public.northstar_blocklist_lock_owner(uuid)'::pg_catalog.regprocedure,
   'public.northstar_pie_import_blocked_jid(uuid,text)'::pg_catalog.regprocedure);
PSQL
)
[[ "$blocklist_acl_ok" == 't' ]] \
  || fail '0217 blocklist capabilities are not pinned definers, or a blocklist table is still writable'
for blocklist_target in blocked_jids:owner_id blocklist_revisions:owner_id \
    blocklist_change_log:owner_id; do
  blocklist_relation=${blocklist_target%%:*}
  blocklist_column=${blocklist_target#*:}
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $blocklist_relation insertion" \
    "INSERT INTO public.$blocklist_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $blocklist_relation update" \
    "UPDATE public.$blocklist_relation SET $blocklist_column=$blocklist_column WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $blocklist_relation deletion" \
    "DELETE FROM public.$blocklist_relation WHERE false"
  for blocklist_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $blocklist_relation FOR $blocklist_lock_strength" \
      "SELECT 1 FROM public.$blocklist_relation WHERE false FOR $blocklist_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $blocklist_relation table lock" \
    "BEGIN; LOCK TABLE public.$blocklist_relation IN ROW EXCLUSIVE MODE; ROLLBACK"
done
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  "runtime private northstar_blocklist_journal_change" \
  "SELECT public.northstar_blocklist_journal_change('11111111-1111-4111-8111-111111112091','block',ARRAY['x@ci.northstar.invalid'])"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  "runtime private northstar_blocklist_lock_owner" \
  "SELECT public.northstar_blocklist_lock_owner('11111111-1111-4111-8111-111111112091')"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  "runtime private northstar_pie_import_blocked_jid" \
  "SELECT public.northstar_pie_import_blocked_jid('11111111-1111-4111-8111-111111112091','x@ci.northstar.invalid')"
control_psql --dbname="$database_name" --quiet <<'PSQL'
INSERT INTO public.users(id,username,password_hash) VALUES
  ('11111111-1111-4111-8111-111111112091','northstar_ci_blocklist_a','ci-only-placeholder'),
  ('11111111-1111-4111-8111-111111112092','northstar_ci_blocklist_b','ci-only-placeholder');
UPDATE public.users SET is_disabled=TRUE WHERE id='11111111-1111-4111-8111-111111112092';
PSQL
blocklist_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT (SELECT revision=1 AND changed=ARRAY['a@ci.northstar.invalid','b@ci.northstar.invalid'] FROM public.northstar_blocklist_block('11111111-1111-4111-8111-111111112091',ARRAY['b@ci.northstar.invalid','a@ci.northstar.invalid','a@ci.northstar.invalid']))
   AND (SELECT revision=1 AND changed=ARRAY[]::text[] FROM public.northstar_blocklist_block('11111111-1111-4111-8111-111111112091',ARRAY['a@ci.northstar.invalid']))
   AND (SELECT pg_catalog.count(*) FROM public.northstar_blocklist_block('11111111-1111-4111-8111-111111112091',ARRAY[]::text[]))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_blocklist_block('11111111-1111-4111-8111-111111112091',ARRAY[NULL]::text[]))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_blocklist_block('11111111-1111-4111-8111-111111112092',ARRAY['a@ci.northstar.invalid']))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_blocklist_block('00000000-0000-0000-0000-000000002090',ARRAY['a@ci.northstar.invalid']))=0;
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_blocklist_block('11111111-1111-4111-8111-111111112091',
          (SELECT pg_catalog.array_agg('q' || n || '@ci.northstar.invalid') FROM pg_catalog.generate_series(1,1023) n)))=0;
SELECT (SELECT revision=2 AND pg_catalog.cardinality(changed)=1022 FROM public.northstar_blocklist_block('11111111-1111-4111-8111-111111112091',
          (SELECT pg_catalog.array_agg('q' || n || '@ci.northstar.invalid') FROM pg_catalog.generate_series(1,1022) n)))
;
SELECT pg_catalog.count(*)=1024 FROM public.blocked_jids WHERE owner_id='11111111-1111-4111-8111-111111112091';
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_blocked_jids_lock(ARRAY['11111111-1111-4111-8111-111111112091']::uuid[]))=1024
   AND (SELECT pg_catalog.count(*) FROM public.northstar_blocked_jids_lock(ARRAY[NULL]::uuid[]))=0;
SELECT (SELECT revision=3 AND changed=ARRAY['a@ci.northstar.invalid'] FROM public.northstar_blocklist_unblock('11111111-1111-4111-8111-111111112091',ARRAY['a@ci.northstar.invalid','zz@ci.northstar.invalid']))
   AND (SELECT revision=3 AND changed=ARRAY[]::text[] FROM public.northstar_blocklist_unblock('11111111-1111-4111-8111-111111112091',ARRAY['a@ci.northstar.invalid']))
   AND (SELECT revision=4 AND pg_catalog.cardinality(changed)=1023 FROM public.northstar_blocklist_unblock_all('11111111-1111-4111-8111-111111112091'))
   AND (SELECT revision=4 AND changed=ARRAY[]::text[] FROM public.northstar_blocklist_unblock_all('11111111-1111-4111-8111-111111112091'))
   AND (SELECT pg_catalog.count(*) FROM public.northstar_blocklist_unblock_all('11111111-1111-4111-8111-111111112092'))=0;
SELECT pg_catalog.array_agg(action ORDER BY revision)=ARRAY['block','block','unblock','unblock-all']
   AND pg_catalog.max(revision)=(SELECT revision FROM public.blocklist_revisions WHERE owner_id='11111111-1111-4111-8111-111111112091')
  FROM public.blocklist_change_log WHERE owner_id='11111111-1111-4111-8111-111111112091';
ROLLBACK;
PSQL
)
[[ "$blocklist_walk_ok" == $'t\nt\nt\nt\nt\nt\nt' ]] \
  || fail "0217 runtime blocklist capabilities misbehaved: $blocklist_walk_ok"

# Migration 0219: runtime keeps SELECT on privacy_lists, privacy_list_items,
# privacy_default_lists and privacy_active_sessions and writes or locks them
# only through twelve pinned capabilities.  Every probe runs as runtime inside
# BEGIN ... ROLLBACK.
privacy_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=12
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY['public.privacy_lists','public.privacy_list_items',
                                       'public.privacy_default_lists',
                                       'public.privacy_active_sessions']) relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_privacy_list_replace(uuid,text,bigint[],text[],text[],text[],boolean[],boolean[],boolean[],boolean[])'::pg_catalog.regprocedure,
   'public.northstar_privacy_list_remove(uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_privacy_default_select(uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_privacy_default_clear(uuid)'::pg_catalog.regprocedure,
   'public.northstar_privacy_active_session_select(uuid,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_privacy_active_session_clear(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_privacy_active_sessions_renew(uuid[])'::pg_catalog.regprocedure,
   'public.northstar_privacy_active_sessions_reap(bigint)'::pg_catalog.regprocedure,
   'public.northstar_privacy_active_session_lock(uuid,uuid,timestamp with time zone,text)'::pg_catalog.regprocedure,
   'public.northstar_privacy_default_list_lock(uuid)'::pg_catalog.regprocedure,
   'public.northstar_privacy_list_lock(uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_privacy_list_items_lock(uuid,text)'::pg_catalog.regprocedure);
PSQL
)
[[ "$privacy_acl_ok" == 't' ]] \
  || fail '0219 privacy-list capabilities are not pinned definers, or a privacy table is still writable'
for privacy_relation in privacy_lists privacy_list_items privacy_default_lists \
    privacy_active_sessions; do
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $privacy_relation insertion" \
    "INSERT INTO public.$privacy_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $privacy_relation update" \
    "UPDATE public.$privacy_relation SET owner_id=owner_id WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $privacy_relation deletion" \
    "DELETE FROM public.$privacy_relation WHERE false"
  for privacy_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $privacy_relation FOR $privacy_lock_strength" \
      "SELECT 1 FROM public.$privacy_relation WHERE false FOR $privacy_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $privacy_relation table lock" \
    "BEGIN; LOCK TABLE public.$privacy_relation IN ROW EXCLUSIVE MODE; ROLLBACK"
done
control_psql --dbname="$database_name" --quiet <<'PSQL'
INSERT INTO public.users(id,username,password_hash) VALUES
  ('11111111-1111-4111-8111-111111112181','northstar_ci_privacy_a','ci-only-placeholder');
PSQL
privacy_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_privacy_list_replace('11111111-1111-4111-8111-111111112181','main',ARRAY[2,1]::int8[],ARRAY['allow','allow'],ARRAY[NULL,NULL]::text[],ARRAY[NULL,NULL]::text[],ARRAY[false,false],ARRAY[false,false],ARRAY[false,false],ARRAY[false,false]) IS TRUE
   AND public.northstar_privacy_list_replace('11111111-1111-4111-8111-111111112181','dup',ARRAY[1,1]::int8[],ARRAY['allow','allow'],ARRAY[NULL,NULL]::text[],ARRAY[NULL,NULL]::text[],ARRAY[false,false],ARRAY[false,false],ARRAY[false,false],ARRAY[false,false]) IS NULL
   AND public.northstar_privacy_list_replace('11111111-1111-4111-8111-111111112181','empty',ARRAY[]::int8[],ARRAY[]::text[],ARRAY[]::text[],ARRAY[]::text[],ARRAY[]::bool[],ARRAY[]::bool[],ARRAY[]::bool[],ARRAY[]::bool[]) IS NULL
   AND public.northstar_privacy_list_replace('00000000-0000-0000-0000-000000002180','main',ARRAY[1]::int8[],ARRAY['allow'],ARRAY[NULL]::text[],ARRAY[NULL]::text[],ARRAY[false],ARRAY[false],ARRAY[false],ARRAY[false]) IS FALSE;
SELECT pg_catalog.count(*)=2 FROM public.privacy_list_items WHERE owner_id='11111111-1111-4111-8111-111111112181' AND list_name='main';
SELECT pg_catalog.bool_and(public.northstar_privacy_list_replace('11111111-1111-4111-8111-111111112181','l'||n,ARRAY[1]::int8[],ARRAY['allow'],ARRAY[NULL]::text[],ARRAY[NULL]::text[],ARRAY[false],ARRAY[false],ARRAY[false],ARRAY[false])) FROM pg_catalog.generate_series(1,63) n;
SELECT public.northstar_privacy_list_replace('11111111-1111-4111-8111-111111112181','l64',ARRAY[1]::int8[],ARRAY['allow'],ARRAY[NULL]::text[],ARRAY[NULL]::text[],ARRAY[false],ARRAY[false],ARRAY[false],ARRAY[false]) IS FALSE
   AND public.northstar_privacy_list_replace('11111111-1111-4111-8111-111111112181','main',ARRAY[3]::int8[],ARRAY['allow'],ARRAY[NULL]::text[],ARRAY[NULL]::text[],ARRAY[false],ARRAY[false],ARRAY[false],ARRAY[false]) IS TRUE;
SELECT public.northstar_privacy_default_select('11111111-1111-4111-8111-111111112181','main') IS TRUE
   AND public.northstar_privacy_default_select('11111111-1111-4111-8111-111111112181','absent') IS FALSE
   AND public.northstar_privacy_active_session_select('11111111-1111-4111-8111-111111112181','22222222-2222-4222-8222-222222222181','l1') IS TRUE
   AND public.northstar_privacy_active_session_select('11111111-1111-4111-8111-111111112181','22222222-2222-4222-8222-222222222181','absent') IS FALSE;
SELECT public.northstar_privacy_list_remove('11111111-1111-4111-8111-111111112181','main') IS FALSE
   AND public.northstar_privacy_list_remove('11111111-1111-4111-8111-111111112181','l1') IS FALSE
   AND public.northstar_privacy_list_remove('11111111-1111-4111-8111-111111112181','l2') IS TRUE
   AND public.northstar_privacy_list_remove('11111111-1111-4111-8111-111111112181',NULL) IS NULL;
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_privacy_active_session_lock('11111111-1111-4111-8111-111111112181','22222222-2222-4222-8222-222222222181',NULL,NULL))=1
   AND (SELECT list_name FROM public.northstar_privacy_active_session_lock('11111111-1111-4111-8111-111111112181','22222222-2222-4222-8222-222222222181',pg_catalog.clock_timestamp(),'l1'))='l1'
   AND (SELECT pg_catalog.count(*) FROM public.northstar_privacy_active_session_lock('11111111-1111-4111-8111-111111112181','22222222-2222-4222-8222-222222222181',NULL,'l3'))=0
   AND public.northstar_privacy_default_list_lock('11111111-1111-4111-8111-111111112181')='main'
   AND public.northstar_privacy_list_lock('11111111-1111-4111-8111-111111112181','main') IS TRUE
   AND public.northstar_privacy_list_lock('11111111-1111-4111-8111-111111112181','l2') IS FALSE
   AND (SELECT pg_catalog.count(*) FROM public.northstar_privacy_list_items_lock('11111111-1111-4111-8111-111111112181','main'))=1;
SELECT public.northstar_privacy_active_sessions_renew(ARRAY['22222222-2222-4222-8222-222222222181']::uuid[])=1
   AND public.northstar_privacy_active_sessions_renew(ARRAY[NULL]::uuid[]) IS NULL
   AND public.northstar_privacy_active_sessions_reap(0) IS NULL
   AND public.northstar_privacy_active_sessions_reap(10)=0;
SELECT public.northstar_privacy_active_session_clear('11111111-1111-4111-8111-111111112181','22222222-2222-4222-8222-222222222181') IS TRUE
   AND public.northstar_privacy_active_session_clear('11111111-1111-4111-8111-111111112181','22222222-2222-4222-8222-222222222181') IS FALSE
   AND public.northstar_privacy_default_clear('11111111-1111-4111-8111-111111112181') IS TRUE
   AND public.northstar_privacy_default_clear('00000000-0000-0000-0000-000000002180') IS FALSE;
SELECT public.northstar_privacy_list_remove('11111111-1111-4111-8111-111111112181','main') IS TRUE
   AND public.northstar_privacy_list_remove('11111111-1111-4111-8111-111111112181','l1') IS TRUE;
ROLLBACK;
PSQL
)
[[ "$privacy_walk_ok" == $'t\nt\nt\nt\nt\nt\nt\nt\nt\nt' ]] \
  || fail "0219 runtime privacy-list capabilities misbehaved: $privacy_walk_ok"

# Migration 0221: runtime keeps SELECT on vcards and private_xml and writes or
# locks them only through three pinned capabilities.  Every probe runs as
# runtime inside BEGIN ... ROLLBACK.
profile_storage_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=3
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY['public.vcards','public.private_xml']) relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_private_xml_store(uuid,text[],text[],text[],bigint)'::pg_catalog.regprocedure,
   'public.northstar_vcard_store(uuid,text,text)'::pg_catalog.regprocedure,
   'public.northstar_vcard_lock(uuid)'::pg_catalog.regprocedure);
PSQL
)
[[ "$profile_storage_acl_ok" == 't' ]] \
  || fail '0221 vCard and private XML capabilities are not pinned definers, or a profile storage table is still writable'
for profile_storage_relation in vcards private_xml; do
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $profile_storage_relation insertion" \
    "INSERT INTO public.$profile_storage_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $profile_storage_relation update" \
    "UPDATE public.$profile_storage_relation SET user_id=user_id WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $profile_storage_relation deletion" \
    "DELETE FROM public.$profile_storage_relation WHERE false"
  for profile_storage_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $profile_storage_relation FOR $profile_storage_lock_strength" \
      "SELECT 1 FROM public.$profile_storage_relation WHERE false FOR $profile_storage_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $profile_storage_relation table lock" \
    "BEGIN; LOCK TABLE public.$profile_storage_relation IN ROW EXCLUSIVE MODE; ROLLBACK"
done
control_psql --dbname="$database_name" --quiet <<'PSQL'
INSERT INTO public.users(id,username,password_hash,is_disabled) VALUES
  ('11111111-1111-4111-8111-111111112201','northstar_ci_profile_storage_a','ci-only-placeholder',false),
  ('11111111-1111-4111-8111-111111112202','northstar_ci_profile_storage_d','ci-only-placeholder',true);
PSQL
profile_storage_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_private_xml_store('11111111-1111-4111-8111-111111112201',ARRAY['a','b']::text[],ARRAY['x:a','x:a']::text[],ARRAY['<a xmlns=''x:a''>1</a>','<b xmlns=''x:a''>22</b>']::text[],64) IS TRUE
   AND public.northstar_private_xml_store('11111111-1111-4111-8111-111111112201',ARRAY['a','a']::text[],ARRAY['x:a','x:a']::text[],ARRAY['<a xmlns=''x:a''>1</a>','<a xmlns=''x:a''>1</a>']::text[],64) IS NULL
   AND public.northstar_private_xml_store('11111111-1111-4111-8111-111111112201',ARRAY[]::text[],ARRAY[]::text[],ARRAY[]::text[],64) IS NULL
   AND public.northstar_private_xml_store('11111111-1111-4111-8111-111111112201',ARRAY['a']::text[],ARRAY['jabber:iq:private']::text[],ARRAY['<a xmlns=''x:a''>1</a>']::text[],64) IS NULL
   AND public.northstar_private_xml_store('11111111-1111-4111-8111-111111112201',ARRAY['a']::text[],ARRAY['x:a']::text[],ARRAY[NULL]::text[],64) IS NULL
   AND public.northstar_private_xml_store('11111111-1111-4111-8111-111111112201',ARRAY['a']::text[],ARRAY['x:a']::text[],ARRAY['<a xmlns=''x:a''>1</a>']::text[],8388609) IS NULL
   AND public.northstar_private_xml_store('00000000-0000-0000-0000-000000002200',ARRAY['a']::text[],ARRAY['x:a']::text[],ARRAY['<a xmlns=''x:a''>1</a>']::text[],64) IS FALSE
   AND public.northstar_private_xml_store('11111111-1111-4111-8111-111111112202',ARRAY['a']::text[],ARRAY['x:a']::text[],ARRAY['<a xmlns=''x:a''>1</a>']::text[],64) IS FALSE;
SELECT pg_catalog.count(*)=2 FROM public.private_xml WHERE user_id='11111111-1111-4111-8111-111111112201';
SELECT public.northstar_private_xml_store('11111111-1111-4111-8111-111111112201',ARRAY['c']::text[],ARRAY['x:a']::text[],ARRAY['<c xmlns=''x:a''>333333333333333333</c>']::text[],64) IS FALSE
   AND public.northstar_private_xml_store('11111111-1111-4111-8111-111111112201',ARRAY['a']::text[],ARRAY['x:a']::text[],ARRAY['<a xmlns=''x:a''>4</a>']::text[],64) IS TRUE;
SELECT public.northstar_vcard_store('11111111-1111-4111-8111-111111112201','<vCard xmlns=''vcard-temp''/>','0123456789abcdef0123456789abcdef01234567') IS TRUE
   AND public.northstar_vcard_store('11111111-1111-4111-8111-111111112201','<vCard xmlns=''vcard-temp''/>',NULL) IS TRUE
   AND public.northstar_vcard_store('11111111-1111-4111-8111-111111112201','<vCard xmlns=''vcard-temp''/>','0123456789ABCDEF0123456789ABCDEF01234567') IS NULL
   AND public.northstar_vcard_store('11111111-1111-4111-8111-111111112201',NULL,NULL) IS NULL
   AND public.northstar_vcard_store('00000000-0000-0000-0000-000000002200','<vCard xmlns=''vcard-temp''/>',NULL) IS FALSE
   AND public.northstar_vcard_store('11111111-1111-4111-8111-111111112202','<vCard xmlns=''vcard-temp''/>',NULL) IS FALSE;
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_vcard_lock('11111111-1111-4111-8111-111111112201'))=1
   AND (SELECT avatar_hash FROM public.northstar_vcard_lock('11111111-1111-4111-8111-111111112201')) IS NULL
   AND (SELECT pg_catalog.count(*) FROM public.northstar_vcard_lock('00000000-0000-0000-0000-000000002200'))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_vcard_lock(NULL))=0;
ROLLBACK;
PSQL
)
[[ "$profile_storage_walk_ok" == $'t\nt\nt\nt\nt' ]] \
  || fail "0221 runtime vCard and private XML capabilities misbehaved: $profile_storage_walk_ok"

# Migration 0225: runtime keeps SELECT on the PubSub event outbox tables and
# writes or locks them only through ten pinned capabilities (0262 added the
# lock of the shards).  Every probe
# runs as runtime inside BEGIN ... ROLLBACK.
pubsub_outbox_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=10
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY['public.pubsub_event_streams','public.pubsub_event_outbox','public.pubsub_event_outbox_capacity','public.pubsub_event_outbox_domain_capacity','public.pubsub_event_outbox_publisher_capacity','public.pubsub_event_dead_letters']) relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_pubsub_outbox_enqueue(uuid,uuid,text,int8,text,text,text,text,text,text,bytea,text[],uuid,int4,bool,text,timestamptz,timestamptz,uuid,text,uuid,uuid,bool,text,text,text)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_outbox_shards_lock(uuid[])'::pg_catalog.regprocedure,
   'public.northstar_pubsub_outbox_claim(int4,int4)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_outbox_acknowledge(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_outbox_renew(uuid,uuid,int4)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_outbox_retry(uuid,uuid,int4,text)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_outbox_dead_letter(uuid,uuid,text,text)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_outbox_expire(int4)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_dead_letters_purge(int4)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_event_streams_cleanup(int4)'::pg_catalog.regprocedure);
PSQL
)
[[ "$pubsub_outbox_acl_ok" == 't' ]] \
  || fail '0225 PubSub outbox capabilities are not pinned definers, or an outbox table is still writable'
for pubsub_outbox_entry in pubsub_event_streams:ordering_key pubsub_event_outbox:delivery_id pubsub_event_outbox_capacity:shard pubsub_event_outbox_domain_capacity:target_domain pubsub_event_outbox_publisher_capacity:publisher pubsub_event_dead_letters:delivery_id; do
  pubsub_outbox_relation=${pubsub_outbox_entry%%:*}
  pubsub_outbox_column=${pubsub_outbox_entry##*:}
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $pubsub_outbox_relation insertion" \
    "INSERT INTO public.$pubsub_outbox_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $pubsub_outbox_relation update" \
    "UPDATE public.$pubsub_outbox_relation SET $pubsub_outbox_column=$pubsub_outbox_column WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $pubsub_outbox_relation deletion" \
    "DELETE FROM public.$pubsub_outbox_relation WHERE false"
  for pubsub_outbox_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $pubsub_outbox_relation FOR $pubsub_outbox_lock_strength" \
      "SELECT 1 FROM public.$pubsub_outbox_relation WHERE false FOR $pubsub_outbox_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $pubsub_outbox_relation table lock" \
    "BEGIN; LOCK TABLE public.$pubsub_outbox_relation IN ROW EXCLUSIVE MODE; ROLLBACK"
done
pubsub_outbox_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_pubsub_outbox_shards_lock(ARRAY['00000000-0000-0000-0000-000000002201','00000000-0000-0000-0000-000000002203']::uuid[])
   AND public.northstar_pubsub_outbox_shards_lock(ARRAY[]::uuid[]) IS NULL;
SELECT stored IS TRUE AND event_sequence=1 FROM public.northstar_pubsub_outbox_enqueue('00000000-0000-0000-0000-000000002201',pg_catalog.gen_random_uuid(),'ci:pubsub:00000000-0000-0000-0000-000000002201',NULL,'pubsub','urn:example:ci','pubsub-direct','ci@outbox.example','outbox.example','<message/>',pg_catalog.decode(pg_catalog.repeat('07',32),'hex'),NULL,NULL,NULL,FALSE,NULL,NULL,pg_catalog.clock_timestamp()+INTERVAL '1 hour',NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL);
SELECT (SELECT stored IS NULL FROM public.northstar_pubsub_outbox_enqueue('00000000-0000-0000-0000-000000002202',pg_catalog.gen_random_uuid(),'ci:pubsub:00000000-0000-0000-0000-000000002202',NULL,'pep','urn:example:ci','pubsub-direct','ci@outbox.example','outbox.example','<message/>',pg_catalog.decode(pg_catalog.repeat('07',32),'hex'),NULL,NULL,NULL,FALSE,NULL,NULL,pg_catalog.clock_timestamp()+INTERVAL '1 hour',NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL))
   AND (SELECT stored IS NULL FROM public.northstar_pubsub_outbox_enqueue('00000000-0000-0000-0000-000000002202',pg_catalog.gen_random_uuid(),'ci:pubsub:00000000-0000-0000-0000-000000002202',0,'pubsub','urn:example:ci','pubsub-direct','ci@outbox.example','outbox.example','<message/>',pg_catalog.decode(pg_catalog.repeat('07',32),'hex'),NULL,NULL,NULL,FALSE,NULL,NULL,pg_catalog.clock_timestamp()+INTERVAL '1 hour',NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL))
   AND (SELECT stored IS FALSE FROM public.northstar_pubsub_outbox_enqueue('00000000-0000-0000-0000-000000002201',pg_catalog.gen_random_uuid(),'ci:pubsub:00000000-0000-0000-0000-000000002201',NULL,'pubsub','urn:example:ci','pubsub-direct','ci@outbox.example','outbox.example','<message/>',pg_catalog.decode(pg_catalog.repeat('07',32),'hex'),NULL,NULL,NULL,FALSE,NULL,NULL,pg_catalog.clock_timestamp()+INTERVAL '1 hour',NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL))
   AND (SELECT stored IS TRUE FROM public.northstar_pubsub_outbox_enqueue('00000000-0000-0000-0000-000000002203',pg_catalog.gen_random_uuid(),'ci:pubsub:00000000-0000-0000-0000-000000002203',NULL,'pubsub','urn:example:ci','pubsub-direct','ci@outbox.example','outbox.example','<message/>',pg_catalog.decode(pg_catalog.repeat('07',32),'hex'),NULL,NULL,NULL,FALSE,NULL,pg_catalog.clock_timestamp()-INTERVAL '10 seconds',pg_catalog.clock_timestamp()-INTERVAL '1 second',NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL));
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_pubsub_outbox_claim(0,30))=0;
SELECT pg_catalog.count(*)=1 FROM public.northstar_pubsub_outbox_claim(1000,30)
 WHERE delivery_id='00000000-0000-0000-0000-000000002201' AND lease_token IS NOT NULL;
SELECT public.northstar_pubsub_outbox_acknowledge('00000000-0000-0000-0000-000000002201',pg_catalog.gen_random_uuid()) IS FALSE
   AND public.northstar_pubsub_outbox_renew('00000000-0000-0000-0000-000000002201',pg_catalog.gen_random_uuid(),30) IS FALSE
   AND public.northstar_pubsub_outbox_dead_letter('00000000-0000-0000-0000-000000002201',(SELECT lease_token FROM public.pubsub_event_outbox WHERE delivery_id='00000000-0000-0000-0000-000000002201'),'operator','x') IS NULL
   AND public.northstar_pubsub_outbox_renew('00000000-0000-0000-0000-000000002201',(SELECT lease_token FROM public.pubsub_event_outbox WHERE delivery_id='00000000-0000-0000-0000-000000002201'),30) IS TRUE;
SELECT public.northstar_pubsub_outbox_retry('00000000-0000-0000-0000-000000002201',(SELECT lease_token FROM public.pubsub_event_outbox WHERE delivery_id='00000000-0000-0000-0000-000000002201'),5,'route failed') IS TRUE;
SELECT lease_token IS NULL FROM public.pubsub_event_outbox WHERE delivery_id='00000000-0000-0000-0000-000000002201';
SELECT public.northstar_pubsub_outbox_expire(0) IS NULL
   AND public.northstar_pubsub_dead_letters_purge(10001) IS NULL
   AND public.northstar_pubsub_event_streams_cleanup(100) IS NOT NULL;
SELECT public.northstar_pubsub_outbox_expire(10000)>=1;
SELECT EXISTS (SELECT 1 FROM public.pubsub_event_dead_letters
                WHERE delivery_id='00000000-0000-0000-0000-000000002203' AND terminal_reason='expired');
ROLLBACK;
PSQL
)
[[ "$pubsub_outbox_walk_ok" == $'t\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt' ]] \
  || fail "0225 runtime PubSub outbox capabilities misbehaved: $pubsub_outbox_walk_ok"

# Migration 0226: runtime keeps SELECT on the S2S outbox and its generation row
# and writes or locks them only through eight pinned capabilities.  Every
# probe runs as runtime inside BEGIN ... ROLLBACK.
s2s_outbox_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=pg_catalog.cardinality(ARRAY[
   'public.northstar_s2s_outbox_enqueue(uuid,text,text,text,int8,int8,int8,int8,int8)'::pg_catalog.regprocedure,
   'public.northstar_s2s_outbox_claim(int4,int4,text[],text[])'::pg_catalog.regprocedure,
   'public.northstar_s2s_outbox_complete(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_s2s_outbox_renew(uuid,uuid,int4)'::pg_catalog.regprocedure,
   'public.northstar_s2s_outbox_retry(uuid,uuid,int4,text)'::pg_catalog.regprocedure,
   'public.northstar_s2s_outbox_expire(int4)'::pg_catalog.regprocedure,
   'public.northstar_s2s_outbox_wake_route_recovery_head(uuid,text,int4)'::pg_catalog.regprocedure,
   'public.northstar_s2s_outbox_withdraw_mix_pam_request(uuid)'::pg_catalog.regprocedure])
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY['public.s2s_outbox','public.s2s_outbox_enqueue_generation']) relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_s2s_outbox_enqueue(uuid,text,text,text,int8,int8,int8,int8,int8)'::pg_catalog.regprocedure,
   'public.northstar_s2s_outbox_claim(int4,int4,text[],text[])'::pg_catalog.regprocedure,
   'public.northstar_s2s_outbox_complete(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_s2s_outbox_renew(uuid,uuid,int4)'::pg_catalog.regprocedure,
   'public.northstar_s2s_outbox_retry(uuid,uuid,int4,text)'::pg_catalog.regprocedure,
   'public.northstar_s2s_outbox_expire(int4)'::pg_catalog.regprocedure,
   'public.northstar_s2s_outbox_wake_route_recovery_head(uuid,text,int4)'::pg_catalog.regprocedure,
   'public.northstar_s2s_outbox_withdraw_mix_pam_request(uuid)'::pg_catalog.regprocedure);
PSQL
)
[[ "$s2s_outbox_acl_ok" == 't' ]] \
  || fail '0226 S2S outbox capabilities are not pinned definers, or an outbox table is still writable'
for s2s_outbox_entry in s2s_outbox:target_domain s2s_outbox_enqueue_generation:generation; do
  s2s_outbox_relation=${s2s_outbox_entry%%:*}
  s2s_outbox_column=${s2s_outbox_entry##*:}
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $s2s_outbox_relation insertion" \
    "INSERT INTO public.$s2s_outbox_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $s2s_outbox_relation update" \
    "UPDATE public.$s2s_outbox_relation SET $s2s_outbox_column=$s2s_outbox_column WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $s2s_outbox_relation deletion" \
    "DELETE FROM public.$s2s_outbox_relation WHERE false"
  for s2s_outbox_lock_strength in 'KEY SHARE' 'SHARE' 'NO KEY UPDATE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $s2s_outbox_relation FOR $s2s_outbox_lock_strength" \
      "SELECT 1 FROM public.$s2s_outbox_relation WHERE false FOR $s2s_outbox_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $s2s_outbox_relation table lock" \
    "BEGIN; LOCK TABLE public.$s2s_outbox_relation IN ROW EXCLUSIVE MODE; ROLLBACK"
done
s2s_outbox_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT generation AS s2s_outbox_generation FROM public.s2s_outbox_enqueue_generation WHERE singleton \gset
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_s2s_outbox_enqueue('00000000-0000-0000-0000-000000002402','bad domain.invalid',NULL,'<message/>',300,1000000,1073741824,1000000,1073741824))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_s2s_outbox_enqueue('00000000-0000-0000-0000-000000002402','s2s-ci.northstar.invalid',NULL,'<message/>',0,1,1,1,1))=0;
SELECT admitted IS TRUE AND exceeded IS NULL FROM public.northstar_s2s_outbox_enqueue('00000000-0000-0000-0000-000000002401','s2s-ci.northstar.invalid',NULL,'<message/>',300,1000000,1073741824,1000000,1073741824);
SELECT (SELECT admitted IS FALSE AND exceeded='domain' FROM public.northstar_s2s_outbox_enqueue('00000000-0000-0000-0000-000000002402','s2s-ci.northstar.invalid',NULL,'<message/>',300,1000000,1073741824,1,1073741824))
   AND (SELECT admitted IS FALSE AND exceeded='global' FROM public.northstar_s2s_outbox_enqueue('00000000-0000-0000-0000-000000002402','s2s-ci.northstar.invalid',NULL,'<message/>',300,1,1073741824,1000000,1073741824))
   AND (SELECT admitted IS FALSE AND exceeded IS NULL FROM public.northstar_s2s_outbox_enqueue('00000000-0000-0000-0000-000000002401','s2s-ci.northstar.invalid',NULL,'<message/>',300,1000000,1073741824,1000000,1073741824));
SELECT generation=:s2s_outbox_generation+1 FROM public.s2s_outbox_enqueue_generation WHERE singleton;
SELECT pg_catalog.count(*)=0 FROM public.northstar_s2s_outbox_claim(0,30,ARRAY['s2s-ci.northstar.invalid'],'{}'::pg_catalog.text[]);
SELECT pg_catalog.count(*)=1 FROM public.northstar_s2s_outbox_claim(10,30,ARRAY['s2s-ci.northstar.invalid'],'{}'::pg_catalog.text[])
 WHERE id='00000000-0000-0000-0000-000000002401' AND lock_token IS NOT NULL;
SELECT public.northstar_s2s_outbox_complete('00000000-0000-0000-0000-000000002401',pg_catalog.gen_random_uuid()) IS FALSE
   AND public.northstar_s2s_outbox_renew('00000000-0000-0000-0000-000000002401',pg_catalog.gen_random_uuid(),30) IS FALSE
   AND public.northstar_s2s_outbox_retry('00000000-0000-0000-0000-000000002401',pg_catalog.gen_random_uuid(),0,'x') IS FALSE
   AND public.northstar_s2s_outbox_renew('00000000-0000-0000-0000-000000002401',(SELECT lock_token FROM public.s2s_outbox WHERE id='00000000-0000-0000-0000-000000002401'),0) IS NULL
   AND public.northstar_s2s_outbox_renew('00000000-0000-0000-0000-000000002401',(SELECT lock_token FROM public.s2s_outbox WHERE id='00000000-0000-0000-0000-000000002401'),30) IS TRUE;
SELECT public.northstar_s2s_outbox_retry('00000000-0000-0000-0000-000000002401',(SELECT lock_token FROM public.s2s_outbox WHERE id='00000000-0000-0000-0000-000000002401'),0,'route failed') IS TRUE;
SELECT lock_token IS NULL FROM public.s2s_outbox WHERE id='00000000-0000-0000-0000-000000002401';
SELECT public.northstar_s2s_outbox_withdraw_mix_pam_request('00000000-0000-0000-0000-000000002401') IS FALSE
   AND public.northstar_s2s_outbox_wake_route_recovery_head('00000000-0000-0000-0000-000000002401','s2s-ci.northstar.invalid',-1) IS NULL
   AND (SELECT pg_catalog.count(*) FROM public.northstar_s2s_outbox_expire(0))=0
   AND NOT EXISTS (SELECT 1 FROM public.northstar_s2s_outbox_expire(10000) WHERE id='00000000-0000-0000-0000-000000002401');
SELECT public.northstar_s2s_outbox_complete(id,lock_token) IS TRUE
  FROM public.northstar_s2s_outbox_claim(10,30,ARRAY['s2s-ci.northstar.invalid'],'{}'::pg_catalog.text[]);
SELECT NOT EXISTS (SELECT 1 FROM public.s2s_outbox WHERE id='00000000-0000-0000-0000-000000002401');
ROLLBACK;
PSQL
)
[[ "$s2s_outbox_walk_ok" == $'t\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt' ]] \
  || fail "0226 runtime S2S outbox capabilities misbehaved: $s2s_outbox_walk_ok"



# Migration 0214: runtime keeps SELECT on mix_participant_identities,
# mix_participants, mix_subscriptions, mix_participant_preferences and
# mix_registered_nicks and writes or locks them only through nine pinned
# capabilities; two helpers stay private to the migrator.  The 0211
# configuration capability stays pinned after its replacement.
mix_participant_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=11
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.count(*)=2 AND pg_catalog.bool_and(
          helper.prosecdef
          AND pg_catalog.pg_get_userbyid(helper.proowner)='northstar_migrator'
          AND helper.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
          AND NOT pg_catalog.has_function_privilege('northstar_runtime',helper.oid,'EXECUTE')
          AND NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(helper.proacl) acl
                           WHERE acl.grantee<>helper.proowner))
          FROM pg_catalog.pg_proc helper
         WHERE helper.oid IN (
   'public.northstar_mix_participant_preference_valid(text,text,text,bool)'::pg_catalog.regprocedure,
   'public.northstar_mix_subscription_nodes_valid(text[])'::pg_catalog.regprocedure))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY['public.mix_participant_identities',
                                       'public.mix_participants','public.mix_subscriptions',
                                       'public.mix_participant_preferences',
                                       'public.mix_registered_nicks']) relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_mix_participant_join(uuid,text,text,text,text,text,bool,bool,text[],text)'::pg_catalog.regprocedure,
   'public.northstar_mix_participant_lock(uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_participants_lock(uuid,uuid[])'::pg_catalog.regprocedure,
   'public.northstar_mix_participant_set_nick(uuid,text,text,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_registered_nick_put(text,text,text,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_participant_preferences_put(uuid,uuid,text,text,text,bool,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_subscriptions_change(uuid,uuid,text[],text[],text)'::pg_catalog.regprocedure,
   'public.northstar_mix_participant_leave(uuid,text,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_banned_participants_remove(uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_disallowed_participants_remove(uuid,text,text,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_channel_configure(uuid,text,text,text,bool,int4,int4,bool,bool,bool,text,bool,int8,text[],text[],bool,text)'::pg_catalog.regprocedure);
PSQL
)
[[ "$mix_participant_acl_ok" == 't' ]] \
  || fail '0214 MIX participant capabilities are not pinned definers, or a MIX participant table is still writable'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime calls the private MIX subscription node helper' \
  "SELECT public.northstar_mix_subscription_nodes_valid(ARRAY['urn:xmpp:mix:nodes:messages'])"
for mix_participant_relation in mix_participant_identities mix_participants mix_subscriptions \
                                mix_participant_preferences mix_registered_nicks; do
  case "$mix_participant_relation" in
    mix_registered_nicks) mix_participant_column=service_domain ;;
    *) mix_participant_column=channel_id ;;
  esac
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $mix_participant_relation insertion" \
    "INSERT INTO public.$mix_participant_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $mix_participant_relation update" \
    "UPDATE public.$mix_participant_relation SET $mix_participant_column=$mix_participant_column WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $mix_participant_relation deletion" \
    "DELETE FROM public.$mix_participant_relation WHERE false"
  for mix_participant_row_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $mix_participant_relation FOR $mix_participant_row_lock_strength" \
      "SELECT 1 FROM public.$mix_participant_relation WHERE false FOR $mix_participant_row_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $mix_participant_relation table lock" \
    "BEGIN; LOCK TABLE public.$mix_participant_relation IN ROW EXCLUSIVE MODE; ROLLBACK"
done
issue_ci_remote_peer
mix_participant_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_mix_channel_create('00000000-0000-0000-0000-000000000220','mix.ci.northstar.invalid','ci-0214','role-ci-admin@ci.northstar.invalid',TRUE,1,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0')='created'
   AND public.northstar_mix_channel_configure('00000000-0000-0000-0000-000000000220','role-ci-admin@ci.northstar.invalid','open','visible',FALSE,2,100,TRUE,TRUE,FALSE,'owners',FALSE,0,NULL,NULL,FALSE,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0')='applied';
SELECT (SELECT outcome||role FROM public.northstar_mix_participant_join('00000000-0000-0000-0000-000000000220','role-ci-admin@ci.northstar.invalid','admin','default','allow','block',TRUE,FALSE,ARRAY['urn:xmpp:mix:nodes:messages'],'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0'))='joinedowner'
   AND (SELECT outcome FROM public.northstar_mix_participant_join('00000000-0000-0000-0000-000000000220','peer@remote.invalid','admin','default','allow','block',TRUE,FALSE,ARRAY[]::text[],'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo'))='nick_conflict'
   AND (SELECT outcome FROM public.northstar_mix_participant_join('00000000-0000-0000-0000-000000000220','peer@remote.invalid','peer','default','allow','block',TRUE,FALSE,ARRAY[]::text[],'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo'))='joined'
   AND (SELECT outcome FROM public.northstar_mix_participant_join('00000000-0000-0000-0000-000000000220','third@remote.invalid','third','default','allow','block',TRUE,FALSE,ARRAY[]::text[],'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo'))='full'
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_participant_join('00000000-0000-0000-0000-000000000220','third@remote.invalid','third','default','allow','block',TRUE,FALSE,ARRAY['urn:xmpp:mix:nodes:nope'],'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo'))=0;
SELECT (SELECT pg_catalog.count(*) FROM public.mix_participants WHERE channel_id='00000000-0000-0000-0000-000000000220')=2
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_participant_lock('00000000-0000-0000-0000-000000000220','peer@remote.invalid'))=1
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_participants_lock('00000000-0000-0000-0000-000000000220',ARRAY(SELECT participant_id FROM public.mix_participants WHERE channel_id='00000000-0000-0000-0000-000000000220')))=2;
SELECT (SELECT outcome FROM public.northstar_mix_participant_set_nick('00000000-0000-0000-0000-000000000220','peer@remote.invalid','admin','RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo'))='conflict'
   AND (SELECT outcome||nick FROM public.northstar_mix_participant_set_nick('00000000-0000-0000-0000-000000000220','peer@remote.invalid','peer2','RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo'))='setpeer2'
   AND (SELECT outcome FROM public.northstar_mix_participant_set_nick('00000000-0000-0000-0000-000000000220','third@remote.invalid','third','RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo'))='not_participant'
   AND public.northstar_mix_registered_nick_put('mix.ci.northstar.invalid','peer@remote.invalid','admin','RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo')='conflict'
   AND public.northstar_mix_registered_nick_put('mix.ci.northstar.invalid','peer@remote.invalid','peer2','RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo')='registered'
   AND public.northstar_mix_registered_nick_put('Mix.ci.northstar.invalid','peer@remote.invalid','peer2','RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS NULL;
SELECT public.northstar_mix_participant_preferences_put('00000000-0000-0000-0000-000000000220',(SELECT participant_id FROM public.mix_participants WHERE jid='peer@remote.invalid' AND channel_id='00000000-0000-0000-0000-000000000220'),'never','allow','block',TRUE,'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE
   AND public.northstar_mix_participant_preferences_put('00000000-0000-0000-0000-000000000220',(SELECT participant_id FROM public.mix_participants WHERE jid='peer@remote.invalid' AND channel_id='00000000-0000-0000-0000-000000000220'),'always','block','allow',FALSE,'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo')
   AND public.northstar_mix_participant_preferences_put('00000000-0000-0000-0000-000000000220','00000000-0000-0000-0000-000000000221','always','block','allow',FALSE,'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE
   AND public.northstar_mix_subscriptions_change('00000000-0000-0000-0000-000000000220',(SELECT participant_id FROM public.mix_participants WHERE jid='peer@remote.invalid' AND channel_id='00000000-0000-0000-0000-000000000220'),ARRAY['urn:xmpp:mix:nodes:info'],ARRAY[]::text[],'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo')
   AND public.northstar_mix_subscriptions_change('00000000-0000-0000-0000-000000000220','00000000-0000-0000-0000-000000000221',ARRAY['urn:xmpp:mix:nodes:info'],ARRAY['urn:xmpp:mix:nodes:info'],'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS NULL;
SELECT (SELECT share_presence FROM public.mix_participant_preferences pref JOIN public.mix_participants p USING (channel_id,participant_id) WHERE p.jid='peer@remote.invalid' AND p.channel_id='00000000-0000-0000-0000-000000000220') IS FALSE
   AND EXISTS (SELECT 1 FROM public.mix_subscriptions s JOIN public.mix_participants p USING (channel_id,participant_id) WHERE p.jid='peer@remote.invalid' AND s.node='urn:xmpp:mix:nodes:info')
   AND (SELECT nick FROM public.mix_registered_nicks WHERE service_domain='mix.ci.northstar.invalid' AND jid='peer@remote.invalid')='peer2';
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_mix_banned_participants_remove('00000000-0000-0000-0000-000000000220','remote.invalid'))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_disallowed_participants_remove('00000000-0000-0000-0000-000000000220','remote.invalid','role-ci-admin@ci.northstar.invalid','Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0'))=0
   AND public.northstar_mix_access_entry_put('00000000-0000-0000-0000-000000000220',TRUE,'remote.invalid','role-ci-admin@ci.northstar.invalid',NULL,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0')='stored'
   AND (SELECT pg_catalog.array_agg(jid) FROM public.northstar_mix_banned_participants_remove('00000000-0000-0000-0000-000000000220','remote.invalid'))=ARRAY['peer@remote.invalid'];
SELECT (SELECT pg_catalog.count(*) FROM public.mix_participants WHERE channel_id='00000000-0000-0000-0000-000000000220')=1
   AND EXISTS (SELECT 1 FROM public.mix_participant_identities WHERE channel_id='00000000-0000-0000-0000-000000000220' AND jid='peer@remote.invalid');
SELECT public.northstar_mix_participant_leave('00000000-0000-0000-0000-000000000220','role-ci-admin@ci.northstar.invalid','Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0')
   AND public.northstar_mix_participant_leave('00000000-0000-0000-0000-000000000220','role-ci-admin@ci.northstar.invalid','Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0') IS FALSE
   AND public.northstar_mix_participant_leave('00000000-0000-0000-0000-000000000220','Bad@remote.invalid','RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS NULL;
SELECT NOT EXISTS (SELECT 1 FROM public.mix_participants WHERE channel_id='00000000-0000-0000-0000-000000000220');
ROLLBACK;
PSQL
)
[[ "$mix_participant_walk_ok" == $'t\nt\nt\nt\nt\nt\nt\nt\nt\nt' ]] \
  || fail "0214 runtime MIX participant capabilities misbehaved: $mix_participant_walk_ok"

# Migration 0215: runtime keeps SELECT on pubsub_nodes, pubsub_items,
# pubsub_collection_members and pubsub_node_redirects and writes or locks them
# only through fourteen pinned capabilities; the account-deletion authority
# proof they share is private.  Every probe runs as runtime inside BEGIN ...
# ROLLBACK and checks each effect in a later statement.
pubsub_node_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=15
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
         = (routine.oid <> 'public.northstar_pubsub_account_deletion_authorized(uuid,text,text,uuid,text,int8,bytea)'::pg_catalog.regprocedure)
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY['public.pubsub_nodes','public.pubsub_items',
                                       'public.pubsub_collection_members',
                                       'public.pubsub_node_redirects']) relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_pubsub_node_lock(uuid)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_node_lock_by_name(text)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_nodes_lock(uuid[])'::pg_catalog.regprocedure,
   'public.northstar_pubsub_notification_authority_lock(uuid[])'::pg_catalog.regprocedure,
   'public.northstar_pubsub_node_key_share_lock(uuid)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_node_create(uuid,text,text,text,text,int4,text,text,bool,bool,bool,bool,text,text,bool,bool,bool,text,text,int4,int4,text,text[],int8,timestamptz,text)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_collection_edge_insert(uuid,uuid,text,timestamptz,text)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_collection_edge_delete(uuid,uuid,text,text)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_node_configure(uuid,text,text,text,int4,text,text,bool,bool,bool,bool,text,text,bool,bool,bool,text,text,int4,int4,text,text[],uuid[],uuid[],timestamptz,text)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_node_purge(uuid,text,text)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_node_delete(uuid,text,text,timestamptz,text)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_items_publish(uuid,text,text[],text[],int8,timestamptz,text)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_items_retract(uuid,text,text[],timestamptz,text)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_account_nodes_release(uuid,text,text,uuid,text,int8,bytea)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_account_deletion_authorized(uuid,text,text,uuid,text,int8,bytea)'::pg_catalog.regprocedure);
PSQL
)
[[ "$pubsub_node_acl_ok" == 't' ]] \
  || fail '0215 PubSub node capabilities are not pinned definers, or a PubSub node table is still writable'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime direct PubSub account-deletion authority proof' \
  "SELECT public.northstar_pubsub_account_deletion_authorized('00000000-0000-0000-0000-000000000012','role-ci-admin@ci.northstar.invalid',NULL,NULL,NULL,NULL,NULL)"
for pubsub_node_relation in pubsub_nodes pubsub_items pubsub_collection_members pubsub_node_redirects; do
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $pubsub_node_relation insertion" \
    "INSERT INTO public.$pubsub_node_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $pubsub_node_relation update" \
    "UPDATE public.$pubsub_node_relation SET created_at=created_at WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $pubsub_node_relation deletion" \
    "DELETE FROM public.$pubsub_node_relation WHERE false"
  for pubsub_node_row_lock_strength in 'KEY SHARE' 'SHARE' 'NO KEY UPDATE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $pubsub_node_relation FOR $pubsub_node_row_lock_strength" \
      "SELECT 1 FROM public.$pubsub_node_relation WHERE false FOR $pubsub_node_row_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $pubsub_node_relation table lock" \
    "BEGIN; LOCK TABLE public.$pubsub_node_relation IN ROW EXCLUSIVE MODE; ROLLBACK"
done
issue_ci_remote_peer
pubsub_node_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_pubsub_node_create('00000000-0000-0000-0000-00000000e201','ci-0215-collection','ci-0215@remote.invalid','open','publishers',2,NULL,NULL,TRUE,TRUE,TRUE,TRUE,'never','collection',TRUE,FALSE,FALSE,NULL,NULL,1024,1,'owner','{}',10,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo');
SELECT public.northstar_pubsub_node_create('00000000-0000-0000-0000-00000000e202','ci-0215-leaf','ci-0215@remote.invalid','open','publishers',2,NULL,NULL,TRUE,TRUE,TRUE,TRUE,'never','leaf',TRUE,FALSE,FALSE,NULL,NULL,1024,0,'owner','{}',10,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo');
SELECT public.northstar_pubsub_node_create('00000000-0000-0000-0000-00000000e203','ci-0215-leaf-2','ci-0215@remote.invalid','open','publishers',2,NULL,NULL,TRUE,TRUE,TRUE,TRUE,'never','leaf',TRUE,FALSE,FALSE,NULL,NULL,1024,0,'owner','{}',10,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo');
SELECT public.northstar_pubsub_node_create('00000000-0000-0000-0000-00000000e204','ci-0215-leaf','ci-0215@remote.invalid','open','publishers',2,NULL,NULL,TRUE,TRUE,TRUE,TRUE,'never','leaf',TRUE,FALSE,FALSE,NULL,NULL,1024,0,'owner','{}',10,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE;
SELECT public.northstar_pubsub_node_create('00000000-0000-0000-0000-00000000e205','ci-0215-over-quota','ci-0215@remote.invalid','open','publishers',2,NULL,NULL,TRUE,TRUE,TRUE,TRUE,'never','leaf',TRUE,FALSE,FALSE,NULL,NULL,1024,0,'owner','{}',3,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE;
SELECT public.northstar_pubsub_node_create('00000000-0000-0000-0000-00000000e206','ci-0215-bad','ci-0215@remote.invalid','bogus','publishers',2,NULL,NULL,TRUE,TRUE,TRUE,TRUE,'never','leaf',TRUE,FALSE,FALSE,NULL,NULL,1024,0,'owner','{}',10,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS NULL;
SELECT pg_catalog.count(*)=3 FROM public.pubsub_affiliations WHERE jid='ci-0215@remote.invalid' AND affiliation='owner';
SELECT public.northstar_pubsub_collection_edge_insert('00000000-0000-0000-0000-00000000e201','00000000-0000-0000-0000-00000000e202','ci-0215@remote.invalid',pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo');
SELECT public.northstar_pubsub_collection_edge_insert('00000000-0000-0000-0000-00000000e201','00000000-0000-0000-0000-00000000e203','ci-0215@remote.invalid',pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE;
SELECT public.northstar_pubsub_collection_edge_insert('00000000-0000-0000-0000-00000000e201','00000000-0000-0000-0000-00000000e202','stranger-0215@remote.invalid',pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE;
SELECT pg_catalog.count(*)=1 FROM public.pubsub_collection_members WHERE collection_node_id='00000000-0000-0000-0000-00000000e201';
SELECT public.northstar_pubsub_node_lock('00000000-0000-0000-0000-00000000e202')='00000000-0000-0000-0000-00000000e202'
   AND public.northstar_pubsub_node_lock_by_name('ci-0215-leaf')='00000000-0000-0000-0000-00000000e202'
   AND public.northstar_pubsub_node_lock('00000000-0000-0000-0000-00000000e2ff') IS NULL
   AND (SELECT pg_catalog.count(*) FROM public.northstar_pubsub_nodes_lock(ARRAY['00000000-0000-0000-0000-00000000e201','00000000-0000-0000-0000-00000000e202']::uuid[]))=2
   AND (SELECT pg_catalog.count(*) FROM public.northstar_pubsub_notification_authority_lock(ARRAY['00000000-0000-0000-0000-00000000e202']::uuid[]))=2
   AND public.northstar_pubsub_node_key_share_lock('00000000-0000-0000-0000-00000000e202')='00000000-0000-0000-0000-00000000e202';
SELECT public.northstar_pubsub_items_publish('00000000-0000-0000-0000-00000000e202','ci-0215@remote.invalid',ARRAY['a','b','c'],ARRAY['<a/>','<b/>','<c/>'],1000000,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo');
SELECT pg_catalog.string_agg(item_id,',' ORDER BY item_id)='b,c' FROM public.pubsub_items WHERE node_id='00000000-0000-0000-0000-00000000e202';
SELECT public.northstar_pubsub_items_publish('00000000-0000-0000-0000-00000000e202','stranger-0215@remote.invalid',ARRAY['d'],ARRAY['<d/>'],1000000,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE;
SELECT public.northstar_pubsub_items_publish('00000000-0000-0000-0000-00000000e202','ci-0215@remote.invalid',ARRAY['e'],ARRAY['<e/>'],1,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE;
SELECT public.northstar_pubsub_items_publish('00000000-0000-0000-0000-00000000e202','ci-0215@remote.invalid',ARRAY['f'],ARRAY[pg_catalog.repeat('x',2000)],1000000,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE;
SELECT public.northstar_pubsub_items_publish('00000000-0000-0000-0000-00000000e202','ci-0215@remote.invalid',ARRAY['g','h'],ARRAY['<g/>'],1000000,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS NULL;
SELECT pg_catalog.string_agg(item_id,',' ORDER BY item_id)='b,c' FROM public.pubsub_items WHERE node_id='00000000-0000-0000-0000-00000000e202';
SELECT public.northstar_pubsub_items_retract('00000000-0000-0000-0000-00000000e202','stranger-0215@remote.invalid',ARRAY['b'],pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE;
SELECT public.northstar_pubsub_items_retract('00000000-0000-0000-0000-00000000e202','ci-0215@remote.invalid',ARRAY['b'],pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo');
SELECT public.northstar_pubsub_items_retract('00000000-0000-0000-0000-00000000e202','ci-0215@remote.invalid',ARRAY['missing'],pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE;
SELECT pg_catalog.count(*)=1 FROM public.pubsub_items WHERE node_id='00000000-0000-0000-0000-00000000e202';
SELECT public.northstar_pubsub_node_purge('00000000-0000-0000-0000-00000000e201','ci-0215@remote.invalid','RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE;
SELECT public.northstar_pubsub_node_purge('00000000-0000-0000-0000-00000000e202','ci-0215@remote.invalid','RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo');
SELECT pg_catalog.count(*)=0 FROM public.pubsub_items WHERE node_id='00000000-0000-0000-0000-00000000e202';
SELECT public.northstar_pubsub_node_configure('00000000-0000-0000-0000-00000000e202','stranger-0215@remote.invalid','open','publishers',5,NULL,NULL,TRUE,TRUE,TRUE,TRUE,'never','leaf',TRUE,FALSE,FALSE,NULL,NULL,1024,0,'owner','{}','{}'::uuid[],'{}'::uuid[],pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE;
SELECT public.northstar_pubsub_node_configure('00000000-0000-0000-0000-00000000e202','ci-0215@remote.invalid','open','publishers',5,NULL,NULL,TRUE,TRUE,TRUE,TRUE,'never','leaf',TRUE,FALSE,FALSE,NULL,NULL,1024,0,'owner','{}',ARRAY['00000000-0000-0000-0000-00000000e202']::uuid[],'{}'::uuid[],pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS NULL;
SELECT public.northstar_pubsub_node_configure('00000000-0000-0000-0000-00000000e202','ci-0215@remote.invalid','open','publishers',5,NULL,NULL,TRUE,TRUE,TRUE,TRUE,'never','leaf',TRUE,FALSE,FALSE,NULL,NULL,1024,0,'owner','{}','{}'::uuid[],'{}'::uuid[],pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo');
SELECT max_items=5 AND NOT EXISTS (SELECT 1 FROM public.pubsub_collection_members WHERE collection_node_id='00000000-0000-0000-0000-00000000e201')
  FROM public.pubsub_nodes WHERE id='00000000-0000-0000-0000-00000000e202';
SELECT public.northstar_pubsub_collection_edge_insert('00000000-0000-0000-0000-00000000e201','00000000-0000-0000-0000-00000000e203','ci-0215@remote.invalid',pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo');
SELECT public.northstar_pubsub_collection_edge_delete('00000000-0000-0000-0000-00000000e201','00000000-0000-0000-0000-00000000e203','stranger-0215@remote.invalid','RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE;
SELECT public.northstar_pubsub_collection_edge_delete('00000000-0000-0000-0000-00000000e201','00000000-0000-0000-0000-00000000e203','ci-0215@remote.invalid','RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo');
SELECT public.northstar_pubsub_collection_edge_delete('00000000-0000-0000-0000-00000000e201','00000000-0000-0000-0000-00000000e203','ci-0215@remote.invalid','RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE;
SELECT public.northstar_pubsub_node_delete('00000000-0000-0000-0000-00000000e203','stranger-0215@remote.invalid',NULL,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE;
SELECT public.northstar_pubsub_node_delete('00000000-0000-0000-0000-00000000e202','ci-0215@remote.invalid','xmpp:ci.northstar.invalid?;node=ci-0215-moved',pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo');
SELECT NOT EXISTS (SELECT 1 FROM public.pubsub_nodes WHERE id='00000000-0000-0000-0000-00000000e202')
   AND EXISTS (SELECT 1 FROM public.pubsub_node_redirects WHERE node='ci-0215-leaf');
SELECT public.northstar_pubsub_account_nodes_release('00000000-0000-0000-0000-000000000012','role-ci-admin@ci.northstar.invalid',NULL,NULL,NULL,NULL,NULL) IS FALSE
   AND public.northstar_pubsub_account_nodes_release('00000000-0000-0000-0000-000000000012','role-ci-admin',NULL,NULL,NULL,NULL,NULL) IS NULL;
ROLLBACK;
PSQL
)
[[ "$pubsub_node_walk_ok" == $'t\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt' ]] \
  || fail "0215 runtime PubSub node capabilities misbehaved: $pubsub_node_walk_ok"

# Migration 0228: runtime keeps SELECT on pubsub_affiliations,
# pubsub_subscriptions and pubsub_digest_queue and writes or row-locks them
# only through seventeen pinned capabilities; the digest queue limit check
# they share is private.  Every probe runs as runtime inside BEGIN ...
# ROLLBACK and checks each effect in a later statement.
pubsub_subscription_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=18
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
         = (routine.oid <> 'public.northstar_pubsub_digest_within_limits(uuid,text,int8)'::pg_catalog.regprocedure)
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY['public.pubsub_affiliations',
                                       'public.pubsub_subscriptions',
                                       'public.pubsub_digest_queue']) relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_pubsub_subscription_lock(uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_subscriptions_lock_bare(uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_affiliations_apply(uuid,text,text[],text[],timestamptz,text)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_subscription_resolve(uuid,text,text,text,bool,timestamptz,text)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_subscriptions_owner_set(uuid,text,text[],text[],text[],timestamptz,text)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_subscribe(uuid,text,text,text,text,int8,text,bool,bool,bool,int4,timestamptz,bool,text[],text,int4,timestamptz,text)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_subscription_options_set(uuid,text,text,text,text,bool,bool,int4,timestamptz,bool,text[],text,int4,timestamptz,text)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_unsubscribe(uuid,text,text,text,timestamptz,text)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_subscriptions_cleanup_expired(int4)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_whitelist_subscriptions_revoke(uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_account_subscriptions_release(uuid,text,text,uuid,text,int8,bytea)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_digest_within_limits(uuid,text,int8)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_digest_snapshot_enqueue(uuid,uuid,text,text,int4,text[])'::pg_catalog.regprocedure,
   'public.northstar_pubsub_digest_enqueue(uuid,text,text,int4)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_digest_replay_enqueue(uuid,text,text,int4,text,text)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_digests_claim(int4)'::pg_catalog.regprocedure,
   'public.northstar_pubsub_digests_release(uuid[])'::pg_catalog.regprocedure,
   'public.northstar_pubsub_digests_acknowledge(uuid[])'::pg_catalog.regprocedure);
PSQL
)
[[ "$pubsub_subscription_acl_ok" == 't' ]] \
  || fail '0228 PubSub subscription capabilities are not pinned definers, or a PubSub subscription table is still writable'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime direct PubSub digest queue limit check' \
  "SELECT public.northstar_pubsub_digest_within_limits('00000000-0000-0000-0000-00000000e301','ci-0228@ci.northstar.invalid',1)"
for pubsub_subscription_relation_column in pubsub_affiliations:jid pubsub_subscriptions:jid pubsub_digest_queue:subscriber_jid; do
  pubsub_subscription_relation=${pubsub_subscription_relation_column%%:*}
  pubsub_subscription_column=${pubsub_subscription_relation_column#*:}
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $pubsub_subscription_relation insertion" \
    "INSERT INTO public.$pubsub_subscription_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $pubsub_subscription_relation update" \
    "UPDATE public.$pubsub_subscription_relation SET $pubsub_subscription_column=$pubsub_subscription_column WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $pubsub_subscription_relation deletion" \
    "DELETE FROM public.$pubsub_subscription_relation WHERE false"
  for pubsub_subscription_row_lock_strength in 'KEY SHARE' 'SHARE' 'NO KEY UPDATE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $pubsub_subscription_relation FOR $pubsub_subscription_row_lock_strength" \
      "SELECT 1 FROM public.$pubsub_subscription_relation WHERE false FOR $pubsub_subscription_row_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $pubsub_subscription_relation table lock" \
    "BEGIN; LOCK TABLE public.$pubsub_subscription_relation IN ROW EXCLUSIVE MODE; ROLLBACK"
done
issue_ci_remote_peer
pubsub_subscription_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_pubsub_node_create('00000000-0000-0000-0000-00000000e301','ci-0228-open','ci-0228@remote.invalid','open','publishers',10,NULL,NULL,TRUE,TRUE,TRUE,TRUE,'never','leaf',TRUE,FALSE,FALSE,NULL,NULL,1024,0,'owner','{}',10,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo')
   AND public.northstar_pubsub_node_create('00000000-0000-0000-0000-00000000e302','ci-0228-authorize','ci-0228@remote.invalid','authorize','publishers',10,NULL,NULL,TRUE,TRUE,TRUE,TRUE,'never','leaf',TRUE,FALSE,FALSE,NULL,NULL,1024,0,'owner','{}',10,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo');
SELECT public.northstar_pubsub_subscribe('00000000-0000-0000-0000-00000000e301','sub-0228@remote.invalid','sub-0228@remote.invalid/a','subscribed','ci-0228-sub-a',1,'remote.invalid',TRUE,TRUE,TRUE,1000,NULL,FALSE,ARRAY['away','chat','dnd','online','xa'],'items',1,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo');
SELECT public.northstar_pubsub_subscribe('00000000-0000-0000-0000-00000000e301','sub-0228@remote.invalid','other-0228@remote.invalid/a','subscribed','ci-0228-other-a',10,'remote.invalid',FALSE,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE;
SELECT public.northstar_pubsub_subscribe('00000000-0000-0000-0000-00000000e301','sub-0228@remote.invalid','sub-0228@remote.invalid/b','subscribed','ci-0228-sub-b',1,'remote.invalid',FALSE,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE;
SELECT public.northstar_pubsub_subscribe('00000000-0000-0000-0000-00000000e301','sub-0228@remote.invalid/a','sub-0228@remote.invalid/a','subscribed','ci-0228-sub-c',10,'remote.invalid',FALSE,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS NULL;
SELECT pg_catalog.count(*)=1 FROM public.pubsub_subscriptions WHERE pg_catalog.split_part(jid,'/',1)='sub-0228@remote.invalid';
SELECT public.northstar_pubsub_subscribe('00000000-0000-0000-0000-00000000e302','sub-0228@remote.invalid','sub-0228@remote.invalid/a','subscribed','ci-0228-sub-d',10,'remote.invalid',FALSE,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE
   AND public.northstar_pubsub_subscribe('00000000-0000-0000-0000-00000000e302','sub-0228@remote.invalid','sub-0228@remote.invalid/a','pending','ci-0228-sub-d',10,'remote.invalid',FALSE,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo');
SELECT public.northstar_pubsub_subscription_resolve('00000000-0000-0000-0000-00000000e302','sub-0228@remote.invalid','sub-0228@remote.invalid/a','ci-0228-sub-d',TRUE,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE;
SELECT state='pending' FROM public.pubsub_subscriptions WHERE subid='ci-0228-sub-d';
SELECT public.northstar_pubsub_subscription_resolve('00000000-0000-0000-0000-00000000e302','ci-0228@remote.invalid','sub-0228@remote.invalid/a','ci-0228-sub-d',TRUE,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo');
SELECT state='subscribed' FROM public.pubsub_subscriptions WHERE subid='ci-0228-sub-d';
SELECT public.northstar_pubsub_subscription_options_set('00000000-0000-0000-0000-00000000e301','other-0228@remote.invalid','sub-0228@remote.invalid/a','ci-0228-sub-a','remote.invalid',TRUE,FALSE,1000,NULL,FALSE,ARRAY['online'],'items',1,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE
   AND public.northstar_pubsub_subscription_options_set('00000000-0000-0000-0000-00000000e301','sub-0228@remote.invalid','sub-0228@remote.invalid/a','ci-0228-sub-a','remote.invalid',TRUE,TRUE,1000,NULL,FALSE,ARRAY['online','chat'],'items',1,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo');
SELECT digest AND show_values=ARRAY['online','chat'] FROM public.pubsub_subscriptions WHERE subid='ci-0228-sub-a';
SELECT public.northstar_pubsub_digest_enqueue('00000000-0000-0000-0000-00000000e301','sub-0228@remote.invalid/a','<event/>',1000)
   AND public.northstar_pubsub_digest_enqueue('00000000-0000-0000-0000-00000000e301','other-0228@remote.invalid/a','<event/>',1000)
   AND public.northstar_pubsub_digest_snapshot_enqueue('00000000-0000-0000-0000-00000000e3a1','00000000-0000-0000-0000-00000000e301','sub-0228@remote.invalid/a','<event/>',1000,ARRAY['online'])
   AND public.northstar_pubsub_digest_snapshot_enqueue('00000000-0000-0000-0000-00000000e3a1','00000000-0000-0000-0000-00000000e301','sub-0228@remote.invalid/a','<event/>',1000,ARRAY['online'])
   AND public.northstar_pubsub_digest_enqueue('00000000-0000-0000-0000-00000000e301','sub-0228@remote.invalid/a','',1000) IS NULL
   AND public.northstar_pubsub_digest_replay_enqueue('00000000-0000-0000-0000-00000000e301','sub-0228@remote.invalid/a','ci-0228-sub-a',1000,'ci-0228-missing','<event/>')='stale';
SELECT pg_catalog.count(*)=2 AND pg_catalog.count(source_delivery_id)=1 AND pg_catalog.bool_and(subscriber_jid='sub-0228@remote.invalid/a')
  FROM public.pubsub_digest_queue WHERE subscription_node_id='00000000-0000-0000-0000-00000000e301';
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_pubsub_digests_claim(1000))=0
   AND NOT EXISTS (SELECT 1 FROM public.northstar_pubsub_digests_claim(0))
   AND public.northstar_pubsub_digests_acknowledge(ARRAY(SELECT id FROM public.pubsub_digest_queue WHERE subscription_node_id='00000000-0000-0000-0000-00000000e301'))=0
   AND public.northstar_pubsub_digests_release(ARRAY(SELECT id FROM public.pubsub_digest_queue WHERE subscription_node_id='00000000-0000-0000-0000-00000000e301'))=0
   AND public.northstar_pubsub_digests_acknowledge('{}'::uuid[]) IS NULL;
SELECT pg_catalog.count(*)=2 FROM public.pubsub_digest_queue WHERE subscription_node_id='00000000-0000-0000-0000-00000000e301';
SELECT public.northstar_pubsub_affiliations_apply('00000000-0000-0000-0000-00000000e301','sub-0228@remote.invalid',ARRAY['sub-0228@remote.invalid'],ARRAY['owner'],pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE
   AND public.northstar_pubsub_affiliations_apply('00000000-0000-0000-0000-00000000e301','ci-0228@remote.invalid',ARRAY['ci-0228@remote.invalid'],ARRAY['none'],pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE
   AND public.northstar_pubsub_affiliations_apply('00000000-0000-0000-0000-00000000e301','ci-0228@remote.invalid',ARRAY['x','x'],ARRAY['member','member'],pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS NULL;
SELECT public.northstar_pubsub_affiliations_apply('00000000-0000-0000-0000-00000000e301','ci-0228@remote.invalid',ARRAY['sub-0228@remote.invalid'],ARRAY['outcast'],pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo');
SELECT NOT EXISTS (SELECT 1 FROM public.pubsub_subscriptions WHERE node_id='00000000-0000-0000-0000-00000000e301')
   AND NOT EXISTS (SELECT 1 FROM public.pubsub_digest_queue WHERE subscription_node_id='00000000-0000-0000-0000-00000000e301')
   AND EXISTS (SELECT 1 FROM public.pubsub_affiliations WHERE node_id='00000000-0000-0000-0000-00000000e301' AND jid='ci-0228@remote.invalid' AND affiliation='owner');
SELECT public.northstar_pubsub_subscribe('00000000-0000-0000-0000-00000000e301','sub-0228@remote.invalid','sub-0228@remote.invalid/a','subscribed','ci-0228-sub-e',10,'remote.invalid',FALSE,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE
   AND public.northstar_pubsub_subscriptions_owner_set('00000000-0000-0000-0000-00000000e301','ci-0228@remote.invalid',ARRAY['sub-0228@remote.invalid/a'],ARRAY['subscribed'],ARRAY['ci-0228-sub-e'],pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE;
SELECT public.northstar_pubsub_subscriptions_owner_set('00000000-0000-0000-0000-00000000e301','friend-0228@remote.invalid',ARRAY['friend-0228@remote.invalid/a'],ARRAY['subscribed'],ARRAY['ci-0228-friend-a'],pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE
   AND public.northstar_pubsub_subscriptions_owner_set('00000000-0000-0000-0000-00000000e301','ci-0228@remote.invalid',ARRAY['friend-0228@remote.invalid/a'],ARRAY['subscribed'],ARRAY[NULL]::text[],pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS NULL
   AND public.northstar_pubsub_subscriptions_owner_set('00000000-0000-0000-0000-00000000e301','ci-0228@remote.invalid',ARRAY['friend-0228@remote.invalid/a'],ARRAY['subscribed'],ARRAY['ci-0228-friend-a'],pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE
   AND public.northstar_pubsub_subscriptions_owner_set('00000000-0000-0000-0000-00000000e301','ci-0228@remote.invalid',ARRAY['ci-0228@remote.invalid/own'],ARRAY['subscribed'],ARRAY['ci-0228-own'],pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo')
   AND public.northstar_pubsub_subscriptions_owner_set('00000000-0000-0000-0000-00000000e301','ci-0228@remote.invalid',ARRAY['ci-0228@remote.invalid/own'],ARRAY['none'],ARRAY[NULL]::text[],pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo')
   AND public.northstar_pubsub_subscribe('00000000-0000-0000-0000-00000000e301','friend-0228@remote.invalid','friend-0228@remote.invalid/a','subscribed','ci-0228-friend-a',10,'remote.invalid',FALSE,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo');
SELECT public.northstar_pubsub_subscription_lock('00000000-0000-0000-0000-00000000e301','friend-0228@remote.invalid/a')='ci-0228-friend-a'
   AND public.northstar_pubsub_subscription_lock('00000000-0000-0000-0000-00000000e301','nobody-0228@remote.invalid') IS NULL
   AND public.northstar_pubsub_subscriptions_lock_bare('00000000-0000-0000-0000-00000000e301','friend-0228@remote.invalid')=1
   AND public.northstar_pubsub_subscriptions_lock_bare('00000000-0000-0000-0000-00000000e301','friend-0228@remote.invalid/a') IS NULL;
SELECT public.northstar_pubsub_unsubscribe('00000000-0000-0000-0000-00000000e301','other-0228@remote.invalid','friend-0228@remote.invalid/a','ci-0228-friend-a',pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE
   AND public.northstar_pubsub_unsubscribe('00000000-0000-0000-0000-00000000e301','friend-0228@remote.invalid','friend-0228@remote.invalid/a','ci-0228-wrong',pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE;
SELECT EXISTS (SELECT 1 FROM public.pubsub_subscriptions WHERE subid='ci-0228-friend-a');
SELECT public.northstar_pubsub_unsubscribe('00000000-0000-0000-0000-00000000e301','friend-0228@remote.invalid','friend-0228@remote.invalid/a','ci-0228-friend-a',pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo');
SELECT NOT EXISTS (SELECT 1 FROM public.pubsub_subscriptions WHERE subid='ci-0228-friend-a');
SELECT public.northstar_pubsub_whitelist_subscriptions_revoke('00000000-0000-0000-0000-00000000e301','ci-0228@remote.invalid') IS FALSE
   AND public.northstar_pubsub_subscriptions_cleanup_expired(0) IS NULL
   AND public.northstar_pubsub_subscriptions_cleanup_expired(10) >= 0;
SELECT public.northstar_pubsub_account_subscriptions_release('00000000-0000-0000-0000-000000000012','role-ci-admin@ci.northstar.invalid',NULL,NULL,NULL,NULL,NULL) IS FALSE
   AND public.northstar_pubsub_account_subscriptions_release('00000000-0000-0000-0000-000000000012','role-ci-admin',NULL,NULL,NULL,NULL,NULL) IS NULL;
ROLLBACK;
PSQL
)
[[ "$pubsub_subscription_walk_ok" == $'t\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt\nt' ]] \
  || fail "0228 runtime PubSub subscription capabilities misbehaved: $pubsub_subscription_walk_ok"

# Migration 0218: runtime keeps SELECT on abuse_actor_states,
# abuse_pow_challenges and abuse_challenge_issue_windows and writes or locks
# them only through eight pinned capabilities; the advisory-lock probe is
# private to the migration role.  Every probe runs as runtime inside
# BEGIN ... ROLLBACK.
abuse_challenge_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=9
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
         = (routine.proname<>'northstar_abuse_actor_state_lock_held')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY['public.abuse_actor_states','public.abuse_pow_challenges',
                                       'public.abuse_challenge_issue_windows']) relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_abuse_actor_state_lock_held(text)'::pg_catalog.regprocedure,
   'public.northstar_abuse_actor_states_lock(text[],timestamptz)'::pg_catalog.regprocedure,
   'public.northstar_abuse_actor_states_persist(text[],timestamptz[],int4[],int4[],timestamptz[],timestamptz[],int8[])'::pg_catalog.regprocedure,
   'public.northstar_abuse_challenge_issue_reserve(timestamptz,int8,text[],int4[],int4[],text[],int4[],int4[])'::pg_catalog.regprocedure,
   'public.northstar_abuse_pow_challenge_insert(uuid,text,bytea,text,text,int8,timestamptz,timestamptz,jsonb,jsonb,text[],int2,text,text,bytea,text,timestamptz)'::pg_catalog.regprocedure,
   'public.northstar_abuse_pow_challenge_consume(uuid)'::pg_catalog.regprocedure,
   'public.northstar_abuse_pow_challenges_delete_expired()'::pg_catalog.regprocedure,
   'public.northstar_abuse_challenge_issue_windows_delete_stale(int8)'::pg_catalog.regprocedure,
   'public.northstar_abuse_actor_states_delete_stale(int8)'::pg_catalog.regprocedure);
PSQL
)
[[ "$abuse_challenge_acl_ok" == 't' ]] \
  || fail '0218 abuse challenge capabilities are not pinned definers, or a challenge table is still writable'
for abuse_relation_and_key in abuse_actor_states:state_key abuse_pow_challenges:id \
                              abuse_challenge_issue_windows:actor_key; do
  abuse_relation=${abuse_relation_and_key%%:*}
  abuse_relation_key=${abuse_relation_and_key#*:}
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $abuse_relation insertion" \
    "INSERT INTO public.$abuse_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $abuse_relation update" \
    "UPDATE public.$abuse_relation SET $abuse_relation_key=$abuse_relation_key WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $abuse_relation deletion" \
    "DELETE FROM public.$abuse_relation WHERE false"
  for abuse_row_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE' 'UPDATE NOWAIT'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $abuse_relation FOR $abuse_row_lock_strength" \
      "SELECT 1 FROM public.$abuse_relation WHERE false FOR $abuse_row_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $abuse_relation table lock" \
    "BEGIN; LOCK TABLE public.$abuse_relation IN SHARE MODE; ROLLBACK"
done
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime abuse actor-state lock probe' \
  "SELECT public.northstar_abuse_actor_state_lock_held('ci:probe')"
abuse_challenge_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_abuse_actor_states_lock(ARRAY['ci:abuse:a','ci:abuse:b'],pg_catalog.clock_timestamp()))=2
   AND (SELECT pg_catalog.count(*) FROM public.northstar_abuse_actor_states_lock(ARRAY['ci:abuse:a'],pg_catalog.clock_timestamp()+INTERVAL '1 hour'))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_abuse_actor_states_lock(ARRAY['']::text[],pg_catalog.clock_timestamp()))=0;
SELECT public.northstar_abuse_actor_states_persist(ARRAY['ci:abuse:a'],ARRAY[pg_catalog.clock_timestamp()],ARRAY[1],ARRAY[1],ARRAY[pg_catalog.clock_timestamp()],ARRAY[pg_catalog.clock_timestamp()],ARRAY[2]::int8[]) IS TRUE;
SELECT (SELECT state.sequence=2 AND state.penalty_level=1 AND pg_catalog.cardinality(state.event_times)=1
          FROM public.abuse_actor_states state WHERE state.state_key='ci:abuse:a');
SELECT public.northstar_abuse_actor_states_persist(ARRAY['ci:abuse:a'],ARRAY[]::timestamptz[],ARRAY[0],ARRAY[0],ARRAY[pg_catalog.clock_timestamp()],ARRAY[pg_catalog.clock_timestamp()],ARRAY[1]::int8[]) IS FALSE
   AND public.northstar_abuse_actor_states_persist(ARRAY['ci:abuse:unlocked'],ARRAY[]::timestamptz[],ARRAY[0],ARRAY[0],ARRAY[pg_catalog.clock_timestamp()],ARRAY[pg_catalog.clock_timestamp()],ARRAY[1]::int8[]) IS FALSE
   AND public.northstar_abuse_actor_states_persist(ARRAY['ci:abuse:a'],ARRAY[]::timestamptz[],ARRAY[1],ARRAY[0],ARRAY[pg_catalog.clock_timestamp()],ARRAY[pg_catalog.clock_timestamp()],ARRAY[3]::int8[]) IS NULL
   AND public.northstar_abuse_actor_states_persist(ARRAY['ci:abuse:a'],ARRAY[]::timestamptz[],ARRAY[0],ARRAY[11],ARRAY[pg_catalog.clock_timestamp()],ARRAY[pg_catalog.clock_timestamp()],ARRAY[3]::int8[]) IS NULL;
SELECT public.northstar_abuse_challenge_issue_reserve(pg_catalog.clock_timestamp(),60,ARRAY['ci:abuse:issue'],ARRAY[1],ARRAY[1],ARRAY['ci:abuse:capacity'],ARRAY[1],ARRAY[1])=0
   AND public.northstar_abuse_challenge_issue_reserve(pg_catalog.clock_timestamp(),60,ARRAY['ci:abuse:issue'],ARRAY[1],ARRAY[1],ARRAY[]::text[],ARRAY[]::int4[],ARRAY[]::int4[])>0
   AND public.northstar_abuse_challenge_issue_reserve(pg_catalog.clock_timestamp(),0,ARRAY['ci:abuse:issue'],ARRAY[1],ARRAY[1],ARRAY[]::text[],ARRAY[]::int4[],ARRAY[]::int4[]) IS NULL;
SELECT public.northstar_abuse_pow_challenge_insert('00000000-0000-0000-0000-000000000209','message',pg_catalog.decode(pg_catalog.repeat('00',32),'hex'),'ci-key-0218','ci-prefix',1,pg_catalog.now(),pg_catalog.now()+INTERVAL '2 minutes','{}'::jsonb,'{}'::jsonb,ARRAY['ci:abuse:capacity'],1::int2,NULL,NULL,NULL,'AAAAAAAAAAAAAAAAAAAAAA',pg_catalog.now()) IS TRUE
   AND public.northstar_abuse_pow_challenge_insert('00000000-0000-0000-0000-000000000210','message',pg_catalog.decode(pg_catalog.repeat('00',32),'hex'),'short','ci-prefix',1,pg_catalog.now(),pg_catalog.now()+INTERVAL '2 minutes','{}'::jsonb,'{}'::jsonb,ARRAY[]::text[],1::int2,NULL,NULL,NULL,NULL,pg_catalog.now()) IS NULL;
SELECT public.northstar_abuse_challenge_issue_reserve(pg_catalog.clock_timestamp(),60,ARRAY['ci:abuse:issue:other'],ARRAY[1],ARRAY[5],ARRAY['ci:abuse:capacity'],ARRAY[1],ARRAY[1])>0;
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_abuse_pow_challenge_consume('00000000-0000-0000-0000-000000000209'))=1
   AND (SELECT pg_catalog.count(*) FROM public.northstar_abuse_pow_challenge_consume('00000000-0000-0000-0000-000000000209'))=0;
SELECT public.northstar_abuse_pow_challenges_delete_expired()>=0
   AND public.northstar_abuse_challenge_issue_windows_delete_stale(60)>=0
   AND public.northstar_abuse_actor_states_delete_stale(60)>=0
   AND public.northstar_abuse_challenge_issue_windows_delete_stale(0) IS NULL
   AND public.northstar_abuse_actor_states_delete_stale(0) IS NULL;
SELECT public.northstar_abuse_moderation_purge_delete(29,ARRAY[]::uuid[]) IS NULL
   AND public.northstar_abuse_moderation_purge_delete(1,ARRAY[]::uuid[]) IS NULL
   AND public.northstar_abuse_moderation_purge_delete(30,ARRAY[]::uuid[])=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_abuse_moderation_purge_candidates(29,1))=0;
ROLLBACK;
PSQL
)
[[ "$abuse_challenge_walk_ok" == $'t\nt\nt\nt\nt\nt\nt\nt\nt\nt' ]] \
  || fail "0218 runtime abuse challenge capabilities misbehaved: $abuse_challenge_walk_ok"

# Migration 0220: runtime keeps SELECT on mix_events and stores, prunes,
# removes, refreshes, expires and locks events only through ten pinned
# capabilities.  The replaced 0214 nick change stays pinned and now refuses a
# nick another address registered.
mix_event_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=11
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND pg_catalog.has_table_privilege('northstar_runtime','public.mix_events','SELECT')
   AND NOT pg_catalog.has_table_privilege('northstar_runtime','public.mix_events',
                                          'INSERT,UPDATE,DELETE,TRUNCATE')
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_mix_event_store(uuid,text,text,uuid,text,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_event_remove(uuid,text,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_presence_remove(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_mix_presence_item_remove(uuid,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_presence_retract(uuid,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_presence_touch(uuid,uuid,text,timestamptz)'::pg_catalog.regprocedure,
   'public.northstar_mix_presence_lock(uuid)'::pg_catalog.regprocedure,
   'public.northstar_mix_presence_expire(timestamptz,int4)'::pg_catalog.regprocedure,
   'public.northstar_mix_message_lock(uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_message_tombstone(uuid,text,text,text,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_participant_set_nick(uuid,text,text,text)'::pg_catalog.regprocedure);
PSQL
)
[[ "$mix_event_acl_ok" == 't' ]] \
  || fail '0220 MIX event capabilities are not pinned definers, or mix_events is still writable'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw mix_events insertion' \
  "INSERT INTO public.mix_events DEFAULT VALUES"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw mix_events update' \
  "UPDATE public.mix_events SET payload=payload WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw mix_events deletion' \
  "DELETE FROM public.mix_events WHERE false"
for mix_event_row_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime direct mix_events FOR $mix_event_row_lock_strength" \
    "SELECT 1 FROM public.mix_events WHERE false FOR $mix_event_row_lock_strength"
done
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime mix_events table lock' \
  "BEGIN; LOCK TABLE public.mix_events IN ROW EXCLUSIVE MODE; ROLLBACK"
issue_ci_remote_peer
mix_event_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_mix_channel_create('00000000-0000-0000-0000-000000000230','mix.ci.northstar.invalid','ci-0220','role-ci-admin@ci.northstar.invalid',TRUE,1,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0')='created'
   AND public.northstar_mix_channel_configure('00000000-0000-0000-0000-000000000230','role-ci-admin@ci.northstar.invalid','open','visible',FALSE,10,100,TRUE,TRUE,TRUE,'owners',FALSE,0,NULL,NULL,FALSE,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0')='applied'
   AND (SELECT outcome FROM public.northstar_mix_participant_join('00000000-0000-0000-0000-000000000230','role-ci-admin@ci.northstar.invalid','admin','default','allow','block',TRUE,FALSE,ARRAY['urn:xmpp:mix:nodes:messages'],'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0'))='joined'
   AND (SELECT outcome FROM public.northstar_mix_participant_join('00000000-0000-0000-0000-000000000230','peer@remote.invalid','peer','default','allow','block',TRUE,FALSE,ARRAY['urn:xmpp:mix:nodes:messages'],'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo'))='joined';
SELECT (SELECT stored FROM public.northstar_mix_event_store('00000000-0000-0000-0000-000000000230','urn:xmpp:mix:nodes:messages','m1',(SELECT participant_id FROM public.mix_participants WHERE channel_id='00000000-0000-0000-0000-000000000230' AND jid='peer@remote.invalid'),'<body/>',NULL))
   AND (SELECT stored FROM public.northstar_mix_event_store('00000000-0000-0000-0000-000000000230','urn:xmpp:mix:nodes:messages','m1',(SELECT participant_id FROM public.mix_participants WHERE channel_id='00000000-0000-0000-0000-000000000230' AND jid='peer@remote.invalid'),'<body/>',NULL)) IS FALSE
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_event_store('00000000-0000-0000-0000-000000000230','urn:xmpp:mix:nodes:messages','m2',NULL,'<body/>',NULL))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_event_store('00000000-0000-0000-0000-000000000230','urn:xmpp:mix:nodes:messages','m3','00000000-0000-0000-0000-000000000231','<body/>',NULL))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_event_store('00000000-0000-0000-0000-000000000230','urn:example:nope','x',NULL,'<x/>',NULL))=0
   AND (SELECT stored FROM public.northstar_mix_event_store('00000000-0000-0000-0000-000000000230','urn:xmpp:mix:nodes:info','i1',NULL,'<info/>',NULL))
   AND (SELECT stored FROM public.northstar_mix_event_store('00000000-0000-0000-0000-000000000230','urn:xmpp:mix:nodes:info','i2',NULL,'<info/>',NULL));
SELECT (SELECT publisher_jid FROM public.mix_events WHERE channel_id='00000000-0000-0000-0000-000000000230' AND item_id='m1')='peer@remote.invalid'
   AND (SELECT pg_catalog.array_agg(item_id::pg_catalog.text) FROM public.mix_events WHERE channel_id='00000000-0000-0000-0000-000000000230' AND node='urn:xmpp:mix:nodes:info')=ARRAY['i2']::pg_catalog.text[];
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_mix_event_store('00000000-0000-0000-0000-000000000230','urn:xmpp:mix:nodes:presence','p1',(SELECT participant_id FROM public.mix_participants WHERE channel_id='00000000-0000-0000-0000-000000000230' AND jid='peer@remote.invalid'),'<presence/>','other@remote.invalid/r'))=0
   AND (SELECT stored FROM public.northstar_mix_event_store('00000000-0000-0000-0000-000000000230','urn:xmpp:mix:nodes:presence','p1',(SELECT participant_id FROM public.mix_participants WHERE channel_id='00000000-0000-0000-0000-000000000230' AND jid='peer@remote.invalid'),'<presence/>','peer@remote.invalid/r'))
   AND public.northstar_mix_presence_touch('00000000-0000-0000-0000-000000000230',(SELECT participant_id FROM public.mix_participants WHERE channel_id='00000000-0000-0000-0000-000000000230' AND jid='peer@remote.invalid'),'peer@remote.invalid/r','infinity')
   AND public.northstar_mix_presence_retract('00000000-0000-0000-0000-000000000230',(SELECT participant_id FROM public.mix_participants WHERE channel_id='00000000-0000-0000-0000-000000000230' AND jid='role-ci-admin@ci.northstar.invalid'),'peer@remote.invalid/r') IS FALSE
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_presence_lock('00000000-0000-0000-0000-000000000230'))=1
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_presence_expire(pg_catalog.now(),0))=0;
SELECT (SELECT created_at FROM public.mix_events WHERE channel_id='00000000-0000-0000-0000-000000000230' AND item_id='p1')<=pg_catalog.clock_timestamp()
   AND public.northstar_mix_presence_retract('00000000-0000-0000-0000-000000000230',(SELECT participant_id FROM public.mix_participants WHERE channel_id='00000000-0000-0000-0000-000000000230' AND jid='peer@remote.invalid'),'peer@remote.invalid/r')
   AND public.northstar_mix_event_remove('00000000-0000-0000-0000-000000000230','urn:xmpp:mix:nodes:participants',(SELECT participant_id FROM public.mix_participants WHERE channel_id='00000000-0000-0000-0000-000000000230' AND jid='peer@remote.invalid')::text) IS FALSE
   AND public.northstar_mix_event_remove('00000000-0000-0000-0000-000000000230','urn:xmpp:mix:nodes:messages','m1') IS NULL
   AND (SELECT publisher_jid FROM public.northstar_mix_message_lock('00000000-0000-0000-0000-000000000230','m1'))='peer@remote.invalid'
   AND public.northstar_mix_message_tombstone('00000000-0000-0000-0000-000000000230','m1','stranger@remote.invalid','<retracted/>','RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE
   AND public.northstar_mix_message_tombstone('00000000-0000-0000-0000-000000000230','m1','peer@remote.invalid','<retracted/>','RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo');
SELECT (SELECT payload FROM public.mix_events WHERE channel_id='00000000-0000-0000-0000-000000000230' AND item_id='m1')='<retracted/>'
   AND public.northstar_mix_registered_nick_put('mix.ci.northstar.invalid','other@remote.invalid','taken','RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo')='registered'
   AND (SELECT outcome FROM public.northstar_mix_participant_set_nick('00000000-0000-0000-0000-000000000230','peer@remote.invalid','taken','RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo'))='conflict';
ROLLBACK;
PSQL
)
[[ "$mix_event_walk_ok" == $'t\nt\nt\nt\nt\nt' ]] \
  || fail "0220 runtime MIX event capabilities misbehaved: $mix_event_walk_ok"
# Migration 0222: runtime keeps SELECT on abuse_message_admissions and
# abuse_message_admission_capacity and writes or locks them only through six
# pinned capabilities; the admission advisory-lock probe is private to the
# migration role.  Every probe runs as runtime inside BEGIN ... ROLLBACK.
abuse_admission_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=7
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
         = (routine.proname<>'northstar_abuse_message_admission_lock_held')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY['public.abuse_message_admissions',
                                       'public.abuse_message_admission_capacity']) relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_abuse_message_admission_lock_held(bytea)'::pg_catalog.regprocedure,
   'public.northstar_abuse_message_admissions_begin_lock(bytea[])'::pg_catalog.regprocedure,
   'public.northstar_abuse_message_admission_lock(bytea)'::pg_catalog.regprocedure,
   'public.northstar_abuse_message_admission_reclaim(bytea,uuid,bytea,uuid,timestamptz)'::pg_catalog.regprocedure,
   'public.northstar_abuse_message_admission_reserve(bytea,text,uuid,bytea,uuid,uuid,timestamptz)'::pg_catalog.regprocedure,
   'public.northstar_abuse_message_admission_accept(bytea,bytea,uuid)'::pg_catalog.regprocedure,
   'public.northstar_abuse_message_admissions_delete_expired(int8)'::pg_catalog.regprocedure);
PSQL
)
[[ "$abuse_admission_acl_ok" == 't' ]] \
  || fail '0222 abuse admission capabilities are not pinned definers, or an admission table is still writable'
for abuse_relation_and_key in abuse_message_admissions:admission_key \
                              abuse_message_admission_capacity:shard; do
  abuse_relation=${abuse_relation_and_key%%:*}
  abuse_relation_key=${abuse_relation_and_key#*:}
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $abuse_relation insertion" \
    "INSERT INTO public.$abuse_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $abuse_relation update" \
    "UPDATE public.$abuse_relation SET $abuse_relation_key=$abuse_relation_key WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $abuse_relation deletion" \
    "DELETE FROM public.$abuse_relation WHERE false"
  for abuse_row_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE' 'UPDATE NOWAIT'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $abuse_relation FOR $abuse_row_lock_strength" \
      "SELECT 1 FROM public.$abuse_relation WHERE false FOR $abuse_row_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $abuse_relation table lock" \
    "BEGIN; LOCK TABLE public.$abuse_relation IN SHARE MODE; ROLLBACK"
done
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime abuse admission lock probe' \
  "SELECT public.northstar_abuse_message_admission_lock_held(pg_catalog.decode(pg_catalog.repeat('11',32),'hex'))"
abuse_admission_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_abuse_message_admission_reserve(pg_catalog.decode(pg_catalog.repeat('22',32),'hex'),'ci-key-0222','00000000-0000-0000-0000-000000000222',pg_catalog.decode(pg_catalog.repeat('33',32),'hex'),NULL,'00000000-0000-0000-0000-000000000222',pg_catalog.clock_timestamp()) IS FALSE
   AND public.northstar_abuse_message_admission_accept(pg_catalog.decode(pg_catalog.repeat('22',32),'hex'),pg_catalog.decode(pg_catalog.repeat('33',32),'hex'),'00000000-0000-0000-0000-000000000222') IS FALSE;
SELECT public.northstar_abuse_message_admissions_begin_lock(ARRAY[pg_catalog.decode(pg_catalog.repeat('11',32),'hex')]) IS NOT NULL
   AND public.northstar_abuse_message_admissions_begin_lock(ARRAY[]::bytea[]) IS NULL
   AND public.northstar_abuse_message_admissions_begin_lock(ARRAY['\x00'::bytea]) IS NULL;
SELECT public.northstar_abuse_message_admission_lock(pg_catalog.decode(pg_catalog.repeat('22',32),'hex')) IS TRUE
   AND public.northstar_abuse_message_admission_lock('\x00'::bytea) IS NULL;
SELECT public.northstar_abuse_message_admission_reclaim(pg_catalog.decode(pg_catalog.repeat('11',32),'hex'),'00000000-0000-0000-0000-000000000222',pg_catalog.decode(pg_catalog.repeat('33',32),'hex'),'00000000-0000-0000-0000-000000000222',pg_catalog.clock_timestamp()) IS FALSE
   AND public.northstar_abuse_message_admission_accept(pg_catalog.decode(pg_catalog.repeat('22',32),'hex'),pg_catalog.decode(pg_catalog.repeat('33',32),'hex'),'00000000-0000-0000-0000-000000000222') IS FALSE
   AND public.northstar_abuse_message_admission_reserve(pg_catalog.decode(pg_catalog.repeat('22',32),'hex'),'','00000000-0000-0000-0000-000000000222',pg_catalog.decode(pg_catalog.repeat('33',32),'hex'),NULL,'00000000-0000-0000-0000-000000000222',pg_catalog.clock_timestamp()) IS NULL
   AND public.northstar_abuse_message_admission_reserve(pg_catalog.decode(pg_catalog.repeat('22',32),'hex'),'ci-key-0222','00000000-0000-0000-0000-000000000222',pg_catalog.decode(pg_catalog.repeat('33',32),'hex'),NULL,'00000000-0000-0000-0000-000000000222',pg_catalog.clock_timestamp()+INTERVAL '1 minute') IS NULL;
SELECT public.northstar_abuse_message_admissions_delete_expired(1000)>=0
   AND public.northstar_abuse_message_admissions_delete_expired(0) IS NULL
   AND public.northstar_abuse_message_admissions_delete_expired(10001) IS NULL;
ROLLBACK;
PSQL
)
[[ "$abuse_admission_walk_ok" == $'t\nt\nt\nt\nt' ]] \
  || fail "0222 runtime abuse admission capabilities misbehaved: $abuse_admission_walk_ok"
# Migration 0223: runtime keeps SELECT on abuse_key_deployments and
# abuse_key_deployment_history and changes the key deployment authority only
# through five pinned capabilities.  The history trigger now runs as the
# migration role.  Every probe runs as runtime inside BEGIN ... ROLLBACK.
abuse_key_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=5
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY['public.abuse_key_deployments',
                                       'public.abuse_key_deployment_history']) relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_abuse_key_deployment_lock(text)'::pg_catalog.regprocedure,
   'public.northstar_abuse_key_deployment_initialize(text,int8,text,text,bool,int8)'::pg_catalog.regprocedure,
   'public.northstar_abuse_key_deployment_begin_overlap(text,int8,text,text)'::pg_catalog.regprocedure,
   'public.northstar_abuse_key_deployment_begin_retirement(text,int8,text,text,int8)'::pg_catalog.regprocedure,
   'public.northstar_abuse_key_deployment_finish_overlap(text,int8,text)'::pg_catalog.regprocedure);
PSQL
)
[[ "$abuse_key_acl_ok" == 't' ]] \
  || fail '0223 abuse key deployment capabilities are not pinned definers, or the key authority is still writable'
for abuse_key_relation_and_key in abuse_key_deployments:xmpp_domain \
                                  abuse_key_deployment_history:xmpp_domain; do
  abuse_key_relation=${abuse_key_relation_and_key%%:*}
  abuse_key_relation_key=${abuse_key_relation_and_key#*:}
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $abuse_key_relation insertion" \
    "INSERT INTO public.$abuse_key_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $abuse_key_relation update" \
    "UPDATE public.$abuse_key_relation SET $abuse_key_relation_key=$abuse_key_relation_key WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $abuse_key_relation deletion" \
    "DELETE FROM public.$abuse_key_relation WHERE false"
  for abuse_key_row_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $abuse_key_relation FOR $abuse_key_row_lock_strength" \
      "SELECT 1 FROM public.$abuse_key_relation WHERE false FOR $abuse_key_row_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $abuse_key_relation table lock" \
    "BEGIN; LOCK TABLE public.$abuse_key_relation IN SHARE MODE; ROLLBACK"
done
abuse_key_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_abuse_key_deployment_lock('keys.ci.northstar.invalid'))=0
   AND public.northstar_abuse_key_deployment_initialize('keys.ci.northstar.invalid',1,'ci-key-0223-aaaa',NULL,FALSE,30)
   AND public.northstar_abuse_key_deployment_initialize('keys.ci.northstar.invalid',1,'ci-key-0223-aaaa',NULL,FALSE,30) IS FALSE
   AND public.northstar_abuse_key_deployment_initialize('keys.ci.northstar.invalid',1,'short',NULL,FALSE,30) IS NULL;
SELECT public.northstar_abuse_key_deployment_begin_overlap('keys.ci.northstar.invalid',3,'ci-key-0223-bbbb','ci-key-0223-aaaa') IS FALSE
   AND public.northstar_abuse_key_deployment_begin_overlap('keys.ci.northstar.invalid',2,'ci-key-0223-bbbb','ci-key-0223-aaaa')
   AND public.northstar_abuse_key_deployment_finish_overlap('keys.ci.northstar.invalid',2,'ci-key-0223-bbbb') IS FALSE
   AND public.northstar_abuse_key_deployment_begin_retirement('keys.ci.northstar.invalid',2,'ci-key-0223-bbbb','ci-key-0223-aaaa',1)
   AND public.northstar_abuse_key_deployment_finish_overlap('keys.ci.northstar.invalid',2,'ci-key-0223-bbbb') IS FALSE;
SELECT (SELECT TRUE FROM pg_catalog.pg_sleep(1.2))
   AND public.northstar_abuse_key_deployment_finish_overlap('keys.ci.northstar.invalid',2,'ci-key-0223-bbbb');
SELECT (SELECT phase='stable' AND previous_key_id IS NULL AND epoch=2
          FROM public.northstar_abuse_key_deployment_lock('keys.ci.northstar.invalid'))
   AND (SELECT pg_catalog.array_agg(phase ORDER BY sequence)
          FROM public.abuse_key_deployment_history
         WHERE xmpp_domain='keys.ci.northstar.invalid')=ARRAY['stable','overlap','retiring','stable']::pg_catalog.text[];
ROLLBACK;
PSQL
)
[[ "$abuse_key_walk_ok" == $'t\nt\nt\nt' ]] \
  || fail "0223 runtime abuse key deployment capabilities misbehaved: $abuse_key_walk_ok"

# Migration 0224: runtime keeps SELECT on audit_log and appends audit rows
# only through one pinned capability, so runtime SQL can no longer write an
# audit row directly or choose its id, creation time or source address.
# Every probe runs as runtime inside BEGIN ... ROLLBACK.
audit_log_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=1
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND pg_catalog.has_table_privilege('northstar_runtime','public.audit_log','SELECT')
   AND NOT pg_catalog.has_table_privilege('northstar_runtime','public.audit_log',
                                          'INSERT,UPDATE,DELETE,TRUNCATE')
   AND NOT pg_catalog.has_table_privilege('northstar_storage','public.audit_log','INSERT')
   AND NOT pg_catalog.has_table_privilege('northstar_commands','public.audit_log','INSERT')
   AND NOT pg_catalog.has_table_privilege('northstar_backup','public.audit_log','INSERT')
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_audit_log_append(uuid,text,text,jsonb,uuid,uuid)'::pg_catalog.regprocedure);
PSQL
)
[[ "$audit_log_acl_ok" == 't' ]] \
  || fail '0224 audit log append capability is not a pinned runtime-only definer, or audit_log is still writable'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw audit_log insertion' \
  "INSERT INTO public.audit_log(actor_id,action,target,details) VALUES(NULL,'ci.audit.forged','acl','{}'::jsonb)"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw audit_log insertion with a forged time and address' \
  "INSERT INTO public.audit_log(action,details,created_at,ip_address) VALUES('ci.audit.forged','{}'::jsonb,'2000-01-01T00:00:00Z','192.0.2.1')"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw audit_log update' \
  "UPDATE public.audit_log SET action=action WHERE false"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw audit_log deletion' \
  "DELETE FROM public.audit_log WHERE false"
for audit_log_row_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime direct audit_log FOR $audit_log_row_lock_strength" \
    "SELECT 1 FROM public.audit_log WHERE false FOR $audit_log_row_lock_strength"
done
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw audit_log row-exclusive table lock' \
  'BEGIN; LOCK TABLE public.audit_log IN ROW EXCLUSIVE MODE; ROLLBACK'
audit_log_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_audit_log_append('00000000-0000-0000-0000-000000000012','ci.audit.append','target-0224','{"step":1}'::jsonb,'00000000-0000-0000-0000-000000000224',NULL)
   AND public.northstar_audit_log_append(NULL,'ci.audit.append',NULL,'{}'::jsonb,NULL,'00000000-0000-0000-0000-000000000225');
SELECT public.northstar_audit_log_append(NULL,NULL,'target-0224','{}'::jsonb,NULL,NULL) IS NULL
   AND public.northstar_audit_log_append(NULL,'ci',NULL,'{}'::jsonb,NULL,NULL) IS NULL
   AND public.northstar_audit_log_append(NULL,'CI.Audit.Append',NULL,'{}'::jsonb,NULL,NULL) IS NULL
   AND public.northstar_audit_log_append(NULL,'ci.audit.'||pg_catalog.repeat('a',120),NULL,'{}'::jsonb,NULL,NULL) IS NULL
   AND public.northstar_audit_log_append(NULL,'ci.audit.append',NULL,'[]'::jsonb,NULL,NULL) IS NULL
   AND public.northstar_audit_log_append(NULL,'ci.audit.append',NULL,NULL,NULL,NULL) IS NULL;
SELECT pg_catalog.count(*)=2
   AND pg_catalog.bool_and(entry.ip_address IS NULL
                           AND entry.created_at=pg_catalog.transaction_timestamp())
   AND pg_catalog.count(*) FILTER (
         WHERE entry.actor_id='00000000-0000-0000-0000-000000000012'
           AND entry.target='target-0224' AND entry.details='{"step":1}'::jsonb
           AND entry.request_id='00000000-0000-0000-0000-000000000224'
           AND entry.operation_id IS NULL)=1
  FROM public.audit_log entry
 WHERE entry.action='ci.audit.append';
ROLLBACK;
PSQL
)
[[ "$audit_log_walk_ok" == $'t\nt\nt' ]] \
  || fail "0224 runtime audit log append capability misbehaved: $audit_log_walk_ok"

# Migration 0230: runtime keeps SELECT on the MIX delivery events, recipient
# sequences, capacity ledger, dead letters and remote-node hand-off fences and
# writes or locks them only through twelve pinned capabilities.
mix_delivery_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=12
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY[
            'public.mix_delivery_events','public.mix_delivery_recipient_sequences',
            'public.mix_delivery_capacity','public.mix_delivery_dead_letters',
            'public.mix_cluster_delivery_fences']::pg_catalog.text[]) AS relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_mix_delivery_event_insert(uuid,uuid,text,text,uuid,boolean,boolean,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_delivery_sequences_allocate(text[])'::pg_catalog.regprocedure,
   'public.northstar_mix_delivery_capacity_reserve(smallint[],bigint[],bigint[])'::pg_catalog.regprocedure,
   'public.northstar_mix_delivery_dead_letter_move(uuid,uuid,text,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_delivery_dead_letter_requeue(uuid)'::pg_catalog.regprocedure,
   'public.northstar_mix_delivery_events_prune(bigint)'::pg_catalog.regprocedure,
   'public.northstar_mix_delivery_sequences_prune(bigint)'::pg_catalog.regprocedure,
   'public.northstar_mix_cluster_fence_lock(uuid)'::pg_catalog.regprocedure,
   'public.northstar_mix_cluster_fence_consume(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_mix_cluster_fence_remove_expired(uuid)'::pg_catalog.regprocedure,
   'public.northstar_mix_cluster_fence_create(uuid,uuid,text,uuid,bigint)'::pg_catalog.regprocedure,
   'public.northstar_mix_cluster_fence_release(uuid,uuid,text,uuid)'::pg_catalog.regprocedure);
PSQL
)
[[ "$mix_delivery_acl_ok" == 't' ]] \
  || fail '0230 MIX delivery capabilities are not pinned definers, or a MIX delivery table is still writable'
for mix_delivery_relation_column in mix_delivery_events:event_id \
    mix_delivery_recipient_sequences:recipient_jid mix_delivery_capacity:bucket \
    mix_delivery_dead_letters:delivery_id mix_cluster_delivery_fences:delivery_id; do
  mix_delivery_relation=${mix_delivery_relation_column%%:*}
  mix_delivery_column=${mix_delivery_relation_column#*:}
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $mix_delivery_relation insertion" \
    "INSERT INTO public.$mix_delivery_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $mix_delivery_relation update" \
    "UPDATE public.$mix_delivery_relation SET $mix_delivery_column=$mix_delivery_column WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $mix_delivery_relation deletion" \
    "DELETE FROM public.$mix_delivery_relation WHERE false"
  for mix_delivery_row_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $mix_delivery_relation FOR $mix_delivery_row_lock_strength" \
      "SELECT 1 FROM public.$mix_delivery_relation WHERE false FOR $mix_delivery_row_lock_strength"
  done
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime $mix_delivery_relation table lock" \
    "BEGIN; LOCK TABLE public.$mix_delivery_relation IN ROW EXCLUSIVE MODE; ROLLBACK"
done
mix_delivery_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_mix_delivery_event_insert('00000000-0000-0000-0000-000000002220','00000000-0000-0000-0000-000000002221','mix.ci.northstar.invalid','<message/>',NULL,FALSE,FALSE,'sender@remote.invalid') IS TRUE;
SELECT public.northstar_mix_delivery_event_insert('00000000-0000-0000-0000-000000002220','00000000-0000-0000-0000-000000002221','mix.ci.northstar.invalid','<message/>',NULL,FALSE,FALSE,NULL) IS FALSE
   AND public.northstar_mix_delivery_event_insert('00000000-0000-0000-0000-000000002222','00000000-0000-0000-0000-000000002221','mix.ci.northstar.invalid','<message/>',NULL,TRUE,FALSE,NULL) IS NULL
   AND public.northstar_mix_delivery_event_insert('00000000-0000-0000-0000-000000002222','00000000-0000-0000-0000-000000002221','mix.ci.northstar.invalid','',NULL,FALSE,FALSE,NULL) IS NULL
   AND public.northstar_mix_delivery_event_insert('00000000-0000-0000-0000-000000002222','00000000-0000-0000-0000-000000002221','mix.ci.northstar.invalid','<message/>',NULL,FALSE,FALSE,'sender@remote.invalid/pc') IS NULL
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_delivery_sequences_allocate(ARRAY['b@ci.northstar.invalid','a@ci.northstar.invalid']))=2;
SELECT (SELECT delivery_sequence FROM public.northstar_mix_delivery_sequences_allocate(ARRAY['a@ci.northstar.invalid']))=2
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_delivery_sequences_allocate(ARRAY['a@ci.northstar.invalid','a@ci.northstar.invalid']))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_delivery_sequences_allocate(ARRAY[]::pg_catalog.text[]))=0;
SELECT public.northstar_mix_delivery_capacity_reserve(ARRAY[0]::smallint[],ARRAY[1]::bigint[],ARRAY[128]::bigint[]) IS TRUE
   AND public.northstar_mix_delivery_capacity_reserve(ARRAY[1]::smallint[],ARRAY[100000]::bigint[],ARRAY[0]::bigint[]) IS FALSE
   AND public.northstar_mix_delivery_capacity_reserve(ARRAY[64]::smallint[],ARRAY[1]::bigint[],ARRAY[1]::bigint[]) IS NULL
   AND public.northstar_mix_delivery_capacity_reserve(ARRAY[2,2]::smallint[],ARRAY[1,1]::bigint[],ARRAY[1,1]::bigint[]) IS NULL
   AND public.northstar_mix_delivery_capacity_reserve(ARRAY[2]::smallint[],ARRAY[-1]::bigint[],ARRAY[1]::bigint[]) IS NULL;
SELECT (SELECT queued_rows FROM public.mix_delivery_capacity WHERE bucket=0)>=1
   AND (SELECT queued_rows FROM public.mix_delivery_capacity WHERE bucket=1)=0
   AND public.northstar_mix_delivery_dead_letter_move('00000000-0000-0000-0000-000000002223','00000000-0000-0000-0000-000000002224','expired','') IS FALSE
   AND public.northstar_mix_delivery_dead_letter_move('00000000-0000-0000-0000-000000002223','00000000-0000-0000-0000-000000002224','','') IS NULL
   AND public.northstar_mix_delivery_dead_letter_requeue('00000000-0000-0000-0000-000000002223')='missing'
   AND public.northstar_mix_delivery_dead_letter_requeue(NULL) IS NULL
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_delivery_events_prune(0))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_delivery_sequences_prune(0))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_cluster_fence_lock('00000000-0000-0000-0000-000000002223'))=0
   AND public.northstar_mix_cluster_fence_consume('00000000-0000-0000-0000-000000002223','00000000-0000-0000-0000-000000002224') IS FALSE
   AND public.northstar_mix_cluster_fence_remove_expired('00000000-0000-0000-0000-000000002223') IS FALSE
   AND public.northstar_mix_cluster_fence_create('00000000-0000-0000-0000-000000002223','00000000-0000-0000-0000-000000002224','node-a','00000000-0000-0000-0000-000000002225',60) IS FALSE
   AND public.northstar_mix_cluster_fence_create('00000000-0000-0000-0000-000000002223','00000000-0000-0000-0000-000000002224','','00000000-0000-0000-0000-000000002225',60) IS NULL
   AND public.northstar_mix_cluster_fence_create('00000000-0000-0000-0000-000000002223','00000000-0000-0000-0000-000000002224','node-a','00000000-0000-0000-0000-000000002225',301) IS NULL
   AND public.northstar_mix_cluster_fence_release('00000000-0000-0000-0000-000000002223','00000000-0000-0000-0000-000000002224','node-a','00000000-0000-0000-0000-000000002225') IS FALSE;
ROLLBACK;
PSQL
)
[[ "$mix_delivery_walk_ok" == $'t\nt\nt\nt\nt' ]] \
  || fail "0230 runtime MIX delivery capabilities misbehaved: $mix_delivery_walk_ok"

# Migration 0231: runtime keeps SELECT on the MIX business-intent replay
# journal, the federated IQ result journal and the source retraction facts and
# writes or locks them only through seven pinned capabilities.
mix_replay_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=7
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY[
            'public.mix_business_intents','public.mix_federated_iq_results',
            'public.mix_source_retractions']::pg_catalog.text[]) AS relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_mix_business_intent_lock(uuid,text,text,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_business_intent_admit(uuid,text,text,text,text,bytea,uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_mix_business_intents_prune(bigint)'::pg_catalog.regprocedure,
   'public.northstar_mix_federated_iq_result_lock(text,text,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_federated_iq_result_insert(text,text,text,bytea,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_federated_iq_results_prune(bigint)'::pg_catalog.regprocedure,
   'public.northstar_mix_source_retraction_record(text,uuid,uuid,text)'::pg_catalog.regprocedure);
PSQL
)
[[ "$mix_replay_acl_ok" == 't' ]] \
  || fail '0231 MIX replay capabilities are not pinned definers, or a MIX replay table is still writable'
for mix_replay_relation_column in mix_business_intents:client_id \
    mix_federated_iq_results:request_id mix_source_retractions:source_participant; do
  mix_replay_relation=${mix_replay_relation_column%%:*}
  mix_replay_column=${mix_replay_relation_column#*:}
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $mix_replay_relation insertion" \
    "INSERT INTO public.$mix_replay_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $mix_replay_relation update" \
    "UPDATE public.$mix_replay_relation SET $mix_replay_column=$mix_replay_column WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $mix_replay_relation deletion" \
    "DELETE FROM public.$mix_replay_relation WHERE false"
  for mix_replay_row_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $mix_replay_relation FOR $mix_replay_row_lock_strength" \
      "SELECT 1 FROM public.$mix_replay_relation WHERE false FOR $mix_replay_row_lock_strength"
  done
done
mix_replay_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_mix_channel_create('00000000-0000-0000-0000-000000002250','mix.ci.northstar.invalid','ci-0225','role-ci-admin@ci.northstar.invalid',TRUE,5,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0')='created';
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_mix_business_intent_lock('00000000-0000-0000-0000-000000002250','a@ci.northstar.invalid','message','c1'))=0
   AND (SELECT admitted FROM public.northstar_mix_business_intent_admit('00000000-0000-0000-0000-000000002250','a@ci.northstar.invalid','message','c1','AAAAAAAAAAAAAAAA',pg_catalog.decode(pg_catalog.repeat('00',32),'hex'),'00000000-0000-0000-0000-000000002251',NULL)) IS TRUE;
SELECT (SELECT NOT admitted AND authoritative_id='00000000-0000-0000-0000-000000002251'
          FROM public.northstar_mix_business_intent_admit('00000000-0000-0000-0000-000000002250','a@ci.northstar.invalid','message','c1','BBBBBBBBBBBBBBBB',pg_catalog.decode(pg_catalog.repeat('11',32),'hex'),'00000000-0000-0000-0000-000000002252',NULL))
   AND (SELECT authoritative_id FROM public.northstar_mix_business_intent_lock('00000000-0000-0000-0000-000000002250','a@ci.northstar.invalid','message','c1'))='00000000-0000-0000-0000-000000002251'
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_business_intent_admit('00000000-0000-0000-0000-000000002253','a@ci.northstar.invalid','message','c2','AAAAAAAAAAAAAAAA',pg_catalog.decode(pg_catalog.repeat('00',32),'hex'),'00000000-0000-0000-0000-000000002254',NULL))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_business_intent_admit('00000000-0000-0000-0000-000000002250','A@ci.northstar.invalid','message','c2','AAAAAAAAAAAAAAAA',pg_catalog.decode(pg_catalog.repeat('00',32),'hex'),'00000000-0000-0000-0000-000000002254',NULL))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_business_intent_admit('00000000-0000-0000-0000-000000002250','a@ci.northstar.invalid','retraction','c2','AAAAAAAAAAAAAAAA',pg_catalog.decode(pg_catalog.repeat('00',32),'hex'),'00000000-0000-0000-0000-000000002254',NULL))=0
   AND public.northstar_mix_business_intents_prune(0) IS NULL
   AND public.northstar_mix_business_intents_prune(2048)>=0;
SELECT (SELECT NOT found FROM public.northstar_mix_federated_iq_result_lock('remote.ci.northstar.invalid','b@remote.ci.northstar.invalid','iq-1'))
   AND public.northstar_mix_federated_iq_result_insert('remote.ci.northstar.invalid','b@remote.ci.northstar.invalid','iq-1',pg_catalog.decode(pg_catalog.repeat('22',32),'hex'),'<iq/>') IS TRUE
   AND public.northstar_mix_federated_iq_result_insert('remote.ci.northstar.invalid','b@remote.ci.northstar.invalid','iq-1',pg_catalog.decode(pg_catalog.repeat('22',32),'hex'),'<iq/>') IS FALSE
   AND public.northstar_mix_federated_iq_result_insert('Remote.ci.northstar.invalid','b@remote.ci.northstar.invalid','iq-2',pg_catalog.decode(pg_catalog.repeat('22',32),'hex'),'<iq/>') IS NULL
   AND public.northstar_mix_federated_iq_result_insert('remote.ci.northstar.invalid','b@remote.ci.northstar.invalid','iq-2',pg_catalog.decode('22','hex'),'<iq/>') IS NULL
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_federated_iq_result_lock('remote.ci.northstar.invalid','b@remote.ci.northstar.invalid',''))=0
   AND public.northstar_mix_federated_iq_results_prune(0) IS NULL;
SELECT (SELECT found AND response='<iq/>' FROM public.northstar_mix_federated_iq_result_lock('remote.ci.northstar.invalid','b@remote.ci.northstar.invalid','iq-1'))
   AND public.northstar_mix_federated_iq_results_prune(2048)>=0
   AND public.northstar_mix_source_retraction_record('ci-0225@mix.ci.northstar.invalid','00000000-0000-0000-0000-000000002255','00000000-0000-0000-0000-000000002256','p1') IS FALSE
   AND public.northstar_mix_source_retraction_record('ci-0225@mix.ci.northstar.invalid','00000000-0000-0000-0000-000000002255','00000000-0000-0000-0000-000000002255','p1') IS NULL
   AND public.northstar_mix_source_retraction_record('ci-0225@mix.ci.northstar.invalid','00000000-0000-0000-0000-000000002255','00000000-0000-0000-0000-000000002256','p@1') IS NULL;
SELECT pg_catalog.count(pg_catalog.pg_advisory_xact_lock(('public.mix_source_retractions'::pg_catalog.regclass)::pg_catalog.oid::pg_catalog.int4,
         pg_catalog.hashtext('ci-0225@mix.ci.northstar.invalid:' || id)))=2
  FROM pg_catalog.unnest(ARRAY['00000000-0000-0000-0000-000000002255','00000000-0000-0000-0000-000000002256']) AS ids(id);
SELECT public.northstar_mix_source_retraction_record('ci-0225@mix.ci.northstar.invalid','00000000-0000-0000-0000-000000002255','00000000-0000-0000-0000-000000002256','p1') IS TRUE
   AND public.northstar_mix_source_retraction_record('ci-0225@mix.ci.northstar.invalid','00000000-0000-0000-0000-000000002255','00000000-0000-0000-0000-000000002256','p1') IS TRUE
   AND public.northstar_mix_source_retraction_record('ci-0225@mix.ci.northstar.invalid','00000000-0000-0000-0000-000000002255','00000000-0000-0000-0000-000000002256','p2') IS FALSE;
-- A separate statement: the fact the capability inserted is not visible to
-- the snapshot of the statement that called it.
SELECT (SELECT first_for_target FROM public.mix_source_retractions
         WHERE source_by='ci-0225@mix.ci.northstar.invalid'
           AND action_stanza_id='00000000-0000-0000-0000-000000002256');
ROLLBACK;
PSQL
)
[[ "$mix_replay_walk_ok" == $'t\nt\nt\nt\nt\nt\nt\nt' ]] \
  || fail "0231 runtime MIX replay capabilities misbehaved: $mix_replay_walk_ok"

# Migration 0233: runtime keeps SELECT on the hosted PAM membership projection
# and its subscription rows and writes or locks them only through ten pinned
# capabilities.
mix_pam_membership_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=10
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND (SELECT pg_catalog.bool_and(
          pg_catalog.has_table_privilege('northstar_runtime',relation,'SELECT')
          AND NOT pg_catalog.has_table_privilege('northstar_runtime',relation,
                                                 'INSERT,UPDATE,DELETE,TRUNCATE'))
          FROM pg_catalog.unnest(ARRAY[
            'public.mix_pam_memberships','public.mix_pam_subscriptions']::pg_catalog.text[]) AS relation)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_mix_pam_membership_lock(uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_pam_membership_begin_join(uuid,text,text,text,text,text,text,text[],text)'::pg_catalog.regprocedure,
   'public.northstar_mix_pam_membership_begin_leave(uuid,text,text,text,text,text,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_pam_membership_complete(text,text,text,text[])'::pg_catalog.regprocedure,
   'public.northstar_mix_pam_membership_rollback(text)'::pg_catalog.regprocedure,
   'public.northstar_mix_pam_membership_join_local(uuid,uuid,uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_pam_memberships_set_nick(uuid,uuid,uuid[])'::pg_catalog.regprocedure,
   'public.northstar_mix_pam_subscriptions_mirror(uuid,uuid,uuid[])'::pg_catalog.regprocedure,
   'public.northstar_mix_pam_memberships_remove_departed(uuid,uuid,uuid[])'::pg_catalog.regprocedure,
   'public.northstar_mix_pam_memberships_remove_for_destroy(uuid,text,text)'::pg_catalog.regprocedure);
PSQL
)
[[ "$mix_pam_membership_acl_ok" == 't' ]] \
  || fail '0233 MIX PAM membership capabilities are not pinned definers, or a PAM membership table is still writable'
for mix_pam_relation_column in mix_pam_memberships:nick mix_pam_subscriptions:node; do
  mix_pam_relation=${mix_pam_relation_column%%:*}
  mix_pam_column=${mix_pam_relation_column#*:}
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $mix_pam_relation insertion" \
    "INSERT INTO public.$mix_pam_relation DEFAULT VALUES"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $mix_pam_relation update" \
    "UPDATE public.$mix_pam_relation SET $mix_pam_column=$mix_pam_column WHERE false"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $mix_pam_relation deletion" \
    "DELETE FROM public.$mix_pam_relation WHERE false"
  for mix_pam_row_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
    expect_insufficient_privilege "$runtime_role" "$runtime_password" \
      "runtime direct $mix_pam_relation FOR $mix_pam_row_lock_strength" \
      "SELECT 1 FROM public.$mix_pam_relation WHERE false FOR $mix_pam_row_lock_strength"
  done
done
control_psql --dbname="$database_name" --quiet <<'PSQL'
INSERT INTO public.users(id,username,password_hash) VALUES
  ('11111111-1111-4111-8111-111111112301','northstar_ci_pam_a','ci-only-placeholder');
PSQL
issue_ci_muc_credential '11111111-1111-4111-8111-111111112301' \
  'northstar_ci_pam_a@ci.northstar.invalid/r' '00000000-0000-4000-8000-0000000245cd' 'Pam0245ActorPam0245ActorPam0245ActorPam0245ActorPam0245ActorPam0'
issue_ci_remote_peer
mix_pam_membership_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_mix_channel_create('00000000-0000-0000-0000-000000002300','mix.ci.northstar.invalid','ci-0233','role-ci-admin@ci.northstar.invalid',TRUE,5,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0')='created';
SELECT public.northstar_mix_pam_membership_begin_join('11111111-1111-4111-8111-111111112301','northstar_ci_pam_a','chan@remote.ci.northstar.invalid','nick','req-0233','client-0233','northstar_ci_pam_a@ci.northstar.invalid/r',ARRAY['urn:xmpp:mix:nodes:messages'],'Pam0245ActorPam0245ActorPam0245ActorPam0245ActorPam0245ActorPam0') IS TRUE;
SELECT (SELECT state='pending_join' AND request_id='req-0233'
               AND subscriptions=ARRAY['urn:xmpp:mix:nodes:messages']::pg_catalog.text[]
          FROM public.northstar_mix_pam_membership_lock('11111111-1111-4111-8111-111111112301','chan@remote.ci.northstar.invalid'))
   AND public.northstar_mix_pam_membership_begin_join('11111111-1111-4111-8111-111111112301','northstar_ci_pam_a','chan@remote.ci.northstar.invalid','nick','req-0233','client-0233','northstar_ci_pam_a@ci.northstar.invalid/r',ARRAY['urn:xmpp:mix:nodes:messages'],'Pam0245ActorPam0245ActorPam0245ActorPam0245ActorPam0245ActorPam0') IS FALSE
   AND public.northstar_mix_pam_membership_begin_leave('11111111-1111-4111-8111-111111112301','northstar_ci_pam_a','chan@remote.ci.northstar.invalid','req-0234','client-0234','northstar_ci_pam_a@ci.northstar.invalid/r','Pam0245ActorPam0245ActorPam0245ActorPam0245ActorPam0245ActorPam0') IS FALSE
   AND public.northstar_mix_pam_membership_begin_join('11111111-1111-4111-8111-111111112301','northstar_ci_pam_a','chan2@remote.ci.northstar.invalid','nick','req-0234','client-0234','northstar_ci_pam_a@ci.northstar.invalid/r',ARRAY['urn:example:not-a-node'],'Pam0245ActorPam0245ActorPam0245ActorPam0245ActorPam0245ActorPam0') IS NULL
   AND public.northstar_mix_pam_membership_complete('req-0233','participant',NULL,ARRAY['urn:xmpp:mix:nodes:messages']) IS FALSE
   AND public.northstar_mix_pam_membership_rollback('req-0233') IS FALSE
   AND public.northstar_mix_pam_membership_rollback(NULL) IS NULL;
SELECT public.northstar_mix_pam_membership_join_local('11111111-1111-4111-8111-111111112301','00000000-0000-0000-0000-000000002300','00000000-0000-0000-0000-000000002301','Pam0245ActorPam0245ActorPam0245ActorPam0245ActorPam0245ActorPam0') IS FALSE
   AND public.northstar_mix_pam_membership_join_local(NULL,'00000000-0000-0000-0000-000000002300','00000000-0000-0000-0000-000000002301',NULL) IS NULL
   AND public.northstar_mix_pam_memberships_set_nick('00000000-0000-0000-0000-000000002300','00000000-0000-0000-0000-000000002301',NULL) IS FALSE
   AND public.northstar_mix_pam_memberships_set_nick(NULL,'00000000-0000-0000-0000-000000002301',NULL) IS NULL
   AND public.northstar_mix_pam_subscriptions_mirror('00000000-0000-0000-0000-000000002300','00000000-0000-0000-0000-000000002301',ARRAY['11111111-1111-4111-8111-111111112301']::pg_catalog.uuid[]) IS FALSE
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_pam_memberships_remove_departed('00000000-0000-0000-0000-000000002300',NULL,NULL))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_pam_memberships_remove_for_destroy('00000000-0000-0000-0000-000000002300','intruder@remote.invalid','RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo'))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_pam_memberships_remove_for_destroy(NULL,'role-ci-admin@ci.northstar.invalid','Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0'))=0;
ROLLBACK;
PSQL
)
[[ "$mix_pam_membership_walk_ok" == $'t\nt\nt\nt' ]] \
  || fail "0233 runtime MIX PAM membership capabilities misbehaved: $mix_pam_membership_walk_ok"

# Migration 0245 (C2S MIX actors): the runtime with only a JID, a participant
# id or an account id proves nothing. A hosted MIX actor needs its own
# stream's credential, a remote one carries none, a PAM change needs the
# account's stream for the requester's bare JID, and the private proof helpers
# are not callable. Every probe rolls back.
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime MIX channel creation as a hosted JID without a credential' \
  "BEGIN; SELECT public.northstar_mix_channel_create('00000000-0000-0000-0000-00000000e245','mix.ci.northstar.invalid','ci-0245','role-ci-admin@ci.northstar.invalid',TRUE,5,NULL); ROLLBACK"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime MIX channel creation with a forged credential' \
  "BEGIN; SELECT public.northstar_mix_channel_create('00000000-0000-0000-0000-00000000e245','mix.ci.northstar.invalid','ci-0245','role-ci-admin@ci.northstar.invalid',TRUE,5,pg_catalog.repeat('F',64)); ROLLBACK"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime MIX channel creation with another bare JID'"'"'s credential' \
  "BEGIN; SELECT public.northstar_mix_channel_create('00000000-0000-0000-0000-00000000e245','mix.ci.northstar.invalid','ci-0245','role-ci-admin@ci.northstar.invalid',TRUE,5,'Pam0245ActorPam0245ActorPam0245ActorPam0245ActorPam0245ActorPam0'); ROLLBACK"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime MIX channel creation as a remote JID with a credential' \
  "BEGIN; SELECT public.northstar_mix_channel_create('00000000-0000-0000-0000-00000000e245','mix.ci.northstar.invalid','ci-0245','someone@remote.invalid',TRUE,5,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0'); ROLLBACK"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime MIX participant leave as a hosted JID without a credential' \
  "BEGIN; SELECT public.northstar_mix_participant_leave('00000000-0000-0000-0000-000000000220','role-ci-admin@ci.northstar.invalid',NULL); ROLLBACK"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime MIX-PAM join without a credential' \
  "BEGIN; SELECT public.northstar_mix_pam_membership_begin_join('11111111-1111-4111-8111-111111112301','northstar_ci_pam_a','chan9@remote.ci.northstar.invalid','nick','req-0245','client-0245','northstar_ci_pam_a@ci.northstar.invalid/r',ARRAY[]::pg_catalog.text[],NULL); ROLLBACK"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime MIX-PAM join for another bare JID of the account' \
  "BEGIN; SELECT public.northstar_mix_pam_membership_begin_join('11111111-1111-4111-8111-111111112301','someone_else','chan9@remote.ci.northstar.invalid','nick','req-0245','client-0245','someone_else@ci.northstar.invalid/r',ARRAY[]::pg_catalog.text[],'Pam0245ActorPam0245ActorPam0245ActorPam0245ActorPam0245ActorPam0'); ROLLBACK"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime MIX-PAM join with another account'"'"'s credential' \
  "BEGIN; SELECT public.northstar_mix_pam_membership_begin_join('11111111-1111-4111-8111-111111112301','northstar_ci_pam_a','chan9@remote.ci.northstar.invalid','nick','req-0245','client-0245','northstar_ci_pam_a@ci.northstar.invalid/r',ARRAY[]::pg_catalog.text[],'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0'); ROLLBACK"
issue_ci_remote_peer
mix_actor_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_mix_channel_create('00000000-0000-0000-0000-00000000e245','mix.ci.northstar.invalid','ci-0245','role-ci-admin@ci.northstar.invalid',TRUE,5,'Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0')='created';
SELECT public.northstar_mix_channel_create('00000000-0000-0000-0000-00000000f245','mix.ci.northstar.invalid','ci-0245-remote','someone@remote.invalid',TRUE,5,'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo')='created';
SELECT public.northstar_mix_channel_destroy('00000000-0000-0000-0000-00000000e245','role-ci-admin@ci.northstar.invalid','Mix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0245ActorMix0');
ROLLBACK;
PSQL
)
[[ "$mix_actor_walk_ok" == $'t\nt\nt' ]] \
  || fail "0245 runtime MIX capabilities refused a proven actor: $mix_actor_walk_ok"
for mix_actor_helper in \
  "public.northstar_mix_participant_require('00000000-0000-0000-0000-000000000220','00000000-0000-0000-0000-000000000221',NULL)" \
  "public.northstar_stream_account_require('11111111-1111-4111-8111-111111112301',NULL,'Pam0245ActorPam0245ActorPam0245ActorPam0245ActorPam0245ActorPam0')"; do
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime private MIX actor helper $mix_actor_helper" \
    "SELECT $mix_actor_helper"
done

# Migration 0246 (report and appeal actors): the runtime with only an account
# id files nothing. A report or an appeal needs the actor's own live API
# session bearer; no bearer, a forged one, another account's or an expired
# session is refused, and the caller-trusted signatures are gone. The control
# role seeds a reporter (bearer 64 'P', plus an expired session with 64 'E'),
# an administrator (64 'Q') and one archive row; the walk rolls back and the
# fixture is removed after it.
control_psql --dbname="$database_name" --quiet <<'PSQL' >/dev/null
INSERT INTO public.users(id,username,password_hash,is_admin) VALUES
  ('00000000-0000-0000-0000-00000000a246','role-ci-reporter-0246','invalid',FALSE),
  ('00000000-0000-0000-0000-00000000b246','role-ci-moderator-0246','invalid',TRUE);
INSERT INTO public.api_sessions(id,user_id,token_hash,expires_at) VALUES
  ('00000000-0000-0000-0000-00000000c246','00000000-0000-0000-0000-00000000a246',
   pg_catalog.sha256(pg_catalog.convert_to(repeat('P',64),'UTF8')),
   clock_timestamp()+INTERVAL '1 hour'),
  ('00000000-0000-0000-0000-00000000d246','00000000-0000-0000-0000-00000000a246',
   pg_catalog.sha256(pg_catalog.convert_to(repeat('E',64),'UTF8')),
   clock_timestamp()-INTERVAL '1 second'),
  ('00000000-0000-0000-0000-00000000e246','00000000-0000-0000-0000-00000000b246',
   pg_catalog.sha256(pg_catalog.convert_to(repeat('Q',64),'UTF8')),
   clock_timestamp()+INTERVAL '1 hour');
INSERT INTO public.message_archive(id,owner_id,peer_jid,peer_full_jid,stanza,encrypted)
VALUES ('00000000-0000-4000-8000-00000000f246','00000000-0000-0000-0000-00000000a246',
        'peer@ci.northstar.invalid','peer@ci.northstar.invalid/ci','<message/>',FALSE);
PSQL
abuse_report_bearer_signatures_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.to_regprocedure('public.northstar_abuse_report_create(uuid,uuid,text,text,text,uuid[],text[],text[],uuid)') IS NULL
   AND pg_catalog.to_regprocedure('public.northstar_abuse_appeal_create(uuid,uuid,uuid,text,uuid)') IS NULL;
PSQL
)
[[ "$abuse_report_bearer_signatures_ok" == 't' ]] \
  || fail '0246 left a caller-trusted report or appeal signature'
abuse_report_bearer_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT pg_catalog.bool_and(public.northstar_abuse_report_create(
         '00000000-0000-0000-0000-00000000a246','00000000-0000-0000-0000-000000001246',
         'peer@ci.northstar.invalid','spam','',
         ARRAY['00000000-0000-4000-8000-00000000f246']::uuid[],
         ARRAY['peer@ci.northstar.invalid/ci'],ARRAY['body'],NULL,bearer) IS FALSE)
  FROM pg_catalog.unnest(ARRAY[NULL,repeat('F',64),repeat('Q',64),repeat('E',64)]) bearer;
SELECT public.northstar_abuse_report_create(
         '00000000-0000-0000-0000-00000000a246','00000000-0000-0000-0000-000000001246',
         'peer@ci.northstar.invalid','spam','',
         ARRAY['00000000-0000-4000-8000-00000000f246']::uuid[],
         ARRAY['peer@ci.northstar.invalid/ci'],ARRAY['body'],NULL,repeat('P',64));
SELECT (SELECT outcome FROM public.northstar_abuse_moderation_update('report',
          '00000000-0000-0000-0000-000000001246','00000000-0000-0000-0000-00000000b246',
          'closed','handled',NULL,repeat('Q',64)))='updated';
SELECT pg_catalog.bool_and(public.northstar_abuse_appeal_create(
         '00000000-0000-0000-0000-000000001246','00000000-0000-0000-0000-00000000a246',
         '00000000-0000-0000-0000-000000002246','A reason that is long enough.',NULL,bearer) IS FALSE)
  FROM pg_catalog.unnest(ARRAY[NULL,repeat('F',64),repeat('Q',64),repeat('E',64)]) bearer;
SELECT public.northstar_abuse_appeal_create(
         '00000000-0000-0000-0000-000000001246','00000000-0000-0000-0000-00000000a246',
         '00000000-0000-0000-0000-000000002246','A reason that is long enough.',NULL,repeat('P',64));
ROLLBACK;
PSQL
)
[[ "$abuse_report_bearer_walk_ok" == $'t\nt\nt\nt\nt' ]] \
  || fail "0246 runtime report and appeal capabilities trusted an unproven actor or refused a proven one: $abuse_report_bearer_walk_ok"
control_psql --dbname="$database_name" --quiet <<'PSQL' >/dev/null
DELETE FROM public.message_archive WHERE id='00000000-0000-4000-8000-00000000f246';
DELETE FROM public.api_sessions
 WHERE id IN ('00000000-0000-0000-0000-00000000c246','00000000-0000-0000-0000-00000000d246',
              '00000000-0000-0000-0000-00000000e246');
DELETE FROM public.users
 WHERE id IN ('00000000-0000-0000-0000-00000000a246','00000000-0000-0000-0000-00000000b246');
PSQL

# Migration 0247 (hosted-domain fold): the runtime cannot pass a hosted
# account off as a remote actor by spelling the hosted domain another way.
# Upper case, a full-width letter, a final dot or ideographic full stop and
# another localpart case all count as hosted and need a stream credential;
# an A-label or other non-canonical remote domain is refused outright. Since
# 0248 a canonical remote actor needs its connection's peer-domain
# credential, so one with none is refused too. Every probe rolls back.
hosted_domain_fold_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT pg_catalog.bool_and(public.northstar_muc_actor_authorize(
         '00000000-0000-4000-8000-00000000247a',variant,NULL) IS FALSE)
  FROM pg_catalog.unnest(ARRAY[
         'role-ci-admin@CI.NORTHSTAR.INVALID/x',
         U&'role-ci-admin@\FF43i.northstar.invalid/x',
         'role-ci-admin@ci.northstar.invalid./x',
         U&'role-ci-admin@ci.northstar.invalid\3002/x',
         'ROLE-CI-ADMIN@ci.northstar.invalid/x',
         'Role-Ci-Admin@Ci.Northstar.Invalid./x',
         'role-ci-admin@xn--bcher-kva.invalid/x',
         'role-ci-admin@ci..northstar.invalid/x']) variant;
SELECT pg_catalog.bool_and(public.northstar_muc_room_reserve(
         pg_catalog.gen_random_uuid(),'ci-0247-'||ordinal,NULL,variant,
         pg_catalog.decode(pg_catalog.repeat('ab',32),'hex'),variant||'/x') IS NOT TRUE)
  FROM pg_catalog.unnest(ARRAY[
         'role-ci-admin@CI.NORTHSTAR.INVALID',
         'role-ci-admin@ci.northstar.invalid.',
         'ROLE-CI-ADMIN@ci.northstar.invalid']) WITH ORDINALITY AS fixture(variant,ordinal);
SELECT NOT EXISTS (SELECT 1 FROM public.muc_rooms WHERE localpart LIKE 'ci-0247-%');
SELECT public.northstar_muc_actor_authorize('00000000-0000-4000-8000-00000000247b',
         'someone@remote.invalid/x',NULL) IS FALSE;
ROLLBACK;
PSQL
)
[[ "$hosted_domain_fold_walk_ok" == $'t\nt\nt\nt' ]] \
  || fail "0247 runtime accepted a hosted account under another spelling of the hosted domain: $hosted_domain_fold_walk_ok"
for hosted_variant in 'role-ci-admin@CI.NORTHSTAR.INVALID' 'role-ci-admin@ci.northstar.invalid.' \
  'ROLE-CI-ADMIN@ci.northstar.invalid'; do
  expect_sqlstate "$runtime_role" "$runtime_password" 42501 \
    "runtime PubSub subscription as hosted variant $hosted_variant without a credential" \
    "SELECT public.northstar_pubsub_subscribe(pg_catalog.gen_random_uuid(),'$hosted_variant','$hosted_variant','subscribed','ci-0247',10,'ci.northstar.invalid',FALSE,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,pg_catalog.now(),NULL)"
done
for hosted_fold_helper in \
  "public.northstar_xmpp_domain_canonical('remote.invalid')" \
  "public.northstar_xmpp_domain_code_points()"; do
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime private hosted-domain helper $hosted_fold_helper" \
    "SELECT $hosted_fold_helper"
done

# Migration 0248 (peer-domain credentials): a remote actor is proven only by
# the credential the authentication login issued for the S2S or component
# connection that verified its domain. Only the auth login issues or extends
# one, the runtime renews, releases and reaps, no workload reads the leases or
# calls the private proofs, and no spelling of the hosted domain is ever a
# peer domain.
peer_credential_acl_failures=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
WITH expected(signature, workload) AS (VALUES
  ('public.northstar_peer_credential_issue(uuid,text,text,text,text,bytea,int4)','northstar_auth'),
  ('public.northstar_peer_credential_add_domain(uuid,text,text)','northstar_auth'),
  ('public.northstar_peer_leases_renew(text,uuid[],int4)','northstar_runtime'),
  ('public.northstar_peer_credential_release(uuid)','northstar_runtime'),
  ('public.northstar_peer_domain_release(uuid,text)','northstar_runtime'),
  ('public.northstar_peer_leases_reap(int4)','northstar_runtime'),
  ('public.northstar_jid_domain(text)',NULL),
  ('public.northstar_peer_domain_admissible(text)',NULL),
  ('public.northstar_peer_credential_domains(text)',NULL),
  ('public.northstar_remote_actor_connection(text,text)',NULL)),
failures(failure) AS (
  SELECT expected.signature || ' is missing'
    FROM expected
   WHERE pg_catalog.to_regprocedure(expected.signature) IS NULL
  UNION ALL
  SELECT expected.signature || ' is not a pinned migrator definer'
    FROM expected
    JOIN pg_catalog.pg_proc routine ON routine.oid=pg_catalog.to_regprocedure(expected.signature)
   WHERE NOT routine.prosecdef
      OR pg_catalog.pg_get_userbyid(routine.proowner)<>'northstar_migrator'
      OR routine.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
  UNION ALL
  SELECT expected.signature || ' EXECUTE for ' || other.name
    FROM expected
    JOIN pg_catalog.pg_proc routine ON routine.oid=pg_catalog.to_regprocedure(expected.signature)
   CROSS JOIN pg_catalog.unnest(ARRAY[
       'northstar_runtime','northstar_storage','northstar_commands','northstar_auth','northstar_backup'
     ]::pg_catalog.text[]) AS other(name)
   WHERE pg_catalog.has_function_privilege(other.name,routine.oid,'EXECUTE')
         IS DISTINCT FROM (other.name IS NOT DISTINCT FROM expected.workload)
  UNION ALL
  SELECT relation.relname || ' grants ' || acl.privilege_type || ' to '
         || CASE WHEN acl.grantee=0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(acl.grantee) END
    FROM pg_catalog.pg_class relation,
         pg_catalog.aclexplode(relation.relacl) acl
   WHERE relation.oid IN ('public.federation_peer_leases'::pg_catalog.regclass,
                          'public.federation_peer_domains'::pg_catalog.regclass)
     AND (acl.grantee=0 OR pg_catalog.pg_get_userbyid(acl.grantee) IN (
       'northstar_runtime','northstar_storage','northstar_commands','northstar_auth')))
SELECT COALESCE(pg_catalog.string_agg(failure, '; ' ORDER BY failure), '')
  FROM failures;
PSQL
)
[[ -z "$peer_credential_acl_failures" ]] \
  || fail "0248 peer credential capabilities are not exactly partitioned: $peer_credential_acl_failures"
peer_credential='PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP'
peer_connection='00000000-0000-4000-8000-000000000248'
[[ "$(psql_as "$auth_role" "$auth_password" --tuples-only --no-align \
  --command="SELECT public.northstar_peer_credential_issue('${peer_connection}','s2s','role-ci','remote.invalid','dialback',pg_catalog.sha256(pg_catalog.convert_to('${peer_credential}','UTF8')),600) IS NOT NULL")" == 't' ]] \
  || fail '0248 the authentication login could not issue a peer credential'
hosted_peer_refused=$(psql_as "$auth_role" "$auth_password" --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.bool_and(public.northstar_peer_credential_issue(
         pg_catalog.gen_random_uuid(),'s2s','role-ci',variant,'dialback',
         pg_catalog.decode(pg_catalog.repeat('cd',32),'hex'),600) IS NULL)
  FROM pg_catalog.unnest(ARRAY['ci.northstar.invalid','CI.NORTHSTAR.INVALID',
         'ci.northstar.invalid.',U&'\FF43i.northstar.invalid']) variant;
SELECT public.northstar_peer_credential_add_domain(
         '00000000-0000-4000-8000-000000000248','ci.northstar.invalid','dialback') IS FALSE;
PSQL
)
[[ "$hosted_peer_refused" == $'t\nt' ]] \
  || fail "0248 the hosted domain was accepted as a peer domain: $hosted_peer_refused"
peer_credential_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<PSQL
BEGIN;
SELECT public.northstar_muc_actor_authorize('00000000-0000-4000-8000-00000000248a',
         'someone@remote.invalid/x','${peer_credential}');
SELECT public.northstar_muc_actor_authorize('00000000-0000-4000-8000-00000000248b',
         'someone@remote.invalid/x',NULL) IS FALSE;
SELECT public.northstar_muc_actor_authorize('00000000-0000-4000-8000-00000000248c',
         'someone@remote.invalid/x',pg_catalog.repeat('Q',64)) IS FALSE;
SELECT public.northstar_muc_actor_authorize('00000000-0000-4000-8000-00000000248d',
         'someone@other.invalid/x','${peer_credential}') IS FALSE;
SELECT public.northstar_muc_actor_authorize('00000000-0000-4000-8000-00000000248e',
         'role-ci-admin@ci.northstar.invalid/x','${peer_credential}') IS FALSE;
SELECT public.northstar_muc_room_reserve(
         pg_catalog.gen_random_uuid(),'ci-0248',NULL,'someone@remote.invalid',
         pg_catalog.decode(pg_catalog.repeat('ab',32),'hex'),'someone@remote.invalid/x') IS NOT TRUE;
ROLLBACK;
SELECT public.northstar_peer_credential_release('${peer_connection}');
BEGIN;
SELECT public.northstar_muc_actor_authorize('00000000-0000-4000-8000-00000000248f',
         'someone@remote.invalid/x','${peer_credential}') IS FALSE;
ROLLBACK;
PSQL
)
[[ "$peer_credential_walk_ok" == $'t\nt\nt\nt\nt\nt\nt\nt' ]] \
  || fail "0248 runtime proved a remote actor without its connection's peer credential: $peer_credential_walk_ok"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime peer credential issuance' \
  "SELECT public.northstar_peer_credential_issue(pg_catalog.gen_random_uuid(),'s2s','role-ci','remote.invalid','dialback',decode(repeat('31',32),'hex'),600)"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime peer domain addition' \
  "SELECT public.northstar_peer_credential_add_domain('${peer_connection}','other.invalid','dialback')"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw peer lease read' \
  'SELECT 1 FROM public.federation_peer_leases LIMIT 1'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime private peer proof' \
  "SELECT public.northstar_remote_actor_connection('someone@remote.invalid/x',repeat('P',64))"
expect_insufficient_privilege "$auth_role" "$auth_password" \
  'auth peer lease renewal' \
  "SELECT * FROM public.northstar_peer_leases_renew('role-ci',ARRAY[pg_catalog.gen_random_uuid()],600)"

# Migration 0249: remote PubSub, PEP and MIX actors need the peer-domain
# credential too. The runtime cannot subscribe a remote JID to a PubSub node
# with no credential, a forged one or one whose connection was released, and
# can with the credential the auth login issued for that domain.
remote_pubsub_subscribe() {
  printf "SELECT public.northstar_pubsub_subscribe(pg_catalog.gen_random_uuid(),'someone@remote.invalid','someone@remote.invalid','subscribed','ci-0249',10,'ci.northstar.invalid',FALSE,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,pg_catalog.now(),%s)" "$1"
}
expect_sqlstate "$runtime_role" "$runtime_password" 42501 \
  'runtime PubSub subscription as a remote actor without a peer credential' \
  "$(remote_pubsub_subscribe NULL)"
expect_sqlstate "$runtime_role" "$runtime_password" 42501 \
  'runtime PubSub subscription as a remote actor with a forged peer credential' \
  "$(remote_pubsub_subscribe "pg_catalog.repeat('Q',64)")"
remote_peer_credential='RRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRR'
remote_peer_connection='00000000-0000-4000-8000-000000000249'
[[ "$(psql_as "$auth_role" "$auth_password" --tuples-only --no-align \
  --command="SELECT public.northstar_peer_credential_issue('${remote_peer_connection}','s2s','role-ci','remote.invalid','dialback',pg_catalog.sha256(pg_catalog.convert_to('${remote_peer_credential}','UTF8')),600) IS NOT NULL")" == 't' ]] \
  || fail '0249 the authentication login could not issue a peer credential'
expect_sqlstate "$runtime_role" "$runtime_password" 42501 \
  'runtime PubSub subscription as another remote domain with a peer credential' \
  "SELECT public.northstar_pubsub_subscribe(pg_catalog.gen_random_uuid(),'someone@other.invalid','someone@other.invalid','subscribed','ci-0249',10,'ci.northstar.invalid',FALSE,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,pg_catalog.now(),'${remote_peer_credential}')"
psql_as "$runtime_role" "$runtime_password" --tuples-only --no-align \
  --command="$(remote_pubsub_subscribe "'${remote_peer_credential}'")" >/dev/null \
  || fail '0249 runtime could not act as the remote actor its peer credential proves'
[[ "$(psql_as "$runtime_role" "$runtime_password" --tuples-only --no-align \
  --command="SELECT public.northstar_peer_credential_release('${remote_peer_connection}')")" == 't' ]] \
  || fail '0249 runtime could not release the peer connection'
expect_sqlstate "$runtime_role" "$runtime_password" 42501 \
  'runtime PubSub subscription as a remote actor after its peer connection closed' \
  "$(remote_pubsub_subscribe "'${remote_peer_credential}'")"

# Migration 0250 (MUC groupchat sequence): five pinned runtime definers, no
# workload privilege on the counter or the ledger, and a runtime that can
# only name an archive row its own transaction wrote.
groupchat_sequence_acl_failures=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
WITH expected(signature) AS (VALUES
  ('public.northstar_muc_groupchat_sequence_allocate(uuid,uuid)'),
  ('public.northstar_muc_groupchat_sequence_observe(uuid)'),
  ('public.northstar_muc_groupchat_sequence_heads(uuid[])'),
  ('public.northstar_muc_groupchat_repair_read(uuid,int8,int8)'),
  ('public.northstar_muc_groupchat_ledger_reap(int4)')),
failures(failure) AS (
  SELECT expected.signature || ' is missing'
    FROM expected
   WHERE pg_catalog.to_regprocedure(expected.signature) IS NULL
  UNION ALL
  SELECT expected.signature || ' is not a pinned migrator definer'
    FROM expected
    JOIN pg_catalog.pg_proc routine ON routine.oid=pg_catalog.to_regprocedure(expected.signature)
   WHERE NOT routine.prosecdef
      OR pg_catalog.pg_get_userbyid(routine.proowner)<>'northstar_migrator'
      OR routine.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
  UNION ALL
  SELECT expected.signature || ' EXECUTE for ' || other.name
    FROM expected
    JOIN pg_catalog.pg_proc routine ON routine.oid=pg_catalog.to_regprocedure(expected.signature)
   CROSS JOIN pg_catalog.unnest(ARRAY[
       'northstar_runtime','northstar_storage','northstar_commands','northstar_auth','northstar_backup'
     ]::pg_catalog.text[]) AS other(name)
   WHERE pg_catalog.has_function_privilege(other.name,routine.oid,'EXECUTE')
         IS DISTINCT FROM (other.name='northstar_runtime')
  UNION ALL
  SELECT relation.relname || ' grants ' || acl.privilege_type || ' to '
         || CASE WHEN acl.grantee=0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(acl.grantee) END
    FROM pg_catalog.pg_class relation,
         pg_catalog.aclexplode(relation.relacl) acl
   WHERE relation.oid IN ('public.muc_groupchat_sequences'::pg_catalog.regclass,
                          'public.muc_groupchat_ledger'::pg_catalog.regclass)
     AND (acl.grantee=0 OR pg_catalog.pg_get_userbyid(acl.grantee) IN (
       'northstar_runtime','northstar_storage','northstar_commands','northstar_auth')))
SELECT COALESCE(pg_catalog.string_agg(failure, '; ' ORDER BY failure), '')
  FROM failures;
PSQL
)
[[ -z "$groupchat_sequence_acl_failures" ]] \
  || fail "0250 groupchat sequence capabilities are not exactly partitioned: $groupchat_sequence_acl_failures"
control_psql --dbname="$database_name" --quiet <<'PSQL'
INSERT INTO public.muc_rooms(id, localpart)
VALUES ('00000000-0000-4000-8000-000000002500','ci-0250');
INSERT INTO public.muc_messages(id, room_id, sender_jid, nick, stanza, encrypted)
VALUES ('00000000-0000-4000-8000-000000002501','00000000-0000-4000-8000-000000002500',
        'someone@ci.northstar.invalid/x','someone','<message/>',FALSE);
PSQL
groupchat_sequence_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
SELECT public.northstar_muc_groupchat_sequence_observe('00000000-0000-4000-8000-000000002500')=0;
SELECT public.northstar_muc_groupchat_sequence_allocate('00000000-0000-4000-8000-000000002500',NULL)=1;
SELECT public.northstar_muc_groupchat_sequence_allocate('00000000-0000-4000-8000-000000002500',
         '00000000-0000-4000-8000-000000002501') IS NULL;
SELECT pg_catalog.count(*)=1 FROM public.northstar_muc_groupchat_sequence_heads(
         ARRAY['00000000-0000-4000-8000-000000002500'::uuid]);
SELECT pg_catalog.bool_and(stanza IS NULL) FROM public.northstar_muc_groupchat_repair_read(
         '00000000-0000-4000-8000-000000002500',0,1);
SELECT public.northstar_muc_groupchat_ledger_reap(10)=0;
PSQL
)
[[ "$groupchat_sequence_walk_ok" == $'t\nt\nt\nt\nt\nt' ]] \
  || fail "0250 runtime groupchat sequence walk failed: $groupchat_sequence_walk_ok"
for groupchat_relation in muc_groupchat_sequences muc_groupchat_ledger; do
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $groupchat_relation read" \
    "SELECT 1 FROM public.$groupchat_relation LIMIT 1"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $groupchat_relation deletion" \
    "DELETE FROM public.$groupchat_relation WHERE false"
done

# Migration 0251 (roster reconcile read): one pinned runtime definer that
# reads at most 512 accounts and nothing for a stale generation.
roster_reconcile_acl_failures=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
WITH expected(signature) AS (VALUES
  ('public.northstar_roster_reconcile_heads(uuid[],int8[])')),
failures(failure) AS (
  SELECT expected.signature || ' is missing'
    FROM expected
   WHERE pg_catalog.to_regprocedure(expected.signature) IS NULL
  UNION ALL
  SELECT expected.signature || ' is not a pinned migrator definer'
    FROM expected
    JOIN pg_catalog.pg_proc routine ON routine.oid=pg_catalog.to_regprocedure(expected.signature)
   WHERE NOT routine.prosecdef
      OR pg_catalog.pg_get_userbyid(routine.proowner)<>'northstar_migrator'
      OR routine.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
  UNION ALL
  SELECT expected.signature || ' EXECUTE for ' || other.name
    FROM expected
    JOIN pg_catalog.pg_proc routine ON routine.oid=pg_catalog.to_regprocedure(expected.signature)
   CROSS JOIN pg_catalog.unnest(ARRAY[
       'northstar_runtime','northstar_storage','northstar_commands','northstar_auth','northstar_backup'
     ]::pg_catalog.text[]) AS other(name)
   WHERE pg_catalog.has_function_privilege(other.name,routine.oid,'EXECUTE')
         IS DISTINCT FROM (other.name='northstar_runtime'))
SELECT COALESCE(pg_catalog.string_agg(failure, '; ' ORDER BY failure), '')
  FROM failures;
PSQL
)
[[ -z "$roster_reconcile_acl_failures" ]] \
  || fail "0251 roster reconcile read is not exactly partitioned: $roster_reconcile_acl_failures"
roster_reconcile_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=0 FROM public.northstar_roster_reconcile_heads(
         ARRAY['00000000-0000-4000-8000-000000002510'::uuid], ARRAY[1::int8]);
PSQL
)
[[ "$roster_reconcile_walk_ok" == 't' ]] \
  || fail "0251 runtime roster reconcile read failed: $roster_reconcile_walk_ok"
expect_sqlstate "$runtime_role" "$runtime_password" 22023 \
  "0251 roster reconcile refuses more than 512 accounts" \
  "SELECT * FROM public.northstar_roster_reconcile_heads(ARRAY(SELECT pg_catalog.gen_random_uuid() FROM pg_catalog.generate_series(1,513)), ARRAY(SELECT 1::int8 FROM pg_catalog.generate_series(1,513)))"

# Migration 0252 (MUC private outbox): five pinned runtime definers, no
# workload privilege on the outbox or the receivers, and nothing enqueued
# for a route that is not a current occupancy.
private_outbox_acl_failures=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
WITH expected(signature) AS (VALUES
  ('public.northstar_muc_private_outbox_enqueue(uuid,text,uuid,uuid,text,text,bool,text,text,text)'),
  ('public.northstar_muc_private_outbox_ack(uuid[],text)'),
  ('public.northstar_muc_private_outbox_claim(int4)'),
  ('public.northstar_muc_private_outbox_reap(int4)'),
  ('public.northstar_muc_private_receiver_renew(text)')),
failures(failure) AS (
  SELECT expected.signature || ' is missing'
    FROM expected
   WHERE pg_catalog.to_regprocedure(expected.signature) IS NULL
  UNION ALL
  SELECT expected.signature || ' is not a pinned migrator definer'
    FROM expected
    JOIN pg_catalog.pg_proc routine ON routine.oid=pg_catalog.to_regprocedure(expected.signature)
   WHERE NOT routine.prosecdef
      OR pg_catalog.pg_get_userbyid(routine.proowner)<>'northstar_migrator'
      OR routine.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
  UNION ALL
  SELECT expected.signature || ' EXECUTE for ' || other.name
    FROM expected
    JOIN pg_catalog.pg_proc routine ON routine.oid=pg_catalog.to_regprocedure(expected.signature)
   CROSS JOIN pg_catalog.unnest(ARRAY[
       'northstar_runtime','northstar_storage','northstar_commands','northstar_auth','northstar_backup'
     ]::pg_catalog.text[]) AS other(name)
   WHERE pg_catalog.has_function_privilege(other.name,routine.oid,'EXECUTE')
         IS DISTINCT FROM (other.name='northstar_runtime')
  UNION ALL
  SELECT relation.relname || ' grants ' || acl.privilege_type || ' to '
         || CASE WHEN acl.grantee=0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(acl.grantee) END
    FROM pg_catalog.pg_class relation,
         pg_catalog.aclexplode(relation.relacl) acl
   WHERE relation.oid IN ('public.cluster_muc_private_outbox'::pg_catalog.regclass,
                          'public.cluster_muc_private_receivers'::pg_catalog.regclass)
     AND (acl.grantee=0 OR pg_catalog.pg_get_userbyid(acl.grantee) IN (
       'northstar_runtime','northstar_storage','northstar_commands','northstar_auth')))
SELECT COALESCE(pg_catalog.string_agg(failure, '; ' ORDER BY failure), '')
  FROM failures;
PSQL
)
[[ -z "$private_outbox_acl_failures" ]] \
  || fail "0252 private outbox capabilities are not exactly partitioned: $private_outbox_acl_failures"
private_outbox_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
SELECT public.northstar_muc_private_receiver_renew('ci-0252');
SELECT public.northstar_muc_private_outbox_enqueue(
         '00000000-0000-4000-8000-000000002520','ci@muc.ci.northstar.invalid',
         '00000000-0000-4000-8000-000000002521','00000000-0000-4000-8000-000000002522',
         'someone@ci.northstar.invalid/x','someone',FALSE,
         'other@ci.northstar.invalid/y','<message/>','ci-source') IS NULL;
SELECT pg_catalog.count(*)=0 FROM public.northstar_muc_private_outbox_claim(10);
SELECT public.northstar_muc_private_outbox_ack(
         ARRAY['00000000-0000-4000-8000-000000002520'::uuid],'ci-0252')=0;
SELECT public.northstar_muc_private_outbox_reap(10)=0;
PSQL
)
[[ "$private_outbox_walk_ok" == $'t\nt\nt\nt\nt' ]] \
  || fail "0252 runtime private outbox walk failed: $private_outbox_walk_ok"
for private_outbox_relation in cluster_muc_private_outbox cluster_muc_private_receivers; do
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $private_outbox_relation read" \
    "SELECT 1 FROM public.$private_outbox_relation LIMIT 1"
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime raw $private_outbox_relation deletion" \
    "DELETE FROM public.$private_outbox_relation WHERE false"
done

# Migration 0253 (session liveness read): one pinned runtime definer that
# reads at most 2,048 full JIDs and returns only the live ones.
presence_liveness_acl_failures=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
WITH expected(signature) AS (VALUES
  ('public.northstar_session_leases_alive(text[])')),
failures(failure) AS (
  SELECT expected.signature || ' is missing'
    FROM expected
   WHERE pg_catalog.to_regprocedure(expected.signature) IS NULL
  UNION ALL
  SELECT expected.signature || ' is not a pinned migrator definer'
    FROM expected
    JOIN pg_catalog.pg_proc routine ON routine.oid=pg_catalog.to_regprocedure(expected.signature)
   WHERE NOT routine.prosecdef
      OR pg_catalog.pg_get_userbyid(routine.proowner)<>'northstar_migrator'
      OR routine.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
  UNION ALL
  SELECT expected.signature || ' EXECUTE for ' || other.name
    FROM expected
    JOIN pg_catalog.pg_proc routine ON routine.oid=pg_catalog.to_regprocedure(expected.signature)
   CROSS JOIN pg_catalog.unnest(ARRAY[
       'northstar_runtime','northstar_storage','northstar_commands','northstar_auth','northstar_backup'
     ]::pg_catalog.text[]) AS other(name)
   WHERE pg_catalog.has_function_privilege(other.name,routine.oid,'EXECUTE')
         IS DISTINCT FROM (other.name='northstar_runtime'))
SELECT COALESCE(pg_catalog.string_agg(failure, '; ' ORDER BY failure), '')
  FROM failures;
PSQL
)
[[ -z "$presence_liveness_acl_failures" ]] \
  || fail "0253 session liveness read is not exactly partitioned: $presence_liveness_acl_failures"
presence_liveness_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=0 FROM public.northstar_session_leases_alive(
         ARRAY['nobody@ci.northstar.invalid/x']);
PSQL
)
[[ "$presence_liveness_walk_ok" == 't' ]] \
  || fail "0253 runtime session liveness read failed: $presence_liveness_walk_ok"
expect_sqlstate "$runtime_role" "$runtime_password" 22023 \
  "0253 session liveness refuses more than 2048 full JIDs" \
  "SELECT * FROM public.northstar_session_leases_alive(ARRAY(SELECT 'u' || n || '@ci.northstar.invalid/x' FROM pg_catalog.generate_series(1,2049) AS n))"

# Migration 0254 (stream roster version): two pinned runtime definers are the
# only access to the new column of sm_resume_sessions.
sm_roster_version_acl_failures=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
WITH expected(signature) AS (VALUES
  ('public.northstar_sm_record_roster_version(uuid,uuid,bigint)'),
  ('public.northstar_sm_claimed_roster_version(uuid,uuid)')),
failures(failure) AS (
  SELECT expected.signature || ' is missing'
    FROM expected
   WHERE pg_catalog.to_regprocedure(expected.signature) IS NULL
  UNION ALL
  SELECT expected.signature || ' is not a pinned migrator definer'
    FROM expected
    JOIN pg_catalog.pg_proc routine ON routine.oid=pg_catalog.to_regprocedure(expected.signature)
   WHERE NOT routine.prosecdef
      OR pg_catalog.pg_get_userbyid(routine.proowner)<>'northstar_migrator'
      OR routine.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
  UNION ALL
  SELECT expected.signature || ' EXECUTE for ' || other.name
    FROM expected
    JOIN pg_catalog.pg_proc routine ON routine.oid=pg_catalog.to_regprocedure(expected.signature)
   CROSS JOIN pg_catalog.unnest(ARRAY[
       'northstar_runtime','northstar_storage','northstar_commands','northstar_auth','northstar_backup'
     ]::pg_catalog.text[]) AS other(name)
   WHERE pg_catalog.has_function_privilege(other.name,routine.oid,'EXECUTE')
         IS DISTINCT FROM (other.name='northstar_runtime')
  UNION ALL
  SELECT 'runtime column ' || access.privilege
    FROM pg_catalog.unnest(ARRAY['SELECT','INSERT','UPDATE']::pg_catalog.text[]) AS access(privilege)
   WHERE pg_catalog.has_column_privilege('northstar_runtime','public.sm_resume_sessions',
                                         'roster_version',access.privilege))
SELECT COALESCE(pg_catalog.string_agg(failure, '; ' ORDER BY failure), '')
  FROM failures;
PSQL
)
[[ -z "$sm_roster_version_acl_failures" ]] \
  || fail "0254 stream roster version is not exactly partitioned: $sm_roster_version_acl_failures"
sm_roster_version_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
SELECT NOT public.northstar_sm_record_roster_version(
         '00000000-0000-4000-8000-000000000254','00000000-0000-4000-8000-000000000255',-1)
   AND public.northstar_sm_claimed_roster_version(
         '00000000-0000-4000-8000-000000000254','00000000-0000-4000-8000-000000000255') IS NULL;
PSQL
)
[[ "$sm_roster_version_walk_ok" == 't' ]] \
  || fail "0254 runtime stream roster version calls failed: $sm_roster_version_walk_ok"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  "0254 runtime reads the roster version column directly" \
  "SELECT roster_version FROM public.sm_resume_sessions"

# Migration 0268 (suspended resource queue): two pinned runtime definers. One
# finds the stream of a resource and appends within the limits of 0182, the
# other lists the streams of an account.
sm_resource_queue_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT COALESCE(pg_catalog.bool_and(
         routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND (SELECT pg_catalog.bool_and(
                   pg_catalog.has_function_privilege(other.name,routine.oid,'EXECUTE')
                   = (other.name='northstar_runtime'))
            FROM pg_catalog.unnest(ARRAY[
                   'northstar_runtime','northstar_storage','northstar_commands','northstar_auth','northstar_backup'
                 ]::pg_catalog.text[]) AS other(name))),FALSE)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
         pg_catalog.to_regprocedure(
           'public.northstar_sm_queue_append_resource(uuid,text,text,text,uuid,text,boolean,bigint,bigint)'),
         pg_catalog.to_regprocedure(
           'public.northstar_sm_account_streams(text[],uuid[],boolean)'))
HAVING pg_catalog.count(*)=2;
PSQL
)
[[ "$sm_resource_queue_ok" == 't' ]] \
  || fail '0268 suspended resource queue has other than exact runtime-only definers'
sm_resource_queue_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
SELECT public.northstar_sm_queue_append_resource(
         '00000000-0000-4000-8000-000000000268','nobody@ci.northstar.invalid/x',
         'peer@ci.northstar.invalid',NULL,
         '00000000-0000-4000-8000-000000000269','<message/>',TRUE,16,65536) = 'absent'
   AND public.northstar_sm_queue_append_resource(
         NULL,'nobody@ci.northstar.invalid/x','peer@ci.northstar.invalid',NULL,
         '00000000-0000-4000-8000-000000000269','<message/>',TRUE,16,65536) IS NULL
   AND NOT EXISTS (SELECT 1 FROM public.northstar_sm_account_streams(
         ARRAY['nobody'],ARRAY[]::pg_catalog.uuid[],TRUE));
PSQL
)
[[ "$sm_resource_queue_walk_ok" == 't' ]] \
  || fail "0268 runtime suspended resource queue calls failed: $sm_resource_queue_walk_ok"

# Migration 0269 (suspended room occupants): one pinned runtime definer.
adopt_suspended_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT COALESCE(pg_catalog.bool_and(
         routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND (SELECT pg_catalog.bool_and(
                   pg_catalog.has_function_privilege(other.name,routine.oid,'EXECUTE')
                   = (other.name='northstar_runtime'))
            FROM pg_catalog.unnest(ARRAY[
                   'northstar_runtime','northstar_storage','northstar_commands','northstar_auth','northstar_backup'
                 ]::pg_catalog.text[]) AS other(name))),FALSE)
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid=pg_catalog.to_regprocedure(
         'public.northstar_cluster_muc_occupancy_adopt_suspended(text,integer)');
PSQL
)
[[ "$adopt_suspended_ok" == 't' ]] \
  || fail '0269 takeover of suspended room occupants is not an exact runtime-only definer'
adopt_suspended_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_cluster_muc_occupancy_adopt_suspended('ci-node',90)>=0
   AND public.northstar_cluster_muc_occupancy_adopt_suspended('ci node',90) IS NULL
   AND public.northstar_cluster_muc_occupancy_adopt_suspended('ci-node',0) IS NULL;
ROLLBACK;
PSQL
)
[[ "$adopt_suspended_walk_ok" == 't' ]] \
  || fail "0269 the runtime could not take over suspended room occupants: $adopt_suspended_walk_ok"

# Migration 0255 (administrator password reset): one pinned runtime definer
# that acts only with the administrator's own live API session bearer.
admin_password_reset_acl_failures=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
WITH expected(signature) AS (VALUES
  ('public.northstar_user_reset_password_api(uuid,bigint,text,uuid,text,bytea,integer,bytea,bytea,bytea,integer,bytea,bytea,uuid)')),
failures(failure) AS (
  SELECT expected.signature || ' is missing'
    FROM expected
   WHERE pg_catalog.to_regprocedure(expected.signature) IS NULL
  UNION ALL
  SELECT expected.signature || ' is not a pinned migrator definer'
    FROM expected
    JOIN pg_catalog.pg_proc routine ON routine.oid=pg_catalog.to_regprocedure(expected.signature)
   WHERE NOT routine.prosecdef
      OR pg_catalog.pg_get_userbyid(routine.proowner)<>'northstar_migrator'
      OR routine.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
  UNION ALL
  SELECT expected.signature || ' EXECUTE for ' || other.name
    FROM expected
    JOIN pg_catalog.pg_proc routine ON routine.oid=pg_catalog.to_regprocedure(expected.signature)
   CROSS JOIN pg_catalog.unnest(ARRAY[
       'northstar_runtime','northstar_storage','northstar_commands','northstar_auth','northstar_backup'
     ]::pg_catalog.text[]) AS other(name)
   WHERE pg_catalog.has_function_privilege(other.name,routine.oid,'EXECUTE')
         IS DISTINCT FROM (other.name='northstar_runtime'))
SELECT COALESCE(pg_catalog.string_agg(failure, '; ' ORDER BY failure), '')
  FROM failures;
PSQL
)
[[ -z "$admin_password_reset_acl_failures" ]] \
  || fail "0255 administrator password reset is not exactly partitioned: $admin_password_reset_acl_failures"

# Migration 0256 (own password change): one pinned runtime definer that acts
# only with the credential of a live stream of the account. The 0108 routine
# it calls stays with the authentication login (checked with 0239 above).
own_password_change_acl_failures=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
WITH expected(signature) AS (VALUES
  ('public.northstar_user_change_own_password(uuid,bigint,text,bytea,integer,bytea,bytea,bytea,integer,bytea,bytea,text)')),
failures(failure) AS (
  SELECT expected.signature || ' is missing'
    FROM expected
   WHERE pg_catalog.to_regprocedure(expected.signature) IS NULL
  UNION ALL
  SELECT expected.signature || ' is not a pinned migrator definer'
    FROM expected
    JOIN pg_catalog.pg_proc routine ON routine.oid=pg_catalog.to_regprocedure(expected.signature)
   WHERE NOT routine.prosecdef
      OR pg_catalog.pg_get_userbyid(routine.proowner)<>'northstar_migrator'
      OR routine.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
  UNION ALL
  SELECT expected.signature || ' EXECUTE for ' || other.name
    FROM expected
    JOIN pg_catalog.pg_proc routine ON routine.oid=pg_catalog.to_regprocedure(expected.signature)
   CROSS JOIN pg_catalog.unnest(ARRAY[
       'northstar_runtime','northstar_storage','northstar_commands','northstar_auth','northstar_backup'
     ]::pg_catalog.text[]) AS other(name)
   WHERE pg_catalog.has_function_privilege(other.name,routine.oid,'EXECUTE')
         IS DISTINCT FROM (other.name='northstar_runtime'))
SELECT COALESCE(pg_catalog.string_agg(failure, '; ' ORDER BY failure), '')
  FROM failures;
PSQL
)
[[ -z "$own_password_change_acl_failures" ]] \
  || fail "0256 own password change is not exactly partitioned: $own_password_change_acl_failures"
control_psql --dbname="$database_name" --quiet <<'PSQL' >/dev/null
INSERT INTO public.users(id,username,password_hash) VALUES
  ('00000000-0000-0000-0000-000000000256','role-ci-own-password','$argon2id$northstar-ci-own-password-before');
PSQL
issue_ci_muc_credential '00000000-0000-0000-0000-000000000256' \
  'role-ci-own-password@ci.northstar.invalid/r' '00000000-0000-4000-8000-0000000256cc' 'Own0256ActorOwn0256ActorOwn0256ActorOwn0256ActorOwn0256ActorOwn0'
own_password_change() {
  printf "SELECT public.northstar_user_change_own_password('%s',0,'\$argon2id\$northstar-ci-own-password-after',decode(repeat('31',16),'hex'),4096,decode(repeat('32',32),'hex'),decode(repeat('33',32),'hex'),NULL,NULL,NULL,NULL,%s)" "$1" "$2"
}
for refused in "00000000-0000-0000-0000-000000000256|NULL" \
  "00000000-0000-0000-0000-000000000256|repeat('X',64)" \
  "00000000-0000-0000-0000-000000000013|'Own0256ActorOwn0256ActorOwn0256ActorOwn0256ActorOwn0256ActorOwn0'"; do
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "0256 password change without a stream of the account (${refused%%|*})" \
    "$(own_password_change "${refused%%|*}" "${refused#*|}")"
done
[[ "$(psql_as "$runtime_role" "$runtime_password" --tuples-only --no-align \
  --command="$(own_password_change '00000000-0000-0000-0000-000000000256' "'Own0256ActorOwn0256ActorOwn0256ActorOwn0256ActorOwn0256ActorOwn0'")")" == 't' ]] \
  || fail '0256 the runtime could not change the password for a live stream of the account'
[[ "$(control_psql --dbname="$database_name" --tuples-only --no-align \
  --command="SELECT auth_generation=1 AND password_hash LIKE '%own-password-after' FROM public.users WHERE id='00000000-0000-0000-0000-000000000256'")" == 't' ]] \
  || fail '0256 the password change of a live stream was not written once'

# Migration 0257 (abandoned session leases): three pinned runtime definers that
# end live leases and keep their rows.
abandoned_leases_acl_failures=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
WITH expected(signature) AS (VALUES
  ('public.northstar_session_end_abandoned_leases()'),
  ('public.northstar_cluster_muc_occupancy_end_abandoned()'),
  ('public.northstar_s2s_outbox_end_abandoned_claims()')),
failures(failure) AS (
  SELECT expected.signature || ' is missing'
    FROM expected
   WHERE pg_catalog.to_regprocedure(expected.signature) IS NULL
  UNION ALL
  SELECT expected.signature || ' is not a pinned migrator definer'
    FROM expected
    JOIN pg_catalog.pg_proc routine ON routine.oid=pg_catalog.to_regprocedure(expected.signature)
   WHERE NOT routine.prosecdef
      OR pg_catalog.pg_get_userbyid(routine.proowner)<>'northstar_migrator'
      OR routine.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
  UNION ALL
  SELECT expected.signature || ' EXECUTE for ' || other.name
    FROM expected
    JOIN pg_catalog.pg_proc routine ON routine.oid=pg_catalog.to_regprocedure(expected.signature)
   CROSS JOIN pg_catalog.unnest(ARRAY[
       'northstar_runtime','northstar_storage','northstar_commands','northstar_auth','northstar_backup'
     ]::pg_catalog.text[]) AS other(name)
   WHERE pg_catalog.has_function_privilege(other.name,routine.oid,'EXECUTE')
         IS DISTINCT FROM (other.name='northstar_runtime'))
SELECT COALESCE(pg_catalog.string_agg(failure, '; ' ORDER BY failure), '')
  FROM failures;
PSQL
)
[[ -z "$abandoned_leases_acl_failures" ]] \
  || fail "0257 end of abandoned session leases is not exactly partitioned: $abandoned_leases_acl_failures"
abandoned_leases_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_session_end_abandoned_leases()>=0
   AND public.northstar_cluster_muc_occupancy_end_abandoned()>=0
   AND public.northstar_s2s_outbox_end_abandoned_claims()>=0;
ROLLBACK;
PSQL
)
[[ "$abandoned_leases_ok" == 't' ]] \
  || fail "0257 the runtime could not end abandoned session leases: $abandoned_leases_ok"

# Migration 0234: runtime keeps SELECT on the MIX-PAM operation journal and
# updates or row-locks it only through eleven pinned capabilities.
mix_pam_operation_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=11
   AND pg_catalog.bool_and(
     routine.prosecdef
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND routine.provolatile='v'
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     ))
   AND pg_catalog.has_table_privilege('northstar_runtime','public.mix_pam_operations','SELECT')
   AND NOT pg_catalog.has_table_privilege('northstar_runtime','public.mix_pam_operations',
                                          'INSERT,UPDATE,DELETE,TRUNCATE')
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_mix_pam_operation_replay_lock(uuid,text,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_pam_operation_lock(text)'::pg_catalog.regprocedure,
   'public.northstar_mix_pam_operation_finish(uuid,bytea,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_pam_operations_lock_expired(integer)'::pg_catalog.regprocedure,
   'public.northstar_mix_pam_operation_mark_reconciliation(uuid,text)'::pg_catalog.regprocedure,
   'public.northstar_mix_pam_results_expire()'::pg_catalog.regprocedure,
   'public.northstar_mix_pam_results_claim(integer)'::pg_catalog.regprocedure,
   'public.northstar_mix_pam_result_renew(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_mix_pam_result_acknowledge(uuid,uuid)'::pg_catalog.regprocedure,
   'public.northstar_mix_pam_result_defer(uuid,uuid,integer)'::pg_catalog.regprocedure,
   'public.northstar_mix_pam_result_retry(uuid,uuid,text)'::pg_catalog.regprocedure);
PSQL
)
[[ "$mix_pam_operation_acl_ok" == 't' ]] \
  || fail '0234 MIX PAM operation capabilities are not pinned definers, or the PAM operation journal is still writable'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw mix_pam_operations insertion' \
  'INSERT INTO public.mix_pam_operations DEFAULT VALUES'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw mix_pam_operations update' \
  'UPDATE public.mix_pam_operations SET state=state WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime raw mix_pam_operations deletion' \
  'DELETE FROM public.mix_pam_operations WHERE false'
for mix_pam_operation_lock_strength in 'KEY SHARE' 'SHARE' 'UPDATE'; do
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime direct mix_pam_operations FOR $mix_pam_operation_lock_strength" \
    "SELECT 1 FROM public.mix_pam_operations WHERE false FOR $mix_pam_operation_lock_strength"
done
control_psql --dbname="$database_name" --quiet <<'PSQL'
INSERT INTO public.mix_pam_operations(
  operation_id,user_id,channel_jid,remote_domain,operation,remote_request_id,
  client_request_id,requester_full_jid,request_digest,request_outbox_id,
  deadline_at,expires_at)
VALUES (
  '00000000-0000-0000-0000-000000002330','11111111-1111-4111-8111-111111112301',
  'chan@remote.ci.northstar.invalid','remote.ci.northstar.invalid','join','remote-0234',
  'client-0234','northstar_ci_pam_a@ci.northstar.invalid/r',
  pg_catalog.decode(pg_catalog.repeat('11',32),'hex'),'00000000-0000-0000-0000-000000002331',
  pg_catalog.clock_timestamp()+interval '1 hour',pg_catalog.clock_timestamp()+interval '1 day');
PSQL
mix_pam_operation_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_mix_pam_operation_replay_lock(NULL,'a@b/c','x'))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_pam_operation_replay_lock('11111111-1111-4111-8111-111111112301','northstar_ci_pam_a@ci.northstar.invalid/r','client-0234'))=1
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_pam_operation_lock(''))=0
   AND (SELECT state='pending' FROM public.northstar_mix_pam_operation_lock('remote-0234'))
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_pam_operations_lock_expired(0))=0
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_pam_operations_lock_expired(256))=0
   AND public.northstar_mix_pam_operation_mark_reconciliation('00000000-0000-0000-0000-000000002330','<iq/>') IS FALSE
   AND public.northstar_mix_pam_operation_mark_reconciliation('00000000-0000-0000-0000-000000002330','') IS NULL
   AND public.northstar_mix_pam_operation_finish('00000000-0000-0000-0000-000000002330','\x00'::pg_catalog.bytea,'<iq/>') IS NULL
   AND (SELECT pg_catalog.count(*) FROM public.northstar_mix_pam_results_claim(65))=0
   AND public.northstar_mix_pam_result_defer('00000000-0000-0000-0000-000000002330','00000000-0000-0000-0000-000000002331',0) IS NULL
   AND public.northstar_mix_pam_result_retry('00000000-0000-0000-0000-000000002330',NULL,'e') IS NULL;
SELECT public.northstar_mix_pam_operation_finish('00000000-0000-0000-0000-000000002330',pg_catalog.decode(pg_catalog.repeat('22',32),'hex'),'<iq type="result"/>') IS TRUE;
SELECT public.northstar_mix_pam_operation_finish('00000000-0000-0000-0000-000000002330',pg_catalog.decode(pg_catalog.repeat('22',32),'hex'),'<iq type="result"/>') IS FALSE
   AND public.northstar_mix_pam_results_expire()=0;
SELECT (SELECT pg_catalog.count(*) FROM public.northstar_mix_pam_results_claim(64))=1;
SELECT public.northstar_mix_pam_result_renew('00000000-0000-0000-0000-000000002330','00000000-0000-0000-0000-000000002331') IS FALSE
   AND public.northstar_mix_pam_result_acknowledge('00000000-0000-0000-0000-000000002330','00000000-0000-0000-0000-000000002331') IS FALSE
   AND public.northstar_mix_pam_result_retry('00000000-0000-0000-0000-000000002330',
         (SELECT lease_token FROM public.mix_pam_operations WHERE operation_id='00000000-0000-0000-0000-000000002330'),'ci failure') IS TRUE;
SELECT (SELECT delivery_attempt_count=1 AND lease_token IS NULL AND last_error='ci failure'
          FROM public.mix_pam_operations WHERE operation_id='00000000-0000-0000-0000-000000002330');
ROLLBACK;
PSQL
)
control_psql --dbname="$database_name" --quiet <<'PSQL'
DELETE FROM public.mix_pam_operations WHERE operation_id='00000000-0000-0000-0000-000000002330';
PSQL
[[ "$mix_pam_operation_walk_ok" == $'t\nt\nt\nt\nt\nt' ]] \
  || fail "0234 runtime MIX PAM operation capabilities misbehaved: $mix_pam_operation_walk_ok"

# Migration 0235: the 0228 self-subscription capability now keeps a node's
# 10,000-subscription limit, counted under the node row lock it already
# takes.  It replaces northstar_pubsub_subscribe in place, so the function
# must still be the pinned runtime-only definer the 0228 check expects.  The
# owner session fills a runtime-created node with 9,999 live subscriptions;
# runtime then takes the last place, is refused the next one, and may still
# resubscribe an existing subscriber, inside BEGIN ... ROLLBACK.
pubsub_node_limit_acl_ok=$(control_psql --dbname="$database_name" \
  --tuples-only --no-align <<'PSQL'
SELECT routine.prosecdef
   AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
   AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
   AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
   AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
   AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
   AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
   AND NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl WHERE acl.grantee=0)
   AND pg_catalog.strpos(routine.prosrc,'live_count >= 10000')>0
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid='public.northstar_pubsub_subscribe(uuid,text,text,text,text,int8,text,bool,bool,bool,int4,timestamptz,bool,text[],text,int4,timestamptz,text)'::pg_catalog.regprocedure;
PSQL
)
[[ "$pubsub_node_limit_acl_ok" == 't' ]] \
  || fail '0235 PubSub subscribe capability is not the pinned runtime-only definer with the node limit'
issue_ci_remote_peer
pubsub_node_limit_node_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
SELECT public.northstar_pubsub_node_create('00000000-0000-0000-0000-00000000e351','ci-0235-full','ci-0235@remote.invalid','open','publishers',10,NULL,NULL,TRUE,TRUE,TRUE,TRUE,'never','leaf',TRUE,FALSE,FALSE,NULL,NULL,1024,0,'owner','{}',10,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo');
PSQL
)
[[ "$pubsub_node_limit_node_ok" == 't' ]] \
  || fail "0235 runtime could not create the PubSub node-limit fixture node: $pubsub_node_limit_node_ok"
control_psql --dbname="$database_name" --quiet <<'PSQL'
-- One other server holds at most 2,500 places of a node (0262).
INSERT INTO public.pubsub_subscriptions(node_id,jid,state,subid)
SELECT '00000000-0000-0000-0000-00000000e351',
       'ci-0235-'||n||'@'||CASE WHEN n=1 THEN 'remote.invalid' ELSE 'remote-'||n%4||'.invalid' END||'/a',
       'subscribed','ci-0235-sub-'||n
  FROM pg_catalog.generate_series(1,9999) n;
PSQL
issue_ci_remote_peer
pubsub_node_limit_walk_ok=$(psql_as "$runtime_role" "$runtime_password" \
  --quiet --tuples-only --no-align <<'PSQL'
BEGIN;
SELECT public.northstar_pubsub_subscribe('00000000-0000-0000-0000-00000000e351','ci-0235-last@remote.invalid','ci-0235-last@remote.invalid/a','subscribed','ci-0235-sub-last',10,'remote.invalid',FALSE,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS TRUE;
SELECT public.northstar_pubsub_subscribe('00000000-0000-0000-0000-00000000e351','ci-0235-late@remote.invalid','ci-0235-late@remote.invalid/a','subscribed','ci-0235-sub-late',10,'remote.invalid',FALSE,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS FALSE;
SELECT public.northstar_pubsub_subscribe('00000000-0000-0000-0000-00000000e351','ci-0235-1@remote.invalid','ci-0235-1@remote.invalid/a','subscribed','ci-0235-sub-1',10,'remote.invalid',FALSE,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,pg_catalog.clock_timestamp(),'RemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemotePeerCiRemo') IS TRUE;
SELECT pg_catalog.count(*)=10000 AND pg_catalog.count(*) FILTER (WHERE jid='ci-0235-late@remote.invalid/a')=0
  FROM public.pubsub_subscriptions WHERE node_id='00000000-0000-0000-0000-00000000e351';
ROLLBACK;
PSQL
)
control_psql --dbname="$database_name" --quiet <<'PSQL'
DELETE FROM public.pubsub_subscriptions WHERE node_id='00000000-0000-0000-0000-00000000e351';
DELETE FROM public.pubsub_affiliations WHERE node_id='00000000-0000-0000-0000-00000000e351';
DELETE FROM public.pubsub_nodes WHERE id='00000000-0000-0000-0000-00000000e351';
PSQL
[[ "$pubsub_node_limit_walk_ok" == $'t\nt\nt\nt' ]] \
  || fail "0235 runtime PubSub subscribe capability misbehaved at the node limit: $pubsub_node_limit_walk_ok"

# Migration 0162: PostgreSQL demands UPDATE for every row-locking clause, so
# the runtime login must still be denied each direct account lock while the
# three fixed-strength capabilities take exactly that lock on exactly the
# requested rows.  A separate owner session proves the strength with NOWAIT
# probes while the runtime transaction that took the lock is still open.
for user_row_lock_strength in 'KEY SHARE' 'SHARE' 'NO KEY UPDATE' 'UPDATE'; do
  expect_insufficient_privilege "$runtime_role" "$runtime_password" \
    "runtime direct account FOR $user_row_lock_strength" \
    "SELECT id FROM public.users WHERE FALSE FOR $user_row_lock_strength"
done
user_row_lock_acl_ok=$(control_psql --dbname="$database_name" --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)=3
   AND pg_catalog.bool_and(
         routine.prosecdef
     AND routine.provolatile='v'
     AND pg_catalog.pg_get_userbyid(routine.proowner)='northstar_migrator'
     AND routine.proconfig=ARRAY['search_path=pg_catalog, public, pg_temp']::pg_catalog.text[]
     AND pg_catalog.has_function_privilege('northstar_runtime',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_storage',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_commands',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_auth',routine.oid,'EXECUTE')
     AND NOT pg_catalog.has_function_privilege('northstar_backup',routine.oid,'EXECUTE')
     AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.aclexplode(routine.proacl) acl
        WHERE acl.grantee=0 OR (acl.grantee<>routine.proowner AND NOT (
          pg_catalog.pg_get_userbyid(acl.grantee)='northstar_runtime'
          AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable
        ))
     )
   )
   AND NOT pg_catalog.has_table_privilege('northstar_runtime','public.users','UPDATE')
   AND NOT pg_catalog.has_any_column_privilege('northstar_runtime','public.users','UPDATE')
  FROM pg_catalog.pg_proc routine
 WHERE routine.oid IN (
   'public.northstar_lock_user_rows_key_share(uuid[])'::pg_catalog.regprocedure,
   'public.northstar_lock_user_rows_share(uuid[])'::pg_catalog.regprocedure,
   'public.northstar_lock_user_rows_update(uuid[])'::pg_catalog.regprocedure
 );
PSQL
)
[[ "$user_row_lock_acl_ok" == 't' ]] \
  || fail '0162 account row-lock capabilities are not exact runtime-only definers'
control_psql --dbname="$database_name" --quiet <<'PSQL'
INSERT INTO public.users(id,username,password_hash,is_admin,is_disabled) VALUES
  ('11111111-1111-4111-8111-111111111162','northstar_ci_row_lock_a','ci-only-placeholder',TRUE,FALSE),
  ('11111111-1111-4111-8111-111111111163','northstar_ci_row_lock_b','ci-only-placeholder',FALSE,TRUE),
  ('11111111-1111-4111-8111-111111111164','northstar_ci_row_lock_c','ci-only-placeholder',FALSE,FALSE);
PSQL
user_row_lock_probe="$runtime_dir/user-row-lock-probe.sh"
user_row_lock_results="$runtime_dir/user-row-lock-probe.out"
user_row_lock_expected="$runtime_dir/user-row-lock-probe.expected"
cat >"$user_row_lock_probe" <<'SH'
# POSIX sh: run by the runtime session through psql's \! while it holds a lock.
set -u
label=$1
for target in 11111111-1111-4111-8111-111111111162 \
              11111111-1111-4111-8111-111111111163 \
              11111111-1111-4111-8111-111111111164; do
  for strength in 'KEY SHARE' 'SHARE' 'NO KEY UPDATE' 'UPDATE'; do
    if PGPASSWORD=$NORTHSTAR_CI_ROW_LOCK_PROBE_PASSWORD psql \
        --no-psqlrc --no-password --quiet --set=ON_ERROR_STOP=1 --set=VERBOSITY=verbose \
        --host "$NORTHSTAR_CI_ROW_LOCK_PROBE_HOST" --port "$NORTHSTAR_CI_ROW_LOCK_PROBE_PORT" \
        --username northstar_migrator --dbname "$NORTHSTAR_CI_ROW_LOCK_PROBE_DATABASE" \
        --command "SELECT id FROM public.users WHERE id='$target' FOR $strength NOWAIT" \
        >/dev/null 2>"$NORTHSTAR_CI_ROW_LOCK_PROBE_ERROR"; then
      outcome=free
    elif grep -Eq 'ERROR:[[:space:]]+55P03:' "$NORTHSTAR_CI_ROW_LOCK_PROBE_ERROR"; then
      outcome=blocked
    else
      outcome=error
    fi
    printf '%s %s %s %s\n' "$label" "$target" "$strength" "$outcome" \
      >>"$NORTHSTAR_CI_ROW_LOCK_PROBE_OUT"
  done
done
SH
: >"$user_row_lock_results"
user_row_lock_rows=$(
  NORTHSTAR_CI_ROW_LOCK_PROBE="$user_row_lock_probe" \
  NORTHSTAR_CI_ROW_LOCK_PROBE_OUT="$user_row_lock_results" \
  NORTHSTAR_CI_ROW_LOCK_PROBE_ERROR="$runtime_dir/user-row-lock-probe.err" \
  NORTHSTAR_CI_ROW_LOCK_PROBE_PASSWORD="$migrator_password" \
  NORTHSTAR_CI_ROW_LOCK_PROBE_HOST="$database_host" \
  NORTHSTAR_CI_ROW_LOCK_PROBE_PORT="$database_port" \
  NORTHSTAR_CI_ROW_LOCK_PROBE_DATABASE="$database_name" \
  psql_as "$runtime_role" "$runtime_password" --quiet --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*) FROM public.northstar_lock_user_rows_share(NULL);
BEGIN;
SELECT pg_catalog.string_agg(
         pg_catalog.concat_ws(':',id,username,auth_generation,is_admin,is_disabled),',')
  FROM public.northstar_lock_user_rows_key_share(ARRAY[
    '11111111-1111-4111-8111-111111111163','11111111-1111-4111-8111-111111111162',
    '11111111-1111-4111-8111-111111111162','11111111-1111-4111-8111-111111111165'
  ]::pg_catalog.uuid[]);
\! sh "$NORTHSTAR_CI_ROW_LOCK_PROBE" key-share
ROLLBACK;
BEGIN;
SELECT pg_catalog.string_agg(pg_catalog.concat_ws(':',id,is_admin,is_disabled),',')
  FROM public.northstar_lock_user_rows_share(ARRAY[
    '11111111-1111-4111-8111-111111111162','11111111-1111-4111-8111-111111111163'
  ]::pg_catalog.uuid[]);
\! sh "$NORTHSTAR_CI_ROW_LOCK_PROBE" share
ROLLBACK;
BEGIN;
SELECT pg_catalog.string_agg(pg_catalog.concat_ws(':',id,is_admin,is_disabled),',')
  FROM public.northstar_lock_user_rows_update(ARRAY(
    SELECT account.id FROM public.users account
     WHERE account.username IN ('northstar_ci_row_lock_a','northstar_ci_row_lock_b')
  ));
\! sh "$NORTHSTAR_CI_ROW_LOCK_PROBE" update
ROLLBACK;
PSQL
)
[[ "$user_row_lock_rows" == "0
11111111-1111-4111-8111-111111111162:northstar_ci_row_lock_a:0:t:f,11111111-1111-4111-8111-111111111163:northstar_ci_row_lock_b:0:f:t
11111111-1111-4111-8111-111111111162:t:f,11111111-1111-4111-8111-111111111163:f:t
11111111-1111-4111-8111-111111111162:t:f,11111111-1111-4111-8111-111111111163:f:t" ]] \
  || fail "0162 account row-lock capabilities returned unexpected rows: $user_row_lock_rows"
: >"$user_row_lock_expected"
for user_row_lock_label in key-share share update; do
  for user_row_lock_target in 11111111-1111-4111-8111-111111111162 \
                              11111111-1111-4111-8111-111111111163 \
                              11111111-1111-4111-8111-111111111164; do
    for user_row_lock_strength in 'KEY SHARE' 'SHARE' 'NO KEY UPDATE' 'UPDATE'; do
      # Only the requested rows are locked; the PostgreSQL row-lock conflict
      # table then fixes which probe strengths each held strength blocks.
      user_row_lock_outcome=free
      if [[ "$user_row_lock_target" != *164 ]]; then
        case "$user_row_lock_label:$user_row_lock_strength" in
          key-share:UPDATE|share:'NO KEY UPDATE'|share:UPDATE|update:*)
            user_row_lock_outcome=blocked
            ;;
        esac
      fi
      printf '%s %s %s %s\n' "$user_row_lock_label" "$user_row_lock_target" \
        "$user_row_lock_strength" "$user_row_lock_outcome" >>"$user_row_lock_expected"
    done
  done
done
if ! cmp -s "$user_row_lock_expected" "$user_row_lock_results"; then
  diff -u "$user_row_lock_expected" "$user_row_lock_results" >&2 || true
  fail '0162 account row-lock capabilities did not hold exactly their declared lock strength'
fi
control_psql --dbname="$database_name" --quiet <<'PSQL'
DELETE FROM public.users WHERE id IN (
  '11111111-1111-4111-8111-111111111162','11111111-1111-4111-8111-111111111163',
  '11111111-1111-4111-8111-111111111164'
);
PSQL

# Every production statement that calls a runtime account lock capability must
# pass PostgreSQL's executor-start privilege checks (relations, columns, row
# locks and routine EXECUTE) as the reconciled runtime login. The generated
# script PREPAREs each statement, EXECUTEs it with NULL arguments and rolls it
# back; a leading canary in the pre-0162 direct-lock shape must report 42501.
runtime_capability_replay="$runtime_dir/runtime-capability-replay.sql"
runtime_capability_replay_log="$runtime_dir/runtime-capability-replay.log"
python3 "$project_dir/scripts/check-runtime-row-locks.py" \
  --emit-runtime-capability-replay >"$runtime_capability_replay"
psql_as "$runtime_role" "$runtime_password" --quiet --tuples-only --no-align \
  --file="$runtime_capability_replay" >"$runtime_capability_replay_log" 2>&1 \
  || fail 'the runtime lock-capability statement replay could not run'
runtime_capability_replay_expected=$(sed -nE \
  's/^REPLAY-COUNT ([1-9][0-9]*)$/\1/p' "$runtime_capability_replay_log")
runtime_capability_replay_passed=$(grep -Ec \
  '^REPLAY crates/[^ ]+ EXECUTE 00000$' "$runtime_capability_replay_log" || true)
if ! grep -Fxq 'REPLAY canary:direct-account-lock EXECUTE 42501' \
     "$runtime_capability_replay_log" \
   || [[ -z "$runtime_capability_replay_expected" ]] \
   || [[ "$runtime_capability_replay_passed" != "$runtime_capability_replay_expected" ]] \
   || [[ "$(grep -Ec '^REPLAY ' "$runtime_capability_replay_log")" \
         != "$((runtime_capability_replay_expected + 1))" ]]; then
  sed -E 's/(password=)[^[:space:]]+/\1[REDACTED]/gi' "$runtime_capability_replay_log" >&2
  fail 'a production runtime lock-capability statement failed as northstar_runtime'
fi

migration_ledger_acl_ok=$(control_psql --dbname="$database_name" --tuples-only --no-align <<'PSQL'
SELECT NOT EXISTS (
  SELECT 1 FROM (VALUES ('_sqlx_migrations'),('jid_identity_migrations')) ledger(name)
  WHERE NOT pg_catalog.has_table_privilege(
          'northstar_runtime',pg_catalog.to_regclass('public.' || name),'SELECT'
        )
     OR pg_catalog.has_table_privilege(
          'northstar_runtime',pg_catalog.to_regclass('public.' || name),'INSERT'
        )
     OR pg_catalog.has_table_privilege(
          'northstar_runtime',pg_catalog.to_regclass('public.' || name),'UPDATE'
        )
     OR pg_catalog.has_table_privilege(
          'northstar_runtime',pg_catalog.to_regclass('public.' || name),'DELETE'
        )
     OR pg_catalog.has_table_privilege(
          'northstar_runtime',pg_catalog.to_regclass('public.' || name),'TRUNCATE'
        )
     OR pg_catalog.has_table_privilege(
          'northstar_runtime',pg_catalog.to_regclass('public.' || name),'REFERENCES'
        )
     OR pg_catalog.has_table_privilege(
          'northstar_runtime',pg_catalog.to_regclass('public.' || name),'TRIGGER'
        )
);
PSQL
)
[[ "$migration_ledger_acl_ok" == 't' ]] \
  || fail 'runtime migration ledgers are not exactly read-only'

runtime_sequence_update_count=$(control_psql --dbname="$database_name" --tuples-only --no-align <<'PSQL'
SELECT pg_catalog.count(*)
 FROM pg_catalog.pg_class sequence
  JOIN pg_catalog.pg_namespace namespace ON namespace.oid=sequence.relnamespace
 WHERE namespace.nspname='public' AND sequence.relkind='S'
   AND CASE
         WHEN sequence.relkind='S' THEN
           pg_catalog.has_sequence_privilege('northstar_runtime',sequence.oid,'UPDATE')
         ELSE FALSE
       END;
PSQL
)
[[ "$runtime_sequence_update_count" == '0' ]] \
  || fail 'runtime can set sequence values'

expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime CREATE in public' \
  'CREATE TABLE public.northstar_ci_runtime_ddl_probe (id INTEGER)'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime TEMPORARY object creation' \
  'CREATE TEMPORARY TABLE northstar_ci_runtime_temp_probe (id INTEGER)'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime ownership change' \
  'ALTER TABLE public.users OWNER TO northstar_runtime'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime trigger disable' \
  'ALTER TABLE public.users DISABLE TRIGGER ALL'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime SQLx migration-ledger forgery' \
  'UPDATE public._sqlx_migrations SET success=FALSE WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime identity migration-ledger forgery' \
  'DELETE FROM public.jid_identity_migrations WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime sequence setval' \
  "SELECT pg_catalog.setval('public.audit_log_id_seq'::pg_catalog.regclass,1,FALSE)"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime role escalation' \
  'SET ROLE northstar_migrator'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime direct handoff history mutation' \
  'DELETE FROM public.cluster_muc_delivery_handoffs WHERE false'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime forged audit retention marker' \
  "BEGIN; INSERT INTO public.audit_log(action,target,details) VALUES('northstar-ci-marker','acl','{}'); SET LOCAL northstar.audit_retention_cleanup='bounded-v1'; DELETE FROM public.audit_log WHERE action='northstar-ci-marker'; ROLLBACK"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime forged hold-snapshot retention marker' \
  "BEGIN; SET LOCAL northstar.hold_snapshot_retention_cleanup='bounded-v1'; DELETE FROM public.legal_hold_offline_snapshots WHERE false; ROLLBACK"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime forged governance-export retention marker' \
  "BEGIN; SET LOCAL northstar.governance_export_cleanup='bounded-v1'; DELETE FROM public.governance_export_leases WHERE false; ROLLBACK"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime forged cluster-MUC retention marker' \
  "BEGIN; SET LOCAL northstar.cluster_muc_retention_cleanup='bounded-v1'; DELETE FROM public.cluster_muc_operations WHERE false; ROLLBACK"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime offline upload authority maintenance' \
  "SELECT public.offline_upgrade_upload_storage_authority_v1_to_v2('northstar-ci-impossible', decode(repeat('00',32),'hex'), decode(repeat('11',32),'hex'), 'ALL_NORTHSTAR_NODES_STOPPED_AND_NAMESPACE_VERIFIED')"
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime upload job capacity trigger execution' \
  'SELECT public.account_upload_storage_job_capacity()'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime upload cleanup capacity trigger execution' \
  'SELECT public.account_upload_cleanup_capacity()'
expect_insufficient_privilege "$runtime_role" "$runtime_password" \
  'runtime cluster MUC fence trigger execution' \
  'SELECT public.fence_cluster_muc_outbox_identity()'

# Backup must support a consistent logical read while lacking write, routine,
# sequence-allocation, and TEMP capabilities.
psql_as "$backup_role" "$backup_password" --tuples-only --no-align <<'PSQL' >/dev/null
SELECT pg_catalog.count(*) FROM public.users;
SELECT pg_catalog.count(*) FROM public._sqlx_migrations;
SELECT pg_catalog.count(*) FROM public.upload_storage_authority;
SELECT pg_catalog.count(*) FROM public.upload_storage_capacity_ledger;
SELECT pg_catalog.count(*) FROM public.upload_slots;
SELECT pg_catalog.count(*) FROM public.upload_storage_jobs;
SELECT pg_catalog.count(*) FROM public.upload_cleanup_queue;
PSQL
expect_insufficient_privilege "$backup_role" "$backup_password" \
  'backup table write' \
  "INSERT INTO public.users (id, username, password_hash) VALUES ('00000000-0000-0000-0000-000000000001', 'northstar-ci-backup-write', 'invalid')"
expect_insufficient_privilege "$backup_role" "$backup_password" \
  'backup application routine execution' \
  "SELECT public.api_json_contains_secret_key('{}'::jsonb)"
expect_insufficient_privilege "$backup_role" "$backup_password" \
  'backup sequence allocation' \
  "SELECT pg_catalog.nextval('public.audit_log_id_seq'::pg_catalog.regclass)"
expect_insufficient_privilege "$backup_role" "$backup_password" \
  'backup TEMPORARY object creation' \
  'CREATE TEMPORARY TABLE northstar_ci_backup_temp_probe (id INTEGER)'

printf '%s\n' \
  'database role CI acceptance passed; immutable history and elevated capabilities are exact'
