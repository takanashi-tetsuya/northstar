#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$project_dir/scripts/lib/test-database.sh"
northstar_test_database_config
test_database="${XMPP_TEST_DATABASE:-xmpp_test}"
random_suffix="$(tr -d '-' </proc/sys/kernel/random/uuid)"
test_schema="northstar_postgres_pool_it_$random_suffix"

if [[ "$test_database" != "xmpp_test" ]]; then
  echo "PostgreSQL pool tests are restricted to the dedicated xmpp_test database" >&2
  exit 2
fi
if [[ ! "$test_schema" =~ ^northstar_postgres_pool_it_[a-f0-9]{32}$ ]] ||
   (( ${#test_schema} > 63 )); then
  echo "refusing an unsafe PostgreSQL pool test schema name" >&2
  exit 2
fi

created=0
cleanup() {
  if [[ "$created" == "1" ]]; then
    PGPASSWORD=xmpp-test-password psql \
      "${northstar_test_database_args[@]}" \
      --set ON_ERROR_STOP=1 \
      --command "DROP SCHEMA IF EXISTS \"$test_schema\" CASCADE" >/dev/null
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

existing="$(PGPASSWORD=xmpp-test-password psql \
  "${northstar_test_database_args[@]}" \
  --tuples-only --no-align \
  --command "SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='$test_schema')")"
if [[ "$existing" == "t" ]]; then
  echo "refusing to reuse existing PostgreSQL schema: $test_schema" >&2
  exit 2
fi

PGPASSWORD=xmpp-test-password psql \
  "${northstar_test_database_args[@]}" \
  --set ON_ERROR_STOP=1 --command "CREATE SCHEMA \"$test_schema\"" >/dev/null
created=1

cd "$project_dir"
if [[ "${XMPP_TEST_SYSTEM_TOOLCHAIN:-false}" != "true" ]]; then
  export PATH="$project_dir/.cargo-linux:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
  export RUSTUP_HOME="$project_dir/.rustup-linux"
  export CARGO_HOME="$project_dir/.cargo-local"
  export CARGO_TARGET_DIR="$project_dir/target-wsl"
fi
export TEST_DATABASE_URL="$(northstar_test_database_url_for_schema "$test_schema")"

for test_name in \
  pool::tests::a_connection_released_inside_a_transaction_is_closed_not_reused \
  pool::tests::runtime_sessions_start_with_jit_off; do
  if ! output="$(cargo test --locked --offline -p northstar-postgres "$test_name" -- --ignored --exact --nocapture --test-threads=1 2>&1)"; then
    printf '%s\n' "$output"
    exit 1
  fi
  printf '%s\n' "$output"
  if ! grep -Eq 'test result: ok\. 1 passed; 0 failed' <<<"$output"; then
    echo "expected exactly one ignored PostgreSQL pool database test to execute: $test_name" >&2
    exit 1
  fi
done

cleanup
created=0
remaining="$(PGPASSWORD=xmpp-test-password psql \
  "${northstar_test_database_args[@]}" \
  --tuples-only --no-align \
  --command "SELECT COUNT(*) FROM pg_namespace WHERE nspname='$test_schema'")"
if [[ "$remaining" != "0" ]]; then
  echo "isolated PostgreSQL pool schema was not removed" >&2
  exit 1
fi
trap - EXIT
