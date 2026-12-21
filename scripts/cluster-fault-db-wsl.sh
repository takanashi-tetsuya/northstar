#!/usr/bin/env bash
# Single-process evidence for the cluster fault races of ARCH-CLU and
# ARCH-CLU-DEGRADE (docs/architecture/cluster-fault-evidence.zh-TW.md): two
# claimed process instances share one isolated schema; faults come from
# injection points, backend cancellation or termination and a wire proxy that
# cuts COMMIT. Each test runs alone so a failure names exactly one race.
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
database="${XMPP_TEST_DATABASE:-xmpp_test}"
if [[ "$database" != "xmpp_test" ]]; then
  echo "cluster fault tests require the disposable xmpp_test database" >&2
  exit 2
fi

readonly tests=(
  cluster::direct_commit_faults::health_transition_and_recovery_barrier_wait_for_a_fenced_direct_commit
  cluster::direct_commit_faults::cancelled_or_terminated_fenced_transaction_rolls_back_and_releases_its_fence
  cluster::direct_commit_faults::connection_lost_before_commit_reached_postgres_is_unknown_and_rolled_back
  cluster::direct_commit_faults::reply_lost_after_commit_is_unknown_but_durable_and_another_node_claims_its_wake
  cluster::revocation_faults::both_nodes_revoke_a_password_change_by_polling_without_notifications
  cluster::revocation_faults::unreadable_revocation_queue_fences_routes_then_stops_the_critical_worker
  cluster::revocation_faults::blocked_revocation_ack_revokes_first_then_fences_every_route
)
readonly schema_pattern='^cluster_(gate|cancel|cut_before|cut_after|revoke_poll|revoke_timeout|revoke_ack)_[a-f0-9]{32}$'

test_log="$(mktemp /tmp/northstar-cluster-fault.XXXXXX.log)"
db=(--host 127.0.0.1 --port "${PGPORT:-5432}" --username xmpp_test --dbname "$database")
cleanup() {
  status=$?
  trap - EXIT INT TERM
  while IFS= read -r schema; do
    [[ "$schema" =~ $schema_pattern ]] || continue
    PGPASSWORD=xmpp-test-password psql "${db[@]}" --set ON_ERROR_STOP=1 \
      --command "DROP SCHEMA IF EXISTS \"$schema\" CASCADE" >/dev/null || status=1
  done < <(sed -En 's/^isolated_schema_created=([a-z_]+_[a-f0-9]{32})$/\1/p' "$test_log" | sort -u)
  rm -f -- "$test_log"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cd "$project_dir"
if [[ "${XMPP_TEST_SYSTEM_TOOLCHAIN:-false}" != "true" ]]; then
  export PATH="$project_dir/.cargo-linux:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
  export RUSTUP_HOME="$project_dir/.rustup-linux"
  export CARGO_HOME="$project_dir/.cargo-local"
  export CARGO_TARGET_DIR="$project_dir/target-wsl"
fi
export TEST_DATABASE_URL="postgres://xmpp_test:xmpp-test-password@127.0.0.1:${PGPORT:-5432}/$database"
export RUST_BACKTRACE=1

for test_name in "${tests[@]}"; do
  case_log="$(mktemp /tmp/northstar-cluster-fault-case.XXXXXX.log)"
  if cargo test --locked --offline -p northstar-db-it "$test_name" \
    -- --ignored --exact --nocapture --test-threads=1 >"$case_log" 2>&1; then
    status=0
  else
    status=$?
  fi
  cat "$case_log" >>"$test_log"
  if (( status != 0 )) || ! grep -Eq 'test result: ok\. 1 passed; 0 failed' "$case_log"; then
    # Keep the whole transcript of the failing race, including the
    # database activity it printed, for the redacted CI log.
    cat "$case_log" >&2
    PGPASSWORD=xmpp-test-password psql "${db[@]}" --no-align --tuples-only \
      --command "SELECT pid,application_name,state,wait_event_type,wait_event,left(query,120)
                   FROM pg_stat_activity WHERE datname=current_database()" >&2 || true
    rm -f -- "$case_log"
    echo "cluster fault test failed: $test_name" >&2
    exit 1
  fi
  echo "cluster fault test passed: $test_name"
  rm -f -- "$case_log"
done
