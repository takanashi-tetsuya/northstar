#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
database="${XMPP_TEST_DATABASE:-xmpp_test}"

if [[ "$database" != "xmpp_test" ]]; then
  echo "refusing unsafe AuthenticationService test target" >&2
  exit 2
fi

db=(--host 127.0.0.1 --username xmpp_test --dbname "$database")
export PGPASSWORD="xmpp-test-password"
active_schema=""
active_schema_created=false

schema_is_safe() {
  local candidate="$1"
  [[ "$candidate" =~ ^northstar_authentication_it_[a-f0-9]{32}$ ]] &&
    (( ${#candidate} <= 63 ))
}

cleanup_active_schema() {
  if [[ "$active_schema_created" == "true" ]]; then
    schema_is_safe "$active_schema" || {
      echo "refusing unsafe AuthenticationService schema cleanup target" >&2
      return 2
    }
    psql "${db[@]}" --set ON_ERROR_STOP=1 \
      --command "DROP SCHEMA IF EXISTS \"$active_schema\" CASCADE" >/dev/null
    local remaining
    remaining="$(psql "${db[@]}" --tuples-only --no-align \
      --command "SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='$active_schema')")"
    [[ "$remaining" == "f" ]] || {
      echo "AuthenticationService schema cleanup failed" >&2
      return 1
    }
    active_schema_created=false
    active_schema=""
  fi
}

cleanup_on_exit() {
  cleanup_active_schema || true
}

create_active_schema() {
  [[ "$active_schema_created" == "false" ]] || {
    echo "refusing to replace a live AuthenticationService test schema" >&2
    return 2
  }
  local suffix
  suffix="$(tr -d '-' </proc/sys/kernel/random/uuid)"
  active_schema="northstar_authentication_it_${suffix}"
  schema_is_safe "$active_schema" || {
    echo "refusing unsafe AuthenticationService test target" >&2
    return 2
  }
  local exists
  exists="$(psql "${db[@]}" --tuples-only --no-align \
    --command "SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='$active_schema')")"
  [[ "$exists" == "f" ]] || {
    echo "random schema already exists" >&2
    return 2
  }
  # Arm cleanup before CREATE so an interrupt immediately after PostgreSQL
  # commits the DDL cannot leave an untracked fixture schema behind.
  active_schema_created=true
  psql "${db[@]}" --set ON_ERROR_STOP=1 \
    --command "CREATE SCHEMA \"$active_schema\"" >/dev/null
  export TEST_DATABASE_URL="postgres://xmpp_test:xmpp-test-password@127.0.0.1:${PGPORT:-5432}/$database?options=-csearch_path%3D$active_schema"
}

trap cleanup_on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cd "$project_dir"
if [[ "${XMPP_TEST_SYSTEM_TOOLCHAIN:-false}" != "true" ]]; then
  export PATH="$project_dir/.cargo-linux:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
  export RUSTUP_HOME="$project_dir/.rustup-linux"
  export CARGO_HOME="$project_dir/.cargo-local"
  export CARGO_TARGET_DIR="$project_dir/target-wsl"
fi

run_exact_ignored() {
  local test_name="$1"
  local output
  # The capacity ledger tests live in the session PostgreSQL crate.
  # The repository suites live in the database integration test crate.
  local package=(-p northstar-db-it)
  [[ "$test_name" != capacity::* ]] || package=(-p northstar-session-postgres)
  # The authentication service tests run beside the full migration in northstar-workflows.
  [[ "$test_name" != authentication_tests::* ]] || package=(-p northstar-workflows)
  # Each exact test gets a fresh migration ledger and capacity authority. In
  # particular, accounts created by one test must not be reinterpreted under a
  # later test's deliberately small 64-shard capacity fixture.
  create_active_schema
  output="$(cargo test --locked --offline "${package[@]}" "$test_name" -- --ignored --exact --nocapture --test-threads=1 2>&1)" || {
    printf '%s\n' "$output"
    exit 1
  }
  printf '%s\n' "$output"
  grep -Eq 'test result: ok\. 1 passed; 0 failed' <<<"$output" || {
    echo "expected exactly one ignored authentication test to execute: $test_name" >&2
    exit 1
  }
  cleanup_active_schema
}

run_exact_ignored \
  authentication_tests::authentication_service_fences_all_credential_and_inline_state_transitions
run_exact_ignored \
  authentication_tests::bind2_recovers_failed_pooled_transaction_before_preflight
run_exact_ignored \
  authentication_tests::bind2_resets_active_pooled_transaction_before_preflight
run_exact_ignored \
  authentication_tests::login_epoch_publication_is_fenced_invisible_and_atomic_with_binding
run_exact_ignored \
  authentication_tests::publication_lease_lock_blocks_reserve_release_and_fences_expiry_cleanup
run_exact_ignored \
  authentication_tests::epoch_order::a_superseded_login_epoch_stage_publishes_nothing
run_exact_ignored \
  authentication_tests::epoch_order::epoch_publication_waits_for_the_account_before_its_stage
run_exact_ignored \
  authentication_tests::continuation_fence::a_deviceless_binding_publication_rechecks_its_account
run_exact_ignored \
  authentication_tests::continuation_fence::a_deviceless_inline_resume_publication_rechecks_its_account
run_exact_ignored \
  auth::fast::fast_derivation_integrity_failures_are_side_effect_free
run_exact_ignored \
  capacity::tests::postgres_capacity_audit_compares_complete_entity_and_counter_sets
run_exact_ignored \
  capacity::tests::postgres_capacity_fixture_is_atomic_leased_and_idempotent
run_exact_ignored \
  auth::account_revocations::committed_revocations_survive_lost_wakes_and_stale_acknowledgements
run_exact_ignored \
  auth::passkeys::ceremonies_are_single_use_and_key_removal_fences_sessions
run_exact_ignored \
  auth::passkeys::password_step::passkey_password_verification_never_prepares_or_publishes_a_login_upgrade
run_exact_ignored \
  auth::passkeys::issue_fence::a_challenge_is_issued_only_while_its_credential_snapshot_is_current
run_exact_ignored \
  auth::passkeys::sign_in::a_sign_in_changes_only_the_counter_and_backup_flags_of_its_passkey
run_exact_ignored \
  auth::passkeys::sign_in::strangers_neither_block_nor_replace_the_ceremonies_of_an_account
run_exact_ignored \
  auth::passkeys::sign_in::a_start_answers_alike_for_accounts_with_and_without_passkeys

trap - EXIT
