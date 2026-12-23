#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
test_database="${XMPP_TEST_DATABASE:-xmpp_test}"
random_suffix="$(tr -d '-' </proc/sys/kernel/random/uuid)"
test_schema="northstar_api_operations_it_$random_suffix"
test_role="northstar_api_operations_role_$random_suffix"

if [[ "$test_database" != "xmpp_test" ]]; then
  echo "API operation tests are restricted to the dedicated xmpp_test database" >&2
  exit 2
fi
if [[ ! "$test_schema" =~ ^northstar_api_operations_it_[a-f0-9]{32}$ ]]; then
  echo "refusing unsafe or non-random XMPP_TEST_SCHEMA: $test_schema" >&2
  exit 2
fi

created=0
role_created=0
cleanup() {
  if [[ "$created" == "1" ]]; then
    PGPASSWORD=xmpp-test-password psql \
      --host 127.0.0.1 --username xmpp_test --dbname "$test_database" \
      --set ON_ERROR_STOP=1 \
      --command "DROP SCHEMA IF EXISTS \"$test_schema\" CASCADE" >/dev/null
  fi
  if [[ "$role_created" == "1" ]]; then
    PGPASSWORD=xmpp-test-password psql \
      --host 127.0.0.1 --username xmpp_test --dbname "$test_database" \
      --set ON_ERROR_STOP=1 \
      --command "DROP ROLE \"$test_role\"" >/dev/null
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ "$(PGPASSWORD=xmpp-test-password psql \
  --host 127.0.0.1 --username xmpp_test --dbname "$test_database" \
  --tuples-only --no-align \
  --command "SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='$test_schema')")" == "t" ]]; then
  echo "refusing to reuse existing PostgreSQL schema: $test_schema" >&2
  exit 2
fi
control_is_superuser="$(PGPASSWORD=xmpp-test-password psql \
  --host 127.0.0.1 --username xmpp_test --dbname "$test_database" \
  --tuples-only --no-align --set ON_ERROR_STOP=1 \
  --command 'SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname=current_user')"
unset TEST_DATABASE_ROLE
if [[ "$control_is_superuser" == "t" ]]; then
  # The Docker control identity is privileged; ACL regressions must execute
  # as an isolated ordinary owner, including after a pool reconnect.
  PGPASSWORD=xmpp-test-password psql \
    --host 127.0.0.1 --username xmpp_test --dbname "$test_database" \
    --set ON_ERROR_STOP=1 \
    --command "CREATE ROLE \"$test_role\" NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS" >/dev/null
  role_created=1
  PGPASSWORD=xmpp-test-password psql \
    --host 127.0.0.1 --username xmpp_test --dbname "$test_database" \
    --set ON_ERROR_STOP=1 \
    --command "CREATE SCHEMA \"$test_schema\" AUTHORIZATION \"$test_role\"" >/dev/null
  export TEST_DATABASE_ROLE="$test_role"
elif [[ "$control_is_superuser" == "f" ]]; then
  PGPASSWORD=xmpp-test-password psql \
    --host 127.0.0.1 --username xmpp_test --dbname "$test_database" \
    --set ON_ERROR_STOP=1 \
    --command "CREATE SCHEMA \"$test_schema\"" >/dev/null
else
  echo 'could not determine API operation fixture control privileges' >&2
  exit 2
fi
created=1

cd "$project_dir"
if [[ "${XMPP_TEST_SYSTEM_TOOLCHAIN:-false}" != "true" ]]; then
  export PATH="$project_dir/.cargo-linux:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
  export RUSTUP_HOME="$project_dir/.rustup-linux"
  export CARGO_HOME="$project_dir/.cargo-local"
  export CARGO_TARGET_DIR="$project_dir/target-wsl"
fi
export TEST_DATABASE_URL="postgres://xmpp_test:xmpp-test-password@127.0.0.1:${PGPORT:-5432}/$test_database?options=-csearch_path%3D$test_schema"
export TEST_DATABASE_SCHEMA="$test_schema"

test_output="$(cargo test --locked --offline -p northstar-workflows 'api_operations_tests::' \
  -- --ignored --nocapture --test-threads=1 2>&1)" || {
  printf '%s\n' "$test_output"
  exit 1
}
printf '%s\n' "$test_output"
if ! grep -Eq 'test result: ok\. 12 passed; 0 failed' <<<"$test_output"; then
  echo "expected exactly twelve ignored API operation tests to execute" >&2
  exit 1
fi

# The journal worker claims the oldest operation of the whole journal, so it
# runs before the repository tests leave theirs pending.
for port_test in \
  operations::operation_journal_worker_repository::claim_and_target_plan_commit_or_roll_back_together \
  operations::governance_repository::governance_ports_replay_before_cursor_validation_and_bound_exports_before_commit \
  operations::account_admin_repository::account_disable_commits_exact_old_generation_and_rolls_back_failed_cleanup_enqueue \
  operations::account_admin_repository::compromise::compromise_revocation_removes_credentials_that_routine_changes_keep \
  operations::account_admin_repository::password_reset::an_administrator_resets_the_password_of_another_account_only \
  operations::account_admin_repository::registration_command_repository_commits_200_and_replays_without_reapplying_policy \
  operations::account_admin_repository::session_kick_snapshots_after_replay_and_retains_missing_session_response \
  operations::account_admin_repository::offline_clear_preserves_transport_owned_queue_and_retries_the_rolled_back_key \
  operations::admin_gate_order::reciprocal_account_status_patches_queue_on_the_gate \
  operations::admin_gate_order::xep_account_commands_queue_on_the_gate_before_their_claim \
  operations::report_moderation_repository::moderation_ports_commit_decisions_and_replay_terminal_errors_once \
  operations::invitation_admin_repository::invitation_ports_revalidate_secret_replay_and_commit_revoke_outcomes_once \
  operations::invitation_capabilities::invitation_creation_admits_only_enabled_administrators_and_bounded_invitations \
  operations::invitation_capabilities::invitation_revocation_is_audited_and_never_undone \
  operations::invitation_capabilities::a_held_invitation_is_active_and_fences_revocation_until_commit \
  operations::retention_policy_repository::policy_ports_preserve_ceilings_room_ownership_and_response_replay \
  operations::retention_policy_repository::retention_commit_holds_secondary_owner_until_affiliation_demotion \
  operations::admin_dispatch_repository::administrative_dispatch_preserves_intents_replay_and_atomic_side_records; do
  port_output="$(cargo test --locked --offline -p northstar-db-it "$port_test" -- --ignored --exact --nocapture --test-threads=1 2>&1)" || {
    printf '%s\n' "$port_output"
    exit 1
  }
  printf '%s\n' "$port_output"
  if ! grep -Eq 'test result: ok\. 1 passed; 0 failed' <<<"$port_output"; then
    echo "expected exactly one repository command test: $port_test" >&2
    exit 1
  fi
done

cleanup
created=0
role_created=0
schema_remains="$(PGPASSWORD=xmpp-test-password psql \
  --host 127.0.0.1 --username xmpp_test --dbname "$test_database" \
  --tuples-only --no-align \
  --command "SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='$test_schema')")"
if [[ "$schema_remains" != "f" ]]; then
  echo "isolated API operation schema was not removed" >&2
  exit 1
fi
if [[ "$control_is_superuser" == "t" ]]; then
  role_remains="$(PGPASSWORD=xmpp-test-password psql \
    --host 127.0.0.1 --username xmpp_test --dbname "$test_database" \
    --tuples-only --no-align --set ON_ERROR_STOP=1 \
    --command "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='$test_role')")"
  if [[ "$role_remains" != "f" ]]; then
    echo 'isolated API operation role was not removed' >&2
    exit 1
  fi
fi
trap - EXIT
