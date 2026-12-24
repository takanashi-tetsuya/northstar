#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
test_database="${XMPP_TEST_DATABASE:-xmpp_test}"
random_suffix="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
runner_schema="${XMPP_TEST_SCHEMA:-northstar_mam_it_$random_suffix}"

if [[ "$test_database" != "xmpp_test" ]]; then
  echo "refusing to run MAM tests outside the disposable xmpp_test database" >&2
  exit 2
fi
if [[ ! "$runner_schema" =~ ^northstar_mam_it_[a-f0-9]{32}$ ]] ||
   (( ${#runner_schema} > 63 )); then
  echo "refusing unsafe or non-random XMPP_TEST_SCHEMA: $runner_schema" >&2
  exit 2
fi

database_args=(--host 127.0.0.1 --username xmpp_test --dbname xmpp_test)
test_log="$(mktemp /tmp/northstar-mam-db.XXXXXX.log)"
created=0

cleanup() {
  status=$?
  trap - EXIT INT TERM
  local inner_schema
  while IFS= read -r inner_schema; do
    [[ "$inner_schema" =~ ^(history_identity_test_|message_invite_test_)[a-f0-9]{32}$ ]] || continue
    PGPASSWORD=xmpp-test-password psql "${database_args[@]}" \
      --set ON_ERROR_STOP=1 \
      --command "DROP SCHEMA IF EXISTS \"$inner_schema\" CASCADE" >/dev/null || status=1
  done < <(sed -nE 's/^isolated_schema_created=((history_identity_test_|message_invite_test_)[a-f0-9]{32})$/\1/p' "$test_log" | sort -u)
  if [[ "$created" == 1 ]]; then
    PGPASSWORD=xmpp-test-password psql "${database_args[@]}" \
      --set ON_ERROR_STOP=1 \
      --command "DROP SCHEMA IF EXISTS \"$runner_schema\" CASCADE" >/dev/null || status=1
    remains="$(PGPASSWORD=xmpp-test-password psql "${database_args[@]}" \
      --tuples-only --no-align \
      --command "SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='$runner_schema')" \
      2>/dev/null || printf unknown)"
    [[ "$remains" == "f" ]] || status=1
  fi
  rm -f -- "$test_log"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ "$(PGPASSWORD=xmpp-test-password psql "${database_args[@]}" \
  --tuples-only --no-align \
  --command "SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='$runner_schema')")" == "t" ]]; then
  echo "refusing to reuse existing PostgreSQL schema: $runner_schema" >&2
  exit 2
fi
PGPASSWORD=xmpp-test-password psql "${database_args[@]}" \
  --set ON_ERROR_STOP=1 \
  --command "CREATE SCHEMA \"$runner_schema\"" >/dev/null
created=1

cd "$project_dir"
if [[ "${XMPP_TEST_SYSTEM_TOOLCHAIN:-false}" != "true" ]]; then
  export PATH="$project_dir/.cargo-linux:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
  export RUSTUP_HOME="$project_dir/.rustup-linux"
  export CARGO_HOME="$project_dir/.cargo-local"
  export CARGO_TARGET_DIR="$project_dir/target-wsl"
fi

for test_name in \
  history_identity_pg_tests::personal_message_admission_accepts_maximum_scope_with_bounded_identity_index \
  history_identity_pg_tests::mam_policy_and_room_reads_keep_one_authorization_snapshot \
  history_identity_pg_tests::mix_source_dedupe_and_mam_visibility_share_one_snapshot_scope \
  mam_read_authority_tests::muc_mam_requires_the_exact_live_occupancy_on_all_read_surfaces \
  mam_read_authority_tests::muc_mam_leave_during_page_read_keeps_a_serial_result \
  mam_read_authority_tests::muc_mam_hides_locked_rooms_without_initializing_their_secret \
  mam_read_authority_tests::muc_mam_hides_a_locked_room_from_an_account_recreated_at_the_creators_address \
  mam_read_authority_tests::federated_mam_keeps_the_visible_legacy_repair_when_response_admission_fails \
  mam_read_authority_tests::mam_stale_local_account_denies_reads_and_preference_writes \
  mam_read_authority_tests::personal_mam_reads_work_on_read_only_connections \
  mam_read_authority_tests::federated_mam_projection_failure_never_admits_a_prefix \
  mam_read_authority_tests::muc_mam_blocklist_never_filters_by_hidden_real_jids \
  mam_read_authority_tests::mam_pages_end_at_the_byte_limit_in_both_directions \
  mam_read_authority_tests::mam_counts_stop_at_the_limit_and_keep_rsm_flags \
  mam_read_authority_tests::personal_archive_rows_are_stamped_after_the_account_lock_wait \
  mam_preference_capabilities::a_replacement_requires_the_current_account_and_replaces_both_lists \
  mam_preference_capabilities::a_replacement_refuses_malformed_or_oversized_lists
do
  TEST_DATABASE_URL="postgres://xmpp_test:xmpp-test-password@127.0.0.1:${PGPORT:-5432}/xmpp_test?options=-csearch_path%3D$runner_schema" \
    cargo test --locked --offline -p northstar-db-it \
    "archive::$test_name" \
    -- --ignored --exact --nocapture --test-threads=1 2>&1 | tee -a "$test_log"
done

TEST_DATABASE_URL="postgres://xmpp_test:xmpp-test-password@127.0.0.1:${PGPORT:-5432}/xmpp_test?options=-csearch_path%3D$runner_schema" \
  cargo test --locked --offline -p northstar-db-it \
  message::message_repository::members_only_invite_is_one_replay_safe_transaction \
  -- --ignored --exact --nocapture --test-threads=1 2>&1 | tee -a "$test_log"

for test_name in \
  paired_preferences_are_sampled_after_history_account_fence \
  federated_admission_uses_committed_opt_out_and_opt_in \
  failed_delivery_rolls_back_selected_archive_rows_and_identity
do
  TEST_DATABASE_URL="postgres://xmpp_test:xmpp-test-password@127.0.0.1:${PGPORT:-5432}/xmpp_test?options=-csearch_path%3D$runner_schema" \
    cargo test --locked --offline -p northstar-db-it \
    "message::archive_admission::$test_name" \
    -- --ignored --exact --nocapture --test-threads=1 2>&1 | tee -a "$test_log"
done

for test_name in \
  different_rooms_cannot_overadmit_global_rows_bytes_or_domain_rows \
  read_committed_winner_forces_fresh_room_authorization_and_render \
  second_serialization_conflict_rolls_back_without_wake \
  expiry_and_completion_do_not_advance_or_lock_the_generation
do
  TEST_DATABASE_URL="postgres://xmpp_test:xmpp-test-password@127.0.0.1:${PGPORT:-5432}/xmpp_test?options=-csearch_path%3D$runner_schema" \
    cargo test --locked --offline -p northstar-db-it \
    "archive::mam_outbox_generation::$test_name" \
    -- --ignored --exact --nocapture --test-threads=1 2>&1 | tee -a "$test_log"
done
