#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
test_database="${XMPP_TEST_DATABASE:-xmpp_test}"
random_suffix="$(tr -d '-' </proc/sys/kernel/random/uuid)"
test_schema="northstar_auth_admin_it_$random_suffix"

if [[ "$test_database" != "xmpp_test" ]]; then
  echo "authentication/admin tests are restricted to the dedicated xmpp_test database" >&2
  exit 2
fi
if [[ ! "$test_schema" =~ ^northstar_auth_admin_it_[a-f0-9]{32}$ ]]; then
  echo "refusing an unsafe authentication/admin schema name" >&2
  exit 2
fi

created=0
cleanup() {
  if [[ "$created" == "1" ]]; then
    PGPASSWORD=xmpp-test-password psql \
      --host 127.0.0.1 --username xmpp_test --dbname "$test_database" \
      --set ON_ERROR_STOP=1 \
      --command "DROP SCHEMA IF EXISTS \"$test_schema\" CASCADE" >/dev/null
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
PGPASSWORD=xmpp-test-password psql \
  --host 127.0.0.1 --username xmpp_test --dbname "$test_database" \
  --set ON_ERROR_STOP=1 \
  --command "CREATE SCHEMA \"$test_schema\"" >/dev/null
created=1

cd "$project_dir"
if [[ "${XMPP_TEST_SYSTEM_TOOLCHAIN:-false}" != "true" ]]; then
  export PATH="$project_dir/.cargo-linux:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
  export RUSTUP_HOME="$project_dir/.rustup-linux"
  export CARGO_HOME="$project_dir/.cargo-local"
  export CARGO_TARGET_DIR="$project_dir/target-wsl"
fi
export TEST_DATABASE_URL="postgres://xmpp_test:xmpp-test-password@127.0.0.1:${PGPORT:-5432}/$test_database?options=-csearch_path%3D$test_schema"

scope="${AUTH_ADMIN_TEST_SCOPE:-all}"
run_exact_ignored() {
  local test_name="$1"
  local test_output
  if ! test_output="$(cargo test --locked --offline -p northstar-db-it "$test_name" -- --ignored --exact --nocapture 2>&1)"; then
    printf '%s\n' "$test_output"
    return 1
  fi
  printf '%s\n' "$test_output"
  if ! grep -Eq 'test result: ok\. 1 passed; 0 failed' <<<"$test_output"; then
    echo "expected exactly one ignored test to execute: $test_name" >&2
    return 1
  fi
}
# These two read the whole schema, so they run before any test leaves state: the
# last-administrator refusal needs no other enabled administrator, and the login
# penalty sums every abuse actor state.
if [[ "$scope" == "all" || "$scope" == "users" ]]; then
  run_exact_ignored \
    auth::users::api_session_cap_and_disable_revocation_are_atomic
fi
if [[ "$scope" == "all" || "$scope" == "api-control" ]]; then
  run_exact_ignored \
    operations::api_control::failed_login_penalty_and_replay_are_one_transaction
fi
if [[ "$scope" == "all" || "$scope" == "users" ]]; then
  run_exact_ignored \
    auth::users::concurrent_registration_cannot_exceed_the_global_hourly_limit
  run_exact_ignored \
    auth::users::guarded_registration_rolls_back_and_replays_proof_invitation_user_and_audit
  run_exact_ignored \
    auth::users::scram_families_hide_unknown_and_disabled_accounts_but_surface_corruption
  run_exact_ignored \
    auth::users::rest_password_cas_and_admin_authorization_are_atomic
  run_exact_ignored \
    auth::users::login_publication_preserves_each_scram_family_across_rolling_configuration
  run_exact_ignored \
    auth::users::a_legacy_raw_password_verifier_logs_in_and_rederives_scram_from_the_prepared_form
  run_exact_ignored \
    auth::account_repository_registration_guard::http_registration_overload_preserves_committed_proof_marker_for_exact_retry
  run_exact_ignored \
    auth::account_repository_registration_guard::http_registration_replays_exact_created_and_rejected_responses_after_policy_closure
  run_exact_ignored \
    auth::account_repository_registration_guard::registration_guard_consumes_v2_proof_with_marker_and_fences_old_worker
  run_exact_ignored \
    auth::account_repository_registration_guard::transient_refusal::a_transient_refusal_after_the_proof_keeps_the_marker_for_the_exact_retry_only
  run_exact_ignored \
    auth::invitation_issuer::an_invitation_outlives_its_creators_demotion_disablement_and_deletion
  run_exact_ignored \
    auth::bootstrap_admin::concurrent_nodes_with_one_configuration_create_one_administrator
  run_exact_ignored \
    auth::bootstrap_admin::a_node_refused_by_the_capability_observes_the_committed_winner
  run_exact_ignored \
    auth::registration_admissions::the_hourly_limit_counts_public_admissions_that_outlive_their_accounts
  run_exact_ignored \
    auth::registration_admissions::an_invitation_that_expires_while_its_row_is_held_is_rejected
  run_exact_ignored \
    auth::registration_grants::registration_refuses_a_forged_expired_foreign_or_replayed_grant
  run_exact_ignored \
    auth::registration_grants::registration_follows_the_database_policy_and_hashes_the_invitation_itself
  run_exact_ignored \
    auth::registration_grants::a_taken_name_is_told_only_to_the_holder_of_a_valid_invitation
  run_exact_ignored \
    auth::authority_sweep::one_statement_projects_requested_accounts_and_published_devices
  run_exact_ignored \
    auth::authority_sweep::a_sweep_sees_a_committed_disable_and_replacement_together_or_not_at_all
fi
if [[ "$scope" == "all" || "$scope" == "password-api" ]]; then
  run_exact_ignored \
    auth::users::rest_password_idempotency_logout_and_lock_order_are_atomic
  run_exact_ignored \
    auth::password_change_repository::password_change_replays_committed_response_after_bearer_revocation
fi
if [[ "$scope" == "all" || "$scope" == "api-control" ]]; then
  run_exact_ignored \
    operations::api_control::capacity_lock_contention_fails_fast_without_starving_pool
  run_exact_ignored \
    operations::api_control::yielded_lease_preserves_guard_marker_and_fences_old_worker
  run_exact_ignored \
    operations::api_control::postgres_idempotency_is_atomic_rotatable_and_tamper_evident
  run_exact_ignored \
    operations::api_control::concurrent_register_and_login_execute_once_per_idempotency_key
  run_exact_ignored \
    auth::login_replay::a_completed_login_replays_its_session_without_repeating_the_password_proof
  run_exact_ignored \
    auth::login_replay::a_login_that_met_contention_can_be_retried_at_once
  run_exact_ignored \
    auth::login_replay::a_login_admitted_before_the_budget_was_spent_is_refused_unjudged
  run_exact_ignored \
    auth::login_replay::parallel_logins_get_no_more_guesses_than_the_budget
fi
if [[ "$scope" == "all" || "$scope" == "admin-sync" ]]; then
  run_exact_ignored \
    operations::api_control::admin_sync_mutations_are_authorized_atomic_replay_safe_and_queue_serialized
fi
if [[ "$scope" == "all" || "$scope" == "fast" ]]; then
  run_exact_ignored \
    auth::fast::durable_fast_tokens_support_optional_counts_replay_and_status_revocation
  run_exact_ignored \
    auth::fast::bind2_fast_side_effects_rollback_with_route_sql_and_commit_failures
  run_exact_ignored \
    auth::fast::lock_order::fast_finalizers_never_wait_for_each_others_account_lock
  run_exact_ignored \
    auth::fast::lock_order::one_devices_fast_finalizers_serialize_on_its_gate
  run_exact_ignored \
    auth::fast::lock_order::a_fast_finalizer_waits_for_a_credential_change_before_locking_its_token
  run_exact_ignored \
    auth::fast::lost_reply::a_reply_lost_after_the_proof_keeps_the_counter_and_every_slot
  run_exact_ignored \
    auth::fast::lost_reply::a_reply_lost_after_promotion_leaves_the_presented_token_current
  run_exact_ignored \
    auth::fast::lost_reply::a_reply_lost_after_invalidation_keeps_the_token_revoked
  run_exact_ignored \
    auth::fast::lost_reply::a_lost_replacement_waits_in_the_pending_slot_until_the_next_issue
  run_exact_ignored \
    auth::fast::capabilities::fast_capabilities_refuse_forged_stale_and_replayed_writes
  run_exact_ignored \
    auth::fast::capabilities::a_revoked_fast_token_never_returns
  run_exact_ignored \
    auth::fast::capabilities::fast_issue_bounds_lifetimes_and_copies_only_an_existing_chain
  run_exact_ignored \
    auth::fast::capabilities::concurrent_fast_invalidations_have_one_winner
  run_exact_ignored \
    auth::api_sessions::api_session_creation_refuses_stale_disabled_and_malformed_requests
  run_exact_ignored \
    auth::api_sessions::raw_api_session_creation_keeps_the_newest_bounded_set
  run_exact_ignored \
    auth::api_sessions::api_session_holds_fence_logout_and_revocation
  run_exact_ignored \
    auth::api_sessions::api_session_cleanup_removes_only_expired_sessions
  run_exact_ignored \
    auth::issuance_grants::grant_issuance_refuses_stale_disabled_unknown_and_malformed_requests
  run_exact_ignored \
    auth::issuance_grants::a_grant_writes_only_its_own_material_once
  run_exact_ignored \
    auth::issuance_grants::concurrent_consumers_of_one_grant_have_one_winner
  run_exact_ignored \
    auth::issuance_grants::issuance_never_waits_for_a_transaction_holding_the_account_row
  run_exact_ignored \
    auth::issuance_grants::scram_upgrades_need_a_grant_for_exactly_their_verifier_set
  run_exact_ignored \
    auth::stream_credentials::forged_and_foreign_stream_credentials_open_no_command_session
  run_exact_ignored \
    auth::stream_credentials::expired_leases_password_changes_and_disables_end_stream_credentials
  run_exact_ignored \
    auth::stream_credentials::a_disconnect_waits_for_a_running_command_and_then_ends_its_claim
  run_exact_ignored \
    auth::stream_credentials::concurrent_disconnects_and_commands_never_run_a_command_without_a_live_stream
  run_exact_ignored \
    auth::login_epochs::login_epoch_staging_refuses_stale_disabled_and_unbounded_requests
  run_exact_ignored \
    auth::login_epochs::login_epoch_publication_requires_a_live_route_and_only_advances
  run_exact_ignored \
    auth::login_epochs::login_epoch_stage_cleanup_removes_only_expired_stages
fi
if [[ "$scope" == "all" || "$scope" == "commands" ]]; then
  run_exact_ignored \
    operations::admin_read_authorization::admin_read_snapshot_blocks_post_authorization_demotion_until_commit
  run_exact_ignored \
    operations::admin_read_authorization::admin_reads_reject_demotion_and_rotation_that_win_the_authorization_race
  run_exact_ignored \
    operations::admin_command_sessions::postgres_command_sessions_are_cross_node_atomic
fi

cleanup
created=0
schema_remains="$(PGPASSWORD=xmpp-test-password psql \
  --host 127.0.0.1 --username xmpp_test --dbname "$test_database" \
  --tuples-only --no-align \
  --command "SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='$test_schema')")"
if [[ "$schema_remains" != "f" ]]; then
  echo "isolated authentication/admin schema was not removed" >&2
  exit 1
fi
trap - EXIT
