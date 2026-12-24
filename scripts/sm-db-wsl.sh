#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Two groups, each in a schema of its own. The SM service scenarios
# reconcile a one-session deployment ceiling and count every lease in the
# schema, while the store and account-deletion tests leave accounts and
# leases behind on any of the 64 capacity shards.
group="${1:-all}"
case "$group" in
  all)
    bash "${BASH_SOURCE[0]}" store
    bash "${BASH_SOURCE[0]}" service
    exit 0
    ;;
  store | service) ;;
  *)
    echo "usage: $0 [store|service]" >&2
    exit 2
    ;;
esac

source "$project_dir/scripts/lib/isolated-test-schema.sh"
northstar_start_test_schema "northstar_sm_it_" "Stream Management integration"

cd "$project_dir"
northstar_use_test_toolchain "$project_dir"
export TEST_DATABASE_URL="postgres://xmpp_test:xmpp-test-password@127.0.0.1:${PGPORT:-5432}/xmpp_test?options=-csearch_path%3D$test_schema"

run_exact_ignored() {
  local test_name="$1"
  local output
  # The store's own tests live in the workflows crate; the repository suites in the database
  # integration test crate.
  local package=(-p northstar-db-it)
  [[ "$test_name" != sm::* ]] || package=(-p northstar-workflows)
  output="$(cargo test --locked --offline "${package[@]}" "$test_name" -- --ignored --exact --nocapture 2>&1)" || {
    printf '%s\n' "$output"
    exit 1
  }
  printf '%s\n' "$output"
  grep -Eq 'test result: ok\. 1 passed; 0 failed' <<<"$output" || {
    echo "expected exactly one ignored SM test to execute: $test_name" >&2
    exit 1
  }
}

if [[ "$group" == service ]]; then
  run_exact_ignored \
    session::sm_service::binding_reservation_is_bounded_leased_and_rechecks_auth_generation
  run_exact_ignored \
    session::sm_service::sm_activation_and_privacy_selection_commit_or_roll_back_together
  run_exact_ignored \
    session::sm_service::resumable_binding_lease_transfers_only_after_transport_publication
  run_exact_ignored \
    session::sm_service::sessions_of_a_stopped_process_can_be_resumed_or_bound_again_at_once
  exit 0
fi

run_exact_ignored \
  sm::tests::owner_only_session_catalog_is_strict_and_development_safe
run_exact_ignored \
  sm::tests::strict_same_device_claim_rejects_legacy_and_null_claimant
run_exact_ignored \
  sm::tests::durable_claim_is_single_consumer_and_revocable
run_exact_ignored \
  sm::tests::durable_delivery_fence_survives_checkpoint_resume_and_revocation
run_exact_ignored \
  sm::tests::authorization_mutations_retain_sm_presence_and_muc_teardown_state
run_exact_ignored \
  sm::tests::every_teardown_scope_preserves_the_active_privacy_list
run_exact_ignored \
  sm::tests::account_deletion_quiesce_closes_all_sm_race_barriers
run_exact_ignored \
  sm::tests::lock_order::sm_creation_waits_for_an_uncommitted_credential_change_and_then_refuses
run_exact_ignored \
  sm::tests::lock_order::the_live_binding_fence_share_locks_the_exact_lease_without_moving_it
run_exact_ignored \
  auth::account_deletion::deletion_recovery_is_delayed_single_owner_and_cascading
run_exact_ignored \
  auth::account_deletion::deletion_finalization_requires_a_current_lease
run_exact_ignored \
  auth::account_deletion::federation::a_deletion_commits_its_remote_cancellations_with_the_account_removal
run_exact_ignored \
  auth::account_deletion::federation::an_administrator_deletion_federates_the_same_cancellations
run_exact_ignored \
  auth::account_deletion::federation::an_administrator_batch_owes_its_fanout_only_to_surviving_contacts
run_exact_ignored \
  auth::account_deletion::capabilities::deletion_leases_count_attempts_and_never_take_over_a_held_lease
run_exact_ignored \
  auth::account_deletion::capabilities::deletion_release_derives_a_bounded_retry_delay_from_the_attempts
run_exact_ignored \
  auth::account_deletion::capabilities::due_deletion_claims_take_only_due_unleased_requests_in_bounded_batches
run_exact_ignored \
  auth::omemo_recovery_capabilities::recovery_mutations_require_a_live_session_at_the_expected_generation
run_exact_ignored \
  auth::omemo_recovery_capabilities::preparation_allocates_each_transfer_once_and_keeps_one_active_transfer
run_exact_ignored \
  auth::omemo_recovery_capabilities::a_consume_is_the_one_authorization_boundary_and_replays_without_teardown
run_exact_ignored \
  auth::omemo_recovery_capabilities::cleanup_spends_one_bounded_budget_and_skips_held_rows
run_exact_ignored \
  message::push_capabilities::registrations_require_the_current_generation_and_stay_within_quota_and_rate
run_exact_ignored \
  message::push_capabilities::a_claim_coalesces_each_registration_under_correlations_postgres_issues
run_exact_ignored \
  message::push_capabilities::only_the_registered_service_settles_each_correlation_once
run_exact_ignored \
  message::push_capabilities::disables_hold_the_owner_generation_and_remove_only_the_named_registrations
