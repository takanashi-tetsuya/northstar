#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
test_database="${XMPP_TEST_DATABASE:-xmpp_test}"
random_suffix="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
test_schema="${XMPP_TEST_SCHEMA:-northstar_pubsub_audit_it_$random_suffix}"

if [[ "$test_database" != "xmpp_test" ]]; then
  echo "refusing to run PubSub integration tests outside the disposable xmpp_test database" >&2
  exit 2
fi
if [[ ! "$test_schema" =~ ^northstar_pubsub_audit_it_[a-f0-9]{32}$ ]]; then
  echo "refusing unsafe or non-random XMPP_TEST_SCHEMA: $test_schema" >&2
  exit 2
fi

database_args=(--host 127.0.0.1 --username xmpp_test --dbname xmpp_test)
creation_authorized=0
umask 077
schema_log="$(mktemp --tmpdir="${TMPDIR:-/tmp}" northstar-pubsub-created-schemas.XXXXXXXX)"
if [[ ! -f "$schema_log" || -L "$schema_log" ]]; then
  echo "failed to create a private regular schema recovery log" >&2
  exit 2
fi
chmod 600 "$schema_log"
export XMPP_TEST_CREATED_SCHEMA_LOG="$schema_log"
outer_schema_token="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
if (( ${#outer_schema_token} != 32 )) ||
   [[ ! "$outer_schema_token" =~ ^[a-f0-9]{32}$ ]]; then
  echo "failed to generate an outer PubSub schema ownership token" >&2
  exit 2
fi

valid_internal_schema() {
  local candidate="$1"
  if (( ${#candidate} == 48 )) &&
     [[ "$candidate" =~ ^xmpp_test_vcard_[a-f0-9]{32}$ ]]; then
    return 0
  fi
  if (( ${#candidate} == 57 )) &&
     [[ "$candidate" =~ ^xmpp_test_vcard_audience_[a-f0-9]{32}$ ]]; then
    return 0
  fi
  return 1
}

drop_and_verify_schema() {
  local candidate="$1"
  local label="$2"
  local expected_token="$3"
  local failed=0
  local exists
  local remains
  if ! exists="$(PGPASSWORD=xmpp-test-password psql "${database_args[@]}" \
    --set ON_ERROR_STOP=1 --tuples-only --no-align \
    --command "SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='$candidate')")"; then
    echo "could not verify whether $label schema exists: $candidate" >&2
    return 1
  fi
  if [[ "$exists" == "f" ]]; then
    return 0
  fi
  if [[ "$exists" != "t" ]]; then
    echo "unexpected existence result for $label schema: $candidate ($exists)" >&2
    return 1
  fi
  if ! PGPASSWORD=xmpp-test-password psql "${database_args[@]}" \
    --set ON_ERROR_STOP=1 \
    --command "BEGIN;
               DO \$northstar_schema_cleanup\$
               DECLARE observed_token TEXT;
               BEGIN
                 SELECT token INTO STRICT observed_token
                   FROM \"$candidate\".northstar_test_schema_guard
                  WHERE singleton
                  FOR UPDATE;
                 IF observed_token <> '$expected_token' THEN
                   RAISE EXCEPTION 'schema ownership guard mismatch';
                 END IF;
               END;
               \$northstar_schema_cleanup\$;
               DROP SCHEMA \"$candidate\" CASCADE;
               COMMIT" >/dev/null; then
    echo "refusing or unable to delete $label schema after atomic ownership verification: $candidate" >&2
    return 1
  fi
  if ! remains="$(PGPASSWORD=xmpp-test-password psql "${database_args[@]}" \
    --set ON_ERROR_STOP=1 --tuples-only --no-align \
    --command "SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='$candidate')")"; then
    remains=unknown
    failed=1
  fi
  if [[ "$remains" != "f" ]]; then
    echo "$label schema was not removed: $candidate (exists=$remains)" >&2
    failed=1
  fi
  return "$failed"
}

cleanup() {
  local status=$?
  local cleanup_failed=0
  trap - EXIT INT TERM
  if [[ -f "$schema_log" && ! -L "$schema_log" ]]; then
    while IFS=' ' read -r registered_schema registered_token trailing ||
          [[ -n "${registered_schema:-}${registered_token:-}${trailing:-}" ]]; do
      [[ -n "${registered_schema:-}${registered_token:-}${trailing:-}" ]] || continue
      if [[ -n "${trailing:-}" ]] ||
         ! valid_internal_schema "$registered_schema" ||
         (( ${#registered_token} != 32 )) ||
         [[ ! "$registered_token" =~ ^[a-f0-9]{32}$ ]]; then
        echo "refusing unsafe entry from PubSub recovery log" >&2
        cleanup_failed=1
        continue
      fi
      drop_and_verify_schema \
        "$registered_schema" "isolated internal PubSub" "$registered_token" || cleanup_failed=1
    done < "$schema_log"
  else
    echo "private PubSub schema recovery log disappeared or became unsafe: $schema_log" >&2
    cleanup_failed=1
  fi
  if [[ "$creation_authorized" == 1 ]]; then
    if (( ${#test_schema} != 58 )) ||
       [[ ! "$test_schema" =~ ^northstar_pubsub_audit_it_[a-f0-9]{32}$ ]]; then
      echo "refusing unsafe outer PubSub schema during cleanup: $test_schema" >&2
      cleanup_failed=1
    else
      drop_and_verify_schema \
        "$test_schema" "isolated outer PubSub" "$outer_schema_token" || cleanup_failed=1
    fi
  fi
  if [[ "$cleanup_failed" == 0 ]]; then
    if ! rm -f -- "$schema_log"; then
      echo "failed to remove the private PubSub schema recovery log: $schema_log" >&2
      cleanup_failed=1
    fi
  fi
  if [[ "$cleanup_failed" == 1 ]]; then
    if [[ -f "$schema_log" && ! -L "$schema_log" ]]; then
      echo "PubSub schema recovery log retained for manual recovery: $schema_log" >&2
    fi
    status=1
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

existing="$(PGPASSWORD=xmpp-test-password psql "${database_args[@]}" \
  --set ON_ERROR_STOP=1 --tuples-only --no-align \
  --command "SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='$test_schema')")"
if [[ "$existing" == "t" ]]; then
  echo "refusing to reuse existing PostgreSQL schema: $test_schema" >&2
  exit 2
fi
if [[ "$existing" != "f" ]]; then
  echo "could not prove the generated PostgreSQL schema is absent: $test_schema" >&2
  exit 2
fi
creation_authorized=1
PGPASSWORD=xmpp-test-password psql "${database_args[@]}" \
  --set ON_ERROR_STOP=1 \
  --command "BEGIN;
             CREATE SCHEMA \"$test_schema\";
             CREATE TABLE \"$test_schema\".northstar_test_schema_guard
               (singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK(singleton), token TEXT NOT NULL);
             INSERT INTO \"$test_schema\".northstar_test_schema_guard(token)
               VALUES('$outer_schema_token');
             COMMIT" >/dev/null

cd "$project_dir"
if [[ "${XMPP_TEST_SYSTEM_TOOLCHAIN:-false}" != "true" ]]; then
  export PATH="$project_dir/.cargo-linux:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
  export RUSTUP_HOME="$project_dir/.rustup-linux"
  export CARGO_HOME="$project_dir/.cargo-local"
  export CARGO_TARGET_DIR="$project_dir/target-wsl"
fi

export TEST_DATABASE_URL="postgres://xmpp_test:xmpp-test-password@127.0.0.1:${PGPORT:-5432}/xmpp_test?options=-csearch_path%3D$test_schema"

run_exact_ignored() {
  local test_name="$1"
  local package="${2:-northstar-db-it}"
  local output_log command_status
  output_log="$(mktemp --tmpdir="${TMPDIR:-/tmp}" northstar-pubsub-test.XXXXXXXX)"
  if [[ ! -f "$output_log" || -L "$output_log" ]]; then
    echo "failed to create a private PubSub test log" >&2
    return 1
  fi
  chmod 600 "$output_log"

  # Keep Cargo output live. Capturing it in a command substitution hides the
  # compiler/test phase that is actually stuck and can leave a parent timeout
  # with no useful evidence. The CI process-group supervisor still owns this
  # pipeline, while the log retains the exact-one-test assertion below.
  set +e
  cargo test --locked --offline ${package:+-p "$package"} "$test_name" -- --ignored --exact --nocapture 2>&1 | tee "$output_log"
  command_status=${PIPESTATUS[0]}
  set -e
  if (( command_status != 0 )); then
    rm -f -- "$output_log"
    return "$command_status"
  fi
  if ! grep -Eq 'test result: ok\. 1 passed; 0 failed' "$output_log"; then
    echo "expected exactly one ignored PubSub/PEP test to execute: $test_name" >&2
    rm -f -- "$output_log"
    return 1
  fi
  rm -f -- "$output_log"
}

run_exact_ignored \
  pubsub::integration::read_only_disco::query_ports_succeed_with_read_only_database_connections
run_exact_ignored \
  pubsub::integration::read_only_disco::leaf_disco_uses_read_only_snapshot_and_live_subscription_scope
run_exact_ignored \
  pubsub::integration::read_only_disco::leaf_disco_sql_gate_matches_pure_retrieval_policy
run_exact_ignored \
  pubsub::integration::read_only_disco::leaf_disco_rechecks_configuration_after_stale_node_lookup
run_exact_ignored \
  pubsub::integration::read_only_disco::collection_disco_sql_gate_matches_parent_policy_on_read_only_pool
run_exact_ignored \
  pubsub::integration::read_only_disco::collection_disco_rechecks_parent_and_edges_after_stale_lookup
run_exact_ignored \
  pubsub::integration::discovery_snapshot::node_items_selects_kind_and_entries_from_one_snapshot
run_exact_ignored \
  pubsub::integration::discovery_snapshot::node_info_keeps_metadata_when_node_is_deleted_mid_read
run_exact_ignored \
  pubsub::integration::discovery_snapshot::filtered_self_lists_keep_rows_when_node_is_deleted_mid_read
run_exact_ignored \
  pubsub::integration::discovery_snapshot::node_miss_keeps_live_redirect_during_concurrent_create_and_expiry
run_exact_ignored \
  pubsub::integration::discovery_snapshot::discovery_snapshot_queries_work_on_read_only_connections
run_exact_ignored \
  pubsub::integration::item_snapshot::leaf_items_keep_snapshot_after_subscription_or_affiliation_revocation
run_exact_ignored \
  pubsub::integration::item_snapshot::collection_items_keep_the_selected_subid_snapshot
run_exact_ignored \
  pubsub::integration::item_snapshot::leaf_items_resolve_one_node_incarnation
run_exact_ignored \
  pubsub::integration::item_snapshot::collection_caps_and_leaf_rsm_preserve_item_order
run_exact_ignored \
  pubsub::integration::item_snapshot::options_get_keeps_form_and_subscription_from_one_snapshot
run_exact_ignored \
  pubsub::integration::item_snapshot::options_get_and_cancel_resolve_a_live_redirect
run_exact_ignored \
  pubsub::integration::item_snapshot::item_and_options_snapshots_succeed_on_read_only_connections
run_exact_ignored \
  pubsub::integration::presence_replay::presence_replay_page_reads_candidates_from_one_snapshot
run_exact_ignored \
  pubsub::integration::presence_replay::presence_replay_page_succeeds_on_read_only_connections
run_exact_ignored \
  pubsub::integration::presence_replay::replay_digest_enqueue_rejects_a_changed_subscription_or_newer_item
run_exact_ignored \
  pubsub::integration::presence_replay::presence_replay_admission_refreshes_lease_only_when_not_blocked
run_exact_ignored \
  pubsub::integration::access_policy::node_metadata_keeps_affiliation_order_and_live_subscription_scope
run_exact_ignored \
  pubsub::integration::access_policy::restricted_open_publish_is_denied_by_locked_publish_and_retract
run_exact_ignored \
  pubsub::integration::access_policy::publish_rechecks_access_model_after_concurrent_config_change
run_exact_ignored \
  pubsub::integration::access_policy::open_node_publishers_cannot_use_up_the_creator_storage_quota
run_exact_ignored \
  pubsub::integration::federated_creation::users_of_other_domains_create_nodes_only_when_enabled
run_exact_ignored \
  pubsub::integration::mutation_transaction::timed_out_mutation_begin_rolls_back_before_releasing_connection
run_exact_ignored \
  pubsub::integration::mutation_transaction::timed_out_mutation_acquire_leaves_no_detached_waiter
run_exact_ignored \
  pubsub::integration::digest_lease::graph_cycle_subscription_quota_and_digest_claim_are_atomic
run_exact_ignored \
  pubsub::integration::digest_lease::digest_idle_preflight_preserves_leases_and_authority_errors
run_exact_ignored \
  pubsub::integration::mutation_transaction::mutation_authority_and_stale_preconditions_are_checked_in_transaction
run_exact_ignored \
  pubsub::integration::publish_precondition::compatible_max_items_increase_does_not_fail_a_waiting_publish
run_exact_ignored \
  pubsub::integration::publish_precondition::explicit_options_are_compared_with_the_locked_config
run_exact_ignored \
  pubsub::integration::publish_precondition::payload_policy_is_decided_on_the_locked_config
run_exact_ignored \
  pubsub::integration::publish_precondition::forbidden_still_precedes_policy_under_the_lock
run_exact_ignored \
  pubsub::integration::publish_precondition::retract_after_persistence_disabled_is_not_persistent
run_exact_ignored \
  pubsub::integration::publish_precondition::owner_write_after_same_name_replacement_fails_closed
run_exact_ignored \
  pubsub::integration::publish_precondition::owner_preflight_reads_one_snapshot_on_a_read_only_connection
run_exact_ignored \
  pubsub::integration::audience::publish_audience_is_linearizable_with_unsubscribe
run_exact_ignored \
  pubsub::integration::audience::retract_graph_outcast_and_last_item_snapshots_are_linearizable
run_exact_ignored \
  pubsub::integration::audience::mutation_audiences_are_serialized_with_subscribe_and_unsubscribe
run_exact_ignored \
  pubsub::integration::auto_create_publish::auto_create_publish_storage_quota_rolls_back_creation
run_exact_ignored \
  pubsub::integration::auto_create_publish::auto_create_publish_commits_node_items_and_ordered_events_together
run_exact_ignored \
  pubsub::integration::auto_create_publish::auto_create_publish_yields_to_explicit_create_during_owner_lock_wait
run_exact_ignored \
  pubsub::integration::auto_create_publish::auto_create_publish_outbox_capacity_rolls_back_creation
run_exact_ignored \
  pubsub::integration::auto_create_publish::auto_create_publish_preserves_collection_options_precondition
run_exact_ignored \
  pubsub::integration::access_policy::concurrent_config_updates_use_a_locked_expected_snapshot
run_exact_ignored \
  pubsub::integration::access_policy::removing_a_whitelisted_member_ends_its_subscriptions
run_exact_ignored \
  pubsub::integration::access_policy::closing_an_open_node_to_a_whitelist_ends_outside_subscriptions
run_exact_ignored \
  pubsub::integration::digest_lease::lease_expiry_is_evaluated_after_a_graph_lock_wait
run_exact_ignored \
  pubsub::integration::access_policy::prohibited_affiliation_wins_atomically_over_owner_subscription_batch
run_exact_ignored \
  pubsub::integration::collection_graph::multi_parent_create_emits_one_recursive_audience_snapshot
run_exact_ignored \
  pubsub::integration::collection_graph::repeated_associate_is_idempotent_after_a_graph_lock_wait
run_exact_ignored \
  pubsub::integration::collection_graph::collection_edges_require_child_ownership_and_legacy_edges_do_not_disclose
run_exact_ignored \
  pubsub::integration::collection_graph::collection_edge_insert_linearizes_after_child_owner_revocation
run_exact_ignored \
  pubsub::integration::subscription_lock_wait::subscription_and_option_retries_do_not_emit_transitions_after_lock_wait
run_exact_ignored \
  pubsub::integration::subscription_lock_wait::subscription_options_recheck_node_policy_after_lock_wait
run_exact_ignored \
  pubsub::integration::subscription_lock_wait::subscribe_options_recheck_remote_show_values_after_lock_wait
run_exact_ignored \
  pubsub::integration::subscription_command::disjoint_option_patches_both_survive_concurrent_updates
run_exact_ignored \
  pubsub::integration::subscription_command::subscribe_fast_paths_are_decided_under_the_lock
run_exact_ignored \
  pubsub::integration::subscription_command::unsubscribe_without_subid_removes_the_replacement_row
run_exact_ignored \
  pubsub::integration::subscription_command::stale_echoed_subid_is_rejected_after_lock_wait
run_exact_ignored \
  pubsub::integration::subscription_command::lease_expiry_is_evaluated_after_subscribe_lock_wait
run_exact_ignored \
  pubsub::integration::subscription_command::subscribe_sees_affiliation_and_access_model_change_atomically
run_exact_ignored \
  pubsub::integration::subscription_command::subscribe_to_a_full_node_is_a_limit_outcome
run_exact_ignored \
  pubsub::integration::bookmarks::bookmarks2_outbox_uses_locked_item_diff_after_lock_wait
run_exact_ignored \
  pubsub::integration::bookmarks::legacy_bookmark_commit_conflict_is_atomic_and_success_uses_locked_diff
run_exact_ignored \
  pubsub::integration::pep_policy_lock::pep_explicit_options_are_checked_against_the_locked_node
run_exact_ignored \
  pubsub::integration::pep_incarnation::a_recreated_local_account_inherits_no_explicit_subscription
run_exact_ignored \
  pubsub::integration::pep_incarnation::rows_from_before_the_binding_count_only_for_the_account_that_made_them
run_exact_ignored \
  pubsub::integration::pep_replay::pep_replay_page_reads_owner_facts_from_one_snapshot
run_exact_ignored \
  pubsub::integration::pep_replay::pep_replay_dedups_explicit_and_automatic_in_one_snapshot
run_exact_ignored \
  pubsub::integration::pep_replay::pep_replay_page_succeeds_on_read_only_connections
run_exact_ignored \
  pubsub::integration::pep_snapshot::item_read_never_combines_revoked_access_with_a_new_publication
run_exact_ignored \
  pubsub::integration::pep_snapshot::node_discovery_cannot_pair_the_old_open_model_with_a_new_unblock
run_exact_ignored \
  pubsub::integration::pep_snapshot::owner_subscriptions_do_not_return_empty_for_a_concurrently_deleted_node
run_exact_ignored \
  pubsub::integration::pep_snapshot::account_discovery_keeps_candidates_and_visibility_in_one_snapshot
run_exact_ignored \
  pubsub::integration::pep_snapshot::create_rechecks_owner_enablement_and_generation_after_the_advisory_wait
run_exact_ignored \
  pubsub::integration::pep_snapshot::pep_snapshot_queries_succeed_on_a_read_only_connection
run_exact_ignored \
  pubsub::integration::pep_snapshot::an_item_read_returns_the_newest_items_that_fit_the_byte_limit
run_exact_ignored \
  pep_roster::integration_tests::pep_node_subscription_and_item_transitions_are_atomic northstar-workflows
run_exact_ignored \
  vcard::tests::avatar_conversion_is_atomic_across_pep_and_vcard northstar-pubsub-postgres
run_exact_ignored \
  vcard::tests::converted_avatar_uses_the_exact_locked_pep_subscription_snapshot northstar-pubsub-postgres
run_exact_ignored \
  private::tests::private_xml_batch_and_account_quota_are_atomic northstar-pubsub-postgres
run_exact_ignored \
  private::tests::private_xml_read_batch_sees_one_revision_during_set northstar-pubsub-postgres
run_exact_ignored \
  private::tests::private_xml_read_batch_shares_the_legacy_bookmark_revision northstar-pubsub-postgres
run_exact_ignored \
  private::tests::private_xml_set_rejects_authority_lost_while_waiting_for_the_account_lock northstar-pubsub-postgres
run_exact_ignored \
  private::tests::private_xml_read_batch_succeeds_on_a_read_only_connection northstar-pubsub-postgres

run_exact_ignored \
  profile::tests::profile_publish_uses_exact_subscribe_and_block_snapshot northstar-workflows
run_exact_ignored \
  profile::tests::first_profile_publish_snapshots_roster_privacy_and_rolls_back_atomically northstar-workflows
run_exact_ignored \
  profile::tests::legacy_and_metadata_race_never_restores_a_stale_vcard_baseline northstar-workflows
run_exact_ignored \
  profile::tests::deleted_account_incarnation_and_corrupt_vcard_fail_closed northstar-workflows

run_exact_ignored \
  pubsub_repository::service_tests::same_owner_advisory_contention_does_not_exhaust_the_shared_pool northstar-workflows
run_exact_ignored \
  pubsub_repository::service_tests::paused_pep_delivery_rechecks_block_privacy_disable_and_sensitive_acl northstar-workflows
run_exact_ignored \
  pubsub_repository::service_tests::committed_pep_publish_audience_excludes_a_late_subscriber northstar-workflows
run_exact_ignored \
  pubsub_repository::service_tests::committed_causal_pep_delivers_after_acl_revocation_but_acks_live_denials northstar-workflows
run_exact_ignored \
  pubsub_repository::service_tests::committed_sensitive_pep_publish_is_ack_dropped_after_acl_revocation northstar-workflows
run_exact_ignored \
  pubsub_repository::service_tests::pep_publish_audience_is_linearizable_with_every_revocation_input northstar-workflows
run_exact_ignored \
  pubsub_repository::service_tests::pep_subscription_admission_is_linearizable_and_principal_scoped northstar-workflows
