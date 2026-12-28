#!/usr/bin/env bash
# Repository conformance database suite: the ignored northstar-db-it tests that
# hold PostgreSQL adapters to the lock order, snapshot, receipt and rollback
# behaviour their application ports promise. Each test runs alone in a fresh
# random schema owned by an isolated ordinary role (when the control identity
# is privileged), so no test observes another's rows, and the schema and role
# must be gone afterwards.
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
test_database="${XMPP_TEST_DATABASE:-xmpp_test}"
if [[ "$test_database" != "xmpp_test" ]]; then
  echo "repository conformance tests are restricted to the dedicated xmpp_test database" >&2
  exit 2
fi

conformance_tests=(
  abuse::admission_conformance::admission_scopes_and_finalization_facts_match_independent_committed_rows
  abuse::admission_conformance::guard_only_receipts_and_actor_contention_keep_reservation_authority_separate
  abuse::report_capabilities::abuse_report_evidence_is_derived_from_the_reporters_own_visible_archive
  abuse::report_capabilities::abuse_appeals_and_moderation_follow_the_case_rules_and_audit_every_attempt
  abuse::report_capabilities::abuse_report_locks_and_the_evidence_barrier_follow_their_callers
  abuse::report_capabilities::abuse_moderation_purge_and_appeals_wait_for_each_others_report_lock
  abuse::report_capabilities::abuse_reports_and_appeals_need_the_actors_own_api_session
  abuse::challenge_capabilities::abuse_actor_states_are_written_only_under_their_gate_and_never_wound_back
  abuse::challenge_capabilities::abuse_actor_state_contention_is_a_retryable_busy_outcome_not_a_wait
  abuse::challenge_capabilities::abuse_actor_state_removed_by_cleanup_starts_empty_again
  abuse::challenge_capabilities::abuse_challenge_issue_limits_are_checked_under_the_capacity_lock
  abuse::challenge_capabilities::abuse_challenges_are_stored_whole_and_consumed_once
  abuse::challenge_capabilities::abuse_moderation_purge_selects_decided_reports_and_keeps_the_30_day_floor
  abuse::admission_capabilities::abuse_admissions_are_reserved_reclaimed_and_accepted_only_under_their_key_lock
  abuse::admission_capabilities::abuse_admission_account_and_shard_limits_are_enforced_by_the_capability
  abuse::admission_capabilities::abuse_admission_expiry_drops_rows_and_releases_their_shard_slots
  abuse::admission_capabilities::abuse_admission_key_lock_waits_for_the_holder_and_then_sees_its_row
  abuse::admission_capabilities::abuse_admission_account_count_is_serialized_across_concurrent_reservations
  abuse::key_capabilities::abuse_key_capabilities_walk_bootstrap_overlap_and_retirement_with_null_and_false
  abuse::key_capabilities::abuse_key_transition_waits_for_the_deployment_lock_and_then_sees_its_outcome
  abuse::key_capabilities::abuse_key_concurrent_bootstraps_establish_exactly_one_authority
  operations::audit_log_capabilities::audit_log_append_writes_one_row_and_returns_null_for_invalid_input
  operations::audit_log_capabilities::audit_log_append_and_the_export_barrier_wait_for_each_other
  operations::audit_log_capabilities::audit_log_concurrent_appends_each_write_exactly_one_row
  archive::mam_guard_conformance::cancelled_mam_lock_wait_and_dropped_guard_close_the_original_backend
  auth::account_repository_registration_guard::conformance::account_repository_recovery_preserves_claim_tokens_and_commits_retry_backoff
  auth::account_repository_registration_guard::conformance::guarded_account_mutations_commit_denial_without_password_or_deletion_effects
  auth::account_repository_registration_guard::conformance::guarded_password_and_deletion_restore_proof_on_stale_generation_and_consume_it_with_the_mutation
  auth::account_repository_registration_guard::conformance::registration_commits_one_reservation_before_guard_and_rejects_before_password_preparation
  auth::account_repository_registration_guard::lifecycle_floors::a_pending_deletion_cannot_be_reenabled_by_either_administrator_transport
  auth::account_repository_registration_guard::lifecycle_floors::break_glass_promotes_only_an_enabled_account_and_revokes_its_sessions
  auth::account_repository_registration_guard::lifecycle_floors::break_glass_resets_a_password_and_revokes_the_sessions
  auth::account_repository_registration_guard::lifecycle_floors::the_last_enabled_administrator_cannot_remove_itself_and_keeps_its_proof
  auth::publication_conformance::credential_generation_and_stage_observations_match_durable_rows
  auth::publication_conformance::credential_publication_observes_commit_and_both_refusal_rollbacks
  auth::publication_conformance::unbound_credential_receipts_follow_commit_and_preserve_explicit_refusal_sites
  auth::recovery_poll_conformance::recovery_poll_statement_timeout_rolls_back_and_does_not_leak_to_the_pool
  message::offline_admission_capabilities::an_identity_is_admitted_once_for_a_message_spooled_to_its_recipient
  message::offline_admission_capabilities::only_expired_admissions_without_a_spooled_message_are_removed
  message::offline_admission_capabilities::a_recipient_and_a_capacity_shard_are_bounded
  message::offline_admission_capabilities::the_admission_capabilities_refuse_malformed_requests
  message::offline_message_capabilities::offline_message_claims_move_only_under_their_exact_owner
  message::offline_message_capabilities::offline_message_capabilities_refuse_malformed_requests
  message::offline_message_capabilities::offline_queue_keeps_room_for_contacts
  message::offline_message_capabilities::offline_clear_and_share_barriers_act_only_for_an_enabled_administrator
  message::offline_message_capabilities::offline_retention_never_deletes_rows_from_the_last_day
  message::personal_admission_capabilities::an_identity_is_admitted_once_and_a_replay_returns_the_stored_row
  message::personal_admission_capabilities::only_the_exact_legacy_digest_upgrades_an_admission
  message::personal_admission_capabilities::an_account_releases_its_admissions_only_inside_its_deletion
  message::personal_admission_capabilities::retention_expires_only_detached_admissions_past_the_replay_grace
  message::personal_archive_capabilities::personal_archive_display_replaces_only_its_exact_unchanged_original
  message::personal_archive_capabilities::personal_archive_capabilities_refuse_malformed_requests
  message::personal_archive_capabilities::personal_archive_retention_never_deletes_rows_from_the_last_day
  message::retraction_conformance::keyed_owner_evidence_survives_archive_removal_and_fences_key_retirement
  operations::control_conformance::control_reads_keep_the_reserved_backend_under_pool_exhaustion
  operations::control_conformance::runtime_control_reservation_holds_one_pinned_backend
  operations::read_conformance::federation_replacement_returns_the_cache_image_committed_with_the_exact_command
  operations::read_conformance::sensitive_reads_recheck_changed_actors_and_hold_authority_through_the_projection
  operations::service_message_capabilities::only_a_current_enabled_account_leases_each_message_once
  operations::service_message_capabilities::a_delivery_completes_only_under_its_exact_claim
  operations::service_message_capabilities::a_claim_purges_only_old_message_of_the_day_deliveries
  room::cluster_conformance::cluster_settlement_rejects_the_old_claim_and_preserves_the_replacement
  room::cluster_conformance::preclaim_adapter_expires_occupancies_and_dead_letters_with_original_limits
  room::cluster_muc_render_capacity::capacity_refusal_rolls_back_the_whole_multi_event_transaction
  room::cluster_muc_render_capacity::delayed_event_hides_a_real_jid_when_the_recipient_is_demoted
  room::cluster_muc_render_capacity::delayed_event_hides_a_real_jid_when_whois_turns_anonymous
  room::cluster_muc_render_capacity::delayed_event_keeps_the_committed_hiding_when_policy_relaxes
  room::cluster_muc_render_capacity::legacy_pending_event_without_render_facts_hides_real_jids
  room::cluster_muc_render_capacity::multi_event_transaction_locks_capacity_shards_in_ascending_order
  room::cluster_muc_render_capacity::ordinal_reservation_rejects_a_replaced_claim
  room::discussion_conformance::discussion_receipts_preserve_all_stored_and_replay_commit_exits
  room::foreground_conformance::foreground_receipts_bind_durable_projection_and_authenticate_replay_after_rollback
  room::cluster_muc_outbox_capabilities::cluster_muc_operation_requires_an_allocated_event_of_the_live_incarnation
  room::cluster_muc_outbox_capabilities::cluster_muc_outbox_enqueue_binds_digest_shard_and_operation
  room::cluster_muc_outbox_capabilities::cluster_muc_outbox_settlement_requires_the_live_claim
  room::cluster_muc_occupancy_capabilities::cluster_muc_join_requires_durable_authority_and_an_allocated_epoch
  room::cluster_muc_occupancy_capabilities::cluster_muc_occupancy_leases_and_transitions_stay_with_the_exact_owner
  room::cluster_muc_occupancy_capabilities::cluster_muc_occupancy_authority_follows_durable_rows_and_the_journal
  room::cluster_muc_occupancy_capabilities::cluster_muc_join_waits_for_a_concurrent_join_of_the_same_room
  room::cluster_muc_occupancy_capabilities::cluster_muc_configuration_revokes_an_outcast_or_unaffiliated_occupant
  room::mix_channel_capabilities::mix_channel_capabilities_refuse_malformed_foreign_and_stale_changes
  room::mix_channel_capabilities::mix_invitations_bind_their_invitee_and_are_spent_once
  room::mix_channel_capabilities::mix_frozen_channel_admits_nobody_new_until_a_local_administrator_reassigns_it
  room::mix_channel_capabilities::mix_channel_create_waits_for_a_concurrent_create_by_the_same_creator
  room::mix_channel_capabilities::mix_channel_configure_waits_for_a_concurrent_change_or_shared_lock
  room::mix_channel_capabilities::mix_access_lists_and_open_invitations_have_a_limit
  room::mix_channel_capabilities::mix_participants_leave_invitations_to_the_owner
  room::mix_participant_capabilities::mix_participant_capabilities_refuse_malformed_banned_and_foreign_changes
  room::mix_participant_capabilities::mix_channel_configure_fails_when_a_checked_owner_account_disappears
  room::mix_participant_capabilities::mix_participant_join_waits_for_a_concurrent_join_before_counting
  room::mix_participant_capabilities::mix_nick_changes_wait_for_the_channel_and_nick_locks
  room::mix_actor_binding::mix_channel_changes_need_a_live_stream_of_the_actor
  room::mix_actor_binding::mix_participant_changes_need_the_participants_own_stream
  room::mix_actor_binding::mix_pam_changes_need_the_accounts_own_stream
  room::mix_event_capabilities::mix_event_capabilities_refuse_malformed_foreign_and_unauthorised_changes
  room::mix_event_capabilities::mix_nick_changes_honour_registered_nicks
  room::mix_event_capabilities::mix_event_writes_wait_for_the_channel_and_nick_locks
  room::mix_delivery_queue_capabilities::mix_delivery_queue_capabilities_refuse_malformed_input
  room::mix_delivery_queue_capabilities::mix_delivery_events_sequences_and_dead_letters_follow_the_queue
  room::mix_delivery_queue_capabilities::mix_cluster_fences_follow_the_recipient_lease
  room::mix_delivery_queue_capabilities::mix_delivery_capacity_reserve_counts_under_the_admission_fence
  room::mix_delivery_queue_capabilities::mix_cluster_fence_consume_waits_for_the_fence_row_lock
  room::mix_replay_capabilities::mix_replay_capabilities_refuse_malformed_input
  room::mix_replay_capabilities::mix_business_intents_replay_the_first_commitment
  room::mix_replay_capabilities::mix_business_intent_admission_waits_for_the_uncommitted_commitment
  room::mix_replay_capabilities::mix_federated_iq_results_replay_under_the_key_lock
  room::mix_replay_capabilities::mix_federated_iq_result_insert_waits_for_the_key_lock
  room::mix_replay_capabilities::mix_source_retraction_record_requires_both_exclusive_source_locks
  room::mix_pam_membership_capabilities::mix_pam_membership_capabilities_refuse_malformed_input
  room::mix_pam_membership_capabilities::mix_pam_remote_membership_follows_the_operation_journal
  room::mix_pam_membership_capabilities::mix_pam_hosted_membership_copies_the_participant
  room::mix_pam_membership_capabilities::mix_pam_concurrent_joins_admit_one_pending_request
  room::mix_pam_membership_capabilities::mix_pam_begin_leave_waits_for_the_membership_row_lock
  room::mix_pam_operation_capabilities::mix_pam_operation_capabilities_refuse_malformed_input
  room::mix_pam_operation_capabilities::mix_pam_operation_finishes_only_after_its_membership_resolves
  room::mix_pam_operation_capabilities::mix_pam_operation_enters_reconciliation_only_after_its_deadline
  room::mix_pam_operation_capabilities::mix_pam_result_delivery_counts_from_the_stored_attempts
  room::mix_pam_operation_capabilities::mix_pam_concurrent_claims_lease_each_result_once
  room::mix_pam_operation_capabilities::mix_pam_finish_waits_for_the_operation_row_lock
  pubsub::pep_capabilities::pep_items_follow_the_node_configuration_of_an_enabled_owner
  pubsub::pep_capabilities::pep_subscriptions_bind_only_the_matching_enabled_account
  pubsub::pep_capabilities::pep_roster_cancellation_removes_only_subscriptions_the_roster_no_longer_grants
  pubsub::pep_capabilities::pep_subscription_insert_waits_for_a_concurrent_insert_into_the_same_node
  pubsub::pep_capabilities::pep_one_remote_domain_takes_a_quarter_of_the_places
  pubsub::actor_binding::pep_owner_changes_need_a_live_stream_of_the_owner
  pubsub::actor_binding::pep_subscriptions_are_changed_by_their_owner_or_subscriber_only
  pubsub::actor_binding::pubsub_hosted_actors_need_a_live_stream_of_their_bare_jid
  pubsub::actor_binding::pubsub_actor_checks_fail_closed_without_a_hosted_domain
  pubsub::profile_storage_capabilities::profile_storage_capabilities_check_the_batch_the_budget_and_the_owner
  pubsub::profile_storage_capabilities::private_xml_stores_serialize_on_the_owner_row_for_the_budget
  pubsub::profile_storage_capabilities::vcard_stores_wait_for_the_owner_and_the_locked_vcard
  pubsub::pubsub_outbox_capabilities::pubsub_outbox_capabilities_check_identity_capacity_and_tokens
  pubsub::pubsub_outbox_capabilities::pubsub_outbox_enqueues_serialize_on_the_shard_capacity_row
  pubsub::pubsub_outbox_capabilities::pubsub_outbox_claims_skip_locked_rows_and_fence_their_token
  pubsub::pubsub_outbox_capabilities::pubsub_outbox_claims_give_a_delivery_to_one_worker
  pubsub::pubsub_outbox_capabilities::pubsub_outbox_gives_each_publisher_a_share
  pubsub::pubsub_outbox_capabilities::pubsub_outbox_charges_a_subscriber_for_what_it_causes
  pubsub::pubsub_outbox_capabilities::pubsub_outbox_leaves_half_of_the_capacity_to_pep
  pubsub::pubsub_outbox_capabilities::pubsub_outbox_takes_one_publish_to_a_full_node
  pubsub::pubsub_outbox_capabilities::pubsub_outbox_gives_one_share_to_each_other_server
  pubsub::pubsub_outbox_capabilities::pubsub_outbox_counters_stay_right_under_concurrency
  pubsub::pubsub_outbox_capabilities::pubsub_outbox_shards_lock_holds_the_shards_of_a_batch
  operations::s2s_outbox_capabilities::s2s_outbox_capabilities_check_admission_generation_and_tokens
  operations::s2s_outbox_capabilities::s2s_outbox_admissions_serialize_on_the_generation_fence
  operations::s2s_outbox_capabilities::s2s_outbox_claims_skip_locked_rows_and_expiry_respects_live_leases
  operations::legal_hold_retention_capabilities::user_retention_policy_is_owner_or_admin_and_an_owner_never_extends_it
  operations::legal_hold_retention_capabilities::legal_hold_create_is_admin_only_and_writes_every_target_or_none
  operations::legal_hold_retention_capabilities::user_retention_policy_apply_waits_for_a_concurrent_change_of_the_same_account
  operations::legal_hold_retention_capabilities::legal_hold_create_waits_for_a_locked_target_and_the_scope_barrier
  operations::legal_hold_retention_capabilities::legal_hold_create_with_one_request_id_has_one_winner
  operations::governance_export_lease_capabilities::export_leases_open_only_for_an_admin_and_only_their_opener_locks_or_completes_them
  operations::governance_export_lease_capabilities::export_lease_open_waits_for_an_uncommitted_archive_or_audit_writer
  operations::governance_export_lease_capabilities::export_lease_completion_has_one_winner
  operations::governance_export_lease_capabilities::user_retention_policy_owner_waits_for_an_admin_setting_the_first_policy
  operations::admin_session_binding::admin_capabilities_refuse_a_forged_foreign_or_expired_bearer
  operations::admin_session_binding::concurrent_revocation_waits_for_or_refuses_an_admin_capability
  operations::admin_session_binding_rest::remaining_rest_admin_capabilities_refuse_a_forged_foreign_or_expired_bearer
  operations::admin_session_binding_rest::concurrent_logout_waits_for_or_refuses_the_remaining_rest_capabilities
  operations::owner_session_binding::owner_capabilities_refuse_a_forged_digest_foreign_or_expired_bearer
  operations::owner_session_binding::concurrent_logout_waits_for_or_refuses_the_owner_capabilities
  operations::operation_actor_binding::journal_enqueue_and_cancel_refuse_a_forged_foreign_or_expired_bearer
  operations::operation_actor_binding::concurrent_logout_waits_for_or_refuses_a_journal_enqueue
  roster::roster_capabilities::roster_capabilities_bump_the_version_and_journal_every_change
  roster::roster_capabilities::presence_requests_require_enabled_accounts_and_federated_caps_hold
  roster::roster_capabilities::roster_additions_serialize_on_the_owner_row_for_the_limit
  roster::roster_capabilities::federated_admissions_wait_for_a_concurrent_admission_to_the_recipient
  roster::roster_capabilities::the_roster_log_of_one_account_stays_below_its_size_limit
  roster::blocklist_capabilities::blocklist_capabilities_journal_every_change_and_hold_the_quota
  roster::blocklist_capabilities::blocklist_blocks_serialize_on_the_owner_row_for_the_quota
  roster::blocklist_capabilities::blocklist_changes_wait_for_the_block_policy_lock
  roster::privacy_capabilities::privacy_capabilities_hold_the_list_quota_and_keep_selected_lists
  roster::privacy_capabilities::privacy_list_replacements_serialize_on_the_owner_row_for_the_quota
  roster::privacy_capabilities::privacy_selections_wait_for_the_owner_lock_and_are_not_renewed_after_expiry
  operations::api_idempotency_capabilities::idempotency_capabilities_reject_bad_input_and_fence_writes_on_the_lease_token
  operations::api_idempotency_capabilities::admission_counts_and_inserts_under_the_capacity_lock_it_holds_until_commit
  operations::api_idempotency_capabilities::idempotency_completion_waits_for_a_racing_completion_and_has_one_winner
  operations::api_idempotency_capabilities::admission_and_cleanup_skip_records_another_transaction_holds
  operations::api_operation_capabilities::operation_capabilities_reject_bad_input_and_fence_writes_on_the_lease_token
  operations::api_operation_capabilities::operation_claim_has_one_winner_and_skips_a_held_operation_without_waiting
  operations::api_operation_capabilities::operation_reconciliation_waits_on_the_operation_lock_and_has_one_winner
  operations::api_operation_capabilities::revocation_skips_an_operation_another_transaction_holds
  operations::admin_runtime_setting_capabilities::runtime_settings_change_only_for_an_enabled_current_administrator_with_an_audit_row
  operations::admin_runtime_setting_capabilities::runtime_setting_change_waits_on_the_per_setting_lock
  operations::cluster_authority_capabilities::key_generations_change_only_by_prepare_activate_and_retire
  operations::cluster_authority_capabilities::node_instance_leases_are_never_taken_over_while_live_and_always_leave_history
  operations::cluster_authority_capabilities::claims_and_rotation_wait_on_the_cluster_key_authority_lock_and_fences
  operations::deployment_capacity_capabilities::capacity_reconcile_owns_the_epoch_rules_usage_checks_and_repair
  operations::deployment_capacity_capabilities::capacity_reconcile_counts_under_the_same_table_lock_as_runtime_creates
  pubsub::node_capabilities::pubsub_node_create_rejects_bad_input_and_enforces_the_node_quota
  pubsub::node_capabilities::pubsub_node_create_waits_for_the_creator_node_quota_lock
  pubsub::node_capabilities::pubsub_items_follow_the_node_limits_and_the_publisher_authority
  pubsub::node_capabilities::pubsub_items_publish_waits_for_the_creator_storage_quota_lock
  pubsub::node_capabilities::pubsub_collection_edges_follow_ownership_and_the_child_limit
  pubsub::node_capabilities::pubsub_collection_edge_insert_waits_for_the_collection_graph_lock
  pubsub::node_capabilities::pubsub_node_owner_operations_refuse_other_requesters
  pubsub::subscription_capabilities::pubsub_subscribe_counts_every_resource_and_subscribes_only_the_requester
  pubsub::subscription_capabilities::pubsub_subscribe_waits_for_the_bare_jid_subscription_lock
  pubsub::subscription_capabilities::pubsub_subscribe_keeps_the_node_subscription_limit
  pubsub::subscription_capabilities::pubsub_subscribe_admits_one_of_two_concurrent_subscribers_for_the_last_place
  pubsub::subscription_capabilities::pubsub_pending_subscriptions_are_approved_only_by_an_owner
  pubsub::subscription_capabilities::pubsub_affiliations_keep_an_owner_and_purge_outcasts
  pubsub::subscription_capabilities::pubsub_owner_subscription_changes_keep_the_node_limit
  pubsub::subscription_capabilities::pubsub_owner_subscription_changes_wait_for_the_node_row_lock
  pubsub::subscription_capabilities::pubsub_an_owner_adds_only_their_own_subscriptions
  pubsub::subscription_capabilities::pubsub_one_remote_domain_takes_a_quarter_of_the_places
  pubsub::subscription_capabilities::pubsub_a_node_has_at_most_ten_thousand_affiliations
  pubsub::subscription_capabilities::pubsub_digest_queue_keeps_its_limits_under_the_recipient_lock
  pubsub::subscription_capabilities::pubsub_digest_release_and_acknowledge_touch_only_claimed_rows
  room::muc_capabilities::muc_affiliation_capabilities_keep_outcasts_out_and_refuse_malformed_requests
  room::muc_capabilities::muc_archive_retention_never_deletes_rows_from_the_last_day
  room::muc_capabilities::muc_archive_share_barrier_acts_only_for_an_enabled_administrator
  room::muc_capabilities::muc_destroy_intent_requires_a_pending_admin_operation_for_a_live_room
  room::muc_capabilities::muc_retention_policy_is_owner_or_admin_and_an_owner_never_extends_it
  room::muc_capabilities::muc_room_reservation_keeps_one_live_room_and_one_owner
  room::pam_conformance::pam_join_and_leave_lock_account_and_capacity_before_business_and_roll_back_both_projections
  room::producer_conformance::committed_reconciliation_survives_a_refused_message_producer
  room::producer_conformance::producers_and_wrappers_take_the_delivery_fence_before_business_rows
  room::producer_conformance::wrappers_preserve_original_presence_and_message_projections_after_the_fence
  room::transport_receipts::bosh_transfer_receipts_bind_clamped_inputs
  room::transport_receipts::mix_native_ack_receipts_distinguish_no_match
  room::worker_conformance::claim_row_and_byte_limits_bound_the_acknowledged_sql_allocation
  room::worker_conformance::settlement_receipt_waits_for_the_actual_commit_acknowledgment
  room::worker_conformance::worker_claim_and_settlement_receipts_match_committed_exact_fences
  room::worker_conformance::worker_renewal_and_archive_keep_exact_statement_and_commit_receipts
  roster::snapshot_conformance::roster_body_version_and_annotations_share_the_authorized_snapshot
  session::bosh_response_receipts::bosh_ack_receipts_count_committed_sources
  session::bosh_response_receipts::bosh_bind_receipts_match_exact_membership
  session::bosh_response_receipts::bosh_renew_receipts_validate_cached_membership
  session::credential_conformance::binding_credential_receipts_follow_commit_and_keep_reservation_and_fast_refusals
  session::credential_conformance::resume_credential_receipts_keep_activation_privacy_and_fast_rollback_sites
  session::native_receipts::native_ack_receipts_follow_commit
  session::replay_fencing::replay_replacement_preserves_other_resources_and_rejects_stale_tokens
  session::waiting_messages::only_messages_that_a_replay_could_claim_count_as_waiting
  session::waiting_messages::a_closed_connection_gives_up_only_what_it_holds
  session::replay_lease_capabilities::a_lease_is_taken_over_only_after_expiry_and_kept_by_its_exact_owner
  session::replay_lease_capabilities::the_lease_capabilities_refuse_malformed_requests
  session::sm_queue_capabilities::a_suspended_append_is_bounded_idempotent_and_advances_the_counter
  session::sm_queue_capabilities::a_queue_is_replaced_only_by_the_owning_connection_within_bounds
  session::sm_queue_capabilities::a_stanza_for_a_resource_joins_the_queue_of_its_suspended_stream
  session::sm_queue_capabilities::a_stranger_fills_only_a_part_of_the_queue
  session::sm_queue_capabilities::the_streams_of_an_account_include_those_on_their_way
  session::bosh_fence_capabilities::a_fence_is_bound_by_the_exact_claim_and_consumed_only_by_its_owner
  session::bosh_fence_capabilities::an_expired_fence_is_replaced_expired_or_released_but_never_renewed
  session::bosh_fence_capabilities::the_fence_capabilities_refuse_malformed_requests
  session::sm_receipts::sm_checkpoint_receipts_preserve_atomic_queue
  session::sm_receipts::unpersisted_sm_ack_receipts_bind_the_batch
  time_codec::northstar_time_and_chrono_store_and_read_identical_postgres_timestamps_and_dates
)

# CI runs the list as four partitions so that none outgrows its suite
# deadline on a slow runner: `pubsub`, `room`, `session` (session, roster,
# archive and time_codec tests) and `core` (everything else). `all`, the
# default, runs the whole list locally.
partition="${NORTHSTAR_REPOSITORY_CONFORMANCE_PARTITION:-all}"
case "$partition" in
  all|core|pubsub|room|session) ;;
  *)
    echo "NORTHSTAR_REPOSITORY_CONFORMANCE_PARTITION must be all, core, pubsub, room or session" >&2
    exit 2
    ;;
esac
selected_tests=()
for test_name in "${conformance_tests[@]}"; do
  case "${test_name%%::*}" in
    pubsub|room) test_partition="${test_name%%::*}" ;;
    roster|session|archive|time_codec) test_partition=session ;;
    *) test_partition=core ;;
  esac
  if [[ "$partition" == all || "$partition" == "$test_partition" ]]; then
    selected_tests+=("$test_name")
  fi
done
if (( ${#selected_tests[@]} == 0 )); then
  echo "repository conformance partition $partition selected no tests" >&2
  exit 2
fi

control_psql() {
  PGPASSWORD=xmpp-test-password psql \
    --host 127.0.0.1 --username xmpp_test --dbname "$test_database" \
    --set ON_ERROR_STOP=1 "$@"
}

test_schema=""
test_role=""
created=0
role_created=0
cleanup() {
  if [[ "$created" == "1" ]]; then
    control_psql --command "DROP SCHEMA IF EXISTS \"$test_schema\" CASCADE" >/dev/null
    created=0
  fi
  if [[ "$role_created" == "1" ]]; then
    control_psql --command "DROP ROLE \"$test_role\"" >/dev/null
    role_created=0
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

control_is_superuser="$(control_psql --tuples-only --no-align \
  --command 'SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname=current_user')"
if [[ "$control_is_superuser" != "t" && "$control_is_superuser" != "f" ]]; then
  echo 'could not determine repository conformance fixture control privileges' >&2
  exit 2
fi

cd "$project_dir"
if [[ "${XMPP_TEST_SYSTEM_TOOLCHAIN:-false}" != "true" ]]; then
  export PATH="$project_dir/.cargo-linux:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
  export RUSTUP_HOME="$project_dir/.rustup-linux"
  export CARGO_HOME="$project_dir/.cargo-local"
  export CARGO_TARGET_DIR="$project_dir/target-wsl"
fi

for test_name in "${selected_tests[@]}"; do
  random_suffix="$(tr -d '-' </proc/sys/kernel/random/uuid)"
  test_schema="northstar_conformance_it_$random_suffix"
  test_role="northstar_conformance_role_$random_suffix"
  if [[ ! "$test_schema" =~ ^northstar_conformance_it_[a-f0-9]{32}$ ]]; then
    echo "refusing unsafe or non-random schema: $test_schema" >&2
    exit 2
  fi
  if [[ "$(control_psql --tuples-only --no-align \
    --command "SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='$test_schema')")" == "t" ]]; then
    echo "refusing to reuse existing PostgreSQL schema: $test_schema" >&2
    exit 2
  fi
  unset TEST_DATABASE_ROLE
  if [[ "$control_is_superuser" == "t" ]]; then
    # The Docker control identity is privileged; the adapters must execute as
    # an isolated ordinary owner, including after a pool reconnect.
    control_psql --command "CREATE ROLE \"$test_role\" NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS" >/dev/null
    role_created=1
    control_psql --command "CREATE SCHEMA \"$test_schema\" AUTHORIZATION \"$test_role\"" >/dev/null
    export TEST_DATABASE_ROLE="$test_role"
  else
    control_psql --command "CREATE SCHEMA \"$test_schema\"" >/dev/null
  fi
  created=1
  export TEST_DATABASE_URL="postgres://xmpp_test:xmpp-test-password@127.0.0.1:${PGPORT:-5432}/$test_database?options=-csearch_path%3D$test_schema"
  export TEST_DATABASE_SCHEMA="$test_schema"
  test_output="$(cargo test --locked --offline -p northstar-db-it "$test_name" \
    -- --ignored --exact --nocapture --test-threads=1 2>&1)" || {
    printf '%s\n' "$test_output"
    exit 1
  }
  printf '%s\n' "$test_output"
  if ! grep -Eq 'test result: ok\. 1 passed; 0 failed' <<<"$test_output"; then
    echo "expected exactly one repository conformance test: $test_name" >&2
    exit 1
  fi
  cleanup
  if [[ "$(control_psql --tuples-only --no-align \
    --command "SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='$test_schema')")" != "f" ]]; then
    echo "isolated repository conformance schema was not removed: $test_schema" >&2
    exit 1
  fi
  if [[ "$control_is_superuser" == "t" && "$(control_psql --tuples-only --no-align \
    --command "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='$test_role')")" != "f" ]]; then
    echo "isolated repository conformance role was not removed: $test_role" >&2
    exit 1
  fi
done
trap - EXIT
echo "repository conformance ($partition): ${#selected_tests[@]} of ${#conformance_tests[@]} PostgreSQL adapter tests passed"
