#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
test_database="${XMPP_TEST_DATABASE:-xmpp_test}"
random_suffix="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
test_schema="${XMPP_TEST_SCHEMA:-northstar_muc_it_$random_suffix}"

if [[ "$test_database" != "xmpp_test" ]]; then
  echo "refusing to run MUC tests outside the disposable xmpp_test database" >&2
  exit 2
fi
if [[ ! "$test_schema" =~ ^northstar_muc_it_[a-f0-9]{32}$ ]] ||
   (( ${#test_schema} > 63 )); then
  echo "refusing unsafe or non-random XMPP_TEST_SCHEMA: $test_schema" >&2
  exit 2
fi

database_args=(--host 127.0.0.1 --username xmpp_test --dbname xmpp_test)
creation_authorized=0
umask 077
schema_log="$(mktemp --tmpdir="${TMPDIR:-/tmp}" northstar-muc-created-schemas.XXXXXXXX)"
if [[ ! -f "$schema_log" || -L "$schema_log" ]]; then
  echo "failed to create a private regular schema recovery log" >&2
  exit 2
fi
chmod 600 "$schema_log"
export XMPP_TEST_CREATED_SCHEMA_LOG="$schema_log"
outer_schema_token="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
if (( ${#outer_schema_token} != 32 )) ||
   [[ ! "$outer_schema_token" =~ ^[a-f0-9]{32}$ ]]; then
  echo "failed to generate an outer MUC schema ownership token" >&2
  exit 2
fi

valid_internal_schema() {
  local candidate="$1"
  if (( ${#candidate} == 51 )) &&
     [[ "$candidate" =~ ^muc_lifecycle_test_[a-f0-9]{32}$ ]]; then
    return 0
  fi
  if (( ${#candidate} == 48 )) &&
     [[ "$candidate" =~ ^muc_invite_test_[a-f0-9]{32}$ ]]; then
    return 0
  fi
  if (( ${#candidate} == 48 )) &&
     [[ "$candidate" =~ ^muc_remote_test_[a-f0-9]{32}$ ]]; then
    return 0
  fi
  if (( ${#candidate} == 49 )) &&
     [[ "$candidate" =~ ^muc_history_test_[a-f0-9]{32}$ ]]; then
    return 0
  fi
  if (( ${#candidate} == 46 )) &&
     [[ "$candidate" =~ ^muc_nick_test_[a-f0-9]{32}$ ]]; then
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
        echo "refusing unsafe entry from MUC recovery log" >&2
        cleanup_failed=1
        continue
      fi
      drop_and_verify_schema \
        "$registered_schema" "isolated internal MUC" "$registered_token" || cleanup_failed=1
    done < "$schema_log"
  else
    echo "private MUC schema recovery log disappeared or became unsafe: $schema_log" >&2
    cleanup_failed=1
  fi
  if [[ "$creation_authorized" == 1 ]]; then
    if (( ${#test_schema} != 49 )) ||
       [[ ! "$test_schema" =~ ^northstar_muc_it_[a-f0-9]{32}$ ]]; then
      echo "refusing unsafe outer MUC schema during cleanup: $test_schema" >&2
      cleanup_failed=1
    else
      drop_and_verify_schema \
        "$test_schema" "isolated outer MUC" "$outer_schema_token" || cleanup_failed=1
    fi
  fi
  if [[ "$cleanup_failed" == 0 ]]; then
    if ! rm -f -- "$schema_log"; then
      echo "failed to remove the private MUC schema recovery log: $schema_log" >&2
      cleanup_failed=1
    fi
  fi
  if [[ "$cleanup_failed" == 1 ]]; then
    if [[ -f "$schema_log" && ! -L "$schema_log" ]]; then
      echo "MUC schema recovery log retained for manual recovery: $schema_log" >&2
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
cargo test --locked --offline -p northstar-db-it \
  room::muc_actor_binding::muc_actors_need_their_own_live_stream_credential \
  -- --ignored --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_actor_binding::muc_changes_need_a_proven_actor_with_the_privilege \
  -- --ignored --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::hosted_domain_fold::hosted_spellings_need_the_hosted_accounts_own_credential \
  -- --ignored --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::hosted_domain_fold::remote_actor_branches_all_ask_the_hosted_domain_fold \
  -- --ignored --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::hosted_domain_fold::listed_domain_code_points_are_unchanged_by_idna \
  -- --ignored --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::peer_credentials::remote_actors_need_the_credential_of_the_connection_that_verified_them \
  -- --ignored --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::peer_credentials::the_hosted_domain_is_never_a_peer_domain \
  -- --ignored --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::peer_credentials::peer_leases_renew_expire_and_are_reaped \
  -- --ignored --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::peer_credentials::components_prove_the_domains_they_handshook_or_bound \
  -- --ignored --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::peer_credentials::a_federated_room_needs_its_creators_peer_credential \
  -- --ignored --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::peer_credentials::remote_pubsub_pep_and_mix_actors_need_their_peer_credential \
  -- --ignored --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::remote_room_limits::one_remote_owner_creates_as_many_rooms_as_an_account \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::remote_room_limits::one_remote_domain_creates_a_tenth_of_the_rooms \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::remote_room_limits::remote_users_leave_half_of_the_rooms_to_local_users \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::remote_room_limits::concurrent_remote_creations_stay_within_the_limits \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::remote_room_limits::rooms_above_the_remote_limits_keep_working \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::groupchat_sequence::a_lost_groupchat_is_refilled_once_from_the_archive \
  -- --ignored --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::groupchat_sequence::groupchat_sequences_follow_commit_order_and_split_joins \
  -- --ignored --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::groupchat_sequence::groupchat_ledger_reads_are_bounded_and_rows_are_reaped \
  -- --ignored --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::private_outbox::a_lost_private_message_is_resent_until_its_target_acknowledges_it \
  -- --ignored --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::private_outbox::the_private_outbox_is_bounded_and_expired_rows_are_reaped \
  -- --ignored --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc::locked_room_configuration_is_atomic_restart_safe_and_bounded \
  -- --ignored --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc::durable_invitation_admission_is_atomic_under_injected_failures \
  -- --ignored --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc::history_identity_and_mutations_are_atomic_under_replay_and_failure \
  -- --ignored --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_logging_admission::local_and_federated_discussions_follow_locked_logging \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::cluster_muc::postgres_outbox_maintenance_is_atomic_and_snapshot_is_complete \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::cluster_muc::postgres_admin_batch_is_atomic_under_replay_and_failure \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::cluster_muc::federated_rebind_is_atomic_and_fences_the_old_connection \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::cluster_muc::clustered_admin_batch_outcast_clears_reserved_nicknames \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::cluster_muc::postgres_failure_fixture_covers_cluster_muc_authority \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  operations::operation_muc_destroy_repository::missing_exact_destroy_intent_rolls_back_without_audit_or_room_mutation \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_live_audience::discussion_audience_is_the_occupancy_at_admission \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_live_audience::retraction_audience_is_the_occupancy_at_admission \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_live_audience::account_deletion_then_groupchat_admission_completes_in_one_order \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_live_audience::groupchat_admission_then_account_deletion_completes_in_one_order \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_live_audience::retraction_and_account_deletion_take_user_before_room \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_live_audience::disabled_account_is_rejected_under_the_user_fence \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_live_audience::a_new_connection_of_the_same_full_jid_replaces_its_earlier_occupancy \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_live_audience::a_restarted_server_ends_the_occupancies_that_cannot_be_resumed \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_live_audience::a_restarted_server_takes_over_the_occupants_that_can_be_resumed \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_lifecycle_effects::occupied_locked_room_expiry_revokes_the_creator_and_returns_exact_effects \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_lifecycle_effects::expiry_effects_do_not_touch_a_replacement_room \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_lifecycle_effects::an_occupant_that_came_back_has_not_departed \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_lifecycle_effects::owner_cancel_returns_the_cancelled_incarnation_only \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_lifecycle_effects::temporary_room_cleanup_deletes_only_the_departed_incarnation \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_lifecycle_effects::a_temporary_room_that_nobody_comes_back_to_ends \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_lifecycle_effects::idle_locked_room_expiry_is_unchanged \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_read_snapshots::room_reads_do_not_write \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_read_snapshots::room_items_snapshot_binds_one_room_incarnation \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_read_snapshots::a_recreated_creator_does_not_inherit_a_locked_room_view \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_read_snapshots::a_closed_room_admits_nobody_by_registration_and_does_not_name_its_occupants \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_read_snapshots::registration_view_serializes_against_unregister \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_read_snapshots::federated_admin_list_uses_committed_requester_authority \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_read_snapshots::owner_form_rejects_a_requester_who_lost_ownership \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_read_snapshots::occupant_iq_authority_names_the_exact_target \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_read_snapshots::self_ping_activity_requires_the_exact_own_occupancy \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_join_continuity::join_commit_returns_the_affiliation_committed_with_the_claim \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_join_continuity::join_projection_reads_subject_and_history_at_the_claim_boundary \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_join_continuity::refused_first_join_keeps_the_locked_reservation \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_join_continuity::suspend_and_resume_reject_a_lease_that_expired_after_lookup \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_join_continuity::elapsed_exact_departure_still_removes_its_row \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_join_continuity::standalone_resume_replaces_the_postgres_connection_and_fences_the_old_one \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_join_continuity::resume_without_suspended_authority_fails_closed \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_addressed_delivery::private_authority_names_the_exact_target_incarnation \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_addressed_delivery::private_authority_serializes_against_a_policy_change \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_addressed_delivery::voice_request_skips_a_moderator_demoted_before_delivery \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_addressed_delivery::voice_request_authority_rejects_a_requester_granted_voice_concurrently \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_addressed_delivery::invitation_mode_follows_the_locked_room_revision \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_addressed_delivery::invitations_commit_per_invitee_after_a_later_failure \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_addressed_delivery::federated_mediated_invitation_grants_only_on_the_locked_members_only_revision \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_addressed_delivery::direct_invitation_mode_follows_the_locked_room_revision \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_time_sources::locked_room_join_uses_the_database_deadline_under_clock_skew \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_time_sources::owner_configuration_uses_the_database_deadline_under_clock_skew \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_time_sources::legacy_owner_configuration_checks_deadline_after_the_room_row_wait \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_nickname_profile::reserved_nicknames_conflict_under_the_nickname_profile \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_nickname_profile::cluster_occupancy_rejects_nickname_profile_duplicates \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_nickname_profile::nickname_keys_are_unique_per_room_in_the_database \
  -- --ignored --exact --nocapture
cargo test --locked --offline -p northstar-db-it \
  room::muc_nickname_profile::backfill_keys_legacy_nicknames_and_leaves_collisions_unkeyed \
  -- --ignored --exact --nocapture
