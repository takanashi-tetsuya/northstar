#!/usr/bin/env python3
"""Run the fixed MUC, MIX and authentication DB suites on owned PostgreSQL.

Creates one private, loopback-TCP-only PostgreSQL child and a fresh xmpp_test
database. Never attaches to an existing database. Suites run serially with one
Cargo build job, retaining their existing isolated-schema ownership checks.
Evidence contains commands, hashes, timings and logs, never the database or
password file. Run as an ordinary user after loading the desired Rust/PG tools.
"""
from __future__ import annotations

import argparse
import collections
import contextlib
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
SOURCE = Path(__file__).resolve().parents[1]
SUITES = (
    ('muc', 'scripts/muc-db-wsl.sh'),
    ('mix', 'scripts/mix-family-db-wsl.sh'),
    ('authentication', 'scripts/authentication-service-db-wsl.sh'),
)
SUITE_TIMEOUT_SECONDS = 1800
PASSWORD = 'xmpp-test-password'  # Fixed disposable identity required by these suites.
EXPECTED_TESTS = {
    'muc': (
        'room::muc_actor_binding::muc_actors_need_their_own_live_stream_credential',
        'room::muc_actor_binding::muc_changes_need_a_proven_actor_with_the_privilege',
        'room::hosted_domain_fold::hosted_spellings_need_the_hosted_accounts_own_credential',
        'room::hosted_domain_fold::remote_actor_branches_all_ask_the_hosted_domain_fold',
        'room::hosted_domain_fold::listed_domain_code_points_are_unchanged_by_idna',
        'room::peer_credentials::remote_actors_need_the_credential_of_the_connection_that_verified_them',
        'room::peer_credentials::the_hosted_domain_is_never_a_peer_domain',
        'room::peer_credentials::peer_leases_renew_expire_and_are_reaped',
        'room::peer_credentials::components_prove_the_domains_they_handshook_or_bound',
        'room::peer_credentials::a_federated_room_needs_its_creators_peer_credential',
        'room::peer_credentials::remote_pubsub_pep_and_mix_actors_need_their_peer_credential',
        'room::remote_room_limits::one_remote_owner_creates_as_many_rooms_as_an_account',
        'room::remote_room_limits::one_remote_domain_creates_a_tenth_of_the_rooms',
        'room::remote_room_limits::remote_users_leave_half_of_the_rooms_to_local_users',
        'room::remote_room_limits::concurrent_remote_creations_stay_within_the_limits',
        'room::remote_room_limits::rooms_above_the_remote_limits_keep_working',
        'room::groupchat_sequence::a_lost_groupchat_is_refilled_once_from_the_archive',
        'room::groupchat_sequence::groupchat_sequences_follow_commit_order_and_split_joins',
        'room::groupchat_sequence::groupchat_ledger_reads_are_bounded_and_rows_are_reaped',
        'room::private_outbox::a_lost_private_message_is_resent_until_its_target_acknowledges_it',
        'room::private_outbox::the_private_outbox_is_bounded_and_expired_rows_are_reaped',
        'room::muc::locked_room_configuration_is_atomic_restart_safe_and_bounded',
        'room::muc::durable_invitation_admission_is_atomic_under_injected_failures',
        'room::muc::history_identity_and_mutations_are_atomic_under_replay_and_failure',
        'room::muc_logging_admission::local_and_federated_discussions_follow_locked_logging',
        'room::cluster_muc::postgres_outbox_maintenance_is_atomic_and_snapshot_is_complete',
        'room::cluster_muc::postgres_admin_batch_is_atomic_under_replay_and_failure',
        'room::cluster_muc::federated_rebind_is_atomic_and_fences_the_old_connection',
        'room::cluster_muc::clustered_admin_batch_outcast_clears_reserved_nicknames',
        'room::cluster_muc::postgres_failure_fixture_covers_cluster_muc_authority',
        'operations::operation_muc_destroy_repository::missing_exact_destroy_intent_rolls_back_without_audit_or_room_mutation',
        'room::muc_live_audience::discussion_audience_is_the_occupancy_at_admission',
        'room::muc_live_audience::retraction_audience_is_the_occupancy_at_admission',
        'room::muc_live_audience::account_deletion_then_groupchat_admission_completes_in_one_order',
        'room::muc_live_audience::groupchat_admission_then_account_deletion_completes_in_one_order',
        'room::muc_live_audience::retraction_and_account_deletion_take_user_before_room',
        'room::muc_live_audience::disabled_account_is_rejected_under_the_user_fence',
        'room::muc_live_audience::a_new_connection_of_the_same_full_jid_replaces_its_earlier_occupancy',
        'room::muc_live_audience::a_restarted_server_ends_the_occupancies_that_cannot_be_resumed',
        'room::muc_live_audience::a_restarted_server_takes_over_the_occupants_that_can_be_resumed',
        'room::muc_lifecycle_effects::occupied_locked_room_expiry_revokes_the_creator_and_returns_exact_effects',
        'room::muc_lifecycle_effects::expiry_effects_do_not_touch_a_replacement_room',
        'room::muc_lifecycle_effects::an_occupant_that_came_back_has_not_departed',
        'room::muc_lifecycle_effects::owner_cancel_returns_the_cancelled_incarnation_only',
        'room::muc_lifecycle_effects::temporary_room_cleanup_deletes_only_the_departed_incarnation',
        'room::muc_lifecycle_effects::a_temporary_room_that_nobody_comes_back_to_ends',
        'room::muc_lifecycle_effects::idle_locked_room_expiry_is_unchanged',
        'room::muc_read_snapshots::room_reads_do_not_write',
        'room::muc_read_snapshots::room_items_snapshot_binds_one_room_incarnation',
        'room::muc_read_snapshots::a_recreated_creator_does_not_inherit_a_locked_room_view',
        'room::muc_read_snapshots::a_closed_room_admits_nobody_by_registration_and_does_not_name_its_occupants',
        'room::muc_read_snapshots::registration_view_serializes_against_unregister',
        'room::muc_read_snapshots::federated_admin_list_uses_committed_requester_authority',
        'room::muc_read_snapshots::owner_form_rejects_a_requester_who_lost_ownership',
        'room::muc_read_snapshots::occupant_iq_authority_names_the_exact_target',
        'room::muc_read_snapshots::self_ping_activity_requires_the_exact_own_occupancy',
        'room::muc_join_continuity::join_commit_returns_the_affiliation_committed_with_the_claim',
        'room::muc_join_continuity::join_projection_reads_subject_and_history_at_the_claim_boundary',
        'room::muc_join_continuity::refused_first_join_keeps_the_locked_reservation',
        'room::muc_join_continuity::suspend_and_resume_reject_a_lease_that_expired_after_lookup',
        'room::muc_join_continuity::elapsed_exact_departure_still_removes_its_row',
        'room::muc_join_continuity::standalone_resume_replaces_the_postgres_connection_and_fences_the_old_one',
        'room::muc_join_continuity::resume_without_suspended_authority_fails_closed',
        'room::muc_addressed_delivery::private_authority_names_the_exact_target_incarnation',
        'room::muc_addressed_delivery::private_authority_serializes_against_a_policy_change',
        'room::muc_addressed_delivery::voice_request_skips_a_moderator_demoted_before_delivery',
        'room::muc_addressed_delivery::voice_request_authority_rejects_a_requester_granted_voice_concurrently',
        'room::muc_addressed_delivery::invitation_mode_follows_the_locked_room_revision',
        'room::muc_addressed_delivery::invitations_commit_per_invitee_after_a_later_failure',
        'room::muc_addressed_delivery::federated_mediated_invitation_grants_only_on_the_locked_members_only_revision',
        'room::muc_addressed_delivery::direct_invitation_mode_follows_the_locked_room_revision',
        'room::muc_time_sources::locked_room_join_uses_the_database_deadline_under_clock_skew',
        'room::muc_time_sources::owner_configuration_uses_the_database_deadline_under_clock_skew',
        'room::muc_time_sources::legacy_owner_configuration_checks_deadline_after_the_room_row_wait',
        'room::muc_nickname_profile::reserved_nicknames_conflict_under_the_nickname_profile',
        'room::muc_nickname_profile::cluster_occupancy_rejects_nickname_profile_duplicates',
        'room::muc_nickname_profile::nickname_keys_are_unique_per_room_in_the_database',
        'room::muc_nickname_profile::backfill_keys_legacy_nicknames_and_leaves_collisions_unkeyed',
    ),
    'mix': (
        'room::mix_pam_durability::pam_restart_and_result_claims_preserve_authority_and_token_fencing',
        'room::mix_sequence_retention::sequence_gc_preserves_a_producer_committed_after_its_snapshot',
        'room::mix_sequence_retention::event_gc_preserves_a_requeue_committed_after_its_snapshot',
        'room::mix_publisher_visibility::locked_visibility_rejects_stale_message_and_retraction_payloads_without_writes',
        'room::mix_publisher_visibility::unfiltered_mix_mam_preserves_payload_committed_under_visible_policy',
        'room::mix_sequence_retention::empty_delivery_claim_avoids_the_event_lock_and_recovers_after_insert',
        'room::mix_sequence_retention::empty_delivery_claim_preserves_database_authority_errors',
        'room::mix_delivery_route_wake::an_expired_unowned_head_blocks_until_terminalized',
        'room::mix_delivery_capabilities::mix_delivery_capabilities_refuse_out_of_order_and_foreign_writes',
        'room::mix_muc::mirror_link_is_common_owner_only_one_to_one_and_idempotent',
        'room::relay_profile_snapshot::local_channel_block_does_not_relay_a_new_vcard',
        'room::relay_profile_snapshot::local_requester_block_does_not_relay_a_new_vcard',
        'room::relay_profile_snapshot::federated_pam_leave_does_not_relay_a_new_vcard4_item',
        'room::relay_profile_snapshot::deleted_vcard4_node_is_missing_for_an_authorized_relay',
        'room::relay_profile_snapshot::legacy_non_open_vcard4_relays_latest_or_requested_item',
        'room::relay_profile_snapshot::relay_profile_snapshots_work_on_a_read_only_connection',
        'room::mix_presence_recovery::startup_sweep_drains_more_than_one_page',
        'room::mix_presence_recovery::skipped_locked_rows_are_revisited',
        'room::mix_presence_recovery::reensured_resource_before_cutoff_survives_the_sweep',
        'room::mix_presence_recovery::fresh_concurrent_publish_survives_the_sweep',
        'room::mix_presence_recovery::liveness_refresh_keeps_the_explicit_payload',
        'room::mix_presence_recovery::cutoff_uses_the_database_clock_under_process_skew',
        'room::mix_pam_ingress::leave_while_blocked_then_unblock_admits_no_reflection',
        'room::mix_pam_ingress::pending_rejoin_replacing_subscriptions_is_read_in_one_snapshot',
        'room::mix_pam_ingress::denied_reflection_archives_nothing_and_fans_out_nothing',
        'room::mix_pam_ingress::reflected_presence_error_reaches_only_eligible_resources',
        'room::mix_pam_projection::local_pam_join_then_core_subscribe_keeps_one_subscription_set',
        'room::mix_pam_projection::direct_core_leave_removes_pam_and_roster_projection',
        'room::mix_pam_projection::repeated_pam_cleanup_is_idempotent',
        'room::mix_pam_projection::destroy_racing_join_returns_a_removal_for_every_committed_member',
        'room::mix_pam_projection::a_withdrawn_allowance_removes_the_roster_item_of_a_member',
        'room::mix_pam_projection::ban_then_rejoin_pairs_each_roster_version_with_its_annotation',
        'room::mix_pam_projection::account_disable_before_roster_write_rejects_the_membership_change',
        'room::mix_pam_projection::channel_destroyed_after_lookup_is_typed_not_found',
        'room::mix_admin_patches::disjoint_preference_patches_both_survive',
        'room::mix_admin_patches::preference_patch_races_identity_visibility',
        'room::mix_admin_patches::info_fixed_field_mismatch_racing_config_is_rejected',
        'room::mix_admin_patches::info_patch_matches_the_locked_payload',
        'room::mix_admin_patches::config_change_racing_owner_change_is_refused_without_artifacts',
        'room::mix_admin_patches::admin_cannot_apply_owner_only_config',
        'room::mix_admin_patches::initial_items_share_the_prepared_public_timestamp',
        'room::mix_discovery::disco_projection_is_one_snapshot_under_config_change',
        'room::mix_discovery::role_promotion_paired_with_visibility_change_is_one_snapshot',
        'room::mix_discovery::hidden_and_absent_channels_answer_alike',
        'room::mix_discovery::link_error_after_create_keeps_the_create_success',
        'room::mix_discovery::recreated_localpart_is_not_linked_by_a_waiting_link',
        'room::relay_profile_snapshot::recreated_channel_with_the_same_jid_does_not_receive_a_relay_reply',
        'room::relay_profile_snapshot::pam_replacement_with_the_same_jid_does_not_receive_a_relay_reply',
        'room::mix_publisher_visibility::two_stale_observations_then_one_locked_admission_publishes_once',
        'room::mix_publisher_visibility::destroy_during_publication_is_typed_not_found',
        'room::mix_delivery_identity::reassigned_address_does_not_receive_the_old_accounts_delivery',
        'room::mix_delivery_identity::disabled_recipient_is_settled_without_delivery',
        'room::mix_delivery_identity::legacy_row_without_account_is_not_delivered_to_a_new_account',
        'room::mix_delivery_identity::remote_recipient_rows_keep_address_delivery',
        'room::mix_delivery_identity::migration_backfills_existing_local_recipients',
        'room::mix_role_incarnation::deleting_the_last_owner_freezes_and_a_recreated_account_inherits_no_role',
        'room::mix_role_incarnation::a_server_administrator_assigns_owners_to_a_frozen_channel',
        'room::mix_role_incarnation::role_lists_bind_local_accounts_and_keep_remote_principals_by_address',
        'room::mix_role_incarnation::a_frozen_channel_refuses_new_access_but_still_bans_and_lets_participants_leave',
        'room::mix_peer_controls::withdrawing_an_allowance_removes_whom_no_other_entry_allows',
        'room::mix_peer_controls::the_removal_needs_a_withdrawn_entry_and_a_channel_administrator',
        'room::mix_peer_controls::a_delivery_names_its_sender_to_the_claiming_worker_only',
        'room::mix_delivery_capacity::bound_delivery_ack_releases_original_capacity',
        'room::mix_delivery_route_wake::dead_letter_requeue_preserves_the_bound_account',
        'room::mix_federated_result::denied_invitation_issues_no_token',
        'room::mix_federated_result::invitation_replay_returns_the_same_token',
        'room::mix_federated_result::invited_token_is_consumed_once',
        'room::mix_federated_result::denial_racing_a_different_digest_success_has_one_outcome',
        'room::mix_federated_result::denial_replay_does_not_mutate',
        'room::mix_mam::mix_anon_misc_permissions_are_atomic_and_private',
        'room::mix_delivery_capacity::delivery_ack_is_independent_of_the_producer_fence_and_release_is_atomic',
        'room::mix_delivery_route_wake::leased_route_wake_defeats_defer_and_retry_but_not_unrelated_backoff',
        'room::mix_delivery_route_wake::attempt_limit_route_wake_gets_one_fresh_claim_before_dead_letter',
        'room::mix_delivery_route_wake::dead_letter_requeue_uses_tail_and_preserves_current_head_wake',
    ),
    'authentication': (
        'authentication_tests::authentication_service_fences_all_credential_and_inline_state_transitions',
        'authentication_tests::bind2_recovers_failed_pooled_transaction_before_preflight',
        'authentication_tests::bind2_resets_active_pooled_transaction_before_preflight',
        'authentication_tests::login_epoch_publication_is_fenced_invisible_and_atomic_with_binding',
        'authentication_tests::publication_lease_lock_blocks_reserve_release_and_fences_expiry_cleanup',
        'authentication_tests::epoch_order::a_superseded_login_epoch_stage_publishes_nothing',
        'authentication_tests::epoch_order::epoch_publication_waits_for_the_account_before_its_stage',
        'authentication_tests::continuation_fence::a_deviceless_binding_publication_rechecks_its_account',
        'authentication_tests::continuation_fence::a_deviceless_inline_resume_publication_rechecks_its_account',
        'auth::fast::fast_derivation_integrity_failures_are_side_effect_free',
        'capacity::tests::postgres_capacity_audit_compares_complete_entity_and_counter_sets',
        'capacity::tests::postgres_capacity_fixture_is_atomic_leased_and_idempotent',
        'auth::account_revocations::committed_revocations_survive_lost_wakes_and_stale_acknowledgements',
        'auth::passkeys::ceremonies_are_single_use_and_key_removal_fences_sessions',
        'auth::passkeys::password_step::passkey_password_verification_never_prepares_or_publishes_a_login_upgrade',
        'auth::passkeys::issue_fence::a_challenge_is_issued_only_while_its_credential_snapshot_is_current',
        'auth::passkeys::sign_in::a_sign_in_changes_only_the_counter_and_backup_flags_of_its_passkey',
        'auth::passkeys::sign_in::strangers_neither_block_nor_replace_the_ceremonies_of_an_account',
        'auth::passkeys::sign_in::a_start_answers_alike_for_accounts_with_and_without_passkeys',
    ),
}


def load_soak_helpers():
    spec = importlib.util.spec_from_file_location(
        'room_db_soak_helpers', SOURCE / 'scripts/mixed-traffic-soak.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HELPERS = load_soak_helpers()


def source_snapshot():
    try:
        return HELPERS.source_identity()
    except Exception as error:
        return {'unavailable': type(error).__name__}


def same_source(before, after):
    return ('source_files_sha256' in before and 'source_files_sha256' in after
            and before == after)


def fresh_output(path):
    """Only create a new private evidence directory outside the checkout."""
    if path is None:
        output = Path(tempfile.mkdtemp(prefix='northstar-room-db-evidence-', dir='/tmp'))
    else:
        path = Path(path).expanduser()
        if os.path.lexists(path):
            raise ValueError('output directory must not already exist')
        parent = path.parent.resolve(strict=True)
        output = parent / path.name
        if output == SOURCE or SOURCE in output.parents:
            raise ValueError('output directory must be outside the source checkout')
        output.mkdir(mode=0o700)
    output.chmod(0o700)
    return output


def fixture_environment(environment, runtime, port):
    """Keep requested build tools/caches, never ambient application/libpq config."""
    allowed = {'PATH', 'LD_LIBRARY_PATH', 'LANG', 'LC_ALL', 'TZ',
               'CARGO_HOME', 'RUSTUP_HOME', 'CARGO_TARGET_DIR', 'CARGO_INCREMENTAL'}
    result = {key: value for key, value in environment.items()
              if key in allowed or re.fullmatch(
                  r'CARGO_PROFILE_(DEV|TEST)_(DEBUG|OPT_LEVEL|DEBUG_ASSERTIONS|'
                  r'OVERFLOW_CHECKS|LTO|PANIC|INCREMENTAL|CODEGEN_UNITS|STRIP|RPATH)', key)}
    # Resolve conventional toolchain homes before replacing HOME. This keeps
    # a normal rustup installation usable without exposing ~/.pgpass/.psqlrc.
    original_home = Path(environment.get('HOME', str(Path.home())))
    result.setdefault('CARGO_HOME', str(original_home / '.cargo'))
    result.setdefault('RUSTUP_HOME', str(original_home / '.rustup'))
    result.update(
        HOME=str(runtime / 'home'), TMPDIR=str(runtime / 'tmp'),
        PGHOST='127.0.0.1', PGPORT=str(port), PGUSER='xmpp_test',
        PGDATABASE='xmpp_test', PGPASSWORD=PASSWORD, PGCONNECT_TIMEOUT='2',
        PGPASSFILE=str(runtime / 'empty'), PGSERVICEFILE=str(runtime / 'empty'),
        PGSYSCONFDIR=str(runtime / 'home'), PSQLRC=str(runtime / 'empty'),
        CARGO_BUILD_JOBS='1', CARGO_NET_OFFLINE='true', RUST_TEST_THREADS='1',
        CARGO_TERM_COLOR='never',
        XMPP_TEST_SYSTEM_TOOLCHAIN='true', XMPP_TEST_OFFLINE='true',
        XMPP_TEST_DATABASE='xmpp_test', NORTHSTAR_DISABLE_DOTENV='true',
        PYTHONDONTWRITEBYTECODE='1',
    )
    return result


def postgres_environment(environment):
    result = dict(environment)
    path = result.get('PATH', os.defpath)
    if shutil.which('initdb', path=path) is None:
        config = shutil.which('pg_config', path=path)
        if config is not None:
            bindir = subprocess.check_output([config, '--bindir'], env=result,
                                            text=True, timeout=5).strip()
            if Path(bindir, 'initdb').is_file():
                result['PATH'] = bindir + os.pathsep + path
    for name in ('initdb', 'postgres', 'createdb', 'psql', 'bash', 'cargo'):
        if shutil.which(name, path=result.get('PATH', path)) is None:
            raise RuntimeError(f'required fixture tool is missing: {name}')
    return result


@contextlib.contextmanager
def cleanup_signals():
    previous = {kind: signal.signal(kind, signal.SIG_IGN)
                for kind in (signal.SIGINT, signal.SIGTERM)}
    try:
        yield
    finally:
        for kind, handler in previous.items():
            signal.signal(kind, handler)


def signal_owned_group(child, kind):
    # Every supplied child was created here with start_new_session=True.
    # Never discover or signal another process by executable name or port.
    try:
        os.killpg(child.pid, kind)
    except ProcessLookupError:
        pass


def owned_group_exists(child):
    try:
        os.killpg(child.pid, 0)
        return True
    except ProcessLookupError:
        return False


def wait_owned_group_closed(child, seconds):
    deadline = time.monotonic() + seconds
    while owned_group_exists(child):
        if time.monotonic() >= deadline:
            return False
        time.sleep(.05)
    return True


def stop_owned_command(child):
    report = {'clean': True, 'forced_kill': False, 'errors': []}
    if child.poll() is None:
        signal_owned_group(child, signal.SIGTERM)
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            report['forced_kill'] = True
            signal_owned_group(child, signal.SIGKILL)
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                report['errors'].append('command child could not be reaped')
    else:
        child.wait()
    # A normally exited shell can also leave cargo/compiler descendants. The
    # leader's exit is not a group-completion proof, even with exit code zero.
    report['residual_group'] = owned_group_exists(child)
    if report['residual_group']:
        report['errors'].append('command leader left a residual process group')
        signal_owned_group(child, signal.SIGTERM)
        if not wait_owned_group_closed(child, 5):
            report['forced_kill'] = True
            signal_owned_group(child, signal.SIGKILL)
            if not wait_owned_group_closed(child, 5):
                report['errors'].append('command process group did not close')
    report['group_closed'] = not owned_group_exists(child)
    report['exit_code'] = child.returncode
    report['clean'] = not report['errors'] and not report['forced_kill']
    return report


def validate_suite_log(name, path):
    """Count exact reviewed test completions, never accept a zero-test filter."""
    expected = set(EXPECTED_TESTS[name])
    observed = collections.Counter()
    summaries = 0
    pending = None
    invalid = False
    total_bytes = 0
    with path.open(errors='replace') as stream:
        for line in stream:
            total_bytes += len(line)
            if total_bytes > 32 * 1024 * 1024 or len(line) > 64 * 1024:
                invalid = True
                break
            start = re.match(r'^test ([A-Za-z0-9_:]+) \.\.\.\s*(.*)', line)
            if start:
                if pending is not None:
                    invalid = True
                pending = start[1]
                tail = start[2].strip()
            else:
                tail = line.strip()
            # --nocapture may insert diagnostics between libtest's name and
            # its final outcome. RUST_TEST_THREADS=1 keeps that pair serial.
            if pending is not None and tail in ('ok', 'FAILED', 'ignored'):
                if pending not in expected or tail != 'ok':
                    invalid = True
                else:
                    observed[pending] += 1
                pending = None
            summary = re.match(r'^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed;', line)
            if summary:
                summaries += int(summary[2])
                if summary[1] != 'ok' or int(summary[3]) != 0:
                    invalid = True
    missing = sorted(test for test in expected if observed[test] == 0)
    duplicate = sorted(test for test in expected if observed[test] > 1)
    complete = not invalid and pending is None and not missing and not duplicate
    complete = complete and summaries == len(expected)
    return {'complete': complete, 'expected_tests': len(expected),
            'passed_exact_tests': sum(observed.values()), 'summary_passed_tests': summaries,
            'missing_tests': missing, 'duplicate_tests': duplicate,
            'invalid_output': invalid or pending is not None}


def finalize_result(result, cleanup):
    result['cleanup'] = cleanup
    result['status'] = ('passed' if result.get('suites_status') == 'passed'
                        and result.get('source_unchanged') is True
                        and cleanup.get('clean') is True else 'failed')
    return result


class OwnedRoomDatabase:
    def __init__(self, output, environment, suite_timeout=SUITE_TIMEOUT_SECONDS):
        self.output = output
        # Runtime secrets/data are siblings, never evidence-directory contents.
        self.runtime = Path(tempfile.mkdtemp(prefix='northstar-room-db-runtime-',
                                             dir=output.parent))
        self.runtime.chmod(0o700)
        for name in ('home', 'tmp'):
            (self.runtime / name).mkdir(mode=0o700)
        (self.runtime / 'empty').touch(mode=0o600)
        self.port = HELPERS.candidate_database_port()
        self.environment = fixture_environment(environment, self.runtime, self.port)
        self.suite_timeout = suite_timeout
        self.postgres = None
        self.postgres_log = None
        self.active_command = None
        self.command_cleanup = []
        self.last_command_exit = None

    def command(self, argv, log_name, timeout):
        self.last_command_exit = None
        with (self.output / log_name).open('x') as log:
            child = subprocess.Popen([str(part) for part in argv], cwd=SOURCE,
                                     env=self.environment, stdout=log,
                                     stderr=subprocess.STDOUT, start_new_session=True)
            self.active_command = child
            try:
                code = child.wait(timeout=timeout)
            finally:
                with cleanup_signals():
                    try:
                        cleanup = stop_owned_command(child)
                    except Exception as error:
                        cleanup = {'clean': False, 'forced_kill': False, 'group_closed': False,
                                   'errors': [type(error).__name__]}
                    self.command_cleanup.append(cleanup)
                self.last_command_exit = child.returncode
                if child.poll() is not None and cleanup['group_closed']:
                    self.active_command = None
            if not cleanup['clean']:
                raise RuntimeError('command required abnormal process-group cleanup')
            return code

    def start(self):
        self.environment = postgres_environment(self.environment)
        password = self.runtime / 'password'
        password.write_text(PASSWORD + '\n')
        password.chmod(0o600)
        if self.command(['initdb', '-D', self.runtime / 'data', '-U', 'xmpp_test',
                         '--pwfile=' + str(password), '--auth-host=scram-sha-256',
                         '--auth-local=reject', '--no-locale', '--encoding=UTF8'],
                        'initdb.log', 120) != 0:
            raise RuntimeError('owned initdb failed; see initdb.log')
        self.postgres_log = (self.output / 'postgresql.log').open('x')
        self.postgres = subprocess.Popen(
            ['postgres', '-D', str(self.runtime / 'data'), '-h', '127.0.0.1',
             '-p', str(self.port), '-k', '', '-c', 'max_connections=100',
             '-c', 'shared_buffers=32MB'],
            cwd=self.runtime, env=self.environment, stdout=self.postgres_log,
            stderr=subprocess.STDOUT, start_new_session=True)
        self.wait_for_owned_postgres()
        if self.command(['createdb', '--host=127.0.0.1', f'--port={self.port}',
                         '--username=xmpp_test', '--maintenance-db=postgres',
                         '--encoding=UTF8', 'xmpp_test'],
                        'createdb.log', 30) != 0:
            raise RuntimeError('owned database creation failed; see createdb.log')

    def wait_for_owned_postgres(self):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.postgres.poll() is not None:
                raise RuntimeError('owned PostgreSQL exited during startup')
            try:
                pid = (self.runtime / 'data/postmaster.pid').read_text().splitlines()[0]
            except (OSError, IndexError):
                time.sleep(.1)
                continue
            if pid != str(self.postgres.pid):
                raise RuntimeError('owned PostgreSQL PID does not match its data directory')
            # Verify the listener is this child's exact data directory before
            # any createdb/schema mutation. A candidate port is not a lease.
            try:
                directory = subprocess.check_output(
                    ['psql', '-X', '--host=127.0.0.1', f'--port={self.port}',
                     '--username=xmpp_test', '--dbname=postgres', '-At',
                     '-v', 'ON_ERROR_STOP=1', '-c', "SHOW data_directory"],
                    env=self.environment, stderr=subprocess.DEVNULL,
                    text=True, timeout=3).strip()
            except (OSError, subprocess.SubprocessError):
                time.sleep(.1)
                continue
            if directory != str(self.runtime / 'data'):
                raise RuntimeError('candidate PostgreSQL listener is not fixture-owned')
            if self.postgres.poll() is not None:
                raise RuntimeError('owned PostgreSQL exited after readiness')
            return
        raise TimeoutError('owned PostgreSQL startup exceeded 30 seconds')

    def run_suite(self, name, script, record):
        declared = re.findall(r'^\s*((?:auth|authentication_tests|capacity|operations|room|services)::[A-Za-z0-9_:]+)\s*\\?\s*$',
                              (SOURCE / script).read_text(), re.MULTILINE)
        if tuple(declared) != EXPECTED_TESTS[name]:
            raise RuntimeError('suite selectors differ from the reviewed experiment manifest')
        command = ['bash', str(SOURCE / script)]
        record.update(name=name, script=script, command=command,
                      command_sha256=hashlib.sha256(json.dumps(command).encode()).hexdigest(),
                      script_sha256=HELPERS.digest(SOURCE / script),
                      source_before=source_snapshot(), started_at=HELPERS.stamp(),
                      log=f'{name}.log', status='running')
        started = time.monotonic()
        try:
            record['exit_code'] = self.command(command, record['log'], self.suite_timeout)
            record['tests'] = validate_suite_log(name, self.output / record['log'])
            record['status'] = ('passed' if record['exit_code'] == 0
                                and record['tests']['complete'] else 'failed')
        except BaseException as error:
            record.update(status='failed', error_type=type(error).__name__)
            record['exit_code'] = self.last_command_exit
            raise
        finally:
            record.update(finished_at=HELPERS.stamp(), elapsed_seconds=time.monotonic() - started)
            record['source_after'] = source_snapshot()
            record['source_unchanged'] = same_source(record['source_before'], record['source_after'])
            if not record['source_unchanged']:
                record['status'] = 'failed'
                record['source_changed'] = True

    def stop(self):
        report = {'clean': True, 'forced_kill': False, 'errors': [],
                  'command_cleanup': self.command_cleanup,
                  'postgres_started': self.postgres is not None,
                  'postgres_fast_shutdown_confirmed': False}
        if self.active_command is not None:
            try:
                self.command_cleanup.append(stop_owned_command(self.active_command))
            except Exception as error:
                report['errors'].append(f'command cleanup: {type(error).__name__}')
        if any(not entry['clean'] for entry in self.command_cleanup):
            report['errors'].append('a command required forced or incomplete cleanup')
        if self.postgres is not None:
            try:
                if self.postgres.poll() is None:
                    # SIGINT is PostgreSQL fast shutdown, then SIGQUIT immediate.
                    self.postgres.send_signal(signal.SIGINT)
                    try:
                        self.postgres.wait(timeout=10)
                        report['postgres_fast_shutdown_confirmed'] = self.postgres.returncode == 0
                    except subprocess.TimeoutExpired:
                        report['errors'].append('PostgreSQL exceeded fast-shutdown budget')
                        self.postgres.send_signal(signal.SIGQUIT)
                        try:
                            self.postgres.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            report['forced_kill'] = True
                            signal_owned_group(self.postgres, signal.SIGKILL)
                            self.postgres.wait(timeout=5)
                else:
                    self.postgres.wait()
                    report['errors'].append('PostgreSQL exited before fixture shutdown')
                report['postgres_exit_code'] = self.postgres.returncode
                if self.postgres.returncode != 0:
                    report['errors'].append('PostgreSQL did not exit cleanly')
            except Exception as error:
                report['errors'].append(f'PostgreSQL cleanup: {type(error).__name__}')
            # Unexpected postmaster exit can leave non-listening descendants.
            # Retain ownership until the complete process group is absent.
            try:
                if owned_group_exists(self.postgres):
                    report['errors'].append('PostgreSQL left a residual process group')
                    report['forced_kill'] = True
                    signal_owned_group(self.postgres, signal.SIGKILL)
                    wait_owned_group_closed(self.postgres, 5)
                report['postgres_group_closed'] = not owned_group_exists(self.postgres)
            except Exception as error:
                report['postgres_group_closed'] = False
                report['errors'].append(f'PostgreSQL group cleanup: {type(error).__name__}')
        if self.postgres_log is not None:
            self.postgres_log.close()
        report['postgres_listener_closed'] = HELPERS.listener_closed(f'127.0.0.1:{self.port}')
        if not report['postgres_listener_closed']:
            report['errors'].append('candidate PostgreSQL listener remains open')
        # PostgreSQL backends can detach into separate process groups. Only a
        # confirmed clean fast shutdown proves their termination; a reaped or
        # SIGKILLed postmaster plus closed listener/group is insufficient.
        # Retain private runtime after every unclean PG exit for safe recovery.
        children_reaped = all(child is None or child.poll() is not None
                              for child in (self.active_command, self.postgres))
        groups_closed = (report.get('postgres_group_closed', True)
                         and all(entry.get('group_closed', False) for entry in self.command_cleanup))
        if (children_reaped and groups_closed and report['postgres_listener_closed']
                and (self.postgres is None or report['postgres_fast_shutdown_confirmed'])):
            try:
                shutil.rmtree(self.runtime)
                report['runtime_removed'] = True
            except OSError as error:
                report['errors'].append(f'runtime cleanup: {type(error).__name__}')
        else:
            report['runtime_removed'] = False
            report['runtime_retained'] = str(self.runtime)
        report['clean'] = not report['errors']
        return report


def save_result(output, result):
    (output / 'result.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')


def run_owned_suites(fixture, result):
    result['suites'] = [{'name': name, 'script': script, 'status': 'not_run'}
                        for name, script in SUITES]
    try:
        save_result(fixture.output, result)
        fixture.start()
        result['database_port'] = fixture.port
        for record in result['suites']:
            fixture.run_suite(record['name'], record['script'], record)
            save_result(fixture.output, result)
            if record['status'] != 'passed':
                # Preserve the first failure; do not launch more Cargo work.
                break
        result['suites_status'] = ('passed' if len(result['suites']) == len(SUITES)
                                   and all(row['status'] == 'passed' for row in result['suites'])
                                   else 'failed')
    except BaseException as error:
        result.update(suites_status='failed', error_type=type(error).__name__)
    finally:
        with cleanup_signals():
            try:
                cleanup = fixture.stop()
            except Exception as error:
                cleanup = {'clean': False, 'errors': [f'cleanup: {type(error).__name__}']}
            result['source_after'] = source_snapshot()
            result['source_unchanged'] = same_source(result['source_before'], result['source_after'])
            result['finished_at'] = HELPERS.stamp()
            finalize_result(result, cleanup)
            save_result(fixture.output, result)
    return result


def parse_arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path, help='new evidence directory outside source')
    parser.add_argument('--suite-timeout-seconds', type=float, default=SUITE_TIMEOUT_SECONDS,
                        help='per-suite deadline, 1..7200 seconds; default: 1800')
    args = parser.parse_args(argv)
    if not math.isfinite(args.suite_timeout_seconds) or not 1 <= args.suite_timeout_seconds <= 7200:
        parser.error('--suite-timeout-seconds must be finite and in 1..7200')
    return args


def main(argv=None):
    args = parse_arguments(argv)
    os.umask(0o077)
    output = fresh_output(args.output_dir)
    fixture = OwnedRoomDatabase(output, os.environ, args.suite_timeout_seconds)
    result = {'harness': 'scripts/room-db-experiments.py', 'started_at': HELPERS.stamp(),
              'source_before': source_snapshot(), 'suites': [],
              'suite_timeout_seconds': args.suite_timeout_seconds,
              'evidence_directory': str(output), 'cargo_build_jobs': 1,
              'runtime_artifacts_in_evidence': False}

    def interrupted(_kind, _frame):
        raise KeyboardInterrupt('operator interrupted owned DB experiments')

    previous = {kind: signal.signal(kind, interrupted) for kind in (signal.SIGINT, signal.SIGTERM)}
    try:
        run_owned_suites(fixture, result)
    finally:
        for kind, handler in previous.items():
            signal.signal(kind, handler)
    print(json.dumps({'status': result['status'], 'evidence_directory': str(output)}), flush=True)
    return 0 if result['status'] == 'passed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
