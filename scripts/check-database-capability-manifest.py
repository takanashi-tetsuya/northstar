#!/usr/bin/env python3
"""Fail closed when PostgreSQL capability manifests drift.

The canonical SQL manifest is deliberately independent from both the migration
security loops and the grants it controls.  This checker compares those
independent representations as sets, so database CI never needs fragile
numeric counts and grant reconciliation cannot attest itself.
"""

from __future__ import annotations

import re
import subprocess
import sys
import hashlib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "deploy/postgres-init/lib/northstar-capability-manifest.sql"
GRANTS = ROOT / "deploy/postgres-init/lib/apply-northstar-grants.sql"
GRANT_WRAPPER = ROOT / "deploy/postgres-init/lib/reconcile-northstar-grants.sql"
ROLE_ATTESTATION = ROOT / "crates/platform/northstar-postgres/src/role_attestation.rs"
ROLE_RECONCILER = ROOT / "scripts/reconcile-database-roles.sh"
DATABASE_CI = ROOT / "scripts/database-role-boundary-db-ci.sh"
MIGRATION_UPGRADE_TEST = (
    ROOT
    / "crates/contexts/workflows/northstar-workflows/src/identity_migration/migration_upgrade_test.rs"
)
MIGRATION_LEDGER = (
    ROOT / "deploy/postgres-init/lib/northstar-migration-ledger-manifest.sql"
)
MIGRATION_LEDGER_GENERATOR = ROOT / "scripts/generate-database-migration-ledger.py"
GRANT_IMAGE = ROOT / "deploy/database-grants.Dockerfile"
BACKUP_IMAGE = ROOT / "deploy/backup.Dockerfile"
GRANT_RUNNER = ROOT / "scripts/reconcile-database-grants.sh"
BACKUP_RUNNER = ROOT / "scripts/backup.sh"
BACKUP_RESTORE_CI = ROOT / "scripts/backup-restore-wsl.sh"
AUTHENTICATION_HARDENING = (
    ROOT / "migrations/0124_authentication_credential_hardening.sql"
)

MIGRATIONS = {
    "0112": ROOT / "migrations/0112_cluster_runtime_capacity_and_authority.sql",
    "0113": ROOT / "migrations/0113_upload_authority_capabilities.sql",
    "0114": ROOT / "migrations/0114_session_authority_capabilities.sql",
    "0126": ROOT / "migrations/0126_mix_delivery_release_journal.sql",
    "0127": ROOT / "migrations/0127_sm_resume_authority_notifications.sql",
    "0128": ROOT / "migrations/0128_mix_capacity_authorities.sql",
    "0131": ROOT / "migrations/0131_upload_capacity_nowait.sql",
    "0141": ROOT / "migrations/0141_upload_cleanup_capability_rehardening.sql",
    "0142": ROOT / "migrations/0142_upload_projection_capacity_rehardening.sql",
    "0143": ROOT / "migrations/0143_upload_snapshot_plan_cache.sql",
    "0145": ROOT / "migrations/0145_webauthn_passkeys.sql",
    "0144": ROOT / "migrations/0144_account_revocation_outbox.sql",
    "0146": ROOT / "migrations/0146_upload_durable_state_probe.sql",
    "0147": ROOT / "migrations/0147_upload_storage_role_catalog_health.sql",
    "0149": ROOT / "migrations/0149_upload_storage_migration_journal.sql",
    "0150": ROOT / "migrations/0150_auth_generation_lock_capability.sql",
    "0151": ROOT / "migrations/0151_enabled_user_name_lock_capability.sql",
    "0153": ROOT / "migrations/0153_admin_tls_reload_command_capability.sql",
    "0154": ROOT / "migrations/0154_admin_panic_disconnect_command_capability.sql",
    "0155": ROOT / "migrations/0155_direct_spool_revision_wakes.sql",
    "0156": ROOT / "migrations/0156_admin_registration_command_capability.sql",
    "0157": ROOT / "migrations/0157_sm_recovery_retention.sql",
    "0158": ROOT / "migrations/0158_sm_cleanup_claim_alias.sql",
    "0161": ROOT / "migrations/0161_archive_display_overlays.sql",
    "0162": ROOT / "migrations/0162_user_row_lock_capabilities.sql",
    "0166": ROOT / "migrations/0166_account_lifecycle_floors.sql",
    "0169": ROOT / "migrations/0169_public_registration_admissions.sql",
    "0170": ROOT / "migrations/0170_account_compromise_revocation.sql",
    "0171": ROOT / "migrations/0171_session_live_binding_fence.sql",
    "0173": ROOT / "migrations/0173_fast_token_capabilities.sql",
    "0174": ROOT / "migrations/0174_api_session_capabilities.sql",
    "0175": ROOT / "migrations/0175_login_epoch_capabilities.sql",
    "0176": ROOT / "migrations/0176_account_deletion_lease_capabilities.sql",
    "0177": ROOT / "migrations/0177_invitation_capabilities.sql",
    "0178": ROOT / "migrations/0178_omemo_recovery_capabilities.sql",
    "0179": ROOT / "migrations/0179_push_capabilities.sql",
    "0180": ROOT / "migrations/0180_mam_preference_capabilities.sql",
    "0181": ROOT / "migrations/0181_offline_replay_lease_capabilities.sql",
    "0182": ROOT / "migrations/0182_sm_resume_queue_capabilities.sql",
    "0183": ROOT / "migrations/0183_bosh_delivery_fence_capabilities.sql",
    "0184": ROOT / "migrations/0184_admission_ledger_trigger_definers.sql",
    "0185": ROOT / "migrations/0185_offline_message_admission_capabilities.sql",
    "0186": ROOT / "migrations/0186_offline_replay_lease_renew_instant.sql",
    "0187": ROOT / "migrations/0187_personal_message_admission_capabilities.sql",
    "0188": ROOT / "migrations/0188_admin_service_message_delivery_capabilities.sql",
    "0193": ROOT / "migrations/0193_s2s_outbox_usage_counters.sql",
    "0194": ROOT / "migrations/0194_personal_retraction_capabilities.sql",
    "0196": ROOT / "migrations/0196_mix_delivery_recipient_capabilities.sql",
    "0197": ROOT / "migrations/0197_offline_message_capabilities.sql",
    "0198": ROOT / "migrations/0198_personal_archive_capabilities.sql",
    "0199": ROOT / "migrations/0199_sm_suspended_helpers_private.sql",
    "0200": ROOT / "migrations/0200_table_lock_capabilities.sql",
    "0201": ROOT / "migrations/0201_message_capability_tightening.sql",
    "0202": ROOT / "migrations/0202_muc_capabilities.sql",
    "0203": ROOT / "migrations/0203_cluster_muc_outbox_capabilities.sql",
    "0204": ROOT / "migrations/0204_cluster_muc_occupancy_capabilities.sql",
    "0205": ROOT / "migrations/0205_cluster_muc_occupancy_fixes.sql",
    "0206": ROOT / "migrations/0206_pep_capabilities.sql",
    "0208": ROOT / "migrations/0208_abuse_report_capabilities.sql",
    "0207": ROOT / "migrations/0207_pep_subscription_fixes.sql",
    "0209": ROOT / "migrations/0209_legal_hold_retention_capabilities.sql",
    "0210": ROOT / "migrations/0210_governance_export_lease_capabilities.sql",
    "0211": ROOT / "migrations/0211_mix_channel_capabilities.sql",
    "0212": ROOT / "migrations/0212_roster_presence_capabilities.sql",
    "0213": ROOT / "migrations/0213_api_idempotency_capabilities.sql",
    "0214": ROOT / "migrations/0214_mix_participant_capabilities.sql",
    "0215": ROOT / "migrations/0215_pubsub_node_capabilities.sql",
    "0216": ROOT / "migrations/0216_api_operation_capabilities.sql",
    "0217": ROOT / "migrations/0217_blocklist_capabilities.sql",
    "0218": ROOT / "migrations/0218_abuse_challenge_capabilities.sql",
    "0219": ROOT / "migrations/0219_privacy_capabilities.sql",
    "0220": ROOT / "migrations/0220_mix_event_capabilities.sql",
    "0221": ROOT / "migrations/0221_profile_storage_capabilities.sql",
    "0222": ROOT / "migrations/0222_abuse_message_admission_capabilities.sql",
    "0223": ROOT / "migrations/0223_abuse_key_deployment_capabilities.sql",
    "0224": ROOT / "migrations/0224_audit_log_capabilities.sql",
    "0225": ROOT / "migrations/0225_pubsub_outbox_capabilities.sql",
    "0226": ROOT / "migrations/0226_s2s_outbox_capabilities.sql",
    "0227": ROOT / "migrations/0227_admin_runtime_setting_capabilities.sql",
    "0228": ROOT / "migrations/0228_pubsub_subscription_capabilities.sql",
    "0229": ROOT / "migrations/0229_cluster_authority_capabilities.sql",
    "0230": ROOT / "migrations/0230_mix_delivery_capabilities.sql",
    "0231": ROOT / "migrations/0231_mix_replay_capabilities.sql",
    "0232": ROOT / "migrations/0232_deployment_capacity_capabilities.sql",
    "0233": ROOT / "migrations/0233_mix_pam_membership_capabilities.sql",
    "0234": ROOT / "migrations/0234_mix_pam_operation_capabilities.sql",
    "0235": ROOT / "migrations/0235_pubsub_node_subscription_limit.sql",
    "0236": ROOT / "migrations/0236_admin_session_bearer_binding.sql",
    "0237": ROOT / "migrations/0237_admin_session_bearer_binding_rest.sql",
    "0238": ROOT / "migrations/0238_owner_session_bearer_binding.sql",
    "0239": ROOT / "migrations/0239_auth_issuance_grants.sql",
    "0240": ROOT / "migrations/0240_stream_credentials.sql",
    "0241": ROOT / "migrations/0241_api_operation_actor_binding.sql",
    "0242": ROOT / "migrations/0242_registration_authority.sql",
    "0243": ROOT / "migrations/0243_muc_actor_stream_binding.sql",
    "0244": ROOT / "migrations/0244_pubsub_pep_actor_stream_binding.sql",
    "0245": ROOT / "migrations/0245_mix_actor_stream_binding.sql",
    "0246": ROOT / "migrations/0246_abuse_report_bearer_binding.sql",
    "0247": ROOT / "migrations/0247_hosted_domain_fold.sql",
    "0248": ROOT / "migrations/0248_federation_peer_credentials.sql",
    "0249": ROOT / "migrations/0249_federation_peer_credentials_pubsub_mix.sql",
    "0250": ROOT / "migrations/0250_muc_groupchat_sequence.sql",
    "0251": ROOT / "migrations/0251_roster_reconcile_heads.sql",
    "0252": ROOT / "migrations/0252_muc_private_outbox.sql",
    "0253": ROOT / "migrations/0253_presence_liveness.sql",
    "0254": ROOT / "migrations/0254_sm_roster_version.sql",
    "0255": ROOT / "migrations/0255_admin_password_reset.sql",
    "0256": ROOT / "migrations/0256_own_password_change.sql",
    "0257": ROOT / "migrations/0257_abandoned_session_leases.sql",
    "0259": ROOT / "migrations/0259_remote_muc_room_limits.sql",
    "0260": ROOT / "migrations/0260_abuse_actor_states_on_charge.sql",
    "0261": ROOT / "migrations/0261_account_enumeration_and_passkey_authority.sql",
    "0262": ROOT / "migrations/0262_pubsub_publisher_shares.sql",
    "0263": ROOT / "migrations/0263_mix_peer_controls.sql",
    "0266": ROOT / "migrations/0266_stranger_shares.sql",
    "0268": ROOT / "migrations/0268_replaced_and_suspended_streams.sql",
    "0270": ROOT / "migrations/0270_account_streams_lookup.sql",
    "0269": ROOT / "migrations/0269_suspended_room_occupants.sql",
    "0267": ROOT / "migrations/0267_stranger_share_corrections.sql",
    "0189": ROOT / "migrations/0189_admin_service_message_claim_purge_index.sql",
}

# A later migration may replace an existing routine without changing its
# callable identity.  Its local hardening loop must then re-pin that routine as
# well as every newly introduced capability, while the canonical manifest keeps
# ownership attributed to the migration that first introduced the identity.
RESECURED_BY_MIGRATION = {
    # Migration 0270 finds the streams of an account by hash.
    "0270": {
        "northstar_sm_account_streams(text[],uuid[],bool)",
    },
    # Migration 0268 adds the scope of a replaced stream to its teardown, and
    # ends a suspended stream whose queue is full.
    "0268": {
        "northstar_sm_queue_append_suspended(uuid,uuid,text,int8,int8)",
        "northstar_sm_take_teardown(text,uuid,uuid,int8,text,uuid,int8)",
    },
    # Migration 0267 corrects who uses which part of an offline queue and
    # deletes the invitations of a banned inviter.
    "0267": {
        "northstar_offline_queue_share(uuid,text)",
        "northstar_mix_invitation_issue(uuid,uuid,text,text,bytea,int8,text)",
    },
    # Migration 0266 limits the open invitations of MIX participants and voids
    # those of a banned inviter.
    "0266": {
        "northstar_mix_invitation_consume(uuid,text,text,bytea)",
        "northstar_mix_invitation_issue(uuid,uuid,text,text,bytea,int8,text)",
    },
    # Migration 0262 limits what one publisher, one remote domain and one node
    # owner can take; the five replaced capabilities keep their signatures.
    "0262": {
        "northstar_pubsub_outbox_enqueue(uuid,uuid,text,int8,text,text,text,text,text,text,bytea,text[],uuid,int4,bool,text,timestamptz,timestamptz,uuid,text,uuid,uuid,bool,text,text)",
        "northstar_pubsub_affiliations_apply(uuid,text,text[],text[],timestamptz,text)",
        "northstar_pubsub_subscriptions_owner_set(uuid,text,text[],text[],text[],timestamptz,text)",
        "northstar_pubsub_subscribe(uuid,text,text,text,text,int8,text,bool,bool,bool,int4,timestamptz,bool,text[],text,int4,timestamptz,text)",
        "northstar_pep_subscription_insert(uuid,text,text,text,uuid,text)",
    },
    # Migration 0263 replaces five MIX capabilities with the same signatures.
    "0263": {
        "northstar_mix_access_entry_put(uuid,bool,text,text,text,text)",
        "northstar_mix_delivery_dead_letter_move(uuid,uuid,text,text)",
        "northstar_mix_delivery_dead_letter_requeue(uuid)",
        "northstar_mix_invitation_consume(uuid,text,text,bytea)",
        "northstar_mix_invitation_issue(uuid,uuid,text,text,bytea,int8,text)",
    },
    # Migration 0261 replaces two passkey capabilities and the registration
    # with the same signatures.
    "0261": {
        "northstar_passkey_accept(uuid,int8,uuid,uuid,jsonb,int8)",
        "northstar_passkey_challenge(uuid,int8,text,text,jsonb)",
        "northstar_user_register(uuid,text,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,text,uuid,uuid)",
    },
    # Migration 0247 drops and recreates the 0243 hosted-domain predicate
    # with the same signature.
    "0247": {"northstar_jid_is_hosted(text)"},
    # Migration 0248 re-pins the three 0243 MUC capabilities whose remote
    # branches now need a peer credential; their signatures do not change.
    "0248": {
        "northstar_muc_actor_authorize(uuid,text,text)",
        "northstar_muc_room_reserve(uuid,text,uuid,text,bytea,text)",
        "northstar_cluster_muc_occupancy_join(uuid,uuid,uuid,int8,int8,text,uuid,text,text,text,bytea,text,text,uuid,int8,uuid,text,text,text,int4)",
    },
    # Migration 0259 re-pins the room reservation, which now limits remote
    # creators; its signature does not change.
    "0259": {"northstar_muc_room_reserve(uuid,text,uuid,text,bytea,text)"},
    # Migration 0249 re-pins the four private PubSub, PEP and MIX actor
    # proofs whose remote branches now need a peer credential.
    "0249": {
        "northstar_stream_jid_require(text,text)",
        "northstar_mix_participant_require(uuid,uuid,text)",
        "northstar_pep_subscriber_require(text,uuid,text)",
        "northstar_pep_subscription_actor_require(uuid,text,text)",
    },
    # Migration 0260 re-pins the two 0218 actor state capabilities, which now
    # store a row only for a charged state.
    "0260": {
        "northstar_abuse_actor_states_lock(text[],timestamptz)",
        "northstar_abuse_actor_states_persist(text[],timestamptz[],int4[],int4[],timestamptz[],timestamptz[],int8[])",
    },
    "0127": {
        "northstar_sm_claim(bytea,uuid,inet,uuid,text,bool,uuid,int8)",
        "northstar_session_capability_catalog_healthy(text)",
    },
    "0131": {
        "reserve_upload_cleanup_debt()",
        "northstar_upload_bind_capacity_policy(int8,int8,int8)",
        "northstar_upload_capacity_lock()",
        "northstar_upload_complete_cleanup(uuid,uuid)",
        "northstar_upload_complete_storage_job(int8,uuid)",
        "northstar_upload_retire_promotion_for_cleanup(uuid,uuid,int8,uuid)",
        "northstar_upload_record_stage(uuid,uuid,text,text,text,text,bytea,int8,int8)",
        "northstar_upload_release_claim(uuid,uuid)",
        "northstar_upload_complete_promotion(uuid,uuid,uuid,text,text,text,bytea,int8,int8,int8)",
        "northstar_upload_reserve_slot(uuid,uuid,text,text,int8,bytea,int8,int8,text,int8,int8,int8)",
        "northstar_upload_claim_slot(uuid,bytea,int8,int8,int8)",
        "northstar_upload_admit_expired_cleanup()",
        "northstar_upload_delete_owned(uuid,int8,bytea,uuid,uuid)",
        "northstar_upload_capability_catalog_healthy(text)",
    },
    "0141": {
        "northstar_upload_admit_expired_cleanup()",
    },
    "0142": {
        "account_upload_storage_job_capacity()",
        "account_upload_cleanup_capacity()",
    },
    "0143": {"northstar_upload_queue_snapshot()"},
    "0146": {"northstar_upload_capability_catalog_healthy(text)"},
    "0147": {"northstar_upload_capability_catalog_healthy(text)"},
    "0157": {
        "northstar_session_delete_expired_live_leases()",
        "northstar_session_cleanup_live(int8)",
        "northstar_sm_claim(bytea,uuid,inet,uuid,text,bool,uuid,int8)",
        "northstar_sm_take_teardown(text,uuid,uuid,int8,text,uuid,int8)",
        "northstar_sm_activate(uuid,uuid,uuid,int8,inet,uuid,int8,int8)",
        "northstar_sm_release_claim(uuid,uuid)",
        "northstar_sm_claim_authority(uuid,uuid)",
        "northstar_session_transfer_sm(uuid,uuid,uuid,uuid,uuid,text,int8)",
        "northstar_session_capability_catalog_healthy(text)",
    },
    "0158": {"northstar_session_cleanup_live(int8)"},
    "0166": {
        "northstar_user_set_status_api(uuid,int8,bytea,uuid,bool,bool)",
        "northstar_admin_user_lifecycle(uuid,text,int8,uuid,text,text)",
        "northstar_user_quiesce_deletion(uuid,int8)",
    },
    "0169": {
        "northstar_user_register(uuid,text,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,bytea,bool,int4,uuid)",
    },
    "0186": {"northstar_offline_replay_lease_renew(uuid,text,uuid,int8)"},
    "0205": {
        "northstar_cluster_muc_occupancy_join(uuid,uuid,uuid,int8,int8,text,uuid,text,text,text,bytea,text,text,uuid,int8,uuid,text,text,text,int4)",
        "northstar_cluster_muc_occupancy_apply_configuration(uuid,int8)",
    },
    "0207": {"northstar_pep_subscription_insert(uuid,text,text,text,uuid)"},
    "0243": {
        "northstar_stream_credential_bind_actor(text,uuid,text,int8)",
        "northstar_admin_command_lock_claim(text,uuid,text,int8,text,bytea)",
        "northstar_muc_room_configure(uuid,text,bool,bool,bool,bool,bool,int4,text,text,bool,bool,bool,bool,bool,text)",
        "northstar_muc_room_configure_incarnation(uuid,text,bool,bool,bool,bool,bool,int4,text,text,bool,bool,bool,bool,bool,uuid,int8)",
        "northstar_muc_room_lock_configuration_owner(uuid,text)",
        "northstar_muc_room_lock_expired_configuration(uuid)",
        "northstar_muc_room_lock_expired_configurations(int8)",
        "northstar_muc_room_lock_temporary(uuid,uuid,int8)",
        "northstar_muc_room_reserve(uuid,text,uuid,text,bytea,text)",
        "northstar_muc_room_set_subject(uuid,text,text,uuid,uuid,int8)",
        "northstar_muc_room_destroy(uuid,uuid,text,text,text,uuid)",
        "northstar_muc_affiliation_set(uuid,uuid,text,text,bool)",
        "northstar_muc_affiliation_remove(uuid,uuid,text)",
        "northstar_muc_affiliation_clear_nick(uuid,uuid,text)",
        "northstar_muc_affiliation_register_nick(uuid,uuid,text,text,bytea)",
        "northstar_muc_affiliation_admit_member(uuid,uuid,text)",
        "northstar_muc_archive_apply_retraction(uuid,uuid,text,text,text,text,text,uuid,text,text,text)",
        "northstar_muc_destroy_intent_lock(text,text,uuid)",
        "northstar_cluster_muc_operation_record(uuid,uuid,uuid,text,bytea,text,text,text,text,jsonb,uuid,int8,text,text,uuid,int8,jsonb,int8,int8,int8,uuid,jsonb,jsonb)",
        "northstar_cluster_muc_occupancy_join(uuid,uuid,uuid,int8,int8,text,uuid,text,text,text,bytea,text,text,uuid,int8,uuid,text,text,text,int4)",
        "northstar_cluster_muc_occupancy_set_role(uuid,uuid,uuid,int8,text,text,uuid,int8,text)",
        "northstar_cluster_muc_occupancy_set_target_affiliation(uuid,uuid,uuid,int8,text,text,uuid,int8,text)",
    },
    "0235": {
        "northstar_pubsub_subscribe(uuid,text,text,text,text,int8,text,bool,bool,bool,int4,timestamptz,bool,text[],text,int4,timestamptz)"
    },
    "0218": {
        "northstar_abuse_moderation_purge_eligible(uuid,int8)",
        "northstar_abuse_moderation_purge_candidates(int8,int8)",
        "northstar_abuse_moderation_purge_delete(int8,uuid[])",
    },
    "0189": {"northstar_admin_service_messages_claim(uuid,int8)"},
    "0201": {
        "northstar_personal_archive_expire_before(timestamptz,int8)",
        "northstar_personal_archive_expire_by_policy(timestamptz,int8,int8)",
        "northstar_offline_messages_expire_before(timestamptz,int8)",
        "northstar_offline_messages_expire_by_policy(timestamptz,int8,int8)",
        "northstar_offline_message_expire_recipient(uuid,int8,int8)",
    },
    "0199": {
        "northstar_sm_lock_suspended(uuid)",
        "northstar_sm_advance_suspended(uuid,int8,int8)",
        "northstar_sm_expire_before_generation(uuid,int8)",
        "northstar_session_capability_catalog_healthy(text)",
    },
    # Migration 0210 serializes account retention policy writers.
    "0210": {
        "northstar_user_retention_policy_apply(uuid,uuid,int4,int4,int4,int8,int8,int8)",
    },
    # Migration 0214 fails a configuration whose role grant lost its account.
    "0214": {
        "northstar_mix_channel_configure(uuid,text,text,text,bool,int4,int4,bool,bool,bool,text,bool,int8,text[],text[],bool)",
    },
    # Migration 0220 checks registered nicks when a participant changes nick.
    "0220": {
        "northstar_mix_participant_set_nick(uuid,text,text)",
    },
}

# A later migration may DROP an identity a migration introduced (or
# re-pinned). Its loop still pins the original identity; the canonical
# manifest no longer lists it. Each entry names the dropping migration, which
# must contain the exact DROP.
RETIRED_BY_LATER_MIGRATION = {
    # Migration 0266 adds whose share a delivery uses to the outbox enqueue.
    "0225": [("0266", {
            "northstar_pubsub_outbox_enqueue(uuid,uuid,text,int8,text,text,text,text,text,text,bytea,text[],uuid,int4,bool,text,timestamptz,timestamptz,uuid,text,uuid,uuid,bool,text,text)",
        })],
    "0262": [("0266", {
            "northstar_pubsub_outbox_enqueue(uuid,uuid,text,int8,text,text,text,text,text,text,bytea,text[],uuid,int4,bool,text,timestamptz,timestamptz,uuid,text,uuid,uuid,bool,text,text)",
        })],
    # Migration 0263 adds the sender to the MIX delivery event insert.
    "0230": [("0263", {"northstar_mix_delivery_event_insert(uuid,uuid,text,text,uuid,bool,bool)"})],
    # Migration 0245 binds the C2S MIX actors to stream credentials and drops
    # the caller-trusted identities.
    "0211": [("0245", {
            "northstar_mix_access_entry_put(uuid,bool,text,text,text)",
            "northstar_mix_access_entry_remove(uuid,bool,text,text)",
            "northstar_mix_channel_configure(uuid,text,text,text,bool,int4,int4,bool,bool,bool,text,bool,int8,text[],text[],bool)",
            "northstar_mix_channel_create(uuid,text,text,text,bool,int8)",
            "northstar_mix_channel_destroy(uuid,text)",
            "northstar_mix_channel_set_info(uuid,text,text,text,jsonb,int8)",
            "northstar_mix_invitation_issue(uuid,uuid,text,text,bytea,int8)",
        })],
    "0214": [("0245", {
            "northstar_mix_channel_configure(uuid,text,text,text,bool,int4,int4,bool,bool,bool,text,bool,int8,text[],text[],bool)",
            "northstar_mix_participant_join(uuid,text,text,text,text,text,bool,bool,text[])",
            "northstar_mix_participant_leave(uuid,text)",
            "northstar_mix_participant_preferences_put(uuid,uuid,text,text,text,bool)",
            "northstar_mix_participant_set_nick(uuid,text,text)",
            "northstar_mix_registered_nick_put(text,text,text)",
            "northstar_mix_subscriptions_change(uuid,uuid,text[],text[])",
        })],
    "0220": [("0245", {
            "northstar_mix_message_tombstone(uuid,text,text,text)",
            "northstar_mix_participant_set_nick(uuid,text,text)",
        })],
    "0233": [("0245", {
            "northstar_mix_pam_membership_begin_join(uuid,text,text,text,text,text,text,text[])",
            "northstar_mix_pam_membership_begin_leave(uuid,text,text,text,text,text)",
            "northstar_mix_pam_membership_join_local(uuid,uuid,uuid)",
            "northstar_mix_pam_memberships_remove_for_destroy(uuid,text)",
        })],
    # Migration 0244 binds the C2S PEP and PubSub actors to stream credentials
    # and drops the caller-trusted identities.
    "0206": [("0244", {
            "northstar_pep_node_create(uuid,text,text,int4,bool,text,bool,text[],text[])",
            "northstar_pep_node_configure(uuid,text,text,int4,bool,text,bool,text[],text[])",
            "northstar_pep_node_delete(uuid,text)",
            "northstar_pep_items_publish(uuid,text,text[],text[])",
            "northstar_pep_items_replace(uuid,text,text,int4,bool,text,bool,text[],text[],text[],text[])",
            "northstar_pep_items_purge(uuid,text)",
            "northstar_pep_items_retract(uuid,text,text[])",
            "northstar_pep_subscription_insert(uuid,text,text,text,uuid)",
            "northstar_pep_subscription_bind(uuid,text,text,uuid)",
            "northstar_pep_subscription_delete(uuid,text,text,text)",
        })],
    "0207": [("0244", {"northstar_pep_subscription_insert(uuid,text,text,text,uuid)"})],
    "0215": [("0244", {
            "northstar_pubsub_node_create(uuid,text,text,text,text,int4,text,text,bool,bool,bool,bool,text,text,bool,bool,bool,text,text,int4,int4,text,text[],int8,timestamptz)",
            "northstar_pubsub_collection_edge_insert(uuid,uuid,text,timestamptz)",
            "northstar_pubsub_collection_edge_delete(uuid,uuid,text)",
            "northstar_pubsub_node_configure(uuid,text,text,text,int4,text,text,bool,bool,bool,bool,text,text,bool,bool,bool,text,text,int4,int4,text,text[],uuid[],uuid[],timestamptz)",
            "northstar_pubsub_node_purge(uuid,text)",
            "northstar_pubsub_node_delete(uuid,text,text,timestamptz)",
            "northstar_pubsub_items_publish(uuid,text,text[],text[],int8,timestamptz)",
            "northstar_pubsub_items_retract(uuid,text,text[],timestamptz)",
        })],
    "0228": [("0244", {
            "northstar_pubsub_affiliations_apply(uuid,text,text[],text[],timestamptz)",
            "northstar_pubsub_subscription_resolve(uuid,text,text,text,bool,timestamptz)",
            "northstar_pubsub_subscriptions_owner_set(uuid,text,text[],text[],text[],timestamptz)",
            "northstar_pubsub_subscribe(uuid,text,text,text,text,int8,text,bool,bool,bool,int4,timestamptz,bool,text[],text,int4,timestamptz)",
            "northstar_pubsub_subscription_options_set(uuid,text,text,text,text,bool,bool,int4,timestamptz,bool,text[],text,int4,timestamptz)",
            "northstar_pubsub_unsubscribe(uuid,text,text,text,timestamptz)",
        })],
    "0235": [("0244", {"northstar_pubsub_subscribe(uuid,text,text,text,text,int8,text,bool,bool,bool,int4,timestamptz,bool,text[],text,int4,timestamptz)"})],
    "0197": [("0201", {"northstar_offline_messages_clear()"})],
    # Migration 0242 takes the policy arguments out of registration and makes
    # it consume a registration grant from the authentication login.
    "0169": [("0242", {"northstar_user_register(uuid,text,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,bytea,bool,int4,uuid)"})],
    "0198": [(
        "0201",
        {
            "northstar_personal_archive_lock_original(uuid,uuid)",
            "northstar_personal_archive_replace_display(uuid,uuid,text,text)",
        },
    )],
    "0200": [(
        "0201",
        {
            "northstar_personal_archive_lock_table_share()",
            "northstar_offline_messages_lock_table_share()",
            "northstar_audit_log_lock_table_share()",
        },
    )],
    # Migration 0236 binds the REST administrator and owner capabilities to
    # the caller's API session bearer and drops the actor-only identities.
    "0161": [("0236", {"northstar_lock_legal_hold_export(uuid,uuid,bool)"})],
    "0201": [("0236", {"northstar_offline_messages_clear(uuid)"})],
    "0202": [("0236", {"northstar_muc_retention_policy_apply(uuid,uuid,int4,int8)"})],
    "0209": [(
        "0236",
        {
            "northstar_user_retention_policy_apply(uuid,uuid,int4,int4,int4,int8,int8,int8)",
            "northstar_legal_hold_create(uuid,uuid,text,text,text,uuid,text[],uuid[])",
        },
    )],
    "0210": [(
        "0236",
        {
            "northstar_user_retention_policy_apply(uuid,uuid,int4,int4,int4,int8,int8,int8)",
            "northstar_governance_export_lease_lock(uuid,uuid,text)",
            "northstar_audit_export_lease_open(uuid,uuid,timestamptz,timestamptz,int4)",
            "northstar_legal_hold_export_lease_open(uuid,uuid,uuid,int4)",
            "northstar_governance_export_lease_complete(uuid,uuid,text)",
        },
    )],
    # Migration 0237 binds the remaining REST administrator capabilities to
    # the caller's API session bearer: the actor-only identities gain a
    # trailing bearer argument and the digest-bound ones take the bearer in
    # place of the digest.
    "0113": [("0237", {"northstar_upload_retry_dead_letter(uuid,int8,bytea,text,int8,uuid,uuid)"})],
    "0166": [("0237", {"northstar_user_set_status_api(uuid,int8,bytea,uuid,bool,bool)"})],
    "0170": [("0237", {"northstar_user_revoke_compromised_credentials_api(uuid,int8,bytea,uuid)"})],
    "0177": [(
        "0237",
        {
            "northstar_invitation_create(uuid,uuid,bytea,text,int4,int4,uuid)",
            "northstar_invitation_revoke(uuid,uuid,uuid)",
        },
    )],
    "0208": [
        ("0237", {"northstar_abuse_moderation_update(text,uuid,uuid,text,text,uuid)"}),
        # Migration 0246 binds the report and appeal actors to the API
        # session bearer and drops the caller-trusted identities.
        ("0246", {
            "northstar_abuse_report_create(uuid,uuid,text,text,text,uuid[],text[],text[],uuid)",
            "northstar_abuse_appeal_create(uuid,uuid,uuid,text,uuid)",
        }),
    ],
    "0216": [
        (
            "0237",
            {
                "northstar_api_operation_reconcile(uuid,uuid,int8,bool,jsonb,text)",
                "northstar_api_operation_target_reconcile(uuid,uuid,int8,bool,jsonb,text)",
            },
        ),
        # Migration 0241 binds the journal's enqueue and both cancels to the
        # administrator's API session bearer.
        (
            "0241",
            {
                "northstar_api_operation_enqueue(uuid,uuid,uuid,int8,text,text,text,int2,jsonb,int4,int8,uuid)",
                "northstar_api_operation_cancel_pending(uuid,uuid)",
                "northstar_api_operation_cancel_request(uuid,uuid)",
            },
        ),
    ],
    "0227": [("0237", {"northstar_admin_runtime_setting_set(uuid,int8,text,bool,uuid,text)"})],
    # Migration 0238 binds the account owner's REST capabilities to the
    # caller's API session bearer: each takes the bearer in place of the
    # digest. The baseline password change and recovery generation have no
    # migration-local security loop to retire them from.
    "0145": [(
        "0238",
        {
            "northstar_passkey_challenge(uuid,int8,text,bytea,jsonb)",
            "northstar_passkey_register(uuid,int8,bytea,bytea,jsonb,text)",
            "northstar_passkey_remove(uuid,int8,bytea,uuid)",
        },
    )],
    "0174": [
        ("0238", {"northstar_api_session_hold(uuid,bytea,bool)"}),
        ("0239", {"northstar_api_session_create(uuid,uuid,int8,bytea,int4,uuid)"}),
    ],
    # Migration 0239 makes the FAST token write consume an authentication
    # grant; the 0124 login replacement is retired the same way.
    "0173": [(
        "0239",
        {
            "northstar_fast_issue(uuid,uuid,uuid,text,bytea,bytea,int8,int4,int4,timestamptz,timestamptz)",
        },
    )],
    "0124": [(
        "0239",
        {"northstar_user_apply_login(uuid,text,int8,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea)"},
    )],
    "0178": [(
        "0238",
        {
            "northstar_omemo_recovery_prepare(uuid,int8,bytea,uuid,int8,bytea)",
            "northstar_omemo_recovery_seal(uuid,int8,bytea,uuid,bytea)",
            "northstar_omemo_recovery_consume(uuid,int8,bytea,uuid,bytea,bytea)",
            "northstar_omemo_recovery_revoke(uuid,int8,bytea,uuid)",
        },
    )],
}

# A replacement migration may preserve a callable identity while changing its
# body.  A separate successor can re-establish the identity's complete
# SECURITY DEFINER contract without rewriting an already-applied migration.
# This mapping is deliberately exact and versioned: it is not a blanket
# future-migration exemption for incomplete routine hardening.
REPLACEMENT_HARDENING_SUCCESSORS = {
    ("0139", "northstar_upload_admit_expired_cleanup()"): "0141",
    ("0140", "account_upload_storage_job_capacity()"): "0142",
    ("0140", "account_upload_cleanup_capacity()"): "0142",
}

ROW = re.compile(
    r"^\s*\('([^']+\([^']*\))','(runtime|storage|command|auth|private)',"
    r"'(baseline-0111|0112|0113|0114|0126|0127|0128|0131|0144|0145|0146|0149|0150|0151|0153|0154|0155|0156|0157|0161|0162|0170|0171|0173|0174|0175|0176|0177|0178|0179|0180|0181|0182|0183|0184|0185|0187|0188|0193|0194|0196|0197|0198|0200|0201|0202|0203|0204|0206|0208|0209|0210|0211|0212|0213|0214|0215|0216|0217|0218|0219|0220|0221|0222|0223|0224|0225|0226|0227|0228|0229|0230|0231|0232|0233|0234|0236|0237|0238|0239|0240|0241|0242|0243|0244|0245|0246|0247|0248|0250|0251|0252|0253|0254|0255|0256|0257|0262|0263|0266|0268|0269)'\)[,;]\s*$",
    re.MULTILINE,
)
RELATION_ROW = re.compile(
    r"^\s*\('([a-z_][a-z0-9_]*)',(TRUE|FALSE),(TRUE|FALSE),(TRUE|FALSE),"
    r"(TRUE|FALSE),'(sqlx|[0-9]{4})'\)[,;]\s*$",
    re.MULTILINE,
)
TABLE_LIFECYCLE = re.compile(
    r"^(?:CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"
    r"(?P<create>[a-z_][a-z0-9_]*)\s*\(|DROP\s+TABLE\s+"
    r"(?:IF\s+EXISTS\s+)?(?P<drop>[a-z_][a-z0-9_]*)\s*;)",
    re.IGNORECASE | re.MULTILINE,
)
LEDGER_ROW = re.compile(
    r"^\s*\(([0-9]+),'((?:[^']|'')*)',"
    r"pg_catalog\.decode\('([0-9a-f]{96})','hex'\)\)[,;]\s*$",
    re.MULTILINE,
)
QUOTED_SIGNATURE = re.compile(r"'([^']+\([^']*\))'")
CREATE_ROUTINE = re.compile(
    r"\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:FUNCTION|PROCEDURE)\s+([a-z][a-z0-9_]*)\s*\(",
    re.IGNORECASE,
)
ROUTINE_HEADER = re.compile(
    r"\bCREATE\s+(?:OR\s+REPLACE\s+)?(?P<kind>FUNCTION|PROCEDURE)\s+"
    r"(?P<name>(?:\"(?:[^\"]|\"\")*\"|[a-z_][a-z0-9_$]*)"
    r"(?:\.(?:\"(?:[^\"]|\"\")*\"|[a-z_][a-z0-9_$]*))?)\s*\(",
    re.IGNORECASE,
)
DROP_ROUTINE_HEADER = re.compile(
    r"\bDROP\s+(?P<kind>FUNCTION|PROCEDURE)\s+(?:IF\s+EXISTS\s+)?"
    r"(?P<name>(?:\"(?:[^\"]|\"\")*\"|[a-z_][a-z0-9_$]*)"
    r"(?:\.(?:\"(?:[^\"]|\"\")*\"|[a-z_][a-z0-9_$]*))?)\s*\(",
    re.IGNORECASE,
)
ALTER_ROUTINE_HEADER = re.compile(
    r"\bALTER\s+(?P<kind>FUNCTION|PROCEDURE)\s+"
    r"(?P<name>(?:\"(?:[^\"]|\"\")*\"|[a-z_][a-z0-9_$]*)"
    r"(?:\.(?:\"(?:[^\"]|\"\")*\"|[a-z_][a-z0-9_$]*))?)\s*\(",
    re.IGNORECASE,
)
INVALID_QUALIFIED_ALIAS = re.compile(
    r"\bpg_catalog\s*\.\s*(?:bigint|bigserial|boolean|integer|int|smallint|"
    r"smallserial|serial|serial2|serial4|serial8|real|float|decimal|dec|double\s+precision|"
    r"bit\s+varying|character\s+varying|char\s+varying|character|"
    r"national\s+character(?:\s+varying)?|nchar(?:\s+varying)?|"
    r"time(?:stamp)?\s+with(?:out)?\s+time\s+zone)\b",
    re.IGNORECASE,
)
HARDCODED_PUBLIC_SCHEMA = re.compile(
    r'(?<![a-z0-9_$])(?:public|"public")\s*\.\s*'
    r'(?:[a-z_][a-z0-9_$]*|"(?:[^"]|"")+")',
    re.IGNORECASE,
)
TYPE_ALIASES = {
    "bigint": "int8",
    "boolean": "bool",
    "integer": "int4",
    "smallint": "int2",
    "real": "float4",
    "doubleprecision": "float8",
    "decimal": "numeric",
    "charactervarying": "varchar",
    "character": "bpchar",
    "timestampwithtimezone": "timestamptz",
    "timestampwithouttimezone": "timestamp",
}


def fail(message: str) -> "NoReturn":
    print(f"database capability manifest check failed: {message}", file=sys.stderr)
    raise SystemExit(1)


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as error:
        fail(f"could not read {path.relative_to(ROOT)}: {error}")


def module_source(path: Path, command: str = "cat", declaration: str | None = None) -> str:
    arguments = [
        "node", "scripts/lib/source-module.mjs", command, "--production",
        path.relative_to(ROOT).as_posix(),
    ]
    if declaration is not None:
        arguments.append(declaration)
    try:
        return subprocess.check_output(arguments, cwd=ROOT, text=True, stderr=subprocess.PIPE)
    except (OSError, subprocess.CalledProcessError) as error:
        detail = error.stderr.strip() if isinstance(error, subprocess.CalledProcessError) else error
        fail(f"could not read {path.relative_to(ROOT)}: {detail}")


def module_parts(path: Path) -> list[tuple[Path, str]]:
    return [
        (ROOT / name, read(ROOT / name))
        for name in module_source(path, "files").splitlines()
    ]


def signatures_between(text: str, start: str, end: str) -> list[str]:
    start_index = text.find(start)
    if start_index < 0:
        fail(f"missing manifest boundary: {start!r}")
    end_index = text.find(end, start_index + len(start))
    if end_index < 0:
        fail(f"missing manifest boundary: {end!r}")
    return QUOTED_SIGNATURE.findall(text[start_index:end_index])


def require_exact(label: str, actual: list[str] | set[str], expected: set[str]) -> None:
    actual_list = list(actual)
    duplicates = sorted(name for name, count in Counter(actual_list).items() if count != 1)
    if duplicates:
        fail(f"{label} contains duplicate signatures: {', '.join(duplicates)}")
    actual_set = set(actual_list)
    missing = sorted(expected - actual_set)
    unexpected = sorted(actual_set - expected)
    if missing or unexpected:
        details = []
        if missing:
            details.append("missing=" + ", ".join(missing))
        if unexpected:
            details.append("unexpected=" + ", ".join(unexpected))
        fail(f"{label} drifted ({'; '.join(details)})")


def matching_parenthesis(text: str, opening: int) -> int:
    depth = 0
    quote: str | None = None
    index = opening
    while index < len(text):
        char = text[index]
        if quote:
            if char == quote:
                if index + 1 < len(text) and text[index + 1] == quote:
                    index += 2
                    continue
                quote = None
        elif char in ("'", '"'):
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    fail("unterminated CREATE FUNCTION argument list")


def split_arguments(arguments: str) -> list[str]:
    if not arguments.strip():
        return []
    parts: list[str] = []
    start = 0
    depth = 0
    quote: str | None = None
    for index, char in enumerate(arguments):
        if quote:
            if char == quote:
                quote = None
        elif char in ("'", '"'):
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "," and depth == 0:
            parts.append(arguments[start:index])
            start = index + 1
    parts.append(arguments[start:])
    return parts


def normalize_identity_type(argument: str) -> str | None:
    argument = re.split(r"\bDEFAULT\b|=", argument, maxsplit=1, flags=re.IGNORECASE)[0]
    argument = re.sub(r"/\*.*?\*/|--[^\r\n]*", " ", argument, flags=re.DOTALL)
    tokens = argument.strip().split()
    if not tokens:
        fail("empty function argument in CREATE FUNCTION")
    mode = "in"
    if tokens[0].lower() in {"in", "out", "inout", "variadic"}:
        mode = tokens.pop(0).lower()
    if mode == "out":
        return None
    if not tokens:
        fail("function argument mode has no type")
    first = tokens[0].strip('"').lower()
    known_type_start = (
        first.startswith("pg_catalog.")
        or first in TYPE_ALIASES
        or first
        in {
            "aclitem", "bit", "bool", "bpchar", "bytea", "cidr", "date",
            "float4", "float8", "inet", "int2", "int4", "int8", "interval",
            "json", "jsonb", "name", "numeric", "oid", "record", "regclass",
            "regprocedure", "text", "time", "timestamp", "timestamptz",
            "timetz", "trigger", "uuid", "varbit", "varchar", "xml",
        }
    )
    type_tokens = tokens if len(tokens) == 1 or known_type_start else tokens[1:]
    if not type_tokens:
        fail(f"function argument has no identity type: {argument!r}")
    identity = "".join(type_tokens).replace('"', "").lower()
    identity = re.sub(r"^pg_catalog\.", "", identity)
    array_suffix = ""
    while identity.endswith("[]"):
        identity = identity[:-2]
        array_suffix += "[]"
    identity = re.sub(r"\([^)]*\)$", "", identity)
    identity = TYPE_ALIASES.get(identity, identity)
    return identity + array_suffix


def normalized_routine_signature(text: str, match: re.Match[str]) -> tuple[str, int]:
    opening = match.end() - 1
    closing = matching_parenthesis(text, opening)
    arguments = [
        normalized
        for argument in split_arguments(text[opening + 1 : closing])
        if (normalized := normalize_identity_type(argument)) is not None
    ]
    raw_name = match.group("name").split(".")[-1].replace('"', "")
    return f"{raw_name.lower()}({','.join(arguments)})", closing


def normalized_routine_definitions(text: str) -> list[tuple[str, bool, str, int]]:
    definitions: list[tuple[str, bool, str, int]] = []
    for match in ROUTINE_HEADER.finditer(text):
        opening = match.end() - 1
        signature, closing = normalized_routine_signature(text, match)

        dollar = re.search(r"\bAS\s+(\$[a-z0-9_]*\$)", text[closing:], re.IGNORECASE)
        if dollar:
            body_open = closing + dollar.start(1)
            delimiter = dollar.group(1)
            body_close = text.find(delimiter, body_open + len(delimiter))
            if body_close < 0:
                fail(f"unterminated body for {signature}")
            statement_end = text.find(";", body_close + len(delimiter))
            if statement_end < 0:
                statement_end = body_close + len(delimiter)
            clauses = (
                text[closing + 1 : body_open]
                + text[body_close + len(delimiter) : statement_end]
            )
        else:
            statement_end = text.find(";", closing)
            clauses = text[closing + 1 : statement_end if statement_end >= 0 else len(text)]
        definitions.append(
            (
                signature,
                bool(re.search(r"\bSECURITY\s+DEFINER\b", clauses, re.IGNORECASE)),
                match.group("kind").lower(),
                match.start(),
            )
        )
    return definitions


def normalized_dropped_routines(text: str) -> list[tuple[str, str, int]]:
    dropped: list[tuple[str, str, int]] = []
    for match in DROP_ROUTINE_HEADER.finditer(text):
        signature, _ = normalized_routine_signature(text, match)
        dropped.append((signature, match.group("kind").lower(), match.start()))
    return dropped


def normalized_altered_security_modes(text: str) -> list[tuple[str, bool, str, int]]:
    altered: list[tuple[str, bool, str, int]] = []
    for match in ALTER_ROUTINE_HEADER.finditer(text):
        signature, closing = normalized_routine_signature(text, match)
        statement_end = text.find(";", closing)
        clauses = text[closing + 1 : statement_end if statement_end >= 0 else len(text)]
        mode = re.search(r"\bSECURITY\s+(DEFINER|INVOKER)\b", clauses, re.IGNORECASE)
        if mode:
            altered.append(
                (
                    signature,
                    mode.group(1).lower() == "definer",
                    match.group("kind").lower(),
                    match.start(),
                )
            )
    return altered


def mask_sql_comments(text: str) -> str:
    """Replace SQL comments with spaces without hiding quoted SQL text.

    Migration functions use dollar-quoted bodies, so comments inside those
    bodies are still SQL comments and must be masked. Single- and
    double-quoted text is preserved: a dynamically constructed
    ``public.table`` reference remains a schema-neutrality violation.
    """
    result = list(text)
    index = 0
    quote: str | None = None
    block_depth = 0
    while index < len(text):
        character = text[index]
        following = text[index + 1] if index + 1 < len(text) else ""
        if block_depth:
            if character == "/" and following == "*":
                result[index] = result[index + 1] = " "
                block_depth += 1
                index += 2
                continue
            if character == "*" and following == "/":
                result[index] = result[index + 1] = " "
                block_depth -= 1
                index += 2
                continue
            if character not in "\r\n":
                result[index] = " "
            index += 1
            continue
        if quote:
            if character == quote:
                if following == quote:
                    index += 2
                    continue
                quote = None
            index += 1
            continue
        if character in ("'", '"'):
            quote = character
            index += 1
            continue
        if character == "-" and following == "-":
            result[index] = result[index + 1] = " "
            index += 2
            while index < len(text) and text[index] not in "\r\n":
                result[index] = " "
                index += 1
            continue
        if character == "/" and following == "*":
            result[index] = result[index + 1] = " "
            block_depth = 1
            index += 2
            continue
        index += 1
    return "".join(result)


CATALOG_CHAR_COLUMNS = (
    "defaclobjtype",
    "relkind",
    "prokind",
    "typtype",
    "tgenabled",
    "deptype",
)


def source_line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def assert_catalog_char_concatenation_safe(path: Path, text: str) -> None:
    """Reject ambiguous ``text || pg_catalog.\"char\"`` expressions.

    PostgreSQL's catalog discriminator columns use its internal one-byte
    ``\"char\"`` type.  Unlike ordinary ``char``, it has no unique implicit
    concatenation path to text, so an audit query can fail before reporting a
    privilege drift.  A surrounding CAST is naturally outside these direct
    operand patterns and an explicit ``::text`` is accepted.
    """

    columns = "|".join(CATALOG_CHAR_COLUMNS)
    operand = rf"(?:[a-z_][a-z0-9_]*\s*\.\s*)?(?:{columns})"
    patterns = (
        re.compile(
            rf"(?P<field>{operand})\s*(?P<cast>::\s*(?:pg_catalog\s*\.\s*)?text)?"
            r"\s*\|\|",
            re.IGNORECASE,
        ),
        re.compile(
            r"\|\|\s*(?P<field>"
            + operand
            + r")\s*(?P<cast>::\s*(?:pg_catalog\s*\.\s*)?text)?",
            re.IGNORECASE,
        ),
    )
    masked = mask_sql_comments(text)
    for pattern in patterns:
        for match in pattern.finditer(masked):
            if match.group("cast") is None:
                fail(
                    f"{path.relative_to(ROOT)}:{source_line(text, match.start())} "
                    f"concatenates catalog internal-char column {match.group('field')!r} "
                    "without an explicit text cast"
                )


def assert_sequence_privilege_dispatch_safe(path: Path, text: str) -> None:
    """Require pg_class OIDs to be type-dispatched through CASE.

    SQL AND/OR evaluation order is deliberately unspecified.  Guarding
    ``has_sequence_privilege(..., relation.oid, ...)`` with a neighbouring
    ``relkind='S'`` predicate is therefore unsafe: PostgreSQL may invoke the
    sequence-only helper for a table or TOAST relation before applying the
    predicate.
    """

    masked = mask_sql_comments(text)
    call_pattern = re.compile(
        r"\b(?:pg_catalog\s*\.\s*)?has_sequence_privilege\s*\(",
        re.IGNORECASE,
    )
    for match in call_pattern.finditer(masked):
        opening = masked.find("(", match.start(), match.end())
        closing = matching_parenthesis(masked, opening)
        arguments = split_arguments(masked[opening + 1 : closing])
        if len(arguments) < 2:
            fail(
                f"{path.relative_to(ROOT)}:{source_line(text, match.start())} "
                "has_sequence_privilege call has fewer than two arguments"
            )
        oid = re.fullmatch(
            r"\s*([a-z_][a-z0-9_]*)\s*\.\s*oid\s*",
            arguments[1],
            re.IGNORECASE,
        )
        if oid is None:
            # A literal regclass/name is already constrained to a sequence by
            # PostgreSQL's argument resolution and needs no pg_class dispatch.
            continue
        alias = re.escape(oid.group(1))
        prefix_start = max(0, match.start() - 1200)
        prefix = masked[prefix_start : match.start()]
        guards = list(
            re.finditer(
                rf"\bCASE\s+WHEN\s+{alias}\s*\.\s*relkind\s*=\s*'S'\s+THEN\b",
                prefix,
                re.IGNORECASE,
            )
        )
        if not guards:
            fail(
                f"{path.relative_to(ROOT)}:{source_line(text, match.start())} "
                f"passes {oid.group(1)}.oid to has_sequence_privilege without "
                "CASE dispatch on the same relkind"
            )
        guard = guards[-1]
        if re.search(r"\bEND\b", prefix[guard.end() :], re.IGNORECASE):
            fail(
                f"{path.relative_to(ROOT)}:{source_line(text, match.start())} "
                "has_sequence_privilege is outside the nearest relkind CASE branch"
            )
        suffix = masked[closing + 1 : closing + 1400]
        if re.search(r"\bEND\b", suffix, re.IGNORECASE) is None:
            fail(
                f"{path.relative_to(ROOT)}:{source_line(text, match.start())} "
                "relkind CASE guarding has_sequence_privilege is unterminated"
            )


def assert_captured_psql_includes_are_quiet(path: Path, text: str) -> None:
    """Prevent psql command tags from corrupting captured scalar results."""

    lines = text.splitlines()
    assignment = re.compile(r"^\s*[a-z_][a-z0-9_]*\s*=\s*\$\(", re.IGNORECASE)
    delimiter = re.compile(r"<<-?\s*['\"]?([a-z_][a-z0-9_]*)['\"]?\s*$", re.IGNORECASE)
    include = re.compile(r"^\s*\\i(?:r)?(?:\s|$)", re.IGNORECASE)
    index = 0
    while index < len(lines):
        if assignment.search(lines[index]) is None:
            index += 1
            continue
        # A complete one-line substitution cannot capture a later heredoc;
        # do not let a subsequent psql invocation become part of this header.
        if lines[index].rstrip().endswith(")") and delimiter.search(lines[index]) is None:
            index += 1
            continue
        header = [lines[index]]
        opening_line = index
        tag: str | None = None
        cursor = index
        while cursor < min(len(lines), index + 24):
            if cursor != index:
                header.append(lines[cursor])
            found = delimiter.search(lines[cursor])
            if found:
                tag = found.group(1)
                break
            if cursor != index and lines[cursor].strip() == ")":
                break
            cursor += 1
        if tag is None or "psql" not in "\n".join(header).lower():
            index += 1
            continue
        body_start = cursor + 1
        body_end = body_start
        while body_end < len(lines) and lines[body_end].strip() != tag:
            body_end += 1
        if body_end == len(lines):
            fail(f"{path.relative_to(ROOT)}:{opening_line + 1} has an unterminated psql heredoc")
        if any(include.search(line) for line in lines[body_start:body_end]):
            invocation = "\n".join(header)
            if re.search(r"(?:^|\s)(?:--quiet|-q)(?=\s|$)", invocation) is None:
                fail(
                    f"{path.relative_to(ROOT)}:{opening_line + 1} captures a psql "
                    "heredoc containing \\i/\\ir without --quiet"
                )
        index = body_end + 1


def assert_dynamic_search_path_quoting(path: Path, text: str) -> None:
    """Reject dynamic schema interpolation that does not quote identifiers."""

    masked = mask_sql_comments(text)
    unsafe_patterns = (
        re.compile(r"search_path=pg_catalog,[^'\"\r\n]{0,160}%s", re.IGNORECASE),
        re.compile(r"search_path=pg_catalog,[^'\"\r\n]{0,160}\{\}", re.IGNORECASE),
        re.compile(
            r"(['\"]search_path=pg_catalog,\s*['\"])\s*\|\|"
            r"(?!\s*(?:pg_catalog\s*\.\s*)?quote_ident\s*\()",
            re.IGNORECASE,
        ),
    )
    for pattern in unsafe_patterns:
        match = pattern.search(masked)
        if match:
            fail(
                f"{path.relative_to(ROOT)}:{source_line(text, match.start())} "
                "constructs a dynamic search_path without identifier quoting"
            )


def assert_canonical_int2_literals_are_typed(
    path: Path, text: str, signatures: list[str]
) -> None:
    """Reject untyped integer literals at canonical SMALLINT call positions."""

    by_name_and_arity: dict[tuple[str, int], list[list[str]]] = {}
    for signature in signatures:
        name, raw_arguments = signature[:-1].split("(", 1)
        argument_types = raw_arguments.split(",") if raw_arguments else []
        if "int2" in argument_types:
            by_name_and_arity.setdefault((name, len(argument_types)), []).append(argument_types)

    for (name, _), candidate_types in by_name_and_arity.items():
        call_pattern = re.compile(
            rf"\b(?:SELECT|PERFORM)\s+(?:\*\s+FROM\s+)?{re.escape(name)}\s*\(",
            re.IGNORECASE,
        )
        for match in call_pattern.finditer(text):
            opening = text.find("(", match.start(), match.end())
            closing = matching_parenthesis(text, opening)
            arguments = split_arguments(text[opening + 1 : closing])
            matching_types = [types for types in candidate_types if len(types) == len(arguments)]
            if len(matching_types) != 1:
                continue
            for position, argument_type in enumerate(matching_types[0]):
                if argument_type != "int2":
                    continue
                if re.fullmatch(r"\s*[+-]?[0-9]+\s*", arguments[position]):
                    fail(
                        f"{path.relative_to(ROOT)}:{source_line(text, match.start())} "
                        f"calls {name} with an untyped numeric literal at SMALLINT "
                        f"argument {position + 1}"
                    )


def repository_migration_ledger() -> list[tuple[int, str, str]]:
    rows: list[tuple[int, str, str]] = []
    seen: set[int] = set()
    migration_name = re.compile(
        r"^([0-9]{4})_([a-z0-9]+(?:_[a-z0-9]+)*)\.sql$"
    )
    candidates = sorted((ROOT / "migrations").glob("*.sql"))
    if not candidates:
        fail("repository contains no numbered SQL migrations")
    for path in candidates:
        match = migration_name.fullmatch(path.name)
        if match is None:
            fail(f"non-canonical migration filename: {path.name}")
        version = int(match.group(1), 10)
        if version <= 0 or version in seen:
            fail(f"duplicate or invalid migration version: {path.name}")
        seen.add(version)
        description = match.group(2).replace("_", " ")
        migration_bytes = path.read_bytes()
        if b"\r" in migration_bytes:
            fail(
                "migration SQL must use repository-canonical LF line endings: "
                f"{path.name}"
            )
        checksum = hashlib.sha384(migration_bytes).hexdigest()
        rows.append((version, description, checksum))
    rows.sort(key=lambda row: row[0])
    if not {113, 114, 115}.issubset(seen):
        fail("repository migration ledger lost the 0113/0114/0115 boundary")
    return rows


SM_CLEANUP_CLAIM_QUERY = """    DELETE FROM deployment_session_binding_claims claim
     WHERE claim.connection_id IN (
         SELECT candidate.connection_id
           FROM deployment_session_binding_claims candidate
          WHERE candidate.expires_at<=clock_timestamp()
          ORDER BY candidate.expires_at,candidate.connection_id
          LIMIT LEAST(GREATEST(requested_limit,1),10000)
          FOR UPDATE SKIP LOCKED
     );"""


def sm_cleanup_definition(migration: Path, text: str) -> str:
    definitions = re.findall(
        r"^CREATE OR REPLACE FUNCTION northstar_session_cleanup_live\(requested_limit BIGINT\)\n"
        r"[\s\S]*?^\$\$;",
        text,
        re.MULTILINE,
    )
    if len(definitions) != 1:
        fail(f"{migration.name} must contain exactly one complete SM cleanup replacement")
    return definitions[0]


def assert_sm_cleanup_alias_forward_fix(original: str, replacement: str) -> None:
    # Compare the complete CREATE statement, not just selected predicates. The
    # only permitted delta is one table alias and its four qualifiers within
    # this first subquery; the later candidate loop record must be unchanged.
    if original.count(SM_CLEANUP_CLAIM_QUERY) != 1:
        fail("migration 0157 SM cleanup binding-claims subquery drifted")
    expected = original.replace(
        SM_CLEANUP_CLAIM_QUERY,
        SM_CLEANUP_CLAIM_QUERY.replace("candidate", "expired_claim"),
        1,
    )
    if replacement != expected:
        fail("migration 0158 SM cleanup must differ from 0157 only by the expired_claim alias")


def static_parser_regressions() -> None:
    from contextlib import redirect_stderr
    from io import StringIO

    def rejects(check: object, *arguments: object) -> bool:
        try:
            with redirect_stderr(StringIO()):
                check(*arguments)  # type: ignore[operator]
        except SystemExit as error:
            return error.code == 1
        return False

    cleanup_original = (
        "DECLARE candidate deployment_session_leases%ROWTYPE;\n"
        + SM_CLEANUP_CLAIM_QUERY
        + "\nFOR candidate IN SELECT lease.* FROM deployment_session_leases lease LOOP\n"
        + "PERFORM candidate.connection_id; END LOOP;\n"
    )
    cleanup_replacement = cleanup_original.replace(
        SM_CLEANUP_CLAIM_QUERY,
        SM_CLEANUP_CLAIM_QUERY.replace("candidate", "expired_claim"),
        1,
    )
    assert_sm_cleanup_alias_forward_fix(cleanup_original, cleanup_replacement)
    for drift in (
        cleanup_original,
        cleanup_replacement.replace("SELECT expired_claim.connection_id", "SELECT candidate.connection_id"),
        cleanup_replacement.replace("binding_claims expired_claim", "binding_claims candidate"),
        cleanup_replacement.replace("candidate", "expired_claim"),
        cleanup_replacement.replace("10000", "10001"),
        cleanup_replacement.replace("FOR UPDATE SKIP LOCKED", "FOR UPDATE"),
    ):
        if not rejects(assert_sm_cleanup_alias_forward_fix, cleanup_original, drift):
            fail("SM cleanup alias/record collision or non-alias body drift was not detected")

    fixture = ROOT / "scripts/check-database-capability-manifest.py"
    sample = """
      CREATE FUNCTION overloaded(value BIGINT) RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;
      CREATE FUNCTION overloaded(value pg_catalog.int4) RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;
    """
    signatures = [signature for signature, _, _, _ in normalized_routine_definitions(sample)]
    if signatures != ["overloaded(int8)", "overloaded(int4)"]:
        fail("function-signature parser no longer distinguishes normalized overloads")
    if not INVALID_QUALIFIED_ALIAS.search("x pg_catalog.BIGINT"):
        fail("invalid pg_catalog-qualified alias regression was not detected")
    if INVALID_QUALIFIED_ALIAS.search("x pg_catalog.int8"):
        fail("canonical pg_catalog type was mistaken for an invalid alias")
    if not INVALID_QUALIFIED_ALIAS.search("x pg_catalog.serial8"):
        fail("invalid pg_catalog-qualified serial alias regression was not detected")
    procedure = """
      CREATE PROCEDURE rotate(value BIGINT) LANGUAGE SQL SECURITY DEFINER
      AS $$ SELECT 1 $$;
    """
    parsed = normalized_routine_definitions(procedure)
    if parsed[0][:3] != ("rotate(int8)", True, "procedure"):
        fail("SECURITY DEFINER procedure parser regression")
    altered = normalized_altered_security_modes(
        "ALTER PROCEDURE rotate(BIGINT) SECURITY DEFINER;"
    )
    if altered[0][:3] != ("rotate(int8)", True, "procedure"):
        fail("ALTER PROCEDURE SECURITY DEFINER parser regression")
    lifecycle = """
      DROP FUNCTION IF EXISTS revived();
      CREATE FUNCTION revived() RETURNS void LANGUAGE sql SECURITY DEFINER
      AS $$ SELECT 1 $$;
    """
    definition_position = normalized_routine_definitions(lifecycle)[0][3]
    drop_position = normalized_dropped_routines(lifecycle)[0][2]
    if drop_position > definition_position:
        fail("routine lifecycle parser lost DROP-before-CREATE ordering")
    comment_only = mask_sql_comments(
        "-- prose may mention public.users\n"
        "/* nested /* public.audit_log */ comment */ SELECT users.id FROM users;"
    )
    if HARDCODED_PUBLIC_SCHEMA.search(comment_only):
        fail("schema-neutrality parser treated a SQL comment as executable SQL")
    dynamic_sql = mask_sql_comments("EXECUTE 'SELECT id FROM public.users';")
    if not HARDCODED_PUBLIC_SCHEMA.search(dynamic_sql):
        fail("schema-neutrality parser lost a hard-coded dynamic SQL reference")
    if not rejects(
        assert_catalog_char_concatenation_safe,
        fixture,
        "SELECT 'relation=' || relation.relkind;",
    ):
        fail("catalog internal-char concatenation regression was not detected")
    assert_catalog_char_concatenation_safe(
        fixture, "SELECT 'relation=' || relation.relkind::pg_catalog.text;"
    )
    if not rejects(
        assert_sequence_privilege_dispatch_safe,
        fixture,
        "SELECT relation.relkind='S' AND "
        "pg_catalog.has_sequence_privilege(current_user,relation.oid,'UPDATE');",
    ):
        fail("unsafe sequence privilege short-circuit regression was not detected")
    assert_sequence_privilege_dispatch_safe(
        fixture,
        "SELECT CASE WHEN relation.relkind='S' THEN "
        "pg_catalog.has_sequence_privilege(current_user,relation.oid,'UPDATE') "
        "ELSE FALSE END;",
    )
    unsafe_capture = """result=$(control_psql --tuples-only <<'PSQL'
\\i manifest.sql
SELECT TRUE;
PSQL
)
"""
    if not rejects(assert_captured_psql_includes_are_quiet, fixture, unsafe_capture):
        fail("captured psql include without --quiet was not detected")
    assert_captured_psql_includes_are_quiet(
        fixture, unsafe_capture.replace("--tuples-only", "--quiet --tuples-only")
    )
    if not rejects(
        assert_dynamic_search_path_quoting,
        fixture,
        "expected := 'search_path=pg_catalog, ' || migration_schema || ', pg_temp';",
    ):
        fail("unquoted dynamic search_path regression was not detected")
    assert_dynamic_search_path_quoting(
        fixture,
        "expected := 'search_path=pg_catalog, ' || "
        "pg_catalog.quote_ident(migration_schema) || ', pg_temp';",
    )
    if not rejects(
        assert_canonical_int2_literals_are_typed,
        fixture,
        "SELECT northstar_probe('x',0);",
        ["northstar_probe(text,int2)"],
    ):
        fail("untyped canonical SMALLINT call regression was not detected")
    assert_canonical_int2_literals_are_typed(
        fixture,
        "SELECT northstar_probe('x',0::pg_catalog.int2);",
        ["northstar_probe(text,int2)"],
    )


expected_migration_ledger = repository_migration_ledger()
ledger_text = read(MIGRATION_LEDGER)
actual_migration_ledger = [
    (int(version, 10), description.replace("''", "'"), checksum)
    for version, description, checksum in LEDGER_ROW.findall(ledger_text)
]
if actual_migration_ledger != expected_migration_ledger:
    fail(
        "generated migration ledger differs by version, description, ordering, "
        "or SHA-384 checksum; run generate-database-migration-ledger.py --write"
    )
if len({version for version, _, _ in actual_migration_ledger}) != len(
    actual_migration_ledger
):
    fail("generated migration ledger contains duplicate versions")
# SQLx migration versions are identities rather than a contiguous counter.
# Keep the known deliberate 0021 hole, but reject any unreviewed additional
# hole so deleting an intermediate migration cannot be normalized away.
ledger_versions = {version for version, _, _ in actual_migration_ledger}
ledger_gaps = set(range(1, max(ledger_versions) + 1)) - ledger_versions
if ledger_gaps != {21}:
    fail(
        "migration-version gaps drifted "
        f"(expected=[21] actual={sorted(ledger_gaps)})"
    )

generator_text = read(MIGRATION_LEDGER_GENERATOR)
for required in (
    'if b"\\r" in migration_bytes:',
    "hashlib.sha384(migration_bytes).hexdigest()",
    "migration SQL file does not use the canonical NNNN_name.sql form",
    "ordered = sorted(rows, key=lambda row: row[0])",
    "migration chain is missing the 0113/0114/0115 boundary",
    "unexpected migration version gaps",
    "INTENTIONAL_GAPS = {21}",
):
    if required not in generator_text:
        fail(f"migration ledger generator omits invariant: {required}")
if "ON COMMIT DROP" in generator_text:
    fail("migration ledger temp table would disappear in autocommit audit sessions")

manifest_text = read(MANIFEST)
if "'baseline-0111','0112','0113','0114','0126','0127','0128','0131','0144','0145','0146','0149','0150','0151','0153','0154','0155','0156','0157','0161','0162','0170','0171','0173','0174','0175','0176','0177','0178','0179','0180','0181','0182','0183','0184','0185','0187','0188','0193','0194'" not in manifest_text:
    fail("canonical manifest origin constraint omits a reviewed capability migration")
rows = ROW.findall(manifest_text)
if not rows:
    fail("canonical manifest contains no capability rows")
manifest_signatures = [signature for signature, _, _ in rows]
require_exact("canonical manifest", manifest_signatures, set(manifest_signatures))

by_workload = {
    workload: {signature for signature, row_workload, _ in rows if row_workload == workload}
    for workload in ("runtime", "storage", "command", "auth", "private")
}
by_origin = {
    origin: {signature for signature, _, row_origin in rows if row_origin == origin}
    for origin in ("baseline-0111", "0112", "0113", "0114", "0126", "0127", "0128", "0131", "0144", "0145", "0146", "0149", "0150", "0151", "0153", "0154", "0155", "0156", "0157", "0161", "0162", "0170", "0171", "0173", "0174", "0175", "0176", "0177", "0178", "0179", "0180", "0181", "0182", "0183", "0184", "0185", "0187", "0188", "0193", "0194", "0196", "0197", "0198", "0200", "0201", "0202", "0203", "0204", "0206", "0208", "0209", "0210", "0211", "0212", "0213", "0214", "0215", "0216", "0217", "0218", "0219", "0220", "0221", "0222", "0223", "0224", "0225", "0226", "0227", "0228", "0229", "0230", "0231", "0232", "0233", "0234", "0236", "0237", "0238", "0239", "0240", "0241", "0242", "0243", "0244", "0245", "0246", "0247", "0248", "0250", "0251", "0252", "0253", "0254", "0255", "0256", "0257", "0262", "0263", "0266", "0268", "0269")
}

# The table's CHECK constraint is what a live database enforces, so it must
# accept exactly the origins this gate knows; otherwise a new origin passes
# here and fails when the manifest is loaded.
origin_check = re.search(r"CHECK \(origin IN \(([^)]*)\)\)", manifest_text)
if origin_check is None:
    fail("canonical manifest has no origin CHECK constraint")
require_exact(
    "canonical manifest origin CHECK constraint",
    re.findall(r"'([^']+)'", origin_check.group(1)),
    set(by_origin),
)
require_exact(
    "SM retention helper introduction",
    by_origin["0157"],
    {"northstar_session_recovery_retention(uuid,timestamptz)"},
)
if "northstar_session_recovery_retention(uuid,timestamptz)" not in by_workload["runtime"]:
    fail("SM retention classifier must remain in the runtime capability partition")
# Migration 0236 replaced the 0161 identity with a bearer-bound one.
require_exact("legal hold export lock capability introduction", by_origin["0161"], set())
USER_ROW_LOCK_CAPABILITIES = {
    "northstar_lock_user_rows_key_share(uuid[])",
    "northstar_lock_user_rows_share(uuid[])",
    "northstar_lock_user_rows_update(uuid[])",
}
require_exact(
    "user row lock capability introduction",
    by_origin["0162"],
    USER_ROW_LOCK_CAPABILITIES,
)
if not USER_ROW_LOCK_CAPABILITIES <= by_workload["runtime"]:
    fail("user row lock capabilities must remain in the runtime capability partition")
# Migration 0237 replaced the 0170 identity with a bearer-bound one.
require_exact("compromise revocation capability introduction", by_origin["0170"], set())
LIVE_BINDING_FENCE_CAPABILITY = "northstar_session_check_live_binding(uuid,uuid,text)"
require_exact(
    "live binding fence capability introduction",
    by_origin["0171"],
    {LIVE_BINDING_FENCE_CAPABILITY},
)
if LIVE_BINDING_FENCE_CAPABILITY not in by_workload["runtime"]:
    fail("the live binding fence must remain in the runtime capability partition")
# Migration 0239 replaced the issue identity with a grant-consuming one.
FAST_TOKEN_CAPABILITIES = {
    "northstar_fast_candidates(uuid,uuid,text,int8,int4)",
    "northstar_fast_advance(uuid,uuid,uuid,int8,int8)",
    "northstar_fast_finalize(uuid,uuid,uuid,int8,bool)",
    "northstar_fast_revoke_account(uuid)",
    "northstar_fast_cleanup(int4)",
}
require_exact(
    "FAST token capability introduction",
    by_origin["0173"],
    FAST_TOKEN_CAPABILITIES,
)
if not FAST_TOKEN_CAPABILITIES <= by_workload["runtime"]:
    fail("FAST token capabilities must remain in the runtime capability partition")
# Migration 0238 replaced the hold with a bearer-bound identity and 0239
# the create identity with a grant-consuming one.
API_SESSION_CAPABILITIES = {
    "northstar_api_session_logout(bytea,uuid)",
    "northstar_api_session_revoke_account(uuid)",
    "northstar_api_session_cleanup()",
}
require_exact(
    "API session capability introduction",
    by_origin["0174"],
    API_SESSION_CAPABILITIES,
)
if not API_SESSION_CAPABILITIES <= by_workload["runtime"]:
    fail("API session capabilities must remain in the runtime capability partition")
LOGIN_EPOCH_CAPABILITIES = {
    "northstar_login_epoch_stage(uuid,uuid,int8,uuid,uuid,int4)",
    "northstar_login_epoch_publish(uuid,uuid,uuid,uuid,int8,bool)",
    "northstar_login_epoch_stage_cleanup(int4)",
}
require_exact(
    "login epoch capability introduction",
    by_origin["0175"],
    LOGIN_EPOCH_CAPABILITIES,
)
if not LOGIN_EPOCH_CAPABILITIES <= by_workload["runtime"]:
    fail("login epoch capabilities must remain in the runtime capability partition")
ACCOUNT_DELETION_LEASE_CAPABILITIES = {
    "northstar_account_deletion_claim(uuid,uuid,int4)",
    "northstar_account_deletion_renew(uuid,uuid,int4)",
    "northstar_account_deletion_claim_due(int4,uuid,int4)",
    "northstar_account_deletion_release(uuid,uuid,text)",
    "northstar_account_deletion_hold(uuid,uuid)",
}
require_exact(
    "account deletion lease capability introduction",
    by_origin["0176"],
    ACCOUNT_DELETION_LEASE_CAPABILITIES,
)
if not ACCOUNT_DELETION_LEASE_CAPABILITIES <= by_workload["runtime"]:
    fail("account deletion lease capabilities must remain in the runtime capability partition")
INVITATION_CAPABILITIES = {
    "northstar_invitation_hold_active(uuid)",
}
# Migration 0237 replaced the create and revoke identities with bearer-bound
# ones.
require_exact(
    "invitation capability introduction",
    by_origin["0177"],
    INVITATION_CAPABILITIES,
)
if not INVITATION_CAPABILITIES <= by_workload["runtime"]:
    fail("invitation capabilities must remain in the runtime capability partition")
# Migration 0238 replaced the prepare, seal, consume and revoke identities
# with bearer-bound ones.
OMEMO_RECOVERY_CAPABILITIES = {
    "northstar_omemo_recovery_cleanup(int4)",
}
require_exact(
    "OMEMO recovery capability introduction",
    by_origin["0178"],
    OMEMO_RECOVERY_CAPABILITIES,
)
if not OMEMO_RECOVERY_CAPABILITIES <= by_workload["runtime"]:
    fail("OMEMO recovery capabilities must remain in the runtime capability partition")
PUSH_CAPABILITIES = {
    "northstar_push_enable(uuid,int8,text,text,text)",
    "northstar_push_disable_owned(uuid,int8,text,text)",
    "northstar_push_disable_for_account(uuid,text,text)",
    "northstar_push_expire_attempts(int4)",
    "northstar_push_claim(uuid)",
    "northstar_push_mark_unroutable(uuid)",
    "northstar_push_complete(uuid,text,bool)",
}
require_exact(
    "Push capability introduction",
    by_origin["0179"],
    PUSH_CAPABILITIES,
)
if not PUSH_CAPABILITIES <= by_workload["runtime"]:
    fail("Push capabilities must remain in the runtime capability partition")
MAM_PREFERENCE_CAPABILITIES = {
    "northstar_mam_preferences_replace(uuid,text,int8,text,text[],text[])",
}
require_exact(
    "MAM preference capability introduction",
    by_origin["0180"],
    MAM_PREFERENCE_CAPABILITIES,
)
if not MAM_PREFERENCE_CAPABILITIES <= by_workload["runtime"]:
    fail("MAM preference capabilities must remain in the runtime capability partition")
OFFLINE_REPLAY_LEASE_CAPABILITIES = {
    "northstar_offline_replay_lease_acquire(uuid,text,uuid,int8)",
    "northstar_offline_replay_lease_renew(uuid,text,uuid,int8)",
    "northstar_offline_replay_lease_release(uuid,text,uuid)",
}
require_exact(
    "offline replay lease capability introduction",
    by_origin["0181"],
    OFFLINE_REPLAY_LEASE_CAPABILITIES,
)
if not OFFLINE_REPLAY_LEASE_CAPABILITIES <= by_workload["runtime"]:
    fail("offline replay lease capabilities must remain in the runtime capability partition")
SM_RESUME_QUEUE_CAPABILITIES = {
    "northstar_sm_queue_append_suspended(uuid,uuid,text,int8,int8)",
    "northstar_sm_queue_replace(uuid,uuid,text[],uuid[],uuid[],uuid[],uuid[],uuid[])",
}
require_exact(
    "SM resumption queue capability introduction",
    by_origin["0182"],
    SM_RESUME_QUEUE_CAPABILITIES,
)
if not SM_RESUME_QUEUE_CAPABILITIES <= by_workload["runtime"]:
    fail("SM resumption queue capabilities must remain in the runtime capability partition")
BOSH_DELIVERY_FENCE_CAPABILITIES = {
    "northstar_bosh_fence_bind(uuid,int8,uuid,uuid,uuid,int8)",
    "northstar_bosh_fences_lock_session(uuid)",
    "northstar_bosh_fences_renew(uuid,int8)",
    "northstar_bosh_fence_acknowledge(uuid,int8,uuid,uuid)",
    "northstar_bosh_fences_release(uuid)",
    "northstar_bosh_fences_expire(uuid)",
}
require_exact(
    "BOSH delivery fence capability introduction",
    by_origin["0183"],
    BOSH_DELIVERY_FENCE_CAPABILITIES,
)
if not BOSH_DELIVERY_FENCE_CAPABILITIES <= by_workload["runtime"]:
    fail("BOSH delivery fence capabilities must remain in the runtime capability partition")
ADMISSION_LEDGER_TRIGGER_DEFINERS = {
    "release_offline_message_admission_capacity()",
    "detach_delivered_offline_message_admission()",
    "preserve_personal_message_archive_identity()",
    "preserve_personal_message_delivery_identity()",
    "preserve_personal_message_s2s_identity()",
}
require_exact(
    "admission ledger trigger capability introduction",
    by_origin["0184"],
    ADMISSION_LEDGER_TRIGGER_DEFINERS,
)
if not ADMISSION_LEDGER_TRIGGER_DEFINERS <= by_workload["private"]:
    fail("admission ledger trigger capabilities must remain in the private capability partition")
OFFLINE_MESSAGE_ADMISSION_CAPABILITIES = {
    "northstar_offline_admission_lock(bytea)",
    "northstar_offline_admission_reserve(bytea,text,uuid,uuid,bytea,int8)",
    "northstar_offline_admissions_expire(int8)",
}
require_exact(
    "offline message admission capability introduction",
    by_origin["0185"],
    OFFLINE_MESSAGE_ADMISSION_CAPABILITIES,
)
if not OFFLINE_MESSAGE_ADMISSION_CAPABILITIES <= by_workload["runtime"]:
    fail("offline message admission capabilities must remain in the runtime capability partition")
PERSONAL_MESSAGE_ADMISSION_CAPABILITIES = {
    "northstar_personal_admission_claim(uuid,text,text,text,text,text,bytea,text,bytea,uuid,uuid,uuid,uuid)",
    "northstar_personal_admission_upgrade_legacy(uuid,bytea,text,bytea)",
    "northstar_personal_admissions_release_account(uuid,text,text,uuid,text,int8,bytea)",
    "northstar_personal_admissions_expire(timestamptz,int8)",
}
require_exact(
    "personal message admission capability introduction",
    by_origin["0187"],
    PERSONAL_MESSAGE_ADMISSION_CAPABILITIES,
)
if not PERSONAL_MESSAGE_ADMISSION_CAPABILITIES <= by_workload["runtime"]:
    fail("personal message admission capabilities must remain in the runtime capability partition")
ADMIN_SERVICE_MESSAGE_DELIVERY_CAPABILITIES = {
    "northstar_admin_service_messages_claim(uuid,int8)",
    "northstar_admin_service_message_complete(text,uuid,uuid,date,uuid)",
}
require_exact(
    "administrator service message delivery capability introduction",
    by_origin["0188"],
    ADMIN_SERVICE_MESSAGE_DELIVERY_CAPABILITIES,
)
if not ADMIN_SERVICE_MESSAGE_DELIVERY_CAPABILITIES <= by_workload["runtime"]:
    fail("administrator service message delivery capabilities must remain in the runtime capability partition")
require_exact(
    "S2S outbox usage capability introduction",
    by_origin["0193"],
    {"record_s2s_outbox_usage()", "northstar_s2s_outbox_usage(text)"},
)
if "record_s2s_outbox_usage()" not in by_workload["private"]:
    fail("the S2S outbox usage trigger must remain in the private capability partition")
if "northstar_s2s_outbox_usage(text)" not in by_workload["runtime"]:
    fail("the S2S outbox usage fold must remain in the runtime capability partition")
PERSONAL_RETRACTION_CAPABILITIES = {
    "northstar_personal_retraction_intent_record(uuid,text,text,bytea,text,text,bytea,text,bytea,bool,bool,text,bytea,uuid)",
    "northstar_personal_retraction_intent_lock(text,bytea,uuid)",
    "northstar_personal_retraction_projections_lock(uuid)",
    "northstar_personal_retraction_intent_upgrade_legacy(uuid,text,bytea,text,bytea)",
    "northstar_personal_retraction_projections_record(uuid,uuid[],uuid[])",
    "northstar_personal_retraction_intent_bind_c2s(uuid,uuid)",
    "northstar_personal_retraction_intent_bind_s2s(uuid,uuid)",
    "northstar_personal_retraction_intents_expire(int8)",
}
require_exact(
    "personal retraction capability introduction",
    by_origin["0194"],
    PERSONAL_RETRACTION_CAPABILITIES,
)
if not PERSONAL_RETRACTION_CAPABILITIES <= by_workload["runtime"]:
    fail("personal retraction capabilities must remain in the runtime capability partition")
MIX_DELIVERY_RECIPIENT_CAPABILITIES = {
    "northstar_mix_delivery_recipients_insert(uuid,uuid[],uuid[],text[],int8[],uuid[],timestamptz[])",
    "northstar_mix_delivery_lock(uuid,uuid)",
    "northstar_mix_delivery_remove(uuid,uuid)",
    "northstar_mix_delivery_renew(uuid,uuid,int8)",
    "northstar_mix_delivery_rotate(uuid,uuid,uuid,int8)",
    "northstar_mix_delivery_release(uuid,uuid,text)",
    "northstar_mix_delivery_retry(uuid,uuid,int4,int8,int8,text)",
    "northstar_mix_delivery_defer(uuid,uuid,int8,int8)",
    "northstar_mix_delivery_wake(text)",
    "northstar_mix_delivery_claim(int8,int8,int8)",
    "northstar_mix_delivery_lease_expired(int8,int8)",
    "northstar_mix_bosh_fence_lock(uuid,uuid,uuid,int8)",
    "northstar_mix_bosh_fence_create(uuid,uuid,uuid,int8)",
    "northstar_mix_bosh_fence_bind(uuid,uuid,int8,int8)",
    "northstar_mix_bosh_fence_remove_expired(uuid)",
    "northstar_mix_bosh_fence_release(uuid,uuid,uuid)",
    "northstar_mix_bosh_fences_lock_session(uuid)",
    "northstar_mix_bosh_fences_renew(uuid,int8)",
}
require_exact(
    "MIX delivery recipient capability introduction",
    by_origin["0196"],
    MIX_DELIVERY_RECIPIENT_CAPABILITIES,
)
if not MIX_DELIVERY_RECIPIENT_CAPABILITIES <= by_workload["runtime"]:
    fail("MIX delivery recipient capabilities must remain in the runtime capability partition")

OFFLINE_MESSAGE_CAPABILITIES = {
    "northstar_offline_message_store(uuid,uuid,text,text,text,bool,bool)",
    "northstar_offline_message_expire_recipient(uuid,int8,int8)",
    "northstar_offline_message_reserve_live(uuid,uuid)",
    "northstar_offline_message_release(uuid,uuid,uuid)",
    "northstar_offline_message_claim_page(uuid,uuid,int8,int8,timestamptz,text)",
    "northstar_offline_message_renew_claims(uuid,uuid,uuid[],int8)",
    "northstar_offline_message_release_claims(uuid,uuid,uuid[])",
    "northstar_offline_message_lock(uuid,uuid)",
    "northstar_offline_message_lock_nowait(uuid,uuid)",
    "northstar_offline_message_lock_claimed(uuid,uuid,uuid)",
    "northstar_offline_message_lock_record(uuid)",
    "northstar_offline_message_acknowledge(uuid,uuid,uuid)",
    "northstar_offline_message_complete(uuid,uuid)",
    "northstar_offline_message_set_claim(uuid,uuid,uuid,int8)",
    "northstar_offline_message_remove_claimed(uuid,uuid,uuid[])",
    "northstar_offline_message_retract(uuid,uuid)",
    "northstar_offline_messages_expire_before(timestamptz,int8)",
    "northstar_offline_messages_expire_by_policy(timestamptz,int8,int8)",
}
require_exact(
    "offline message capability introduction",
    by_origin["0197"],
    OFFLINE_MESSAGE_CAPABILITIES,
)
if not OFFLINE_MESSAGE_CAPABILITIES <= by_workload["runtime"]:
    fail("offline message capabilities must remain in the runtime capability partition")

PERSONAL_ARCHIVE_CAPABILITIES = {
    "northstar_personal_archive_store(uuid,uuid,text,text,text,bool,text)",
    "northstar_personal_archive_store_mix_source(uuid,uuid,text,text,bool,text,uuid,bytea)",
    "northstar_personal_archive_lock_mix_source(uuid,text,uuid)",
    "northstar_personal_archive_lock_record(uuid)",
    "northstar_personal_archive_lock_report_evidence(uuid,uuid[])",
    "northstar_personal_archive_mam_proofs(uuid,uuid[],bool[],uuid,bool)",
    "northstar_personal_archive_lock_retraction_projection(uuid,uuid,text,text)",
    "northstar_personal_archive_lock_retraction_originals(uuid[],text[],text)",
    "northstar_personal_archive_expire_before(timestamptz,int8)",
    "northstar_personal_archive_expire_by_policy(timestamptz,int8,int8)",
}
require_exact(
    "personal archive capability introduction",
    by_origin["0198"],
    PERSONAL_ARCHIVE_CAPABILITIES,
)
if not PERSONAL_ARCHIVE_CAPABILITIES <= by_workload["runtime"]:
    fail("personal archive capabilities must remain in the runtime capability partition")

TABLE_LOCK_CAPABILITIES = {
    "northstar_personal_archive_lock_table_row_exclusive()",
    "northstar_offline_messages_lock_table_row_exclusive()",
    "northstar_offline_messages_lock_table_share_row_exclusive()",
}
require_exact(
    "table lock capability introduction",
    by_origin["0200"],
    TABLE_LOCK_CAPABILITIES,
)
if not TABLE_LOCK_CAPABILITIES <= by_workload["runtime"]:
    fail("table lock capabilities must remain in the runtime capability partition")

# Migration 0201 replaces the clear command and the three SHARE barriers with
# administrator-checked identities, and merges the archive display lock,
# overlay and rewrite into one capability.
# The three barriers have no runtime caller: only other capabilities call
# them, so the manifest keeps them private.
MESSAGE_TIGHTENING_PRIVATE = {
    "northstar_personal_archive_lock_table_share(uuid)",
    "northstar_offline_messages_lock_table_share(uuid)",
    "northstar_audit_log_lock_table_share(uuid)",
}
MESSAGE_TIGHTENING_CAPABILITIES = MESSAGE_TIGHTENING_PRIVATE | {
    "northstar_personal_archive_apply_display(uuid,uuid,text,text,text,text)",
}
require_exact(
    "message capability tightening introduction",
    by_origin["0201"],
    MESSAGE_TIGHTENING_CAPABILITIES,
)
if not MESSAGE_TIGHTENING_PRIVATE <= by_workload["private"]:
    fail("the 0201 administrator SHARE barriers must remain private")
if not MESSAGE_TIGHTENING_CAPABILITIES - MESSAGE_TIGHTENING_PRIVATE <= by_workload["runtime"]:
    fail("message capability tightening must remain in the runtime capability partition")
for retired in (
    "northstar_offline_messages_clear()",
    "northstar_personal_archive_lock_table_share()",
    "northstar_offline_messages_lock_table_share()",
    "northstar_audit_log_lock_table_share()",
    "northstar_personal_archive_lock_original(uuid,uuid)",
    "northstar_personal_archive_replace_display(uuid,uuid,text,text)",
):
    if retired in manifest_signatures:
        fail(f"migration 0201 dropped {retired}; it must leave the manifest")

# Migration 0202: MUC slice one.  Runtime keeps SELECT on the eight MUC
# relations and writes or locks them only through these capabilities.
MUC_CAPABILITIES = {
    "northstar_muc_room_reserve(uuid,text,uuid,text,bytea,text)",
    "northstar_muc_room_set_occupant_secret(uuid,bytea)",
    "northstar_muc_room_configure(uuid,text,bool,bool,bool,bool,bool,int4,text,text,bool,bool,bool,bool,bool,text)",
    "northstar_muc_room_configure_incarnation(uuid,text,bool,bool,bool,bool,bool,int4,text,text,bool,bool,bool,bool,bool,uuid,int8)",
    "northstar_muc_room_lock_configuration_owner(uuid,text)",
    "northstar_muc_room_lock_expired_configuration(uuid)",
    "northstar_muc_room_lock_expired_configurations(int8)",
    "northstar_muc_room_lock_live(uuid)",
    "northstar_muc_room_lock_temporary(uuid,uuid,int8)",
    "northstar_muc_room_lock_live_localpart(text)",
    "northstar_muc_room_lock_authority(uuid)",
    "northstar_muc_room_share_archive_view(text,text,uuid)",
    "northstar_muc_room_key_share(uuid)",
    "northstar_mix_muc_lock_link(text,text,uuid)",
    "northstar_muc_room_advance_sequences(uuid,bool)",
    "northstar_muc_room_set_subject(uuid,text,text,uuid,uuid,int8)",
    "northstar_muc_room_destroy(uuid,uuid,text,text,text,uuid)",
    "northstar_muc_affiliation_lock(uuid,uuid,text,bool)",
    "northstar_muc_affiliation_set(uuid,uuid,text,text,bool)",
    "northstar_muc_affiliation_remove(uuid,uuid,text)",
    "northstar_muc_affiliation_clear_nick(uuid,uuid,text)",
    "northstar_muc_affiliation_register_nick(uuid,uuid,text,text,bytea)",
    "northstar_muc_affiliation_admit_member(uuid,uuid,text)",
    "northstar_muc_origin_digest(text,text)",
    "northstar_muc_message_store_discussion(uuid,uuid,text,text,text,bool,text)",
    "northstar_muc_origin_admit(uuid,text,text,uuid)",
    "northstar_muc_message_store_origin_discussion(uuid,uuid,text,text,text,bool,text,text)",
    "northstar_muc_origin_expire(uuid,int8)",
    "northstar_muc_origin_share(uuid,text,text)",
    "northstar_muc_message_store_subject(uuid,uuid,text,text,text,bool,text)",
    "northstar_muc_archive_apply_retraction(uuid,uuid,text,text,text,text,text,uuid,text,text,text)",
    "northstar_muc_archive_expire_before(timestamptz,int8)",
    "northstar_muc_archive_expire_by_policy(timestamptz,int8,int8)",
    "northstar_muc_archive_lock_record(uuid)",
    "northstar_muc_archive_lock_table_row_exclusive()",
    "northstar_muc_archive_lock_table_share(uuid)",
    "northstar_muc_destroy_intent_record(text,text,uuid)",
    "northstar_muc_destroy_intent_lock(text,text,uuid)",
    "northstar_muc_destroy_intent_remove(uuid)",
}
require_exact("MUC capability introduction", by_origin["0202"], MUC_CAPABILITIES)
MUC_PRIVATE_CAPABILITIES = {
    "northstar_muc_origin_digest(text,text)",
    # The archive SHARE barrier has no runtime caller.
    "northstar_muc_archive_lock_table_share(uuid)",
}
if not MUC_PRIVATE_CAPABILITIES <= by_workload["private"]:
    fail("the MUC origin digest helper and archive SHARE barrier must stay private")
if not MUC_CAPABILITIES - MUC_PRIVATE_CAPABILITIES <= by_workload["runtime"]:
    fail("MUC capabilities must remain in the runtime capability partition")

# Migration 0203: cluster MUC slice two, first part.  Runtime keeps SELECT on
# the operation journal, the audience outbox and its capacity ledgers, and
# writes or locks them only through these capabilities.
CLUSTER_MUC_OUTBOX_CAPABILITIES = {
    "northstar_cluster_muc_operation_record(uuid,uuid,uuid,text,bytea,text,text,text,text,jsonb,uuid,int8,text,text,uuid,int8,jsonb,int8,int8,int8,uuid,jsonb,jsonb)",
    "northstar_cluster_muc_outbox_enqueue(uuid,uuid,uuid,uuid,int8,uuid,text,text,text,uuid,int8,uuid,int8,text,bytea,int2)",
    "northstar_cluster_muc_outbox_capacity_lock(int2[])",
    "northstar_cluster_muc_dead_letter_capacity_lock(int2[])",
    "northstar_cluster_muc_outbox_claim(text,int8,uuid,int4)",
    "northstar_cluster_muc_outbox_ack(uuid,uuid)",
    "northstar_cluster_muc_outbox_lock_claim(uuid,uuid,uuid,uuid,text,uuid,uuid,int8,int8)",
    "northstar_cluster_muc_outbox_renew(uuid,uuid,int4,uuid,uuid,text,uuid,uuid,int8,int8)",
    "northstar_cluster_muc_delivery_item_reserve(uuid,uuid,uuid,uuid,text,uuid,uuid,int8,int8,int4,text)",
    "northstar_cluster_muc_delivery_item_complete(uuid,uuid,uuid,uuid,text,uuid,uuid,int8,int8,int4,text)",
    "northstar_cluster_muc_outbox_retry(uuid,uuid,text,int4)",
    "northstar_cluster_muc_outbox_move_to_dead_letters(uuid[],uuid,text)",
    "northstar_cluster_muc_outbox_dead_letter(uuid,uuid,text)",
    "northstar_cluster_muc_outbox_dead_letter_expired(int8)",
    "northstar_cluster_muc_dead_letters_cleanup(int8)",
}
require_exact(
    "cluster MUC outbox capability introduction", by_origin["0203"], CLUSTER_MUC_OUTBOX_CAPABILITIES
)
CLUSTER_MUC_OUTBOX_PRIVATE = {
    "northstar_cluster_muc_dead_letter_capacity_lock(int2[])",
    "northstar_cluster_muc_outbox_lock_claim(uuid,uuid,uuid,uuid,text,uuid,uuid,int8,int8)",
    "northstar_cluster_muc_outbox_move_to_dead_letters(uuid[],uuid,text)",
}
if not CLUSTER_MUC_OUTBOX_PRIVATE <= by_workload["private"]:
    fail("the cluster MUC claim, move and dead-letter lock helpers must stay private")
if not CLUSTER_MUC_OUTBOX_CAPABILITIES - CLUSTER_MUC_OUTBOX_PRIVATE <= by_workload["runtime"]:
    fail("cluster MUC outbox capabilities must remain in the runtime capability partition")

# Migration 0204: cluster MUC slice two, second part.  Runtime keeps SELECT on
# cluster_muc_occupancies and writes or locks it only through these
# capabilities.
CLUSTER_MUC_OCCUPANCY_CAPABILITIES = {
    "northstar_cluster_muc_occupancy_durable_affiliation(uuid,uuid,text)",
    "northstar_cluster_muc_occupancy_lock_exact(uuid,uuid,uuid,int8,text,text,uuid,int8,text,bool,bool)",
    "northstar_cluster_muc_occupancy_lock_principal(uuid,uuid,text,bool)",
    "northstar_cluster_muc_occupancy_lock_room(uuid,uuid,bool,int8)",
    "northstar_cluster_muc_occupancy_lock_expired(uuid)",
    "northstar_cluster_muc_occupancy_lock_rooms(uuid[],uuid)",
    "northstar_cluster_muc_occupancy_join(uuid,uuid,uuid,int8,int8,text,uuid,text,text,text,bytea,text,text,uuid,int8,uuid,text,text,text,int4)",
    "northstar_cluster_muc_occupancy_renew(uuid,uuid,uuid,int8,text,text,uuid,int8,text,int4)",
    "northstar_cluster_muc_occupancy_renew_batch(jsonb,text,int4)",
    "northstar_cluster_muc_occupancy_refresh_presence(uuid,uuid,uuid,int8,text,text,uuid,int8,text,text,int4)",
    "northstar_cluster_muc_occupancy_associate_sm(uuid,uuid,uuid,int8,text,text,uuid,int8,text,uuid)",
    "northstar_cluster_muc_occupancy_transition(uuid,uuid,uuid,int8,text,text,uuid,int8,text,text,uuid,int8,uuid,int4)",
    "northstar_cluster_muc_occupancy_rename(uuid,uuid,uuid,int8,text,text,uuid,int8,text,text,bytea)",
    "northstar_cluster_muc_occupancy_expire(uuid,uuid,int8,uuid,int8)",
    "northstar_cluster_muc_occupancy_revoke(uuid,uuid,int8,uuid,int8,bool)",
    "northstar_cluster_muc_occupancy_set_affiliation(uuid,uuid,text,text)",
    "northstar_cluster_muc_occupancy_set_target_affiliation(uuid,uuid,uuid,int8,text,text,uuid,int8,text)",
    "northstar_cluster_muc_occupancy_set_role(uuid,uuid,uuid,int8,text,text,uuid,int8,text)",
    "northstar_cluster_muc_occupancy_apply_configuration(uuid,int8)",
    "northstar_cluster_muc_occupancy_refresh_activity(text,uuid,uuid,text,text,text,text)",
    "northstar_cluster_muc_occupancy_revoke_room(uuid,uuid)",
}
require_exact(
    "cluster MUC occupancy capability introduction",
    by_origin["0204"],
    CLUSTER_MUC_OCCUPANCY_CAPABILITIES,
)
CLUSTER_MUC_OCCUPANCY_PRIVATE = {
    "northstar_cluster_muc_occupancy_durable_affiliation(uuid,uuid,text)",
}
if not CLUSTER_MUC_OCCUPANCY_PRIVATE <= by_workload["private"]:
    fail("the cluster MUC durable affiliation helper must stay private")
if not CLUSTER_MUC_OCCUPANCY_CAPABILITIES - CLUSTER_MUC_OCCUPANCY_PRIVATE <= by_workload["runtime"]:
    fail("cluster MUC occupancy capabilities must remain in the runtime capability partition")

# Migration 0206: PubSub/PEP slice one.  Runtime keeps SELECT on pep_nodes,
# pep_items and pep_subscriptions and writes or locks them only through these
# capabilities.
PEP_CAPABILITIES = {
    "northstar_pep_node_create(uuid,text,text,int4,bool,text,bool,text[],text[])",
    "northstar_pep_node_configure(uuid,text,text,int4,bool,text,bool,text[],text[])",
    "northstar_pep_node_delete(uuid,text)",
    "northstar_pep_items_publish(uuid,text,text[],text[])",
    "northstar_pep_items_replace(uuid,text,text,int4,bool,text,bool,text[],text[],text[],text[])",
    "northstar_pep_items_purge(uuid,text)",
    "northstar_pep_items_retract(uuid,text,text[])",
    "northstar_pep_subscription_insert(uuid,text,text,text,uuid)",
    "northstar_pep_subscription_bind(uuid,text,text,uuid)",
    "northstar_pep_subscription_delete(uuid,text,text,text)",
    "northstar_pep_subscriptions_cancel_inaccessible(uuid,text)",
    "northstar_pep_node_lock(uuid,text,bool)",
    "northstar_pep_items_lock(uuid,text,text[])",
    "northstar_pep_item_lock_latest(uuid,text)",
    "northstar_pep_subscription_lock(uuid,text,text,text)",
    "northstar_pep_audience_lock(uuid,text,text)",
}
PEP_RETIRED_BY_0244 = {
    "northstar_pep_node_create(uuid,text,text,int4,bool,text,bool,text[],text[])",
    "northstar_pep_node_configure(uuid,text,text,int4,bool,text,bool,text[],text[])",
    "northstar_pep_node_delete(uuid,text)",
    "northstar_pep_items_publish(uuid,text,text[],text[])",
    "northstar_pep_items_replace(uuid,text,text,int4,bool,text,bool,text[],text[],text[],text[])",
    "northstar_pep_items_purge(uuid,text)",
    "northstar_pep_items_retract(uuid,text,text[])",
    "northstar_pep_subscription_insert(uuid,text,text,text,uuid)",
    "northstar_pep_subscription_bind(uuid,text,text,uuid)",
    "northstar_pep_subscription_delete(uuid,text,text,text)",
}
require_exact("PEP capability introduction", by_origin["0206"], PEP_CAPABILITIES - PEP_RETIRED_BY_0244)
if not PEP_CAPABILITIES - PEP_RETIRED_BY_0244 <= by_workload["runtime"]:
    fail("PEP capabilities must remain in the runtime capability partition")

# Migration 0208: anti-abuse and moderation slice one.  Runtime keeps SELECT
# on abuse_reports, abuse_report_evidence and abuse_appeals and writes or
# locks them only through these capabilities.  The purge predicate and the
# RFC 7622 identity rewrite are private to the migration role.
ABUSE_REPORT_PRIVATE = {
    "northstar_abuse_moderation_purge_eligible(uuid,int8)",
    "northstar_abuse_report_identity_lock()",
    "northstar_abuse_report_identity_rewrite(uuid[],text[],uuid[],text[])",
    # The evidence SHARE barrier has no runtime caller.
    "northstar_abuse_report_evidence_lock_table_share(uuid)",
    # Migration 0246: only the legal hold capabilities call the evidence and
    # report row barriers, inside SQL.
    "northstar_abuse_report_evidence_lock_record(uuid)",
    "northstar_abuse_report_key_share(uuid)",
}
# Migration 0246 drops the caller-trusted report and appeal identities.
ABUSE_REPORT_RETIRED_BY_0246 = {
    "northstar_abuse_report_create(uuid,uuid,text,text,text,uuid[],text[],text[],uuid)",
    "northstar_abuse_appeal_create(uuid,uuid,uuid,text,uuid)",
}
ABUSE_REPORT_CAPABILITIES = ABUSE_REPORT_PRIVATE | ABUSE_REPORT_RETIRED_BY_0246 | {
    "northstar_abuse_moderation_purge_candidates(int8,int8)",
    "northstar_abuse_moderation_purge_delete(int8,uuid[])",
}
require_exact(
    "abuse report capability introduction",
    by_origin["0208"],
    ABUSE_REPORT_CAPABILITIES - ABUSE_REPORT_RETIRED_BY_0246,
)
if not ABUSE_REPORT_PRIVATE <= by_workload["private"]:
    fail("abuse report identity, purge-predicate and evidence barrier helpers must remain private")
if not ABUSE_REPORT_CAPABILITIES - ABUSE_REPORT_PRIVATE - ABUSE_REPORT_RETIRED_BY_0246 <= by_workload["runtime"]:
    fail("abuse report capabilities must remain in the runtime capability partition")
# Migration 0209: governance slice one.  Runtime keeps SELECT on
# user_retention_policies, legal_holds and the six legal hold target tables
# and writes them only through these capabilities.
# Migration 0236 replaced both 0209 identities with bearer-bound ones.
require_exact("legal hold and retention capability introduction", by_origin["0209"], set())
# Migration 0210: governance slice two.  Runtime keeps SELECT on
# governance_export_leases and legal_hold_export_display_cutoffs and opens,
# locks and completes leases only through these capabilities.
# Migration 0236 replaced the four 0210 identities with bearer-bound ones.
require_exact("governance export lease capability introduction", by_origin["0210"], set())
# Migration 0236: the REST administrator and owner capabilities take the
# caller's API session bearer. The private helper hashes it, locks the actor
# FOR KEY SHARE and the matching live session FOR SHARE.
ADMIN_SESSION_BINDING_PRIVATE = {"northstar_api_session_bind_actor(uuid,text,bool)"}
ADMIN_SESSION_BINDING_CAPABILITIES = ADMIN_SESSION_BINDING_PRIVATE | {
    "northstar_legal_hold_create(uuid,uuid,text,text,text,uuid,text[],uuid[],text)",
    "northstar_release_legal_hold(uuid,uuid,text,uuid,text)",
    "northstar_lock_legal_hold_export(uuid,uuid,bool,text)",
    "northstar_governance_export_lease_lock(uuid,uuid,text,text)",
    "northstar_audit_export_lease_open(uuid,uuid,timestamptz,timestamptz,int4,text)",
    "northstar_legal_hold_export_lease_open(uuid,uuid,uuid,int4,text)",
    "northstar_governance_export_lease_complete(uuid,uuid,text,text)",
    "northstar_offline_messages_clear(uuid,text)",
    "northstar_muc_retention_policy_apply(uuid,uuid,int4,int8,text)",
    "northstar_user_retention_policy_apply(uuid,uuid,int4,int4,int4,int8,int8,int8,text)",
}
require_exact(
    "administrator session binding capability introduction",
    by_origin["0236"],
    ADMIN_SESSION_BINDING_CAPABILITIES,
)
if not ADMIN_SESSION_BINDING_PRIVATE <= by_workload["private"]:
    fail("the API session binding helper must remain private")
if not ADMIN_SESSION_BINDING_CAPABILITIES - ADMIN_SESSION_BINDING_PRIVATE <= by_workload["runtime"]:
    fail("administrator session binding capabilities must remain in the runtime capability partition")
# Migration 0237: the remaining REST administrator capabilities take the
# caller's API session bearer. The actor-only ones call the 0236 helper; the
# digest-bound ones hash the bearer themselves.
ADMIN_SESSION_BINDING_REST_CAPABILITIES = {
    "northstar_invitation_create(uuid,uuid,bytea,text,int4,int4,uuid,text)",
    "northstar_invitation_revoke(uuid,uuid,uuid,text)",
    "northstar_abuse_moderation_update(text,uuid,uuid,text,text,uuid,text)",
    "northstar_admin_runtime_setting_set(uuid,int8,text,bool,uuid,text,text)",
    "northstar_api_operation_reconcile(uuid,uuid,int8,bool,jsonb,text,text)",
    "northstar_api_operation_target_reconcile(uuid,uuid,int8,bool,jsonb,text,text)",
    "northstar_user_set_status_api(uuid,int8,text,uuid,bool,bool)",
    "northstar_user_revoke_compromised_credentials_api(uuid,int8,text,uuid)",
    "northstar_upload_retry_dead_letter(uuid,int8,text,text,int8,uuid,uuid)",
}
require_exact(
    "remaining REST administrator session binding capability introduction",
    by_origin["0237"],
    ADMIN_SESSION_BINDING_REST_CAPABILITIES,
)
if not ADMIN_SESSION_BINDING_REST_CAPABILITIES <= by_workload["runtime"]:
    fail("remaining REST administrator session binding capabilities must remain in the runtime capability partition")
# Migration 0238: the account owner's REST capabilities take the caller's
# API session bearer in place of its digest and hash it themselves.
OWNER_SESSION_BINDING_CAPABILITIES = {
    "northstar_user_change_password_api(uuid,text,int8,text,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,uuid)",
    "northstar_user_consume_recovery_generation(uuid,int8,text)",
    "northstar_passkey_challenge(uuid,int8,text,text,jsonb)",
    "northstar_passkey_register(uuid,int8,text,bytea,jsonb,text)",
    "northstar_passkey_remove(uuid,int8,text,uuid)",
    "northstar_api_session_hold(uuid,text,bool)",
    "northstar_omemo_recovery_prepare(uuid,int8,text,uuid,int8,bytea)",
    "northstar_omemo_recovery_seal(uuid,int8,text,uuid,bytea)",
    "northstar_omemo_recovery_consume(uuid,int8,text,uuid,bytea,bytea)",
    "northstar_omemo_recovery_revoke(uuid,int8,text,uuid)",
}
require_exact(
    "account owner session binding capability introduction",
    by_origin["0238"],
    OWNER_SESSION_BINDING_CAPABILITIES,
)
if not OWNER_SESSION_BINDING_CAPABILITIES <= by_workload["runtime"]:
    fail("account owner session binding capabilities must remain in the runtime capability partition")
for retired in (
    "northstar_user_change_password_api(uuid,text,int8,bytea,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,uuid)",
    "northstar_user_consume_recovery_generation(uuid,int8,bytea)",
):
    if retired in by_workload["runtime"]:
        fail(f"migration 0238 dropped {retired}")
# Migration 0239: the runtime stores an API session, a FAST token or new
# SCRAM verifiers only by consuming a one-time grant that only the auth
# workload can issue; the stream password change has no production caller
# and moves to the auth workload.
AUTH_ISSUANCE_CAPABILITIES = {
    "northstar_auth_grant_issue(text,uuid,int8,bytea)",
    "northstar_auth_grant_consume(uuid,text,uuid,int8,bytea)",
    "northstar_api_session_create(uuid,uuid,int8,bytea,int4,uuid,uuid)",
    "northstar_fast_issue(uuid,uuid,uuid,text,bytea,bytea,int8,int4,int4,timestamptz,timestamptz,uuid)",
    "northstar_user_apply_login(uuid,text,int8,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,uuid)",
}
require_exact(
    "authentication issuance grant capability introduction",
    by_origin["0239"],
    AUTH_ISSUANCE_CAPABILITIES,
)
require_exact(
    "auth workload partition",
    by_workload["auth"],
    {
        "northstar_auth_grant_issue(text,uuid,int8,bytea)",
        "northstar_user_change_password_stream(uuid,int8,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea)",
        # Migration 0240.
        "northstar_stream_credential_issue(uuid,uuid,text,int8,bytea)",
        # Migration 0242.
        "northstar_auth_registration_grant_issue(uuid,text,bytea)",
        "northstar_registration_policy_apply(bool,int4)",
        # Migration 0248: peer-domain credentials.
        "northstar_peer_credential_issue(uuid,text,text,text,text,bytea,int4)",
        "northstar_peer_credential_add_domain(uuid,text,text)",
    },
)
if "northstar_auth_grant_consume(uuid,text,uuid,int8,bytea)" not in by_workload["private"]:
    fail("the authentication grant consumer must stay private")
for consumer in (
    "northstar_api_session_create(uuid,uuid,int8,bytea,int4,uuid,uuid)",
    "northstar_fast_issue(uuid,uuid,uuid,text,bytea,bytea,int8,int4,int4,timestamptz,timestamptz,uuid)",
    "northstar_user_apply_login(uuid,text,int8,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,uuid)",
):
    if consumer not in by_workload["runtime"]:
        fail(f"migration 0239 grant consumer must stay in the runtime partition: {consumer}")
# Migration 0240: the auth workload records stream credentials; the runtime
# may only forget one; XEP-0133 command sessions need one, through a private
# binding helper.
require_exact(
    "stream credential capability introduction",
    by_origin["0240"],
    {
        "northstar_stream_credential_issue(uuid,uuid,text,int8,bytea)",
        "northstar_stream_credential_revoke(uuid)",
        "northstar_stream_credential_bind_actor(text,uuid,text,int8)",
        "northstar_admin_command_create_session(uuid,text,uuid,text,text,text,int8,text,text,text)",
        "northstar_admin_command_lock_claim(text,uuid,text,int8,text,bytea)",
    },
)
if "northstar_stream_credential_issue(uuid,uuid,text,int8,bytea)" not in by_workload["auth"]:
    fail("stream credential issuance must stay in the auth partition")
if "northstar_stream_credential_bind_actor(text,uuid,text,int8)" not in by_workload["private"]:
    fail("the stream credential binding helper must stay private")
if "northstar_stream_credential_revoke(uuid)" not in by_workload["runtime"]:
    fail("stream credential revocation must stay in the runtime partition")
if (
    "northstar_admin_command_create_session(uuid,text,uuid,text,text,text,int8,text,text,text)"
    not in by_workload["command"]
):
    fail("the credential-bound command session creator must stay in the command partition")
for retired_command in by_workload["command"]:
    if retired_command == "northstar_admin_command_create_session(uuid,text,uuid,text,text,text,int8,text,text)":
        fail("migration 0240 dropped the actor-only command session creator")
# Migration 0243: MUC changes need this transaction's authority. Only the
# authorization entry point is runtime; the stream credential reader, the
# hosted-domain helpers, the authority recorder and checkers, and the
# commit-time forget trigger stay private.
require_exact(
    "MUC actor stream binding introduction",
    by_origin["0243"],
    {
        "northstar_muc_transaction_authority_forget()",
        "northstar_hosted_domain()",
        "northstar_jid_is_hosted(text)",
        "northstar_stream_credential_actor(text)",
        "northstar_muc_authority_record(uuid,text,uuid,text,text,uuid)",
        "northstar_muc_actor_authorize(uuid,text,text)",
        "northstar_muc_authority_require(uuid,text,uuid,text,text)",
        "northstar_muc_authority_recorded(uuid,text,text,text)",
    },
)
for private_helper in by_origin["0243"] - {"northstar_muc_actor_authorize(uuid,text,text)"}:
    if private_helper not in by_workload["private"]:
        fail(f"migration 0243 helper must stay private: {private_helper}")
if "northstar_muc_actor_authorize(uuid,text,text)" not in by_workload["runtime"]:
    fail("the MUC actor authorization entry point must stay in the runtime partition")

# Migration 0211: MIX slice one.  Runtime keeps SELECT on mix_channels,
# mix_channel_roles, mix_allowed, mix_banned, mix_invitations and
# mix_muc_mirrors and writes or locks them only through these capabilities.
MIX_CHANNEL_PRIVATE = {
    "northstar_mix_bare_jid_valid(text)",
    "northstar_mix_channel_role_grant(uuid,text,text)",
}
MIX_CHANNEL_CAPABILITIES = MIX_CHANNEL_PRIVATE | {
    "northstar_mix_channel_lock(uuid,bool)",
    "northstar_mix_channel_create(uuid,text,text,text,bool,int8)",
    "northstar_mix_channel_set_info(uuid,text,text,text,jsonb,int8)",
    "northstar_mix_channel_configure(uuid,text,text,text,bool,int4,int4,bool,bool,bool,text,bool,int8,text[],text[],bool)",
    "northstar_mix_channel_destroy(uuid,text)",
    "northstar_mix_channels_freeze_for_account_deletion(uuid,text,text,uuid,text,int8,bytea)",
    "northstar_mix_access_entry_put(uuid,bool,text,text,text)",
    "northstar_mix_access_entry_remove(uuid,bool,text,text)",
    "northstar_mix_invitation_issue(uuid,uuid,text,text,bytea,int8)",
    "northstar_mix_invitation_consume(uuid,text,text,bytea)",
    "northstar_mix_muc_mirror_link(uuid,uuid,text,text)",
    "northstar_mix_muc_mirrors_reconcile(text,text)",
}
MIX_CHANNEL_RETIRED_BY_0245 = {
    "northstar_mix_access_entry_put(uuid,bool,text,text,text)",
    "northstar_mix_access_entry_remove(uuid,bool,text,text)",
    "northstar_mix_channel_configure(uuid,text,text,text,bool,int4,int4,bool,bool,bool,text,bool,int8,text[],text[],bool)",
    "northstar_mix_channel_create(uuid,text,text,text,bool,int8)",
    "northstar_mix_channel_destroy(uuid,text)",
    "northstar_mix_channel_set_info(uuid,text,text,text,jsonb,int8)",
    "northstar_mix_invitation_issue(uuid,uuid,text,text,bytea,int8)",
}
require_exact(
    "MIX channel capability introduction",
    by_origin["0211"],
    MIX_CHANNEL_CAPABILITIES - MIX_CHANNEL_RETIRED_BY_0245,
)
if not MIX_CHANNEL_PRIVATE <= by_workload["private"]:
    fail("MIX channel helper routines must remain private")
if not MIX_CHANNEL_CAPABILITIES - MIX_CHANNEL_PRIVATE - MIX_CHANNEL_RETIRED_BY_0245 <= by_workload["runtime"]:
    fail("MIX channel capabilities must remain in the runtime capability partition")

# Migration 0214: MIX slice two.  Runtime keeps SELECT on
# mix_participant_identities, mix_participants, mix_subscriptions,
# mix_participant_preferences and mix_registered_nicks and writes or locks
# them only through these capabilities.
MIX_PARTICIPANT_PRIVATE = {
    "northstar_mix_participant_preference_valid(text,text,text,bool)",
    "northstar_mix_subscription_nodes_valid(text[])",
}
MIX_PARTICIPANT_CAPABILITIES = MIX_PARTICIPANT_PRIVATE | {
    "northstar_mix_participant_join(uuid,text,text,text,text,text,bool,bool,text[])",
    "northstar_mix_participant_lock(uuid,text)",
    "northstar_mix_participants_lock(uuid,uuid[])",
    "northstar_mix_participant_set_nick(uuid,text,text)",
    "northstar_mix_registered_nick_put(text,text,text)",
    "northstar_mix_participant_preferences_put(uuid,uuid,text,text,text,bool)",
    "northstar_mix_subscriptions_change(uuid,uuid,text[],text[])",
    "northstar_mix_participant_leave(uuid,text)",
    "northstar_mix_banned_participants_remove(uuid,text)",
}
MIX_PARTICIPANT_RETIRED_BY_0245 = {
    "northstar_mix_participant_join(uuid,text,text,text,text,text,bool,bool,text[])",
    "northstar_mix_participant_leave(uuid,text)",
    "northstar_mix_participant_preferences_put(uuid,uuid,text,text,text,bool)",
    "northstar_mix_participant_set_nick(uuid,text,text)",
    "northstar_mix_registered_nick_put(text,text,text)",
    "northstar_mix_subscriptions_change(uuid,uuid,text[],text[])",
}
require_exact(
    "MIX participant capability introduction",
    by_origin["0214"],
    MIX_PARTICIPANT_CAPABILITIES - MIX_PARTICIPANT_RETIRED_BY_0245,
)
if not MIX_PARTICIPANT_PRIVATE <= by_workload["private"]:
    fail("MIX participant helper routines must remain private")
if not MIX_PARTICIPANT_CAPABILITIES - MIX_PARTICIPANT_PRIVATE - MIX_PARTICIPANT_RETIRED_BY_0245 <= by_workload["runtime"]:
    fail("MIX participant capabilities must remain in the runtime capability partition")

# Migration 0220: MIX slice three.  Runtime keeps SELECT on mix_events and
# stores, prunes, removes, refreshes, expires and locks events only through
# these capabilities.
MIX_EVENT_CAPABILITIES = {
    "northstar_mix_event_store(uuid,text,text,uuid,text,text)",
    "northstar_mix_event_remove(uuid,text,text)",
    "northstar_mix_presence_remove(uuid,uuid)",
    "northstar_mix_presence_item_remove(uuid,uuid,text)",
    "northstar_mix_presence_retract(uuid,uuid,text)",
    "northstar_mix_presence_touch(uuid,uuid,text,timestamptz)",
    "northstar_mix_presence_lock(uuid)",
    "northstar_mix_presence_expire(timestamptz,int4)",
    "northstar_mix_message_lock(uuid,text)",
    "northstar_mix_message_tombstone(uuid,text,text,text)",
}
MIX_EVENT_RETIRED_BY_0245 = {
    "northstar_mix_message_tombstone(uuid,text,text,text)",
}
require_exact(
    "MIX event capability introduction",
    by_origin["0220"],
    MIX_EVENT_CAPABILITIES - MIX_EVENT_RETIRED_BY_0245,
)
if not MIX_EVENT_CAPABILITIES - MIX_EVENT_RETIRED_BY_0245 <= by_workload["runtime"]:
    fail("MIX event capabilities must remain in the runtime capability partition")

# Migration 0230: MIX slice four.  Runtime keeps SELECT on the delivery
# events, recipient sequences, capacity ledger, dead letters and remote-node
# hand-off fences and writes or locks them only through these capabilities.
MIX_DELIVERY_CAPABILITIES = {
    "northstar_mix_delivery_sequences_allocate(text[])",
    "northstar_mix_delivery_capacity_reserve(int2[],int8[],int8[])",
    "northstar_mix_delivery_dead_letter_move(uuid,uuid,text,text)",
    "northstar_mix_delivery_dead_letter_requeue(uuid)",
    "northstar_mix_delivery_events_prune(int8)",
    "northstar_mix_delivery_sequences_prune(int8)",
    "northstar_mix_cluster_fence_lock(uuid)",
    "northstar_mix_cluster_fence_consume(uuid,uuid)",
    "northstar_mix_cluster_fence_remove_expired(uuid)",
    "northstar_mix_cluster_fence_create(uuid,uuid,text,uuid,int8)",
    "northstar_mix_cluster_fence_release(uuid,uuid,text,uuid)",
}
require_exact("MIX delivery capability introduction", by_origin["0230"], MIX_DELIVERY_CAPABILITIES)
if not MIX_DELIVERY_CAPABILITIES <= by_workload["runtime"]:
    fail("MIX delivery capabilities must remain in the runtime capability partition")

# Migration 0263: a delivery event records its sender for the block lists, and
# a withdrawn allowance removes participants.  The old event insert is dropped.
MIX_PEER_CONTROL_CAPABILITIES = {
    "northstar_mix_delivery_event_insert(uuid,uuid,text,text,uuid,bool,bool,text)",
    "northstar_mix_disallowed_participants_remove(uuid,text,text,text)",
}
require_exact("MIX peer control introduction", by_origin["0263"], MIX_PEER_CONTROL_CAPABILITIES)
if not MIX_PEER_CONTROL_CAPABILITIES <= by_workload["runtime"]:
    fail("MIX peer control capabilities must remain in the runtime capability partition")

# Migration 0231: MIX slice four, second part.  Runtime keeps SELECT on the
# business-intent replay journal, federated IQ results and source retraction
# facts and writes or locks them only through these capabilities.
MIX_REPLAY_CAPABILITIES = {
    "northstar_mix_business_intent_lock(uuid,text,text,text)",
    "northstar_mix_business_intent_admit(uuid,text,text,text,text,bytea,uuid,uuid)",
    "northstar_mix_business_intents_prune(int8)",
    "northstar_mix_federated_iq_result_lock(text,text,text)",
    "northstar_mix_federated_iq_result_insert(text,text,text,bytea,text)",
    "northstar_mix_federated_iq_results_prune(int8)",
    "northstar_mix_source_retraction_record(text,uuid,uuid,text)",
}
require_exact("MIX replay capability introduction", by_origin["0231"], MIX_REPLAY_CAPABILITIES)
if not MIX_REPLAY_CAPABILITIES <= by_workload["runtime"]:
    fail("MIX replay capabilities must remain in the runtime capability partition")

# Migration 0233: MIX slice five, first part.  Runtime keeps SELECT on the
# hosted PAM membership projection and its subscription rows and writes or
# locks them only through these capabilities.
MIX_PAM_MEMBERSHIP_CAPABILITIES = {
    "northstar_mix_pam_membership_lock(uuid,text)",
    "northstar_mix_pam_membership_begin_join(uuid,text,text,text,text,text,text,text[])",
    "northstar_mix_pam_membership_begin_leave(uuid,text,text,text,text,text)",
    "northstar_mix_pam_membership_complete(text,text,text,text[])",
    "northstar_mix_pam_membership_rollback(text)",
    "northstar_mix_pam_membership_join_local(uuid,uuid,uuid)",
    "northstar_mix_pam_memberships_set_nick(uuid,uuid,uuid[])",
    "northstar_mix_pam_subscriptions_mirror(uuid,uuid,uuid[])",
    "northstar_mix_pam_memberships_remove_departed(uuid,uuid,uuid[])",
    "northstar_mix_pam_memberships_remove_for_destroy(uuid,text)",
}
MIX_PAM_RETIRED_BY_0245 = {
    "northstar_mix_pam_membership_begin_join(uuid,text,text,text,text,text,text,text[])",
    "northstar_mix_pam_membership_begin_leave(uuid,text,text,text,text,text)",
    "northstar_mix_pam_membership_join_local(uuid,uuid,uuid)",
    "northstar_mix_pam_memberships_remove_for_destroy(uuid,text)",
}
require_exact(
    "MIX PAM membership capability introduction",
    by_origin["0233"],
    MIX_PAM_MEMBERSHIP_CAPABILITIES - MIX_PAM_RETIRED_BY_0245,
)
if not MIX_PAM_MEMBERSHIP_CAPABILITIES - MIX_PAM_RETIRED_BY_0245 <= by_workload["runtime"]:
    fail("MIX PAM membership capabilities must remain in the runtime capability partition")

# Migration 0234: MIX slice five, second part.  Runtime keeps SELECT on
# mix_pam_operations and finishes, reconciles, leases and settles journal
# rows only through these capabilities (0128 still admits and prunes them).
MIX_PAM_OPERATION_CAPABILITIES = {
    "northstar_mix_pam_operation_replay_lock(uuid,text,text)",
    "northstar_mix_pam_operation_lock(text)",
    "northstar_mix_pam_operation_finish(uuid,bytea,text)",
    "northstar_mix_pam_operations_lock_expired(int4)",
    "northstar_mix_pam_operation_mark_reconciliation(uuid,text)",
    "northstar_mix_pam_results_expire()",
    "northstar_mix_pam_results_claim(int4)",
    "northstar_mix_pam_result_renew(uuid,uuid)",
    "northstar_mix_pam_result_acknowledge(uuid,uuid)",
    "northstar_mix_pam_result_defer(uuid,uuid,int4)",
    "northstar_mix_pam_result_retry(uuid,uuid,text)",
}
require_exact("MIX PAM operation capability introduction", by_origin["0234"], MIX_PAM_OPERATION_CAPABILITIES)
if not MIX_PAM_OPERATION_CAPABILITIES <= by_workload["runtime"]:
    fail("MIX PAM operation capabilities must remain in the runtime capability partition")

# Migration 0213: API control slice one.  Runtime keeps SELECT on
# api_idempotency_records and api_idempotency_capacity and admits, leases,
# completes and purges records only through these capabilities.
API_IDEMPOTENCY_CAPABILITIES = {
    "northstar_api_idempotency_admit(bytea,bytea,bytea,bytea,bytea,text,uuid,text,text,text,uuid,int8,int8)",
    "northstar_api_idempotency_lease_recover(uuid,int8,bytea,bytea,bytea,text)",
    "northstar_api_idempotency_replay_rekey(uuid,bytea,bytea,bytea,bytea,bytea,text,bytea,bytea)",
    "northstar_api_idempotency_lease_renew(uuid,uuid,int8)",
    "northstar_api_idempotency_reservation_resume(uuid,uuid,int8)",
    "northstar_api_idempotency_guard_mark(uuid,uuid)",
    "northstar_api_idempotency_lease_yield(uuid,uuid)",
    "northstar_api_idempotency_lease_abandon(uuid,uuid)",
    "northstar_api_idempotency_session_bind(uuid,uuid,uuid,bytea,int8,timestamptz)",
    "northstar_api_idempotency_actor_bind(uuid,uuid,uuid)",
    "northstar_api_idempotency_complete(uuid,uuid,int2,text,bytea,bytea,int8,uuid)",
    "northstar_api_idempotency_purge_expired(int8)",
}
require_exact(
    "API idempotency capability introduction",
    by_origin["0213"],
    API_IDEMPOTENCY_CAPABILITIES,
)
if not API_IDEMPOTENCY_CAPABILITIES <= by_workload["runtime"]:
    fail("API idempotency capabilities must remain in the runtime capability partition")
# Migration 0215: PubSub core slice one.  Runtime keeps SELECT on pubsub_nodes,
# pubsub_items, pubsub_collection_members and pubsub_node_redirects and writes
# or row-locks them only through these capabilities.  The account-deletion
# authority proof is private to the release capability.
PUBSUB_NODE_CAPABILITIES = {
    "northstar_pubsub_node_lock(uuid)",
    "northstar_pubsub_node_lock_by_name(text)",
    "northstar_pubsub_nodes_lock(uuid[])",
    "northstar_pubsub_notification_authority_lock(uuid[])",
    "northstar_pubsub_node_key_share_lock(uuid)",
    "northstar_pubsub_node_create(uuid,text,text,text,text,int4,text,text,bool,bool,bool,bool,text,text,bool,bool,bool,text,text,int4,int4,text,text[],int8,timestamptz)",
    "northstar_pubsub_collection_edge_insert(uuid,uuid,text,timestamptz)",
    "northstar_pubsub_collection_edge_delete(uuid,uuid,text)",
    "northstar_pubsub_node_configure(uuid,text,text,text,int4,text,text,bool,bool,bool,bool,text,text,bool,bool,bool,text,text,int4,int4,text,text[],uuid[],uuid[],timestamptz)",
    "northstar_pubsub_node_purge(uuid,text)",
    "northstar_pubsub_node_delete(uuid,text,text,timestamptz)",
    "northstar_pubsub_items_publish(uuid,text,text[],text[],int8,timestamptz)",
    "northstar_pubsub_items_retract(uuid,text,text[],timestamptz)",
    "northstar_pubsub_account_deletion_authorized(uuid,text,text,uuid,text,int8,bytea)",
    "northstar_pubsub_account_nodes_release(uuid,text,text,uuid,text,int8,bytea)",
}
PUBSUB_NODE_PRIVATE = {
    "northstar_pubsub_account_deletion_authorized(uuid,text,text,uuid,text,int8,bytea)",
}
PUBSUB_NODE_RETIRED_BY_0244 = {
    "northstar_pubsub_node_create(uuid,text,text,text,text,int4,text,text,bool,bool,bool,bool,text,text,bool,bool,bool,text,text,int4,int4,text,text[],int8,timestamptz)",
    "northstar_pubsub_collection_edge_insert(uuid,uuid,text,timestamptz)",
    "northstar_pubsub_collection_edge_delete(uuid,uuid,text)",
    "northstar_pubsub_node_configure(uuid,text,text,text,int4,text,text,bool,bool,bool,bool,text,text,bool,bool,bool,text,text,int4,int4,text,text[],uuid[],uuid[],timestamptz)",
    "northstar_pubsub_node_purge(uuid,text)",
    "northstar_pubsub_node_delete(uuid,text,text,timestamptz)",
    "northstar_pubsub_items_publish(uuid,text,text[],text[],int8,timestamptz)",
    "northstar_pubsub_items_retract(uuid,text,text[],timestamptz)",
}
require_exact(
    "PubSub node capability introduction",
    by_origin["0215"],
    PUBSUB_NODE_CAPABILITIES - PUBSUB_NODE_RETIRED_BY_0244,
)
if not PUBSUB_NODE_PRIVATE <= by_workload["private"]:
    fail("the PubSub account-deletion authority proof must remain private")
if not PUBSUB_NODE_CAPABILITIES - PUBSUB_NODE_PRIVATE - PUBSUB_NODE_RETIRED_BY_0244 <= by_workload["runtime"]:
    fail("PubSub node capabilities must remain in the runtime capability partition")

# Migration 0216: API control slice two.  Runtime keeps SELECT on
# api_operation_journal, api_operation_kinds and api_operation_targets and
# enqueues, claims, leases, finishes, cancels, expires and reconciles
# operations and their targets only through these capabilities.
API_OPERATION_CAPABILITIES = {
    "northstar_api_operation_lock(uuid)",
    "northstar_api_operation_lease_lock(uuid,uuid,uuid)",
    "northstar_api_operation_claim(uuid,int8)",
    "northstar_api_operation_lease_renew(uuid,uuid,uuid,int8)",
    "northstar_api_operation_point_of_no_return_mark(uuid,uuid,uuid)",
    "northstar_api_operation_succeed(uuid,uuid,uuid,jsonb)",
    "northstar_api_operation_fail(uuid,uuid,uuid,text,jsonb)",
    "northstar_api_operation_retry_schedule(uuid,uuid,uuid,text,timestamptz)",
    "northstar_api_operation_cancel_acknowledge(uuid,uuid,uuid)",
    "northstar_api_operation_cancel_finalize(uuid)",
    "northstar_api_operation_authorization_revoke(uuid)",
    "northstar_api_operations_reject_revoked(int8)",
    "northstar_api_operations_expire_exhausted(int8)",
    "northstar_api_operation_target_enqueue(uuid,text,int8,jsonb,int4,int8)",
    "northstar_api_operation_target_claim(uuid,uuid,int8)",
    "northstar_api_operation_target_parent_lock(uuid)",
    "northstar_api_operation_target_lease_lock(uuid,uuid,uuid,uuid)",
    "northstar_api_operation_target_lease_renew(uuid,uuid,uuid,int8)",
    "northstar_api_operation_target_point_of_no_return_mark(uuid,uuid,uuid)",
    "northstar_api_operation_target_succeed(uuid,uuid,uuid,jsonb)",
    "northstar_api_operation_target_mark_indeterminate(uuid,uuid,uuid,uuid,uuid,uuid,text,jsonb)",
    "northstar_api_operation_target_cancel_acknowledge(uuid,uuid,uuid)",
}
require_exact(
    "API operation capability introduction",
    by_origin["0216"],
    API_OPERATION_CAPABILITIES,
)
if not API_OPERATION_CAPABILITIES <= by_workload["runtime"]:
    fail("API operation capabilities must remain in the runtime capability partition")

# Migration 0241: the journal's enqueue and both cancels take the
# administrator's API session bearer; the worker capabilities keep reading the
# actor from the journal row.
API_OPERATION_ACTOR_BINDING = {
    "northstar_api_operation_enqueue(uuid,uuid,uuid,text,text,text,int2,jsonb,int4,int8,uuid,text)",
    "northstar_api_operation_cancel_pending(uuid,uuid,text)",
    "northstar_api_operation_cancel_request(uuid,uuid,text)",
}
require_exact(
    "API operation actor binding introduction",
    by_origin["0241"],
    API_OPERATION_ACTOR_BINDING,
)
if not API_OPERATION_ACTOR_BINDING <= by_workload["runtime"]:
    fail("bearer-bound API operation capabilities must remain in the runtime capability partition")
for retired in (
    "northstar_api_operation_enqueue(uuid,uuid,uuid,int8,text,text,text,int2,jsonb,int4,int8,uuid)",
    "northstar_api_operation_cancel_pending(uuid,uuid)",
    "northstar_api_operation_cancel_request(uuid,uuid)",
):
    if any(retired in partition for partition in by_workload.values()):
        fail(f"migration 0241 dropped the caller-trusted API operation capability {retired}")

# Migration 0242: the registration policy and registration grants belong to the
# authentication login; registration consumes a grant and reads the policy.
require_exact(
    "registration authority introduction",
    by_origin["0242"],
    {
        "northstar_registration_policy_apply(bool,int4)",
        "northstar_registration_material_digest(text,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea)",
        "northstar_auth_registration_grant_issue(uuid,text,bytea)",
        "northstar_user_register(uuid,text,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,text,uuid,uuid)",
    },
)
if not {
    "northstar_registration_policy_apply(bool,int4)",
    "northstar_auth_registration_grant_issue(uuid,text,bytea)",
} <= by_workload["auth"]:
    fail("the registration policy and registration grants must stay in the auth partition")
if "northstar_registration_material_digest(text,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea)" not in by_workload["private"]:
    fail("the registration material digest must stay private")
if "northstar_user_register(uuid,text,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,text,uuid,uuid)" not in by_workload["runtime"]:
    fail("the grant-consuming registration must stay in the runtime partition")
if any("northstar_user_register(uuid,text,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,bytea,bool,int4,uuid)" in partition for partition in by_workload.values()):
    fail("migration 0242 dropped the caller-policy registration capability")

# Migration 0212: roster and presence.  Runtime keeps SELECT on roster_items,
# roster_change_log, pending_presence_subscriptions and
# federated_presence_pending.  The XEP-0227 import and the authorization
# identity migration run as the migrator and use private capabilities.
ROSTER_PRESENCE_RUNTIME = {
    "northstar_roster_item_set_client(uuid,text,text,jsonb,int8)",
    "northstar_roster_item_set_subscription(uuid,text,text,text,bool,int8)",
    "northstar_roster_item_set_mix(uuid,text,text,bool)",
    "northstar_roster_item_remove(uuid,text,bool)",
    "northstar_roster_items_lock(uuid[],text[],bool)",
    "northstar_roster_owner_items_lock(uuid,bool)",
    "northstar_pending_presence_request(uuid,uuid,text)",
    "northstar_pending_presence_lock(uuid,uuid)",
    "northstar_pending_presence_delete(uuid,uuid)",
    "northstar_federated_presence_admit(uuid,text,text)",
    "northstar_federated_presence_lock(uuid,text)",
    "northstar_federated_presence_delete(uuid,text)",
}
ROSTER_PRESENCE_PRIVATE = {
    "northstar_pie_import_roster_item(uuid,text,text,text,text,jsonb,bool)",
    "northstar_pie_import_pending_presence(uuid,uuid,text)",
    "northstar_pie_import_federated_presence(uuid,text,text)",
    "northstar_identity_lock_authorization_tables()",
    "northstar_identity_rewrite_roster_change(uuid,int8,text,text)",
}
require_exact(
    "roster and presence capability introduction",
    by_origin["0212"],
    ROSTER_PRESENCE_RUNTIME | ROSTER_PRESENCE_PRIVATE,
)
if not ROSTER_PRESENCE_RUNTIME <= by_workload["runtime"]:
    fail("roster and presence capabilities must remain in the runtime capability partition")
if not ROSTER_PRESENCE_PRIVATE <= by_workload["private"]:
    fail("roster and presence import and identity capabilities must remain private")
# Migration 0218: anti-abuse and moderation slice two.  Runtime keeps SELECT
# on abuse_actor_states, abuse_pow_challenges and abuse_challenge_issue_windows
# and writes or locks them only through these capabilities.  The advisory
# lock probe is private to the migration role.
ABUSE_CHALLENGE_PRIVATE = {
    "northstar_abuse_actor_state_lock_held(text)",
}
ABUSE_CHALLENGE_CAPABILITIES = ABUSE_CHALLENGE_PRIVATE | {
    "northstar_abuse_actor_states_lock(text[],timestamptz)",
    "northstar_abuse_actor_states_persist(text[],timestamptz[],int4[],int4[],timestamptz[],timestamptz[],int8[])",
    "northstar_abuse_challenge_issue_reserve(timestamptz,int8,text[],int4[],int4[],text[],int4[],int4[])",
    "northstar_abuse_pow_challenge_insert(uuid,text,bytea,text,text,int8,timestamptz,timestamptz,jsonb,jsonb,text[],int2,text,text,bytea,text,timestamptz)",
    "northstar_abuse_pow_challenge_consume(uuid)",
    "northstar_abuse_pow_challenges_delete_expired()",
    "northstar_abuse_challenge_issue_windows_delete_stale(int8)",
    "northstar_abuse_actor_states_delete_stale(int8)",
}
require_exact("abuse challenge capability introduction", by_origin["0218"], ABUSE_CHALLENGE_CAPABILITIES)
if not ABUSE_CHALLENGE_PRIVATE <= by_workload["private"]:
    fail("abuse actor-state lock probe must remain private")
if not ABUSE_CHALLENGE_CAPABILITIES - ABUSE_CHALLENGE_PRIVATE <= by_workload["runtime"]:
    fail("abuse challenge capabilities must remain in the runtime capability partition")
# Migration 0222: anti-abuse slice three.  Runtime keeps SELECT on
# abuse_message_admissions and abuse_message_admission_capacity and writes or
# locks them only through these capabilities.  The admission advisory lock
# probe is private to the migration role.
ABUSE_ADMISSION_PRIVATE = {
    "northstar_abuse_message_admission_lock_held(bytea)",
}
ABUSE_ADMISSION_CAPABILITIES = ABUSE_ADMISSION_PRIVATE | {
    "northstar_abuse_message_admissions_begin_lock(bytea[])",
    "northstar_abuse_message_admission_lock(bytea)",
    "northstar_abuse_message_admission_reclaim(bytea,uuid,bytea,uuid,timestamptz)",
    "northstar_abuse_message_admission_reserve(bytea,text,uuid,bytea,uuid,uuid,timestamptz)",
    "northstar_abuse_message_admission_accept(bytea,bytea,uuid)",
    "northstar_abuse_message_admissions_delete_expired(int8)",
}
require_exact("abuse message admission capability introduction", by_origin["0222"], ABUSE_ADMISSION_CAPABILITIES)
if not ABUSE_ADMISSION_PRIVATE <= by_workload["private"]:
    fail("abuse message admission lock probe must remain private")
if not ABUSE_ADMISSION_CAPABILITIES - ABUSE_ADMISSION_PRIVATE <= by_workload["runtime"]:
    fail("abuse message admission capabilities must remain in the runtime capability partition")
# Migration 0223: anti-abuse slice four.  Runtime keeps SELECT on
# abuse_key_deployments and abuse_key_deployment_history and changes the key
# deployment authority only through these capabilities; the history trigger
# and the delete guard now run as the migration role.
ABUSE_KEY_DEPLOYMENT_CAPABILITIES = {
    "northstar_abuse_key_deployment_lock(text)",
    "northstar_abuse_key_deployment_initialize(text,int8,text,text,bool,int8)",
    "northstar_abuse_key_deployment_begin_overlap(text,int8,text,text)",
    "northstar_abuse_key_deployment_begin_retirement(text,int8,text,text,int8)",
    "northstar_abuse_key_deployment_finish_overlap(text,int8,text)",
}
require_exact("abuse key deployment capability introduction", by_origin["0223"], ABUSE_KEY_DEPLOYMENT_CAPABILITIES)
if not ABUSE_KEY_DEPLOYMENT_CAPABILITIES <= by_workload["runtime"]:
    fail("abuse key deployment capabilities must remain in the runtime capability partition")
# Migration 0224: anti-abuse slice five.  Runtime keeps SELECT on audit_log
# and appends audit rows only through this capability; capabilities that
# already append audit rows run as the migration role and are unaffected.
AUDIT_LOG_CAPABILITIES = {
    "northstar_audit_log_append(uuid,text,text,jsonb,uuid,uuid)",
}
require_exact("audit log capability introduction", by_origin["0224"], AUDIT_LOG_CAPABILITIES)
if not AUDIT_LOG_CAPABILITIES <= by_workload["runtime"]:
    fail("audit log capabilities must remain in the runtime capability partition")
# Migration 0228: PubSub core slice two.  Runtime keeps SELECT on
# pubsub_affiliations, pubsub_subscriptions and pubsub_digest_queue and writes
# or row-locks them only through these capabilities.  The digest queue limit
# check is private to the enqueue capabilities.
PUBSUB_SUBSCRIPTION_PRIVATE = {
    "northstar_pubsub_digest_within_limits(uuid,text,int8)",
}
PUBSUB_SUBSCRIPTION_CAPABILITIES = PUBSUB_SUBSCRIPTION_PRIVATE | {
    "northstar_pubsub_subscription_lock(uuid,text)",
    "northstar_pubsub_subscriptions_lock_bare(uuid,text)",
    "northstar_pubsub_affiliations_apply(uuid,text,text[],text[],timestamptz)",
    "northstar_pubsub_subscription_resolve(uuid,text,text,text,bool,timestamptz)",
    "northstar_pubsub_subscriptions_owner_set(uuid,text,text[],text[],text[],timestamptz)",
    "northstar_pubsub_subscribe(uuid,text,text,text,text,int8,text,bool,bool,bool,int4,timestamptz,bool,text[],text,int4,timestamptz)",
    "northstar_pubsub_subscription_options_set(uuid,text,text,text,text,bool,bool,int4,timestamptz,bool,text[],text,int4,timestamptz)",
    "northstar_pubsub_unsubscribe(uuid,text,text,text,timestamptz)",
    "northstar_pubsub_subscriptions_cleanup_expired(int4)",
    "northstar_pubsub_whitelist_subscriptions_revoke(uuid,text)",
    "northstar_pubsub_account_subscriptions_release(uuid,text,text,uuid,text,int8,bytea)",
    "northstar_pubsub_digest_snapshot_enqueue(uuid,uuid,text,text,int4,text[])",
    "northstar_pubsub_digest_enqueue(uuid,text,text,int4)",
    "northstar_pubsub_digest_replay_enqueue(uuid,text,text,int4,text,text)",
    "northstar_pubsub_digests_claim(int4)",
    "northstar_pubsub_digests_release(uuid[])",
    "northstar_pubsub_digests_acknowledge(uuid[])",
}
PUBSUB_SUBSCRIPTION_RETIRED_BY_0244 = {
    "northstar_pubsub_affiliations_apply(uuid,text,text[],text[],timestamptz)",
    "northstar_pubsub_subscription_resolve(uuid,text,text,text,bool,timestamptz)",
    "northstar_pubsub_subscriptions_owner_set(uuid,text,text[],text[],text[],timestamptz)",
    "northstar_pubsub_subscribe(uuid,text,text,text,text,int8,text,bool,bool,bool,int4,timestamptz,bool,text[],text,int4,timestamptz)",
    "northstar_pubsub_subscription_options_set(uuid,text,text,text,text,bool,bool,int4,timestamptz,bool,text[],text,int4,timestamptz)",
    "northstar_pubsub_unsubscribe(uuid,text,text,text,timestamptz)",
}
require_exact(
    "PubSub subscription capability introduction",
    by_origin["0228"],
    PUBSUB_SUBSCRIPTION_CAPABILITIES - PUBSUB_SUBSCRIPTION_RETIRED_BY_0244,
)
if not PUBSUB_SUBSCRIPTION_PRIVATE <= by_workload["private"]:
    fail("the PubSub digest queue limit check must remain private")
if not PUBSUB_SUBSCRIPTION_CAPABILITIES - PUBSUB_SUBSCRIPTION_PRIVATE - PUBSUB_SUBSCRIPTION_RETIRED_BY_0244 <= by_workload["runtime"]:
    fail("PubSub subscription capabilities must remain in the runtime capability partition")

# Migration 0244: the C2S PEP and PubSub capabilities take the actor's stream
# credential last; the proofs are private helpers.
PUBSUB_PEP_ACTOR_PRIVATE = {
    "northstar_pep_owner_require(uuid,text)",
    "northstar_pep_subscriber_require(text,uuid,text)",
    "northstar_pep_subscription_actor_require(uuid,text,text)",
    "northstar_stream_jid_require(text,text)",
}
PUBSUB_PEP_ACTOR_BINDING = {
    "northstar_pep_node_create(uuid,text,text,int4,bool,text,bool,text[],text[],text)",
    "northstar_pep_node_configure(uuid,text,text,int4,bool,text,bool,text[],text[],text)",
    "northstar_pep_node_delete(uuid,text,text)",
    "northstar_pep_items_publish(uuid,text,text[],text[],text)",
    "northstar_pep_items_replace(uuid,text,text,int4,bool,text,bool,text[],text[],text[],text[],text)",
    "northstar_pep_items_purge(uuid,text,text)",
    "northstar_pep_items_retract(uuid,text,text[],text)",
    "northstar_pep_subscription_insert(uuid,text,text,text,uuid,text)",
    "northstar_pep_subscription_bind(uuid,text,text,uuid,text)",
    "northstar_pep_subscription_delete(uuid,text,text,text,text)",
    "northstar_pubsub_node_create(uuid,text,text,text,text,int4,text,text,bool,bool,bool,bool,text,text,bool,bool,bool,text,text,int4,int4,text,text[],int8,timestamptz,text)",
    "northstar_pubsub_collection_edge_insert(uuid,uuid,text,timestamptz,text)",
    "northstar_pubsub_collection_edge_delete(uuid,uuid,text,text)",
    "northstar_pubsub_node_configure(uuid,text,text,text,int4,text,text,bool,bool,bool,bool,text,text,bool,bool,bool,text,text,int4,int4,text,text[],uuid[],uuid[],timestamptz,text)",
    "northstar_pubsub_node_purge(uuid,text,text)",
    "northstar_pubsub_node_delete(uuid,text,text,timestamptz,text)",
    "northstar_pubsub_items_publish(uuid,text,text[],text[],int8,timestamptz,text)",
    "northstar_pubsub_items_retract(uuid,text,text[],timestamptz,text)",
    "northstar_pubsub_affiliations_apply(uuid,text,text[],text[],timestamptz,text)",
    "northstar_pubsub_subscription_resolve(uuid,text,text,text,bool,timestamptz,text)",
    "northstar_pubsub_subscriptions_owner_set(uuid,text,text[],text[],text[],timestamptz,text)",
    "northstar_pubsub_subscribe(uuid,text,text,text,text,int8,text,bool,bool,bool,int4,timestamptz,bool,text[],text,int4,timestamptz,text)",
    "northstar_pubsub_subscription_options_set(uuid,text,text,text,text,bool,bool,int4,timestamptz,bool,text[],text,int4,timestamptz,text)",
    "northstar_pubsub_unsubscribe(uuid,text,text,text,timestamptz,text)",
}
require_exact(
    "PEP and PubSub actor binding introduction",
    by_origin["0244"],
    PUBSUB_PEP_ACTOR_PRIVATE | PUBSUB_PEP_ACTOR_BINDING,
)
if not PUBSUB_PEP_ACTOR_PRIVATE <= by_workload["private"]:
    fail("the PEP and PubSub actor proofs must stay private")
if not PUBSUB_PEP_ACTOR_BINDING <= by_workload["runtime"]:
    fail("credential-bound PEP and PubSub capabilities must remain in the runtime partition")
for retired in PEP_RETIRED_BY_0244 | PUBSUB_NODE_RETIRED_BY_0244 | PUBSUB_SUBSCRIPTION_RETIRED_BY_0244:
    if any(retired in partition for partition in by_workload.values()):
        fail(f"migration 0244 dropped the caller-trusted capability {retired}")

# Migration 0245: the C2S MIX capabilities take the actor's stream credential
# last; the proofs are private helpers.
MIX_ACTOR_PRIVATE = {
    "northstar_mix_participant_require(uuid,uuid,text)",
    "northstar_stream_account_require(uuid,text,text)",
}
MIX_ACTOR_BINDING = {
    "northstar_mix_channel_create(uuid,text,text,text,bool,int8,text)",
    "northstar_mix_channel_set_info(uuid,text,text,text,jsonb,int8,text)",
    "northstar_mix_channel_configure(uuid,text,text,text,bool,int4,int4,bool,bool,bool,text,bool,int8,text[],text[],bool,text)",
    "northstar_mix_channel_destroy(uuid,text,text)",
    "northstar_mix_access_entry_put(uuid,bool,text,text,text,text)",
    "northstar_mix_access_entry_remove(uuid,bool,text,text,text)",
    "northstar_mix_invitation_issue(uuid,uuid,text,text,bytea,int8,text)",
    "northstar_mix_participant_join(uuid,text,text,text,text,text,bool,bool,text[],text)",
    "northstar_mix_participant_leave(uuid,text,text)",
    "northstar_mix_participant_set_nick(uuid,text,text,text)",
    "northstar_mix_registered_nick_put(text,text,text,text)",
    "northstar_mix_participant_preferences_put(uuid,uuid,text,text,text,bool,text)",
    "northstar_mix_subscriptions_change(uuid,uuid,text[],text[],text)",
    "northstar_mix_message_tombstone(uuid,text,text,text,text)",
    "northstar_mix_pam_membership_begin_join(uuid,text,text,text,text,text,text,text[],text)",
    "northstar_mix_pam_membership_begin_leave(uuid,text,text,text,text,text,text)",
    "northstar_mix_pam_membership_join_local(uuid,uuid,uuid,text)",
    "northstar_mix_pam_memberships_remove_for_destroy(uuid,text,text)",
}
require_exact(
    "MIX actor binding introduction",
    by_origin["0245"],
    MIX_ACTOR_PRIVATE | MIX_ACTOR_BINDING,
)
if not MIX_ACTOR_PRIVATE <= by_workload["private"]:
    fail("the MIX actor proofs must stay private")
if not MIX_ACTOR_BINDING <= by_workload["runtime"]:
    fail("credential-bound MIX capabilities must remain in the runtime partition")
for retired in (
    MIX_CHANNEL_RETIRED_BY_0245
    | MIX_PARTICIPANT_RETIRED_BY_0245
    | MIX_EVENT_RETIRED_BY_0245
    | MIX_PAM_RETIRED_BY_0245
):
    if any(retired in partition for partition in by_workload.values()):
        fail(f"migration 0245 dropped the caller-trusted capability {retired}")

# Migration 0246: the report and appeal capabilities take the caller's API
# session bearer last and prove the actor with the private 0236 helper.
ABUSE_REPORT_BEARER_BINDING = {
    "northstar_abuse_report_create(uuid,uuid,text,text,text,uuid[],text[],text[],uuid,text)",
    "northstar_abuse_appeal_create(uuid,uuid,uuid,text,uuid,text)",
}
require_exact("abuse report bearer binding", by_origin["0246"], ABUSE_REPORT_BEARER_BINDING)
if not ABUSE_REPORT_BEARER_BINDING <= by_workload["runtime"]:
    fail("bearer-bound report and appeal capabilities must remain in the runtime partition")
for retired in ABUSE_REPORT_RETIRED_BY_0246:
    if any(retired in partition for partition in by_workload.values()):
        fail(f"migration 0246 dropped the caller-trusted capability {retired}")

# Migration 0247: the hosted-domain predicate folds spellings of the hosted
# domain and refuses non-canonical remote domains; its helpers stay private.
HOSTED_DOMAIN_FOLD = {
    "northstar_xmpp_domain_code_points()",
    "northstar_xmpp_domain_canonical(text)",
}
require_exact("hosted domain fold", by_origin["0247"], HOSTED_DOMAIN_FOLD)
if not HOSTED_DOMAIN_FOLD | {"northstar_jid_is_hosted(text)"} <= by_workload["private"]:
    fail("the hosted-domain predicate and its helpers must stay private")

# Migration 0248: peer-domain credentials. Only the authentication login
# issues them and adds domains; the runtime renews, releases and reaps; the
# proofs are private.
PEER_CREDENTIAL_AUTH = {
    "northstar_peer_credential_issue(uuid,text,text,text,text,bytea,int4)",
    "northstar_peer_credential_add_domain(uuid,text,text)",
}
PEER_CREDENTIAL_RUNTIME = {
    "northstar_peer_leases_renew(text,uuid[],int4)",
    "northstar_peer_credential_release(uuid)",
    "northstar_peer_domain_release(uuid,text)",
    "northstar_peer_leases_reap(int4)",
}
PEER_CREDENTIAL_PRIVATE = {
    "northstar_jid_domain(text)",
    "northstar_peer_domain_admissible(text)",
    "northstar_peer_credential_domains(text)",
    "northstar_remote_actor_connection(text,text)",
}
require_exact(
    "federation peer credentials",
    by_origin["0248"],
    PEER_CREDENTIAL_AUTH | PEER_CREDENTIAL_RUNTIME | PEER_CREDENTIAL_PRIVATE,
)
if not PEER_CREDENTIAL_AUTH <= by_workload["auth"]:
    fail("only the authentication login may issue peer credentials")
if not PEER_CREDENTIAL_RUNTIME <= by_workload["runtime"]:
    fail("peer lease renewal, release and reaping must stay runtime")
if not PEER_CREDENTIAL_PRIVATE <= by_workload["private"]:
    fail("peer credential proofs must stay private")

# Migration 0250: the MUC groupchat sequence and its ledger
# (ARCH-CLU-VOLATILE). Every function is runtime; the two tables have no
# workload privilege.
GROUPCHAT_SEQUENCE_RUNTIME = {
    "northstar_muc_groupchat_sequence_allocate(uuid,uuid)",
    "northstar_muc_groupchat_sequence_observe(uuid)",
    "northstar_muc_groupchat_sequence_heads(uuid[])",
    "northstar_muc_groupchat_repair_read(uuid,int8,int8)",
    "northstar_muc_groupchat_ledger_reap(int4)",
}
require_exact("MUC groupchat sequence", by_origin["0250"], GROUPCHAT_SEQUENCE_RUNTIME)
if not GROUPCHAT_SEQUENCE_RUNTIME <= by_workload["runtime"]:
    fail("the MUC groupchat sequence capabilities must stay runtime")

# Migration 0251: the bounded roster and subscription reconcile read
# (ARCH-CLU-VOLATILE). No table or grant changes.
ROSTER_RECONCILE_RUNTIME = {"northstar_roster_reconcile_heads(uuid[],int8[])"}
require_exact("roster reconcile", by_origin["0251"], ROSTER_RECONCILE_RUNTIME)
if not ROSTER_RECONCILE_RUNTIME <= by_workload["runtime"]:
    fail("the roster reconcile read must stay runtime")

# Migration 0252: the MUC private delivery outbox (ARCH-CLU-VOLATILE).
# Every function is runtime; the two tables have no workload privilege.
PRIVATE_OUTBOX_RUNTIME = {
    "northstar_muc_private_outbox_enqueue(uuid,text,uuid,uuid,text,text,bool,text,text,text)",
    "northstar_muc_private_outbox_ack(uuid[],text)",
    "northstar_muc_private_outbox_claim(int4)",
    "northstar_muc_private_outbox_reap(int4)",
    "northstar_muc_private_receiver_renew(text)",
}
require_exact("MUC private outbox", by_origin["0252"], PRIVATE_OUTBOX_RUNTIME)
if not PRIVATE_OUTBOX_RUNTIME <= by_workload["runtime"]:
    fail("the MUC private outbox capabilities must stay runtime")

# Migration 0253: the bounded session lease liveness read (ARCH-CLU-VOLATILE).
# No table or grant changes.
PRESENCE_LIVENESS_RUNTIME = {"northstar_session_leases_alive(text[])"}
require_exact("presence liveness", by_origin["0253"], PRESENCE_LIVENESS_RUNTIME)
if not PRESENCE_LIVENESS_RUNTIME <= by_workload["runtime"]:
    fail("the session liveness read must stay runtime")

# Migration 0254: the roster version a stream had received (WP-1009). The
# new column has no grant; these two functions are the only access.
SM_ROSTER_VERSION_RUNTIME = {
    "northstar_sm_record_roster_version(uuid,uuid,int8)",
    "northstar_sm_claimed_roster_version(uuid,uuid)",
}
require_exact("stream roster version", by_origin["0254"], SM_ROSTER_VERSION_RUNTIME)
if not SM_ROSTER_VERSION_RUNTIME <= by_workload["runtime"]:
    fail("the stream roster version capabilities must stay runtime")

# Migration 0255: the REST password reset of another account (WP-1020). It
# takes the administrator's bearer; no table or grant changes.
ADMIN_PASSWORD_RESET_RUNTIME = {
    "northstar_user_reset_password_api(uuid,int8,text,uuid,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,uuid)",
}
require_exact("administrator password reset", by_origin["0255"], ADMIN_PASSWORD_RESET_RUNTIME)
if not ADMIN_PASSWORD_RESET_RUNTIME <= by_workload["runtime"]:
    fail("the administrator password reset must stay runtime")

# Migration 0256: the password change of a live stream's own account. The
# routine of 0108 it calls stays with the authentication login.
OWN_PASSWORD_CHANGE_RUNTIME = {
    "northstar_user_change_own_password(uuid,int8,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,text)",
}
require_exact("own password change", by_origin["0256"], OWN_PASSWORD_CHANGE_RUNTIME)
if not OWN_PASSWORD_CHANGE_RUNTIME <= by_workload["runtime"]:
    fail("the own password change must stay runtime")

# Migration 0257: the end of the session leases, room occupancy leases and S2S
# outbox claims that a stopped process left behind. No table or grant changes.
ABANDONED_LEASES_RUNTIME = {
    "northstar_session_end_abandoned_leases()",
    "northstar_cluster_muc_occupancy_end_abandoned()",
    "northstar_s2s_outbox_end_abandoned_claims()",
}
require_exact("abandoned session leases", by_origin["0257"], ABANDONED_LEASES_RUNTIME)
if not ABANDONED_LEASES_RUNTIME <= by_workload["runtime"]:
    fail("the end of abandoned session leases must stay runtime")

# Migration 0227: deployment control slice one.  Runtime keeps SELECT on
# admin_runtime_settings; startup seeding and the REST island-mode route
# write settings only through these capabilities.
ADMIN_RUNTIME_SETTING_CAPABILITIES = {
    "northstar_admin_runtime_settings_initialize(bool,bool,bool)",
}
require_exact("admin runtime setting capability introduction", by_origin["0227"], ADMIN_RUNTIME_SETTING_CAPABILITIES)
if not ADMIN_RUNTIME_SETTING_CAPABILITIES <= by_workload["runtime"]:
    fail("admin runtime setting capabilities must remain in the runtime capability partition")

# Migration 0229: deployment control slice two.  Runtime keeps SELECT on the
# cluster key and node-instance tables; key reconciliation, instance leases,
# their history rows and the direct-commit fences go through these capabilities.
CLUSTER_AUTHORITY_CAPABILITIES = {
    "northstar_cluster_key_authority_lock(text,text,int8,text,text,bool)",
    "northstar_cluster_node_instance_lock(text,text,uuid,int8,text,int8,bool)",
    "northstar_cluster_key_deployment_reconcile(text,text,int8,text,text,text,text,text,text,bool,bool)",
    "northstar_cluster_node_instance_claim(text,text,uuid,text,int8,int8)",
    "northstar_cluster_node_instance_heartbeat(text,text,uuid,int8,text,int8,int8)",
    "northstar_cluster_node_instance_release(text,text,uuid,int8,text,int8)",
}
require_exact("cluster authority capability introduction", by_origin["0229"], CLUSTER_AUTHORITY_CAPABILITIES)
if not CLUSTER_AUTHORITY_CAPABILITIES <= by_workload["runtime"]:
    fail("cluster authority capabilities must remain in the runtime capability partition")

# Migration 0232: deployment control slice three.  Runtime keeps SELECT on the
# deployment capacity limits, shards, allocations and account counters; the
# startup reconciliation runs inside this capability.
DEPLOYMENT_CAPACITY_CAPABILITIES = {
    "northstar_deployment_capacity_reconcile(int8,int8,int8,int8,int8,int8,int8)",
}
require_exact("deployment capacity capability introduction", by_origin["0232"], DEPLOYMENT_CAPACITY_CAPABILITIES)
if not DEPLOYMENT_CAPACITY_CAPABILITIES <= by_workload["runtime"]:
    fail("deployment capacity capabilities must remain in the runtime capability partition")

# Migration 0217: XEP-0191 blocklists.  Runtime keeps SELECT on blocked_jids,
# blocklist_revisions and blocklist_change_log.  The journal and owner-lock
# helpers are called only from the definer capabilities; the XEP-0227 import
# runs as the migrator.
BLOCKLIST_RUNTIME = {
    "northstar_blocklist_block(uuid,text[])",
    "northstar_blocklist_unblock(uuid,text[])",
    "northstar_blocklist_unblock_all(uuid)",
    "northstar_blocked_jids_lock(uuid[])",
}
BLOCKLIST_PRIVATE = {
    "northstar_blocklist_journal_change(uuid,text,text[])",
    "northstar_blocklist_lock_owner(uuid)",
    "northstar_pie_import_blocked_jid(uuid,text)",
}
require_exact(
    "blocklist capability introduction",
    by_origin["0217"],
    BLOCKLIST_RUNTIME | BLOCKLIST_PRIVATE,
)
if not BLOCKLIST_RUNTIME <= by_workload["runtime"]:
    fail("blocklist capabilities must remain in the runtime capability partition")
if not BLOCKLIST_PRIVATE <= by_workload["private"]:
    fail("blocklist journal, lock and import capabilities must remain private")

# Migration 0219: XEP-0016 privacy lists, default lists and active selections.
# Runtime keeps SELECT on the four tables; the RFC 7622 identity migration
# runs as the migrator and keeps its own lock and rewrite.
PRIVACY_RUNTIME = {
    "northstar_privacy_list_replace(uuid,text,int8[],text[],text[],text[],bool[],bool[],bool[],bool[])",
    "northstar_privacy_list_remove(uuid,text)",
    "northstar_privacy_default_select(uuid,text)",
    "northstar_privacy_default_clear(uuid)",
    "northstar_privacy_active_session_select(uuid,uuid,text)",
    "northstar_privacy_active_session_clear(uuid,uuid)",
    "northstar_privacy_active_sessions_renew(uuid[])",
    "northstar_privacy_active_sessions_reap(int8)",
    "northstar_privacy_active_session_lock(uuid,uuid,timestamptz,text)",
    "northstar_privacy_default_list_lock(uuid)",
    "northstar_privacy_list_lock(uuid,text)",
    "northstar_privacy_list_items_lock(uuid,text)",
}
require_exact("privacy-list capability introduction", by_origin["0219"], PRIVACY_RUNTIME)
if not PRIVACY_RUNTIME <= by_workload["runtime"]:
    fail("privacy-list capabilities must remain in the runtime capability partition")

# Migration 0221: XEP-0054 vCards and XEP-0049 private XML. Runtime keeps
# SELECT on both tables; the XEP-0227 import runs as the migrator.
PROFILE_STORAGE_RUNTIME = {
    "northstar_private_xml_store(uuid,text[],text[],text[],int8)",
    "northstar_vcard_store(uuid,text,text)",
    "northstar_vcard_lock(uuid)",
}
require_exact("profile storage capability introduction", by_origin["0221"], PROFILE_STORAGE_RUNTIME)
if not PROFILE_STORAGE_RUNTIME <= by_workload["runtime"]:
    fail("profile storage capabilities must remain in the runtime capability partition")

# Migration 0225: the XEP-0060/XEP-0163 event outbox, its ordering streams,
# capacity counters and dead letters. Runtime keeps SELECT on all five.
PUBSUB_OUTBOX_RUNTIME = {
    "northstar_pubsub_outbox_claim(int4,int4)",
    "northstar_pubsub_outbox_acknowledge(uuid,uuid)",
    "northstar_pubsub_outbox_renew(uuid,uuid,int4)",
    "northstar_pubsub_outbox_retry(uuid,uuid,int4,text)",
    "northstar_pubsub_outbox_dead_letter(uuid,uuid,text,text)",
    "northstar_pubsub_outbox_expire(int4)",
    "northstar_pubsub_dead_letters_purge(int4)",
    "northstar_pubsub_event_streams_cleanup(int4)",
}
require_exact("PubSub outbox capability introduction", by_origin["0225"], PUBSUB_OUTBOX_RUNTIME)
if not PUBSUB_OUTBOX_RUNTIME <= by_workload["runtime"]:
    fail("PubSub outbox capabilities must remain in the runtime capability partition")

# Migration 0262: the ordered lock of the outbox shards of one batch, the
# private rule whose share of the outbox a delivery uses, and the outbox
# triggers that count the shares and keep a delivery's snapshot.
PUBSUB_SHARE_PRIVATE = {
    "account_pubsub_event_outbox_capacity()",
    "account_pubsub_event_outbox_deletions()",
    "northstar_pubsub_outbox_publisher(text,text,uuid)",
    "reject_pubsub_event_outbox_identity_update()",
}
require_exact(
    "PubSub publisher shares",
    by_origin["0262"],
    PUBSUB_SHARE_PRIVATE | {"northstar_pubsub_outbox_shards_lock(uuid[])"},
)
if "northstar_pubsub_outbox_shards_lock(uuid[])" not in by_workload["runtime"]:
    fail("the PubSub outbox shard lock must stay runtime")
if not PUBSUB_SHARE_PRIVATE <= by_workload["private"]:
    fail("the PubSub outbox publisher rule and triggers must stay private")

# Migration 0266: the enqueue names who caused a delivery, a private rule turns
# that into a share, and strangers have a part of the offline queue only.
STRANGER_SHARE_RUNTIME = {
    "northstar_pubsub_outbox_enqueue(uuid,uuid,text,int8,text,text,text,text,text,text,bytea,text[],uuid,int4,bool,text,timestamptz,timestamptz,uuid,text,uuid,uuid,bool,text,text,text)",
    "northstar_offline_queue_admits(uuid,text,int8,int8,int8)",
}
STRANGER_SHARE_PRIVATE = {
    "northstar_pubsub_outbox_subscriber(text)",
    "northstar_offline_queue_share(uuid,text)",
}
require_exact(
    "stranger shares", by_origin["0266"], STRANGER_SHARE_RUNTIME | STRANGER_SHARE_PRIVATE
)
if not STRANGER_SHARE_RUNTIME <= by_workload["runtime"]:
    fail("the outbox enqueue and the offline queue rule must stay runtime")
if not STRANGER_SHARE_PRIVATE <= by_workload["private"]:
    fail("the PubSub outbox subscriber rule must stay private")

# Migration 0268: what another server sends to a resource joins the queue of its
# suspended stream. The function finds the stream and leaves the rest to 0182.
# The other one lists the streams of an account that others are sent something for.
SM_RESOURCE_QUEUE_RUNTIME = {
    "northstar_sm_queue_append_resource(uuid,text,text,text,uuid,text,bool,int8,int8)",
    "northstar_sm_account_streams(text[],uuid[],bool)",
}
require_exact("suspended resource queue", by_origin["0268"], SM_RESOURCE_QUEUE_RUNTIME)
if not SM_RESOURCE_QUEUE_RUNTIME <= by_workload["runtime"]:
    fail("the queue of a suspended resource must stay runtime")

# Migration 0269: the next process takes over the room occupants of suspended streams.
ADOPT_SUSPENDED_RUNTIME = {
    "northstar_cluster_muc_occupancy_adopt_suspended(text,int4)",
}
require_exact("suspended room occupants", by_origin["0269"], ADOPT_SUSPENDED_RUNTIME)
if not ADOPT_SUSPENDED_RUNTIME <= by_workload["runtime"]:
    fail("the takeover of suspended room occupants must stay runtime")

# Migration 0226: the S2S and component outbox and its enqueue generation row.
# Runtime keeps SELECT on both tables.
S2S_OUTBOX_RUNTIME = {
    "northstar_s2s_outbox_enqueue(uuid,text,text,text,int8,int8,int8,int8,int8)",
    "northstar_s2s_outbox_claim(int4,int4,text[],text[])",
    "northstar_s2s_outbox_complete(uuid,uuid)",
    "northstar_s2s_outbox_renew(uuid,uuid,int4)",
    "northstar_s2s_outbox_retry(uuid,uuid,int4,text)",
    "northstar_s2s_outbox_expire(int4)",
    "northstar_s2s_outbox_wake_route_recovery_head(uuid,text,int4)",
    "northstar_s2s_outbox_withdraw_mix_pam_request(uuid)",
}
require_exact("S2S outbox capability introduction", by_origin["0226"], S2S_OUTBOX_RUNTIME)
if not S2S_OUTBOX_RUNTIME <= by_workload["runtime"]:
    fail("S2S outbox capabilities must remain in the runtime capability partition")

if "northstar_session_cleanup_live(int8)" not in by_origin["0114"]:
    fail("SM cleanup callable identity must retain its 0114 introduction origin")
if "northstar_session_cleanup_live(int8)" not in by_workload["runtime"]:
    fail("SM cleanup must remain in the runtime capability partition")

manifest_origin_by_signature = {
    signature: origin for signature, _, origin in rows
}
if set().union(*by_workload.values()) != set(manifest_signatures):
    fail("workload partitions do not cover the canonical manifest")
if any(by_workload[left] & by_workload[right] for left in by_workload for right in by_workload if left < right):
    fail("a capability is assigned to more than one workload")

manifest_signature_set = set(manifest_signatures)
migration_documents = [
    (migration, read(migration))
    for migration in sorted((ROOT / "migrations").glob("*.sql"))
]
# 0158 is a surgical forward replacement, not a new capability or a broader
# cleanup redesign. Keep historical 0157 immutable and compare every byte of
# the CREATE statement after the one explicitly reviewed alias substitution.
sm_cleanup_previous = read(MIGRATIONS["0157"])
sm_cleanup_replacement = read(MIGRATIONS["0158"])
require_exact(
    "migration 0158 replacement identities",
    [signature for signature, _, _, _ in normalized_routine_definitions(sm_cleanup_replacement)],
    {"northstar_session_cleanup_live(int8)"},
)
assert_sm_cleanup_alias_forward_fix(
    sm_cleanup_definition(MIGRATIONS["0157"], sm_cleanup_previous),
    sm_cleanup_definition(MIGRATIONS["0158"], sm_cleanup_replacement),
)
sm_cleanup_definition_paths = [
    migration
    for migration, text in migration_documents
    for signature, _, _, _ in normalized_routine_definitions(text)
    if signature == "northstar_session_cleanup_live(int8)"
]
if sm_cleanup_definition_paths[-1] != MIGRATIONS["0158"]:
    fail("final SM cleanup definition must retain the reviewed 0158 alias fix")

migration_versions = {migration.name.split("_", 1)[0] for migration, _ in migration_documents}
for (replacement_version, signature), hardening_version in (
    REPLACEMENT_HARDENING_SUCCESSORS.items()
):
    if signature not in manifest_signature_set:
        fail(
            "replacement hardening successor names an identity outside the canonical "
            f"manifest: {signature}"
        )
    if replacement_version not in migration_versions or hardening_version not in migration_versions:
        fail(
            "replacement hardening successor names a missing migration: "
            f"{replacement_version}->{hardening_version}"
        )
    if int(hardening_version) <= int(replacement_version):
        fail(
            "replacement hardening successor must be a strictly later migration: "
            f"{replacement_version}->{hardening_version}"
        )

# Runtime relation privileges are a complete positive manifest, not an
# exception list layered over a broad grant.  Reconstruct the final table set
# from the ordered migration lifecycle so a new CREATE/DROP cannot silently
# inherit an accidental runtime capability.
relation_rows = RELATION_ROW.findall(manifest_text)
if not relation_rows:
    fail("canonical manifest contains no runtime relation rows")
relation_names = [row[0] for row in relation_rows]
require_exact("canonical runtime relation manifest", relation_names, set(relation_names))
relation_manifest = {
    name: (
        can_select == "TRUE",
        can_insert == "TRUE",
        can_update == "TRUE",
        can_delete == "TRUE",
        origin,
    )
    for name, can_select, can_insert, can_update, can_delete, origin in relation_rows
}

final_migration_tables: dict[str, str] = {}
for migration, migration_text in migration_documents:
    version = migration.name[:4]
    for event in TABLE_LIFECYCLE.finditer(migration_text):
        created = event.group("create")
        dropped = event.group("drop")
        if created:
            if created in final_migration_tables:
                fail(f"{migration.name} recreates already-live table {created}")
            final_migration_tables[created] = version
        else:
            assert dropped is not None
            if dropped not in final_migration_tables:
                fail(f"{migration.name} drops unknown table {dropped}")
            del final_migration_tables[dropped]
final_relation_origins = {"_sqlx_migrations": "sqlx", **final_migration_tables}
if {name: row[4] for name, row in relation_manifest.items()} != final_relation_origins:
    missing = sorted(set(final_relation_origins) - set(relation_manifest))
    stale = sorted(set(relation_manifest) - set(final_relation_origins))
    wrong_origin = sorted(
        name
        for name in set(relation_manifest) & set(final_relation_origins)
        if relation_manifest[name][4] != final_relation_origins[name]
    )
    fail(
        "runtime relation manifest drifted from migration table lifecycle "
        f"(missing={missing} stale={stale} wrong_origin={wrong_origin})"
    )

for relation_name, expected_acl in {
    "mix_delivery_capacity_releases": (True, False, False, False),
    "mix_pam_operation_capacity": (True, False, False, False),
    "mix_pam_operation_user_capacity": (True, False, False, False),
    # Migration 0234: the MIX-PAM operation journal is SELECT-only.
    "mix_pam_operations": (True, False, False, False),
    "sm_resume_sessions": (False, False, False, False),
    "mix_source_retractions": (True, False, False, False),
    # Migration 0226: the S2S outbox and its generation row are SELECT-only.
    "s2s_outbox": (True, False, False, False),
    "s2s_outbox_enqueue_generation": (True, False, False, False),
    "s2s_outbox_usage": (False, False, False, False),
    "s2s_outbox_usage_deltas": (False, False, False, False),
    "personal_retraction_intents": (True, False, False, False),
    "personal_retraction_action_projections": (True, False, False, False),
    "mix_delivery_recipients": (True, False, False, False),
    "mix_bosh_delivery_fences": (True, False, False, False),
    "offline_messages": (True, False, False, False),
    "message_archive": (True, False, False, False),
    # Migration 0201: runtime writes personal overlays only through
    # northstar_personal_archive_apply_display.
    "personal_archive_display_changes": (True, False, False, False),
    "public_registration_admissions": (True, False, False, False),
    # Migration 0202: MUC slice one is SELECT-only for runtime.
    "muc_rooms": (True, False, False, False),
    "muc_affiliations": (True, False, False, False),
    "muc_external_affiliations": (True, False, False, False),
    "muc_messages": (True, False, False, False),
    "muc_origin_admissions": (True, False, False, False),
    "muc_retention_policies": (True, False, False, False),
    "muc_archive_display_changes": (True, False, False, False),
    "api_muc_destroy_intents": (True, False, False, False),
    # Migration 0203: the cluster MUC journal and outbox are SELECT-only.
    "cluster_muc_operations": (True, False, False, False),
    "cluster_muc_event_outbox": (True, False, False, False),
    "cluster_muc_event_delivery_items": (True, False, False, False),
    "cluster_muc_event_dead_letters": (True, False, False, False),
    "cluster_muc_outbox_capacity": (True, False, False, False),
    "cluster_muc_room_outbox_capacity": (True, False, False, False),
    "cluster_muc_dead_letter_capacity": (True, False, False, False),
    # Migration 0204: cluster MUC occupancies are SELECT-only.
    "cluster_muc_occupancies": (True, False, False, False),
    # Migration 0206: PEP nodes, items and subscriptions are SELECT-only.
    "pep_nodes": (True, False, False, False),
    "pep_items": (True, False, False, False),
    "pep_subscriptions": (True, False, False, False),
    # Migration 0208: abuse reports, evidence and appeals are SELECT-only.
    "abuse_reports": (True, False, False, False),
    "abuse_report_evidence": (True, False, False, False),
    "abuse_appeals": (True, False, False, False),
    # Migration 0209: account retention policies, legal holds and their
    # targets are SELECT-only.
    "user_retention_policies": (True, False, False, False),
    "legal_holds": (True, False, False, False),
    "legal_hold_personal_archives": (True, False, False, False),
    "legal_hold_muc_archives": (True, False, False, False),
    "legal_hold_offline_messages": (True, False, False, False),
    "legal_hold_report_evidence": (True, False, False, False),
    "legal_hold_scopes": (True, False, False, False),
    "legal_hold_offline_snapshots": (True, False, False, False),
    # Migration 0230: the MIX delivery queue is SELECT-only.
    "mix_cluster_delivery_fences": (True, False, False, False),
    "mix_delivery_events": (True, False, False, False),
    "mix_delivery_recipient_sequences": (True, False, False, False),
    "mix_delivery_capacity": (True, False, False, False),
    "mix_delivery_dead_letters": (True, False, False, False),
    # Migration 0231: MIX replay intents and federated IQ results are SELECT-only.
    "mix_business_intents": (True, False, False, False),
    "mix_federated_iq_results": (True, False, False, False),
    # Migration 0233: hosted PAM memberships and subscriptions are SELECT-only.
    "mix_pam_memberships": (True, False, False, False),
    "mix_pam_subscriptions": (True, False, False, False),
    # Migration 0220: MIX channel events are SELECT-only.
    "mix_events": (True, False, False, False),
    # Migration 0210: governance export leases and legal hold export display
    # cutoffs are SELECT-only.
    "governance_export_leases": (True, False, False, False),
    "legal_hold_export_display_cutoffs": (True, False, False, False),
    # Migration 0211: MIX channels, roles, access lists, invitations and MUC
    # mirrors are SELECT-only.
    "mix_channels": (True, False, False, False),
    "mix_channel_roles": (True, False, False, False),
    "mix_allowed": (True, False, False, False),
    "mix_banned": (True, False, False, False),
    "mix_invitations": (True, False, False, False),
    "mix_muc_mirrors": (True, False, False, False),
    # Migration 0212: rosters and pending presence are SELECT-only.
    "roster_items": (True, False, False, False),
    "roster_change_log": (True, False, False, False),
    "pending_presence_subscriptions": (True, False, False, False),
    "federated_presence_pending": (True, False, False, False),
    # Migration 0217: blocklists and their journal are SELECT-only.
    "blocked_jids": (True, False, False, False),
    "blocklist_revisions": (True, False, False, False),
    "blocklist_change_log": (True, False, False, False),
    # Migration 0219: privacy lists and selections are SELECT-only.
    "privacy_lists": (True, False, False, False),
    "privacy_list_items": (True, False, False, False),
    "privacy_default_lists": (True, False, False, False),
    "privacy_active_sessions": (True, False, False, False),
    # Migration 0221: vCards and private XML are SELECT-only.
    "vcards": (True, False, False, False),
    "private_xml": (True, False, False, False),
    # Migration 0225: the PubSub event outbox tables are SELECT-only.
    "pubsub_event_streams": (True, False, False, False),
    "pubsub_event_outbox": (True, False, False, False),
    "pubsub_event_outbox_capacity": (True, False, False, False),
    "pubsub_event_outbox_domain_capacity": (True, False, False, False),
    "pubsub_event_outbox_publisher_capacity": (True, False, False, False),
    "pubsub_event_dead_letters": (True, False, False, False),
    # Migration 0213: API idempotency records and the admission capacity row
    # are SELECT-only.
    "api_idempotency_records": (True, False, False, False),
    "api_idempotency_capacity": (True, False, False, False),
    # Migration 0216: the API operation journal, its kind registry and its
    # targets are SELECT-only.
    "api_operation_journal": (True, False, False, False),
    "api_operation_kinds": (True, False, False, False),
    "api_operation_targets": (True, False, False, False),
    # Migration 0214: MIX participants, their identities, subscriptions,
    # preferences and registered nicks are SELECT-only.
    "mix_participant_identities": (True, False, False, False),
    "mix_participants": (True, False, False, False),
    "mix_subscriptions": (True, False, False, False),
    "mix_participant_preferences": (True, False, False, False),
    "mix_registered_nicks": (True, False, False, False),
    # Migration 0215: PubSub nodes, items, collection edges and redirects
    # are SELECT-only.
    "pubsub_nodes": (True, False, False, False),
    "pubsub_items": (True, False, False, False),
    "pubsub_collection_members": (True, False, False, False),
    "pubsub_node_redirects": (True, False, False, False),
    # Migration 0218: actor states, challenges and issue windows are SELECT-only.
    "abuse_actor_states": (True, False, False, False),
    "abuse_pow_challenges": (True, False, False, False),
    "abuse_challenge_issue_windows": (True, False, False, False),
    # Migration 0222: message admissions and shard capacity are SELECT-only.
    "abuse_message_admissions": (True, False, False, False),
    "abuse_message_admission_capacity": (True, False, False, False),
    # Migration 0223: the key deployment authority and its history are SELECT-only.
    "abuse_key_deployments": (True, False, False, False),
    "abuse_key_deployment_history": (True, False, False, False),
    # Migration 0224: audit_log is SELECT-only; rows are appended by capability.
    "audit_log": (True, False, False, False),
    # Migration 0227: administrator runtime settings are SELECT-only.
    "admin_runtime_settings": (True, False, False, False),
    # Migration 0228: PubSub affiliations, subscriptions and the digest
    # queue are SELECT-only.
    "pubsub_affiliations": (True, False, False, False),
    "pubsub_subscriptions": (True, False, False, False),
    "pubsub_digest_queue": (True, False, False, False),
    # Migration 0229: cluster key authority, node instances and their
    # append-only history are SELECT-only.
    "cluster_key_deployments": (True, False, False, False),
    "cluster_key_deployment_history": (True, False, False, False),
    "cluster_node_instances": (True, False, False, False),
    "cluster_node_instance_history": (True, False, False, False),
    # Migration 0232: deployment capacity limits, shards, allocations and
    # account counters are SELECT-only.
    "deployment_capacity_limits": (True, False, False, False),
    "deployment_capacity_shards": (True, False, False, False),
    "deployment_capacity_allocations": (True, False, False, False),
    "deployment_account_capacity": (True, False, False, False),
}.items():
    if relation_manifest.get(relation_name, ())[:4] != expected_acl:
        fail(f"least-privilege runtime ACL drifted for {relation_name}")

if relation_manifest.get("legal_hold_export_display_cutoffs") != (True, False, False, False, "0161"):
    fail("0210 runtime ACL or origin drifted for legal_hold_export_display_cutoffs")
if relation_manifest.get("muc_archive_display_changes") != (True, False, False, False, "0161"):
    fail("0202 runtime ACL or origin drifted for muc_archive_display_changes")
if relation_manifest.get("personal_archive_display_changes") != (True, False, False, False, "0161"):
    fail("0201 runtime ACL or origin drifted for personal_archive_display_changes")

# These checks cover the exact SQL surfaces that enforce the database role
# boundary.  Migration bodies are included because their SECURITY DEFINER
# catalog health functions execute again at runtime, not only during install.
postgresql_safety_documents = migration_documents + [
    (GRANTS, read(GRANTS)),
    *module_parts(ROLE_ATTESTATION),
    (ROLE_RECONCILER, read(ROLE_RECONCILER)),
    (DATABASE_CI, read(DATABASE_CI)),
    (BACKUP_RUNNER, read(BACKUP_RUNNER)),
]
for safety_path, safety_text in postgresql_safety_documents:
    assert_catalog_char_concatenation_safe(safety_path, safety_text)
    assert_sequence_privilege_dispatch_safe(safety_path, safety_text)

for shell_script in sorted((ROOT / "scripts").glob("*.sh")):
    assert_captured_psql_includes_are_quiet(shell_script, read(shell_script))

for search_path_source, search_path_text in migration_documents + [
    (MIGRATION_UPGRADE_TEST, read(MIGRATION_UPGRADE_TEST)),
]:
    assert_dynamic_search_path_quoting(search_path_source, search_path_text)

assert_canonical_int2_literals_are_typed(
    DATABASE_CI, read(DATABASE_CI), manifest_signatures
)

authentication_hardening_text = read(AUTHENTICATION_HARDENING)
for required in (
    "ADD COLUMN scram_sha256_iteration_floor INTEGER NOT NULL DEFAULT 4096",
    "ADD COLUMN scram_sha1_iteration_floor INTEGER NOT NULL DEFAULT 4096",
    "CREATE TRIGGER users_scram_iteration_floors_insert",
    "CREATE TRIGGER users_scram_iteration_floors_update",
    "ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp",
    "ALTER FUNCTION %I.%s SECURITY INVOKER SET search_path TO pg_catalog, %I, pg_temp",
    "REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC",
):
    if required not in authentication_hardening_text:
        fail(f"authentication hardening migration omits invariant: {required}")
# Migration 0239 replaced the 0124 login identity with one that consumes an
# authentication grant for a SCRAM upgrade.
authentication_login_signature = (
    "northstar_user_apply_login(uuid,text,int8,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,uuid)"
)
if authentication_login_signature not in by_workload["runtime"]:
    fail("authentication login replacement lost its runtime definer capability")
reviewed_invoker_signatures = {
    "prevent_legal_hold_link_mutation()",
    "northstar_enforce_scram_iteration_floors()",
    "northstar_user_credentials_valid(text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea)",
}
for invoker_signature in sorted(reviewed_invoker_signatures):
    if invoker_signature in manifest_signature_set:
        fail(
            f"SECURITY INVOKER helper {invoker_signature} was elevated into "
            "the SECURITY DEFINER manifest"
        )
    invoker_definitions = [
        (declared_definer, kind)
        for _, text in migration_documents
        for signature, declared_definer, kind, _ in normalized_routine_definitions(text)
        if signature == invoker_signature
    ]
    if not invoker_definitions or any(
        declared_definer or kind != "function"
        for declared_definer, kind in invoker_definitions
    ):
        fail(f"reviewed helper {invoker_signature} is no longer SECURITY INVOKER")
    if any(
        signature == invoker_signature and promoted
        for _, text in migration_documents
        for signature, promoted, _, _ in normalized_altered_security_modes(text)
    ):
        fail(f"reviewed SECURITY INVOKER helper {invoker_signature} was promoted")

upgraded_trigger_signature = "fence_cluster_muc_outbox_identity()"
upgraded_trigger_definitions = [
    declared_definer
    for _, text in migration_documents
    for signature,declared_definer,kind,_ in normalized_routine_definitions(text)
    if signature==upgraded_trigger_signature and kind=="function"
]
if upgraded_trigger_definitions != [False,True]:
    fail("ordered invoker-to-SECURITY-DEFINER trigger upgrade lifecycle drifted")
if upgraded_trigger_signature not in manifest_signature_set:
    fail("the final SECURITY DEFINER trigger upgrade is absent from the manifest")


def has_later_exact_drop(
    migration_index: int, position: int, signature: str, kind: str
) -> bool:
    for candidate_index, (_, candidate) in enumerate(migration_documents):
        if candidate_index < migration_index:
            continue
        for dropped_signature, dropped_kind, dropped_position in normalized_dropped_routines(candidate):
            if (
                dropped_signature == signature
                and dropped_kind == kind
                and (candidate_index > migration_index or dropped_position > position)
            ):
                return True
    return False


def identity_signature_pattern(signature: str) -> str:
    name, raw_arguments = signature[:-1].split("(",1)
    aliases = {
        "int8": ("int8","bigint"),
        "int4": ("int4","integer","int"),
        "int2": ("int2","smallint"),
        "bool": ("bool","boolean"),
        "float4": ("float4","real"),
        "float8": ("float8","double\\s+precision"),
        "numeric": ("numeric","decimal","dec"),
        "varchar": ("varchar","character\\s+varying","char\\s+varying"),
        "bpchar": ("bpchar","character"),
    }
    argument_patterns: list[str] = []
    for argument in raw_arguments.split(",") if raw_arguments else []:
        suffix = ""
        while argument.endswith("[]"):
            argument = argument[:-2]
            suffix += r"\[\]"
        alternatives = aliases.get(argument,(re.escape(argument),))
        argument_patterns.append(
            r"(?:pg_catalog\s*\.\s*)?(?:" + "|".join(alternatives) + ")" + suffix
        )
    gap = r"[\s']*"
    arguments = (gap + "," + gap).join(argument_patterns)
    return re.escape(name) + r"\s*\(" + gap + arguments + gap + r"\)"


def capability_security_proof(signature: str, candidate: str, declared_definer: bool) -> bool:
    name = signature.split("(", 1)[0]
    loop_header = re.compile(
        r"FOREACH\s+(?P<variable>[a-z_][a-z0-9_]*)\s+IN\s+ARRAY\s+ARRAY\[",
        re.IGNORECASE,
    )
    for header in loop_header.finditer(candidate):
        list_end = candidate.find("] LOOP", header.end())
        if list_end < 0:
            continue
        literal = f"'{signature}'"
        if literal not in candidate[header.end() : list_end]:
            continue
        block_end = candidate.find("END LOOP", list_end)
        if block_end < 0:
            continue
        block = candidate[header.start() : block_end]
        block_body = candidate[list_end:block_end]
        variable = re.escape(header.group("variable"))
        resolves_exact_target = len(
            re.findall(rf"\b{variable}\b",block_body,re.IGNORECASE)
        )>=2
        safe_path = re.search(
            r"ALTER\s+FUNCTION\s+%I\.%s[\s\S]{0,160}"
            r"SET\s+search_path\s+TO\s+pg_catalog\s*,\s*%I\s*,\s*pg_temp",
            block,
            re.IGNORECASE,
        )
        public_revoke = re.search(
            r"REVOKE\s+ALL\s+(?:PRIVILEGES\s+)?ON\s+FUNCTION\s+%I\.%s"
            r"[\s\S]{0,80}FROM\s+PUBLIC",
            block,
            re.IGNORECASE,
        )
        promotion = declared_definer or bool(
            re.search(r"ALTER\s+FUNCTION\s+%I\.%s[\s\S]{0,100}SECURITY\s+DEFINER", block, re.IGNORECASE)
        )
        if resolves_exact_target and safe_path and public_revoke and promotion:
            return True

    if signature.endswith("()"):
        name_loop_header = re.compile(
            r"FOR\s+(?P<variable>[a-z_][a-z0-9_]*)\s+IN\s+"
            r"SELECT\s+pg_catalog\.unnest\s*\(\s*ARRAY\[",
            re.IGNORECASE,
        )
        for header in name_loop_header.finditer(candidate):
            list_end = candidate.find("]",header.end())
            loop_start = candidate.find("LOOP",list_end)
            if list_end < 0 or loop_start < 0 or loop_start-list_end>160:
                continue
            if f"'{name}'" not in candidate[header.end():list_end]:
                continue
            block_end = candidate.find("END LOOP",loop_start)
            if block_end < 0:
                continue
            block = candidate[header.start():block_end]
            variable = re.escape(header.group("variable"))
            if not re.search(variable,block,re.IGNORECASE):
                continue
            safe_path = re.search(
                r"ALTER\s+FUNCTION\s+%I\.%I\(\)[\s\S]{0,160}"
                r"SET\s+search_path\s+TO\s+pg_catalog\s*,\s*%I\s*,\s*pg_temp",
                block,re.IGNORECASE,
            )
            public_revoke = re.search(
                r"REVOKE\s+ALL\s+(?:PRIVILEGES\s+)?ON\s+FUNCTION\s+%I\.%I\(\)"
                r"[\s\S]{0,100}FROM\s+PUBLIC",
                block,re.IGNORECASE,
            )
            promotion = declared_definer or bool(re.search(
                r"ALTER\s+FUNCTION\s+%I\.%I\(\)[\s\S]{0,100}SECURITY\s+DEFINER",
                block,re.IGNORECASE,
            ))
            if safe_path and public_revoke and promotion:
                return True

    # Some historical migrations harden one exact overload directly instead
    # of using an array loop. Match its complete identity signature (including
    # catalog-qualified canonical types and SQL aliases), not merely the name.
    exact_target = identity_signature_pattern(signature)
    direct_path = re.search(
        rf"ALTER\s+FUNCTION\s+%I\.{exact_target}[\s\S]{{0,200}}"
        r"SET\s+search_path\s+TO\s+pg_catalog\s*,\s*%I\s*,\s*pg_temp",
        candidate,
        re.IGNORECASE,
    )
    direct_revoke = re.search(
        rf"REVOKE\s+ALL\s+(?:PRIVILEGES\s+)?ON\s+FUNCTION\s+(?:%I\.)?{exact_target}"
        r"[\s\S]{0,120}FROM\s+PUBLIC",
        candidate,
        re.IGNORECASE,
    )
    direct_promotion = declared_definer or bool(
        re.search(
            rf"ALTER\s+FUNCTION\s+%I\.{exact_target}[\s\S]{{0,120}}SECURITY\s+DEFINER",
            candidate,
            re.IGNORECASE,
        )
    )
    if direct_path and direct_revoke and direct_promotion:
        return True
    return False


static_parser_regressions()
if capability_security_proof(
    "target()",
    """
      FOREACH signature IN ARRAY ARRAY['target()'] LOOP
        PERFORM pg_catalog.to_regprocedure(signature);
      END LOOP;
      FOREACH signature IN ARRAY ARRAY['other()'] LOOP
        PERFORM pg_catalog.to_regprocedure(signature);
        EXECUTE pg_catalog.format(
          'ALTER FUNCTION %I.%s SECURITY DEFINER SET search_path TO pg_catalog, %I, pg_temp',
          schema_name,signature,schema_name);
        EXECUTE pg_catalog.format('REVOKE ALL ON FUNCTION %I.%s FROM PUBLIC',schema_name,signature);
      END LOOP;
    """,
    False,
):
    fail("an unrelated hardening loop was accepted as a target capability proof")


security_definition_count = 0
for migration_index, (migration, text) in enumerate(migration_documents):
    schema_reference_text = mask_sql_comments(text)
    hardcoded_public = HARDCODED_PUBLIC_SCHEMA.search(schema_reference_text)
    if hardcoded_public:
        line = text.count("\n", 0, hardcoded_public.start()) + 1
        fail(
            f"{migration.name}:{line} hard-codes public and breaks "
            "quoted/isolated installation schemas"
        )
    invalid_alias = INVALID_QUALIFIED_ALIAS.search(text)
    if invalid_alias:
        line = text.count("\n", 0, invalid_alias.start()) + 1
        fail(
            f"{migration.name}:{line} uses invalid PostgreSQL catalog-qualified "
            f"type alias {invalid_alias.group(0)!r}; use the real typname"
        )

    definitions = normalized_routine_definitions(text)
    for signature, declared_definer, kind, position in definitions:
        # A CREATE OR REPLACE may be emitted as invoker and promoted to definer
        # by the schema-local hardening loop later in the same migration.
        # Membership in the canonical manifest identifies those replacements
        # without falling back to a loose function-name allowlist.
        # A historical invoker-rights trigger/routine is not retroactively a
        # database capability merely because a later stopped-writer migration
        # replaces and promotes the same callable identity.  Begin enforcing
        # the capability proof at its canonical manifest origin.  A historical
        # SECURITY DEFINER is never ignored: it was already privileged at that
        # point and must remain registered and independently hardened/dropped.
        definition_version = int(migration.name.split("_", 1)[0])
        origin = manifest_origin_by_signature.get(signature)
        origin_version = (
            111 if origin == "baseline-0111" else int(origin)
            if origin is not None
            else None
        )
        historical_invoker_definition = (
            not declared_definer
            and origin_version is not None
            and definition_version < origin_version
        )
        capability_definition = declared_definer or (
            signature in manifest_signature_set and not historical_invoker_definition
        )
        if not capability_definition:
            continue
        security_definition_count += 1
        if kind != "function" and signature in manifest_signature_set:
            fail(
                f"{migration.name} defines manifest capability {signature} as a "
                f"{kind}; canonical capabilities must be functions"
            )
        if signature not in manifest_signature_set and not has_later_exact_drop(
            migration_index, position, signature, kind
        ):
            fail(
                f"{migration.name} defines SECURITY DEFINER {kind} {signature} outside "
                "the canonical full-signature manifest without a later exact DROP"
            )
        if signature in manifest_signature_set and not any(
            capability_security_proof(
                signature,
                proof_text,
                declared_definer or any(
                    proof_signature==signature and proof_declared
                    for proof_signature,proof_declared,_,_
                    in normalized_routine_definitions(proof_text)
                ),
            )
            for proof_index, (_, proof_text) in enumerate(migration_documents)
            if (
                proof_index == migration_index
                or (
                    int(migration.name.split("_", 1)[0]) < 107
                    and proof_index > migration_index
                )
                or (
                    REPLACEMENT_HARDENING_SUCCESSORS.get(
                        (migration.name.split("_", 1)[0], signature)
                    )
                    == migration_documents[proof_index][0].name.split("_", 1)[0]
                )
            )
        ):
            fail(
                f"{migration.name} has no full-signature, fixed-search-path, "
                f"PUBLIC-revoked hardening proof for {signature}"
            )

    for signature, promoted, kind, position in normalized_altered_security_modes(text):
        if not promoted:
            continue
        security_definition_count += 1
        if kind != "function" and signature in manifest_signature_set:
            fail(
                f"{migration.name} promotes manifest capability {signature} as a procedure"
            )
        if signature not in manifest_signature_set and not has_later_exact_drop(
            migration_index, position, signature, kind
        ):
            fail(
                f"{migration.name} promotes SECURITY DEFINER {kind} {signature} outside "
                "the canonical full-signature manifest without a later exact DROP"
            )

if security_definition_count == 0:
    fail("no SECURITY DEFINER definitions were discovered across migrations")

for origin, migration in MIGRATIONS.items():
    text = read(migration)
    # A migration can contain several FOREACH loops (for example one for
    # relations and another for workload roles used by ACL revocation).  The
    # capability contract is the uniquely identifiable loop whose ARRAY
    # contains routine signatures, not whichever loop happens to occur last.
    # Older migrations use `signature` while newer ones use
    # `routine_signature`, so variable spelling is deliberately not part of
    # this structural identification.
    candidates: list[tuple[int, list[str]]] = []
    for marker in re.finditer(r"FOREACH\s+\w+\s+IN\s+ARRAY\s+ARRAY\[", text, re.IGNORECASE):
        end = text.find("] LOOP", marker.end())
        if end < 0:
            fail(f"{migration.name} contains an unterminated FOREACH ARRAY loop")
        signatures = QUOTED_SIGNATURE.findall(text[marker.end() : end])
        if signatures:
            candidates.append((marker.end(), signatures))
    if len(candidates) != 1:
        fail(
            f"{migration.name} must contain exactly one migration-local "
            "capability-signature security loop"
        )
    _start, migration_signatures = candidates[0]
    resecured = RESECURED_BY_MIGRATION.get(origin, set())
    retired: set[str] = set()
    for dropping_origin, retired_there in RETIRED_BY_LATER_MIGRATION.get(origin, []):
        if int(dropping_origin) <= int(origin) or dropping_origin not in MIGRATIONS:
            fail(f"{migration.name} retirement names an invalid migration {dropping_origin}")
        dropped_there = {
            signature
            for signature, kind, _ in normalized_dropped_routines(read(MIGRATIONS[dropping_origin]))
            if kind == "function"
        }
        if not retired_there <= dropped_there:
            fail(
                f"{migration.name} retired identities lack an exact DROP in "
                f"{dropping_origin}: {sorted(retired_there - dropped_there)}"
            )
        if retired_there & manifest_signature_set:
            fail(
                f"{migration.name} retired identities remain in the manifest: "
                f"{sorted(retired_there & manifest_signature_set)}"
            )
        retired |= retired_there
    if not resecured - retired <= manifest_signature_set:
        fail(
            f"{migration.name} resecures identities outside the canonical manifest: "
            f"{sorted(resecured-retired-manifest_signature_set)}"
        )
    require_exact(
        f"{migration.name} security loop",
        migration_signatures,
        by_origin.get(origin, set()) | resecured | retired,
    )

    created_names = set(CREATE_ROUTINE.findall(text))
    secured_names = {signature.split("(", 1)[0] for signature in migration_signatures}
    # A hardening migration may re-pin an authority trigger created by an
    # earlier migration.  Every function it creates must be secured here;
    # additional secured names are allowed only because the exact origin set
    # is independently fixed by the canonical manifest above.
    if not created_names <= secured_names:
        fail(
            f"{migration.name} creates a function outside its security loop "
            f"(missing={sorted(created_names-secured_names)})"
        )
    for required in (
        "pg_catalog.current_schema()",
        "SECURITY DEFINER SET search_path TO pg_catalog",
        "REVOKE ALL ON FUNCTION",
    ):
        if required not in text:
            fail(f"{migration.name} is missing schema-local security invariant: {required}")

grants_text = read(GRANTS)
# Grant reconciliation reads every workload's EXECUTE set from the loaded
# manifest. A hand-kept copy of a partition would have to be edited in step
# with the manifest for every new capability, so none may come back.
WORKLOAD_SIGNATURES = (
    by_workload["runtime"] | by_workload["storage"] | by_workload["command"] | by_workload["auth"]
)


def require_no_partition_copy(label: str, text: str) -> None:
    copied = sorted(set(QUOTED_SIGNATURE.findall(text)) & WORKLOAD_SIGNATURES)
    if copied:
        fail(
            f"{label} keeps its own copy of manifest workload signatures; "
            f"read pg_temp.northstar_capability_manifest instead: {', '.join(copied[:5])}"
        )


require_no_partition_copy("grant reconciliation", grants_text)
for workload in ("runtime", "storage", "command", "auth"):
    required = (
        " JOIN pg_temp.northstar_capability_manifest AS allowed\n"
        f"   ON allowed.workload='{workload}'\n"
        "  AND routine.oid = pg_catalog.to_regprocedure('public.' || allowed.signature)"
    )
    if grants_text.count(required) != 1:
        fail(f"{workload} grant is not read from the manifest partition")
for label, required, count in (
    (
        "runtime unexpected-grant postcondition",
        "FROM pg_temp.northstar_capability_manifest AS allowed\n"
        "                   WHERE allowed.workload='runtime'\n"
        "                     AND pg_catalog.to_regprocedure('public.' || allowed.signature)=routine.oid",
        1,
    ),
    (
        "runtime missing-grant postcondition",
        "SELECT 1 FROM pg_temp.northstar_capability_manifest AS allowed\n"
        "         LEFT JOIN pg_catalog.pg_proc AS routine\n"
        "           ON routine.oid=pg_catalog.to_regprocedure('public.' || allowed.signature)\n"
        "        WHERE allowed.workload='runtime'\n",
        1,
    ),
    (
        "command and auth grant postconditions",
        "     FROM pg_temp.northstar_capability_manifest AS capability\n",
        4,
    ),
):
    if grants_text.count(required) != count:
        fail(f"{label} is not read from the manifest partition")

for required in (
    "pg_temp.northstar_capability_manifest",
    "northstar_canonical_capability_manifest_is_exact",
    "pg_catalog.pg_get_userbyid(routine.proowner)<>:'migrator_role'",
    "expected.workload='runtime'",
    "expected.workload='storage'",
    "expected.workload='command'",
    "expected.workload='auth'",
    "privilege.grantee=0",
    "REVOKE ALL PRIVILEGES ON ROUTINE",
    "privilege.grantee<>routine.proowner",
    "NOT privilege.is_grantable",
    "<>CASE WHEN expected.workload='private' THEN 1 ELSE 2 END",
    "privilege.grantee=routine.proowner",
    "privilege.grantor=routine.proowner",
    "routine.prokind<>'f'",
    "REVOKE ALL PRIVILEGES ON TABLE %I.%I FROM %I",
    "REVOKE ALL PRIVILEGES ON SEQUENCE %I.%I FROM %I",
    "northstar_relation_grantee_set_is_exact",
    "northstar_default_acl_set_is_exact",
    "pg_catalog.acldefault('T',data_type.typowner)",
    "data_type.typtype='c'",
    "FROM %s CASCADE",
    "pg_temp.northstar_migration_ledger_manifest",
    "ledger_matches_prepare",
    "ledger_matches_exact",
    "pg_catalog.count(*)=pg_catalog.count(DISTINCT version)",
    "pg_catalog.octet_length(checksum)=48",
    "default_acl.defaclobjtype NOT IN ('r','S','f','T','n')",
    "FROM (VALUES ('f'::\"char\"),('T'::\"char\"))",
    "WHEN 'n' THEN 'SCHEMAS'",
    "REVOKE ALL PRIVILEGES ON SCHEMAS",
    "pg_temp.northstar_runtime_relation_manifest",
    "northstar_runtime_relation_manifest_matches_schema",
    "northstar_runtime_relation_capability_manifest_is_exact",
    "WHEN 'SELECT' THEN expected.can_select",
    "WHEN 'INSERT' THEN expected.can_insert",
    "WHEN 'UPDATE' THEN expected.can_update",
    "WHEN 'DELETE' THEN expected.can_delete",
):
    if required not in grants_text:
        fail(f"grant policy is not bound to the canonical manifest: {required}")
if "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public" in grants_text:
    fail("runtime grant policy reverted to broad DML plus an exception list")

wrapper_text = read(GRANT_WRAPPER)
if "\\ir northstar-capability-manifest.sql" not in wrapper_text:
    fail("ordinary grant reconciliation does not load the canonical manifest")
if "\\ir northstar-migration-ledger-manifest.sql" not in wrapper_text:
    fail("ordinary grant reconciliation does not load the canonical migration ledger")

attestation_text = module_source(ROLE_ATTESTATION)
require_no_partition_copy("startup role attestation", attestation_text)
for workload, function in (
    ("runtime", "pub async fn attest_runtime_role("),
    ("storage", "pub async fn attest_storage_role("),
):
    attestation = module_source(ROLE_ATTESTATION, "item", function)
    if (
        f'security_definer_capability_partition("{workload}")' not in attestation
        or "SELECT pg_catalog.unnest($1::pg_catalog.text[])" not in attestation
        or ".bind(&expected)" not in attestation
    ):
        fail(f"{workload} startup attestation is not driven by its manifest partition")
# The two table-free logins share one catalog query that binds the partition.
capability_only_attestation = module_source(
    ROLE_ATTESTATION, "item", "async fn capability_only_role_accepted("
)
if (
    "SELECT pg_catalog.unnest($1::pg_catalog.text[])" not in capability_only_attestation
    or ".bind(expected)" not in capability_only_attestation
):
    fail("table-free login attestation does not bind its manifest partition")
for workload, function, role in (
    ("command", "pub async fn attest_admin_command_role(", "northstar_commands"),
    ("auth", "pub async fn attest_auth_role(", "northstar_auth"),
):
    attestation = module_source(ROLE_ATTESTATION, "item", function)
    if (
        f'security_definer_capability_partition("{workload}")' not in attestation
        or f'capability_only_role_accepted(pool, &expected, "{role}"' not in attestation
    ):
        fail(f"{workload} startup attestation is not driven by its manifest partition")
for required in (
    "CAPABILITY_MANIFEST_SQL",
    "attest_security_definer_capability_acls(pool).await?",
    "routine.workload_role",
    "routine.workload='private'",
    "WHEN 'storage' THEN (SELECT role.oid",
    "privilege.grantee<>routine.proowner",
    "privilege.is_grantable",
    "expected.oid IS NULL",
    "attest_database_capability_catalog(pool).await?",
    "unexpected_default",
    "application_type",
    "composite_relation.relkind='c'",
    "rolvaliduntil IS NOT DISTINCT FROM",
    "privilege.grantor=relation.relowner",
    "northstar_backup",
    "MIGRATION_LEDGER_MANIFEST_SQL",
    "attest_migration_ledger(pool).await?",
    "repository migration ledger",
    "pg_catalog.encode(checksum,'hex')",
    "embedded migration ledger contains an unreviewed version gap",
    "RUNTIME_RELATION_MANIFEST_SQL",
    "parse_runtime_relation_manifest",
    "attest_runtime_relation_capability_manifest(pool).await?",
):
    if required not in attestation_text:
        fail(f"startup role attestation omits exact SECURITY DEFINER ACL invariant: {required}")

role_reconciler_text = read(ROLE_RECONCILER)
for required in (
    "\\i :capability_manifest_sql",
    "\\i :migration_ledger_manifest_sql",
    "canonical SECURITY DEFINER capability manifest drifted",
    "pg_temp.northstar_capability_manifest",
    "unexpected explicit relation ACL grantee",
    "unexpected explicit column ACL grantee",
    "repository migration ledger differs by version, description, success, or SHA-384 checksum",
    "privilege.grantor=relation.relowner",
    "privilege.privilege_type='USAGE'",
    "pg_temp.northstar_runtime_relation_manifest",
    "expected.can_select",
    "expected.can_insert",
    "expected.can_update",
    "expected.can_delete",
):
    if required not in role_reconciler_text:
        fail(f"existing-volume audit omits canonical manifest invariant: {required}")

database_ci_text = read(DATABASE_CI)
if re.search(r"count\s*\([^\n]*\)\s*=\s*(?:52|35|8)\b", database_ci_text, re.IGNORECASE):
    fail("database CI still contains a hard-coded capability count")
for required in (
    "\\i deploy/postgres-init/lib/northstar-capability-manifest.sql",
    "expected_capability.workload='runtime'",
    "expected_capability.workload='storage'",
    "expected_capability.workload='command'",
    '"storage raw ${upload_relation} read"',
    "'storage upload capability catalog did not match the role split'",
    "'northstar_runtime','public.sm_resume_sessions','peer_ip','SELECT'",
    "SM ${ip_policy} IP policy accepted a NULL claimant address",
    "SM exact/subnet policy accepted a snapshot with NULL stored peer_ip",
    "northstar_ci_stale_grantee",
    "canonical verifier did not report the seeded stale routine grantee",
    "grant reconciliation retained a stale SECURITY DEFINER grantee",
    "canonical verifier did not report the seeded stale relation grantee",
    "grant reconciliation retained a stale relation or sensitive-column grantee",
    "runtime SM create capability oversized joined-room snapshot",
    "runtime SM snapshot capability accepted or persisted oversized state",
    "alien EXECUTE grant did not make startup capability health fail closed",
    "same-name session trigger function substitution was not rejected",
    "same-name trigger with a reduced UPDATE OF column set was not rejected",
    "same-name trigger with TG_ARGV data was not rejected",
    "constraint/deferrable trigger substitution was not rejected",
    "SECURITY DEFINER promotion of an invoker capacity trigger was not rejected",
    "unfixed capacity trigger search_path was not rejected",
    "real quoted-schema migration chain escaped into the populated public decoy",
    "northstar_ci_delegated_grantee",
    "northstar_ci_acl_composite",
    "future objects inherited a workload, PUBLIC, stale, or delegated default ACL",
    "grant reconciliation did not rebuild canonical owner/runtime/type ACLs",
    "SM strict same-device policy accepted a legacy NULL stored device ID",
    "SM strict same-device policy accepted a NULL claimant device ID",
    "SM compatibility mode rejected a legacy NULL stored device ID",
    "audit accepted disappeared owner-only routine/type default ACL overrides",
    "GRANT CREATE ON SCHEMAS TO northstar_ci_stale_grantee WITH GRANT OPTION",
    "expect_ledger_audit_failure missing",
    "expect_ledger_audit_failure unknown",
    "expect_ledger_audit_failure failed",
    "expect_ledger_audit_failure tampered",
):
    if required not in database_ci_text:
        fail(f"database CI omits capability/ACL invariant: {required}")

image_policy_dependencies = {
    GRANT_IMAGE: (
        "reconcile-northstar-grants.sql",
        "verify-northstar-grant-boundary.sql",
        "apply-northstar-grants.sql",
        "northstar-capability-manifest.sql",
        "northstar-migration-ledger-manifest.sql",
    ),
    BACKUP_IMAGE: (
        # `validate-backup-dump-local.sh` invokes the reconciliation policy as
        # part of its offline restore boundary check. Keep that runtime
        # dependency explicit here so an image cannot build successfully while
        # omitting a file that its entrypoint needs after deployment.
        "reconcile-northstar-grants.sql",
        "verify-northstar-grant-boundary.sql",
        "apply-northstar-grants.sql",
        "northstar-capability-manifest.sql",
        "northstar-migration-ledger-manifest.sql",
    ),
}
for image, dependencies in image_policy_dependencies.items():
    image_text = read(image)
    for dependency in dependencies:
        if dependency not in image_text:
            fail(
                f"{image.relative_to(ROOT)} does not ship required database "
                f"policy dependency: {dependency}"
            )

grant_runner_text = read(GRANT_RUNNER)
for required in (
    "northstar-migration-ledger-manifest.sql",
    "database migration ledger manifest is missing",
    "--set=grant_phase=exact",
):
    if required not in grant_runner_text:
        fail(f"post-migration grant runner omits ledger invariant: {required}")

backup_restore_text = read(BACKUP_RESTORE_CI)
for required in (
    "apply_repository_migrations northstar_backup_source",
    "sha384sum \"$migration\"",
    "CREATE TABLE public._sqlx_migrations",
    "--set grant_phase=exact",
):
    if required not in backup_restore_text:
        fail(f"backup/restore drill omits real migration fixture invariant: {required}")
for forbidden in (
    "INSERT INTO _sqlx_migrations VALUES (13, TRUE)",
    "CREATE TABLE upload_slots (id TEXT PRIMARY KEY",
):
    if forbidden in backup_restore_text:
        fail(f"backup/restore drill still contains a synthetic migration fixture: {forbidden}")

backup_runner_text = read(BACKUP_RUNNER)
for required in (
    "attest_repository_migration_ledger",
    "database migration ledger differs by version, description, success, or SHA-384 checksum",
    "pg_catalog.count(DISTINCT version)",
    "pg_catalog.octet_length(checksum)<>48",
    "source.count(\"pg_catalog.decode('\") != len(rows)",
    "len(versions) != len(set(versions))",
    "gaps != {21}",
    "northstar-database-role-policy-v1",
    "__POLICY_LOCK_OK__",
):
    if required not in backup_runner_text:
        fail(f"backup runner omits repository ledger invariant: {required}")

session_hardening = read(ROOT / "migrations/0114_session_authority_capabilities.sql")
for required in (
    "trigger.tgattr::pg_catalog.int2[]",
    "trigger.tgnargs<>0",
    "pg_catalog.octet_length(trigger.tgargs)<>0",
    "trigger.tgconstraint<>0",
    "trigger.tgdeferrable",
    "trigger.tginitdeferred",
    "trigger.tgparentid<>0",
    "routine.prokind<>'f' OR routine.prosecdef",
    "routine.proconfig IS DISTINCT FROM ARRAY[",
    "routine.prorettype<>'pg_catalog.trigger'::pg_catalog.regtype",
):
    if required not in session_hardening:
        fail(f"session trigger manifest omits exact catalog invariant: {required}")

sm_event_authority = read(
    ROOT / "migrations/0127_sm_resume_authority_notifications.sql"
)
for required in (
    "ADD COLUMN state_version BIGINT NOT NULL DEFAULT 1",
    "CREATE TRIGGER sm_resume_sessions_authority_version",
    "CREATE TRIGGER sm_resume_sessions_authority_notify",
    "'northstar_sm_authority_v1'",
    "'schema', TG_TABLE_SCHEMA",
    "'session_id', changed_id",
    "'state_version', changed_version",
    "pending_reason := CASE",
    "IF stream.expires_at<=authority_now THEN",
    "retry_at := least(",
    "stream.expires_at",
    "stream.live_lease_until",
    "stream.claimed_until",
    "'northstar_sm_state_version()','private'",
    "'northstar_sm_state_notify()','private'",
    "'state_version','SELECT'",
):
    if required not in sm_event_authority:
        fail(f"SM event-authority migration omits invariant: {required}")
if "payload" in sm_event_authority.lower():
    # The notification JSON is intentionally inspected by exact key literals
    # below; this branch is only a guard against later prose/code introducing a
    # misleading generic payload field into the authority function itself.
    notify_body = sm_event_authority.split(
        "CREATE FUNCTION northstar_sm_state_notify()", 1
    )[1].split("$$;", 1)[0]
    if "'payload'" in notify_body.lower():
        fail("SM authority notifications must not contain a generic payload field")

upload_bounds = read(ROOT / "migrations/0115_upload_runtime_reconciliation_bounds.sql")
for required in (
    "migration_schema IN ('pg_catalog','information_schema','pg_toast')",
    "migration_owner<>(",
    "routine.prokind='f'",
    "routine.proretset",
    "routine.proargmodes=ARRAY[",
    "routine.proallargtypes=ARRAY[",
    "FROM %I CASCADE",
):
    if required not in upload_bounds:
        fail(f"upload runtime-bounds migration omits owner/schema/ABI invariant: {required}")

print(
    "database capability manifest static check passed: "
    f"total={len(manifest_signatures)} "
    + " ".join(f"{name}={len(values)}" for name, values in by_workload.items())
    + " "
    + " ".join(f"{origin}={len(values)}" for origin, values in by_origin.items())
)
