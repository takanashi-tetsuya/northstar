use super::*;

fn runtime_relation_manifest_with_rows(rows: &str) -> String {
    format!(
        "INSERT INTO pg_temp.northstar_runtime_relation_manifest(\n\
         relation_name,can_select,can_insert,can_update,can_delete,origin\n\
         )\n\
         VALUES\n{rows};"
    )
}

#[test]
fn embedded_capability_manifest_is_complete_and_partitioned() {
    let (signatures, workloads) = security_definer_capability_manifest().unwrap();
    assert_eq!(signatures.len(), workloads.len());
    assert!(workloads.iter().any(|workload| workload == "runtime"));
    assert!(workloads.iter().any(|workload| workload == "command"));
    assert!(workloads.iter().any(|workload| workload == "storage"));
    assert_eq!(
        workloads
            .iter()
            .filter(|workload| workload.as_str() == "storage")
            .count(),
        37
    );
    assert!(workloads.iter().any(|workload| workload == "private"));
    let retention = signatures
        .iter()
        .position(|signature| signature == "northstar_session_recovery_retention(uuid,timestamptz)")
        .expect("SM retention capability is absent");
    assert_eq!(workloads[retention], "runtime");
    let hold_export_lock = signatures
        .iter()
        .position(|signature| signature == "northstar_lock_legal_hold_export(uuid,uuid,bool,text)")
        .expect("legal-hold export lock capability is absent");
    assert_eq!(workloads[hold_export_lock], "runtime");
    for signature in [
        "northstar_lock_user_rows_key_share(uuid[])",
        "northstar_lock_user_rows_share(uuid[])",
        "northstar_lock_user_rows_update(uuid[])",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("user row lock capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    let compromise_revocation = signatures
        .iter()
        .position(|signature| {
            signature == "northstar_user_revoke_compromised_credentials_api(uuid,int8,text,uuid)"
        })
        .expect("compromise revocation capability is absent");
    assert_eq!(workloads[compromise_revocation], "runtime");
    let live_binding_fence = signatures
        .iter()
        .position(|signature| signature == "northstar_session_check_live_binding(uuid,uuid,text)")
        .expect("live binding fence capability is absent");
    assert_eq!(workloads[live_binding_fence], "runtime");
    for signature in [
        "northstar_fast_issue(uuid,uuid,uuid,text,bytea,bytea,int8,int4,int4,timestamptz,timestamptz,uuid)",
        "northstar_fast_candidates(uuid,uuid,text,int8,int4)",
        "northstar_fast_advance(uuid,uuid,uuid,int8,int8)",
        "northstar_fast_finalize(uuid,uuid,uuid,int8,bool)",
        "northstar_fast_revoke_account(uuid)",
        "northstar_fast_cleanup(int4)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("FAST capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    for signature in [
        "northstar_api_session_create(uuid,uuid,int8,bytea,int4,uuid,uuid)",
        "northstar_api_session_hold(uuid,text,bool)",
        "northstar_api_session_logout(bytea,uuid)",
        "northstar_api_session_revoke_account(uuid)",
        "northstar_api_session_cleanup()",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("API session capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    // Migration 0239: only the authentication login issues grants and
    // changes passwords; consumption is private to the runtime capabilities.
    for (signature, workload) in [
        ("northstar_auth_grant_issue(text,uuid,int8,bytea)", "auth"),
        // Migration 0242: registration grants and the registration policy.
        ("northstar_auth_registration_grant_issue(uuid,text,bytea)", "auth"),
        ("northstar_registration_policy_apply(bool,int4)", "auth"),
        ("northstar_registration_material_digest(text,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea)", "private"),
        ("northstar_user_register(uuid,text,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,text,uuid,uuid)", "runtime"),
        (
            "northstar_auth_grant_consume(uuid,text,uuid,int8,bytea)",
            "private",
        ),
        (
            "northstar_user_change_password_stream(uuid,int8,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea)",
            "auth",
        ),
        (
            "northstar_user_apply_login(uuid,text,int8,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,uuid)",
            "runtime",
        ),
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("authentication capability {signature} is absent"));
        assert_eq!(workloads[index], workload, "{signature}");
    }
    for signature in [
        "northstar_login_epoch_stage(uuid,uuid,int8,uuid,uuid,int4)",
        "northstar_login_epoch_publish(uuid,uuid,uuid,uuid,int8,bool)",
        "northstar_login_epoch_stage_cleanup(int4)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("login epoch capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    for signature in [
        "northstar_account_deletion_claim(uuid,uuid,int4)",
        "northstar_account_deletion_renew(uuid,uuid,int4)",
        "northstar_account_deletion_claim_due(int4,uuid,int4)",
        "northstar_account_deletion_release(uuid,uuid,text)",
        "northstar_account_deletion_hold(uuid,uuid)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("account deletion lease capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    for signature in [
        "northstar_invitation_create(uuid,uuid,bytea,text,int4,int4,uuid,text)",
        "northstar_invitation_revoke(uuid,uuid,uuid,text)",
        "northstar_invitation_hold_active(uuid)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("invitation capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    for signature in [
        "northstar_omemo_recovery_prepare(uuid,int8,text,uuid,int8,bytea)",
        "northstar_omemo_recovery_seal(uuid,int8,text,uuid,bytea)",
        "northstar_omemo_recovery_consume(uuid,int8,text,uuid,bytea,bytea)",
        "northstar_omemo_recovery_revoke(uuid,int8,text,uuid)",
        "northstar_omemo_recovery_cleanup(int4)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("OMEMO recovery capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    for signature in [
        "northstar_push_enable(uuid,int8,text,text,text)",
        "northstar_push_disable_owned(uuid,int8,text,text)",
        "northstar_push_disable_for_account(uuid,text,text)",
        "northstar_push_expire_attempts(int4)",
        "northstar_push_claim(uuid)",
        "northstar_push_mark_unroutable(uuid)",
        "northstar_push_complete(uuid,text,bool)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("push capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    let mam_preferences = signatures
        .iter()
        .position(|candidate| {
            candidate == "northstar_mam_preferences_replace(uuid,text,int8,text,text[],text[])"
        })
        .expect("MAM preference capability is absent");
    assert_eq!(workloads[mam_preferences], "runtime");
    for signature in [
        "northstar_offline_replay_lease_acquire(uuid,text,uuid,int8)",
        "northstar_offline_replay_lease_renew(uuid,text,uuid,int8)",
        "northstar_offline_replay_lease_release(uuid,text,uuid)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("offline replay lease capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    for signature in [
        "northstar_sm_queue_append_suspended(uuid,uuid,text,int8,int8)",
        "northstar_sm_queue_replace(uuid,uuid,text[],uuid[],uuid[],uuid[],uuid[],uuid[])",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("SM resumption queue capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    for signature in [
        "northstar_bosh_fence_bind(uuid,int8,uuid,uuid,uuid,int8)",
        "northstar_bosh_fences_lock_session(uuid)",
        "northstar_bosh_fences_renew(uuid,int8)",
        "northstar_bosh_fence_acknowledge(uuid,int8,uuid,uuid)",
        "northstar_bosh_fences_release(uuid)",
        "northstar_bosh_fences_expire(uuid)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("BOSH delivery fence capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    for signature in [
        "release_offline_message_admission_capacity()",
        "detach_delivered_offline_message_admission()",
        "preserve_personal_message_archive_identity()",
        "preserve_personal_message_delivery_identity()",
        "preserve_personal_message_s2s_identity()",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("admission ledger trigger capability {signature} is absent"));
        assert_eq!(workloads[index], "private");
    }
    for signature in [
        "northstar_offline_admission_lock(bytea)",
        "northstar_offline_admission_reserve(bytea,text,uuid,uuid,bytea,int8)",
        "northstar_offline_admissions_expire(int8)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| {
                panic!("offline message admission capability {signature} is absent")
            });
        assert_eq!(workloads[index], "runtime");
    }
    for signature in [
        "northstar_personal_admission_claim(uuid,text,text,text,text,text,bytea,text,bytea,uuid,uuid,uuid,uuid)",
        "northstar_personal_admission_upgrade_legacy(uuid,bytea,text,bytea)",
        "northstar_personal_admissions_release_account(uuid,text,text,uuid,text,int8,bytea)",
        "northstar_personal_admissions_expire(timestamptz,int8)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("personal message admission capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    for signature in [
        "northstar_admin_service_messages_claim(uuid,int8)",
        "northstar_admin_service_message_complete(text,uuid,uuid,date,uuid)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| {
                panic!("administrator service message delivery capability {signature} is absent")
            });
        assert_eq!(workloads[index], "runtime");
    }
    for (signature, workload) in [
        ("northstar_s2s_outbox_usage(text)", "runtime"),
        ("record_s2s_outbox_usage()", "private"),
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("S2S outbox usage capability {signature} is absent"));
        assert_eq!(workloads[index], workload);
    }
    for signature in [
        "northstar_personal_retraction_intent_record(uuid,text,text,bytea,text,text,bytea,text,bytea,bool,bool,text,bytea,uuid)",
        "northstar_personal_retraction_intent_lock(text,bytea,uuid)",
        "northstar_personal_retraction_projections_lock(uuid)",
        "northstar_personal_retraction_intent_upgrade_legacy(uuid,text,bytea,text,bytea)",
        "northstar_personal_retraction_projections_record(uuid,uuid[],uuid[])",
        "northstar_personal_retraction_intent_bind_c2s(uuid,uuid)",
        "northstar_personal_retraction_intent_bind_s2s(uuid,uuid)",
        "northstar_personal_retraction_intents_expire(int8)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("personal retraction capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    for signature in [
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
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("MIX delivery recipient capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    for signature in [
        "northstar_offline_message_store(uuid,uuid,text,text,text,bool,bool)",
        "northstar_offline_queue_admits(uuid,text,int8,int8,int8)",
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
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("offline message capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    for signature in [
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
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("personal archive capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    for signature in [
        "northstar_personal_archive_lock_table_row_exclusive()",
        "northstar_offline_messages_lock_table_row_exclusive()",
        "northstar_offline_messages_lock_table_share_row_exclusive()",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("table lock capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    // The three administrator SHARE barriers have no runtime caller, so the
    // manifest keeps them private.
    for (signature, expected) in [
        ("northstar_offline_messages_clear(uuid,text)", "runtime"),
        (
            "northstar_personal_archive_lock_table_share(uuid)",
            "private",
        ),
        (
            "northstar_offline_messages_lock_table_share(uuid)",
            "private",
        ),
        ("northstar_audit_log_lock_table_share(uuid)", "private"),
        (
            "northstar_personal_archive_apply_display(uuid,uuid,text,text,text,text)",
            "runtime",
        ),
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("tightened message capability {signature} is absent"));
        assert_eq!(workloads[index], expected);
    }
    for signature in [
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
        "northstar_muc_retention_policy_apply(uuid,uuid,int4,int8,text)",
        "northstar_muc_destroy_intent_record(text,text,uuid)",
        "northstar_muc_destroy_intent_lock(text,text,uuid)",
        "northstar_muc_destroy_intent_remove(uuid)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("MUC capability {signature} is absent"));
        let expected = if matches!(
            signature,
            "northstar_muc_origin_digest(text,text)" | "northstar_muc_archive_lock_table_share(uuid)"
        ) {
            "private"
        } else {
            "runtime"
        };
        assert_eq!(workloads[index], expected);
    }
    // Migration 0203: the cluster MUC journal and outbox capabilities.
    for (signature, expected) in [
        ("northstar_cluster_muc_operation_record(uuid,uuid,uuid,text,bytea,text,text,text,text,jsonb,uuid,int8,text,text,uuid,int8,jsonb,int8,int8,int8,uuid,jsonb,jsonb)", "runtime"),
        ("northstar_cluster_muc_outbox_enqueue(uuid,uuid,uuid,uuid,int8,uuid,text,text,text,uuid,int8,uuid,int8,text,bytea,int2)", "runtime"),
        ("northstar_cluster_muc_outbox_capacity_lock(int2[])", "runtime"),
        ("northstar_cluster_muc_dead_letter_capacity_lock(int2[])", "private"),
        ("northstar_cluster_muc_outbox_claim(text,int8,uuid,int4)", "runtime"),
        ("northstar_cluster_muc_outbox_ack(uuid,uuid)", "runtime"),
        ("northstar_cluster_muc_outbox_lock_claim(uuid,uuid,uuid,uuid,text,uuid,uuid,int8,int8)", "private"),
        ("northstar_cluster_muc_outbox_renew(uuid,uuid,int4,uuid,uuid,text,uuid,uuid,int8,int8)", "runtime"),
        ("northstar_cluster_muc_delivery_item_reserve(uuid,uuid,uuid,uuid,text,uuid,uuid,int8,int8,int4,text)", "runtime"),
        ("northstar_cluster_muc_delivery_item_complete(uuid,uuid,uuid,uuid,text,uuid,uuid,int8,int8,int4,text)", "runtime"),
        ("northstar_cluster_muc_outbox_retry(uuid,uuid,text,int4)", "runtime"),
        ("northstar_cluster_muc_outbox_move_to_dead_letters(uuid[],uuid,text)", "private"),
        ("northstar_cluster_muc_outbox_dead_letter(uuid,uuid,text)", "runtime"),
        ("northstar_cluster_muc_outbox_dead_letter_expired(int8)", "runtime"),
        ("northstar_cluster_muc_dead_letters_cleanup(int8)", "runtime"),
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("cluster MUC capability {signature} is absent"));
        assert_eq!(workloads[index], expected);
    }
    // Migration 0204: the cluster MUC occupancy capabilities.
    for (signature, expected) in [
        ("northstar_cluster_muc_occupancy_durable_affiliation(uuid,uuid,text)", "private"),
        ("northstar_cluster_muc_occupancy_lock_exact(uuid,uuid,uuid,int8,text,text,uuid,int8,text,bool,bool)", "runtime"),
        ("northstar_cluster_muc_occupancy_lock_principal(uuid,uuid,text,bool)", "runtime"),
        ("northstar_cluster_muc_occupancy_lock_room(uuid,uuid,bool,int8)", "runtime"),
        ("northstar_cluster_muc_occupancy_lock_expired(uuid)", "runtime"),
        ("northstar_cluster_muc_occupancy_lock_rooms(uuid[],uuid)", "runtime"),
        ("northstar_cluster_muc_occupancy_join(uuid,uuid,uuid,int8,int8,text,uuid,text,text,text,bytea,text,text,uuid,int8,uuid,text,text,text,int4)", "runtime"),
        ("northstar_cluster_muc_occupancy_renew(uuid,uuid,uuid,int8,text,text,uuid,int8,text,int4)", "runtime"),
        ("northstar_cluster_muc_occupancy_renew_batch(jsonb,text,int4)", "runtime"),
        ("northstar_cluster_muc_occupancy_refresh_presence(uuid,uuid,uuid,int8,text,text,uuid,int8,text,text,int4)", "runtime"),
        ("northstar_cluster_muc_occupancy_associate_sm(uuid,uuid,uuid,int8,text,text,uuid,int8,text,uuid)", "runtime"),
        ("northstar_cluster_muc_occupancy_transition(uuid,uuid,uuid,int8,text,text,uuid,int8,text,text,uuid,int8,uuid,int4)", "runtime"),
        ("northstar_cluster_muc_occupancy_rename(uuid,uuid,uuid,int8,text,text,uuid,int8,text,text,bytea)", "runtime"),
        ("northstar_cluster_muc_occupancy_expire(uuid,uuid,int8,uuid,int8)", "runtime"),
        ("northstar_cluster_muc_occupancy_revoke(uuid,uuid,int8,uuid,int8,bool)", "runtime"),
        ("northstar_cluster_muc_occupancy_set_affiliation(uuid,uuid,text,text)", "runtime"),
        ("northstar_cluster_muc_occupancy_set_target_affiliation(uuid,uuid,uuid,int8,text,text,uuid,int8,text)", "runtime"),
        ("northstar_cluster_muc_occupancy_set_role(uuid,uuid,uuid,int8,text,text,uuid,int8,text)", "runtime"),
        ("northstar_cluster_muc_occupancy_apply_configuration(uuid,int8)", "runtime"),
        ("northstar_cluster_muc_occupancy_refresh_activity(text,uuid,uuid,text,text,text,text)", "runtime"),
        ("northstar_cluster_muc_occupancy_revoke_room(uuid,uuid)", "runtime"),
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("cluster MUC occupancy capability {signature} is absent"));
        assert_eq!(workloads[index], expected);
    }
    // Migration 0206: the PEP capabilities.
    for signature in [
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
        "northstar_pep_subscriptions_cancel_inaccessible(uuid,text)",
        "northstar_pep_node_lock(uuid,text,bool)",
        "northstar_pep_items_lock(uuid,text,text[])",
        "northstar_pep_item_lock_latest(uuid,text)",
        "northstar_pep_subscription_lock(uuid,text,text,text)",
        "northstar_pep_audience_lock(uuid,text,text)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("PEP capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    // Migration 0208: the abuse report, evidence and appeal capabilities;
    // 0246 binds report and appeal filing to the caller's API session bearer
    // and makes the two row barriers private.
    for (signature, expected) in [
        (
            "northstar_abuse_report_create(uuid,uuid,text,text,text,uuid[],text[],text[],uuid,text)",
            "runtime",
        ),
        (
            "northstar_abuse_appeal_create(uuid,uuid,uuid,text,uuid,text)",
            "runtime",
        ),
        (
            "northstar_abuse_moderation_update(text,uuid,uuid,text,text,uuid,text)",
            "runtime",
        ),
        (
            "northstar_abuse_moderation_purge_eligible(uuid,int8)",
            "private",
        ),
        (
            "northstar_abuse_moderation_purge_candidates(int8,int8)",
            "runtime",
        ),
        (
            "northstar_abuse_moderation_purge_delete(int8,uuid[])",
            "runtime",
        ),
        (
            "northstar_abuse_report_evidence_lock_table_share(uuid)",
            "private",
        ),
        (
            "northstar_abuse_report_evidence_lock_record(uuid)",
            "private",
        ),
        ("northstar_abuse_report_key_share(uuid)", "private"),
        ("northstar_abuse_report_identity_lock()", "private"),
        (
            "northstar_abuse_report_identity_rewrite(uuid[],text[],uuid[],text[])",
            "private",
        ),
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("abuse report capability {signature} is absent"));
        assert_eq!(workloads[index], expected);
    }
    // Migration 0209: the legal hold and account retention capabilities.
    for signature in [
        "northstar_user_retention_policy_apply(uuid,uuid,int4,int4,int4,int8,int8,int8,text)",
        "northstar_legal_hold_create(uuid,uuid,text,text,text,uuid,text[],uuid[],text)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("legal hold capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    // Migration 0210: the governance export lease capabilities.
    for signature in [
        "northstar_governance_export_lease_lock(uuid,uuid,text,text)",
        "northstar_audit_export_lease_open(uuid,uuid,timestamptz,timestamptz,int4,text)",
        "northstar_legal_hold_export_lease_open(uuid,uuid,uuid,int4,text)",
        "northstar_governance_export_lease_complete(uuid,uuid,text,text)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("export lease capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    // Migration 0211: the MIX channel capabilities.
    for (signature, expected) in [
        ("northstar_mix_bare_jid_valid(text)", "private"),
        ("northstar_mix_channel_role_grant(uuid,text,text)", "private"),
        ("northstar_mix_channel_lock(uuid,bool)", "runtime"),
        ("northstar_mix_channel_create(uuid,text,text,text,bool,int8,text)", "runtime"),
        ("northstar_mix_channel_set_info(uuid,text,text,text,jsonb,int8,text)", "runtime"),
        ("northstar_mix_channel_configure(uuid,text,text,text,bool,int4,int4,bool,bool,bool,text,bool,int8,text[],text[],bool,text)", "runtime"),
        ("northstar_mix_channel_destroy(uuid,text,text)", "runtime"),
        ("northstar_mix_channels_freeze_for_account_deletion(uuid,text,text,uuid,text,int8,bytea)", "runtime"),
        ("northstar_mix_access_entry_put(uuid,bool,text,text,text,text)", "runtime"),
        ("northstar_mix_access_entry_remove(uuid,bool,text,text,text)", "runtime"),
        ("northstar_mix_invitation_issue(uuid,uuid,text,text,bytea,int8,text)", "runtime"),
        ("northstar_mix_invitation_consume(uuid,text,text,bytea)", "runtime"),
        ("northstar_mix_muc_mirror_link(uuid,uuid,text,text)", "runtime"),
        ("northstar_mix_muc_mirrors_reconcile(text,text)", "runtime"),
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("MIX channel capability {signature} is absent"));
        assert_eq!(workloads[index], expected);
    }
    // Migration 0212: the roster and presence capabilities.
    for (signature, expected) in [
        (
            "northstar_roster_item_set_client(uuid,text,text,jsonb,int8)",
            "runtime",
        ),
        (
            "northstar_roster_item_set_subscription(uuid,text,text,text,bool,int8)",
            "runtime",
        ),
        (
            "northstar_roster_item_set_mix(uuid,text,text,bool)",
            "runtime",
        ),
        ("northstar_roster_item_remove(uuid,text,bool)", "runtime"),
        ("northstar_roster_items_lock(uuid[],text[],bool)", "runtime"),
        ("northstar_roster_owner_items_lock(uuid,bool)", "runtime"),
        (
            "northstar_pending_presence_request(uuid,uuid,text)",
            "runtime",
        ),
        ("northstar_pending_presence_lock(uuid,uuid)", "runtime"),
        ("northstar_pending_presence_delete(uuid,uuid)", "runtime"),
        (
            "northstar_federated_presence_admit(uuid,text,text)",
            "runtime",
        ),
        ("northstar_federated_presence_lock(uuid,text)", "runtime"),
        ("northstar_federated_presence_delete(uuid,text)", "runtime"),
        (
            "northstar_pie_import_roster_item(uuid,text,text,text,text,jsonb,bool)",
            "private",
        ),
        (
            "northstar_pie_import_pending_presence(uuid,uuid,text)",
            "private",
        ),
        (
            "northstar_pie_import_federated_presence(uuid,text,text)",
            "private",
        ),
        ("northstar_identity_lock_authorization_tables()", "private"),
        (
            "northstar_identity_rewrite_roster_change(uuid,int8,text,text)",
            "private",
        ),
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("roster and presence capability {signature} is absent"));
        assert_eq!(workloads[index], expected);
    }
    // Migration 0217: the blocklist capabilities.
    for (signature, expected) in [
        ("northstar_blocklist_block(uuid,text[])", "runtime"),
        ("northstar_blocklist_unblock(uuid,text[])", "runtime"),
        ("northstar_blocklist_unblock_all(uuid)", "runtime"),
        ("northstar_blocked_jids_lock(uuid[])", "runtime"),
        (
            "northstar_blocklist_journal_change(uuid,text,text[])",
            "private",
        ),
        ("northstar_blocklist_lock_owner(uuid)", "private"),
        ("northstar_pie_import_blocked_jid(uuid,text)", "private"),
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("blocklist capability {signature} is absent"));
        assert_eq!(workloads[index], expected);
    }
    // Migration 0219: the privacy-list capabilities.
    for signature in [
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
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("privacy-list capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    // Migration 0221: the vCard and private XML capabilities.
    for signature in [
        "northstar_private_xml_store(uuid,text[],text[],text[],int8)",
        "northstar_vcard_store(uuid,text,text)",
        "northstar_vcard_lock(uuid)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("profile storage capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    // Migration 0262: the lock of a batch's outbox shards, and the private rule
    // whose share a delivery uses.
    for (signature, expected) in [
        ("account_pubsub_event_outbox_capacity()", "private"),
        ("account_pubsub_event_outbox_deletions()", "private"),
        ("reject_pubsub_event_outbox_identity_update()", "private"),
        (
            "northstar_pubsub_outbox_publisher(text,text,uuid)",
            "private",
        ),
        // Migration 0266: the share of a subscriber.
        ("northstar_pubsub_outbox_subscriber(text)", "private"),
        ("northstar_offline_queue_share(uuid,text)", "private"),
        ("northstar_pubsub_outbox_shards_lock(uuid[])", "runtime"),
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("PubSub outbox capability {signature} is absent"));
        assert_eq!(workloads[index], expected);
    }
    // Migration 0225: the PubSub event outbox capabilities.
    for signature in [
        "northstar_pubsub_outbox_enqueue(uuid,uuid,text,int8,text,text,text,text,text,text,bytea,text[],uuid,int4,bool,text,timestamptz,timestamptz,uuid,text,uuid,uuid,bool,text,text,text)",
        "northstar_pubsub_outbox_claim(int4,int4)",
        "northstar_pubsub_outbox_acknowledge(uuid,uuid)",
        "northstar_pubsub_outbox_renew(uuid,uuid,int4)",
        "northstar_pubsub_outbox_retry(uuid,uuid,int4,text)",
        "northstar_pubsub_outbox_dead_letter(uuid,uuid,text,text)",
        "northstar_pubsub_outbox_expire(int4)",
        "northstar_pubsub_dead_letters_purge(int4)",
        "northstar_pubsub_event_streams_cleanup(int4)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("PubSub outbox capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    // Migration 0226: the S2S outbox capabilities.
    for signature in [
        "northstar_s2s_outbox_enqueue(uuid,text,text,text,int8,int8,int8,int8,int8)",
        "northstar_s2s_outbox_claim(int4,int4,text[],text[])",
        "northstar_s2s_outbox_complete(uuid,uuid)",
        "northstar_s2s_outbox_renew(uuid,uuid,int4)",
        "northstar_s2s_outbox_retry(uuid,uuid,int4,text)",
        "northstar_s2s_outbox_expire(int4)",
        "northstar_s2s_outbox_wake_route_recovery_head(uuid,text,int4)",
        "northstar_s2s_outbox_withdraw_mix_pam_request(uuid)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("S2S outbox capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    // Migration 0227: the admin runtime setting capabilities.
    for (signature, expected) in [
        (
            "northstar_admin_runtime_settings_initialize(bool,bool,bool)",
            "runtime",
        ),
        (
            "northstar_admin_runtime_setting_set(uuid,int8,text,bool,uuid,text,text)",
            "runtime",
        ),
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("admin runtime setting capability {signature} is absent"));
        assert_eq!(workloads[index], expected);
    }
    // Migration 0229: the cluster key and node-instance capabilities.
    for (signature, expected) in [
        ("northstar_cluster_key_authority_lock(text,text,int8,text,text,bool)", "runtime"),
        ("northstar_cluster_node_instance_lock(text,text,uuid,int8,text,int8,bool)", "runtime"),
        ("northstar_cluster_key_deployment_reconcile(text,text,int8,text,text,text,text,text,text,bool,bool)", "runtime"),
        ("northstar_cluster_node_instance_claim(text,text,uuid,text,int8,int8)", "runtime"),
        ("northstar_cluster_node_instance_heartbeat(text,text,uuid,int8,text,int8,int8)", "runtime"),
        ("northstar_cluster_node_instance_release(text,text,uuid,int8,text,int8)", "runtime"),
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("cluster authority capability {signature} is absent"));
        assert_eq!(workloads[index], expected);
    }
    // Migration 0232: the deployment capacity reconcile capability.
    let signature = "northstar_deployment_capacity_reconcile(int8,int8,int8,int8,int8,int8,int8)";
    let index = signatures
        .iter()
        .position(|candidate| candidate == signature)
        .unwrap_or_else(|| panic!("deployment capacity capability {signature} is absent"));
    assert_eq!(workloads[index], "runtime");
    // Migration 0213: the API idempotency capabilities.
    for signature in [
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
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("API idempotency capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    // Migration 0216: the API operation capabilities.
    for signature in [
        "northstar_api_operation_lock(uuid)",
        "northstar_api_operation_lease_lock(uuid,uuid,uuid)",
        "northstar_api_operation_enqueue(uuid,uuid,uuid,text,text,text,int2,jsonb,int4,int8,uuid,text)",
        "northstar_api_operation_claim(uuid,int8)",
        "northstar_api_operation_lease_renew(uuid,uuid,uuid,int8)",
        "northstar_api_operation_point_of_no_return_mark(uuid,uuid,uuid)",
        "northstar_api_operation_succeed(uuid,uuid,uuid,jsonb)",
        "northstar_api_operation_fail(uuid,uuid,uuid,text,jsonb)",
        "northstar_api_operation_retry_schedule(uuid,uuid,uuid,text,timestamptz)",
        "northstar_api_operation_cancel_pending(uuid,uuid,text)",
        "northstar_api_operation_cancel_request(uuid,uuid,text)",
        "northstar_api_operation_cancel_acknowledge(uuid,uuid,uuid)",
        "northstar_api_operation_cancel_finalize(uuid)",
        "northstar_api_operation_authorization_revoke(uuid)",
        "northstar_api_operations_reject_revoked(int8)",
        "northstar_api_operations_expire_exhausted(int8)",
        "northstar_api_operation_reconcile(uuid,uuid,int8,bool,jsonb,text,text)",
        "northstar_api_operation_target_enqueue(uuid,text,int8,jsonb,int4,int8)",
        "northstar_api_operation_target_claim(uuid,uuid,int8)",
        "northstar_api_operation_target_parent_lock(uuid)",
        "northstar_api_operation_target_lease_lock(uuid,uuid,uuid,uuid)",
        "northstar_api_operation_target_lease_renew(uuid,uuid,uuid,int8)",
        "northstar_api_operation_target_point_of_no_return_mark(uuid,uuid,uuid)",
        "northstar_api_operation_target_succeed(uuid,uuid,uuid,jsonb)",
        "northstar_api_operation_target_mark_indeterminate(uuid,uuid,uuid,uuid,uuid,uuid,text,jsonb)",
        "northstar_api_operation_target_cancel_acknowledge(uuid,uuid,uuid)",
        "northstar_api_operation_target_reconcile(uuid,uuid,int8,bool,jsonb,text,text)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("API operation capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }

    // Migration 0214: the MIX participant capabilities.
    for (signature, expected) in [
        (
            "northstar_mix_participant_preference_valid(text,text,text,bool)",
            "private",
        ),
        ("northstar_mix_subscription_nodes_valid(text[])", "private"),
        (
            "northstar_mix_participant_join(uuid,text,text,text,text,text,bool,bool,text[],text)",
            "runtime",
        ),
        ("northstar_mix_participant_lock(uuid,text)", "runtime"),
        ("northstar_mix_participants_lock(uuid,uuid[])", "runtime"),
        (
            "northstar_mix_participant_set_nick(uuid,text,text,text)",
            "runtime",
        ),
        (
            "northstar_mix_registered_nick_put(text,text,text,text)",
            "runtime",
        ),
        (
            "northstar_mix_participant_preferences_put(uuid,uuid,text,text,text,bool,text)",
            "runtime",
        ),
        (
            "northstar_mix_subscriptions_change(uuid,uuid,text[],text[],text)",
            "runtime",
        ),
        ("northstar_mix_participant_leave(uuid,text,text)", "runtime"),
        (
            "northstar_mix_banned_participants_remove(uuid,text)",
            "runtime",
        ),
        (
            "northstar_mix_disallowed_participants_remove(uuid,text,text,text)",
            "runtime",
        ),
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("MIX participant capability {signature} is absent"));
        assert_eq!(workloads[index], expected);
    }
    // Migration 0215: the PubSub node capabilities.
    for (signature, expected) in [
        ("northstar_pubsub_node_lock(uuid)", "runtime"),
        ("northstar_pubsub_node_lock_by_name(text)", "runtime"),
        ("northstar_pubsub_nodes_lock(uuid[])", "runtime"),
        ("northstar_pubsub_notification_authority_lock(uuid[])", "runtime"),
        ("northstar_pubsub_node_key_share_lock(uuid)", "runtime"),
        ("northstar_pubsub_node_create(uuid,text,text,text,text,int4,text,text,bool,bool,bool,bool,text,text,bool,bool,bool,text,text,int4,int4,text,text[],int8,timestamptz,text)", "runtime"),
        ("northstar_pubsub_collection_edge_insert(uuid,uuid,text,timestamptz,text)", "runtime"),
        ("northstar_pubsub_collection_edge_delete(uuid,uuid,text,text)", "runtime"),
        ("northstar_pubsub_node_configure(uuid,text,text,text,int4,text,text,bool,bool,bool,bool,text,text,bool,bool,bool,text,text,int4,int4,text,text[],uuid[],uuid[],timestamptz,text)", "runtime"),
        ("northstar_pubsub_node_purge(uuid,text,text)", "runtime"),
        ("northstar_pubsub_node_delete(uuid,text,text,timestamptz,text)", "runtime"),
        ("northstar_pubsub_items_publish(uuid,text,text[],text[],int8,timestamptz,text)", "runtime"),
        ("northstar_pubsub_items_retract(uuid,text,text[],timestamptz,text)", "runtime"),
        ("northstar_pubsub_account_deletion_authorized(uuid,text,text,uuid,text,int8,bytea)", "private"),
        ("northstar_pubsub_account_nodes_release(uuid,text,text,uuid,text,int8,bytea)", "runtime"),
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("PubSub node capability {signature} is absent"));
        assert_eq!(workloads[index], expected);
    }
    // Migration 0218: the actor-state, challenge and issue-window capabilities.
    for (signature, expected) in [
        ("northstar_abuse_actor_state_lock_held(text)", "private"),
        (
            "northstar_abuse_actor_states_lock(text[],timestamptz)",
            "runtime",
        ),
        (
            "northstar_abuse_actor_states_persist(text[],timestamptz[],int4[],int4[],timestamptz[],timestamptz[],int8[])",
            "runtime",
        ),
        (
            "northstar_abuse_challenge_issue_reserve(timestamptz,int8,text[],int4[],int4[],text[],int4[],int4[])",
            "runtime",
        ),
        (
            "northstar_abuse_pow_challenge_insert(uuid,text,bytea,text,text,int8,timestamptz,timestamptz,jsonb,jsonb,text[],int2,text,text,bytea,text,timestamptz)",
            "runtime",
        ),
        ("northstar_abuse_pow_challenge_consume(uuid)", "runtime"),
        ("northstar_abuse_pow_challenges_delete_expired()", "runtime"),
        (
            "northstar_abuse_challenge_issue_windows_delete_stale(int8)",
            "runtime",
        ),
        ("northstar_abuse_actor_states_delete_stale(int8)", "runtime"),
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("abuse challenge capability {signature} is absent"));
        assert_eq!(workloads[index], expected);
    }

    // Migration 0220: the MIX event capabilities.
    for signature in [
        "northstar_mix_event_store(uuid,text,text,uuid,text,text)",
        "northstar_mix_event_remove(uuid,text,text)",
        "northstar_mix_presence_remove(uuid,uuid)",
        "northstar_mix_presence_item_remove(uuid,uuid,text)",
        "northstar_mix_presence_retract(uuid,uuid,text)",
        "northstar_mix_presence_touch(uuid,uuid,text,timestamptz)",
        "northstar_mix_presence_lock(uuid)",
        "northstar_mix_presence_expire(timestamptz,int4)",
        "northstar_mix_message_lock(uuid,text)",
        "northstar_mix_message_tombstone(uuid,text,text,text,text)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("MIX event capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    // Migration 0222: the rated-message admission capabilities.
    for (signature, expected) in [
        ("northstar_abuse_message_admission_lock_held(bytea)", "private"),
        (
            "northstar_abuse_message_admissions_begin_lock(bytea[])",
            "runtime",
        ),
        ("northstar_abuse_message_admission_lock(bytea)", "runtime"),
        (
            "northstar_abuse_message_admission_reclaim(bytea,uuid,bytea,uuid,timestamptz)",
            "runtime",
        ),
        (
            "northstar_abuse_message_admission_reserve(bytea,text,uuid,bytea,uuid,uuid,timestamptz)",
            "runtime",
        ),
        (
            "northstar_abuse_message_admission_accept(bytea,bytea,uuid)",
            "runtime",
        ),
        (
            "northstar_abuse_message_admissions_delete_expired(int8)",
            "runtime",
        ),
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("abuse admission capability {signature} is absent"));
        assert_eq!(workloads[index], expected);
    }
    // Migration 0223: the anti-abuse key deployment capabilities.
    for signature in [
        "northstar_abuse_key_deployment_lock(text)",
        "northstar_abuse_key_deployment_initialize(text,int8,text,text,bool,int8)",
        "northstar_abuse_key_deployment_begin_overlap(text,int8,text,text)",
        "northstar_abuse_key_deployment_begin_retirement(text,int8,text,text,int8)",
        "northstar_abuse_key_deployment_finish_overlap(text,int8,text)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("abuse key deployment capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    // Migration 0224: the audit log append capability.
    let index = signatures
        .iter()
        .position(|candidate| {
            candidate == "northstar_audit_log_append(uuid,text,text,jsonb,uuid,uuid)"
        })
        .expect("audit log append capability is absent");
    assert_eq!(workloads[index], "runtime");
    // Migration 0228: the PubSub affiliation, subscription and digest queue
    // capabilities.
    for (signature, expected) in [
        ("northstar_pubsub_subscription_lock(uuid,text)", "runtime"),
        ("northstar_pubsub_subscriptions_lock_bare(uuid,text)", "runtime"),
        ("northstar_pubsub_affiliations_apply(uuid,text,text[],text[],timestamptz,text)", "runtime"),
        ("northstar_pubsub_subscription_resolve(uuid,text,text,text,bool,timestamptz,text)", "runtime"),
        ("northstar_pubsub_subscriptions_owner_set(uuid,text,text[],text[],text[],timestamptz,text)", "runtime"),
        ("northstar_pubsub_subscribe(uuid,text,text,text,text,int8,text,bool,bool,bool,int4,timestamptz,bool,text[],text,int4,timestamptz,text)", "runtime"),
        ("northstar_pubsub_subscription_options_set(uuid,text,text,text,text,bool,bool,int4,timestamptz,bool,text[],text,int4,timestamptz,text)", "runtime"),
        ("northstar_pubsub_unsubscribe(uuid,text,text,text,timestamptz,text)", "runtime"),
        ("northstar_pubsub_subscriptions_cleanup_expired(int4)", "runtime"),
        ("northstar_pubsub_whitelist_subscriptions_revoke(uuid,text)", "runtime"),
        ("northstar_pubsub_account_subscriptions_release(uuid,text,text,uuid,text,int8,bytea)", "runtime"),
        ("northstar_pubsub_digest_within_limits(uuid,text,int8)", "private"),
        ("northstar_pubsub_digest_snapshot_enqueue(uuid,uuid,text,text,int4,text[])", "runtime"),
        ("northstar_pubsub_digest_enqueue(uuid,text,text,int4)", "runtime"),
        ("northstar_pubsub_digest_replay_enqueue(uuid,text,text,int4,text,text)", "runtime"),
        ("northstar_pubsub_digests_claim(int4)", "runtime"),
        ("northstar_pubsub_digests_release(uuid[])", "runtime"),
        ("northstar_pubsub_digests_acknowledge(uuid[])", "runtime"),
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("PubSub subscription capability {signature} is absent"));
        assert_eq!(workloads[index], expected);
    }

    // Migration 0230: the MIX delivery queue capabilities.
    for signature in [
        "northstar_mix_delivery_event_insert(uuid,uuid,text,text,uuid,bool,bool,text)",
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
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("MIX delivery capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }

    // Migration 0231: the MIX replay capabilities.
    for signature in [
        "northstar_mix_business_intent_lock(uuid,text,text,text)",
        "northstar_mix_business_intent_admit(uuid,text,text,text,text,bytea,uuid,uuid)",
        "northstar_mix_business_intents_prune(int8)",
        "northstar_mix_federated_iq_result_lock(text,text,text)",
        "northstar_mix_federated_iq_result_insert(text,text,text,bytea,text)",
        "northstar_mix_federated_iq_results_prune(int8)",
        "northstar_mix_source_retraction_record(text,uuid,uuid,text)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("MIX replay capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }

    // Migration 0233: the MIX PAM membership capabilities.
    for signature in [
        "northstar_mix_pam_membership_lock(uuid,text)",
        "northstar_mix_pam_membership_begin_join(uuid,text,text,text,text,text,text,text[],text)",
        "northstar_mix_pam_membership_begin_leave(uuid,text,text,text,text,text,text)",
        "northstar_mix_pam_membership_complete(text,text,text,text[])",
        "northstar_mix_pam_membership_rollback(text)",
        "northstar_mix_pam_membership_join_local(uuid,uuid,uuid,text)",
        "northstar_mix_pam_memberships_set_nick(uuid,uuid,uuid[])",
        "northstar_mix_pam_subscriptions_mirror(uuid,uuid,uuid[])",
        "northstar_mix_pam_memberships_remove_departed(uuid,uuid,uuid[])",
        "northstar_mix_pam_memberships_remove_for_destroy(uuid,text,text)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("MIX PAM membership capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }

    // Migration 0234: the MIX PAM operation journal capabilities.
    for signature in [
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
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("MIX PAM operation capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    // Migration 0236: the REST administrator and owner capabilities take the
    // caller's API session bearer; the binding helper is private and the
    // actor-only identities are gone.
    let binding = signatures
        .iter()
        .position(|signature| signature == "northstar_api_session_bind_actor(uuid,text,bool)")
        .expect("API session binding helper is absent");
    assert_eq!(workloads[binding], "private");
    let release = signatures
        .iter()
        .position(|signature| signature == "northstar_release_legal_hold(uuid,uuid,text,uuid,text)")
        .expect("bearer-bound legal hold release is absent");
    assert_eq!(workloads[release], "runtime");
    for retired in [
        "northstar_lock_legal_hold_export(uuid,uuid,bool)",
        "northstar_release_legal_hold(uuid,uuid,text,uuid)",
        "northstar_offline_messages_clear(uuid)",
        "northstar_muc_retention_policy_apply(uuid,uuid,int4,int8)",
        "northstar_user_retention_policy_apply(uuid,uuid,int4,int4,int4,int8,int8,int8)",
        "northstar_legal_hold_create(uuid,uuid,text,text,text,uuid,text[],uuid[])",
        "northstar_governance_export_lease_lock(uuid,uuid,text)",
        "northstar_audit_export_lease_open(uuid,uuid,timestamptz,timestamptz,int4)",
        "northstar_legal_hold_export_lease_open(uuid,uuid,uuid,int4)",
        "northstar_governance_export_lease_complete(uuid,uuid,text)",
    ] {
        assert!(
            !signatures.iter().any(|candidate| candidate == retired),
            "migration 0236 dropped {retired}"
        );
    }
    // Migration 0237: the remaining REST administrator capabilities take the
    // caller's API session bearer in place of nothing or of its digest.
    for signature in [
        "northstar_user_set_status_api(uuid,int8,text,uuid,bool,bool)",
        "northstar_upload_retry_dead_letter(uuid,int8,text,text,int8,uuid,uuid)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("bearer-bound capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    for retired in [
        "northstar_invitation_create(uuid,uuid,bytea,text,int4,int4,uuid)",
        "northstar_invitation_revoke(uuid,uuid,uuid)",
        "northstar_abuse_moderation_update(text,uuid,uuid,text,text,uuid)",
        "northstar_admin_runtime_setting_set(uuid,int8,text,bool,uuid,text)",
        "northstar_api_operation_reconcile(uuid,uuid,int8,bool,jsonb,text)",
        "northstar_api_operation_target_reconcile(uuid,uuid,int8,bool,jsonb,text)",
        "northstar_user_set_status_api(uuid,int8,bytea,uuid,bool,bool)",
        "northstar_user_revoke_compromised_credentials_api(uuid,int8,bytea,uuid)",
        "northstar_upload_retry_dead_letter(uuid,int8,bytea,text,int8,uuid,uuid)",
    ] {
        assert!(
            !signatures.iter().any(|candidate| candidate == retired),
            "migration 0237 dropped {retired}"
        );
    }
    // Migration 0238: the account owner's REST capabilities take the
    // caller's API session bearer in place of its digest.
    for signature in [
        "northstar_user_change_password_api(uuid,text,int8,text,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,uuid)",
        "northstar_user_consume_recovery_generation(uuid,int8,text)",
        "northstar_passkey_challenge(uuid,int8,text,text,jsonb)",
        "northstar_passkey_register(uuid,int8,text,bytea,jsonb,text)",
        "northstar_passkey_remove(uuid,int8,text,uuid)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("owner bearer-bound capability {signature} is absent"));
        assert_eq!(workloads[index], "runtime");
    }
    for retired in [
        "northstar_user_change_password_api(uuid,text,int8,bytea,text,bytea,int4,bytea,bytea,bytea,int4,bytea,bytea,uuid)",
        "northstar_user_consume_recovery_generation(uuid,int8,bytea)",
        "northstar_passkey_challenge(uuid,int8,text,bytea,jsonb)",
        "northstar_passkey_register(uuid,int8,bytea,bytea,jsonb,text)",
        "northstar_passkey_remove(uuid,int8,bytea,uuid)",
        "northstar_api_session_hold(uuid,bytea,bool)",
        "northstar_omemo_recovery_prepare(uuid,int8,bytea,uuid,int8,bytea)",
        "northstar_omemo_recovery_seal(uuid,int8,bytea,uuid,bytea)",
        "northstar_omemo_recovery_consume(uuid,int8,bytea,uuid,bytea,bytea)",
        "northstar_omemo_recovery_revoke(uuid,int8,bytea,uuid)",
    ] {
        assert!(
            !signatures.iter().any(|candidate| candidate == retired),
            "migration 0238 dropped {retired}"
        );
    }
    for retired in [
        "northstar_offline_messages_clear()",
        "northstar_personal_archive_lock_table_share()",
        "northstar_offline_messages_lock_table_share()",
        "northstar_audit_log_lock_table_share()",
        "northstar_personal_archive_lock_original(uuid,uuid)",
        "northstar_personal_archive_replace_display(uuid,uuid,text,text)",
    ] {
        assert!(
            !signatures.iter().any(|candidate| candidate == retired),
            "migration 0201 dropped {retired}"
        );
    }
    assert!(signatures
        .iter()
        .all(|signature| signature.contains('(') && signature.ends_with(')')));
    for signature in [
        "northstar_sm_state_version()",
        "northstar_sm_state_notify()",
        "northstar_sm_lock_suspended(uuid)",
        "northstar_sm_advance_suspended(uuid,int8,int8)",
        "northstar_sm_expire_before_generation(uuid,int8)",
    ] {
        let index = signatures
            .iter()
            .position(|candidate| candidate == signature)
            .unwrap_or_else(|| panic!("private SM capability {signature} is absent"));
        assert_eq!(workloads[index], "private");
    }
}

#[test]
fn capability_manifest_parser_rejects_sql_bearing_signatures() {
    let malformed = "INSERT INTO pg_temp.northstar_capability_manifest VALUES\n\
        ('safe();drop_table()','runtime','0114');";
    assert!(parse_security_definer_capability_manifest(malformed).is_err());
}

#[test]
fn embedded_runtime_relation_manifest_is_complete_and_exact() {
    let manifest = parse_runtime_relation_manifest(CAPABILITY_MANIFEST_SQL).unwrap();
    assert!(manifest.relation_names.len() > 100);
    assert_eq!(manifest.relation_names.len(), manifest.can_select.len());
    assert_eq!(manifest.relation_names.len(), manifest.can_insert.len());
    assert_eq!(manifest.relation_names.len(), manifest.can_update.len());
    assert_eq!(manifest.relation_names.len(), manifest.can_delete.len());
    assert_eq!(manifest.relation_names.len(), manifest.origins.len());

    for (relation_name, expected, origin) in [
        ("_sqlx_migrations", [true, false, false, false], "sqlx"),
        ("sm_resume_sessions", [false, false, false, false], "0028"),
        // Migration 0234: the MIX-PAM operation journal is SELECT-only.
        ("mix_pam_operations", [true, false, false, false], "0123"),
        (
            "mix_delivery_capacity_releases",
            [true, false, false, false],
            "0126",
        ),
        (
            "mix_pam_operation_capacity",
            [true, false, false, false],
            "0128",
        ),
        (
            "mix_source_retractions",
            [true, false, false, false],
            "0159",
        ),
        // Migration 0226: the S2S outbox and its generation row are SELECT-only.
        ("s2s_outbox", [true, false, false, false], "0019"),
        (
            "s2s_outbox_enqueue_generation",
            [true, false, false, false],
            "0160",
        ),
        (
            "personal_archive_display_changes",
            [true, false, false, false],
            "0161",
        ),
        ("s2s_outbox_usage", [false, false, false, false], "0193"),
        (
            "s2s_outbox_usage_deltas",
            [false, false, false, false],
            "0193",
        ),
        (
            "personal_retraction_intents",
            [true, false, false, false],
            "0102",
        ),
        (
            "personal_retraction_action_projections",
            [true, false, false, false],
            "0102",
        ),
        (
            "mix_delivery_recipients",
            [true, false, false, false],
            "0120",
        ),
        (
            "mix_bosh_delivery_fences",
            [true, false, false, false],
            "0135",
        ),
        ("offline_messages", [true, false, false, false], "0001"),
        ("message_archive", [true, false, false, false], "0001"),
        // Migration 0202: MUC slice one is SELECT-only for runtime.
        ("muc_rooms", [true, false, false, false], "0001"),
        ("muc_affiliations", [true, false, false, false], "0004"),
        ("muc_messages", [true, false, false, false], "0004"),
        (
            "muc_external_affiliations",
            [true, false, false, false],
            "0027",
        ),
        ("muc_origin_admissions", [true, false, false, false], "0049"),
        (
            "api_muc_destroy_intents",
            [true, false, false, false],
            "0062",
        ),
        (
            "muc_retention_policies",
            [true, false, false, false],
            "0087",
        ),
        (
            "muc_archive_display_changes",
            [true, false, false, false],
            "0161",
        ),
        // Migration 0224: audit_log is SELECT-only; rows are appended by capability.
        ("audit_log", [true, false, false, false], "0001"),
        // Migration 0223: the key deployment authority and its history are SELECT-only.
        ("abuse_key_deployments", [true, false, false, false], "0082"),
        (
            "abuse_key_deployment_history",
            [true, false, false, false],
            "0086",
        ),
        // Migration 0222: message admissions and shard capacity are SELECT-only.
        (
            "abuse_message_admissions",
            [true, false, false, false],
            "0078",
        ),
        (
            "abuse_message_admission_capacity",
            [true, false, false, false],
            "0078",
        ),
        // Migration 0228: PubSub affiliations, subscriptions and the digest
        // queue are SELECT-only.
        ("pubsub_affiliations", [true, false, false, false], "0014"),
        ("pubsub_subscriptions", [true, false, false, false], "0014"),
        ("pubsub_digest_queue", [true, false, false, false], "0038"),
        // Migration 0218: actor states, challenges and issue windows are SELECT-only.
        ("abuse_actor_states", [true, false, false, false], "0047"),
        ("abuse_pow_challenges", [true, false, false, false], "0047"),
        (
            "abuse_challenge_issue_windows",
            [true, false, false, false],
            "0047",
        ),
        // Migration 0208: abuse reports, evidence and appeals are SELECT-only.
        ("abuse_reports", [true, false, false, false], "0009"),
        ("abuse_report_evidence", [true, false, false, false], "0009"),
        ("abuse_appeals", [true, false, false, false], "0009"),
        // Migration 0216: the API operation journal, its kind registry and
        // its targets are SELECT-only.
        ("api_operation_journal", [true, false, false, false], "0057"),
        ("api_operation_kinds", [true, false, false, false], "0058"),
        ("api_operation_targets", [true, false, false, false], "0058"),
        // Migration 0227: administrator runtime settings are SELECT-only.
        (
            "admin_runtime_settings",
            [true, false, false, false],
            "0052",
        ),
        // Migration 0229: cluster key authority, node instances and history are SELECT-only.
        (
            "cluster_key_deployments",
            [true, false, false, false],
            "0088",
        ),
        (
            "cluster_key_deployment_history",
            [true, false, false, false],
            "0088",
        ),
        (
            "cluster_node_instances",
            [true, false, false, false],
            "0088",
        ),
        (
            "cluster_node_instance_history",
            [true, false, false, false],
            "0088",
        ),
        // Migration 0232: deployment capacity ledgers are SELECT-only.
        (
            "deployment_capacity_limits",
            [true, false, false, false],
            "0090",
        ),
        (
            "deployment_capacity_shards",
            [true, false, false, false],
            "0090",
        ),
        (
            "deployment_capacity_allocations",
            [true, false, false, false],
            "0090",
        ),
        (
            "deployment_account_capacity",
            [true, false, false, false],
            "0090",
        ),
        // Migration 0213: API idempotency records and the admission
        // capacity row are SELECT-only.
        (
            "api_idempotency_records",
            [true, false, false, false],
            "0057",
        ),
        (
            "api_idempotency_capacity",
            [true, false, false, false],
            "0057",
        ),
        // Migration 0210: governance export leases and legal hold export
        // display cutoffs are SELECT-only.
        (
            "governance_export_leases",
            [true, false, false, false],
            "0092",
        ),
        (
            "legal_hold_export_display_cutoffs",
            [true, false, false, false],
            "0161",
        ),
        // Migration 0209: account retention policies, legal holds and their
        // targets are SELECT-only.
        (
            "user_retention_policies",
            [true, false, false, false],
            "0087",
        ),
        ("legal_holds", [true, false, false, false], "0087"),
        (
            "legal_hold_personal_archives",
            [true, false, false, false],
            "0087",
        ),
        (
            "legal_hold_muc_archives",
            [true, false, false, false],
            "0087",
        ),
        (
            "legal_hold_offline_messages",
            [true, false, false, false],
            "0087",
        ),
        (
            "legal_hold_report_evidence",
            [true, false, false, false],
            "0087",
        ),
        ("legal_hold_scopes", [true, false, false, false], "0087"),
        (
            "legal_hold_offline_snapshots",
            [true, false, false, false],
            "0087",
        ),
        // Migration 0211: the MIX channel tables are SELECT-only.
        ("mix_channels", [true, false, false, false], "0030"),
        ("mix_channel_roles", [true, false, false, false], "0030"),
        ("mix_allowed", [true, false, false, false], "0030"),
        ("mix_banned", [true, false, false, false], "0030"),
        ("mix_muc_mirrors", [true, false, false, false], "0032"),
        ("mix_invitations", [true, false, false, false], "0055"),
        // Migration 0212: rosters and pending presence are SELECT-only.
        ("roster_items", [true, false, false, false], "0001"),
        (
            "pending_presence_subscriptions",
            [true, false, false, false],
            "0002",
        ),
        (
            "federated_presence_pending",
            [true, false, false, false],
            "0008",
        ),
        ("roster_change_log", [true, false, false, false], "0018"),
        // Migration 0217: blocklists and their journal are SELECT-only.
        ("blocked_jids", [true, false, false, false], "0003"),
        ("blocklist_revisions", [true, false, false, false], "0165"),
        ("blocklist_change_log", [true, false, false, false], "0165"),
        // Migration 0219: privacy lists and selections are SELECT-only.
        ("privacy_lists", [true, false, false, false], "0064"),
        ("privacy_list_items", [true, false, false, false], "0064"),
        ("privacy_default_lists", [true, false, false, false], "0064"),
        (
            "privacy_active_sessions",
            [true, false, false, false],
            "0064",
        ),
        // Migration 0221: vCards and private XML are SELECT-only.
        ("vcards", [true, false, false, false], "0006"),
        ("private_xml", [true, false, false, false], "0012"),
        // Migration 0225: the PubSub event outbox tables are SELECT-only.
        ("pubsub_event_streams", [true, false, false, false], "0085"),
        ("pubsub_event_outbox", [true, false, false, false], "0085"),
        (
            "pubsub_event_outbox_capacity",
            [true, false, false, false],
            "0085",
        ),
        (
            "pubsub_event_outbox_domain_capacity",
            [true, false, false, false],
            "0085",
        ),
        (
            "pubsub_event_outbox_publisher_capacity",
            [true, false, false, false],
            "0262",
        ),
        (
            "pubsub_event_dead_letters",
            [true, false, false, false],
            "0085",
        ),
        // Migration 0214: the MIX participant tables are SELECT-only.
        (
            "mix_participant_identities",
            [true, false, false, false],
            "0030",
        ),
        ("mix_participants", [true, false, false, false], "0030"),
        ("mix_subscriptions", [true, false, false, false], "0030"),
        (
            "mix_participant_preferences",
            [true, false, false, false],
            "0055",
        ),
        ("mix_registered_nicks", [true, false, false, false], "0055"),
        // Migration 0230: the MIX delivery queue is SELECT-only.
        (
            "mix_cluster_delivery_fences",
            [true, false, false, false],
            "0137",
        ),
        ("mix_delivery_events", [true, false, false, false], "0120"),
        (
            "mix_delivery_recipient_sequences",
            [true, false, false, false],
            "0120",
        ),
        ("mix_delivery_capacity", [true, false, false, false], "0120"),
        (
            "mix_delivery_dead_letters",
            [true, false, false, false],
            "0120",
        ),
        // Migration 0231: MIX replay intents and federated IQ results are SELECT-only.
        ("mix_business_intents", [true, false, false, false], "0118"),
        (
            "mix_federated_iq_results",
            [true, false, false, false],
            "0120",
        ),
        // Migration 0233: hosted PAM memberships and subscriptions are SELECT-only.
        ("mix_pam_memberships", [true, false, false, false], "0030"),
        ("mix_pam_subscriptions", [true, false, false, false], "0030"),
        // Migration 0220: MIX channel events are SELECT-only.
        ("mix_events", [true, false, false, false], "0030"),
        // Migration 0206: PEP nodes, items and subscriptions are SELECT-only.
        ("pep_nodes", [true, false, false, false], "0013"),
        ("pep_items", [true, false, false, false], "0001"),
        ("pep_subscriptions", [true, false, false, false], "0039"),
        // Migration 0215: PubSub nodes, items, collection edges and redirects
        // are SELECT-only.
        ("pubsub_nodes", [true, false, false, false], "0014"),
        ("pubsub_items", [true, false, false, false], "0014"),
        (
            "pubsub_collection_members",
            [true, false, false, false],
            "0038",
        ),
        ("pubsub_node_redirects", [true, false, false, false], "0038"),
        // Migration 0204: cluster MUC occupancies are SELECT-only.
        (
            "cluster_muc_occupancies",
            [true, false, false, false],
            "0089",
        ),
        // Migration 0203: the cluster MUC journal and outbox are SELECT-only.
        (
            "cluster_muc_operations",
            [true, false, false, false],
            "0089",
        ),
        (
            "cluster_muc_event_outbox",
            [true, false, false, false],
            "0089",
        ),
        (
            "cluster_muc_event_dead_letters",
            [true, false, false, false],
            "0089",
        ),
        (
            "cluster_muc_outbox_capacity",
            [true, false, false, false],
            "0089",
        ),
        (
            "cluster_muc_room_outbox_capacity",
            [true, false, false, false],
            "0089",
        ),
        (
            "cluster_muc_dead_letter_capacity",
            [true, false, false, false],
            "0089",
        ),
        (
            "cluster_muc_event_delivery_items",
            [true, false, false, false],
            "0094",
        ),
    ] {
        let index = manifest
            .relation_names
            .iter()
            .position(|candidate| candidate == relation_name)
            .unwrap_or_else(|| panic!("runtime relation {relation_name} is absent"));
        assert_eq!(
            [
                manifest.can_select[index],
                manifest.can_insert[index],
                manifest.can_update[index],
                manifest.can_delete[index],
            ],
            expected
        );
        assert_eq!(manifest.origins[index], origin);
    }
}

#[test]
fn runtime_relation_manifest_parser_preserves_rows_and_origins() {
    let source = runtime_relation_manifest_with_rows(
        "  ('_sqlx_migrations',TRUE,FALSE,FALSE,FALSE,'sqlx'),\n\
         ('mutable_table',TRUE,TRUE,TRUE,TRUE,'0128')",
    );
    let manifest = parse_runtime_relation_manifest(&source).unwrap();
    assert_eq!(
        manifest,
        RuntimeRelationManifest {
            relation_names: vec!["_sqlx_migrations".into(), "mutable_table".into()],
            can_select: vec![true, true],
            can_insert: vec![false, true],
            can_update: vec![false, true],
            can_delete: vec![false, true],
            origins: vec!["sqlx".into(), "0128".into()],
        }
    );
}

#[test]
fn runtime_relation_manifest_parser_rejects_unsafe_or_ambiguous_rows() {
    for rows in [
        "  ('duplicate',TRUE,FALSE,FALSE,FALSE,'0001'),\n\
         ('duplicate',TRUE,FALSE,FALSE,FALSE,'0002')",
        "  ('UnsafeName',TRUE,FALSE,FALSE,FALSE,'0001')",
        "  ('unsafe;drop',TRUE,FALSE,FALSE,FALSE,'0001')",
        "  ('bad_origin',TRUE,FALSE,FALSE,FALSE,'0000')",
        "  ('bad_origin',TRUE,FALSE,FALSE,FALSE,'latest')",
        "  ('bad_boolean',true,FALSE,FALSE,FALSE,'0001')",
        "  ('trailing_sql',TRUE,FALSE,FALSE,FALSE,'0001') SELECT 1",
    ] {
        let source = runtime_relation_manifest_with_rows(rows);
        assert!(
            parse_runtime_relation_manifest(&source).is_err(),
            "malformed relation manifest row was accepted: {rows}"
        );
    }
}

#[test]
fn embedded_migration_ledger_is_complete_and_preserves_intentional_gaps() {
    let manifest = parse_migration_ledger_manifest(MIGRATION_LEDGER_MANIFEST_SQL).unwrap();
    assert_eq!(manifest.versions.len(), manifest.descriptions.len());
    assert_eq!(manifest.versions.len(), manifest.checksum_hex.len());
    assert!(manifest.versions.contains(&113));
    assert!(manifest.versions.contains(&114));
    assert!(manifest.versions.contains(&115));
    // The ledger has one intentional historical gap (0021).  Keep this
    // assertion exact so adding a migration requires reviewing both the
    // embedded capability manifest and its attestation expectation.
    assert_eq!(manifest.versions.last(), Some(&266));
    assert_eq!(manifest.versions.len(), 265);
    assert!(!manifest.versions.contains(&21));
    assert!(manifest
        .checksum_hex
        .iter()
        .all(|checksum| checksum.len() == 96));
}

#[test]
fn embedded_migration_ledger_matches_every_compiled_sqlx_migration() {
    let expected = super::super::MIGRATOR
        .iter()
        .map(|migration| {
            (
                migration.version,
                migration.description.to_string(),
                migration
                    .checksum
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>(),
            )
        })
        .collect::<Vec<_>>();
    let manifest = parse_migration_ledger_manifest(MIGRATION_LEDGER_MANIFEST_SQL).unwrap();
    validate_migration_ledger_source(&expected, &manifest).unwrap();
}

#[test]
fn migration_ledger_source_comparison_rejects_missing_extra_and_changed_entries() {
    let expected = vec![
        (1, "one".to_owned(), "a".repeat(96)),
        (2, "two".to_owned(), "b".repeat(96)),
    ];
    let complete = MigrationLedgerManifest {
        versions: vec![1, 2],
        descriptions: vec!["one".to_owned(), "two".to_owned()],
        checksum_hex: vec!["a".repeat(96), "b".repeat(96)],
    };
    validate_migration_ledger_source(&expected, &complete).unwrap();

    for manifest in [
        MigrationLedgerManifest {
            versions: vec![1],
            descriptions: vec!["one".to_owned()],
            checksum_hex: vec!["a".repeat(96)],
        },
        MigrationLedgerManifest {
            versions: vec![1, 2, 3],
            descriptions: vec!["one".to_owned(), "two".to_owned(), "three".to_owned()],
            checksum_hex: vec!["a".repeat(96), "b".repeat(96), "c".repeat(96)],
        },
        MigrationLedgerManifest {
            versions: vec![1, 2],
            descriptions: vec!["one".to_owned(), "changed".to_owned()],
            checksum_hex: vec!["a".repeat(96), "c".repeat(96)],
        },
    ] {
        assert!(validate_migration_ledger_source(&expected, &manifest).is_err());
    }
}

#[test]
fn migration_ledger_parser_rejects_duplicate_or_malformed_rows() {
    let duplicate = "INSERT INTO pg_temp.northstar_migration_ledger_manifest VALUES\n\
        (1,'one',pg_catalog.decode('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','hex')),\n\
        (1,'again',pg_catalog.decode('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','hex'));";
    assert!(parse_migration_ledger_manifest(duplicate).is_err());
    let short_checksum = "(1,'one',pg_catalog.decode('aa','hex'));";
    assert!(parse_migration_ledger_manifest(short_checksum).is_err());
}

#[test]
fn migration_ledger_attestation_aligns_independently_typed_arrays_by_ordinality() {
    assert!(MIGRATION_LEDGER_ATTESTATION_SQL.contains("version_rows"));
    assert!(MIGRATION_LEDGER_ATTESTATION_SQL.contains("description_rows"));
    assert!(MIGRATION_LEDGER_ATTESTATION_SQL.contains("checksum_rows"));
    assert!(MIGRATION_LEDGER_ATTESTATION_SQL.contains("JOIN description_rows USING(ordinality)"));
    assert!(MIGRATION_LEDGER_ATTESTATION_SQL.contains("JOIN checksum_rows USING(ordinality)"));
    assert!(!MIGRATION_LEDGER_ATTESTATION_SQL.contains("int8[],\n                 $2"));
}
