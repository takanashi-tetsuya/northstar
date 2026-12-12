//! Verify signed listener envelopes and classify their command payloads.

use super::*;
use northstar_room_core::occupancy::{
    MucOccupantRoute, MUC_EXACT_ROUTE_ENVELOPE_VERSION, MUC_ROUTE_ENVELOPE_LIMIT,
};
use northstar_security::cluster_bus::SignedClusterEnvelope;

pub(super) fn decode_muc_broadcast_audience(
    json: &serde_json::Value,
) -> Result<Option<Vec<MucOccupantRoute>>> {
    let Some(version) = json.get("envelope_version") else {
        anyhow::ensure!(
            json.get("audience").is_none(),
            "unversioned MUC broadcast audience"
        );
        return Ok(None);
    };
    anyhow::ensure!(
        version.as_u64() == Some(MUC_EXACT_ROUTE_ENVELOPE_VERSION),
        "unsupported MUC broadcast version"
    );
    let entries = json["audience"]
        .as_array()
        .context("missing exact MUC broadcast audience")?;
    anyhow::ensure!(
        !entries.is_empty() && entries.len() <= MUC_ROUTE_ENVELOPE_LIMIT,
        "invalid MUC broadcast audience size"
    );
    let mut seen = std::collections::HashSet::with_capacity(entries.len());
    let mut routes = Vec::with_capacity(entries.len());
    for entry in entries {
        let route = serde_json::from_value::<MucOccupantRoute>(entry.clone())?;
        anyhow::ensure!(
            route.is_exact() && seen.insert(route.clone()),
            "invalid exact MUC broadcast route"
        );
        routes.push(route);
    }
    Ok(Some(routes))
}

pub(super) struct VerifiedListenerEnvelope {
    pub(super) envelope: SignedClusterEnvelope,
    pub(super) source_node: String,
}

pub(super) async fn verify_listener_envelope(
    security: &ClusterListenerSecurity,
    admission: &ClusterListenerAdmission,
    payload: &str,
    channel: &str,
    (candidate_generation, rotation_epoch): (u64, u64),
) -> Result<ListenerStep<VerifiedListenerEnvelope>> {
    let envelope = match security
        .verify_signed_payload_persisted(payload, channel, None)
        .await
    {
        Ok(envelope) => envelope,
        Err(error) => {
            admission.note_authentication_failure(&error);
            return Ok(ListenerStep::Continue);
        }
    };
    let envelope_kind = envelope.kind;
    let source_node = envelope.source_node.clone();
    admission.validate_generation(candidate_generation, rotation_epoch)?;
    if envelope_kind == northstar_security::cluster_bus::ClusterCommandKind::Ack {
        if !admission.dispatch_pending_ack(&source_node, envelope.payload) {
            admission.note_authentication_failure(&anyhow::anyhow!(
                "cluster acknowledgement had no exact pending request"
            ));
        }
        return Ok(ListenerStep::Continue);
    }
    Ok(ListenerStep::Next(VerifiedListenerEnvelope {
        envelope,
        source_node,
    }))
}

pub(super) struct ListenerCommandFlags {
    pub(super) is_muc: bool,
    pub(super) is_muc_presence: bool,
    pub(super) is_muc_operation_wake: bool,
    pub(super) is_muc_private: bool,
    pub(super) is_sm_muc_teardown: bool,
    pub(super) is_sm_session_teardown: bool,
    pub(super) is_account_generation_teardown: bool,
    pub(super) is_user_agent_replacement: bool,
    pub(super) is_session_termination: bool,
    pub(super) is_blocking_presence_change: bool,
    pub(super) is_presence_probe: bool,
}

/// Payload flags of the retired executable MUC control commands. Every
/// accepted signed envelope must refuse them.
const EXECUTABLE_MUC_CONTROL_FLAGS: [&str; 4] = [
    "muc_nickname_change",
    "muc_role_change",
    "muc_evict",
    "muc_destroy",
];

pub(super) struct ListenerCommand<'a> {
    pub(super) target: &'a str,
    pub(super) turn: ListenerTurn,
    pub(super) flags: ListenerCommandFlags,
}

pub(super) fn prepare_listener_command<'a>(
    admission: &ClusterListenerAdmission,
    json: &'a serde_json::Value,
) -> ListenerStep<ListenerCommand<'a>> {
    let Some(target) = json["target"].as_str() else {
        return ListenerStep::Continue;
    };
    let delivered = 0usize;
    let accepted_full_jid = None;
    let mix_supported = 0usize;
    let mix_unsupported = 0usize;
    let mix_unknown = 0usize;
    let mix_handoff = None;
    let control_processed = None;
    let control_outcome = None;
    let acknowledged_delivery = None;
    let responses = ListenerResponses::default();
    let is_muc = json["muc_broadcast"].as_bool().unwrap_or(false);
    let is_muc_presence = json["muc_presence"].as_bool().unwrap_or(false);
    let is_muc_operation_wake = json["muc_operation_wake"].as_bool().unwrap_or(false);
    let is_muc_private = json["muc_private"].as_bool().unwrap_or(false);
    let is_sm_muc_teardown = json["sm_muc_teardown"].as_bool().unwrap_or(false);
    let is_sm_session_teardown = json["sm_session_teardown"].as_bool().unwrap_or(false);
    let is_account_generation_teardown = json["account_generation_teardown"]
        .as_bool()
        .unwrap_or(false);
    let is_user_agent_replacement = json["user_agent_replacement"].as_bool().unwrap_or(false);
    let is_session_termination = json["session_termination"].as_bool().unwrap_or(false);
    let is_blocking_presence_change = json["blocking_presence_change"].as_bool().unwrap_or(false);
    let is_presence_probe = json["presence_probe"].as_bool().unwrap_or(false);

    if EXECUTABLE_MUC_CONTROL_FLAGS
        .iter()
        .any(|flag| json[*flag].as_bool() == Some(true))
    {
        // MUC controls are wake-only. A signed Redis payload is
        // authenticated transport data, not authorization to execute a
        // mutation; peers must commit/pull the PG operation instead. The
        // listener has no handler for these commands, so refuse them
        // explicitly rather than let them fall through to stanza delivery.
        admission.note_authentication_failure(&anyhow::anyhow!(
            "protocol-v9 executable MUC control rejected"
        ));
        return ListenerStep::Continue;
    }
    ListenerStep::Next(ListenerCommand {
        target,
        turn: ListenerTurn {
            delivered,
            accepted_full_jid,
            mix_supported,
            mix_unsupported,
            mix_unknown,
            mix_handoff,
            control_processed,
            control_outcome,
            acknowledged_delivery,
            responses,
        },
        flags: ListenerCommandFlags {
            is_muc,
            is_muc_presence,
            is_muc_operation_wake,
            is_muc_private,
            is_sm_muc_teardown,
            is_sm_session_teardown,
            is_account_generation_teardown,
            is_user_agent_replacement,
            is_session_termination,
            is_blocking_presence_change,
            is_presence_probe,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    fn admission() -> ClusterListenerAdmission {
        ClusterListenerAdmission {
            health: Arc::new(ClusterHealth::disabled()),
            pending_acks: Arc::default(),
        }
    }

    fn authentication_failures(admission: &ClusterListenerAdmission) -> u64 {
        admission
            .health
            .authentication_failures
            .load(Ordering::Relaxed)
    }

    #[test]
    fn executable_muc_controls_are_refused_as_authentication_failures() {
        let admission = admission();
        for (index, flag) in EXECUTABLE_MUC_CONTROL_FLAGS.iter().enumerate() {
            let json = serde_json::json!({
                "target": "room@conference.example.test",
                *flag: true,
            });
            assert!(
                matches!(
                    prepare_listener_command(&admission, &json),
                    ListenerStep::Continue
                ),
                "{flag} must not reach a listener handler"
            );
            assert_eq!(authentication_failures(&admission), index as u64 + 1);
        }
    }

    #[test]
    fn other_commands_and_cleared_control_flags_pass_through() {
        let admission = admission();
        for json in [
            serde_json::json!({
                "target": "room@conference.example.test",
                "muc_presence": true,
            }),
            serde_json::json!({
                "target": "room@conference.example.test",
                "muc_evict": false,
                "muc_destroy": "true",
            }),
        ] {
            assert!(matches!(
                prepare_listener_command(&admission, &json),
                ListenerStep::Next(_)
            ));
        }
        assert_eq!(authentication_failures(&admission), 0);
    }
}
