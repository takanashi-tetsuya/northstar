//! A room subject change by a local occupant: the cluster occupancy check,
//! the durable subject transition and the wake of its committed fan-out.

use super::*;

#[expect(
    clippy::too_many_arguments,
    reason = "the admitted groupchat context the subject transition reads"
)]
pub(super) async fn change<S: MucSession>(
    session: &S,
    root: Node<'_, '_>,
    from: &str,
    room: &MucRoom,
    room_jid: &str,
    own: &Occupant<S::Host>,
    subject: &str,
    rewritten: &str,
    archive: &str,
    eligible: bool,
    stable_id: uuid::Uuid,
    actor_scope: &str,
    encrypted: bool,
) -> Result<MucAction> {
    let service = session.host().muc_service();
    let Some(actor_target) = service
        .local_cluster_occupancy_target_by_nick(room.id, room.room_epoch, &own.nick)
        .await?
    else {
        return Ok(MucAction::Send(muc_stanza_error(
            root,
            from,
            "auth",
            "forbidden",
        )));
    };
    if actor_target.full_jid != own.full_jid || actor_target.connection_uuid != own.connection_id {
        return Ok(MucAction::Send(muc_stanza_error(
            root,
            from,
            "auth",
            "forbidden",
        )));
    }
    let (subject_stanza, subject_archive) =
        cluster_subject_archive(rewritten, archive, eligible, room.logging_enabled);
    let operation_id = northstar_room_application::muc_service::operation_id(&serde_json::json!({
        "kind":"subject","stream":session.connection_id(),"stanza_id":root.attribute("id"),
        "room":room_jid,"actor":actor_target,"subject":subject,"archive":subject_archive.digest_archive
    }))?;
    let Some(actor_credential) = session.muc_stream_credential().await? else {
        return Ok(MucAction::Send(muc_stanza_error(
            root,
            from,
            "wait",
            "resource-constraint",
        )));
    };
    session.enter_frame_stage(MucFrameStage::Admission);
    match service
        .set_local_cluster_subject(
            operation_id,
            room.room_epoch,
            room.config_version,
            &actor_target,
            MucSubjectMutation {
                stanza_id: stable_id,
                room_id: room.id,
                actor_scope,
                sender_jid: from,
                nick: &own.nick,
                subject,
                stanza: subject_stanza,
                encrypted,
            },
            subject_archive,
            Some(&actor_credential),
        )
        .await?
    {
        ClusterMucTransitionOutcome::Applied | ClusterMucTransitionOutcome::Replay => {}
        ClusterMucTransitionOutcome::Unauthorized => {
            return Ok(MucAction::Send(muc_stanza_error(
                root,
                from,
                "auth",
                "forbidden",
            )));
        }
        _ => {
            return Ok(MucAction::Send(muc_stanza_error(
                root, from, "cancel", "conflict",
            )));
        }
    }
    if let Err(error) = session
        .host()
        .wake_committed_muc_operation(operation_id)
        .await
    {
        tracing::warn!(?error, %operation_id, "committed MUC subject wake failed; PostgreSQL outbox will catch up");
    }
    Ok(MucAction::None)
}
