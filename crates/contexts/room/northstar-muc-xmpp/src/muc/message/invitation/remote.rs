//! An invitation to an account on another server, sent as a federated
//! mediated invitation.

use super::*;

/// `Ok(None)` moves on to the next invite; `Ok(Some(_))` ends the stanza.
pub(in crate::muc::message) async fn deliver<S: MucSession>(
    session: &S,
    root: Node<'_, '_>,
    from: &str,
    room_jid: &str,
    own: &Occupant<S::Host>,
    room: &MucRoom,
    target: InviteTarget<'_>,
) -> Result<Option<MucAction>> {
    let InviteTarget {
        invitee_bare,
        invitee_domain,
        reason,
        forwarded,
        ..
    } = target;
    use northstar_room_application::muc_service::{
        FederatedMediatedInvitation, FederatedMediatedInvitationOutcome as Outcome,
    };
    let operation_id = northstar_room_application::muc_service::operation_id(&serde_json::json!({
        "kind":"muc_invitation","stream":session.connection_id(),
        "stanza_id":root.attribute("id"),"room":room_jid,
        "actor":from,"invitee":invitee_bare,"reason":reason,
    }))?;
    let cluster_authority = {
        let Some(actor_target) = session
            .host()
            .muc_service()
            .local_cluster_occupancy_target(room.id, own.cluster_epoch, own.connection_id)
            .await?
        else {
            return Ok(Some(MucAction::Send(muc_stanza_error(
                root,
                from,
                "auth",
                "forbidden",
            ))));
        };
        let Some(actor_credential) = session.muc_stream_credential().await? else {
            return Ok(Some(MucAction::Send(muc_stanza_error(
                root,
                from,
                "wait",
                "resource-constraint",
            ))));
        };
        let actor_user = session.user().expect("MUC message actor is authenticated");
        ClusterMucInviteAuthority {
            operation_id,
            expected_room_epoch: room.room_epoch,
            expected_config_version: room.config_version,
            actor: ClusterMucPrincipal::Local {
                user_id: actor_user.id,
                bare_jid: bare_jid(from).to_owned(),
            },
            actor_full_jid: from.to_owned(),
            actor_target: Some(actor_target),
            subject: ClusterMucAffiliationSubject::Federated {
                bare_jid: invitee_bare.clone(),
            },
            reason: reason.map(str::to_owned),
            actor_credential: Some(actor_credential),
        }
    };
    let grant = session.host().admit_muc_pg_mutation();
    match session
        .host()
        .muc_service()
        .admit_federated_mediated_invitation(FederatedMediatedInvitation {
            room_id: room.id,
            invitee_bare_jid: &invitee_bare,
            target_domain: invitee_domain,
            stanza: &forwarded,
            bounce_to: room_jid,
            grant_available: grant.is_ok(),
            policy: session.host().federation_outbox_policy(),
            authority: &cluster_authority,
        })
        .await
    {
        Ok(Outcome::Granted) => {
            session.host().wake_federation_outbox();
            session
                .host()
                .wake_committed_muc_operation(operation_id)
                .await?;
        }
        Ok(Outcome::Open) => {
            if !session
                .host()
                .send_federated(
                    invitee_domain,
                    forwarded,
                    Some(room_jid.to_owned()),
                    OutboxBudget::Local,
                )
                .await
            {
                return Ok(Some(MucAction::Send(muc_stanza_error(
                    root,
                    from,
                    "wait",
                    "remote-server-timeout",
                ))));
            }
        }
        Ok(Outcome::GrantUnavailable) => grant?,
        Ok(Outcome::Rejected) => {
            return Ok(Some(MucAction::Send(muc_stanza_error(
                root,
                from,
                "auth",
                "forbidden",
            ))));
        }
        Ok(Outcome::Stale) => {
            return Ok(Some(MucAction::Send(muc_stanza_error(
                root,
                from,
                "wait",
                "resource-constraint",
            ))));
        }
        Err(error) => {
            tracing::warn!(?error, %invitee_bare, %room_jid, "federated mediated MUC invite admission failed atomically");
            return Ok(Some(MucAction::Send(muc_stanza_error(
                root,
                from,
                "wait",
                "resource-constraint",
            ))));
        }
    }
    Ok(None)
}
