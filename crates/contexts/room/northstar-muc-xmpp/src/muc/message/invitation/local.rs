//! An invitation to an account on this server: the durable or live mediated
//! invitation, live fan-out, the remote node hand-off and offline storage.

use super::*;

/// `Ok(None)` moves on to the next invite; `Ok(Some(_))` ends the stanza.
#[expect(
    clippy::too_many_arguments,
    reason = "the admitted invitation context the local delivery reads"
)]
pub(in crate::muc::message) async fn deliver<S: MucSession>(
    session: &S,
    root: Node<'_, '_>,
    from: &str,
    room_jid: &str,
    own: &Occupant<S::Host>,
    room: &MucRoom,
    facts: MucRequestFacts,
    target: InviteTarget<'_>,
    cached_denial: bool,
    temporary_storage: bool,
    local_durable_invite_id: Option<uuid::Uuid>,
) -> Result<Option<MucAction>> {
    let InviteTarget {
        invitee,
        invitee_jid,
        invitee_bare,
        invitee_localpart,
        reason,
        forwarded,
        ..
    } = target;
    let Some(recipient) = session
        .host()
        .muc_service()
        .enabled_local_account(invitee_localpart)
        .await?
    else {
        let (kind, condition) = if cached_denial {
            ("auth", "forbidden")
        } else {
            ("cancel", "service-unavailable")
        };
        return Ok(Some(MucAction::Send(muc_stanza_error(
            root, from, kind, condition,
        ))));
    };
    let mut live_claim_id = None;
    let id = local_durable_invite_id.expect("local invitation allocates a fence");
    // Cluster protocol v6 can infer a durable delivery
    // only when the recipient-authoritative stanza-id
    // is the exact spool key. Protocol v7 also carries
    // the explicit fence, so keeping both makes rolling
    // upgrades fail safe without weakening identity.
    let granted_forwarded = add_stanza_id(&forwarded, &invitee_bare, id);
    let (durable_invite, _affiliation_changed) = {
        let delay = || offline_delay(&granted_forwarded, room_jid, facts);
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
                operation_id: id,
                expected_room_epoch: room.room_epoch,
                expected_config_version: room.config_version,
                actor: ClusterMucPrincipal::Local {
                    user_id: actor_user.id,
                    bare_jid: bare_jid(from).to_owned(),
                },
                actor_full_jid: from.to_owned(),
                actor_target: Some(actor_target),
                subject: ClusterMucAffiliationSubject::Local {
                    user_id: recipient.id,
                    bare_jid: invitee_bare.clone(),
                },
                reason: reason.map(str::to_owned),
                actor_credential: Some(actor_credential),
            }
        };
        let grant = session.host().admit_muc_pg_mutation();
        let outcome = session
            .host()
            .muc_service()
            .admit_local_mediated_invitation(LocalMediatedInvitation {
                room_id: room.id,
                recipient_id: recipient.id,
                recipient_bare_jid: &invitee_bare,
                room_jid,
                grant_stanza: &granted_forwarded,
                delay_grant_stanza: &delay,
                storage_permitted: temporary_storage,
                grant_available: grant.is_ok(),
                policy: temporary_muc_offline_policy(session.host()),
                authority: &cluster_authority,
            })
            .await?;
        match outcome {
            LocalMediatedInvitationOutcome::Open => (None, false),
            LocalMediatedInvitationOutcome::Blocked => return Ok(None),
            LocalMediatedInvitationOutcome::StorageRequired => {
                return Ok(Some(MucAction::Send(muc_stanza_error(
                    root,
                    from,
                    "wait",
                    "service-unavailable",
                ))));
            }
            LocalMediatedInvitationOutcome::GrantUnavailable => {
                return Err(grant.expect_err("an available grant was refused"));
            }
            LocalMediatedInvitationOutcome::Durable(DurableMucInviteOutcome::Stored {
                id,
                affiliation_changed,
                live_claim_id: admitted_claim_id,
            }) => {
                live_claim_id = admitted_claim_id;
                if let Err(error) = session.host().wake_committed_muc_operation(id).await {
                    tracing::warn!(?error, operation_id = %id,
                                "committed local MUC invitation wake failed");
                }
                (Some(id), affiliation_changed)
            }
            LocalMediatedInvitationOutcome::Durable(DurableMucInviteOutcome::Replay { id }) => {
                session.host().wake_committed_muc_operation(id).await?;
                return Ok(Some(MucAction::None));
            }
            LocalMediatedInvitationOutcome::Durable(DurableMucInviteOutcome::QuotaExceeded) => {
                return Ok(Some(MucAction::Send(muc_stanza_error(
                    root,
                    from,
                    "wait",
                    "resource-constraint",
                ))));
            }
            LocalMediatedInvitationOutcome::Durable(
                DurableMucInviteOutcome::RecipientUnavailable,
            ) => {
                return Ok(None);
            }
            LocalMediatedInvitationOutcome::Durable(
                DurableMucInviteOutcome::Outcast | DurableMucInviteOutcome::AuthorityRejected,
            ) => {
                return Ok(Some(MucAction::Send(muc_stanza_error(
                    root,
                    from,
                    "auth",
                    "forbidden",
                ))));
            }
            LocalMediatedInvitationOutcome::Durable(DurableMucInviteOutcome::Stale) => {
                return Ok(Some(MucAction::Send(muc_stanza_error(
                    root,
                    from,
                    "cancel",
                    "item-not-found",
                ))));
            }
        }
    };
    let forwarded = if durable_invite.is_some() {
        granted_forwarded
    } else {
        forwarded
    };
    let mut targets = session.host().session_entries_for(&invitee_jid);
    if invitee.resourcepart().is_none() {
        targets.retain(|(_, session)| session.is_available() && session.priority() >= 0);
        targets.sort_by(|(left_jid, left), (right_jid, right)| {
            right
                .priority()
                .cmp(&left.priority())
                .then_with(|| left_jid.cmp(right_jid))
        });
    }
    let carbon_eligible = should_carbon(root);
    let unroutable_invite = durable_invite.filter(|message_id| {
        !northstar_message_core::live_reservation_valid(true, *message_id, live_claim_id)
            || session.host().message_direct_mode()
                != northstar_message_core::DirectPostCommitMode::Live
    });
    if let Some(message_id) = unroutable_invite {
        session
            .host()
            .rearm_unrouted_live_direct(recipient.id, message_id, &mut live_claim_id)
            .await;
        return Ok(None);
    }
    let live_delivery = durable_invite.map(|message_id| northstar_delivery_core::DurableDelivery {
        recipient_id: recipient.id,
        message_id,
        claim_id: live_claim_id,
    });
    let mut delivered = false;
    let mut delivered_full_jid = None;
    for (full_jid, target) in targets {
        let accepted = if let Some(delivery) = live_delivery {
            target
                .sender()
                .try_send_durable(forwarded.clone(), delivery)
                .is_ok()
        } else {
            target.sender().try_send(forwarded.clone()).is_ok()
        };
        if accepted {
            session
                .host()
                .muc_telemetry()
                .online_queue_accepted(live_delivery.is_some());
            delivered = true;
            delivered_full_jid = Some(full_jid);
            break;
        }
    }
    if !delivered {
        let degraded_invite = durable_invite.filter(|_| {
            session.host().message_direct_mode()
                != northstar_message_core::DirectPostCommitMode::Live
        });
        if let Some(message_id) = degraded_invite {
            session
                .host()
                .rearm_unrouted_live_direct(recipient.id, message_id, &mut live_claim_id)
                .await;
            return Ok(None);
        }
        if let Some(receipt) = session
            .host()
            .deliver_muc_primary_to_remote_node(&invitee_jid, &forwarded, live_delivery)
            .await
        {
            delivered = true;
            delivered_full_jid = receipt.accepted_full_jid;
        }
    }
    if !delivered {
        if let Some(message_id) = durable_invite {
            session
                .host()
                .rearm_unrouted_live_direct(recipient.id, message_id, &mut live_claim_id)
                .await;
        }
    }
    if delivered
        && carbon_eligible
        && session.host().message_direct_mode()
            == northstar_message_core::DirectPostCommitMode::Live
    {
        session
            .host()
            .send_received_carbons(&invitee_bare, delivered_full_jid.as_deref(), &forwarded)
            .await;
    }
    if !delivered && durable_invite.is_none() && temporary_storage {
        let delayed = offline_delay(&forwarded, room_jid, facts);
        let offline_outcome = session
            .host()
            .muc_service()
            .store_local_muc_offline(
                recipient.id,
                room_jid,
                &delayed,
                false,
                temporary_muc_offline_policy(session.host()),
            )
            .await?;
        if offline_outcome == OfflineStoreOutcome::QuotaExceeded {
            return Ok(Some(MucAction::Send(muc_stanza_error(
                root,
                from,
                "wait",
                "resource-constraint",
            ))));
        }
        if offline_outcome == OfflineStoreOutcome::RecipientUnavailable {
            return Ok(Some(MucAction::None));
        }
        session
            .host()
            .offer_stored_message(recipient.id, &invitee_jid);
    }
    if !delivered
        && temporary_storage
        && session.host().message_direct_mode()
            == northstar_message_core::DirectPostCommitMode::Live
    {
        if let Err(error) = session
            .host()
            .dispatch_push_notification(recipient.id)
            .await
        {
            tracing::warn!(?error, recipient_id = %recipient.id, %room_jid, "accepted offline mediated MUC invitation could not trigger push notification");
        }
    }
    Ok(None)
}
