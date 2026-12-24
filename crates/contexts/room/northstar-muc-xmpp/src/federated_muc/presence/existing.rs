//! Presence from a remote actor that already occupies the room: a nickname
//! change, a presence update or a rejoin. It may arrive over another S2S
//! connection of the same server, which then owns the occupancy.

use super::*;

pub(super) async fn update<H: MucHost>(
    state: &H,
    request: FederatedPresenceRequest,
    actor: PresenceActor<'_>,
    mut occupant: Occupant<H>,
) -> Result<Option<String>> {
    let PresenceActor {
        authenticated_domain,
        connection_id,
        actor_full_jid,
        actor_bare_jid,
        room_jid,
        nick,
    } = actor;
    let from = request.stanza.from.as_str();
    let nick = nick.as_str();
    let exact_connection = matches!(
        &occupant.endpoint,
        MucOccupantEndpoint::Federated { connection_id: owner, .. }
            if *owner == connection_id && occupant.connection_id == connection_id
    );
    if !federated_endpoint_matches(&occupant, authenticated_domain) {
        tracing::debug!(room=%room_jid, existing_connection_id=%occupant.connection_id,
            incoming_connection_id=%connection_id, exact_connection,
            "federated MUC presence rejected an existing occupant endpoint");
        return Ok(federated_error(&request.stanza, from, "cancel", "conflict"));
    }
    if request.muc_join && occupant.nick == nick && request.history_request.is_err() {
        return Ok(federated_error(
            &request.stanza,
            from,
            "modify",
            "bad-request",
        ));
    }
    if !exact_connection {
        state.federated_muc_admit_mutation()?;
        let Some(room) = state
            .muc_service()
            .federated_room_snapshot(localpart(&room_jid))
            .await?
        else {
            return Ok(federated_error(
                &request.stanza,
                from,
                "cancel",
                "item-not-found",
            ));
        };
        let Some(target) = state
            .muc_service()
            .local_cluster_occupancy_target(room.id, occupant.cluster_epoch, occupant.connection_id)
            .await?
        else {
            return Ok(federated_error(&request.stanza, from, "cancel", "conflict"));
        };
        let operation_id = state.muc_time_sources().new_uuid();
        let rebind_operation = match state
            .muc_service()
            .rebind_federated_cluster_occupancy(
                operation_id,
                &target,
                state.federated_muc_owner_node_id(),
                authenticated_domain,
                connection_id,
                std::time::Duration::from_secs(90),
            )
            .await?
        {
            ClusterMucTransitionOutcome::Applied | ClusterMucTransitionOutcome::Replay => {
                operation_id
            }
            ClusterMucTransitionOutcome::Unauthorized => {
                return Ok(federated_error(
                    &request.stanza,
                    from,
                    "auth",
                    "not-authorized",
                ));
            }
            _ => {
                return Ok(federated_error(&request.stanza, from, "cancel", "conflict"));
            }
        };
        if let Err(error) = state.wake_committed_muc_operation(rebind_operation).await {
            tracing::warn!(?error, operation_id = %rebind_operation, room=%room_jid,
                "federated MUC rebind committed; polling will deliver its event");
        }
        let rebound = if let Some(rebound) =
            state.rebind_local_federated_muc_occupant_exact(&occupant, connection_id)
        {
            rebound
        } else {
            // The old stream may have removed its local entry after the
            // PostgreSQL commit. Restore only an empty slot; never replace
            // a newer incarnation or a different connection.
            let mut replacement = occupant.clone();
            replacement.connection_id = connection_id;
            replacement.endpoint = MucOccupantEndpoint::Federated {
                authenticated_domain: authenticated_domain.to_owned(),
                connection_id,
            };
            match state.publish_local_muc_join_if_vacant(&replacement) {
                northstar_room_core::occupancy::LocalMucJoinPublication::Published
                | northstar_room_core::occupancy::LocalMucJoinPublication::AlreadyPublished => {
                    replacement
                }
                northstar_room_core::occupancy::LocalMucJoinPublication::Occupied => {
                    tracing::warn!(room=%room_jid, %nick,
                        "committed federated MUC rebind found a different local projection");
                    return Ok(None);
                }
            }
        };
        occupant = rebound;
    }
    if occupant.nick != nick {
        let room = {
            let Some(room) = state
                .muc_service()
                .federated_room_snapshot(localpart(&room_jid))
                .await?
            else {
                return Ok(federated_error(
                    &request.stanza,
                    from,
                    "cancel",
                    "item-not-found",
                ));
            };
            room
        };
        let affiliation = state
            .muc_service()
            .federated_affiliation(room.id, &actor_bare_jid)
            .await?;
        if affiliation.as_deref() == Some("outcast") {
            return Ok(federated_error(&request.stanza, from, "auth", "forbidden"));
        }
        if room.members_only && affiliation.is_none() {
            return Ok(federated_error(
                &request.stanza,
                from,
                "auth",
                "registration-required",
            ));
        }
        if state
            .muc_service()
            .federated_nick_reserved_for_other(room.id, &actor_bare_jid, nick)
            .await?
        {
            return Ok(federated_error(&request.stanza, from, "cancel", "conflict"));
        }
        occupant.affiliation = affiliation.unwrap_or_else(|| "none".to_owned());
        occupant.role = if matches!(occupant.affiliation.as_str(), "owner" | "admin") {
            "moderator"
        } else if room.moderated && occupant.affiliation == "none" {
            "visitor"
        } else {
            "participant"
        }
        .to_owned();
        occupant.room_non_anonymous = room.non_anonymous;
        let old_occupant = occupant.clone();
        let old_serializable = SerializableMucOccupant::from(&old_occupant);
        let old_nick = occupant.nick.clone();
        occupant.nick = nick.to_owned();
        occupant.payload = request.payload.clone();
        occupant.endpoint = MucOccupantEndpoint::Federated {
            authenticated_domain: canonical_authenticated_domain(authenticated_domain),
            connection_id,
        };
        let new_serializable = SerializableMucOccupant::from(&occupant);
        let old_json = serde_json::to_string(&old_serializable)?;
        let new_json = serde_json::to_string(&new_serializable)?;

        state.federated_muc_admit_mutation()?;
        let target = state
            .muc_service()
            .local_cluster_occupancy_target(room.id, occupant.cluster_epoch, occupant.connection_id)
            .await?
            .context("federated MUC rename lost its exact PG occupancy")?;
        let operation_id = state.muc_time_sources().new_uuid();
        let cluster_operation = match state
            .muc_service()
            .rename_local_cluster_occupancy(
                operation_id,
                &target,
                state.federated_muc_owner_node_id(),
                nick,
            )
            .await?
        {
            ClusterMucTransitionOutcome::Applied | ClusterMucTransitionOutcome::Replay => {
                Some(operation_id)
            }
            ClusterMucTransitionOutcome::Conflict => {
                return Ok(federated_error(&request.stanza, from, "cancel", "conflict"));
            }
            ClusterMucTransitionOutcome::Stale
            | ClusterMucTransitionOutcome::Destroyed
            | ClusterMucTransitionOutcome::Unauthorized => {
                return Ok(federated_error(
                    &request.stanza,
                    from,
                    "cancel",
                    "not-acceptable",
                ));
            }
        };
        if let Err(error) = state
            .federated_muc_rename_occupant(
                &room_jid,
                &old_nick,
                nick,
                occupant.cluster_epoch,
                &old_json,
                &new_json,
            )
            .await
        {
            tracing::warn!(?error, room=%room_jid,
                "could not refresh Redis MUC nickname soft-state after PG commit");
        }
        let move_outcome = state.move_local_muc_nickname_exact(
            northstar_room_application::muc_service::LocalMucOccupantIdentity::from(&old_occupant),
            &occupant,
            cluster_operation.is_some(),
        );
        match move_outcome {
            northstar_room_core::occupancy::LocalMucNicknameMove::Published
            | northstar_room_core::occupancy::LocalMucNicknameMove::AlreadyPublished => {}
            northstar_room_core::occupancy::LocalMucNicknameMove::DeferredToReconciliation
                if cluster_operation.is_some() =>
            {
                tracing::warn!(room=%room_jid, %nick,
                    "PG-authoritative federated MUC rename found another local incarnation; reconciliation will repair the cache");
            }
            northstar_room_core::occupancy::LocalMucNicknameMove::CollisionRestored
            | northstar_room_core::occupancy::LocalMucNicknameMove::CollisionRestoreFailed => {
                if move_outcome
                    == northstar_room_core::occupancy::LocalMucNicknameMove::CollisionRestoreFailed
                {
                    tracing::error!(room=%room_jid, old_nick=%old_nick,
                        "could not restore federated MUC actor after nickname collision");
                }
                let _ = state
                    .federated_muc_rename_occupant(
                        &room_jid,
                        nick,
                        &old_nick,
                        occupant.cluster_epoch,
                        &new_json,
                        &old_json,
                    )
                    .await;
                return Ok(federated_error(&request.stanza, from, "cancel", "conflict"));
            }
            _ => {
                if cluster_operation.is_none() {
                    let _ = state
                        .federated_muc_rename_occupant(
                            &room_jid,
                            nick,
                            &old_nick,
                            occupant.cluster_epoch,
                            &new_json,
                            &old_json,
                        )
                        .await;
                }
                return Ok(federated_error(
                    &request.stanza,
                    from,
                    "cancel",
                    "not-acceptable",
                ));
            }
        }
        if let Some(operation_id) = cluster_operation {
            if let Err(error) = state.wake_committed_muc_operation(operation_id).await {
                tracing::warn!(?error, %operation_id, room=%room_jid,
                    "federated MUC rename committed; signed wake will be recovered by polling");
            }
            return Ok(None);
        }
        state
            .federated_muc_publish_nickname_change(
                &room_jid,
                &old_serializable,
                &new_serializable,
                request.stanza.id.as_deref(),
            )
            .await?;
        for (_, recipient) in state.muc_occupants_for(&room_jid) {
            let recipient_serializable = SerializableMucOccupant::from(&recipient);
            let unavailable = muc_nickname_change_presence(
                &old_serializable,
                &recipient_serializable,
                nick,
                request.stanza.id.as_deref(),
            );
            let _ = state
                .deliver_to_muc_occupant_for_peer(&recipient, unavailable)
                .await;
            let self_presence = recipient.full_jid == actor_full_jid;
            let available = muc_presence_stanza(
                &new_serializable,
                &recipient.full_jid,
                false,
                self_presence,
                false,
                request.stanza.id.as_deref(),
                room.non_anonymous || self_presence || recipient.role == "moderator",
            );
            let _ = state
                .deliver_to_muc_occupant_for_peer(&recipient, available)
                .await;
        }
        return Ok(None);
    }
    if !is_idempotent_remote_join(&occupant, authenticated_domain, &actor_full_jid, nick) {
        tracing::debug!(room=%room_jid, %nick,
            "federated MUC presence rejected a non-idempotent actor refresh");
        return Ok(federated_error(&request.stanza, from, "cancel", "conflict"));
    }
    occupant.endpoint = MucOccupantEndpoint::Federated {
        authenticated_domain: canonical_authenticated_domain(authenticated_domain),
        connection_id,
    };
    occupant.payload = request.payload.clone();
    let room = state
        .muc_service()
        .federated_room_snapshot(localpart(&room_jid))
        .await?
        .context("federated MUC presence refresh references a missing room")?;
    let target = state
        .muc_service()
        .local_cluster_occupancy_target(room.id, occupant.cluster_epoch, occupant.connection_id)
        .await?
        .context("federated MUC presence refresh lost its exact PG occupancy")?;
    if !state
        .muc_service()
        .refresh_local_cluster_presence(
            &target,
            state.federated_muc_owner_node_id(),
            &occupant.payload,
            std::time::Duration::from_secs(90),
        )
        .await?
    {
        return Ok(federated_error(
            &request.stanza,
            from,
            "cancel",
            "not-acceptable",
        ));
    }
    let refreshed = state.refresh_local_muc_presence_exact(&occupant, false);
    occupant = if let Some(refreshed) = refreshed {
        refreshed
    } else {
        tracing::warn!(room=%room_jid, %nick,
            "PG-authoritative MUC presence refresh lost its exact local incarnation; reconciliation will repair the cache");
        return Ok(None);
    };
    let serializable = SerializableMucOccupant::from(&occupant);
    if state.federated_muc_redis_transport_enabled() {
        let json = serde_json::to_string(&serializable)?;
        if let Err(error) = state
            .federated_muc_register_occupant(&room_jid, nick, &json)
            .await
        {
            tracing::warn!(?error, room=%room_jid, nick=%nick,
                "could not refresh Redis MUC presence soft-state");
        }
        state
            .federated_muc_publish_presence(
                &room_jid,
                &serializable,
                false,
                false,
                request.stanza.id.as_deref(),
            )
            .await?;
    }
    for (_, recipient) in state.muc_occupants_for(&room_jid) {
        let self_presence = recipient.full_jid == actor_full_jid;
        if request.muc_join && self_presence {
            continue;
        }
        let update = muc_presence_stanza(
            &serializable,
            &recipient.full_jid,
            false,
            self_presence,
            false,
            request.stanza.id.as_deref(),
            serializable.room_non_anonymous || self_presence || recipient.role == "moderator",
        );
        let _ = state
            .deliver_to_muc_occupant_for_peer(&recipient, update)
            .await;
    }
    if request.muc_join {
        let Some(room) = state
            .muc_service()
            .federated_room_snapshot(localpart(&room_jid))
            .await?
        else {
            return Ok(federated_error(
                &request.stanza,
                from,
                "cancel",
                "item-not-found",
            ));
        };
        let history_request = match request.history_request {
            Ok(request) => request,
            Err(MalformedMucStanza) => {
                return Ok(federated_error(
                    &request.stanza,
                    from,
                    "modify",
                    "bad-request",
                ));
            }
        };
        let mut roster_nicks = std::collections::HashSet::new();
        for (_, present) in state.muc_occupants_for(&room_jid) {
            if present.cluster_epoch == occupant.cluster_epoch
                || !roster_nicks.insert(present.nick.clone())
            {
                continue;
            }
            let roster_presence = muc_presence_stanza(
                &SerializableMucOccupant::from(&present),
                &actor_full_jid,
                false,
                false,
                false,
                None,
                room.non_anonymous || occupant.role == "moderator",
            );
            let _ = state
                .deliver_to_muc_occupant_for_peer(&occupant, roster_presence)
                .await;
        }
        for json in state
            .federated_muc_global_occupants(&room_jid)
            .await?
            .into_values()
        {
            let Ok(present) = serde_json::from_str::<SerializableMucOccupant>(&json) else {
                continue;
            };
            if present.cluster_epoch == occupant.cluster_epoch
                || !roster_nicks.insert(present.nick.clone())
            {
                continue;
            }
            let roster_presence = muc_presence_stanza(
                &present,
                &actor_full_jid,
                false,
                false,
                false,
                None,
                room.non_anonymous || occupant.role == "moderator",
            );
            let _ = state
                .deliver_to_muc_occupant_for_peer(&occupant, roster_presence)
                .await;
        }
        let self_presence = muc_presence_stanza(
            &serializable,
            &actor_full_jid,
            false,
            true,
            false,
            request.stanza.id.as_deref(),
            true,
        );
        let _ = state
            .deliver_to_muc_occupant_for_peer(&occupant, self_presence)
            .await;
        let mut history = Vec::new();
        if history_request.max_stanzas != 0 && room.logging_enabled {
            for message in state
                .muc_service()
                .federated_history_since(room.id, 100, history_request.since)
                .await?
            {
                let stanza = federated_history_stanza(&room, &message.stanza, &message.sender_jid);
                history.push(set_to(
                    &add_delay_from(&stanza, message.created_at, Some(&room_jid)),
                    &actor_full_jid,
                ));
            }
        }
        for delivery in crate::muc::apply_muc_history_bounds(history, history_request) {
            let _ = state
                .deliver_to_muc_occupant_for_peer(&occupant, delivery)
                .await;
        }
        let subject = crate::muc::current_muc_subject_stanza(&room, &room_jid, &actor_full_jid);
        let _ = state
            .deliver_to_muc_occupant_for_peer(&occupant, subject)
            .await;
    }
    Ok(None)
}
