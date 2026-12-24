//! A first join of a remote actor: room creation or lookup, admission
//! checks, the durable join commit and the initial roster, history and
//! subject delivery.

use super::*;

pub(super) async fn join(
    state: &impl MucHost,
    request: FederatedPresenceRequest,
    actor: PresenceActor<'_>,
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
    let (view, created) = match state
        .muc_service()
        .get_or_create_federated_room(
            localpart(&room_jid),
            &actor_full_jid,
            state.federated_muc_peer_credential(connection_id).as_ref(),
        )
        .await
    {
        Ok(result) => result,
        Err(error) if northstar_room_application::muc_service::is_capacity_exhausted(&error) => {
            state.federated_muc_telemetry().capacity_rejected();
            return Ok(federated_error(
                &request.stanza,
                from,
                "wait",
                "resource-constraint",
            ));
        }
        Err(error) => return Err(error),
    };
    if !created && view.configuration_expired {
        // PostgreSQL records the tombstone and terminal audience outbox in
        // one transaction. Redis is not an executable control plane.
        let _ = state
            .muc_service()
            .delete_expired_locked_room(view.room.id)
            .await?;
        return Ok(federated_error(
            &request.stanza,
            from,
            "cancel",
            "item-not-found",
        ));
    }
    if !created && view.room.is_locked() && !view.can_configure_locked_room(&actor_full_jid) {
        return Ok(federated_error(
            &request.stanza,
            from,
            "cancel",
            "item-not-found",
        ));
    }
    let room = view.room;
    if created {
        let _ = northstar_room_application::mix_muc::maybe_link_local_mirror(
            state.mix_muc_mirror_enabled(),
            state.mix_service(),
            state.local_domain(),
            &room.localpart,
            &actor_bare_jid,
        )
        .await?;
    }
    let affiliation = state
        .muc_service()
        .federated_affiliation(room.id, &actor_bare_jid)
        .await?;
    if affiliation.as_deref() == Some("outcast") {
        return Ok(federated_error(&request.stanza, from, "auth", "forbidden"));
    }
    if let Some(password_hash) = room.password_hash.as_deref() {
        let supplied = zeroize::Zeroizing::new(request.password.clone());
        let password_hash = zeroize::Zeroizing::new(password_hash.to_owned());
        let valid = match northstar_security::password_work::run(move || {
            Ok(
                northstar_room_application::muc_service::verify_room_password(
                    &password_hash,
                    &supplied,
                ),
            )
        })
        .await
        {
            Ok(valid) => valid,
            Err(error) if error.is_overloaded() => {
                return Ok(federated_error(
                    &request.stanza,
                    from,
                    "wait",
                    "resource-constraint",
                ));
            }
            Err(error) => {
                return Err(anyhow::anyhow!(
                    "room password verification task failed: {error}"
                ));
            }
        };
        if !valid {
            return Ok(federated_error(
                &request.stanza,
                from,
                "auth",
                "not-authorized",
            ));
        }
    }
    let (mut room, affiliation) = { (room, affiliation) };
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
        tracing::debug!(room=%room_jid, %nick,
            "federated MUC join rejected a reserved nickname");
        return Ok(federated_error(&request.stanza, from, "cancel", "conflict"));
    }
    let history_request = match request.history_request {
        Ok(history_request) => history_request,
        Err(MalformedMucStanza) => {
            return Ok(federated_error(
                &request.stanza,
                from,
                "modify",
                "bad-request",
            ));
        }
    };
    let affiliation = affiliation.unwrap_or_else(|| "none".to_owned());
    let role = if matches!(affiliation.as_str(), "owner" | "admin") {
        "moderator"
    } else if room.moderated && affiliation == "none" {
        "visitor"
    } else {
        "participant"
    }
    .to_owned();
    let (incarnation, cluster_operation_id) =
        crate::muc::join::identity::prepare_join_ids(request.facts, state.muc_time_sources());
    let mut occupant = MucOccupant {
        full_jid: actor_full_jid.clone(),
        room_jid: room_jid.clone(),
        nick: nick.to_owned(),
        endpoint: MucOccupantEndpoint::Federated {
            authenticated_domain: canonical_authenticated_domain(authenticated_domain),
            connection_id,
        },
        affiliation,
        role,
        room_non_anonymous: room.non_anonymous,
        occupant_id: muc_occupant_id(&room.occupant_id_secret, &actor_bare_jid),
        cluster_epoch: incarnation,
        connection_id,
        sm_session_id: None,
        payload: request.payload.clone(),
    };

    state.federated_muc_admit_mutation()?;
    let principal = ClusterMucPrincipal::Federated {
        bare_jid: actor_bare_jid.clone(),
        authenticated_domain: canonical_authenticated_domain(authenticated_domain),
    };
    let committed = match state
        .muc_service()
        .commit_muc_join(
            ClusterMucJoin {
                operation_id: cluster_operation_id,
                room_id: room.id,
                expected_room_epoch: room.room_epoch,
                expected_config_version: room.config_version,
                principal,
                full_jid: &actor_full_jid,
                nick,
                owner_node_id: state.federated_muc_owner_node_id(),
                connection_uuid: connection_id,
                connection_epoch: 1,
                sm_session_id: None,
                occupant_incarnation: occupant.cluster_epoch,
                presence_payload: &occupant.payload,
                lease: std::time::Duration::from_secs(90),
                actor_credential: state.federated_muc_peer_credential(connection_id),
            },
            MucJoinProjectionRequest {
                room_jid: &room_jid,
                verified_password_hash: room.password_hash.as_deref(),
                include_history: history_request.max_stanzas != 0,
                history_since: history_request.since,
            },
        )
        .await?
    {
        MucJoinCommitOutcome::Committed(committed) => committed,
        MucJoinCommitOutcome::PasswordChanged => {
            return Ok(federated_error(
                &request.stanza,
                from,
                "auth",
                "not-authorized",
            ));
        }
        MucJoinCommitOutcome::Claim(outcome) => {
            let (kind, condition) = match *outcome {
                ClusterMucJoinOutcome::Outcast => ("auth", "forbidden"),
                ClusterMucJoinOutcome::MembershipRequired => ("auth", "registration-required"),
                conflict @ (ClusterMucJoinOutcome::ReservedNickname
                | ClusterMucJoinOutcome::NicknameConflict
                | ClusterMucJoinOutcome::FullJidConflict) => {
                    tracing::debug!(room=%room_jid, %nick, ?conflict,
                        "federated MUC join rejected by PostgreSQL occupancy authority");
                    ("cancel", "conflict")
                }
                ClusterMucJoinOutcome::Full => ("wait", "service-unavailable"),
                ClusterMucJoinOutcome::RoomMissing
                | ClusterMucJoinOutcome::RoomDestroyed
                | ClusterMucJoinOutcome::RoomLocked
                | ClusterMucJoinOutcome::StaleRoom => ("cancel", "item-not-found"),
                ClusterMucJoinOutcome::Joined(_) | ClusterMucJoinOutcome::Replay(_) => {
                    anyhow::bail!("successful federated MUC join lacked its committed projection");
                }
            };
            return Ok(federated_error(&request.stanza, from, kind, condition));
        }
    };
    anyhow::ensure!(
        committed.actor.identity_kind == "federated"
            && committed.actor.local_user_id.is_none()
            && committed.actor.authenticated_domain.as_deref()
                == Some(canonical_authenticated_domain(authenticated_domain).as_str())
            && committed.actor.owner_node_id == state.federated_muc_owner_node_id(),
        "committed MUC join changed the federated principal or owner"
    );
    crate::muc::join::projection::remove_replaced_occupant(state, &room_jid, &committed);
    crate::muc::join::projection::apply_committed_join(&mut occupant, &mut room, &committed)?;
    let cluster_event_id = Some(cluster_operation_id.to_string());
    if let Err(error) = state
        .wake_committed_muc_operation(cluster_operation_id)
        .await
    {
        tracing::warn!(?error, %room_jid, operation_id=%cluster_operation_id,
            "federated MUC join committed; signed wake failed and PostgreSQL polling will catch up");
    }
    if state.federated_muc_redis_transport_enabled() {
        let effective_capacity = committed.max_occupants as usize
            + usize::from(matches!(occupant.affiliation.as_str(), "owner" | "admin")) * 10;
        let cache = state
            .cache_committed_muc_join(
                &SerializableMucOccupant::from(&occupant),
                effective_capacity,
            )
            .await?;
        if let Err(error) = cache.refresh {
            tracing::warn!(?error, %room_jid,
                "PostgreSQL committed federated MUC join; Redis cache refresh failed");
        }
        match cache.registration {
            Ok(northstar_room_core::occupancy::MucRegistration::Joined) => {}
            Ok(northstar_room_core::occupancy::MucRegistration::Conflict)
            | Ok(northstar_room_core::occupancy::MucRegistration::Full) => {
                tracing::warn!(%room_jid, %nick,
                    "Redis federated MUC cache disagreed with committed PostgreSQL occupancy");
            }
            Err(error) => tracing::warn!(?error, %room_jid,
                "PostgreSQL committed federated MUC join; Redis cache update failed"),
        }
    }
    let projection = Some(committed);
    let serializable = SerializableMucOccupant::from(&occupant);
    let exact_occupant_json = serde_json::to_string(&serializable)?;
    let local_existing = if projection.is_none() {
        state.muc_occupants_for(&room_jid)
    } else {
        Vec::new()
    };
    let publication = state.publish_local_muc_join_if_vacant(&occupant);
    if publication != northstar_room_core::occupancy::LocalMucJoinPublication::Published
        && publication == northstar_room_core::occupancy::LocalMucJoinPublication::Occupied
    {
        tracing::error!(room=%room_jid, %nick,
                "committed federated MUC join found another local incarnation; preserving it and compensating this claim");
        crate::muc::compensate_unpublished_cluster_muc_join(state, &room, &occupant).await;
        return Ok(federated_error(&request.stanza, from, "cancel", "conflict"));
    }
    if state.federated_muc_redis_transport_enabled() {
        match project_federated_join(
            state,
            FederatedJoinProjectionRequest {
                committed: cluster_event_id.is_some(),
                room_jid: &room_jid,
                nick,
                exact_occupant_json: &exact_occupant_json,
                occupant: &serializable,
                created,
                id: request.stanza.id.as_deref(),
            },
        )
        .await?
        {
            FederatedJoinProjectionResult::Committed {
                room_join,
                registration,
            } => {
                if let Err(error) = room_join {
                    tracing::warn!(?error, room=%room_jid,
                        "PostgreSQL committed federated MUC join; Redis room index repair failed");
                }
                match registration {
                    Ok(true) => {}
                    Ok(false) => tracing::warn!(room=%room_jid, %nick,
                        "PostgreSQL committed federated MUC join; Redis rejected exact occupant repair"),
                    Err(error) => tracing::warn!(?error, room=%room_jid, %nick,
                        "PostgreSQL committed federated MUC join; Redis exact occupant repair failed"),
                }
            }
            FederatedJoinProjectionResult::Legacy => {}
        }
    }

    let global = if projection.is_none() && state.federated_muc_redis_transport_enabled() {
        state
            .federated_muc_global_occupants(&room_jid)
            .await
            .unwrap_or_default()
    } else {
        std::collections::HashMap::new()
    };
    let legacy_roster;
    let roster = if let Some(projection) = &projection {
        projection.roster.as_slice()
    } else {
        legacy_roster = global
            .values()
            .filter_map(|json| serde_json::from_str(json).ok())
            .collect::<Vec<_>>();
        &legacy_roster
    };
    let mut roster_nicks = std::collections::HashSet::new();
    for present in roster {
        if present.nick != nick && roster_nicks.insert(present.nick.clone()) {
            let roster_presence = muc_presence_stanza(
                present,
                from,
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
    }
    for (_, present) in &local_existing {
        if roster_nicks.insert(present.nick.clone()) {
            let roster_presence = muc_presence_stanza(
                &SerializableMucOccupant::from(present),
                from,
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
        if cluster_event_id.is_none() {
            let joined = muc_presence_stanza(
                &serializable,
                &present.full_jid,
                false,
                false,
                false,
                None,
                room.non_anonymous || present.role == "moderator",
            );
            let _ = state
                .deliver_to_muc_occupant_for_peer(present, joined)
                .await;
        }
    }
    let self_presence = muc_presence_stanza(
        &serializable,
        &actor_full_jid,
        false,
        true,
        created,
        request.stanza.id.as_deref().or(cluster_event_id.as_deref()),
        true,
    );
    let _ = state
        .deliver_to_muc_occupant_for_peer(&occupant, self_presence)
        .await;
    let mut history = Vec::new();
    let legacy_history;
    let history_candidates: &[_] = if let Some(projection) = &projection {
        projection.history.as_slice()
    } else if history_request.max_stanzas != 0 && room.logging_enabled {
        legacy_history = state
            .muc_service()
            .federated_history_since(room.id, 100, history_request.since)
            .await?;
        &legacy_history
    } else {
        &[]
    };
    for message in history_candidates {
        let stanza = federated_history_stanza(&room, &message.stanza, &message.sender_jid);
        history.push(set_to(
            &add_delay_from(&stanza, message.created_at, Some(&room_jid)),
            &actor_full_jid,
        ));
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
    Ok(None)
}
