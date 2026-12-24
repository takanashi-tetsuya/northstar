//! Channel stanza delivery to one participant, local or clustered, and its durable completion.

use super::*;
use northstar_room_application::mix_service::MixDeliveryRecipientAuthority;
use northstar_room_application::room_delivery_policy::{
    PrivacyStanzaKind, RoomDeliveryDecision, RoomDeliveryPolicyQuery, RoomPolicyLiveSession,
    RoomPolicyRoute, RoomPolicySubject,
};
use northstar_room_core::mix::MixRealJid;

mod recipient_authority;
use self::recipient_authority::{check_route_account, claimed_sender, resolve_recipient_authority};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChannelStanzaDatabaseLane {
    /// A client-originated stanza uses the normal application pool without
    /// borrowing durable outbox capacity.
    LiveIngress,
    /// A previously claimed durable outbox row must limit every local
    /// recipient lookup, archive projection, cluster authority lookup, and
    /// S2S outbox admission to the service-owned database budget. Each permit
    /// is released before later transport or cluster-peer work, which may
    /// wait on external I/O.
    DurableOutbox,
}

pub struct ChannelStanzaDelivery<'a> {
    /// Present only for a claimed durable outbox recipient.  It makes the
    /// bounded stage logs below correlate with the authoritative lease without
    /// logging stanza content or any client-supplied payload.
    pub delivery_id: Option<Uuid>,
    /// The exact leased MIX recipient source for a durable outbox row. A
    /// source is deliberately absent for live ingress: only a claimed source
    /// may be transferred to a recoverable transport or acknowledged.
    pub mix_source: Option<northstar_delivery_core::MixDelivery>,
    pub channel_jid: &'a str,
    /// Real address of the participant who sent a live stanza. It decides
    /// only whether the recipient blocks them. A claimed delivery reads it
    /// with its lease instead.
    pub sender: Option<&'a str>,
    pub recipient: &'a MixParticipant,
    pub stanza: String,
    pub authoritative_stanza_id: Option<Uuid>,
    pub archive: bool,
    pub encrypted: bool,
    pub durable: bool,
    pub database_lane: ChannelStanzaDatabaseLane,
}

/// The outcome that determines who may consume a claimed MIX recipient row.
/// Socket fencing, XEP-0198 and BOSH persistence transfer responsibility to a
/// typed transport owner. Federation outbox admission leaves final deletion
/// with the claiming worker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChannelStanzaDeliveryOutcome {
    CompletedByClaimingWorker,
    TransferredToRecoverableTransport,
}

/// The successful route result selects the only remaining settlement owner.
/// Construct an acknowledgement future only while the worker still owns the
/// source. After a socket/SM/BOSH hand-off its old token must never be used for
/// acknowledgement, retry or dead-letter settlement.
#[allow(dead_code)] // Compatibility selector retained for the existing typed-owner controls.
pub async fn finish_mix_delivery_owner<Acknowledge, Completion>(
    outcome: ChannelStanzaDeliveryOutcome,
    acknowledge: Acknowledge,
) -> Result<bool>
where
    Acknowledge: FnOnce() -> Completion,
    Completion: std::future::Future<Output = Result<bool>>,
{
    match outcome {
        ChannelStanzaDeliveryOutcome::CompletedByClaimingWorker => acknowledge().await,
        ChannelStanzaDeliveryOutcome::TransferredToRecoverableTransport => Ok(true),
    }
}

pub async fn deliver_channel_stanza(
    context: &impl MixOutboxPort,
    delivery: ChannelStanzaDelivery<'_>,
) -> Result<ChannelStanzaDeliveryOutcome> {
    deliver_channel_stanza_inner(context, delivery, None).await
}

pub async fn deliver_claimed_channel_stanza(
    context: &impl MixOutboxPort,
    request: &mix_worker::RouteRequest,
) -> Result<ChannelStanzaDeliveryOutcome> {
    request.start()?;
    let row = request.row();
    let recipient = MixParticipant {
        participant_id: row.participant_id,
        jid: row.recipient_jid.clone(),
        nick: row.recipient_nick.clone(),
    };
    deliver_channel_stanza_inner(
        context,
        ChannelStanzaDelivery {
            delivery_id: Some(row.source.delivery_id),
            mix_source: Some(row.source),
            channel_jid: &row.channel_jid,
            sender: None,
            recipient: &recipient,
            stanza: request.stanza().to_owned(),
            authoritative_stanza_id: row.authoritative_stanza_id,
            archive: row.archive,
            encrypted: row.encrypted,
            durable: true,
            database_lane: ChannelStanzaDatabaseLane::DurableOutbox,
        },
        Some(request),
    )
    .await
}

pub async fn send_claimed_cluster_mix(
    context: &impl MixOutboxPort,
    request: &mix_worker::ClusterRequest,
) -> Result<northstar_delivery_core::node_delivery::NodeDeliveryReceipt> {
    request.start()?;
    let result = context
        .send_cluster_mix(
            request.node(),
            request.recipient(),
            request.stanza(),
            Some(request.source()),
        )
        .await;
    record_claimed_cluster_result(request, &result)?;
    result
}

pub fn record_claimed_cluster_result(
    request: &mix_worker::ClusterRequest,
    result: &Result<northstar_delivery_core::node_delivery::NodeDeliveryReceipt>,
) -> Result<()> {
    let handoff = match result {
        Ok(receipt) if receipt.acknowledged => receipt.mix_handoff.map(|handoff| match handoff {
            northstar_delivery_core::node_delivery::ClusterMixHandoff::SocketFenced => {
                mix_worker::TransferBoundary::ClusterSocketFenced
            }
            northstar_delivery_core::node_delivery::ClusterMixHandoff::SmPersisted => {
                mix_worker::TransferBoundary::ClusterSmPersisted
            }
            northstar_delivery_core::node_delivery::ClusterMixHandoff::BoshPersisted => {
                mix_worker::TransferBoundary::ClusterBoshPersisted
            }
        }),
        _ => None,
    };
    request.returned(handoff)?;
    Ok(())
}

pub async fn deliver_channel_stanza_inner(
    context: &impl MixOutboxPort,
    delivery: ChannelStanzaDelivery<'_>,
    observation: Option<&mix_worker::RouteRequest>,
) -> Result<ChannelStanzaDeliveryOutcome> {
    let ChannelStanzaDelivery {
        delivery_id,
        mix_source,
        channel_jid,
        sender,
        recipient,
        stanza,
        authoritative_stanza_id,
        archive,
        encrypted,
        durable,
        database_lane,
    } = delivery;
    let durable_source = match (durable, delivery_id, mix_source) {
        (true, Some(delivery_id), Some(source)) if source.delivery_id == delivery_id => {
            Some(source)
        }
        (true, _, _) => anyhow::bail!("durable MIX routing requires its exact claimed source"),
        (false, None, None) => None,
        (false, _, _) => anyhow::bail!("live MIX routing must not carry a durable source"),
    };
    let durable_delivery_id = durable_source.map(|source| source.delivery_id);
    if let Some(delivery_id) = durable_delivery_id {
        tracing::debug!(
            delivery_id = %delivery_id,
            channel = channel_jid,
            recipient = %recipient.jid,
            "MIX durable delivery entered recipient routing"
        );
    }
    let recipient_jid = match CanonicalJid::parse_bare(&recipient.jid) {
        Ok(jid) => jid,
        Err(error) => {
            record_mix_post_commit_failure(
                context,
                channel_jid,
                &recipient.jid,
                "invalid persisted recipient JID",
                &error,
            );
            if durable {
                return Err(permanent_mix_delivery_error(
                    "invalid-recipient",
                    error.to_string(),
                ));
            }
            return Ok(ChannelStanzaDeliveryOutcome::CompletedByClaimingWorker);
        }
    };
    let domain = recipient_jid.domainpart();
    let authority = match durable_source {
        Some(source) => Some(resolve_recipient_authority(context, source, &recipient_jid).await?),
        None => None,
    };
    if same_jid_domain(domain, context.local_domain()) {
        let Some(username) = recipient_jid.localpart() else {
            return Ok(ChannelStanzaDeliveryOutcome::CompletedByClaimingWorker);
        };
        if let Some(delivery_id) = durable_delivery_id {
            tracing::debug!(delivery_id = %delivery_id, "MIX durable delivery resolving local account");
        }
        let user = match database_lane {
            ChannelStanzaDatabaseLane::LiveIngress => {
                context.service().find_enabled_user(username).await
            }
            ChannelStanzaDatabaseLane::DurableOutbox => {
                context.service().outbox_find_enabled_user(username).await
            }
        };
        let user = match user {
            Ok(user) => user,
            Err(error) => {
                record_mix_post_commit_failure(
                    context,
                    channel_jid,
                    &recipient.jid,
                    "local account lookup",
                    &error,
                );
                if durable {
                    return Err(error);
                }
                return Ok(ChannelStanzaDeliveryOutcome::CompletedByClaimingWorker);
            }
        };
        let Some(user) = user else {
            if durable {
                return Err(permanent_mix_delivery_error(
                    "account-unavailable",
                    "local MIX recipient no longer exists or is disabled",
                ));
            }
            return Ok(ChannelStanzaDeliveryOutcome::CompletedByClaimingWorker);
        };
        check_route_account(authority.as_ref(), user.id)?;
        // `recipient` is an immutable MIX Core participant/subscription
        // snapshot captured by the channel mutation transaction.  XEP-0405
        // PAM is only an optional account-side roster projection; requiring a
        // PAM row here silently dropped every event for a valid direct Core
        // join.  Account blocking remains a live, fail-closed privacy check.
        if let Some(delivery_id) = durable_delivery_id {
            tracing::debug!(delivery_id = %delivery_id, "MIX durable delivery evaluating recipient block policy");
        }
        let mut policies = vec![RoomDeliveryPolicyQuery {
            route: RoomPolicyRoute {
                account_id: user.id,
                auth_generation: None,
                subject: RoomPolicySubject::AccountDefault,
            },
            visible_peer: channel_jid,
            real_peer: None,
            kind: None,
            recipient_jid: &recipient.jid,
        }];
        // XEP-0191 is about people as well: what a blocked person sends must
        // not arrive through a channel. The stanza shows the channel or a
        // participant id, so the block list is compared with the real address.
        if let Some(sender) = claimed_sender(authority.as_ref()).or(sender) {
            policies.push(RoomDeliveryPolicyQuery {
                real_peer: Some(sender),
                ..policies[0]
            });
        }
        let (decision, sender_decision) = match context
            .read_channel_delivery_policies(&policies, database_lane)
            .await
        {
            Ok(decisions) if decisions.len() == policies.len() => {
                (decisions[0], decisions[policies.len() - 1])
            }
            result => {
                let error = result
                    .err()
                    .unwrap_or_else(|| anyhow::anyhow!("incomplete MIX account policy"));
                record_mix_post_commit_failure(
                    context,
                    channel_jid,
                    &recipient.jid,
                    "blocking lookup",
                    &error,
                );
                if durable {
                    return Err(error);
                }
                return Ok(ChannelStanzaDeliveryOutcome::CompletedByClaimingWorker);
            }
        };
        if !decision.allows() {
            if durable {
                let (code, detail) = if decision == RoomDeliveryDecision::StaleRoute {
                    (
                        "account-unavailable",
                        "local MIX recipient no longer exists or is disabled",
                    )
                } else {
                    (
                        "policy-cancelled",
                        "recipient currently blocks this MIX channel",
                    )
                };
                return Err(permanent_mix_delivery_error(code, detail));
            }
            return Ok(ChannelStanzaDeliveryOutcome::CompletedByClaimingWorker);
        }
        if !sender_decision.allows() {
            // The recipient wants nothing from this sender. That is settled,
            // not failed: a dead letter for every message would raise an alarm
            // and push the real failures out of the journal. Nobody is told,
            // because an answer would reveal the block or, in a channel with
            // hidden addresses, who the sender is.
            return Ok(ChannelStanzaDeliveryOutcome::CompletedByClaimingWorker);
        }
        if archive {
            if let Some(delivery_id) = durable_delivery_id {
                tracing::debug!(delivery_id = %delivery_id, "MIX durable delivery writing personal archive projection");
            }
            let authoritative_stanza_id = authoritative_stanza_id
                .context("archived MIX delivery requires an authoritative stanza id")?;
            let archive_id = Uuid::new_v4();
            let client_stanza_id = authoritative_stanza_id.to_string();
            let admission = if let Some(owner) = observation {
                let request =
                    owner.archive_request(user.id, archive_id, Some(client_stanza_id.clone()))?;
                context
                    .service()
                    .outbox_archive_mix_message_once_observed(&request)
                    .await
                    .map(|result| match result {
                        mix_worker::ArchiveResult::Stored(id) => SourceArchiveAdmission::Stored(id),
                        mix_worker::ArchiveResult::Replay(id) => SourceArchiveAdmission::Replay(id),
                    })
            } else {
                match database_lane {
                    ChannelStanzaDatabaseLane::LiveIngress => {
                        context
                            .service()
                            .archive_mix_message_once(
                                archive_id,
                                user.id,
                                channel_jid,
                                authoritative_stanza_id,
                                &stanza,
                                encrypted,
                                Some(&client_stanza_id),
                            )
                            .await
                    }
                    ChannelStanzaDatabaseLane::DurableOutbox => {
                        context
                            .service()
                            .outbox_archive_mix_message_once(
                                archive_id,
                                user.id,
                                channel_jid,
                                authoritative_stanza_id,
                                &stanza,
                                encrypted,
                                Some(&client_stanza_id),
                            )
                            .await
                    }
                }
            };
            match admission {
                Ok(SourceArchiveAdmission::Stored(_)) => {}
                // The archive projection may have committed immediately
                // before a crash.  A durable outbox retry must continue to
                // live routing; the authoritative stanza-id makes the
                // resulting at-least-once transport delivery deduplicable.
                Ok(SourceArchiveAdmission::Replay(_)) => {}
                Err(error) => {
                    record_mix_post_commit_failure(
                        context,
                        channel_jid,
                        &recipient.jid,
                        "personal MAM archive",
                        &error,
                    );
                    if durable {
                        return Err(error);
                    }
                    return Ok(ChannelStanzaDeliveryOutcome::CompletedByClaimingWorker);
                }
            }
        }
        let local_targets = context.session_entries_for(&recipient.jid);
        let mut local_targets = local_targets
            .into_iter()
            .filter_map(|(jid, session)| {
                let route = RoomPolicyLiveSession::room_policy_route(&session);
                (route.account_id == user.id
                    && check_route_account(authority.as_ref(), route.account_id).is_ok())
                .then_some((jid, session, route))
            })
            .collect::<Vec<_>>();
        if let Some((visible_peer, kind)) = channel_stanza_policy(&stanza) {
            let queries = local_targets
                .iter()
                .map(|(_, _, route)| RoomDeliveryPolicyQuery {
                    route: *route,
                    visible_peer: &visible_peer,
                    real_peer: Some(channel_jid),
                    kind: Some(kind),
                    recipient_jid: &recipient.jid,
                })
                .collect::<Vec<_>>();
            match context
                .read_channel_delivery_policies(&queries, database_lane)
                .await
            {
                Ok(decisions) if decisions.len() == queries.len() => {
                    drop(queries);
                    local_targets = local_targets
                        .into_iter()
                        .zip(decisions)
                        .filter_map(|(target, decision)| decision.allows().then_some(target))
                        .collect();
                }
                result => {
                    let error = result
                        .err()
                        .unwrap_or_else(|| anyhow::anyhow!("incomplete MIX delivery policy"));
                    record_mix_post_commit_failure(
                        context,
                        channel_jid,
                        &recipient.jid,
                        "room delivery policy",
                        &error,
                    );
                    if durable {
                        return Err(error);
                    }
                    local_targets.clear();
                }
            }
        }
        // One leased recipient row may cross exactly one local transport.
        // Sorting makes the choice deterministic across the hash-map-backed
        // live-route registry; a source transferred to SM/BOSH or written to
        // a socket must never also be queued to a second resource.
        local_targets.sort_unstable_by(|(left, _, _), (right, _, _)| left.cmp(right));
        if let Some(delivery_id) = durable_delivery_id {
            tracing::debug!(delivery_id = %delivery_id, target_count = local_targets.len(), "MIX durable delivery evaluating local sessions");
        }
        let mut had_deliverable_target = false;
        let mut had_unknown_target = false;
        let mut had_route_target = !local_targets.is_empty();
        let mut cluster_delivery_failed = false;
        let mut accepted = false;
        let mut transferred_to_recoverable_transport = false;
        for (jid, session, sampled) in &local_targets {
            if !context.channel_policy_route_is_current(jid, *sampled) {
                continue;
            }
            match context.session_mix_capability(jid) {
                MixSessionCapability::Supported => {
                    had_deliverable_target = true;
                    if durable {
                        let source = durable_source.expect("durable source was validated above");
                        let result = if let Some(owner) = observation {
                            let request = owner.local_request(jid.clone())?;
                            try_send_local_durable_mix_observed(
                                session.sender(),
                                session.disconnect(),
                                &request,
                            )
                            .await
                        } else {
                            try_send_local_durable_mix(
                                session.sender(),
                                session.disconnect(),
                                stanza.clone(),
                                source,
                            )
                            .await
                        };
                        match result {
                            Ok(
                                northstar_delivery_core::MixTransportCompletion::SocketFenced {
                                    ..
                                }
                                | northstar_delivery_core::MixTransportCompletion::SmPersisted {
                                    ..
                                }
                                | northstar_delivery_core::MixTransportCompletion::BoshPersisted {
                                    ..
                                },
                            ) => {
                                accepted = true;
                                transferred_to_recoverable_transport = true;
                                break;
                            }
                            Err(error) => {
                                record_mix_post_commit_failure(
                                    context,
                                    channel_jid,
                                    jid,
                                    "local session durable transport hand-off",
                                    &error,
                                );
                            }
                        }
                    } else if let Err(error) = session.sender().try_send(stanza.clone()) {
                        record_mix_post_commit_failure(
                            context,
                            channel_jid,
                            jid,
                            "local session queue",
                            &error,
                        );
                    }
                }
                MixSessionCapability::Unsupported => {}
                MixSessionCapability::Unknown => had_unknown_target = true,
            }
        }
        if durable && transferred_to_recoverable_transport {
            return Ok(ChannelStanzaDeliveryOutcome::TransferredToRecoverableTransport);
        }
        if durable && accepted {
            return Ok(ChannelStanzaDeliveryOutcome::CompletedByClaimingWorker);
        }
        if let Some(delivery_id) = durable_delivery_id {
            tracing::debug!(delivery_id = %delivery_id, "MIX durable delivery resolving cluster authorities");
        }
        let nodes = match database_lane {
            ChannelStanzaDatabaseLane::LiveIngress => context.lookup_nodes(&recipient.jid).await,
            ChannelStanzaDatabaseLane::DurableOutbox => {
                context.outbox_lookup_cluster_nodes(&recipient.jid).await
            }
        };
        let nodes = match nodes {
            Ok(nodes) => nodes,
            Err(error) => {
                record_mix_post_commit_failure(
                    context,
                    channel_jid,
                    &recipient.jid,
                    "cluster recipient lookup",
                    &error,
                );
                if durable {
                    return Err(error);
                }
                return Ok(ChannelStanzaDeliveryOutcome::CompletedByClaimingWorker);
            }
        };
        for node_id in nodes {
            had_route_target = true;
            let result = if let Some(owner) = observation {
                let request = owner.cluster_request(node_id.clone())?;
                send_claimed_cluster_mix(context, &request).await
            } else {
                context
                    .send_cluster_mix(&node_id, &recipient.jid, &stanza, durable_source)
                    .await
            };
            match result {
                Ok(receipt) => {
                    if receipt.acknowledged {
                        // A v13 peer returns a typed hand-off only after
                        // the source moved to its socket/SM/BOSH owner.
                        // The original worker must then stop using its
                        // old lease instead of deleting it or retrying it.
                        if durable && receipt.mix_handoff.is_some() {
                            accepted = true;
                            transferred_to_recoverable_transport = true;
                            break;
                        } else {
                            accepted |= receipt.delivered;
                        }
                        had_deliverable_target |= receipt.mix_supported > 0;
                        had_unknown_target |= receipt.mix_unknown > 0;
                    } else {
                        cluster_delivery_failed = true;
                    }
                }
                Err(error) => {
                    cluster_delivery_failed = true;
                    record_mix_post_commit_failure(
                        context,
                        channel_jid,
                        &recipient.jid,
                        "cluster queue",
                        &error,
                    );
                }
            }
        }
        // A remote v13 receipt names a durable boundary reached with the
        // rotated source lease. The originating claimant must stop here: the
        // original token is invalid and neither acknowledgement nor retry may
        // race the remote socket/SM/BOSH owner.
        if durable && transferred_to_recoverable_transport {
            return Ok(ChannelStanzaDeliveryOutcome::TransferredToRecoverableTransport);
        }
        if durable {
            let availability = if had_deliverable_target {
                DurableMixRouteAvailability::Deliverable
            } else if had_unknown_target {
                DurableMixRouteAvailability::UnknownCapability
            } else if had_route_target {
                DurableMixRouteAvailability::Unsupported
            } else {
                DurableMixRouteAvailability::NoTarget
            };
            match classify_durable_mix_route(
                archive,
                accepted,
                availability,
                cluster_delivery_failed,
            ) {
                DurableMixRouteDisposition::Accepted => {}
                // A route may become eligible after the recipient connects or
                // finishes XEP-0115 verification.  Keep the ordered durable
                // row; expiry is the terminal boundary, never an arbitrary
                // capability-discovery age.
                DurableMixRouteDisposition::Park => {
                    return Err(MixDeliveryRoutePending.into());
                }
                DurableMixRouteDisposition::RetryCluster => {
                    anyhow::bail!("cluster MIX capability delivery failed");
                }
                DurableMixRouteDisposition::RetryDeliverable => {
                    anyhow::bail!("no online MIX resource accepted durable delivery");
                }
            }
        }
    } else if !context.federation_domain_allowed(domain) {
        if durable {
            return Err(permanent_mix_delivery_error(
                "policy-cancelled",
                "recipient federation domain is no longer allowed",
            ));
        }
    } else {
        if let Some(delivery_id) = durable_delivery_id {
            tracing::debug!(delivery_id = %delivery_id, target_domain = domain, "MIX durable delivery admitting federation outbox projection");
        }
        // A channel copy carries the channel's archive id: keep it.
        let admission = FederationAdmission::preassigned(domain, stanza);
        let outcome = match database_lane {
            ChannelStanzaDatabaseLane::LiveIngress => {
                context.federation_outbox().admit(admission).await
            }
            ChannelStanzaDatabaseLane::DurableOutbox => {
                context
                    .service()
                    .outbox_admit_federated_stanza(context.federation_outbox(), admission)
                    .await
            }
        };
        if let FederationAdmissionOutcome::Rejected(rejection) = outcome {
            record_mix_post_commit_failure(
                context,
                channel_jid,
                &recipient.jid,
                "federation queue rejected stanza",
                &rejection,
            );
            if durable {
                anyhow::bail!("federated MIX delivery was not admitted");
            }
        }
    }
    Ok(ChannelStanzaDeliveryOutcome::CompletedByClaimingWorker)
}

pub fn addressed_mix_delivery(template: &str, recipient: &str) -> Result<String> {
    let stanza = northstar_xml_builder::rewrite::set_to(template, recipient);
    let document = Document::parse(&stanza).context("invalid durable MIX stanza template")?;
    anyhow::ensure!(
        document.root_element().attribute("to") == Some(recipient),
        "durable MIX stanza could not be addressed"
    );
    Ok(stanza)
}

fn channel_stanza_policy(stanza: &str) -> Option<(String, PrivacyStanzaKind)> {
    let document = Document::parse(stanza).ok()?;
    let root = document.root_element();
    let kind = match root.tag_name().name() {
        "message" => PrivacyStanzaKind::Message,
        "presence" => PrivacyStanzaKind::PresenceIn,
        "iq" => PrivacyStanzaKind::Iq,
        _ => return None,
    };
    let peer = CanonicalJid::parse(root.attribute("from")?).ok()?;
    Some((peer.to_string(), kind))
}
