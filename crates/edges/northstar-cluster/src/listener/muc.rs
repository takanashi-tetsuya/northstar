//! Wake committed room operations and apply MUC fan-out commands.

use super::*;
use crate::muc_private_outbox::PrivateDeliveryOutcome;
use crate::{
    listener_dispatch::ClusterListenerDispatch, muc_delivery_endpoints::ClusterMucDeliveryEndpoints,
};
use northstar_room_application::{
    muc_delivery::MucDeliveryRepository, muc_service::private_outbox::ClaimedPrivateDelivery,
};
use northstar_telemetry::cluster_reliability_counters::{record, ReliabilityCounter};

mod private_route;

pub(super) fn wake_muc_operation<A: ClusterAdapters>(
    dispatch: &ClusterListenerDispatch<A>,
    json: &serde_json::Value,
    target: &str,
    turn: &mut ListenerTurn,
) {
    let control_processed = &mut turn.control_processed;
    let valid = uuid::Uuid::parse_str(target).is_ok()
        && json["operation_id"]
            .as_str()
            .and_then(|value| uuid::Uuid::parse_str(value).ok())
            .is_some()
        && json["database_event_id"]
            .as_str()
            .and_then(|value| uuid::Uuid::parse_str(value).ok())
            .is_some()
        && json["event_sequence"]
            .as_i64()
            .is_some_and(|value| value >= 1);
    if valid {
        // This is deliberately the only side effect of the Redis
        // command. The worker re-reads the operation, exact audience
        // and payload digest from PostgreSQL before delivery.
        dispatch.wake_muc_outbox();
        *control_processed = Some(true);
    }
}

pub(super) async fn fan_out_muc_presence<A: ClusterAdapters>(
    muc_endpoints: &ClusterMucDeliveryEndpoints,
    muc_delivery: &ClusterMucDelivery<A>,
    json: &serde_json::Value,
    target: &str,
    turn: &mut ListenerTurn,
) {
    let delivered = &mut turn.delivered;
    if let Ok(occupant) = serde_json::from_value::<
        northstar_room_application::muc_service::SerializableMucOccupant,
    >(json["occupant"].clone())
    {
        let unavailable = json["unavailable"].as_bool().unwrap_or(false);
        let created = json["created"].as_bool().unwrap_or(false);
        let id = json["id"].as_str();
        let removal_status = json["removal_status"]
            .as_u64()
            .and_then(|value| u16::try_from(value).ok());
        let actor_nick = json["actor_nick"].as_str();
        let reason = json["reason"].as_str();
        for session in muc_endpoints.room_occupants(target) {
            let disclose = occupant.room_non_anonymous || session.role == "moderator";
            let self_presence = session.full_jid == occupant.full_jid;
            let presence = northstar_room_core::stanza::muc_presence_stanza_with_status(
                &occupant,
                &session.full_jid,
                unavailable,
                self_presence,
                created,
                id,
                disclose,
                removal_status,
                actor_nick,
                reason,
            );
            *delivered += usize::from(
                muc_delivery
                    .deliver_to_muc_occupant_from(
                        &session,
                        presence,
                        None,
                        Some(&occupant.full_jid),
                    )
                    .await,
            );
        }
    }
}

pub(super) async fn deliver_muc_private_stanza<A: ClusterAdapters>(
    muc_endpoints: &ClusterMucDeliveryEndpoints,
    muc_delivery: &ClusterMucDelivery<A>,
    json: &serde_json::Value,
    target: &str,
    stanza: &str,
    muc_senders: &[String],
    turn: &mut ListenerTurn,
) {
    let Some(address) = private_route::decode(json) else {
        return;
    };
    // An outbox delivery (0252) names an exact route and is acknowledged
    // once delivered or definitively dropped; a refused queue is retried.
    let outbox_id = match (&address, json.get("outbox_id")) {
        (_, None) => None,
        (private_route::PrivateRoute::Exact { .. }, Some(value)) => {
            let Some(id) = value.as_str().and_then(|id| uuid::Uuid::parse_str(id).ok()) else {
                return;
            };
            Some(id)
        }
        (private_route::PrivateRoute::Legacy(_), Some(_)) => return,
    };
    let outcome = deliver_private::<A>(
        muc_endpoints,
        muc_delivery,
        &address,
        target,
        stanza,
        muc_senders.get(1).map(String::as_str),
        outbox_id,
    )
    .await;
    if outcome == PrivateDeliveryOutcome::Delivered {
        turn.delivered += 1;
    }
    if let Some(id) = outbox_id {
        muc_endpoints.private_outbox.settle(id, outcome);
    }
}

/// Deliver an outbox row whose route is on this node, as the listener does
/// with the envelope of another node.
pub(crate) async fn deliver_private_row<A: ClusterAdapters>(
    muc_endpoints: &ClusterMucDeliveryEndpoints,
    muc_delivery: &ClusterMucDelivery<A>,
    row: &ClaimedPrivateDelivery,
) -> PrivateDeliveryOutcome {
    deliver_private::<A>(
        muc_endpoints,
        muc_delivery,
        &private_route::PrivateRoute::Exact {
            route: row.route.clone(),
            require_moderator: row.require_moderator,
        },
        &row.room_jid,
        &row.stanza,
        Some(&row.real_sender),
        Some(row.id),
    )
    .await
}

async fn deliver_private<A: ClusterAdapters>(
    muc_endpoints: &ClusterMucDeliveryEndpoints,
    muc_delivery: &ClusterMucDelivery<A>,
    address: &private_route::PrivateRoute<'_>,
    target: &str,
    stanza: &str,
    real_sender: Option<&str>,
    outbox_id: Option<uuid::Uuid>,
) -> PrivateDeliveryOutcome {
    use PrivateDeliveryOutcome::{Delivered, Dropped, Retry};
    if address.recipient(muc_endpoints, target).is_none() {
        return Dropped;
    }
    if let Some(route) = address.required_moderator() {
        let Ok(room) = northstar_xmpp_types::jid::CanonicalJid::parse_bare(target) else {
            return Dropped;
        };
        let Some(localpart) = room.localpart() else {
            return Dropped;
        };
        match muc_delivery
            .repository
            .current_muc_moderators(localpart, std::slice::from_ref(route))
            .await
        {
            Ok(moderators) if address.role_allows(&moderators) => {}
            Ok(_) => return Dropped,
            Err(_) => return Retry,
        }
    }
    // Re-read the exact route after the await.
    let Some(session) = address.recipient(muc_endpoints, target) else {
        return Dropped;
    };
    if let Some(id) = outbox_id {
        if muc_endpoints
            .private_outbox
            .already_delivered(session.connection_id, id)
        {
            record(ReliabilityCounter::PrivateDuplicatesDropped, 1);
            return Dropped;
        }
    }
    let delivery = set_to(stanza, &session.full_jid);
    if !muc_delivery
        .deliver_to_muc_occupant_from(&session, delivery, None, real_sender)
        .await
    {
        return Retry;
    }
    if let Some(id) = outbox_id {
        muc_endpoints
            .private_outbox
            .remember_delivered(session.connection_id, id);
    }
    Delivered
}

pub(super) async fn broadcast_muc_stanza<A: ClusterAdapters>(
    muc_endpoints: &ClusterMucDeliveryEndpoints,
    muc_delivery: &ClusterMucDelivery<A>,
    json: &serde_json::Value,
    target: &str,
    stanza: &str,
    muc_senders: &[String],
    turn: &mut ListenerTurn,
) {
    let delivered = &mut turn.delivered;
    let audience = match super::envelope::decode_muc_broadcast_audience(json) {
        Ok(audience) => audience,
        Err(error) => {
            tracing::warn!(room = target, ?error, "invalid MUC broadcast envelope");
            return;
        }
    };
    // Only an exact-route broadcast can carry a room sequence (0250).
    let groupchat = audience
        .as_ref()
        .and_then(|_| json.get("groupchat"))
        .and_then(|value| {
            serde_json::from_value::<northstar_room_application::muc_service::GroupchatSequence>(
                value.clone(),
            )
            .ok()
        })
        .filter(|groupchat| groupchat.sequence >= 1);
    let sessions = broadcast_recipients(muc_endpoints, target, audience.as_deref());
    for session in sessions {
        let session = if audience.is_some() {
            use northstar_room_core::occupancy::LocalMucOccupantIdentity;
            use northstar_stream::local_routes::muc_table::with_local_muc_occupant_exact;
            let Some(current) = with_local_muc_occupant_exact(
                &muc_endpoints.occupants,
                LocalMucOccupantIdentity {
                    room_jid: target,
                    nick: &session.nick,
                    full_jid: &session.full_jid,
                    connection_id: session.connection_id,
                    cluster_epoch: session.cluster_epoch,
                },
                |current| current.clone(),
            ) else {
                continue;
            };
            current
        } else {
            session
        };
        if let Some(groupchat) = groupchat {
            let admission = muc_endpoints.groupchat.admit(
                northstar_room_core::occupancy::LocalMucOccupantIdentity {
                    room_jid: target,
                    nick: &session.nick,
                    full_jid: &session.full_jid,
                    connection_id: session.connection_id,
                    cluster_epoch: session.cluster_epoch,
                },
                groupchat.room_id,
                groupchat.sequence,
            );
            if !admission.deliver() {
                // The repair already delivered it; count it as handled.
                *delivered += 1;
                continue;
            }
        }
        let delivery = set_to(stanza, &session.full_jid);
        *delivered += usize::from(
            muc_delivery
                .deliver_to_muc_occupant_from(
                    &session,
                    delivery,
                    None,
                    muc_senders.get(1).map(String::as_str),
                )
                .await,
        );
    }
}

fn broadcast_recipients(
    endpoints: &ClusterMucDeliveryEndpoints,
    room_jid: &str,
    audience: Option<&[northstar_room_core::occupancy::MucOccupantRoute]>,
) -> Vec<northstar_stream::local_routes::muc::MucOccupant> {
    use northstar_stream::local_routes::muc_table::with_local_muc_occupant_exact;
    match audience {
        Some(audience) => audience
            .iter()
            .filter_map(|route| {
                with_local_muc_occupant_exact(
                    &endpoints.occupants,
                    route.identity(room_jid),
                    |current| current.clone(),
                )
            })
            .collect(),
        None => endpoints.room_occupants(room_jid),
    }
}

#[cfg(test)]
mod broadcast_tests;
