//! The node's presence liveness worker (migration 0253, design
//! `cluster-reliability.zh-TW.md` 4.6). Every 60 seconds it asks which of
//! the contacts its local resources last saw available on other nodes
//! still hold a session lease, and sends an unavailable presence for a
//! contact missing two rounds in a row.

use anyhow::Result;
use dashmap::DashMap;
use northstar_runtime::workers::WorkerHeartbeat;
use northstar_session_application::session_liveness::{
    SessionLivenessRepository, SESSION_LIVENESS_BATCH,
};
use northstar_stream::local_routes::session::OnlineSession;
use northstar_telemetry::cluster_reliability_counters::{record, ReliabilityCounter};
use northstar_xml_builder::XmlElement;
use std::collections::{BTreeSet, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub const PRESENCE_LIVENESS_INTERVAL: Duration = Duration::from_secs(60);

pub struct ClusterPresenceLivenessContext<R> {
    pub sessions: Arc<DashMap<String, OnlineSession>>,
    pub repository: R,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PresenceLivenessRound {
    pub contacts: usize,
    pub cleared: usize,
}

fn synthesized_unavailable(contact: &str, resource: &str) -> String {
    XmlElement::namespaced("presence", "jabber:client")
        .attr("from", contact)
        .attr("to", resource)
        .attr("type", "unavailable")
        .finish()
}

pub async fn liveness_round<R: SessionLivenessRepository>(
    context: &ClusterPresenceLivenessContext<R>,
) -> Result<PresenceLivenessRound> {
    let resources: Vec<(String, OnlineSession, Vec<String>)> = context
        .sessions
        .iter()
        .filter(|entry| {
            let session = entry.value();
            session.routable.load(Ordering::Acquire)
                && session.lifecycle.load(Ordering::Acquire) == 0
                && !session.disconnect.is_cancelled()
                && !session.remote_presence.is_empty()
        })
        .map(|entry| {
            let session = entry.value().clone();
            let contacts = session.remote_presence.contacts();
            (entry.key().clone(), session, contacts)
        })
        .collect();
    let contacts: Vec<String> = resources
        .iter()
        .flat_map(|(_, _, contacts)| contacts.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut round = PresenceLivenessRound {
        contacts: contacts.len(),
        ..PresenceLivenessRound::default()
    };
    let mut alive = HashSet::new();
    for batch in contacts.chunks(SESSION_LIVENESS_BATCH) {
        alive.extend(context.repository.alive_full_jids(batch).await?);
    }
    for (full_jid, session, checked) in resources {
        for contact in session.remote_presence.observe(&checked, &alive) {
            if session
                .sender
                .try_send(synthesized_unavailable(&contact, &full_jid))
                .is_ok()
            {
                round.cleared += 1;
            }
        }
    }
    Ok(round)
}

pub async fn run<R>(
    context: Arc<ClusterPresenceLivenessContext<R>>,
    cancel: CancellationToken,
    heartbeat: WorkerHeartbeat,
) -> Result<()>
where
    R: SessionLivenessRepository + 'static,
{
    let mut interval = tokio::time::interval(PRESENCE_LIVENESS_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            _ = interval.tick() => {}
        }
        let outcome = tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            outcome = liveness_round(&context) => outcome,
        };
        match outcome {
            Ok(round) => {
                record(
                    ReliabilityCounter::GhostPresenceCleared,
                    round.cleared as u64,
                );
                if round.cleared > 0 {
                    tracing::info!(
                        cleared = round.cleared,
                        "presence liveness cleared contacts without a session"
                    );
                }
                heartbeat.ok();
            }
            Err(error) => {
                tracing::warn!(?error, "presence liveness round failed");
                heartbeat.error(&error);
            }
        }
    }
}
