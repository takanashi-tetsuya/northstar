//! The node's roster and subscription reconcile worker (migration 0251,
//! design `cluster-reliability.zh-TW.md` 4.2). Every 30 seconds it reads,
//! for the accounts of its local resources, the durable roster version and
//! the summary of pending subscription requests at least 60 seconds old.
//! A roster cursor that stays behind for two rounds is repaired from the
//! journal through the resource's own gap repair; an available resource
//! whose aged requests changed since the last round replays them through
//! the pending replay, which skips what the resource already received.

use anyhow::Result;
use dashmap::DashMap;
use northstar_roster_application::reconcile::{
    RosterReconcileHead, RosterReconcileRepository, ROSTER_RECONCILE_BATCH,
};
use northstar_roster_core::RosterReconcile;
use northstar_runtime::workers::WorkerHeartbeat;
use northstar_session_application::post_actions::PostActionTelemetry;
use northstar_session_application::replay::{
    ReplayAuthorityRepository, ReplayRoute, ReplayService,
};
use northstar_stream::local_routes::session::OnlineSession;
use northstar_stream::replay;
use northstar_telemetry::cluster_reliability_counters::{record, ReliabilityCounter};
use northstar_telemetry::metrics::Metrics;
use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub const ROSTER_RECONCILE_INTERVAL: Duration = Duration::from_secs(30);
/// Subscription replays a round may run at once; the rest wait a round.
pub const MAX_CONCURRENT_SUBSCRIPTION_REPLAYS: usize = 8;

pub struct ClusterRosterReconcileContext<R, H> {
    pub sessions: Arc<DashMap<String, OnlineSession>>,
    pub replay: ReplayService<R>,
    pub repository: H,
    pub metrics: Arc<Metrics>,
    pub permits: Arc<Semaphore>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RosterReconcileRound {
    pub resources: usize,
    pub roster_repairs: usize,
    pub subscription_replays: usize,
}

fn telemetry(metrics: &Metrics) -> PostActionTelemetry<'_> {
    PostActionTelemetry::new(
        &metrics.post_action_tasks_started_total,
        &metrics.post_action_tasks_completed_total,
        &metrics.post_action_tasks_panicked_total,
        &metrics.post_action_tasks_aborted_total,
        &metrics.post_action_capacity_rejections_total,
    )
}

fn is_reconcilable(session: &OnlineSession) -> bool {
    session.routable.load(Ordering::Acquire)
        && session.lifecycle.load(Ordering::Acquire) == 0
        && !session.disconnect.is_cancelled()
        && (session.roster_requested.load(Ordering::Acquire)
            || session.available.load(Ordering::Acquire))
}

/// The exact resource, still available in the same epoch.
fn route_is_current(
    sessions: &DashMap<String, OnlineSession>,
    full_jid: &str,
    expected: &OnlineSession,
    expected_generation: u64,
) -> bool {
    sessions.get(full_jid).is_some_and(|current| {
        current.connection_id == expected.connection_id
            && Arc::ptr_eq(&current.route_incarnation, &expected.route_incarnation)
            && current.user_id == expected.user_id
            && current.auth_generation == expected.auth_generation
            && current.routable.load(Ordering::Acquire)
            && current.lifecycle.load(Ordering::Acquire) == 0
            && !current.disconnect.is_cancelled()
            && current.available.load(Ordering::Acquire)
            && current.availability_generation.load(Ordering::Acquire) == expected_generation
    })
}

/// One reconcile round over this node's local resources.
pub async fn reconcile_round<R, H>(
    context: &ClusterRosterReconcileContext<R, H>,
) -> Result<RosterReconcileRound>
where
    R: ReplayAuthorityRepository + Clone + Send + Sync + 'static,
    H: RosterReconcileRepository,
{
    let resources: Vec<(String, OnlineSession)> = context
        .sessions
        .iter()
        .filter(|entry| is_reconcilable(entry.value()))
        .map(|entry| (entry.key().clone(), entry.value().clone()))
        .collect();
    let mut round = RosterReconcileRound {
        resources: resources.len(),
        ..RosterReconcileRound::default()
    };
    if resources.is_empty() {
        return Ok(round);
    }
    let accounts: Vec<(Uuid, i64)> = resources
        .iter()
        .map(|(_, session)| (session.user_id, session.auth_generation))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut heads: HashMap<(Uuid, i64), RosterReconcileHead> = HashMap::new();
    for batch in accounts.chunks(ROSTER_RECONCILE_BATCH) {
        for head in context.repository.reconcile_heads(batch).await? {
            heads.insert((head.account_id, head.auth_generation), head);
        }
    }
    for (full_jid, session) in resources {
        let Some(head) = heads.get(&(session.user_id, session.auth_generation)) else {
            continue;
        };
        if session.roster_requested.load(Ordering::Acquire)
            && session.roster_sync.reconcile(head.roster_version) == RosterReconcile::Repairing
        {
            round.roster_repairs += 1;
        }
        if replay_aged_subscriptions(context, &full_jid, &session, head) {
            round.subscription_replays += 1;
        }
    }
    Ok(round)
}

fn replay_aged_subscriptions<R, H>(
    context: &ClusterRosterReconcileContext<R, H>,
    full_jid: &str,
    session: &OnlineSession,
    head: &RosterReconcileHead,
) -> bool
where
    R: ReplayAuthorityRepository + Clone + Send + Sync + 'static,
{
    let (Some(summary), Some(aged_before)) = (head.aged_summary(), head.aged_before()) else {
        return false;
    };
    if !session.available.load(Ordering::Acquire) {
        return false;
    }
    let generation = session.availability_generation.load(Ordering::Acquire);
    let Ok(permit) = Arc::clone(&context.permits).try_acquire_owned() else {
        return false;
    };
    if !session
        .pending_subscription_delivery
        .begin_reconcile(generation, summary)
    {
        return false;
    }
    let sessions = Arc::clone(&context.sessions);
    let route_key = full_jid.to_owned();
    let route = session.clone();
    let current_route =
        Arc::new(move || route_is_current(&sessions, &route_key, &route, generation));
    let target = replay::ReplayTarget::new(
        ReplayRoute {
            recipient_id: session.user_id,
            auth_generation: session.auth_generation.into(),
            connection_id: session.connection_id,
            full_jid: full_jid.to_owned(),
        },
        session.privacy_active.clone(),
        current_route,
    )
    .with_pending_route(session.clone());
    let service = context.replay.clone();
    let replay_session = session.clone();
    session
        .post_actions
        .defer_recovery(
            "cluster-subscription-reconcile",
            async move {
                let _permit = permit;
                replay::replay_aged_pending_subscriptions(
                    service,
                    replay_session.sender,
                    target,
                    replay_session.available,
                    replay_session.availability_generation,
                    generation,
                    aged_before,
                )
                .await;
            },
            &telemetry(&context.metrics),
        )
        .is_ok()
}

pub async fn run<R, H>(
    context: Arc<ClusterRosterReconcileContext<R, H>>,
    cancel: CancellationToken,
    heartbeat: WorkerHeartbeat,
) -> Result<()>
where
    R: ReplayAuthorityRepository + Clone + Send + Sync + 'static,
    H: RosterReconcileRepository + 'static,
{
    let mut interval = tokio::time::interval(ROSTER_RECONCILE_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            _ = interval.tick() => {}
        }
        let outcome = tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            outcome = reconcile_round(&context) => outcome,
        };
        match outcome {
            Ok(round) => {
                record(
                    ReliabilityCounter::RosterRepairs,
                    round.roster_repairs as u64,
                );
                record(
                    ReliabilityCounter::SubscriptionReplays,
                    round.subscription_replays as u64,
                );
                if round.roster_repairs + round.subscription_replays > 0 {
                    tracing::info!(
                        roster_repairs = round.roster_repairs,
                        subscription_replays = round.subscription_replays,
                        "roster reconcile repaired lagging resources"
                    );
                }
                heartbeat.ok();
            }
            Err(error) => {
                tracing::warn!(?error, "roster reconcile round failed");
                heartbeat.error(&error);
            }
        }
    }
}
