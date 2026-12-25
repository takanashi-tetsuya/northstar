//! Offline messages for a local resource that has already replayed its queue: the second look after a message was
//! stored, and the watch for messages that returned to the queue (`stream::replay`).

use crate::node::ServerNode;
use northstar_cluster::{ClusterAdmission, DirectPostCommitMode};
use northstar_session_application::{post_actions::PostActionTelemetry, replay::ReplayService};
use northstar_session_postgres::replay_repository::PostgresReplayRepository;
use northstar_stream::{
    local_routes::session_table::LocalSessionTable,
    replay::{offer_waiting_messages, StoredMessageOffer},
};
use northstar_telemetry::metrics::Metrics;
use std::sync::Arc;

/// Whether this node may replay on its own account. A cluster records a wake with the row for its other nodes; while it
/// is degraded, only that wake may start a replay.
fn may_offer(admission: &ClusterAdmission) -> bool {
    admission.direct_mode() == DirectPostCommitMode::Live
}

fn stored_message_offer<'a>(
    sessions: &'a LocalSessionTable,
    replay: &'a ReplayService<PostgresReplayRepository>,
    metrics: &'a Metrics,
) -> StoredMessageOffer<'a, PostgresReplayRepository> {
    StoredMessageOffer {
        sessions,
        replay,
        telemetry: PostActionTelemetry::new(
            &metrics.post_action_tasks_started_total,
            &metrics.post_action_tasks_completed_total,
            &metrics.post_action_tasks_panicked_total,
            &metrics.post_action_tasks_aborted_total,
            &metrics.post_action_capacity_rejections_total,
        ),
    }
}

/// The capabilities of the watch for waiting messages.
pub(crate) struct WaitingMessageContext {
    admission: ClusterAdmission,
    sessions: LocalSessionTable,
    replay: ReplayService<PostgresReplayRepository>,
    metrics: Arc<Metrics>,
}

impl WaitingMessageContext {
    pub(crate) async fn offer(&self) -> anyhow::Result<usize> {
        if !may_offer(&self.admission) {
            return Ok(0);
        }
        offer_waiting_messages(&stored_message_offer(
            &self.sessions,
            &self.replay,
            &self.metrics,
        ))
        .await
    }
}

impl ServerNode {
    /// Offers the offline queue of `recipient_id` to a resource of this node that can take a message for `to`.
    pub(crate) fn offer_stored_message(&self, recipient_id: uuid::Uuid, to: &str) {
        if may_offer(&self.cluster.admission()) {
            stored_message_offer(
                self.session.live().sessions(),
                self.session.replay_service(),
                &self.metrics,
            )
            .offer(recipient_id, to);
        }
    }

    pub(crate) fn waiting_message_context(&self) -> WaitingMessageContext {
        WaitingMessageContext {
            admission: self.cluster.admission(),
            sessions: self.session.live().sessions().clone(),
            replay: self.session.replay_service().clone(),
            metrics: Arc::clone(&self.metrics),
        }
    }
}
