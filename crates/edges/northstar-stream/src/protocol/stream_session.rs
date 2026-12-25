//! The transports' view of a protocol session.

use super::{ProtocolSession, SessionHost};
use crate::auth_publication::OwnedPublication;
use crate::frame_execution::FrameFailure;
use crate::outbound::OutboundItem;
use crate::session::StreamSession;
use crate::transport::{Action, SessionTerminationSignals, TlsSessionEvidence};
use crate::transport_clock::Instant;
use northstar_xml_builder::stream::StreamErrorCondition;
use std::{future::Future, net::IpAddr, time::Duration};
use uuid::Uuid;

const RELEASE_TIMEOUT: Duration = Duration::from_secs(2);

/// Far more than a sender needs to use its place in the queue.
const UNSENT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

impl<H: SessionHost> ProtocolSession<H> {
    /// Give up what the offline replays of this connection still hold, now
    /// that they have stopped and nobody reads the transport's queue.
    async fn release_replays(&self) {
        let left = self.outbound.replay_record().take();
        if left.leases.is_empty() && left.pages.is_empty() {
            return;
        }
        let release = self.host.replay_service().release_leftovers(&left);
        match tokio::time::timeout(RELEASE_TIMEOUT, release).await {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => tracing::warn!(
                ?error,
                "offline messages of a closed connection stay claimed until the claim expires"
            ),
            Err(_) => tracing::warn!(
                "offline messages of a closed connection stay claimed: the database is slow"
            ),
        }
    }
}

impl<H: SessionHost> StreamSession for ProtocolSession<H> {
    fn connection_id(&self) -> Uuid {
        self.connection_id
    }

    fn peer_ip(&self) -> IpAddr {
        self.peer_ip
    }

    fn local_domain(&self) -> &str {
        ProtocolSession::local_domain(self)
    }

    fn is_stream_open(&self) -> bool {
        ProtocolSession::is_stream_open(self)
    }

    fn is_authenticated(&self) -> bool {
        ProtocolSession::is_authenticated(self)
    }

    fn sasl2_in_progress(&self) -> bool {
        self.sasl2_state.is_some()
    }

    fn unauthenticated_timed_out(&self, now: Instant) -> bool {
        ProtocolSession::unauthenticated_timed_out(self, now)
    }

    fn registration_deadline(&self) -> Option<Instant> {
        ProtocolSession::registration_deadline(self)
    }

    fn resource_bind_deadline(&self) -> Option<Instant> {
        ProtocolSession::resource_bind_deadline(self)
    }

    fn termination_signals(&self) -> SessionTerminationSignals {
        ProtocolSession::termination_signals(self)
    }

    fn features(&self) -> String {
        ProtocolSession::features(self)
    }

    fn capture_stream_from(&mut self, opening: &str) -> Result<(), StreamErrorCondition> {
        ProtocolSession::capture_stream_from(self, opening).map_err(|error| error.condition())
    }

    fn activate_tls(&mut self, evidence: TlsSessionEvidence) {
        ProtocolSession::activate_tls(self, evidence);
    }

    fn process_frame(
        &mut self,
        frame: &str,
    ) -> impl Future<Output = Result<Action, FrameFailure>> + Send {
        ProtocolSession::process_frame(self, frame)
    }

    fn publish_committed_authentication_and_route(
        &mut self,
        owner: OwnedPublication,
    ) -> impl Future<Output = bool> + Send {
        ProtocolSession::publish_committed_authentication_and_route(self, owner)
    }

    fn start_post_action_tasks(&mut self) {
        ProtocolSession::start_post_action_tasks(self);
    }

    fn csi_filter_outbound(&mut self, item: OutboundItem) -> Option<OutboundItem> {
        ProtocolSession::csi_filter_outbound(self, item)
    }

    fn record_outbound(&mut self, stanza: &str) -> impl Future<Output = anyhow::Result<()>> + Send {
        ProtocolSession::record_outbound(self, stanza)
    }

    fn record_replayed(&self) {
        ProtocolSession::record_replayed(self);
    }

    fn record_bosh_session_closed(&self) {
        ProtocolSession::record_bosh_session_closed(self);
    }

    fn record_backpressure_disconnect(&self) {
        ProtocolSession::record_backpressure_disconnect(self);
    }

    fn forbid_sm_resume(&mut self) {
        ProtocolSession::forbid_sm_resume(self);
    }

    fn has_sm_session(&self) -> bool {
        ProtocolSession::has_sm_session(self)
    }

    fn take_sm_ack_request(&mut self, now: Instant) -> Option<&'static str> {
        ProtocolSession::take_sm_ack_request(self, now)
    }

    fn sm_ack_requested_at(&self) -> Option<Instant> {
        ProtocolSession::sm_ack_requested_at(self)
    }

    fn sm_window_open(&self) -> bool {
        ProtocolSession::sm_window_open(self)
    }

    fn liveness_probe(&mut self, now: Instant) -> Option<String> {
        ProtocolSession::liveness_probe(self, now)
    }

    fn checkpoint_sm(&mut self) -> impl Future<Output = anyhow::Result<()>> + Send {
        ProtocolSession::checkpoint_sm(self)
    }

    fn take_checkpoint_reply(&mut self) -> Option<Action> {
        ProtocolSession::take_checkpoint_reply(self)
    }

    async fn keep_unsent(&mut self, queue: &mut tokio::sync::mpsc::Receiver<OutboundItem>) {
        queue.close();
        // A sender that has its place in the queue already still uses it.
        let everything = async {
            while let Some(mut item) = queue.recv().await {
                item.leave_queue();
                self.unsent.push(item);
            }
        };
        if tokio::time::timeout(UNSENT_TIMEOUT, everything)
            .await
            .is_err()
        {
            tracing::warn!(connection_id = %self.connection_id, "the queue of a connection that has ended stays in use");
            self.sm.resume_allowed = false;
        }
    }

    async fn finalize(&mut self) {
        ProtocolSession::finalize(self).await;
        self.release_replays().await;
    }
}
