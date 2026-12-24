//! When the server asks the client what it has handled (XEP-0198 section 4).
//!
//! A client need not acknowledge on its own; many answer an `<r/>` and send nothing else. A stream
//! that never asks would keep every stanza it wrote: the queue reaches its limit and closes the
//! stream, and stored messages come again at the next login. The transport therefore asks after it
//! wrote something, with at most one request on the way, and stops taking further traffic off the
//! session's channel while half of the queue is unanswered.

use crate::protocol::{ProtocolSession, SessionHost};
use crate::transport_clock::Instant;

/// The request a stream waits for, and up to which stanza it last asked.
#[derive(Default)]
pub struct SmAckRequest {
    requested_at: Option<Instant>,
    requested_through: Option<u32>,
}

impl SmAckRequest {
    /// Whether to ask now. A client that answered without covering what it was asked about is
    /// asked again only after a further stanza, or two peers could trade `<r/>` and `<a/>` forever.
    fn begin(&mut self, outbound_h: u32, now: Instant) -> bool {
        self.requested_through != Some(outbound_h) && self.ask(outbound_h, now)
    }

    fn ask(&mut self, outbound_h: u32, now: Instant) -> bool {
        if self.requested_at.is_some() {
            return false;
        }
        self.requested_at = Some(now);
        self.requested_through = Some(outbound_h);
        true
    }

    /// The client sent an `<a/>`, asked or not.
    pub(super) fn answered(&mut self) {
        self.requested_at = None;
    }
}

impl<H: SessionHost> ProtocolSession<H> {
    pub(crate) fn take_sm_ack_request(&mut self, now: Instant) -> Option<&'static str> {
        (self.sm.enabled
            && !self.sm.unacked.is_empty()
            && self.sm.ack_request.begin(self.sm.outbound_h, now))
        .then(northstar_xep_0198::build_r)
    }

    pub(crate) fn sm_ack_requested_at(&self) -> Option<Instant> {
        self.sm
            .enabled
            .then_some(self.sm.ack_request.requested_at)
            .flatten()
    }

    /// Half of the queue stays free for the stanzas one request of the client causes, such as
    /// pages of an archive, because those cannot wait for its `<a/>`.
    pub(crate) fn sm_window_open(&self) -> bool {
        let buffer = &self.sm_runtime_policy.buffer;
        !self.sm.enabled
            || self.sm.unacked.is_empty()
            || (self.sm.unacked.len() < buffer.max_unacked_stanzas.div_ceil(2)
                && self
                    .sm
                    .unacked
                    .iter()
                    .map(|entry| entry.stanza.len())
                    .sum::<usize>()
                    < buffer.max_unacked_bytes.div_ceil(2))
    }

    /// A question every client answers, for one that has been silent for a while: an `<r/>`, or an
    /// XEP-0199 ping without stream management. Nothing while an `<r/>` waits for its answer.
    pub(crate) fn liveness_probe(&mut self, now: Instant) -> Option<String> {
        if self.sm.enabled {
            return self
                .sm
                .ack_request
                .ask(self.sm.outbound_h, now)
                .then(|| northstar_xep_0198::build_r().to_owned());
        }
        let full_jid = self.full_jid.as_deref()?;
        Some(
            northstar_xml_builder::XmlElement::new("iq")
                .attr("type", "get")
                .attr("id", format!("ping-{}", uuid::Uuid::new_v4()))
                .attr("from", self.local_domain())
                .attr("to", full_jid)
                .child(northstar_xml_builder::XmlElement::namespaced(
                    "ping",
                    northstar_xep_0199::NAMESPACE,
                ))
                .finish(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn one_request_is_on_the_way_and_a_partial_answer_does_not_loop() {
        let mut request = SmAckRequest::default();
        let now = Instant::now();
        assert!(request.begin(1, now));
        assert!(!request.begin(2, now + Duration::from_secs(1)));
        assert_eq!(request.requested_at, Some(now));
        request.answered();
        assert!(request.begin(2, now));
        request.answered();
        assert!(
            !request.begin(2, now),
            "the same stanzas are not asked twice"
        );
        assert!(request.begin(3, now));
    }
}
