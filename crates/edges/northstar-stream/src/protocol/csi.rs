use super::{Action, ProtocolSession};
use crate::outbound::{PresenceDelivery, SmUnackedStanza};
use crate::protocol::SessionHost;
use northstar_xep_0352::policy::{PresenceEpoch, PresenceScope};
use northstar_xep_0352::{
    classify_stanza, CoalescingKey, CsiIndication, CsiPolicyConfig, CsiStateMachine, DeferredQueue,
    DeliveryAction, EnqueueResult, OverflowDecision, StanzaMetadata,
};
use northstar_xml_builder::stream::StreamErrorCondition;
use std::sync::atomic::{AtomicU64, Ordering};

static CSI_EVICTIONS: AtomicU64 = AtomicU64::new(0);

pub(super) struct CsiSubstate {
    state: CsiStateMachine,
    deferred: DeferredQueue<crate::outbound::OutboundItem>,
}

impl Default for CsiSubstate {
    fn default() -> Self {
        Self {
            state: CsiStateMachine::new(),
            deferred: default_queue(),
        }
    }
}

impl<H: SessionHost> ProtocolSession<H> {
    pub(super) fn set_csi_active(&mut self, active: bool) {
        if active {
            self.csi.state.set_active();
        } else {
            self.csi.state.set_inactive();
        }
    }

    pub(crate) fn client_state(&mut self, indication: CsiIndication) -> Action {
        // XEP-0352 is advertised immediately after authentication, alongside
        // resource binding, so the state may be changed before binding.
        if self.authenticated.is_none() {
            return Action::Send(northstar_xml_builder::stream::stream_error(
                StreamErrorCondition::NotAuthorized,
            ));
        }
        self.csi.state.apply_indication(indication);
        if indication.is_inactive() {
            return Action::None;
        }
        Action::SendManyItems(self.csi.deferred.drain_all())
    }

    /// Applies the XEP-0352 policy to transient outbound traffic. Durable
    /// delivery and transport acknowledgement fences always bypass deferral.
    pub(crate) fn csi_filter_outbound(
        &mut self,
        item: crate::outbound::OutboundItem,
    ) -> Option<crate::outbound::OutboundItem> {
        if let Some(current) = item.snapshot_push_is_current() {
            return current.then_some(item);
        }
        if self.csi.state.is_active() {
            return Some(item);
        }
        defer_stanza(&mut self.csi.deferred, item)
    }

    /// The client of a suspended stream believes that it misses nothing, so
    /// what still waited for the transport joins the replay FIFO as if it had
    /// been written. `false` when it does not fit, or when something has not
    /// even found room in that queue: then the client has to start anew.
    ///
    /// A message with a source in the database is not taken: whoever owns it
    /// there delivers it again.
    pub(super) fn flush_unsent_into_sm(&mut self) -> bool {
        let mut complete = !self.outbound.is_backpressured();
        for item in std::mem::take(&mut self.unsent) {
            if item.is_recoverable() {
                continue;
            }
            if let Some(item) = self.csi_filter_outbound(item) {
                complete = complete && self.try_append_suspended_sm_stanza(item.stanza);
            }
        }
        complete = complete && self.flush_csi_deferred_into_sm();
        if !complete {
            tracing::warn!(
                connection_id = %self.connection_id,
                "an XEP-0198 stream cannot be resumed, because it had more to send than it may keep"
            );
        }
        complete
    }

    /// XEP-0352 only delays transient traffic while the client is inactive.
    /// When the stream is suspended for XEP-0198 resumption, the deferred
    /// items join the replay FIFO in their coalesced order, as if they had
    /// been written before the transport was lost, so a resumed client sees
    /// the latest presence instead of a stale one. They use the stanza, byte
    /// and memory budget of a recorded stanza; `false` when they do not fit.
    fn flush_csi_deferred_into_sm(&mut self) -> bool {
        self.csi
            .deferred
            .drain_all()
            .into_iter()
            .all(|item| self.try_append_suspended_sm_stanza(item.stanza))
    }

    fn try_append_suspended_sm_stanza(&mut self, stanza: String) -> bool {
        if !super::is_counted_stanza(&stanza) {
            return true;
        }
        let buffer = &self.sm_runtime_policy.buffer;
        let queued_bytes = self
            .sm
            .unacked
            .iter()
            .map(|entry| entry.stanza.len())
            .sum::<usize>()
            .saturating_add(stanza.len());
        if self.sm.unacked.len() >= buffer.max_unacked_stanzas
            || queued_bytes > buffer.max_unacked_bytes
        {
            return false;
        }
        let max_snapshot_bytes = buffer.max_snapshot_bytes;
        let Some(projected) = self
            .sm_resident_bytes()
            .and_then(|bytes| bytes.checked_add(std::mem::size_of::<SmUnackedStanza>()))
            .and_then(|bytes| bytes.checked_add(stanza.len()))
            .filter(|bytes| *bytes <= max_snapshot_bytes)
        else {
            return false;
        };
        if self
            .sm
            .capacity
            .as_ref()
            .is_none_or(|lease| lease.try_grow_to(projected).is_err())
        {
            return false;
        }
        self.sm.outbound_h = self.sm.outbound_h.wrapping_add(1);
        self.sm.unacked.push_back(SmUnackedStanza {
            stanza,
            source: None,
        });
        true
    }
}

fn defer_stanza(
    deferred: &mut DeferredQueue<crate::outbound::OutboundItem>,
    item: crate::outbound::OutboundItem,
) -> Option<crate::outbound::OutboundItem> {
    let metadata = StanzaMetadata {
        is_durable: item.durable_source.is_some(),
        has_transport_receipt: item.transport_receipt.is_some()
            || item.transport_write_receipt.is_some(),
        is_carbon: false,
        custom_bypass: false,
    };
    let key = match classify_stanza(&item.stanza, &metadata, deferred.config()) {
        DeliveryAction::Immediate => return Some(item),
        DeliveryAction::Discard => return None,
        DeliveryAction::Defer(CoalescingKey::Presence { from }) => {
            let scoped = match item.presence_delivery {
                Some(PresenceDelivery::Status { source_epoch }) => Some((
                    PresenceScope::Status,
                    source_epoch.map(PresenceEpoch::Local),
                )),
                Some(PresenceDelivery::RemoteStatus {
                    connection,
                    sequence,
                }) => Some((
                    PresenceScope::Status,
                    Some(PresenceEpoch::Remote {
                        connection: connection.as_u128(),
                        sequence,
                    }),
                )),
                Some(PresenceDelivery::ProbeReply) => Some((PresenceScope::ProbeReply, None)),
                Some(PresenceDelivery::Directed) => Some((PresenceScope::Directed, None)),
                None => None,
            };
            match scoped {
                Some((scope, source_epoch)) => CoalescingKey::ScopedPresence {
                    from,
                    scope,
                    source_epoch,
                },
                None => CoalescingKey::Presence { from },
            }
        }
        DeliveryAction::Defer(key) => key,
    };
    let byte_size = item.stanza.len();
    match deferred.enqueue(item, byte_size, Some(key)) {
        EnqueueResult::Enqueued { .. } | EnqueueResult::Discarded { .. } => None,
        EnqueueResult::Overflow {
            decision: OverflowDecision::EvictedOldest { evicted, .. },
        } => {
            let dropped = evicted.len() as u64;
            let total = CSI_EVICTIONS.fetch_add(dropped, Ordering::Relaxed) + dropped;
            tracing::warn!(
                dropped,
                total,
                "CSI deferred queue evicted outbound stanzas"
            );
            None
        }
        EnqueueResult::Overflow {
            decision: OverflowDecision::Disconnect { unhandled_item, .. },
        } => Some(unhandled_item),
        EnqueueResult::Overflow {
            decision: OverflowDecision::Reject { rejected_item },
        } => Some(rejected_item),
        EnqueueResult::Overflow {
            decision: OverflowDecision::Persist { item_to_persist },
        } => Some(item_to_persist),
    }
}

pub(crate) fn valid_indication(root: roxmltree::Node<'_, '_>) -> bool {
    northstar_xep_0352::is_valid_indication_node(root)
}

pub(crate) fn default_queue() -> DeferredQueue<crate::outbound::OutboundItem> {
    DeferredQueue::new(CsiPolicyConfig::default())
}

#[cfg(test)]
mod tests {
    use super::{default_queue, defer_stanza, valid_indication};
    use crate::outbound::{DurableDelivery, OutboundItem};
    use roxmltree::Document;

    #[test]
    fn csi_indications_are_schema_empty() {
        for xml in [
            "<active xmlns='urn:xmpp:csi:0'/>",
            "<inactive xmlns='urn:xmpp:csi:0'></inactive>",
        ] {
            let document = Document::parse(xml).unwrap();
            assert!(valid_indication(document.root_element()), "{xml}");
        }
        for xml in [
            "<active xmlns='urn:xmpp:csi:0' id='unexpected'/>",
            "<inactive xmlns='urn:xmpp:csi:0'> </inactive>",
            "<active xmlns='urn:xmpp:csi:0'><child/></active>",
        ] {
            let document = Document::parse(xml).unwrap();
            assert!(!valid_indication(document.root_element()), "{xml}");
        }
    }

    #[test]
    fn inactive_queue_coalesces_chat_state_and_flushes_in_insertion_order() {
        let mut queue = default_queue();
        let presence = "<presence from='bob@example.test/Phone'><show>away</show></presence>";
        let composing = "<message from='bob@example.test/Phone' id='state-1'><composing xmlns='http://jabber.org/protocol/chatstates'/><no-store xmlns='urn:xmpp:hints'/><stanza-id xmlns='urn:xmpp:sid:0' id='server-1' by='alice@example.test'/></message>";
        let paused = "<message from='bob@example.test/Phone' id='state-2'><paused xmlns='http://jabber.org/protocol/chatstates'/><no-store xmlns='urn:xmpp:hints'/><stanza-id xmlns='urn:xmpp:sid:0' id='server-2' by='alice@example.test'/></message>";
        assert!(defer_stanza(&mut queue, OutboundItem::plain(presence.to_owned())).is_none());
        assert!(defer_stanza(&mut queue, OutboundItem::plain(composing.to_owned())).is_none());
        assert!(defer_stanza(&mut queue, OutboundItem::plain(paused.to_owned())).is_none());
        let flushed = queue.drain_all();
        assert_eq!(flushed.len(), 2);
        assert_eq!(flushed[0].stanza, presence);
        assert_eq!(flushed[1].stanza, paused);
        assert!(queue.is_empty());
        assert_eq!(queue.total_bytes(), 0);
    }

    #[test]
    fn durable_delivery_fence_bypasses_csi_defer_and_coalescing() {
        let mut queue = default_queue();
        let delivery = DurableDelivery {
            recipient_id: uuid::Uuid::from_u128(1),
            message_id: uuid::Uuid::from_u128(2),
            claim_id: None,
        };
        let item = OutboundItem::durable(
            "<message from='bob@example.test/Phone'><composing xmlns='http://jabber.org/protocol/chatstates'/></message>".to_owned(),
            delivery,
        );
        let forwarded = defer_stanza(&mut queue, item.clone())
            .expect("durable delivery must bypass CSI deferral");
        assert_eq!(forwarded.stanza, item.stanza);
        assert_eq!(forwarded.durable_source, item.durable_source);
        assert!(queue.is_empty());
    }

    #[test]
    fn shutdown_write_confirmation_bypasses_inactive_csi_without_faking_ownership() {
        let mut queue = default_queue();
        let (receipt, mut received) = tokio::sync::mpsc::unbounded_channel();
        let item = OutboundItem::with_transport_write_receipt(
            "<presence from='room@conference.example.test/Alice' type='unavailable'><x xmlns='http://jabber.org/protocol/muc#user'><status code='332'/></x></presence>".to_owned(),
            receipt,
        );
        let forwarded = defer_stanza(&mut queue, item)
            .expect("shutdown notification must bypass inactive CSI deferral");
        assert!(queue.is_empty());
        forwarded.confirm_transport_ownership();
        assert!(matches!(
            received.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        forwarded.confirm_transport_write();
        assert_eq!(received.try_recv(), Ok(()));
    }

    #[test]
    fn canonical_classifier_keeps_critical_messages_immediate() {
        let mut queue = default_queue();
        for stanza in [
            "<message from='a@example.test'><body>important</body><composing xmlns='http://jabber.org/protocol/chatstates'/></message>",
            "<message from='a@example.test'><received xmlns='urn:xmpp:receipts' id='1'/></message>",
            "<presence from='a@example.test' type='subscribe'/>",
        ] {
            assert!(defer_stanza(&mut queue, OutboundItem::plain(stanza.to_owned())).is_some());
        }
        assert!(queue.is_empty());
    }
}

#[cfg(test)]
mod presence_tests;
