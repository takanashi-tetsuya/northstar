use crate::roster::{roster_change_item_element, roster_push_xml};
use crate::{PostAcceptFailureTelemetry, RosterJournalReader, RosterSessionHost, SessionIdentity};
use anyhow::Result;
use northstar_roster_application::{RosterGetCommand, SystemRosterEvents};
use northstar_roster_core::{
    RosterActor, RosterAuthorization, RosterEventSource as _, RosterFlushBatch, RosterGap,
    RosterReadSnapshot, RosterSyncGate, RosterSyncPermit,
};
use northstar_stream::outbound::OutboundSender;
use northstar_stream::protocol::{ProtocolSession, SessionHost};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub(super) struct RosterSyncDrain<H> {
    host: Weak<H>,
    gate: Weak<RosterSyncGate>,
    outbound: OutboundSender,
    disconnect: CancellationToken,
    failure_telemetry: PostAcceptFailureTelemetry,
    actor: RosterActor,
    mix_annotations: Arc<AtomicBool>,
}

pub(super) fn prepare_roster_sync<H: SessionHost + RosterSessionHost>(
    session: &ProtocolSession<H>,
    permit: RosterSyncPermit,
    target: String,
) -> Result<Arc<RosterSyncDrain<H>>> {
    let Some(actor) = session
        .roster_actor()
        .filter(|actor| actor.full_jid == target)
    else {
        session.roster_sync.fail(permit);
        session.disconnect.cancel();
        anyhow::bail!("roster synchronization requires the bound actor");
    };
    let drain = Arc::new(RosterSyncDrain {
        host: Arc::downgrade(session.host()),
        gate: Arc::downgrade(&session.roster_sync),
        outbound: session.outbound.clone(),
        disconnect: session.disconnect.clone(),
        failure_telemetry: session.host().post_accept_failure_telemetry(),
        actor,
        mix_annotations: Arc::clone(&session.mix_roster_annotations),
    });
    let repair = Arc::clone(&drain);
    session
        .roster_sync
        .set_repair_scheduler(permit, move |permit| {
            let repair = Arc::clone(&repair);
            tokio::spawn(async move {
                if let Some(gate) = repair.gate.upgrade() {
                    repair
                        .drain(&gate, permit, gate.next_flush_batch(permit))
                        .await;
                }
            });
        });
    Ok(drain)
}

/// The pushes that bring a resumed stream up to `snapshot`: the changes since
/// the version it had received or, when the journal cannot prove them, every
/// current item. A client applies a push of an item it already has without
/// effect.
fn resumed_roster_pushes(actor: &RosterActor, snapshot: RosterReadSnapshot) -> Vec<String> {
    snapshot
        .changes
        .unwrap_or(snapshot.items)
        .into_iter()
        .map(|change| {
            let item = roster_change_item_element(&change, None);
            roster_push_xml(
                actor.bare_jid(),
                &actor.full_jid,
                change.version,
                item,
                SystemRosterEvents.new_protocol_id(),
            )
        })
        .collect()
}

impl<H: SessionHost + RosterSessionHost> RosterSyncDrain<H> {
    /// Completes the synchronization a resumed stream opened: reads what
    /// changed since `requested_version` and flushes it before live pushes.
    pub(super) async fn resume_roster_sync(
        &self,
        permit: RosterSyncPermit,
        requested_version: Option<i64>,
    ) {
        let (Some(gate), Some(host)) = (self.gate.upgrade(), self.host.upgrade()) else {
            return;
        };
        let read = host
            .roster_service()
            .execute_roster_get(RosterGetCommand {
                owner_id: self.actor.account_id,
                expected_auth_generation: self.actor.auth_generation,
                requested_version,
                annotations_requested: false,
            })
            .await;
        match read {
            Ok(RosterAuthorization::Authorized(snapshot)) => {
                let version = snapshot.version;
                let pushes = resumed_roster_pushes(&self.actor, snapshot);
                self.flush_roster_sync(permit, version, pushes).await;
            }
            Ok(RosterAuthorization::Unauthorized) => self.resync(&gate, permit),
            Err(error) => {
                tracing::warn!(?error, "could not read the roster of a resumed stream");
                self.resync(&gate, permit);
            }
        }
    }

    pub(super) async fn flush_roster_sync(
        &self,
        permit: RosterSyncPermit,
        snapshot_version: i64,
        initial_delta: Vec<String>,
    ) {
        let Some(gate) = self.gate.upgrade() else {
            return;
        };
        for stanza in initial_delta {
            if !self.enqueue(stanza).await {
                self.resync(&gate, permit);
                return;
            }
        }
        self.drain(&gate, permit, gate.start_flush(permit, snapshot_version))
            .await;
    }

    async fn drain(
        &self,
        gate: &RosterSyncGate,
        permit: RosterSyncPermit,
        mut batch: RosterFlushBatch,
    ) {
        loop {
            let pushes = match batch {
                RosterFlushBatch::Batch(pushes) => pushes,
                RosterFlushBatch::Repair(gap) => {
                    let proof = self.read_repair(gap).await;
                    let Some(pushes) = gate.repair_batch(permit, gap, proof) else {
                        self.resync(gate, permit);
                        return;
                    };
                    pushes
                }
                RosterFlushBatch::Complete
                | RosterFlushBatch::Failed
                | RosterFlushBatch::Superseded => return,
            };
            for (version, stanza) in pushes {
                if !self.enqueue(stanza).await || !gate.accept_flushed(permit, version) {
                    self.resync(gate, permit);
                    return;
                }
            }
            batch = gate.next_flush_batch(permit);
        }
    }

    async fn read_repair(&self, gap: RosterGap) -> Option<Vec<(i64, String)>> {
        gap.bounded_count()?;
        let host = self.host.upgrade()?;
        let owner = (self.actor.account_id, self.actor.auth_generation);
        let annotations = self.mix_annotations.load(Ordering::Acquire);
        let RosterReadSnapshot {
            changes,
            mix_participants,
            ..
        } = match RosterJournalReader::read_roster_gap(host.as_ref(), owner, gap, annotations).await
        {
            Ok(snapshot) => snapshot?,
            Err(error) => {
                tracing::warn!(?error, "could not read roster push gap");
                return None;
            }
        };
        Some(
            changes?
                .into_iter()
                .map(|change| {
                    let participant = mix_participants
                        .get(&change.contact_jid)
                        .map(String::as_str);
                    let item = roster_change_item_element(&change, participant);
                    // Gap repair runs detached from the session borrow, so
                    // it draws stanza IDs from the system event source.
                    let stanza = roster_push_xml(
                        self.actor.bare_jid(),
                        &self.actor.full_jid,
                        change.version,
                        item,
                        SystemRosterEvents.new_protocol_id(),
                    );
                    (change.version, stanza)
                })
                .collect(),
        )
    }

    async fn enqueue(&self, stanza: String) -> bool {
        let is_current = || {
            !self.disconnect.is_cancelled()
                && self.host.upgrade().is_some_and(|host| {
                    host.session_entries_for(&self.actor.full_jid)
                        .into_iter()
                        .any(|(_, current)| {
                            current.user_id == self.actor.account_id
                                && current.auth_generation == self.actor.auth_generation
                                && current.connection_id == self.actor.connection_id
                                && !current.disconnect.is_cancelled()
                                && current.roster_requested.load(Ordering::Acquire)
                        })
                })
        };
        matches!(
            tokio::time::timeout(
                Duration::from_secs(5),
                self.outbound
                    .send_if_current(stanza, is_current, std::future::ready(true)),
            )
            .await,
            Ok(Ok(true))
        )
    }

    fn resync(&self, gate: &RosterSyncGate, permit: RosterSyncPermit) {
        if gate.fail(permit) {
            self.outbound.disconnect_backpressured_transport();
            self.disconnect.cancel();
            self.failure_telemetry.record_failure();
            tracing::warn!(target = %self.actor.full_jid, "roster synchronization could not prove or deliver an ordered delta; forcing a full resync");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::resumed_roster_pushes;
    use northstar_roster_core::{RosterActor, RosterChange, RosterReadSnapshot};
    use std::collections::HashMap;
    use uuid::Uuid;

    fn change(version: i64, contact: &str, removed: bool) -> RosterChange {
        RosterChange {
            version,
            contact_jid: contact.to_owned(),
            display_name: None,
            subscription: (!removed).then(|| "both".to_owned()),
            ask: None,
            groups: vec![],
            approved: false,
            removed,
            owner_authority: None,
        }
    }

    fn pushed(snapshot: RosterReadSnapshot) -> Vec<(String, String, String)> {
        let actor = RosterActor {
            account_id: Uuid::from_u128(1),
            auth_generation: 1,
            connection_id: Uuid::from_u128(2),
            full_jid: "alice@example.test/phone".to_owned(),
        };
        resumed_roster_pushes(&actor, snapshot)
            .iter()
            .map(|stanza| {
                let document = roxmltree::Document::parse(stanza).unwrap();
                let iq = document.root_element();
                assert_eq!(iq.attribute("type"), Some("set"));
                assert_eq!(iq.attribute("to"), Some("alice@example.test/phone"));
                let query = iq.first_element_child().unwrap();
                let item = query.first_element_child().unwrap();
                let value = |name| item.attribute(name).unwrap_or_default().to_owned();
                let version = query.attribute("ver").unwrap().to_owned();
                (version, value("jid"), value("subscription"))
            })
            .collect()
    }

    #[test]
    fn a_resumed_stream_gets_the_changes_it_missed() {
        let entry = |version: &str, contact: &str, subscription: &str| {
            (version.into(), contact.into(), subscription.into())
        };
        let items = vec![change(9, "bob@example.test", false)];
        let missed = RosterReadSnapshot {
            version: 11,
            items: items.clone(),
            changes: Some(vec![
                change(10, "carol@example.test", true),
                change(11, "bob@example.test", false),
            ]),
            mix_participants: HashMap::new(),
        };
        assert_eq!(
            pushed(missed),
            [
                entry("10", "carol@example.test", "remove"),
                entry("11", "bob@example.test", "both"),
            ]
        );
        let unchanged = RosterReadSnapshot {
            version: 11,
            items: items.clone(),
            changes: Some(vec![]),
            mix_participants: HashMap::new(),
        };
        assert!(pushed(unchanged).is_empty());
        let unknown = RosterReadSnapshot {
            version: 11,
            items,
            changes: None,
            mix_participants: HashMap::new(),
        };
        assert_eq!(pushed(unknown), [entry("9", "bob@example.test", "both")]);
    }
}
