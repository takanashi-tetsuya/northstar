//! The node's PubSub deliveries outside a client request: due digests, the event outbox and the last-item replay on available presence.

use anyhow::Result;
use northstar_pubsub_application::service::subscription_event_children;
use northstar_pubsub_application::{
    PresenceReplayAdmission, PresenceReplayAdmissionOutcome, PresenceReplayAdmissionRequest,
    PubSubOutboxRepository, PubSubPresenceReplayQueryRepository, PubSubReplayDigestRepository,
    PubSubService,
};
use northstar_pubsub_core::{
    ClaimedPubSubOutboxDelivery, DuePubSubDigest, PepOutboxAuthorizationOutcome,
    PresenceReplayCandidate, PresenceReplayQuery, PubSubAddress, PubSubBareJid,
    PubSubOutboxDeliveryKind,
};
use northstar_telemetry::metrics::{DurationHistogram, DurationTimer};
use northstar_time::{DateTime, Utc};
use northstar_xml_builder::XmlElement;
use std::future::Future;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use std::time::Duration;
use uuid::Uuid;

use crate::notification_delivery::{RecipientServerRefused, RecipientWithoutSession};

/// The stanza routes a PubSub delivery outside a client request uses; the
/// composition root binds them to its local, cluster and federation routes.
pub trait PubSubDeliveryRoutes: Send + Sync + 'static {
    /// The PubSub service's JID.
    fn service_domain(&self) -> String;
    fn route_children(
        &self,
        recipient: &str,
        children: &str,
        show_values: Option<&[String]>,
        message_id: Uuid,
    ) -> impl Future<Output = Result<()>> + Send;
    fn route_service_message(
        &self,
        service: &str,
        recipient: &str,
        message: String,
    ) -> impl Future<Output = Result<()>> + Send;
    /// Routes one authorized PEP stanza from its owner's bare JID.
    fn route_pep_message(
        &self,
        sender_bare_jid: &str,
        recipient: &str,
        message: String,
        expected_recipient_account: Option<Uuid>,
    ) -> impl Future<Output = Result<()>> + Send;
}

/// PubSub outbox worker timing and last-successful-maintenance gauges.
pub struct PubSubOutboxTelemetry<'a> {
    pending_rows: &'a AtomicU64,
    pending_bytes: &'a AtomicU64,
    dead_letter_rows: &'a AtomicU64,
}

impl<'a> PubSubOutboxTelemetry<'a> {
    pub fn new(
        pending_rows: &'a AtomicU64,
        pending_bytes: &'a AtomicU64,
        dead_letter_rows: &'a AtomicU64,
    ) -> Self {
        Self {
            pending_rows,
            pending_bytes,
            dead_letter_rows,
        }
    }

    pub fn publish_snapshot(&self, pending_rows: i64, pending_bytes: i64, dead_letter_rows: i64) {
        let nonnegative = |value: i64| u64::try_from(value.max(0)).unwrap_or(u64::MAX);
        self.pending_rows
            .store(nonnegative(pending_rows), Ordering::Relaxed);
        self.pending_bytes
            .store(nonnegative(pending_bytes), Ordering::Relaxed);
        self.dead_letter_rows
            .store(nonnegative(dead_letter_rows), Ordering::Relaxed);
    }
}

/// Durable digest claims and their policy-checked delivery endpoint.
pub struct PubSubDigestWorkerContext<R, N> {
    service: PubSubService<R>,
    notification: N,
}

impl<R: PubSubOutboxRepository, N: PubSubDeliveryRoutes> PubSubDigestWorkerContext<R, N> {
    pub fn new(service: PubSubService<R>, notification: N) -> Self {
        Self {
            service,
            notification,
        }
    }

    pub fn notification(&self) -> &N {
        &self.notification
    }

    pub async fn claim_due(&self) -> Result<Vec<DuePubSubDigest>> {
        self.service.claim_due_pubsub_digests(1_000).await
    }

    pub async fn current_show_values(
        &self,
        node_id: Uuid,
        subscriber_jid: &str,
    ) -> Result<Option<Vec<String>>> {
        let now = self.service.time_sources().now();
        let subscription = self
            .service
            .outbox_get_subscription(node_id, subscriber_jid)
            .await?;
        Ok(subscription
            .filter(|subscription| subscription.deliver && subscription.is_active_at(now))
            .map(|subscription| subscription.show_values))
    }

    pub async fn release(&self, ids: &[Uuid]) -> Result<()> {
        self.service.release_pubsub_digests(ids).await
    }

    pub async fn acknowledge(&self, ids: &[Uuid]) -> Result<()> {
        self.service.acknowledge_pubsub_digests(ids).await
    }
}

/// How much longer than a stream can be resumed a local recipient without a
/// session may take to come back. A client that resumes its stream does not ask
/// again for what it missed, such as a changed device list, so an attempt has
/// to fall into the time after the resumption.
const RESUMPTION_MARGIN_SECONDS: u64 = 60;

/// Whether a failed delivery is given up because its local recipient stays
/// away. Later notifications for the recipient wait behind this one, and every
/// waiting row uses the publisher's share of the outbox. The age of the row
/// decides rather than its attempts, so that those behind it do not each wait
/// again. A recipient with a session keeps the retries.
fn recipient_stayed_away(
    error: &anyhow::Error,
    created_at: DateTime<Utc>,
    delivering_since: DateTime<Utc>,
    tolerance_seconds: i64,
    now: DateTime<Utc>,
) -> bool {
    error.is::<RecipientWithoutSession>()
        && seconds_waited(created_at, delivering_since, now) >= tolerance_seconds
}

/// How long a delivery has waited. The time before this server started does not
/// count, because nobody could be reached then.
fn seconds_waited(
    created_at: DateTime<Utc>,
    delivering_since: DateTime<Utc>,
    now: DateTime<Utc>,
) -> i64 {
    now.signed_duration_since(created_at.max(delivering_since))
        .num_seconds()
}

/// How long a delivery waits for room in the full queue to another server.
const FULL_QUEUE_SECONDS: i64 = 30;

/// Whether a failed delivery is given up because the recipient's server does
/// not get it. What is queued for a server that is gone fills its own queue;
/// waiting here as well, it would use up the share of the publisher.
fn server_stays_out_of_reach(
    error: &anyhow::Error,
    created_at: DateTime<Utc>,
    delivering_since: DateTime<Utc>,
    now: DateTime<Utc>,
) -> bool {
    match error.downcast_ref::<RecipientServerRefused>() {
        Some(RecipientServerRefused::Always) => true,
        Some(RecipientServerRefused::QueueFull) => {
            seconds_waited(created_at, delivering_since, now) >= FULL_QUEUE_SECONDS
        }
        None => false,
    }
}

/// Durable PubSub event delivery and its exact routing and metrics capabilities.
pub struct PubSubEventOutboxWorkerContext<R, N> {
    service: PubSubService<R>,
    notification: N,
    delivering_since: DateTime<Utc>,
    session_tolerance_seconds: i64,
    delivery_duration: Arc<DurationHistogram>,
    pending_rows: Arc<AtomicU64>,
    pending_bytes: Arc<AtomicU64>,
    dead_letter_rows: Arc<AtomicU64>,
}

impl<R: PubSubOutboxRepository, N: PubSubDeliveryRoutes> PubSubEventOutboxWorkerContext<R, N> {
    /// `resume_timeout_seconds` is how long a disconnected stream can be
    /// resumed.
    pub fn new(
        service: PubSubService<R>,
        notification: N,
        resume_timeout_seconds: u64,
        delivery_duration: Arc<DurationHistogram>,
        pending_rows: Arc<AtomicU64>,
        pending_bytes: Arc<AtomicU64>,
        dead_letter_rows: Arc<AtomicU64>,
    ) -> Self {
        Self {
            delivering_since: service.time_sources().now(),
            session_tolerance_seconds: i64::try_from(
                resume_timeout_seconds.saturating_add(RESUMPTION_MARGIN_SECONDS),
            )
            .unwrap_or(i64::MAX),
            service,
            notification,
            delivery_duration,
            pending_rows,
            pending_bytes,
            dead_letter_rows,
        }
    }

    pub fn start_delivery_timer(&self) -> DurationTimer<'_> {
        self.delivery_duration.start_timer()
    }

    pub async fn claim(&self) -> Result<Vec<ClaimedPubSubOutboxDelivery>> {
        self.service.claim_pubsub_outbox(256).await
    }

    pub async fn renew(&self, item: &ClaimedPubSubOutboxDelivery) -> Result<bool> {
        self.service
            .renew_pubsub_outbox_lease(item.delivery_id, item.lease_token)
            .await
    }

    pub async fn acknowledge(&self, item: &ClaimedPubSubOutboxDelivery) -> Result<bool> {
        self.service
            .acknowledge_pubsub_outbox(item.delivery_id, item.lease_token)
            .await
    }

    pub async fn dead_letter_integrity(
        &self,
        item: &ClaimedPubSubOutboxDelivery,
        error: &str,
    ) -> Result<()> {
        self.service
            .dead_letter_pubsub_outbox(
                item.delivery_id,
                item.lease_token,
                "payload-integrity",
                error,
            )
            .await?;
        Ok(())
    }

    /// Schedules another attempt, or drops the notification of a recipient that
    /// stayed away.
    pub async fn retry(
        &self,
        item: &ClaimedPubSubOutboxDelivery,
        error: &anyhow::Error,
    ) -> Result<()> {
        let now = self.service.time_sources().now();
        if recipient_stayed_away(
            error,
            item.created_at,
            self.delivering_since,
            self.session_tolerance_seconds,
            now,
        ) || server_stays_out_of_reach(error, item.created_at, self.delivering_since, now)
        {
            tracing::debug!(
                delivery_id = %item.delivery_id,
                event_id = %item.event_id,
                reason = %error,
                "dropping a PubSub notification that does not reach its recipient"
            );
            self.acknowledge(item).await?;
            return Ok(());
        }
        self.service
            .retry_pubsub_outbox(item, &error.to_string())
            .await?;
        Ok(())
    }

    pub async fn maintain(&self) -> Result<()> {
        self.service.expire_pubsub_outbox(1_000).await?;
        self.service.cleanup_pubsub_dead_letters(1_000).await?;
        self.service
            .cleanup_idle_pubsub_event_streams(1_000)
            .await?;
        let snapshot = self.service.pubsub_outbox_snapshot().await?;
        PubSubOutboxTelemetry::new(
            &self.pending_rows,
            &self.pending_bytes,
            &self.dead_letter_rows,
        )
        .publish_snapshot(
            snapshot.pending_rows,
            snapshot.pending_bytes,
            snapshot.dead_letter_rows,
        );
        Ok(())
    }

    pub async fn deliver(&self, item: &ClaimedPubSubOutboxDelivery) -> Result<()> {
        if !item.payload_binding_valid() {
            anyhow::bail!("PubSub outbox payload digest mismatch");
        }
        match item.delivery_kind {
            PubSubOutboxDeliveryKind::PubSubChildren => {
                self.notification
                    .route_children(
                        &item.recipient_jid,
                        &item.payload_xml,
                        item.show_values.as_deref(),
                        item.event_id,
                    )
                    .await
            }
            PubSubOutboxDeliveryKind::PubSubDigest => {
                self.service
                    .enqueue_pubsub_digest_snapshot(
                        item.delivery_id,
                        item.subscription_node_id.ok_or_else(|| {
                            anyhow::anyhow!("digest outbox row lacks subscription node")
                        })?,
                        &item.recipient_jid,
                        &item.payload_xml,
                        item.digest_frequency_ms
                            .ok_or_else(|| anyhow::anyhow!("digest outbox row lacks frequency"))?,
                        item.show_values.as_deref().unwrap_or(&[]),
                    )
                    .await
            }
            PubSubOutboxDeliveryKind::PubSubDirect => {
                self.notification
                    .route_service_message(
                        &self.notification.service_domain(),
                        &item.recipient_jid,
                        item.payload_xml.clone(),
                    )
                    .await
            }
            PubSubOutboxDeliveryKind::PepStanza => {
                match self.service.authorize_pep_outbox_delivery(item).await? {
                    PepOutboxAuthorizationOutcome::Deliver => {}
                    PepOutboxAuthorizationOutcome::Drop(reason) => {
                        tracing::warn!(
                            delivery_id = %item.delivery_id,
                            event_id = %item.event_id,
                            ?reason,
                            "ACK-dropping PEP outbox delivery after live authorization denial"
                        );
                        return Ok(());
                    }
                }
                let Some(subject) = item.pep_subject.as_ref() else {
                    // Authorization already fail-closes and counts every missing
                    // subject before it can return Deliver.
                    tracing::error!(
                        delivery_id = %item.delivery_id,
                        "ACK-dropping PEP outbox delivery without a structured subject"
                    );
                    return Ok(());
                };
                self.notification
                    .route_pep_message(
                        &subject.sender_bare_jid,
                        &item.recipient_jid,
                        item.payload_xml.clone(),
                        subject.recipient_account_id,
                    )
                    .await
            }
        }
    }
}

pub async fn deliver_due_pubsub_digests<R, N>(
    context: &PubSubDigestWorkerContext<R, N>,
) -> Result<usize>
where
    R: PubSubOutboxRepository,
    N: PubSubDeliveryRoutes,
{
    let digests = context.claim_due().await?;
    let count = digests.len();
    for digest in digests {
        let show_values = if let Some(snapshot) = digest.show_values.clone() {
            Some(snapshot)
        } else {
            context
                .current_show_values(digest.subscription_node_id, &digest.subscriber_jid)
                .await?
        };
        if let Some(show_values) = show_values {
            let mut batches = Vec::<(Vec<uuid::Uuid>, String)>::new();
            let mut batch_ids = Vec::new();
            let mut batch_xml = String::new();
            for (id, event) in digest.ids.into_iter().zip(digest.event_xml) {
                if !batch_xml.is_empty()
                    && batch_xml.len().saturating_add(event.len())
                        > northstar_xep_0060::MAX_PUBLISH_XML_BYTES
                {
                    batches.push((
                        std::mem::take(&mut batch_ids),
                        std::mem::take(&mut batch_xml),
                    ));
                }
                batch_ids.push(id);
                batch_xml.push_str(&event);
            }
            if !batch_ids.is_empty() {
                batches.push((batch_ids, batch_xml));
            }
            for index in 0..batches.len() {
                let (ids, children) = &batches[index];
                if let Err(error) = context
                    .notification()
                    .route_children(
                        &digest.subscriber_jid,
                        children,
                        Some(&show_values),
                        context.service.time_sources().new_uuid(),
                    )
                    .await
                {
                    let pending_ids = batches[index..]
                        .iter()
                        .flat_map(|(ids, _)| ids.iter().copied())
                        .collect::<Vec<_>>();
                    context.release(&pending_ids).await?;
                    return Err(error);
                }
                context.acknowledge(ids).await?;
            }
        } else {
            context.acknowledge(&digest.ids).await?;
        }
    }
    Ok(count)
}

pub fn start_pubsub_digest_delivery<R, N>(
    context: Arc<PubSubDigestWorkerContext<R, N>>,
    registry: Arc<northstar_runtime::workers::WorkerRegistry>,
    cancel: tokio_util::sync::CancellationToken,
) where
    R: PubSubOutboxRepository + 'static,
    N: PubSubDeliveryRoutes,
{
    registry.supervise(
        "pubsub-digest-delivery",
        northstar_runtime::workers::WorkerCriticality::Restartable,
        northstar_runtime::workers::WorkerMode::Continuous,
        Some(Duration::from_secs(5)),
        cancel,
        move |heartbeat| {
            let context = Arc::clone(&context);
            async move {
                let mut interval = tokio::time::interval(Duration::from_secs(1));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    interval.tick().await;
                    if let Err(error) = deliver_due_pubsub_digests(&context).await {
                        heartbeat.error(&error);
                        tracing::error!(
                            ?error,
                            "failed to deliver durable PubSub notification digest"
                        );
                    } else {
                        heartbeat.ok();
                    }
                }
            }
        },
    );
}

pub fn start_pubsub_event_outbox_delivery<R, N>(
    context: Arc<PubSubEventOutboxWorkerContext<R, N>>,
    registry: Arc<northstar_runtime::workers::WorkerRegistry>,
    cancel: tokio_util::sync::CancellationToken,
) where
    R: PubSubOutboxRepository + 'static,
    N: PubSubDeliveryRoutes,
{
    registry.supervise(
        "pubsub-event-outbox-delivery",
        northstar_runtime::workers::WorkerCriticality::Restartable,
        northstar_runtime::workers::WorkerMode::Continuous,
        Some(Duration::from_secs(30)),
        cancel.clone(),
        move |heartbeat| {
            let context = Arc::clone(&context);
            let cancel = cancel.clone();
            async move {
                let mut maintenance_ticks = 0_u32;
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => return Ok(()),
                        _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                    }
                    let claimed = context.claim().await?;
                    for item in claimed {
                        let _delivery_timer = context.start_delivery_timer();
                        if !context.renew(&item).await? {
                            tracing::warn!(
                                delivery_id = %item.delivery_id,
                                event_id = %item.event_id,
                                ordering_key = %item.ordering_key,
                                event_sequence = item.event_sequence,
                                target_domain = %item.target_domain,
                                attempt_count = item.attempt_count,
                                expires_at = %item.expires_at,
                                "PubSub event outbox claim lost before routing"
                            );
                            continue;
                        }
                        // Keep routing strictly inside the renewed 30-second
                        // lease.  An unresponsive remote/domain route must be
                        // retried with the same immutable event instead of
                        // completing after another worker has taken over.
                        let result = match tokio::time::timeout(
                            Duration::from_secs(20),
                            context.deliver(&item),
                        )
                        .await
                        {
                            Ok(result) => result,
                            Err(_) => Err(anyhow::anyhow!(
                                "PubSub outbox route exceeded its bounded delivery window"
                            )),
                        };
                        match result {
                            Ok(()) => {
                                if !context.acknowledge(&item).await? {
                                    tracing::warn!(
                                        delivery_id = %item.delivery_id,
                                        "PubSub event outbox acknowledgement lost its lease"
                                    );
                                }
                            }
                            Err(error) if !item.payload_binding_valid() => {
                                context
                                    .dead_letter_integrity(&item, &error.to_string())
                                    .await?;
                            }
                            Err(error) => {
                                context.retry(&item, &error).await?;
                            }
                        }
                    }
                    maintenance_ticks = maintenance_ticks.saturating_add(1);
                    if maintenance_ticks >= 20 {
                        maintenance_ticks = 0;
                        context.maintain().await?;
                    }
                    heartbeat.ok();
                }
            }
        },
    );
}

#[allow(clippy::too_many_arguments)]
pub async fn deliver_last_items_on_presence<R>(
    pubsub: &PubSubService<R>,
    service: String,
    outbound: northstar_stream::outbound::OutboundSender,
    recipient_id: uuid::Uuid,
    auth_generation: i64,
    active_privacy_list: Option<String>,
    connection_id: uuid::Uuid,
    recipient: String,
    show: &'static str,
) -> Result<()>
where
    R: PresenceReplayAdmission + PubSubPresenceReplayQueryRepository + PubSubReplayDigestRepository,
{
    let replay_recipient = PubSubAddress::parse(&recipient)?;
    let replay_service = PubSubBareJid::parse(&service)?;
    let request = PresenceReplayAdmissionRequest {
        recipient_id,
        expected_auth_generation: Some(auth_generation),
        active_privacy_list: active_privacy_list.clone(),
        connection_id,
        service: replay_service.clone(),
    };
    if pubsub.admit_presence_replay(request.clone()).await?
        == PresenceReplayAdmissionOutcome::Blocked
    {
        return Ok(());
    }
    let query = PresenceReplayQuery {
        recipient: replay_recipient,
        recipient_id,
        expected_auth_generation: Some(auth_generation),
        connection_id,
        active_privacy_list,
        service: replay_service,
        show: show.to_owned(),
        after: None,
        limit: 0,
    };
    let outbound = &outbound;
    let service = service.as_str();
    let recipient = recipient.as_str();
    let request = &request;
    pubsub
        .replay_presence_pages(
            query,
            replay_event_children,
            |children: String| async move {
                let message = XmlElement::namespaced("message", "jabber:client")
                    .attr("type", "headline")
                    .attr("id", pubsub.time_sources().new_uuid())
                    .attr("from", service)
                    .attr("to", recipient)
                    .validated_fragment(&children)?
                    .finish();
                let mut policy_error = None;
                let sent = outbound
                    .send_if_current(message, || true, async {
                        match pubsub.admit_presence_replay(request.clone()).await {
                            Ok(outcome) => outcome == PresenceReplayAdmissionOutcome::Admitted,
                            Err(error) => {
                                policy_error = Some(error);
                                false
                            }
                        }
                    })
                    .await;
                if let Some(error) = policy_error {
                    return Err(error);
                }
                Ok(matches!(sent, Ok(true)))
            },
        )
        .await
}

fn replay_event_children(candidate: &PresenceReplayCandidate) -> Result<String> {
    let mut event = XmlElement::new("items").attr("node", &candidate.node);
    if candidate.deliver_payloads {
        event.push_validated_fragment(&crate::pubsub::event_item_xml(
            &candidate.item.xml_payload,
        )?)?;
    } else {
        event.push_child(XmlElement::new("item").attr("id", &candidate.item.item_id));
    }
    subscription_event_children(
        &candidate.subscription,
        &event.finish(),
        None,
        Some(candidate.item.created_at),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use northstar_federation_core::{FederationAdmissionOutcome, FederationAdmissionRejection};
    use northstar_pubsub_application::{ReplayDigestIntent, ReplayDigestOutcome};
    use northstar_pubsub_core::{
        DuePubSubDigest, FixedPubSubClock, PepOutboxAuthorizationOutcome, PresenceReplayPage,
        PubSubItem, PubSubOutboxFailureDisposition, PubSubOutboxSnapshot, PubSubSubscription,
        PubSubTimeSources, SequentialPubSubIds,
    };
    use northstar_runtime::durable_outbox::DurableOutboxDatabaseAdmission;
    use northstar_stream::outbound::OutboundSender;
    use northstar_time::{DateTime, Utc};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;

    #[test]
    fn pubsub_snapshot_clamps_negative_database_counts() {
        let pending_rows = AtomicU64::new(7);
        let pending_bytes = AtomicU64::new(11);
        let dead_letters = AtomicU64::new(13);
        let telemetry = PubSubOutboxTelemetry::new(&pending_rows, &pending_bytes, &dead_letters);

        telemetry.publish_snapshot(-1, i64::MAX, -3);
        assert_eq!(pending_rows.load(Ordering::Relaxed), 0);
        assert_eq!(pending_bytes.load(Ordering::Relaxed), i64::MAX as u64);
        assert_eq!(dead_letters.load(Ordering::Relaxed), 0);
    }

    struct ReplayRepository(Mutex<Option<PresenceReplayPage>>);

    impl PresenceReplayAdmission for ReplayRepository {
        async fn admit_presence_replay(
            &self,
            request: PresenceReplayAdmissionRequest,
        ) -> Result<PresenceReplayAdmissionOutcome> {
            assert_eq!(request.active_privacy_list.as_deref(), Some("allow"));
            assert_eq!(request.service.to_string(), "pubsub.example.test");
            Ok(PresenceReplayAdmissionOutcome::Admitted)
        }
    }

    impl PubSubPresenceReplayQueryRepository for ReplayRepository {
        async fn presence_replay_page(
            &self,
            query: &PresenceReplayQuery,
        ) -> Result<PresenceReplayPage> {
            assert_eq!(query.limit, 100);
            assert_eq!(query.recipient.to_string(), "reader@example.test/mobile");
            assert_eq!(query.show, "online");
            assert_eq!(query.active_privacy_list.as_deref(), Some("allow"));
            Ok(self
                .0
                .lock()
                .unwrap()
                .take()
                .expect("unexpected replay page"))
        }
    }

    impl PubSubReplayDigestRepository for ReplayRepository {
        async fn enqueue_replay_digest(
            &self,
            _: ReplayDigestIntent,
        ) -> Result<ReplayDigestOutcome> {
            panic!("unexpected digest enqueue")
        }
    }

    #[tokio::test]
    async fn presence_replay_preserves_exact_stanza_bytes_with_injected_ids() {
        let stored_at = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap();
        let candidate = |node: &str, subid: &str, deliver_payloads| PresenceReplayCandidate {
            subscription: PubSubSubscription {
                node: node.into(),
                jid: "reader@example.test".into(),
                state: "subscribed".into(),
                subid: subid.into(),
                deliver: true,
                digest: false,
                digest_frequency: 1_000,
                expire: None,
                include_body: false,
                show_values: vec!["online".into()],
                subscription_type: "items".into(),
                subscription_depth: Some(1),
            },
            node_id: Uuid::from_u128(99),
            node: node.into(),
            deliver_payloads,
            item: PubSubItem {
                item_id: "latest".into(),
                xml_payload: concat!(
                    "<item xmlns='http://jabber.org/protocol/pubsub' id='latest'>",
                    "<entry xmlns='urn:test'>payload</entry></item>"
                )
                .into(),
                created_at: stored_at,
            },
        };
        let pubsub = PubSubService::new_with_durable_outbox_database_admission(
            ReplayRepository(Mutex::new(Some(PresenceReplayPage::Candidates {
                candidates: vec![
                    candidate("first", "s1", true),
                    candidate("second", "s2", false),
                ],
                next: None,
                scanned: 2,
            }))),
            2,
            DurableOutboxDatabaseAdmission::for_primary_pool(2),
        )
        .with_time_sources(PubSubTimeSources::new(
            Arc::new(FixedPubSubClock(
                DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap(),
            )),
            Arc::new(SequentialPubSubIds::default()),
        ));
        let (sender, mut receiver) = tokio::sync::mpsc::channel(2);
        deliver_last_items_on_presence(
            &pubsub,
            "pubsub.example.test".into(),
            OutboundSender::new(sender),
            Uuid::from_u128(8),
            1,
            Some("allow".into()),
            Uuid::from_u128(9),
            "reader@example.test/mobile".into(),
            "online",
        )
        .await
        .unwrap();
        assert_eq!(
            receiver.try_recv().unwrap().stanza,
            concat!(
                "<message xmlns='jabber:client' type='headline' id='00000000-0000-0000-0000-000000000001'",
                " from='pubsub.example.test' to='reader@example.test/mobile'>",
                "<event xmlns='http://jabber.org/protocol/pubsub#event'><items node='first'>",
                "<item id='latest'><entry xmlns='urn:test'>payload</entry></item></items></event>",
                "<headers xmlns='http://jabber.org/protocol/shim'><header name='SubID'>s1</header></headers>",
                "<delay xmlns='urn:xmpp:delay' stamp='2023-11-14T22:13:20+00:00'/></message>",
            ),
        );
        assert_eq!(
            receiver.try_recv().unwrap().stanza,
            concat!(
                "<message xmlns='jabber:client' type='headline' id='00000000-0000-0000-0000-000000000002'",
                " from='pubsub.example.test' to='reader@example.test/mobile'>",
                "<event xmlns='http://jabber.org/protocol/pubsub#event'><items node='second'>",
                "<item id='latest'/></items></event>",
                "<headers xmlns='http://jabber.org/protocol/shim'><header name='SubID'>s2</header></headers>",
                "<delay xmlns='urn:xmpp:delay' stamp='2023-11-14T22:13:20+00:00'/></message>",
            ),
        );
        assert!(receiver.try_recv().is_err());
    }

    /// A repository that records how a delivery was settled.
    #[derive(Default)]
    struct Settlements(Arc<Mutex<Vec<&'static str>>>);

    impl PubSubOutboxRepository for Settlements {
        async fn acknowledge_pubsub_outbox(&self, _: Uuid, _: Uuid) -> Result<bool> {
            self.0.lock().unwrap().push("acknowledged");
            Ok(true)
        }
        async fn retry_pubsub_outbox(
            &self,
            _: &ClaimedPubSubOutboxDelivery,
            _: &str,
        ) -> Result<PubSubOutboxFailureDisposition> {
            self.0.lock().unwrap().push("retried");
            Ok(PubSubOutboxFailureDisposition::Retry)
        }
        async fn cleanup_idle_pubsub_event_streams(&self, _: i64) -> Result<u64> {
            unreachable!()
        }
        async fn cleanup_pubsub_dead_letters(&self, _: i64) -> Result<u64> {
            unreachable!()
        }
        async fn outbox_get_subscription(
            &self,
            _: Uuid,
            _: &str,
        ) -> Result<Option<PubSubSubscription>> {
            unreachable!()
        }
        async fn authorize_pep_outbox_delivery(
            &self,
            _: &ClaimedPubSubOutboxDelivery,
        ) -> Result<PepOutboxAuthorizationOutcome> {
            unreachable!()
        }
        async fn claim_pubsub_outbox(&self, _: i64) -> Result<Vec<ClaimedPubSubOutboxDelivery>> {
            unreachable!()
        }
        async fn renew_pubsub_outbox_lease(&self, _: Uuid, _: Uuid) -> Result<bool> {
            unreachable!()
        }
        async fn dead_letter_pubsub_outbox(
            &self,
            _: Uuid,
            _: Uuid,
            _: &str,
            _: &str,
        ) -> Result<PubSubOutboxFailureDisposition> {
            unreachable!()
        }
        async fn expire_pubsub_outbox(&self, _: i64) -> Result<u64> {
            unreachable!()
        }
        async fn pubsub_outbox_snapshot(&self) -> Result<PubSubOutboxSnapshot> {
            unreachable!()
        }
        async fn enqueue_pubsub_digest_snapshot(
            &self,
            _: Uuid,
            _: Uuid,
            _: &str,
            _: &str,
            _: i32,
            _: &[String],
        ) -> Result<()> {
            unreachable!()
        }
        async fn enqueue_pubsub_digest(&self, _: Uuid, _: &str, _: &str, _: i32) -> Result<bool> {
            unreachable!()
        }
        async fn claim_due_pubsub_digests(&self, _: i64) -> Result<Vec<DuePubSubDigest>> {
            unreachable!()
        }
        async fn release_pubsub_digests(&self, _: &[Uuid]) -> Result<()> {
            unreachable!()
        }
        async fn acknowledge_pubsub_digests(&self, _: &[Uuid]) -> Result<()> {
            unreachable!()
        }
    }

    struct NoRoutes;

    impl PubSubDeliveryRoutes for NoRoutes {
        fn service_domain(&self) -> String {
            unreachable!()
        }
        async fn route_children(
            &self,
            _: &str,
            _: &str,
            _: Option<&[String]>,
            _: Uuid,
        ) -> Result<()> {
            unreachable!()
        }
        async fn route_service_message(&self, _: &str, _: &str, _: String) -> Result<()> {
            unreachable!()
        }
        async fn route_pep_message(
            &self,
            _: &str,
            _: &str,
            _: String,
            _: Option<Uuid>,
        ) -> Result<()> {
            unreachable!()
        }
    }

    /// A clock that the test moves, in seconds since the epoch.
    #[derive(Debug)]
    struct MovingClock(std::sync::atomic::AtomicI64);

    impl northstar_pubsub_core::PubSubClock for MovingClock {
        fn now(&self) -> DateTime<Utc> {
            DateTime::<Utc>::from_timestamp(self.0.load(Ordering::Relaxed), 0).unwrap()
        }
    }

    #[tokio::test]
    async fn a_notification_is_dropped_when_it_does_not_reach_its_recipient() {
        const STARTED: i64 = 1_800_000_000;
        let clock = Arc::new(MovingClock(STARTED.into()));
        let settlements = Settlements::default();
        let seen = settlements.0.clone();
        let service = PubSubService::new_with_durable_outbox_database_admission(
            settlements,
            2,
            DurableOutboxDatabaseAdmission::for_primary_pool(2),
        )
        .with_time_sources(PubSubTimeSources::new(
            clock.clone(),
            Arc::new(SequentialPubSubIds::default()),
        ));
        let context = PubSubEventOutboxWorkerContext::new(
            service,
            NoRoutes,
            300,
            Arc::default(),
            Arc::default(),
            Arc::default(),
            Arc::default(),
        );
        let item = |created: i64| ClaimedPubSubOutboxDelivery {
            delivery_id: Uuid::from_u128(1),
            event_id: Uuid::from_u128(2),
            ordering_key: "pubsub:reader@example.test".into(),
            event_sequence: 1,
            source: northstar_pubsub_core::PubSubOutboxSource::PubSub,
            source_node: "news".into(),
            delivery_kind: PubSubOutboxDeliveryKind::PubSubChildren,
            recipient_jid: "reader@example.test".into(),
            target_domain: "example.test".into(),
            payload_xml: "<event/>".into(),
            payload_digest: [0; 32],
            show_values: None,
            subscription_node_id: None,
            digest_frequency_ms: None,
            attempt_count: 1,
            lease_token: Uuid::from_u128(3),
            created_at: DateTime::<Utc>::from_timestamp(created, 0).unwrap(),
            expires_at: DateTime::<Utc>::from_timestamp(STARTED + 3_600, 0).unwrap(),
            security_sensitive: false,
            pep_subject: None,
            legacy_unverifiable: false,
        };
        let absent = || anyhow::Error::from(RecipientWithoutSession);
        let busy = || anyhow::anyhow!("no PubSub resource accepted the notification");
        let handoff = |rejection| {
            crate::notification_delivery::federated_handoff(FederationAdmissionOutcome::Rejected(
                rejection,
            ))
            .unwrap_err()
        };
        let gone = || handoff(FederationAdmissionRejection::DomainQuotaExceeded);
        for (created, now, error, expected) in [
            // A server that takes nothing at all, and one whose queue is full.
            (
                STARTED + 10,
                STARTED + 10,
                handoff(FederationAdmissionRejection::Invalid),
                "acknowledged",
            ),
            (STARTED + 10, STARTED + 39, gone(), "retried"),
            (STARTED + 10, STARTED + 40, gone(), "acknowledged"),
            (STARTED - 600, STARTED + 29, gone(), "retried"),
            (STARTED - 600, STARTED + 30, gone(), "acknowledged"),
            // That the queues to all other servers are full is not its fault.
            (
                STARTED + 10,
                STARTED + 3_000,
                handoff(FederationAdmissionRejection::QuotaExceeded),
                "retried",
            ),
            // The recipient can still resume its stream for five minutes.
            (STARTED + 10, STARTED + 369, absent(), "retried"),
            (STARTED + 10, STARTED + 370, absent(), "acknowledged"),
            // After a restart of this server they count from its start.
            (STARTED - 600, STARTED + 359, absent(), "retried"),
            (STARTED - 600, STARTED + 360, absent(), "acknowledged"),
            (
                STARTED - 600,
                STARTED + 360,
                absent().context("routing the notification"),
                "acknowledged",
            ),
            // A session that takes nothing keeps the retries.
            (STARTED - 600, STARTED + 3_000, busy(), "retried"),
        ] {
            clock.0.store(now, Ordering::Relaxed);
            context.retry(&item(created), &error).await.unwrap();
            assert_eq!(
                std::mem::take(&mut *seen.lock().unwrap()),
                [expected],
                "{created} {now} {error:#}"
            );
        }
    }
}
