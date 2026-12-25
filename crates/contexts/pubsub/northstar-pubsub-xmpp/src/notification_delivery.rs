//! Policy-checked delivery of durable PubSub notifications.

use anyhow::Result;
use northstar_federation_core::{FederationAdmissionOutcome, FederationAdmissionRejection};
use northstar_session_core::SessionShowState;
use northstar_stream::local_routes::{
    notification_admission::{
        NotificationAdmission, NotificationHandoff, NotificationRecipient, NotificationSource,
    },
    session::OnlineSession,
    session_table::{session_entries_for_in, LocalSessionTable},
};
use northstar_xml_builder::XmlElement;
use northstar_xmpp_types::jid::CanonicalJid;
use std::{future::Future, sync::atomic::Ordering};
use uuid::Uuid;

/// The recipient is an address of this server and has no session on any node.
#[derive(Debug)]
pub struct RecipientWithoutSession;

impl std::fmt::Display for RecipientWithoutSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the notification's recipient has no session")
    }
}

impl std::error::Error for RecipientWithoutSession {}

/// A notification for another server that did not get into the queue to it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecipientServerRefused {
    /// This server does not federate with the domain, or its queue will never
    /// take the stanza.
    Always,
    /// The queue is full, for example because the other server is gone.
    QueueFull,
}

impl std::fmt::Display for RecipientServerRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Always => "the notification cannot be sent to the recipient's server",
            Self::QueueFull => "the queue to the recipient's server is full",
        })
    }
}

impl std::error::Error for RecipientServerRefused {}

/// The result of handing a notification to the queue of another server.
pub(super) fn federated_handoff(outcome: FederationAdmissionOutcome) -> Result<()> {
    match outcome {
        FederationAdmissionOutcome::Admitted => Ok(()),
        FederationAdmissionOutcome::Rejected(FederationAdmissionRejection::Invalid) => {
            Err(RecipientServerRefused::Always.into())
        }
        FederationAdmissionOutcome::Rejected(FederationAdmissionRejection::QuotaExceeded) => {
            Err(RecipientServerRefused::QueueFull.into())
        }
        FederationAdmissionOutcome::Rejected(FederationAdmissionRejection::Unavailable) => {
            anyhow::bail!("the durable outbox for other servers is not available")
        }
    }
}

/// Recipient policy, cluster routes and federation shared by PubSub and PEP delivery.
pub trait PubSubNotificationPorts: NotificationAdmission {
    fn remote_nodes(&self, recipient: &str) -> impl Future<Output = Result<Vec<String>>> + Send;
    /// Hands one notification to another node's resources of `recipient`:
    /// for a bare JID only available resources with a non-negative priority,
    /// and with `show_values` only resources in one of those states.
    fn send_pubsub_notification(
        &self,
        node_id: &str,
        recipient: &str,
        message: &str,
        expected_account: Option<Uuid>,
        show_values: Option<&[String]>,
    ) -> impl Future<Output = Result<NotificationHandoff>> + Send;
    /// Applies the static and runtime policies to a prepared domain.
    fn federation_domain_allowed(&self, domain: &str) -> bool;
    fn send_federated(
        &self,
        domain: &str,
        message: String,
        sender: Option<String>,
    ) -> impl Future<Output = FederationAdmissionOutcome> + Send;
}

pub struct PubSubNotificationDelivery<P> {
    sessions: LocalSessionTable,
    local_domain: String,
    ports: P,
}

impl<P: PubSubNotificationPorts> PubSubNotificationDelivery<P> {
    pub fn new(sessions: LocalSessionTable, local_domain: String, ports: P) -> Self {
        Self {
            sessions,
            local_domain,
            ports,
        }
    }

    pub fn service_domain(&self) -> String {
        format!("pubsub.{}", self.local_domain)
    }

    pub async fn route_children(
        &self,
        recipient: &str,
        children: &str,
        show_values: Option<&[String]>,
        message_id: Uuid,
    ) -> Result<()> {
        let service = self.service_domain();
        let target = CanonicalJid::parse(recipient)?;
        if let Some(show_values) = show_values.filter(|_| target.domainpart() == self.local_domain)
        {
            let bare_target = target.resourcepart().is_none();
            let mut delivered = false;
            let mut show_eligible = 0_usize;
            let mut policy_eligible = 0_usize;
            let targets = session_entries_for_in(&self.sessions, recipient);
            let has_local_session = !targets.is_empty();
            for (full_jid, session) in targets {
                if !show_matches(session.show.load(Ordering::Relaxed), show_values)
                    || !bare_recipient_eligible(bare_target, &session)
                {
                    continue;
                }
                show_eligible += 1;
                let active = session.privacy_active_snapshot();
                if !self
                    .ports
                    .authorize_notification(
                        notification_recipient(&full_jid, &session, active.as_deref()),
                        NotificationSource::Service(&service),
                    )
                    .await?
                {
                    continue;
                }
                policy_eligible += 1;
                let message = XmlElement::namespaced("message", "jabber:client")
                    .attr("type", "headline")
                    .attr("id", message_id)
                    .attr("from", &service)
                    .attr("to", &full_jid)
                    .validated_fragment(children)?
                    .finish();
                delivered |= with_current_notification_route(
                    &self.sessions,
                    &full_jid,
                    &session,
                    active.as_deref(),
                    |current| {
                        show_matches(current.show.load(Ordering::Relaxed), show_values)
                            && bare_recipient_eligible(bare_target, current)
                            && current.sender.try_send(message).is_ok()
                    },
                ) == Some(true);
            }
            // Resources of the recipient on other nodes are filtered there by
            // the same states (cluster-reliability 4.8).
            let message = XmlElement::namespaced("message", "jabber:client")
                .attr("type", "headline")
                .attr("id", message_id)
                .attr("from", &service)
                .attr("to", recipient)
                .validated_fragment(children)?
                .finish();
            let remote =
                fan_out_to_remote_nodes(&self.ports, recipient, &message, None, Some(show_values))
                    .await?;
            let local_terminal = northstar_xep_0060::pubsub_policy_suppression_is_terminal(
                show_eligible,
                policy_eligible,
            );
            let local_retry = show_eligible > 0 && !local_terminal && !delivered;
            if notification_requires_retry(
                delivered || remote.accepted,
                local_terminal || remote.suppressed,
                local_retry || remote.retry,
            ) {
                return Err(undelivered(
                    has_local_session || remote.has_session,
                    "no eligible PubSub resource accepted the notification",
                ));
            }
            return Ok(());
        }
        let message = XmlElement::namespaced("message", "jabber:client")
            .attr("type", "headline")
            .attr("id", message_id)
            .attr("from", &service)
            .attr("to", recipient)
            .validated_fragment(children)?
            .finish();
        self.route_service_message(&service, recipient, message)
            .await
    }

    pub async fn route_service_message(
        &self,
        service: &str,
        recipient: &str,
        message: String,
    ) -> Result<()> {
        let target = CanonicalJid::parse(recipient)?;
        let target_domain = target.domainpart();
        if target_domain == self.local_domain {
            let bare_target = target.resourcepart().is_none();
            let targets = session_entries_for_in(&self.sessions, recipient);
            let mut delivered = false;
            let mut suppressed = false;
            let mut retry = false;
            for (jid, session) in &targets {
                if !bare_recipient_eligible(bare_target, session) {
                    continue;
                }
                let active = session.privacy_active_snapshot();
                if !self
                    .ports
                    .authorize_notification(
                        notification_recipient(jid, session, active.as_deref()),
                        NotificationSource::Service(service),
                    )
                    .await?
                {
                    suppressed = true;
                    continue;
                }
                let accepted = with_current_notification_route(
                    &self.sessions,
                    jid,
                    session,
                    active.as_deref(),
                    |current| current.sender.try_send(message.clone()).is_ok(),
                ) == Some(true);
                delivered |= accepted;
                retry |= !accepted;
            }
            // Every node with resources of the recipient gets the
            // notification, not only the first that accepts it.
            let remote =
                fan_out_to_remote_nodes(&self.ports, recipient, &message, None, None).await?;
            if notification_requires_retry(
                delivered || remote.accepted,
                suppressed || remote.suppressed,
                retry || remote.retry,
            ) {
                return Err(undelivered(
                    !targets.is_empty() || remote.has_session,
                    "no PubSub resource accepted the notification",
                ));
            }
        } else if self.ports.federation_domain_allowed(target_domain) {
            federated_handoff(
                self.ports
                    .send_federated(target_domain, message, Some(service.to_owned()))
                    .await,
            )?;
        } else {
            return Err(RecipientServerRefused::Always.into());
        }
        Ok(())
    }
}

/// What the other nodes holding resources of a recipient did with one
/// notification.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct RemoteFanout {
    /// Some other node holds a session of the recipient.
    pub(super) has_session: bool,
    pub(super) accepted: bool,
    pub(super) suppressed: bool,
    pub(super) retry: bool,
}

/// Offers a notification to every other node that holds a resource of
/// `recipient`. A node that accepted does not make the others skip it: each
/// node delivers to its own eligible resources, so a recipient whose
/// resources sit on several nodes gets it on all of them. A node that fails
/// while another accepted is only logged; the outbox row is settled by any
/// acceptance, as it is for a full local queue next to an accepting one.
pub(super) async fn fan_out_to_remote_nodes<P: PubSubNotificationPorts>(
    ports: &P,
    recipient: &str,
    message: &str,
    expected_account: Option<Uuid>,
    show_values: Option<&[String]>,
) -> Result<RemoteFanout> {
    let mut outcome = RemoteFanout::default();
    for node_id in ports.remote_nodes(recipient).await? {
        outcome.has_session = true;
        match ports
            .send_pubsub_notification(&node_id, recipient, message, expected_account, show_values)
            .await
        {
            Ok(NotificationHandoff::Accepted) => outcome.accepted = true,
            Ok(NotificationHandoff::Suppressed) => outcome.suppressed = true,
            Ok(NotificationHandoff::Retry) => outcome.retry = true,
            Err(error) => {
                tracing::warn!(%node_id, ?error, "cluster PubSub notification hand-off failed");
                outcome.retry = true;
            }
        }
    }
    if outcome.accepted && outcome.retry {
        tracing::warn!(
            %recipient,
            "a cluster node missed a PubSub notification that another node accepted"
        );
    }
    Ok(outcome)
}

/// RFC 6121 8.5.2.1.1: a headline to a bare JID goes to every available
/// resource with a non-negative priority; a full JID names its resource.
pub(super) fn bare_recipient_eligible(bare_target: bool, session: &OnlineSession) -> bool {
    if !bare_target {
        return true;
    }
    let (available, priority) = session.presence_route_state();
    available && priority >= 0
}

fn show_matches(show: u8, allowed: &[String]) -> bool {
    SessionShowState::from_u8(show).matches_show_values(allowed)
}

pub(super) fn notification_recipient<'a>(
    jid: &'a str,
    session: &OnlineSession,
    active_list: Option<&'a str>,
) -> NotificationRecipient<'a> {
    NotificationRecipient {
        full_jid: jid,
        account_id: session.user_id,
        auth_generation: session.auth_generation,
        connection_id: session.connection_id,
        active_list,
    }
}

pub(super) fn with_current_notification_route<T>(
    sessions: &LocalSessionTable,
    jid: &str,
    captured: &OnlineSession,
    active_list: Option<&str>,
    send: impl FnOnce(&OnlineSession) -> T,
) -> Option<T> {
    let current = sessions.get(jid)?;
    if current.user_id != captured.user_id
        || current.auth_generation != captured.auth_generation
        || current.connection_id != captured.connection_id
        || !current.routable.load(Ordering::Acquire)
        || current.disconnect.is_cancelled()
    {
        return None;
    }
    let active = current
        .privacy_active
        .read()
        .unwrap_or_else(|error| error.into_inner());
    if active.as_deref() != active_list {
        return None;
    }
    Some(send(&current))
}

pub(super) fn notification_requires_retry(delivered: bool, suppressed: bool, retry: bool) -> bool {
    !delivered && (retry || !suppressed)
}

/// The error of a notification that no session of a local recipient took.
pub(super) fn undelivered(has_session: bool, reason: &'static str) -> anyhow::Error {
    if has_session {
        anyhow::anyhow!(reason)
    } else {
        RecipientWithoutSession.into()
    }
}

#[cfg(test)]
mod tests;
