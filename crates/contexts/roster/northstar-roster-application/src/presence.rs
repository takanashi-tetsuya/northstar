//! Application-service boundary for RFC 6121 presence and subscriptions.
//!
//! Protocol handlers own stanza validation, recipient fan-out and the
//! notification-before-roster-push ordering required by RFC 6121. This
//! service applies outbound policy and requests complete subscription
//! transitions through its repository port.

use anyhow::Result;
use northstar_time::{DateTime, Utc};
use uuid::Uuid;

mod service_messages;
mod subscription_route;
pub use subscription_route::SubscriptionRoute;

pub use northstar_roster_core::{
    InboundRemotePresenceEffect, LocalPresenceEffect, PresenceAccount, PresencePolicyDenial,
    RosterChange, ServiceMessageDeliveryClaim,
};
pub use service_messages::{ServiceMessageRepository, ServiceMessageRoute};

/// An administrative notice with its captured route and the revision, date
/// and token needed to admit and complete the exact delivery claim.
#[derive(Clone, Debug)]
pub struct ServiceMessageClaim {
    route: ServiceMessageRoute,
    repository_claim: ServiceMessageDeliveryClaim,
}

impl ServiceMessageClaim {
    pub fn from_lease(
        route: ServiceMessageRoute,
        repository_claim: ServiceMessageDeliveryClaim,
    ) -> Self {
        Self {
            route,
            repository_claim,
        }
    }
    pub fn route(&self) -> &ServiceMessageRoute {
        &self.route
    }
    pub fn lease(&self) -> &ServiceMessageDeliveryClaim {
        &self.repository_claim
    }

    pub fn kind(&self) -> &str {
        &self.repository_claim.kind
    }

    pub fn body(&self) -> &str {
        &self.repository_claim.body
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum PresenceMutation<T> {
    Unauthorized,
    PolicyDenied(PresencePolicyDenial),
    Missing,
    Transition(T),
}

#[derive(Debug, Eq, PartialEq)]
pub struct LocalSubscriptionTransition {
    pub actor: PresenceAccount,
    pub target: PresenceAccount,
    pub effect: LocalPresenceEffect,
    pub actor_subscription: String,
    pub actor_change: Option<RosterChange>,
    pub target_change: Option<RosterChange>,
    pub pending_created_at_micros: Option<i64>,
    /// The target lost its view of the actor's presence.
    pub withdraw_actor: bool,
    /// The actor lost its view of the target's presence.
    pub withdraw_target: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub struct RemoteSubscriptionTransition {
    pub actor: PresenceAccount,
    pub subscription: String,
    pub change: Option<RosterChange>,
    pub routed: bool,
    /// The contact lost its view of the account's presence.
    pub send_unavailable: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub struct InboundSubscriptionTransition {
    pub recipient: PresenceAccount,
    pub effect: InboundRemotePresenceEffect,
    pub subscription: String,
    pub change: Option<RosterChange>,
    pub auto_reply: Option<northstar_roster_core::SubscriptionReply>,
    pub send_unavailable: bool,
    pub pending_created_at_micros: Option<i64>,
}

/// The complete authority and stanza input for one local subscription
/// mutation. Keeping these values together prevents call sites from swapping
/// the two generations, identities, or domains in a positional argument list.
pub struct LocalSubscriptionRequest<'a> {
    pub actor_id: Uuid,
    pub expected_auth_generation: i64,
    pub connection_id: Uuid,
    pub local_domain: &'a str,
    pub target_username: &'a str,
    pub kind: &'a str,
    pub stanza: &'a str,
    pub expected_target: &'a PresenceAccount,
}

pub struct InboundSubscriptionRequest<'a> {
    pub recipient: &'a PresenceAccount,
    pub local_domain: &'a str,
    pub contact: &'a str,
    pub action: northstar_roster_core::SubscriptionAction,
    pub stanza: &'a str,
    pub verified_peer: &'a str,
    pub subscribed_reply: &'a str,
    pub unsubscribed_reply: &'a str,
    pub outbox_policy: crate::S2sOutboxPolicy,
}

#[derive(Debug)]
pub struct SubscriptionOutboxAdmissionError;

/// The roster items one account may hold when the configuration sets none.
pub const DEFAULT_ROSTER_ITEM_LIMIT: i64 = 1_000;

/// A change would add an item to a roster that already holds `limit` items.
/// The transaction that hit it is rolled back, so nothing was stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RosterItemLimitError {
    pub limit: i64,
}

impl std::fmt::Display for RosterItemLimitError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "the roster already holds the maximum of {} items",
            self.limit
        )
    }
}

impl std::error::Error for RosterItemLimitError {}

impl std::fmt::Display for SubscriptionOutboxAdmissionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("could not admit subscription presence to the federation outbox")
    }
}

pub trait PresenceRepository:
    ServiceMessageRepository
    + crate::CommunicationPolicyReader
    + crate::probe_decision::PresenceDecisionReader
    + Send
    + Sync
{
    fn roster_subscriptions(
        &self,
        owner_id: Uuid,
    ) -> impl std::future::Future<Output = Result<Vec<(String, String)>>> + Send;

    fn is_blocked_for_account(
        &self,
        owner_id: Uuid,
        owner_bare_jid: &str,
        candidate: &str,
    ) -> impl std::future::Future<Output = Result<bool>> + Send;
    fn privacy_denies(
        &self,
        owner_id: Uuid,
        active_list: Option<&str>,
        candidate: &str,
        kind: northstar_xep_0016::PrivacyStanzaKind,
    ) -> impl std::future::Future<Output = Result<bool>> + Send;
    fn avatar_hash(
        &self,
        user_id: Uuid,
    ) -> impl std::future::Future<Output = Result<Option<String>>> + Send;
    fn find_enabled_user(
        &self,
        username: &str,
    ) -> impl std::future::Future<Output = Result<Option<PresenceAccount>>> + Send;
    fn roster_subscription(
        &self,
        owner_id: Uuid,
        contact: &str,
    ) -> impl std::future::Future<Output = Result<Option<String>>> + Send;
    fn replay_cutoff(&self) -> impl std::future::Future<Output = Result<DateTime<Utc>>> + Send;
    #[allow(clippy::too_many_arguments)]
    fn transition_remote_with_outbox(
        &self,
        actor_id: Uuid,
        expected_auth_generation: i64,
        connection_id: Uuid,
        local_domain: &str,
        contact: &str,
        kind: &str,
        target_domain: &str,
        stanza: &str,
        bounce_to: Option<&str>,
        policy: crate::S2sOutboxPolicy,
    ) -> impl std::future::Future<Output = Result<PresenceMutation<RemoteSubscriptionTransition>>> + Send;
    fn transition_remote(
        &self,
        actor_id: Uuid,
        expected_auth_generation: i64,
        connection_id: Uuid,
        local_domain: &str,
        contact: &str,
        kind: &str,
    ) -> impl std::future::Future<Output = Result<PresenceMutation<RemoteSubscriptionTransition>>> + Send;
    fn transition_local(
        &self,
        request: LocalSubscriptionRequest<'_>,
    ) -> impl std::future::Future<Output = Result<PresenceMutation<LocalSubscriptionTransition>>> + Send;
    fn transition_inbound(
        &self,
        request: InboundSubscriptionRequest<'_>,
    ) -> impl std::future::Future<Output = Result<PresenceMutation<InboundSubscriptionTransition>>> + Send;
    #[allow(clippy::too_many_arguments)]
    fn cluster_authority_is_current(
        &self,
        local_domain: &str,
        owner_jid: &str,
        owner_id: Uuid,
        owner_auth_generation: i64,
        recipient_jid: &str,
        recipient_id: Uuid,
        recipient_auth_generation: i64,
    ) -> impl std::future::Future<Output = Result<bool>> + Send;
    /// A deleted local account's subscription cancellation is current while
    /// no account holds the deleted id or address and the recipient is the
    /// exact enabled incarnation it was captured for (C9-04).
    fn deleted_owner_cancellation_is_current(
        &self,
        local_domain: &str,
        owner_jid: &str,
        owner_id: Uuid,
        recipient_jid: &str,
        recipient_id: Uuid,
        recipient_auth_generation: i64,
    ) -> impl std::future::Future<Output = Result<bool>> + Send;
}

#[derive(Clone)]
pub struct PresenceService<R> {
    pub(super) repository: R,
}
impl<R: PresenceRepository> PresenceService<R> {
    /// Cleanup must notify existing subscribers even after credentials expire.
    /// Delivery still applies the recipient's current blocking/privacy policy.
    pub async fn unavailable_recipients(&self, owner_id: Uuid) -> Result<Vec<String>> {
        Ok(self
            .repository
            .roster_subscriptions(owner_id)
            .await?
            .into_iter()
            .filter_map(|(jid, subscription)| {
                matches!(subscription.as_str(), "from" | "both").then_some(jid)
            })
            .collect())
    }

    pub fn new(repository: R) -> Self {
        Self { repository }
    }

    pub fn communication_policy(&self) -> &impl crate::CommunicationPolicyReader {
        &self.repository
    }
    pub async fn is_blocked_for_account(
        &self,
        owner_id: Uuid,
        owner_bare_jid: &str,
        candidate: &str,
    ) -> Result<bool> {
        self.repository
            .is_blocked_for_account(owner_id, owner_bare_jid, candidate)
            .await
    }

    pub async fn privacy_denies(
        &self,
        owner_id: Uuid,
        active_list: Option<&str>,
        candidate: &str,
        kind: northstar_xep_0016::PrivacyStanzaKind,
    ) -> Result<bool> {
        self.repository
            .privacy_denies(owner_id, active_list, candidate, kind)
            .await
    }

    /// Blocking takes precedence over the active/default privacy list.
    pub async fn outbound_policy(
        &self,
        actor: &crate::RosterActor,
        expects_active: bool,
        candidate: &str,
    ) -> Result<crate::CommunicationDecision> {
        self.read_communication_policy(&crate::CommunicationPolicyQuery {
            account_id: actor.account_id,
            expected_auth_generation: Some(actor.auth_generation),
            subject: crate::PolicySubject::Connection {
                connection_id: actor.connection_id,
                expects_active,
            },
            peer: candidate.to_owned(),
            kind: northstar_xep_0016::PrivacyStanzaKind::PresenceOut,
            direction: crate::PolicyDirection::Outbound,
            check_owner_block: northstar_xmpp_types::jid_text::bare_jid(candidate)
                != actor.bare_jid(),
            check_peer_block: false,
        })
        .await
    }

    pub async fn read_communication_policy(
        &self,
        query: &crate::CommunicationPolicyQuery,
    ) -> Result<crate::CommunicationDecision> {
        crate::CommunicationPolicyReader::read_communication_policy(&self.repository, query).await
    }

    pub async fn read_broadcast_facts(
        &self,
        query: crate::probe_decision::BroadcastQuery<'_>,
    ) -> Result<Vec<crate::probe_decision::BroadcastFacts>> {
        crate::probe_decision::PresenceDecisionReader::read_broadcast_facts(&self.repository, query)
            .await
    }

    pub async fn decide_probe(
        &self,
        query: crate::probe_decision::ProbeQuery<'_>,
    ) -> Result<crate::probe_decision::ProbeDecision> {
        crate::probe_decision::PresenceDecisionReader::decide_probe(&self.repository, query).await
    }

    pub async fn avatar_hash(&self, user_id: Uuid) -> Result<Option<String>> {
        self.repository.avatar_hash(user_id).await
    }

    pub async fn find_enabled_user(&self, username: &str) -> Result<Option<PresenceAccount>> {
        self.repository.find_enabled_user(username).await
    }

    pub async fn roster_subscription(
        &self,
        owner_id: Uuid,
        contact: &str,
    ) -> Result<Option<String>> {
        self.repository.roster_subscription(owner_id, contact).await
    }

    /// Whether the account and the bare address `contact` have a presence
    /// subscription, in either direction.
    pub async fn shares_presence(&self, owner_id: Uuid, contact: &str) -> Result<bool> {
        let subscription = self.roster_subscription(owner_id, contact).await?;
        Ok(matches!(
            subscription.as_deref(),
            Some("to" | "from" | "both")
        ))
    }

    /// Use the repository clock as the durable replay fence.
    pub async fn replay_cutoff(&self) -> Result<DateTime<Utc>> {
        self.repository.replay_cutoff().await
    }

    pub async fn claim_service_messages(
        &self,
        route: &ServiceMessageRoute,
    ) -> Result<Vec<ServiceMessageClaim>> {
        self.repository.claim_service_messages(route).await
    }

    pub async fn admit_service_message_claim(&self, claim: &ServiceMessageClaim) -> Result<bool> {
        self.repository.admit_service_message_claim(claim).await
    }

    pub async fn complete_service_message_claim(
        &self,
        claim: &ServiceMessageClaim,
    ) -> Result<bool> {
        self.repository.complete_service_message_claim(claim).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn transition_remote_with_outbox(
        &self,
        actor_id: Uuid,
        expected_auth_generation: i64,
        connection_id: Uuid,
        local_domain: &str,
        contact: &str,
        kind: &str,
        target_domain: &str,
        stanza: &str,
        bounce_to: Option<&str>,
        policy: crate::S2sOutboxPolicy,
    ) -> Result<PresenceMutation<RemoteSubscriptionTransition>> {
        self.repository
            .transition_remote_with_outbox(
                actor_id,
                expected_auth_generation,
                connection_id,
                local_domain,
                contact,
                kind,
                target_domain,
                stanza,
                bounce_to,
                policy,
            )
            .await
    }

    pub async fn transition_remote(
        &self,
        actor_id: Uuid,
        expected_auth_generation: i64,
        connection_id: Uuid,
        local_domain: &str,
        contact: &str,
        kind: &str,
    ) -> Result<PresenceMutation<RemoteSubscriptionTransition>> {
        self.repository
            .transition_remote(
                actor_id,
                expected_auth_generation,
                connection_id,
                local_domain,
                contact,
                kind,
            )
            .await
    }

    pub async fn transition_local(
        &self,
        request: LocalSubscriptionRequest<'_>,
    ) -> Result<PresenceMutation<LocalSubscriptionTransition>> {
        self.repository.transition_local(request).await
    }

    pub async fn transition_inbound(
        &self,
        request: InboundSubscriptionRequest<'_>,
    ) -> Result<PresenceMutation<InboundSubscriptionTransition>> {
        self.repository.transition_inbound(request).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn cluster_authority_is_current(
        &self,
        local_domain: &str,
        owner_jid: &str,
        owner_id: Uuid,
        owner_auth_generation: i64,
        recipient_jid: &str,
        recipient_id: Uuid,
        recipient_auth_generation: i64,
    ) -> Result<bool> {
        self.repository
            .cluster_authority_is_current(
                local_domain,
                owner_jid,
                owner_id,
                owner_auth_generation,
                recipient_jid,
                recipient_id,
                recipient_auth_generation,
            )
            .await
    }

    pub async fn deleted_owner_cancellation_is_current(
        &self,
        local_domain: &str,
        owner_jid: &str,
        owner_id: Uuid,
        recipient_jid: &str,
        recipient_id: Uuid,
        recipient_auth_generation: i64,
    ) -> Result<bool> {
        self.repository
            .deleted_owner_cancellation_is_current(
                local_domain,
                owner_jid,
                owner_id,
                recipient_jid,
                recipient_id,
                recipient_auth_generation,
            )
            .await
    }
}
