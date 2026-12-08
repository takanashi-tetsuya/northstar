//! What the node provides to the session side of the roster context.

use anyhow::Result;
use northstar_roster_application::blocking::{BlockingRepository, BlockingService};
use northstar_roster_application::blocking_mutation::CommittedBlockingChange;
use northstar_roster_application::blocklist_revisions::BlocklistRevisionRepository;
use northstar_roster_application::privacy::commands::PolicyCommandRepository;
use northstar_roster_application::{RosterRepository, RosterService, S2sOutboxPolicy};
use northstar_roster_core::{
    ClusterPresenceAuthority, LocalRosterContact, PresenceAccount, RosterActor, RosterChange,
    RosterEventSource,
};
use northstar_stream::local_routes::session::OnlineSession;
use northstar_stream::outbound::OutboundSender;
use northstar_stream::protocol::{ProtocolSession, SessionHost};
use northstar_stream::transport::Action;
use roxmltree::Node;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use uuid::Uuid;

use crate::presence_delivery::{DirectedPresenceHost, DirectedPresenceTransport};
use crate::AvatarPresenceGate;

pub(super) mod federated_presence;

/// One post-commit delivery failure counter shared by roster, blocking and
/// privacy pushes. Each caller retains its own recovery/disconnect decision.
pub struct PostAcceptFailureTelemetry {
    failures: Arc<AtomicU64>,
}

impl PostAcceptFailureTelemetry {
    /// A handle on the node's post-accept side-effect failure counter.
    pub fn new(failures: Arc<AtomicU64>) -> Self {
        Self { failures }
    }

    /// Counts one post-commit delivery failure.
    pub fn record_failure(&self) {
        self.failures.fetch_add(1, Ordering::Relaxed);
    }
}

/// What the node provides to the roster, blocking and privacy handlers of a client session, beyond the session
/// core's host. The composition root implements it.
pub trait RosterSessionHost:
    crate::RosterJournalReader
    + Send
    + Sync
    + crate::blocking::BlockingMutationHost
    + crate::SubscriptionRetryWake
    + DirectedPresenceHost
    + crate::fanout::PolicyPushLocalRoutes
    + crate::exact_presence::ExactPresenceHost
{
    /// The node's gate for projecting the current avatar into cached presence.
    fn avatar_presence_gate(&self) -> &AvatarPresenceGate;
    /// The roster service, over the repository the composition root binds.
    fn roster_service(&self) -> &RosterService<impl RosterRepository<Error = anyhow::Error>>;
    /// The blocking service, over the repository the composition root binds.
    fn blocking_service(
        &self,
    ) -> &BlockingService<impl BlockingRepository + BlocklistRevisionRepository>;
    /// The post-accept side-effect failure counter.
    fn post_accept_failure_telemetry(&self) -> PostAcceptFailureTelemetry;
    fn publish_route_presence(
        &self,
        full_jid: &str,
        connection_id: Uuid,
        available: bool,
        priority: i16,
        seq: u64,
    );
    /// The federation outbox admission policy of roster subscription traffic.
    fn roster_outbox_policy(&self) -> S2sOutboxPolicy;
    /// Wakes the federation outbox after a roster transition queued remote traffic.
    fn roster_wake_outbox(&self, route: Option<&str>);
    /// Delivers a committed roster change to the owner's interested resources on every node.
    fn deliver_committed_roster_change(
        &self,
        owner_id: Uuid,
        owner: &str,
        change: &RosterChange,
        participant_id: Option<&str>,
        events: &dyn RosterEventSource,
    ) -> impl Future<Output = Result<()>> + Send;
    /// Delivers the presence of a subscription removal to the recipient's available resources on every node.
    fn deliver_roster_removal_presence(
        &self,
        owner: &PresenceAccount,
        recipient: &LocalRosterContact,
        target_bare: &str,
        stanza: &str,
    ) -> impl Future<Output = ()> + Send;
    /// Pushes a committed blocklist change to the owner's resources that requested the blocklist, on every node.
    fn push_blocklist_change(&self, actor: &RosterActor) -> impl Future<Output = ()> + Send;
    /// Delivers the polite-blocking presence transitions of a blocklist change, on every node.
    fn deliver_blocking_presence_change(
        &self,
        change: CommittedBlockingChange,
    ) -> impl Future<Output = ()> + Send;
    /// The number of local resources of `account`.
    fn local_resource_count(&self, account: &str) -> usize;
    /// Pushes a committed privacy list change to the account's resources that requested privacy lists, on every
    /// node. The push for the resource of connection `current_connection` is returned instead of queued.
    fn push_privacy_change(
        &self,
        actor: &RosterActor,
        name: &str,
        base: &str,
    ) -> impl Future<Output = Option<String>> + Send;
    /// Whether `domain` is a configured external component's domain.
    fn presence_component_domain(&self, domain: &str) -> bool;
    /// Delivers directed presence from `from` to `to` on every node: the matching local sessions that the
    /// recipient's privacy lists allow, then the other cluster nodes. A bare target reaches only available
    /// resources. Returns whether any route took the stanza.
    fn deliver_directed_presence(
        &self,
        to: &str,
        canonical_to: &str,
        from: &str,
        stanza: &str,
        bare_target: bool,
    ) -> impl Future<Output = Result<bool>> + Send;
    /// Delivers subscription-related presence of `owner` to the available resources of `recipient` on every node.
    fn deliver_subscription_presence(
        &self,
        owner: &PresenceAccount,
        recipient: &PresenceAccount,
        owner_bare: &str,
        recipient_bare: &str,
        stanza: &str,
        pending: Option<
            northstar_stream::local_routes::pending_subscription::PendingSubscriptionKey,
        >,
    ) -> impl Future<Output = Result<()>> + Send;
    /// Delivers a subscription approval to the available resources of `recipient` on every node, except the local
    /// resource `skip_full`.
    fn deliver_subscription_approval(
        &self,
        owner: &PresenceAccount,
        recipient: &PresenceAccount,
        owner_bare: &str,
        recipient_bare: &str,
        approved: &str,
        skip_full: Option<&str>,
    ) -> impl Future<Output = Result<()>> + Send;
    /// Whether another cluster node owns an available resource of `bare` that a probe must ask.
    fn probe_has_remote_owner(&self, bare: &str) -> impl Future<Output = Result<bool>> + Send;
    /// Sends the current presence of `owner` to the available resources of `recipient`, on every node.
    fn send_current_presence(
        &self,
        owner: &str,
        recipient: &str,
    ) -> impl Future<Output = ()> + Send;
    /// Whether some node holds a route for the full JID `full_jid`.
    fn full_presence_target_routed(
        &self,
        full_jid: &str,
        account: &PresenceAccount,
    ) -> impl Future<Output = bool> + Send;
    /// Dispatches the push notification of an offline account.
    fn notify_offline_account(&self, user_id: Uuid) -> impl Future<Output = Result<()>> + Send;
    /// The account-fenced command repository for privacy and blocklist IQs.
    fn privacy_commands(&self) -> &impl PolicyCommandRepository;
}

/// Where a client's presence leaves the roster context: presence addressed to the MIX, MUC and PubSub services,
/// and the broadcast copy the MIX channels of the account receive. The composition root hands each to its
/// context.
pub trait PresenceRouting: SessionHost {
    /// Hands a directed `<presence/>` to the MIX context, or `None` when it addresses no MIX channel.
    fn route_mix_presence(
        session: &ProtocolSession<Self>,
        root: Node<'_, '_>,
        raw: &str,
    ) -> impl Future<Output = Result<Option<Action>>> + Send;
    /// Hands a `<presence/>` of kind `kind` addressed to the PubSub service to the PubSub context, which replays
    /// the last published items to an available resource.
    fn route_pubsub_presence(
        session: &mut ProtocolSession<Self>,
        kind: &str,
        from: &str,
    ) -> impl Future<Output = Result<Action>> + Send;
    /// Hands a `<presence/>` addressed to the MUC service to the MUC context.
    fn route_muc_presence(
        session: &mut ProtocolSession<Self>,
        root: Node<'_, '_>,
        raw: &str,
    ) -> impl Future<Output = Result<Action>> + Send;
    /// Forwards a broadcast `<presence/>` of kind `kind` from `from` to the account's MIX channels, while the
    /// caller holds the resource's MIX presence gate. False, forwarding nothing, when this connection no longer
    /// owns the resource's MIX presence route.
    fn forward_presence_to_mix(
        session: &ProtocolSession<Self>,
        root: Node<'_, '_>,
        kind: &str,
        from: &str,
        raw: &str,
    ) -> impl Future<Output = Result<bool>> + Send;
}

/// The node as federated presence (an S2S inbound `<presence/>`) sees it.
pub trait FederatedPresenceHost: RosterSessionHost + SessionHost {
    /// The local sessions of `jid`: every resource of a bare JID, the one resource of a full JID.
    fn sessions_for(&self, jid: &str) -> Vec<OnlineSession>;
    /// Wakes the XEP-0357 push services of the account `user_id`.
    fn dispatch_push_notification(&self, user_id: Uuid) -> impl Future<Output = Result<()>> + Send;
}

/// The node as presence fan-out ([`crate::presence_delivery`]) sees it: the local session table's owner routes,
/// rechecked after every await, and the cluster's presence routes to the other nodes.
pub trait PresenceDeliveryHost: FederatedPresenceHost + DirectedPresenceTransport {
    /// The local session `key` when it is still the connection and route incarnation of `expected`, of that
    /// account incarnation, routable and available.
    fn local_presence_owner_if_current(
        &self,
        key: &str,
        expected: &OnlineSession,
        user_id: Uuid,
        auth_generation: i64,
    ) -> Option<OnlineSession>;
    /// Sends `presence` to `recipient` only while the local session `key` is still `expected` (as
    /// [`Self::local_presence_owner_if_current`] checks). True when it was queued.
    fn send_presence_if_owner_current(
        &self,
        key: &str,
        expected: &OnlineSession,
        user_id: Uuid,
        auth_generation: i64,
        recipient: &OutboundSender,
        presence: &str,
    ) -> bool;
    /// Routes directed presence to the other nodes holding `target`. True when one accepted it.
    fn route_directed_presence_remote(
        &self,
        target: &str,
        stanza: &str,
        bare_target: bool,
    ) -> impl Future<Output = bool> + Send;
    /// Routes subscription presence to the other nodes holding `target`, for the account incarnations
    /// `authority` names.
    fn route_presence_subscription_remote(
        &self,
        target: &str,
        stanza: &str,
        authority: ClusterPresenceAuthority,
    ) -> impl Future<Output = ()> + Send;
}

#[cfg(test)]
mod tests {
    use super::PostAcceptFailureTelemetry;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    #[test]
    fn deferred_failure_telemetry_shares_its_counter() {
        let failures = Arc::new(AtomicU64::new(0));
        let telemetry = PostAcceptFailureTelemetry::new(Arc::clone(&failures));
        telemetry.record_failure();

        assert_eq!(failures.load(Ordering::Relaxed), 1);
    }
}
