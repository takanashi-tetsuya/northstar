//! Generic PubSub write inputs.

use crate::{PubSubNode, PubSubNodeConfig, PubSubNodeId, RequestedSubId, SubscriptionOptionsPatch};

pub struct PubSubPublishWrite<'a> {
    /// The actor's own stream credential (migration 0244); `None` for a
    /// remote actor.
    pub actor_credential: Option<&'a crate::PubSubActorCredential>,
    pub publisher_jid: &'a str,
    pub node: &'a str,
    pub items: &'a [(String, String)],
    pub publish_options: Option<&'a PubSubNodeConfig>,
    pub max_storage_bytes_per_owner: i64,
    pub max_nodes_per_owner: i64,
    /// Whether the publisher may create the node when it does not exist.
    pub may_create_node: bool,
}

pub struct PubSubSubscribeWrite<'a> {
    /// The actor's own stream credential (migration 0244); `None` for a
    /// remote actor.
    pub actor_credential: Option<&'a crate::PubSubActorCredential>,
    pub requester: &'a str,
    pub subscriber_jid: &'a str,
    pub node: &'a str,
    pub options: Option<&'a SubscriptionOptionsPatch>,
    pub max_subscriptions: i64,
}

pub struct PubSubUnsubscribeWrite<'a> {
    /// The actor's own stream credential (migration 0244); `None` for a
    /// remote actor.
    pub actor_credential: Option<&'a crate::PubSubActorCredential>,
    pub requester: &'a str,
    pub subscriber_jid: &'a str,
    pub node: &'a str,
    pub requested_subid: RequestedSubId<'a>,
}

pub struct PubSubRetractWrite<'a> {
    /// The actor's own stream credential (migration 0244); `None` for a
    /// remote actor.
    pub actor_credential: Option<&'a crate::PubSubActorCredential>,
    pub requester: &'a str,
    pub node: &'a str,
    pub item_ids: &'a [String],
    pub force_notification: bool,
}

pub struct PubSubCreateNodeWrite<'a> {
    /// The actor's own stream credential (migration 0244); `None` for a
    /// remote actor.
    pub actor_credential: Option<&'a crate::PubSubActorCredential>,
    pub creator_jid: &'a str,
    pub node: &'a str,
    pub config: &'a PubSubNodeConfig,
    pub max_nodes_per_owner: i64,
}

pub struct PubSubDeleteNodeWrite<'a> {
    /// The actor's own stream credential (migration 0244); `None` for a
    /// remote actor.
    pub actor_credential: Option<&'a crate::PubSubActorCredential>,
    pub requester: &'a str,
    pub node: &'a str,
    pub node_id: PubSubNodeId,
    pub redirect: Option<&'a str>,
}

pub struct PubSubPurgeNodeWrite<'a> {
    /// The actor's own stream credential (migration 0244); `None` for a
    /// remote actor.
    pub actor_credential: Option<&'a crate::PubSubActorCredential>,
    pub requester: &'a str,
    pub node: &'a str,
    pub node_id: PubSubNodeId,
    pub observed_node: &'a PubSubNode,
}

pub struct PubSubConfigureNodeWrite<'a> {
    /// The actor's own stream credential (migration 0244); `None` for a
    /// remote actor.
    pub actor_credential: Option<&'a crate::PubSubActorCredential>,
    pub requester: &'a str,
    pub node: &'a PubSubNode,
    pub expected: &'a PubSubNodeConfig,
    pub config: &'a PubSubNodeConfig,
}

pub struct PubSubSetSubscriptionsWrite<'a> {
    /// The actor's own stream credential (migration 0244); `None` for a
    /// remote actor.
    pub actor_credential: Option<&'a crate::PubSubActorCredential>,
    pub requester: &'a str,
    pub node: &'a str,
    pub node_id: PubSubNodeId,
    pub changes: &'a [(String, String, Option<String>)],
}

pub struct PubSubSetAffiliationsWrite<'a> {
    /// The actor's own stream credential (migration 0244); `None` for a
    /// remote actor.
    pub actor_credential: Option<&'a crate::PubSubActorCredential>,
    pub requester: &'a str,
    pub node: &'a str,
    pub node_id: PubSubNodeId,
    pub changes: &'a [(String, String)],
}
