//! Repository-facing PEP and PubSub queries, authorization snapshots, and admitted aggregate mutation adapters.

use super::*;
use crate::{PubSubAdmissionKey, PubSubOwnerPreflightRepository};
use northstar_pubsub_core::{PubSubBareJid, PubSubNodeId, PubSubNodeName, PubSubOwnerPreflight};

impl<R> PubSubService<R> {
    pub(super) async fn admit_subscription_mutation(
        &self,
        node_id: PubSubNodeId,
        requester: &str,
        subscriber: &str,
    ) -> Result<PubSubMutationPermit> {
        // Preserve the original JID text used to choose stripes.
        self.mutation_admission
            .acquire_keys(
                &[
                    PubSubAdmissionKey::Text(requester),
                    PubSubAdmissionKey::Text(subscriber),
                    PubSubAdmissionKey::NodeId(node_id),
                ],
                false,
            )
            .await
    }
}

impl<R: PepNodeQueryRepository> PubSubService<R> {
    pub async fn pep_node(&self, owner_id: Uuid, node: &str) -> Result<Option<PepNodeConfig>> {
        self.repository.pep_node(owner_id, node).await
    }
}

impl<R: PepItemQueryRepository> PubSubService<R> {
    pub async fn pep_items(
        &self,
        owner_id: Uuid,
        node: &str,
        item_id: Option<&str>,
        limit: i64,
    ) -> Result<Vec<(String, String)>> {
        self.repository
            .pep_items(owner_id, node, item_id, limit)
            .await
    }
    pub async fn pep_items_with_timestamp(
        &self,
        owner_id: Uuid,
        node: &str,
        limit: i64,
    ) -> Result<Vec<PepItem>> {
        self.repository
            .pep_items_with_timestamp(owner_id, node, limit)
            .await
    }
}

impl<R: PepSubscriptionQueryRepository> PubSubService<R> {
    pub async fn pep_subscribers(
        &self,
        owner_id: Uuid,
        node: &str,
    ) -> Result<Vec<PepSubscription>> {
        self.repository.pep_subscribers(owner_id, node).await
    }
    pub async fn pep_subscriptions_for_available_resource(
        &self,
        subscriber_jid: &str,
    ) -> Result<Vec<PepPresenceSubscription>> {
        self.repository
            .pep_subscriptions_for_available_resource(subscriber_jid)
            .await
    }
    pub async fn pep_owner_usernames_for_presence_subscriber(
        &self,
        subscriber_bare: &str,
    ) -> Result<Vec<String>> {
        self.repository
            .pep_owner_usernames_for_presence_subscriber(subscriber_bare)
            .await
    }
}

impl<R: PepNodeQueryRepository> PubSubService<R> {
    pub async fn find_enabled_user(&self, username: &str) -> Result<Option<PubSubAccount>> {
        self.repository.find_enabled_user(username).await
    }
    pub async fn roster(
        &self,
        owner_id: Uuid,
    ) -> Result<Vec<(String, Option<String>, String, Option<String>)>> {
        self.repository.roster(owner_id).await
    }
    pub async fn roster_item(
        &self,
        owner_id: Uuid,
        jid: &str,
    ) -> Result<Option<(String, Option<String>, String, Option<String>)>> {
        self.repository.roster_item(owner_id, jid).await
    }
    pub async fn is_blocked(&self, owner_id: Uuid, candidate: &str) -> Result<bool> {
        self.repository.is_blocked(owner_id, candidate).await
    }
    pub async fn roster_matching_groups(
        &self,
        owner_id: Uuid,
        jid: &str,
        groups: &[String],
    ) -> Result<Vec<String>> {
        self.repository
            .roster_matching_groups(owner_id, jid, groups)
            .await
    }
}

impl<
        R: PubSubNodeMutationRepository
            + PubSubItemMutationRepository
            + PubSubSubscriptionMutationRepository
            + PubSubAffiliationMutationRepository,
    > PubSubService<R>
{
    pub async fn create_node(
        &self,
        node: &str,
        creator_jid: &str,
        config: &PubSubNodeConfig,
        max_nodes_per_owner: i64,
        actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
    ) -> Result<CreateNodeOutcome> {
        let _permit = self
            .mutation_admission
            .acquire_keys(
                &[
                    PubSubAdmissionKey::Text(creator_jid),
                    PubSubAdmissionKey::Text(node),
                ],
                true,
            )
            .await?;
        self.repository
            .create_node(
                node,
                creator_jid,
                config,
                max_nodes_per_owner,
                actor_credential,
            )
            .await
    }
    pub async fn publish_items(
        &self,
        node: &PubSubNode,
        publisher_jid: &str,
        items: &[(String, String)],
        publish_options: Option<&PubSubNodeConfig>,
        max_storage_bytes_per_owner: i64,
        actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
    ) -> Result<PublishItemsOutcome> {
        let _permit = self
            .admit_node_mutation(publisher_jid, node.id, true)
            .await?;
        self.repository
            .publish_items(
                node,
                publisher_jid,
                items,
                publish_options,
                max_storage_bytes_per_owner,
                actor_credential,
            )
            .await
    }
    pub async fn retract_items(
        &self,
        node_id: Uuid,
        item_ids: &[String],
        publisher_jid: &str,
        force_notification: bool,
        actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
    ) -> Result<RetractItemsOutcome> {
        let _permit = self
            .admit_node_mutation(publisher_jid, node_id, true)
            .await?;
        self.repository
            .retract_items(
                node_id,
                item_ids,
                publisher_jid,
                force_notification,
                actor_credential,
            )
            .await
    }
    pub async fn update_node_config_and_graph_with_outbox(
        &self,
        node: &PubSubNode,
        requester: &str,
        expected: &PubSubNodeConfig,
        config: &PubSubNodeConfig,
        actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
    ) -> Result<PubSubConfigOutcome> {
        let _permit = self.admit_node_mutation(requester, node.id, true).await?;
        self.repository
            .update_node_config_and_graph_with_outbox(
                node,
                requester,
                expected,
                config,
                actor_credential,
            )
            .await
    }
    pub async fn set_subscriptions(
        &self,
        node_id: Uuid,
        requester: &str,
        changes: &[(String, String, Option<String>)],
        actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
    ) -> Result<SetSubscriptionsOutcome> {
        let _permit = self.admit_node_mutation(requester, node_id, false).await?;
        self.repository
            .set_subscriptions(
                node_id,
                requester,
                changes,
                self.time_sources(),
                actor_credential,
            )
            .await
    }
    pub async fn set_affiliations(
        &self,
        node_id: Uuid,
        requester: &str,
        changes: &[(String, String)],
        actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
    ) -> Result<SetAffiliationsOutcome> {
        let _permit = self.admit_node_mutation(requester, node_id, false).await?;
        self.repository
            .set_affiliations(node_id, requester, changes, actor_credential)
            .await
    }
    pub async fn purge_node_as_owner_with_outbox(
        &self,
        node_id: Uuid,
        requester: &str,
        actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
    ) -> Result<OwnerMutationOutcome> {
        let _permit = self.admit_node_mutation(requester, node_id, true).await?;
        self.repository
            .purge_node_as_owner_with_outbox(node_id, requester, actor_credential)
            .await
    }
    pub async fn delete_node_as_owner_with_redirect_and_outbox(
        &self,
        node_id: Uuid,
        requester: &str,
        redirect: Option<&str>,
        actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
    ) -> Result<OwnerMutationOutcome> {
        let _permit = self.admit_node_mutation(requester, node_id, true).await?;
        self.repository
            .delete_node_as_owner_with_redirect_and_outbox(
                node_id,
                requester,
                redirect,
                actor_credential,
            )
            .await
    }
}

impl<R> PubSubService<R> {
    async fn admit_node_mutation(
        &self,
        requester: &str,
        node_id: Uuid,
        collection_graph: bool,
    ) -> Result<PubSubMutationPermit> {
        self.mutation_admission
            .acquire_keys(
                &[
                    PubSubAdmissionKey::Text(requester),
                    PubSubAdmissionKey::NodeId(PubSubNodeId::new(node_id)),
                ],
                collection_graph,
            )
            .await
    }
}

impl<R: PubSubOwnerPreflightRepository> PubSubService<R> {
    pub async fn owner_preflight(
        &self,
        node: &PubSubNodeName,
        requester: &PubSubBareJid,
        include_graph: bool,
    ) -> Result<Option<PubSubOwnerPreflight>> {
        self.repository
            .owner_preflight(node, requester, include_graph)
            .await
    }
}

impl<R: PubSubNodeQueryRepository> PubSubService<R> {
    pub async fn owner_read(
        &self,
        node: &str,
        requester: &str,
        kind: PubSubOwnerReadKind,
    ) -> Result<PubSubOwnerRead> {
        self.repository.owner_read(node, requester, kind).await
    }

    pub async fn get_node(&self, node: &str) -> Result<Option<PubSubNode>> {
        self.repository.get_node(node).await
    }

    pub async fn node_redirect(&self, node: &str) -> Result<Option<String>> {
        self.repository.node_redirect(node).await
    }

    pub async fn collection_parents(&self, child_id: Uuid) -> Result<Vec<PubSubNode>> {
        self.repository.collection_parents(child_id).await
    }

    pub async fn collection_children(&self, collection_id: Uuid) -> Result<Vec<PubSubNode>> {
        self.repository.collection_children(collection_id).await
    }

    pub async fn is_owner(&self, node_id: Uuid, requester: &str) -> Result<bool> {
        self.repository.is_owner(node_id, requester).await
    }

    pub async fn node_metadata(&self, node_id: Uuid) -> Result<PubSubNodeMetadata> {
        self.repository.node_metadata(node_id).await
    }
}

impl<R: PubSubRootDiscoveryQueryRepository> PubSubService<R> {
    pub async fn discover_roots(
        &self,
        query: PubSubRootDiscoQuery<'_>,
    ) -> Result<Option<PubSubRootDiscoResult>> {
        crate::discover_roots(&self.repository, query).await
    }
}

impl<R: PubSubAffiliationQueryRepository> PubSubService<R> {
    pub async fn get_node_affiliation(&self, node_id: Uuid, jid: &str) -> Result<Option<String>> {
        self.repository.get_node_affiliation(node_id, jid).await
    }

    pub async fn affiliations_for_jid(
        &self,
        jid: &str,
        node: Option<&str>,
    ) -> Result<Vec<PubSubAffiliation>> {
        self.repository.affiliations_for_jid(jid, node).await
    }
}

impl<R: PubSubAffiliationQueryRepository> PubSubService<R> {
    pub async fn can_retrieve_node(&self, node: &PubSubNode, jid: &str) -> Result<bool> {
        // Affiliation and subscription share one statement snapshot. The
        // caller loaded node configuration separately for its response.
        let (affiliation, subscribed) = self
            .repository
            .retrieval_authorization_facts(node.id, jid)
            .await?;
        let affiliation = affiliation
            .as_deref()
            .map(str::parse::<northstar_xep_0060::Affiliation>)
            .transpose()
            .map_err(|error| anyhow::anyhow!("invalid stored PubSub affiliation: {error}"))?;
        let access_model = node
            .access_model
            .parse::<northstar_xep_0060::AccessModel>()
            .map_err(|error| anyhow::anyhow!("invalid stored PubSub access model: {error}"))?;
        Ok(northstar_xep_0060::can_retrieve_pure(
            access_model,
            affiliation,
            subscribed,
        ))
    }
}

impl<R: PubSubSubscriptionQueryRepository> PubSubService<R> {
    pub async fn subscriptions_for_jid(
        &self,
        jid: &str,
        node: Option<&str>,
    ) -> Result<Vec<PubSubSubscription>> {
        self.repository.subscriptions_for_jid(jid, node).await
    }

    pub async fn subscriptions_addressing_jid_page(
        &self,
        jid: &str,
        after: Option<(&str, &str)>,
        limit: i64,
    ) -> Result<Vec<PubSubSubscription>> {
        self.repository
            .subscriptions_addressing_jid_page(jid, after, limit)
            .await
    }

    pub async fn get_subscription(
        &self,
        node_id: Uuid,
        jid: &str,
    ) -> Result<Option<PubSubSubscription>> {
        self.repository.get_subscription(node_id, jid).await
    }
}

impl<R: PubSubItemQueryRepository> PubSubService<R> {
    pub async fn leaf_disco_items(&self, node: &str, requester: &str) -> Result<LeafDiscoItems> {
        let Some(snapshot) = self.repository.leaf_disco_snapshot(node, requester).await? else {
            return Ok(LeafDiscoItems::NotFound);
        };
        if snapshot.node_type != "leaf" {
            return Ok(LeafDiscoItems::NotLeaf);
        }
        if !can_retrieve_disco_snapshot(
            &snapshot.access_model,
            snapshot.affiliation.as_deref(),
            snapshot.subscribed,
        )? {
            return Ok(LeafDiscoItems::Forbidden);
        }
        Ok(LeafDiscoItems::Items(snapshot.item_ids))
    }

    pub async fn collection_disco_items(
        &self,
        node: &str,
        requester: &str,
    ) -> Result<CollectionDiscoItems> {
        let Some(snapshot) = self
            .repository
            .collection_disco_snapshot(node, requester)
            .await?
        else {
            return Ok(CollectionDiscoItems::NotFound);
        };
        if snapshot.node_type != "collection" {
            return Ok(CollectionDiscoItems::NotCollection);
        }
        if !can_retrieve_disco_snapshot(
            &snapshot.access_model,
            snapshot.affiliation.as_deref(),
            snapshot.subscribed,
        )? {
            return Ok(CollectionDiscoItems::Forbidden);
        }
        Ok(CollectionDiscoItems::Items(snapshot.children))
    }

    pub async fn get_items(
        &self,
        node_id: Uuid,
        item_ids: &[String],
        limit: i64,
    ) -> Result<Vec<PubSubItem>> {
        self.repository.get_items(node_id, item_ids, limit).await
    }

    pub async fn can_publish(&self, node: &PubSubNode, requester: &str) -> Result<bool> {
        self.repository.can_publish(node, requester).await
    }
}

pub(super) fn can_retrieve_disco_snapshot(
    access_model: &str,
    affiliation: Option<&str>,
    subscribed: bool,
) -> Result<bool> {
    let access_model = access_model
        .parse::<northstar_xep_0060::AccessModel>()
        .map_err(|error| anyhow::anyhow!("invalid stored PubSub access model: {error}"))?;
    let affiliation = affiliation
        .map(str::parse::<northstar_xep_0060::Affiliation>)
        .transpose()
        .map_err(|error| anyhow::anyhow!("invalid stored PubSub affiliation: {error}"))?;
    Ok(northstar_xep_0060::can_retrieve_pure(
        access_model,
        affiliation,
        subscribed,
    ))
}
