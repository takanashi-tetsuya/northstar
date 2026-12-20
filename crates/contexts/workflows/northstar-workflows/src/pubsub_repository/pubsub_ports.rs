//! PostgreSQL implementations of the PubSub node, item, subscription and affiliation repository ports.

use super::*;
use northstar_pubsub_application::AutoCreatePublishOutcome;
use northstar_pubsub_core::{
    PubSubAddress, PubSubBareJid, PubSubNodeId, PubSubSubscribeOutcome, PubSubTimeSources,
    PubSubUnsubscribeOutcome, RequestedSubId, SubscriptionOptionsPatch,
};

impl PubSubNodeMutationRepository for PostgresPubSubRepository {
    async fn delete_node_as_owner_with_redirect_and_outbox(
        &self,
        node_id: Uuid,
        requester: &str,
        redirect: Option<&str>,
        actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
    ) -> Result<OwnerMutationOutcome> {
        let outcome: Result<_> = async {
            Ok(
                northstar_pubsub_postgres::delete_node_as_owner_with_redirect_and_outbox(
                    &self.pool,
                    node_id,
                    requester,
                    redirect,
                    &self.renderer,
                    actor_credential,
                )
                .await?
                .into(),
            )
        }
        .await;
        outcome.map_err(map_database_busy)
    }

    async fn update_node_config_and_graph_with_outbox(
        &self,
        node: &PubSubNode,
        requester: &str,
        expected: &PubSubNodeConfig,
        config: &PubSubNodeConfig,
        actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
    ) -> Result<PubSubConfigOutcome> {
        let outcome: Result<_> = async {
            Ok(
                northstar_pubsub_postgres::update_node_config_and_graph_with_outbox(
                    &self.pool,
                    node,
                    requester,
                    expected,
                    config,
                    &self.renderer,
                    actor_credential,
                )
                .await?
                .into(),
            )
        }
        .await;
        outcome.map_err(map_database_busy)
    }

    async fn create_node(
        &self,
        node: &str,
        creator_jid: &str,
        config: &PubSubNodeConfig,
        max_nodes_per_owner: i64,
        actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
    ) -> Result<CreateNodeOutcome> {
        let outcome: Result<_> = async {
            Ok(northstar_pubsub_postgres::create_node_with_renderer(
                &self.pool,
                node,
                creator_jid,
                config,
                max_nodes_per_owner,
                &self.renderer,
                actor_credential,
            )
            .await?
            .into())
        }
        .await;
        outcome.map_err(map_database_busy)
    }
    async fn associate_collection_child(
        &self,
        collection: &PubSubNode,
        child: &PubSubNode,
        requester: &str,
        actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
    ) -> Result<CollectionUpdateOutcome> {
        let outcome: Result<_> = async {
            Ok(
                northstar_pubsub_postgres::associate_collection_child_with_renderer(
                    &self.pool,
                    collection,
                    child,
                    requester,
                    &self.renderer,
                    actor_credential,
                )
                .await?
                .into(),
            )
        }
        .await;
        outcome.map_err(map_database_busy)
    }
    async fn dissociate_collection_child(
        &self,
        collection: &PubSubNode,
        child: &PubSubNode,
        requester: &str,
        actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
    ) -> Result<CollectionUpdateOutcome> {
        let outcome: Result<_> = async {
            Ok(
                northstar_pubsub_postgres::dissociate_collection_child_with_renderer(
                    &self.pool,
                    collection,
                    child,
                    requester,
                    &self.renderer,
                    actor_credential,
                )
                .await?
                .into(),
            )
        }
        .await;
        outcome.map_err(map_database_busy)
    }
}
impl PubSubNodeQueryRepository for PostgresPubSubRepository {
    async fn owner_read(
        &self,
        node: &str,
        requester: &str,
        kind: PubSubOwnerReadKind,
    ) -> Result<PubSubOwnerRead> {
        northstar_pubsub_postgres::owner_read(&self.pool, node, requester, kind)
            .await
            .map_err(map_database_busy)
    }

    async fn get_node(&self, node: &str) -> Result<Option<PubSubNode>> {
        northstar_pubsub_postgres::get_node(&self.pool, node)
            .await
            .map_err(map_database_busy)
    }
    async fn node_redirect(&self, node: &str) -> Result<Option<String>> {
        let outcome: Result<_> =
            async { northstar_pubsub_postgres::node_redirect(&self.pool, node).await }.await;
        outcome.map_err(map_database_busy)
    }
    async fn collection_parents(&self, child_id: Uuid) -> Result<Vec<PubSubNode>> {
        northstar_pubsub_postgres::collection_parents(&self.pool, child_id)
            .await
            .map_err(map_database_busy)
    }
    async fn collection_children(&self, collection_id: Uuid) -> Result<Vec<PubSubNode>> {
        northstar_pubsub_postgres::collection_children(&self.pool, collection_id)
            .await
            .map_err(map_database_busy)
    }
    async fn is_owner(&self, node_id: Uuid, requester: &str) -> Result<bool> {
        let outcome: Result<_> = async {
            Ok(
                northstar_pubsub_postgres::get_node_affiliation(&self.pool, node_id, requester)
                    .await?
                    .as_deref()
                    == Some("owner"),
            )
        }
        .await;
        outcome.map_err(map_database_busy)
    }
    async fn node_metadata(&self, node_id: Uuid) -> Result<PubSubNodeMetadata> {
        northstar_pubsub_postgres::node_metadata(&self.pool, node_id)
            .await
            .map_err(map_database_busy)
    }
}
impl PubSubRootDiscoveryQueryRepository for PostgresPubSubRepository {
    async fn root_disco_page(
        &self,
        requester: &str,
        cursor: Option<&str>,
        backwards: bool,
        limit: i64,
    ) -> Result<PubSubRootDiscoPage> {
        northstar_pubsub_postgres::root_disco_page(&self.pool, requester, cursor, backwards, limit)
            .await
            .map_err(map_database_busy)
    }
}
impl PubSubItemQueryRepository for PostgresPubSubRepository {
    async fn leaf_disco_snapshot(
        &self,
        node: &str,
        requester: &str,
    ) -> Result<Option<PubSubLeafDiscoSnapshot>> {
        northstar_pubsub_postgres::leaf_disco_snapshot(&self.pool, node, requester)
            .await
            .map_err(map_database_busy)
    }
    async fn collection_disco_snapshot(
        &self,
        node: &str,
        requester: &str,
    ) -> Result<Option<PubSubCollectionDiscoSnapshot>> {
        northstar_pubsub_postgres::collection_disco_snapshot(&self.pool, node, requester)
            .await
            .map_err(map_database_busy)
    }
    async fn get_items(
        &self,
        node_id: Uuid,
        item_ids: &[String],
        limit: i64,
    ) -> Result<Vec<PubSubItem>> {
        let outcome: Result<_> = async {
            Ok(
                northstar_pubsub_postgres::get_items(&self.pool, node_id, item_ids, limit)
                    .await?
                    .into_iter()
                    .map(Into::into)
                    .collect(),
            )
        }
        .await;
        outcome.map_err(map_database_busy)
    }
    async fn can_publish(&self, node: &PubSubNode, requester: &str) -> Result<bool> {
        let outcome: Result<_> = async {
            let (affiliation, subscribed) =
                northstar_pubsub_postgres::node_authorization_facts(&self.pool, node.id, requester)
                    .await?;
            let affiliation = affiliation
                .as_deref()
                .map(str::parse::<northstar_xep_0060::Affiliation>)
                .transpose()
                .map_err(|error| anyhow::anyhow!("invalid stored PubSub affiliation: {error}"))?;
            let publish_model = node
                .publish_model
                .parse::<northstar_xep_0060::PublishModel>()
                .map_err(|error| anyhow::anyhow!("invalid stored PubSub publish model: {error}"))?;
            let access_model = node
                .access_model
                .parse::<northstar_xep_0060::AccessModel>()
                .map_err(|error| anyhow::anyhow!("invalid stored PubSub access model: {error}"))?;
            Ok(northstar_xep_0060::can_publish_pure(
                publish_model,
                access_model,
                affiliation,
                subscribed,
            ))
        }
        .await;
        outcome.map_err(map_database_busy)
    }
}
impl PubSubItemMutationRepository for PostgresPubSubRepository {
    async fn purge_node_as_owner_with_outbox(
        &self,
        node_id: Uuid,
        requester: &str,
        actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
    ) -> Result<OwnerMutationOutcome> {
        let outcome: Result<_> = async {
            Ok(northstar_pubsub_postgres::purge_node_as_owner_with_outbox(
                &self.pool,
                node_id,
                requester,
                &self.renderer,
                actor_credential,
            )
            .await?
            .into())
        }
        .await;
        outcome.map_err(map_database_busy)
    }
    async fn publish_items(
        &self,
        node: &PubSubNode,
        publisher_jid: &str,
        items: &[(String, String)],
        publish_options: Option<&PubSubNodeConfig>,
        max_storage_bytes_per_owner: i64,
        actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
    ) -> Result<PublishItemsOutcome> {
        let outcome: Result<_> = async {
            Ok(
                northstar_pubsub_postgres::publish_items_with_options_and_renderer(
                    &self.pool,
                    node,
                    publisher_jid,
                    items,
                    publish_options,
                    max_storage_bytes_per_owner,
                    &self.renderer,
                    actor_credential,
                )
                .await?
                .into(),
            )
        }
        .await;
        outcome.map_err(map_database_busy)
    }
    async fn create_node_and_publish_items(
        &self,
        node: &str,
        publisher_jid: &str,
        config: &PubSubNodeConfig,
        max_nodes_per_owner: i64,
        items: &[(String, String)],
        max_storage_bytes_per_owner: i64,
        actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
    ) -> Result<AutoCreatePublishOutcome> {
        northstar_pubsub_postgres::create_node_and_publish_items_with_renderer(
            &self.pool,
            node,
            publisher_jid,
            config,
            max_nodes_per_owner,
            items,
            max_storage_bytes_per_owner,
            &self.renderer,
            actor_credential,
        )
        .await
        .map_err(map_database_busy)
    }
    async fn retract_items(
        &self,
        node_id: Uuid,
        item_ids: &[String],
        publisher_jid: &str,
        force_notification: bool,
        actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
    ) -> Result<RetractItemsOutcome> {
        let outcome: Result<_> = async {
            Ok(northstar_pubsub_postgres::retract_items_with_renderer(
                &self.pool,
                node_id,
                item_ids,
                publisher_jid,
                force_notification,
                &self.renderer,
                actor_credential,
            )
            .await?
            .into())
        }
        .await;
        outcome.map_err(map_database_busy)
    }
}
impl PubSubSubscriptionQueryRepository for PostgresPubSubRepository {
    async fn subscriptions_for_jid(
        &self,
        jid: &str,
        node: Option<&str>,
    ) -> Result<Vec<PubSubSubscription>> {
        let outcome: Result<_> = async {
            Ok(
                northstar_pubsub_postgres::subscriptions_for_jid(&self.pool, jid, node)
                    .await?
                    .into_iter()
                    .map(Into::into)
                    .collect(),
            )
        }
        .await;
        outcome.map_err(map_database_busy)
    }
    async fn subscriptions_addressing_jid_page(
        &self,
        jid: &str,
        after: Option<(&str, &str)>,
        limit: i64,
    ) -> Result<Vec<PubSubSubscription>> {
        let outcome: Result<_> = async {
            Ok(
                northstar_pubsub_postgres::subscriptions_addressing_jid_page(
                    &self.pool, jid, after, limit,
                )
                .await?
                .into_iter()
                .map(Into::into)
                .collect(),
            )
        }
        .await;
        outcome.map_err(map_database_busy)
    }
    async fn get_subscription(
        &self,
        node_id: Uuid,
        jid: &str,
    ) -> Result<Option<PubSubSubscription>> {
        let outcome: Result<_> = async {
            Ok(
                northstar_pubsub_postgres::get_subscription(&self.pool, node_id, jid)
                    .await?
                    .map(Into::into),
            )
        }
        .await;
        outcome.map_err(map_database_busy)
    }
}
impl PubSubSubscriptionMutationRepository for PostgresPubSubRepository {
    fn local_domain(&self) -> &str {
        &self.domain
    }

    async fn update_subscription_options_checked(
        &self,
        node_id: PubSubNodeId,
        requester: &PubSubBareJid,
        subscriber: &PubSubAddress,
        expected_subid: &str,
        patch: &SubscriptionOptionsPatch,
        actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
    ) -> Result<SubscriptionOptionsOutcome> {
        northstar_pubsub_postgres::patch_subscription_options_checked(
            &self.pool,
            &self.domain,
            node_id,
            requester,
            subscriber,
            Some(expected_subid),
            patch,
            actor_credential,
        )
        .await
        .map(Into::into)
        .map_err(map_database_busy)
    }

    #[allow(clippy::too_many_arguments)]
    async fn subscribe_checked(
        &self,
        node_id: PubSubNodeId,
        requester: &PubSubBareJid,
        subscriber: &PubSubAddress,
        max_subscriptions: i64,
        options: Option<&SubscriptionOptionsPatch>,
        planned_subid: &str,
        time: &PubSubTimeSources,
        actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
    ) -> Result<PubSubSubscribeOutcome> {
        let renderer = self.renderer.clone().with_time_sources(time);
        northstar_pubsub_postgres::subscribe_checked_with_renderer(
            &self.pool,
            &self.domain,
            node_id,
            requester,
            subscriber,
            max_subscriptions,
            options,
            planned_subid,
            time,
            &renderer,
            actor_credential,
        )
        .await
        .map_err(map_database_busy)
    }

    async fn unsubscribe_checked(
        &self,
        node_id: PubSubNodeId,
        requester: &PubSubBareJid,
        subscriber: &PubSubAddress,
        requested_subid: RequestedSubId<'_>,
        time: &PubSubTimeSources,
        actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
    ) -> Result<PubSubUnsubscribeOutcome> {
        northstar_pubsub_postgres::unsubscribe_current_with_renderer(
            &self.pool,
            node_id,
            requester,
            subscriber,
            requested_subid,
            time,
            &self.renderer,
            actor_credential,
        )
        .await
        .map_err(map_database_busy)
    }

    async fn set_subscriptions(
        &self,
        node_id: Uuid,
        requester: &str,
        changes: &[(String, String, Option<String>)],
        time: &PubSubTimeSources,
        actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
    ) -> Result<SetSubscriptionsOutcome> {
        let renderer = self.renderer.clone().with_time_sources(time);
        let outcome: Result<_> = async {
            Ok(northstar_pubsub_postgres::set_subscriptions_with_renderer(
                &self.pool,
                node_id,
                requester,
                changes,
                None,
                &renderer,
                actor_credential,
            )
            .await?
            .into())
        }
        .await;
        outcome.map_err(map_database_busy)
    }
    async fn resolve_pending_subscription(
        &self,
        node_id: Uuid,
        requester: &str,
        subscriber_jid: &str,
        expected_subid: &str,
        allow: bool,
        time: &PubSubTimeSources,
        actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
    ) -> Result<SubscriptionAuthorizationOutcome> {
        let renderer = self.renderer.clone().with_time_sources(time);
        let outcome: Result<_> = async {
            Ok(
                northstar_pubsub_postgres::resolve_pending_subscription_with_renderer(
                    &self.pool,
                    node_id,
                    requester,
                    subscriber_jid,
                    expected_subid,
                    allow,
                    &renderer,
                    actor_credential,
                )
                .await?
                .into(),
            )
        }
        .await;
        outcome.map_err(map_database_busy)
    }
}
impl PubSubAffiliationQueryRepository for PostgresPubSubRepository {
    async fn retrieval_authorization_facts(
        &self,
        node_id: Uuid,
        jid: &str,
    ) -> Result<(Option<String>, bool)> {
        northstar_pubsub_postgres::node_authorization_facts(&self.pool, node_id, jid)
            .await
            .map_err(map_database_busy)
    }

    async fn get_node_affiliation(&self, node_id: Uuid, jid: &str) -> Result<Option<String>> {
        let outcome: Result<_> = async {
            northstar_pubsub_postgres::get_node_affiliation(&self.pool, node_id, jid).await
        }
        .await;
        outcome.map_err(map_database_busy)
    }
    async fn affiliations_for_jid(
        &self,
        jid: &str,
        node: Option<&str>,
    ) -> Result<Vec<PubSubAffiliation>> {
        let outcome: Result<_> = async {
            Ok(
                northstar_pubsub_postgres::affiliations_for_jid(&self.pool, jid, node)
                    .await?
                    .into_iter()
                    .map(Into::into)
                    .collect(),
            )
        }
        .await;
        outcome.map_err(map_database_busy)
    }
}
impl PubSubAffiliationMutationRepository for PostgresPubSubRepository {
    async fn set_affiliations(
        &self,
        node_id: Uuid,
        requester: &str,
        changes: &[(String, String)],
        actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
    ) -> Result<SetAffiliationsOutcome> {
        let outcome: Result<_> = async {
            Ok(northstar_pubsub_postgres::set_affiliations_with_renderer(
                &self.pool,
                node_id,
                requester,
                changes,
                None,
                None,
                &self.renderer,
                actor_credential,
            )
            .await?
            .into())
        }
        .await;
        outcome.map_err(map_database_busy)
    }
}
