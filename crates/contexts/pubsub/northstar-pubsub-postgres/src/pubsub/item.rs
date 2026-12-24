//! PubSub item publication, retrieval and retraction persistence.

use super::*;

#[cfg(any(test, feature = "test-support"))]
pub async fn publish_items(
    pool: &PgPool,
    node: &PubSubNode,
    publisher_jid: &str,
    items: &[(String, String)],
    _can_replace_other_publishers: bool,
    max_storage_bytes_per_owner: i64,
    actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
) -> Result<PublishItemsOutcome> {
    // Low-level DB fixtures seed retained items that need not be protocol publications.
    publish_items_with_policy(
        pool,
        node,
        publisher_jid,
        items,
        None,
        max_storage_bytes_per_owner,
        &NoopMutationOutboxRenderer,
        PublishPolicyScope::Fixture,
        actor_credential,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn publish_items_with_renderer(
    pool: &PgPool,
    node: &PubSubNode,
    publisher_jid: &str,
    items: &[(String, String)],
    _can_replace_other_publishers: bool,
    max_storage_bytes_per_owner: i64,
    renderer: &dyn PubSubMutationOutboxRenderer,
    actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
) -> Result<PublishItemsOutcome> {
    publish_items_with_options_and_renderer(
        pool,
        node,
        publisher_jid,
        items,
        None,
        max_storage_bytes_per_owner,
        renderer,
        actor_credential,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn publish_items_with_options_and_renderer(
    pool: &PgPool,
    node: &PubSubNode,
    publisher_jid: &str,
    items: &[(String, String)],
    publish_options: Option<&PubSubNodeConfig>,
    max_storage_bytes_per_owner: i64,
    renderer: &dyn PubSubMutationOutboxRenderer,
    actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
) -> Result<PublishItemsOutcome> {
    publish_items_with_policy(
        pool,
        node,
        publisher_jid,
        items,
        publish_options,
        max_storage_bytes_per_owner,
        renderer,
        PublishPolicyScope::Existing,
        actor_credential,
    )
    .await
}

pub(super) enum PublishPolicyScope<'a> {
    Existing,
    AutoCreate {
        config: &'a PubSubNodeConfig,
        /// The deliveries of the create event, enqueued before the items'.
        create_event: Vec<super::super::PubSubOutboxInsert>,
    },
    #[cfg(any(test, feature = "test-support"))]
    Fixture,
}

#[allow(clippy::too_many_arguments)]
async fn publish_items_with_policy(
    pool: &PgPool,
    node: &PubSubNode,
    publisher_jid: &str,
    items: &[(String, String)],
    publish_options: Option<&PubSubNodeConfig>,
    max_storage_bytes_per_owner: i64,
    renderer: &dyn PubSubMutationOutboxRenderer,
    policy: PublishPolicyScope<'_>,
    actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
) -> Result<PublishItemsOutcome> {
    let publisher_jid = northstar_xmpp_types::jid::canonical_bare_key(publisher_jid)?;
    let mut transaction = begin_bounded_pubsub_mutation(pool).await?;
    lock_creator_storage_quota(&mut transaction, &node.creator_jid).await?;
    let outcome = publish_items_in_transaction(
        &mut transaction,
        node,
        &publisher_jid,
        items,
        publish_options,
        max_storage_bytes_per_owner,
        renderer,
        policy,
        actor_credential,
    )
    .await?;
    if outcome == PublishItemsOutcome::Published {
        transaction.commit().await?;
    } else {
        transaction.rollback().await?;
    }
    Ok(outcome)
}

pub(super) async fn lock_creator_storage_quota(
    transaction: &mut Transaction<'_, Postgres>,
    creator_jid: &str,
) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 1))")
        .bind(creator_jid)
        .execute(&mut **transaction)
        .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn publish_items_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    node: &PubSubNode,
    publisher_jid: &str,
    items: &[(String, String)],
    publish_options: Option<&PubSubNodeConfig>,
    max_storage_bytes_per_owner: i64,
    renderer: &dyn PubSubMutationOutboxRenderer,
    policy: PublishPolicyScope<'_>,
    actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
) -> Result<PublishItemsOutcome> {
    super::node::lock_collection_graph(transaction).await?;
    // Subscription, collection and configuration mutations all lock their
    // affected node row before changing authorization. Locking the source and
    // every ancestor first makes the audience and item mutation one
    // linearizable event-time snapshot.
    lock_notification_authority(transaction, &[node.id]).await?;
    let event_time = locked_event_time(transaction).await?;
    let Some(fresh) = get_node_by_id_in_transaction(transaction, node.id).await? else {
        return Ok(PublishItemsOutcome::Conflict);
    };
    if !publish_identity_matches(node, &fresh) {
        return Ok(PublishItemsOutcome::PreconditionFailed);
    }
    let (authorized, _) =
        locked_publish_authorization(transaction, &fresh, publisher_jid, event_time).await?;
    if !authorized {
        return Ok(PublishItemsOutcome::Forbidden);
    }
    let mut outbox = match policy {
        PublishPolicyScope::Existing => {
            if let Some(rejection) = northstar_pubsub_application::publish_policy_rejection(
                &fresh.config(),
                publish_options,
                items,
            ) {
                return Ok(PublishItemsOutcome::Rejected(rejection));
            }
            Vec::new()
        }
        // Auto-create prevalidates the requested config in the service and
        // compares that config in full after reloading the inserted row.
        PublishPolicyScope::AutoCreate {
            config,
            create_event,
        } => {
            if config != &fresh.config() {
                return Ok(PublishItemsOutcome::PreconditionFailed);
            }
            create_event
        }
        #[cfg(any(test, feature = "test-support"))]
        PublishPolicyScope::Fixture => Vec::new(),
    };
    let audience =
        notification_audience_in_transaction(transaction, &fresh, "items", event_time).await?;
    outbox.extend(renderer.render_items(
        &fresh,
        items,
        &audience,
        renderer.new_event_id(),
        event_time,
    )?);
    if !fresh.persist_items {
        enqueue_locked_mutation_outbox(transaction, &outbox, event_time).await?;
        return Ok(PublishItemsOutcome::Published);
    }
    if items.is_empty() {
        enqueue_locked_mutation_outbox(transaction, &outbox, event_time).await?;
        return Ok(PublishItemsOutcome::Published);
    }
    // XEP-0060 section 12.9 requires an authorized publisher to overwrite an
    // existing NodeID+ItemID rather than rejecting the publication. The
    // capability stores one row per ItemID, so a repeated ItemID in one
    // publication keeps its last payload at its last position, as the
    // previous one-statement-per-item upsert did.
    let mut stored = Vec::<(&str, &str)>::with_capacity(items.len());
    for (item_id, xml_payload) in items {
        stored.retain(|(kept, _)| *kept != item_id.as_str());
        stored.push((item_id, xml_payload));
    }
    let (item_ids, payloads): (Vec<&str>, Vec<&str>) = stored.into_iter().unzip();
    // The capability orders the publication after the newest retained item,
    // trims to max_items and checks the creator's storage quota under the
    // creator quota, collection-graph and node locks this transaction holds.
    // The creator is charged only for their own items, so publishers on an
    // open node cannot lock the creator out of their own nodes.
    let published: Option<bool> =
        sqlx::query_scalar("SELECT northstar_pubsub_items_publish($1, $2, $3, $4, $5, $6,$7)")
            .bind(fresh.id)
            .bind(publisher_jid)
            .bind(&item_ids)
            .bind(&payloads)
            .bind(max_storage_bytes_per_owner)
            .bind(event_time)
            .bind(northstar_pubsub_core::presented_credential(
                actor_credential,
            ))
            .fetch_one(&mut **transaction)
            .await?;
    match published {
        Some(true) => {}
        // Authorization and the node's publish policy were rechecked above
        // under the same locks, so the remaining refusal is the quota.
        Some(false) => return Ok(PublishItemsOutcome::QuotaExceeded),
        None => anyhow::bail!("PubSub publication was refused as invalid input"),
    }
    enqueue_locked_mutation_outbox(transaction, &outbox, event_time).await?;
    Ok(PublishItemsOutcome::Published)
}

pub async fn get_items(
    pool: &PgPool,
    node_id: Uuid,
    item_ids: &[String],
    limit: i64,
) -> Result<Vec<PubSubItem>> {
    get_items_with_executor(pool, node_id, item_ids, limit).await
}

/// The IDs of the selected items with the size of their XML, which PostgreSQL
/// knows without reading it.
pub(super) async fn item_sizes_with_executor<'e>(
    executor: impl sqlx::Executor<'e, Database = Postgres>,
    node_id: Uuid,
    item_ids: &[String],
    limit: i64,
) -> Result<Vec<(String, usize)>> {
    let rows = sqlx::query(
        "SELECT item_id, octet_length(xml_payload) AS xml_bytes FROM pubsub_items
          WHERE node_id = $1 AND (cardinality($2::TEXT[]) = 0 OR item_id = ANY($2))
          ORDER BY created_at DESC, id DESC LIMIT $3",
    )
    .bind(node_id)
    .bind(item_ids)
    .bind(limit.clamp(1, 1_000))
    .fetch_all(executor)
    .await?;
    Ok(rows
        .iter()
        .map(|row| {
            let bytes: i32 = row.get("xml_bytes");
            (row.get("item_id"), usize::try_from(bytes).unwrap_or(0))
        })
        .collect())
}

pub(super) async fn get_items_with_executor<'e>(
    executor: impl sqlx::Executor<'e, Database = Postgres>,
    node_id: Uuid,
    item_ids: &[String],
    limit: i64,
) -> Result<Vec<PubSubItem>> {
    let rows = if item_ids.is_empty() {
        sqlx::query("SELECT item_id, publisher_jid, xml_payload, created_at FROM pubsub_items WHERE node_id = $1 ORDER BY created_at DESC, id DESC LIMIT $2")
            .bind(node_id)
            .bind(limit.clamp(1, 1_000))
            .fetch_all(executor)
            .await?
    } else {
        sqlx::query("SELECT item_id, publisher_jid, xml_payload, created_at FROM pubsub_items WHERE node_id = $1 AND item_id = ANY($2) ORDER BY created_at DESC, id DESC LIMIT $3")
            .bind(node_id)
            .bind(item_ids)
            .bind(limit.clamp(1, 1_000))
            .fetch_all(executor)
            .await?
    };

    Ok(rows
        .iter()
        .map(|row| PubSubItem {
            item_id: row.get("item_id"),
            publisher_jid: row.get("publisher_jid"),
            xml_payload: row.get("xml_payload"),
            created_at: row.get("created_at"),
        })
        .collect())
}

#[cfg(any(test, feature = "test-support"))]
pub async fn retract_items(
    pool: &PgPool,
    node_id: Uuid,
    item_ids: &[String],
    publisher_jid: &str,
    _can_retract_other_publishers: bool,
    actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
) -> Result<RetractItemsOutcome> {
    retract_items_with_renderer(
        pool,
        node_id,
        item_ids,
        publisher_jid,
        false,
        &NoopMutationOutboxRenderer,
        actor_credential,
    )
    .await
}

pub async fn retract_items_with_renderer(
    pool: &PgPool,
    node_id: Uuid,
    item_ids: &[String],
    publisher_jid: &str,
    force_notification: bool,
    renderer: &dyn PubSubMutationOutboxRenderer,
    actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
) -> Result<RetractItemsOutcome> {
    let publisher_jid = northstar_xmpp_types::jid::canonical_bare_key(publisher_jid)?;
    let mut transaction = begin_bounded_pubsub_mutation(pool).await?;
    super::node::lock_collection_graph(&mut transaction).await?;
    lock_notification_authority(&mut transaction, &[node_id]).await?;
    let event_time = locked_event_time(&mut transaction).await?;
    let Some(node) = get_node_by_id_in_transaction(&mut transaction, node_id).await? else {
        transaction.rollback().await?;
        return Ok(RetractItemsOutcome::NotFound);
    };
    if node.node_type != "leaf" {
        transaction.rollback().await?;
        return Ok(RetractItemsOutcome::NotLeafNode);
    }
    if !node.persist_items {
        transaction.rollback().await?;
        return Ok(RetractItemsOutcome::NotPersistent);
    }
    let (can_publish, can_retract_other_publishers) =
        locked_publish_authorization(&mut transaction, &node, &publisher_jid, event_time).await?;
    if !can_publish {
        transaction.rollback().await?;
        return Ok(RetractItemsOutcome::Forbidden);
    }
    let (existing, authorized): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COUNT(*) FILTER (WHERE publisher_jid = $3 OR $4) FROM pubsub_items WHERE node_id = $1 AND item_id = ANY($2)",
    )
    .bind(node_id)
    .bind(item_ids)
    .bind(&publisher_jid)
    .bind(can_retract_other_publishers)
    .fetch_one(&mut *transaction)
    .await?;
    if existing != item_ids.len() as i64 {
        transaction.rollback().await?;
        return Ok(RetractItemsOutcome::NotFound);
    }
    if authorized != item_ids.len() as i64 {
        transaction.rollback().await?;
        return Ok(RetractItemsOutcome::Forbidden);
    }
    let outbox = if node.notify_retract || force_notification {
        let audience =
            notification_audience_in_transaction(&mut transaction, &node, "items", event_time)
                .await?;
        renderer.render_retract(
            &node,
            item_ids,
            &audience,
            renderer.new_event_id(),
            event_time,
        )?
    } else {
        Vec::new()
    };
    if !item_ids.is_empty() {
        let retracted: Option<bool> =
            sqlx::query_scalar("SELECT northstar_pubsub_items_retract($1, $2, $3, $4,$5)")
                .bind(node_id)
                .bind(&publisher_jid)
                .bind(item_ids)
                .bind(event_time)
                .bind(northstar_pubsub_core::presented_credential(
                    actor_credential,
                ))
                .fetch_one(&mut *transaction)
                .await?;
        anyhow::ensure!(
            retracted == Some(true),
            "PubSub retraction was refused after its prechecks passed"
        );
    }
    enqueue_locked_mutation_outbox(&mut transaction, &outbox, event_time).await?;
    transaction.commit().await?;
    Ok(RetractItemsOutcome::Retracted)
}
