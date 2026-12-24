//! PubSub affiliation persistence.

use super::*;

pub async fn get_node_affiliation(
    pool: &PgPool,
    node_id: Uuid,
    jid: &str,
) -> Result<Option<String>> {
    let jid = northstar_xmpp_types::jid::canonical_bare_key(jid)?;
    affiliation_for_bare_jid(pool, node_id, &jid).await
}

pub(super) async fn affiliation_for_bare_jid<'e>(
    executor: impl sqlx::Executor<'e, Database = Postgres>,
    node_id: Uuid,
    bare_jid: &str,
) -> Result<Option<String>> {
    sqlx::query_scalar(
        "SELECT affiliation FROM pubsub_affiliations WHERE node_id = $1 AND jid = $2",
    )
    .bind(node_id)
    .bind(bare_jid)
    .fetch_optional(executor)
    .await
    .map_err(Into::into)
}

pub async fn affiliations_for_jid(
    pool: &PgPool,
    jid: &str,
    node: Option<&str>,
) -> Result<Vec<PubSubAffiliation>> {
    affiliations_for_jid_on(pool, jid, node).await
}

pub(super) async fn affiliations_for_jid_on<'e>(
    executor: impl sqlx::Executor<'e, Database = Postgres>,
    jid: &str,
    node: Option<&str>,
) -> Result<Vec<PubSubAffiliation>> {
    let jid = northstar_xmpp_types::jid::canonical_bare_key(jid)?;
    let rows = sqlx::query("SELECT n.node, a.jid, a.affiliation FROM pubsub_affiliations a JOIN pubsub_nodes n ON n.id = a.node_id WHERE a.jid = $1 AND a.affiliation <> 'none' AND ($2::TEXT IS NULL OR n.node = $2) ORDER BY n.node")
        .bind(jid)
        .bind(node)
        .fetch_all(executor)
        .await?;
    Ok(rows.iter().map(row_to_affiliation).collect())
}

#[cfg(any(test, feature = "test-support"))]
pub async fn set_affiliations(
    pool: &PgPool,
    node_id: Uuid,
    changes: &[(String, String)],
    actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
) -> Result<SetAffiliationsOutcome> {
    let requester: String = sqlx::query_scalar(
        "SELECT jid FROM pubsub_affiliations WHERE node_id = $1 AND affiliation = 'owner' ORDER BY jid LIMIT 1",
    )
    .bind(node_id)
    .fetch_one(pool)
    .await?;
    set_affiliations_with_outbox(
        pool,
        node_id,
        &requester,
        changes,
        None,
        None,
        &[],
        actor_credential,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn set_affiliations_with_renderer(
    pool: &PgPool,
    node_id: Uuid,
    requester: &str,
    changes: &[(String, String)],
    expected_revoked: Option<&[(String, String)]>,
    expected_approved: Option<&[(String, String)]>,
    renderer: &dyn PubSubMutationOutboxRenderer,
    actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
) -> Result<SetAffiliationsOutcome> {
    let requester = northstar_xmpp_types::jid::canonical_bare_key(requester)?;
    let mut seen = std::collections::BTreeSet::new();
    let changes = changes
        .iter()
        .map(|(jid, affiliation)| {
            let jid = northstar_xmpp_types::jid::canonical_bare_key(jid)?;
            if !seen.insert(jid.clone()) {
                anyhow::bail!(
                    "PubSub affiliation batch contains canonically equivalent duplicate {jid}"
                );
            }
            Ok((jid, affiliation.as_str()))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut transaction = begin_bounded_pubsub_mutation(pool).await?;
    let node_exists = lock_node(&mut transaction, node_id).await?;
    if node_exists.is_none() {
        transaction.rollback().await?;
        return Ok(SetAffiliationsOutcome::NotFound);
    }
    if !requester_is_owner(&mut transaction, node_id, &requester).await? {
        transaction.rollback().await?;
        return Ok(SetAffiliationsOutcome::Forbidden);
    }
    let node = get_node_by_id_in_transaction(&mut transaction, node_id)
        .await?
        .expect("locked PubSub node disappeared during affiliation update");
    let event_time = locked_event_time(&mut transaction).await?;
    let mut revoked_subscriptions = Vec::new();
    let mut approved_subscriptions = Vec::new();
    let mut revoked_details = Vec::new();
    let mut approved_details = Vec::new();
    let mut affiliation_transitions = Vec::new();
    for (jid, affiliation) in &changes {
        let previous: Option<String> = sqlx::query_scalar(
            "SELECT affiliation FROM pubsub_affiliations WHERE node_id=$1 AND jid=$2",
        )
        .bind(node_id)
        .bind(jid)
        .fetch_optional(&mut *transaction)
        .await?;
        sqlx::query_scalar::<_, Option<i64>>(
            "SELECT northstar_pubsub_subscriptions_lock_bare($1,$2)",
        )
        .bind(node_id)
        .bind(jid)
        .fetch_one(&mut *transaction)
        .await?;
        let affected = sqlx::query("SELECT n.node,s.jid,s.state,s.subid,s.deliver,s.digest,s.digest_frequency,s.expire,s.include_body,s.show_values,s.subscription_type,s.subscription_depth FROM pubsub_subscriptions s JOIN pubsub_nodes n ON n.id=s.node_id WHERE s.node_id=$1 AND split_part(s.jid, '/', 1)=$2 ORDER BY s.jid")
            .bind(node_id)
            .bind(jid)
            .fetch_all(&mut *transaction)
            .await?;
        let affiliation_changed = if *affiliation == "none" {
            previous.as_deref().is_some_and(|value| value != "none")
        } else {
            previous.as_deref() != Some(*affiliation)
        };
        if affiliation_changed {
            affiliation_transitions.push((jid.clone(), (*affiliation).to_owned()));
        }
        // XEP-0060 section 8.9: an entity removed from the whitelist loses its
        // subscriptions too. Keeping them let it receive and read every item
        // after the owner revoked its access.
        let loses_whitelist_access = *affiliation == "none"
            && node.access_model == "whitelist"
            && previous
                .as_deref()
                .is_some_and(|value| matches!(value, "owner" | "publisher" | "member"));
        if matches!(*affiliation, "outcast" | "publish-only") || loses_whitelist_access {
            for subscription in &affected {
                let mut subscription = row_to_subscription(subscription);
                revoked_subscriptions.push((subscription.jid.clone(), subscription.subid.clone()));
                subscription.state = "none".to_owned();
                revoked_details.push(subscription);
            }
        } else if matches!(*affiliation, "owner" | "publisher") {
            for row in &affected {
                let mut subscription = row_to_subscription(row);
                if subscription.state != "pending"
                    || subscription
                        .expire
                        .is_some_and(|expire| expire <= event_time)
                {
                    continue;
                }
                approved_subscriptions.push((subscription.jid.clone(), subscription.subid.clone()));
                subscription.state = "subscribed".to_owned();
                approved_details.push(subscription);
            }
        }
    }
    let changed_jids = changes
        .iter()
        .map(|(jid, _)| jid.clone())
        .collect::<Vec<_>>();
    let remaining_owners: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pubsub_affiliations
          WHERE node_id = $1 AND affiliation = 'owner' AND jid <> ALL($2)",
    )
    .bind(node_id)
    .bind(&changed_jids)
    .fetch_one(&mut *transaction)
    .await?;
    let added_owners = changes
        .iter()
        .filter(|(_, affiliation)| *affiliation == "owner")
        .count() as i64;
    if remaining_owners + added_owners == 0 {
        transaction.rollback().await?;
        return Ok(SetAffiliationsOutcome::LastOwner);
    }
    // A node has at most 10,000 affiliations; one above the limit can shrink.
    let (stored, stored_changed): (i64, Vec<String>) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(array_agg(jid) FILTER (WHERE jid = ANY($2)), '{}')
           FROM pubsub_affiliations WHERE node_id = $1",
    )
    .bind(node_id)
    .bind(&changed_jids)
    .fetch_one(&mut *transaction)
    .await?;
    let growth = changes
        .iter()
        .map(
            |(jid, affiliation)| match (*affiliation == "none", stored_changed.contains(jid)) {
                (true, true) => -1,
                (false, false) => 1,
                _ => 0,
            },
        )
        .sum::<i64>();
    if growth > 0 && stored + growth > 10_000 {
        transaction.rollback().await?;
        return Ok(SetAffiliationsOutcome::LimitExceeded);
    }
    if expected_revoked.is_some_and(|expected| expected != revoked_subscriptions)
        || expected_approved.is_some_and(|expected| expected != approved_subscriptions)
    {
        transaction.rollback().await?;
        anyhow::bail!("PubSub affiliation notification snapshot changed concurrently");
    }
    let affiliations = changes
        .iter()
        .map(|(_, affiliation)| (*affiliation).to_owned())
        .collect::<Vec<_>>();
    let applied: Option<bool> =
        sqlx::query_scalar("SELECT northstar_pubsub_affiliations_apply($1,$2,$3,$4,$5,$6)")
            .bind(node_id)
            .bind(&requester)
            .bind(&changed_jids)
            .bind(&affiliations)
            .bind(event_time)
            .bind(northstar_pubsub_core::presented_credential(
                actor_credential,
            ))
            .fetch_one(&mut *transaction)
            .await?;
    if applied != Some(true) {
        // Owner authority, the batch and the last-owner rule were checked
        // above under the same node lock; a refusal is a precheck bug.
        anyhow::bail!("PubSub affiliation change was refused after its prechecks passed");
    }
    let last_item = if !approved_details.is_empty() && node.send_last_published_item != "never" {
        latest_item_in_transaction(&mut transaction, node.id).await?
    } else {
        None
    };
    let mut outbox = Vec::new();
    for (jid, affiliation) in &affiliation_transitions {
        outbox.extend(renderer.render_affiliation_transition(
            &node,
            jid,
            affiliation,
            renderer.new_event_id(),
            event_time,
        )?);
    }
    for subscription in &revoked_details {
        outbox.extend(renderer.render_subscription_transition(
            &node,
            subscription,
            std::slice::from_ref(&subscription.jid),
            &[],
            None,
            renderer.new_event_id(),
            event_time,
        )?);
    }
    for subscription in &approved_details {
        outbox.extend(renderer.render_subscription_transition(
            &node,
            subscription,
            std::slice::from_ref(&subscription.jid),
            &[],
            last_item.as_ref(),
            renderer.new_event_id(),
            event_time,
        )?);
    }
    enqueue_locked_mutation_outbox(&mut transaction, &outbox, event_time).await?;
    transaction.commit().await?;
    Ok(SetAffiliationsOutcome::Updated {
        revoked_subscriptions,
        approved_subscriptions,
    })
}
