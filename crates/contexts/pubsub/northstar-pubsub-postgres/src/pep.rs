use anyhow::{Context, Result};
use northstar_pubsub_core::{
    pep_publish_config_decision, PepPublishConfigRejection, PubSubAccount,
};
use northstar_time::{DateTime, Utc};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

pub use northstar_pubsub_core::PEP_MAX_ITEMS;
pub const PEP_MAX_SUBSCRIBERS_PER_NODE: i64 = 10_000;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PepNodeConfig {
    pub access_model: String,
    pub max_items: i32,
    pub persist_items: bool,
    pub send_last_published_item: String,
    pub deliver_notifications: bool,
    pub roster_groups_allowed: Vec<String>,
    pub access_whitelist: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PepPublishOutcome {
    Published,
    PreconditionFailed,
    MaxItemsExceeded,
    QuotaExceeded,
}

#[derive(Clone, Copy, Debug)]
pub struct PepQuotas {
    pub max_nodes: i64,
    pub max_storage_bytes: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PepCreateOutcome {
    Created,
    Conflict,
    QuotaExceeded,
    StaleAuthority,
}

#[derive(Clone, Debug)]
pub struct PepSubscription {
    pub jid: String,
    pub subid: String,
}

#[derive(Clone, Debug)]
pub struct PepPresenceSubscription {
    pub owner_id: Uuid,
    pub owner_username: String,
    pub node: String,
}

#[derive(Clone, Debug)]
pub struct PepItem {
    pub item_id: String,
    pub payload: String,
    pub updated_at: DateTime<Utc>,
}

/// Revalidate the captured owner after taking the PEP owner advisory lock.
pub async fn lock_pep_owner_account(
    transaction: &mut Transaction<'_, Postgres>,
    owner: &PubSubAccount,
) -> Result<Option<String>> {
    // The runtime role has no UPDATE on users; the reviewed row-lock
    // capability takes the FOR SHARE lock and the captured authority is
    // compared with the locked row version.
    Ok(sqlx::query_scalar(
        "SELECT locked.username FROM northstar_lock_user_rows_share(ARRAY[$1::uuid]) locked
          WHERE locked.username=$2 AND locked.auth_generation=$3 AND NOT locked.is_disabled",
    )
    .bind(owner.id)
    .bind(&owner.username)
    .bind(owner.auth_generation)
    .fetch_optional(&mut **transaction)
    .await?)
}

/// Create the node through the reviewed capability. `false` means the node
/// already exists or the owner is not an enabled account.
async fn create_pep_node_row(
    transaction: &mut Transaction<'_, Postgres>,
    owner_id: Uuid,
    node: &str,
    config: &PepNodeConfig,
    actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
) -> Result<bool> {
    let created = sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_pep_node_create($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(owner_id)
    .bind(node)
    .bind(&config.access_model)
    .bind(config.max_items)
    .bind(config.persist_items)
    .bind(&config.send_last_published_item)
    .bind(config.deliver_notifications)
    .bind(&config.roster_groups_allowed)
    .bind(&config.access_whitelist)
    .bind(northstar_pubsub_core::presented_credential(
        actor_credential,
    ))
    .fetch_one(&mut **transaction)
    .await?;
    created.context("PEP node configuration was rejected as invalid")
}

/// Lock one PEP node row through the reviewed capability and return its
/// configuration.
pub async fn lock_pep_node_config(
    transaction: &mut Transaction<'_, Postgres>,
    owner_id: Uuid,
    node: &str,
    exclusive: bool,
) -> Result<Option<PepNodeConfig>> {
    let row = sqlx::query(
        "SELECT access_model,max_items,persist_items,send_last_published_item,
                deliver_notifications,roster_groups_allowed,access_whitelist
           FROM northstar_pep_node_lock($1,$2,$3)",
    )
    .bind(owner_id)
    .bind(node)
    .bind(exclusive)
    .fetch_optional(&mut **transaction)
    .await?;
    row.map(|row| {
        Ok(PepNodeConfig {
            access_model: row.try_get("access_model")?,
            max_items: row.try_get("max_items")?,
            persist_items: row.try_get("persist_items")?,
            send_last_published_item: row.try_get("send_last_published_item")?,
            deliver_notifications: row.try_get("deliver_notifications")?,
            roster_groups_allowed: row.try_get("roster_groups_allowed")?,
            access_whitelist: row.try_get("access_whitelist")?,
        })
    })
    .transpose()
}

/// Lock PEP items through the reviewed capability, in item id order. `None`
/// locks every item of the node.
pub async fn lock_pep_items(
    transaction: &mut Transaction<'_, Postgres>,
    owner_id: Uuid,
    node: &str,
    item_ids: Option<&[&str]>,
) -> Result<Vec<(String, String)>> {
    sqlx::query("SELECT item_id,payload FROM northstar_pep_items_lock($1,$2,$3)")
        .bind(owner_id)
        .bind(node)
        .bind(item_ids)
        .fetch_all(&mut **transaction)
        .await?
        .into_iter()
        .map(|row| Ok((row.try_get("item_id")?, row.try_get("payload")?)))
        .collect()
}

pub async fn create_pep_node(
    pool: &PgPool,
    owner: &PubSubAccount,
    node: &str,
    config: &PepNodeConfig,
    max_nodes: i64,
) -> Result<PepCreateOutcome> {
    let actor_credential = owner.stream_credential.as_ref();
    let mut transaction = super::pubsub::begin_bounded_pubsub_mutation(pool).await?;
    let owner_id = owner.id;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::TEXT, 2))")
        .bind(owner_id.to_string())
        .execute(&mut *transaction)
        .await?;
    if lock_pep_owner_account(&mut transaction, owner)
        .await?
        .is_none()
    {
        transaction.rollback().await?;
        return Ok(PepCreateOutcome::StaleAuthority);
    }
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pep_nodes WHERE owner_id = $1")
        .bind(owner_id)
        .fetch_one(&mut *transaction)
        .await?;
    if count >= max_nodes {
        transaction.rollback().await?;
        return Ok(PepCreateOutcome::QuotaExceeded);
    }
    let inserted =
        create_pep_node_row(&mut transaction, owner_id, node, config, actor_credential).await?;
    transaction.commit().await?;
    Ok(if inserted {
        PepCreateOutcome::Created
    } else {
        PepCreateOutcome::Conflict
    })
}

/// Test support: a live lease for `full_jid` held by `user_id` and the stream
/// credential the authentication login issues for it (migrations 0240, 0244),
/// so a test can act as that account's own stream. An existing lease for the
/// full JID moves to a new connection.
#[cfg(any(test, feature = "test-support"))]
pub async fn issue_test_stream_credential(
    pool: &PgPool,
    user_id: Uuid,
    full_jid: &str,
) -> Result<northstar_pubsub_core::PubSubActorCredential> {
    // Reuse the credential already issued for this stream while it is current,
    // so a test that acts for the same owner twice does not move the lease
    // under a transaction that holds it.
    let schema: String = sqlx::query_scalar("SELECT current_schema()")
        .fetch_one(pool)
        .await?;
    let cache_key = (schema, user_id, full_jid.to_owned());
    let cached = TEST_STREAM_CREDENTIALS
        .lock()
        .expect("test credential cache poisoned")
        .get(&cache_key)
        .cloned();
    if let Some(cached) = cached {
        let current: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM stream_credentials credential
                             JOIN users account ON account.id=credential.user_id
                            WHERE credential.full_jid=$1 AND credential.user_id=$2
                              AND credential.auth_generation=account.auth_generation
                              AND credential.credential_digest=
                                  pg_catalog.sha256(pg_catalog.convert_to($3,'UTF8')))",
        )
        .bind(full_jid)
        .bind(user_id)
        .bind(&cached)
        .fetch_one(pool)
        .await?;
        if current {
            return Ok(northstar_pubsub_core::PubSubActorCredential::from_secret(
                cached,
            ));
        }
    }
    let credential = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let connection_id: Uuid = sqlx::query_scalar(
        "INSERT INTO deployment_session_leases(lease_id,connection_id,user_id,full_jid,lease_until)
         VALUES($1,$1,$2,$3,clock_timestamp()+INTERVAL '10 minutes')
         ON CONFLICT (full_jid) DO UPDATE
           SET connection_id=EXCLUDED.connection_id,user_id=EXCLUDED.user_id,
               lease_until=EXCLUDED.lease_until
         RETURNING connection_id",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(full_jid)
    .fetch_one(pool)
    .await?;
    let issued: bool = sqlx::query_scalar(
        "SELECT northstar_stream_credential_issue($1,$2,$3,
                (SELECT auth_generation FROM users WHERE id=$2),
                pg_catalog.sha256(pg_catalog.convert_to($4,'UTF8')))",
    )
    .bind(connection_id)
    .bind(user_id)
    .bind(full_jid)
    .bind(&credential)
    .fetch_one(pool)
    .await?;
    anyhow::ensure!(issued, "the test stream credential was not issued");
    TEST_STREAM_CREDENTIALS
        .lock()
        .expect("test credential cache poisoned")
        .insert(cache_key, credential.clone());
    Ok(northstar_pubsub_core::PubSubActorCredential::from_secret(
        credential,
    ))
}

#[cfg(any(test, feature = "test-support"))]
type TestCredentialKey = (String, Uuid, String);

/// Test credentials by schema, account and full JID.
#[cfg(any(test, feature = "test-support"))]
static TEST_STREAM_CREDENTIALS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<TestCredentialKey, String>>,
> = std::sync::LazyLock::new(Default::default);

/// Test support: a credential for a stream of `user_id` as
/// `{username}@example.test/test`, which proves the account as a PEP owner
/// and as a subscriber of that bare JID.
#[cfg(any(test, feature = "test-support"))]
pub async fn issue_test_owner_credential(
    pool: &PgPool,
    user_id: Uuid,
) -> Result<northstar_pubsub_core::PubSubActorCredential> {
    let username: String = sqlx::query_scalar("SELECT username FROM users WHERE id=$1")
        .bind(user_id)
        .fetch_one(pool)
        .await?;
    issue_test_stream_credential(pool, user_id, &format!("{username}@example.test/test")).await
}

/// Issue the peer-domain credential of a fresh S2S connection that verified
/// `domain`, as the authentication login does after dialback (migrations
/// 0248, 0249); the pool must be the schema owner's.
#[cfg(any(test, feature = "test-support"))]
pub async fn issue_test_peer_credential(
    pool: &PgPool,
    domain: &str,
) -> Result<northstar_pubsub_core::PubSubActorCredential> {
    let credential = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let issued: Option<Uuid> = sqlx::query_scalar(
        "SELECT northstar_peer_credential_issue($1,'s2s','test',$2,'dialback',
                pg_catalog.sha256(pg_catalog.convert_to($3,'UTF8')),600)",
    )
    .bind(Uuid::new_v4())
    .bind(domain)
    .bind(&credential)
    .fetch_one(pool)
    .await?;
    anyhow::ensure!(
        issued.is_some(),
        "the test peer credential for {domain} was refused"
    );
    Ok(northstar_pubsub_core::PubSubActorCredential::from_secret(
        credential,
    ))
}

#[cfg(any(test, feature = "test-support"))]
pub async fn purge_pep_node(pool: &PgPool, owner_id: Uuid, node: &str) -> Result<bool> {
    purge_pep_node_with_outbox(pool, owner_id, node, &[]).await
}

#[cfg(any(test, feature = "test-support"))]
pub async fn purge_pep_node_with_outbox(
    pool: &PgPool,
    owner_id: Uuid,
    node: &str,
    outbox: &[super::PubSubOutboxInsert],
) -> Result<bool> {
    let mut transaction = super::pubsub::begin_bounded_pubsub_mutation(pool).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::TEXT, 2))")
        .bind(owner_id.to_string())
        .execute(&mut *transaction)
        .await?;
    let exists = sqlx::query_scalar::<_, Uuid>(
        "SELECT owner_id FROM pep_nodes WHERE owner_id=$1 AND node=$2 FOR UPDATE",
    )
    .bind(owner_id)
    .bind(node)
    .fetch_optional(&mut *transaction)
    .await?;
    if exists.is_some() {
        sqlx::query("DELETE FROM pep_items WHERE owner_id=$1 AND node=$2")
            .bind(owner_id)
            .bind(node)
            .execute(&mut *transaction)
            .await?;
        super::enqueue_pubsub_outbox_in_transaction(&mut transaction, outbox).await?;
    }
    transaction.commit().await?;
    Ok(exists.is_some())
}

#[cfg(any(test, feature = "test-support"))]
pub async fn delete_pep_node(pool: &PgPool, owner_id: Uuid, node: &str) -> Result<bool> {
    delete_pep_node_with_outbox(pool, owner_id, node, &[]).await
}

#[cfg(any(test, feature = "test-support"))]
pub async fn delete_pep_node_with_outbox(
    pool: &PgPool,
    owner_id: Uuid,
    node: &str,
    outbox: &[super::PubSubOutboxInsert],
) -> Result<bool> {
    let mut transaction = super::pubsub::begin_bounded_pubsub_mutation(pool).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::TEXT, 2))")
        .bind(owner_id.to_string())
        .execute(&mut *transaction)
        .await?;
    let deleted = sqlx::query("DELETE FROM pep_nodes WHERE owner_id=$1 AND node=$2")
        .bind(owner_id)
        .bind(node)
        .execute(&mut *transaction)
        .await?;
    if deleted.rows_affected() == 1 {
        super::enqueue_pubsub_outbox_in_transaction(&mut transaction, outbox).await?;
    }
    transaction.commit().await?;
    Ok(deleted.rows_affected() == 1)
}

#[cfg(any(test, feature = "test-support"))]
pub async fn update_pep_node_config(
    pool: &PgPool,
    owner_id: Uuid,
    node: &str,
    config: &PepNodeConfig,
) -> Result<bool> {
    update_pep_node_config_with_outbox(pool, owner_id, node, config, &[]).await
}

#[cfg(any(test, feature = "test-support"))]
pub async fn update_pep_node_config_with_outbox(
    pool: &PgPool,
    owner_id: Uuid,
    node: &str,
    config: &PepNodeConfig,
    outbox: &[super::PubSubOutboxInsert],
) -> Result<bool> {
    let mut transaction = super::pubsub::begin_bounded_pubsub_mutation(pool).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::TEXT, 2))")
        .bind(owner_id.to_string())
        .execute(&mut *transaction)
        .await?;
    let updated = sqlx::query("UPDATE pep_nodes SET access_model=$3,max_items=$4,persist_items=$5,send_last_published_item=$6,deliver_notifications=$7,roster_groups_allowed=$8,access_whitelist=$9,updated_at=NOW() WHERE owner_id=$1 AND node=$2")
        .bind(owner_id).bind(node).bind(&config.access_model).bind(config.max_items)
        .bind(config.persist_items).bind(&config.send_last_published_item)
        .bind(config.deliver_notifications).bind(&config.roster_groups_allowed)
        .bind(&config.access_whitelist).execute(&mut *transaction).await?;
    if updated.rows_affected() == 0 {
        transaction.rollback().await?;
        return Ok(false);
    }
    if config.persist_items {
        sqlx::query("DELETE FROM pep_items WHERE owner_id=$1 AND node=$2 AND item_id NOT IN (SELECT item_id FROM pep_items WHERE owner_id=$1 AND node=$2 ORDER BY updated_at DESC,item_id DESC LIMIT $3)")
            .bind(owner_id).bind(node).bind(config.max_items).execute(&mut *transaction).await?;
    } else {
        sqlx::query("DELETE FROM pep_items WHERE owner_id=$1 AND node=$2")
            .bind(owner_id)
            .bind(node)
            .execute(&mut *transaction)
            .await?;
    }
    super::enqueue_pubsub_outbox_in_transaction(&mut transaction, outbox).await?;
    transaction.commit().await?;
    Ok(true)
}

#[cfg(any(test, feature = "test-support"))]
pub async fn subscribe_pep_node(
    pool: &PgPool,
    owner_id: Uuid,
    node: &str,
    subscriber_jid: &str,
    max_subscriptions: i64,
) -> Result<Option<PepSubscription>> {
    subscribe_pep_node_with_outbox(
        pool,
        owner_id,
        node,
        subscriber_jid,
        max_subscriptions,
        &Uuid::new_v4().to_string(),
        &[],
    )
    .await
}

#[allow(clippy::too_many_arguments)]
#[cfg(any(test, feature = "test-support"))]
pub async fn subscribe_pep_node_with_outbox(
    pool: &PgPool,
    owner_id: Uuid,
    node: &str,
    subscriber_jid: &str,
    max_subscriptions: i64,
    requested_subid: &str,
    outbox: &[super::PubSubOutboxInsert],
) -> Result<Option<PepSubscription>> {
    let subscriber_jid = northstar_xmpp_types::jid::canonicalize(subscriber_jid)?;
    let subscriber_bare = northstar_xmpp_types::jid::canonical_bare_key(&subscriber_jid)?;
    let mut transaction = super::pubsub::begin_bounded_pubsub_mutation(pool).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 4))")
        .bind(&subscriber_bare)
        .execute(&mut *transaction)
        .await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 5))")
        .bind(format!("{owner_id}:{node}"))
        .execute(&mut *transaction)
        .await?;
    let existing = sqlx::query("SELECT subid FROM pep_subscriptions WHERE owner_id=$1 AND node=$2 AND subscriber_jid=$3 FOR UPDATE")
        .bind(owner_id).bind(node).bind(&subscriber_jid).fetch_optional(&mut *transaction).await?;
    if let Some(row) = existing {
        super::enqueue_pubsub_outbox_in_transaction(&mut transaction, outbox).await?;
        transaction.commit().await?;
        return Ok(Some(PepSubscription {
            jid: subscriber_jid,
            subid: row.get("subid"),
        }));
    }
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pep_subscriptions WHERE split_part(subscriber_jid, '/', 1)=$1",
    )
    .bind(&subscriber_bare)
    .fetch_one(&mut *transaction)
    .await?;
    if count >= max_subscriptions {
        transaction.rollback().await?;
        return Ok(None);
    }
    let node_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM pep_subscriptions WHERE owner_id=$1 AND node=$2")
            .bind(owner_id)
            .bind(node)
            .fetch_one(&mut *transaction)
            .await?;
    if node_count >= PEP_MAX_SUBSCRIBERS_PER_NODE {
        transaction.rollback().await?;
        return Ok(None);
    }
    let subid = requested_subid.to_owned();
    sqlx::query(
        "INSERT INTO pep_subscriptions(owner_id,node,subscriber_jid,subid) VALUES($1,$2,$3,$4)",
    )
    .bind(owner_id)
    .bind(node)
    .bind(&subscriber_jid)
    .bind(&subid)
    .execute(&mut *transaction)
    .await?;
    super::enqueue_pubsub_outbox_in_transaction(&mut transaction, outbox).await?;
    transaction.commit().await?;
    Ok(Some(PepSubscription {
        jid: subscriber_jid,
        subid,
    }))
}

#[cfg(any(test, feature = "test-support"))]
pub async fn unsubscribe_pep_node(
    pool: &PgPool,
    owner_id: Uuid,
    node: &str,
    subscriber_jid: &str,
    subid: Option<&str>,
) -> Result<Option<String>> {
    let subscriber_jid = northstar_xmpp_types::jid::canonicalize(subscriber_jid)?;
    let mut transaction = super::pubsub::begin_bounded_pubsub_mutation(pool).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 5))")
        .bind(format!("{owner_id}:{node}"))
        .execute(&mut *transaction)
        .await?;
    let row = sqlx::query("DELETE FROM pep_subscriptions WHERE owner_id=$1 AND node=$2 AND subscriber_jid=$3 AND ($4::TEXT IS NULL OR subid=$4) RETURNING subid")
        .bind(owner_id).bind(node).bind(&subscriber_jid).bind(subid).fetch_optional(&mut *transaction).await?;
    transaction.commit().await?;
    Ok(row.map(|row| row.get("subid")))
}

/// Atomically applies an owner's multi-subscription removal request.
/// Every `(jid, subid)` selector is validated while locked before any row is
/// deleted; a stale or invalid selector therefore cannot produce a partial
/// owner operation.
#[cfg(any(test, feature = "test-support"))]
pub async fn unsubscribe_pep_nodes_batch(
    pool: &PgPool,
    owner_id: Uuid,
    node: &str,
    changes: &[(String, Option<String>)],
) -> Result<bool> {
    let expected = changes
        .iter()
        .filter_map(|(jid, subid)| subid.as_ref().map(|subid| (jid.clone(), subid.clone())))
        .collect::<Vec<_>>();
    if expected.len() != changes.len() {
        // This compatibility wrapper cannot safely prepare an immutable
        // notification snapshot for selectors without a concrete subid.
        // Production callers resolve the current subid and commit the durable
        // event snapshot through `PubSubService`; this compatibility helper
        // intentionally exercises only the selector transaction.
        return unsubscribe_pep_nodes_batch_inner(pool, owner_id, node, changes, None, &[]).await;
    }
    unsubscribe_pep_nodes_batch_inner(pool, owner_id, node, changes, Some(&expected), &[]).await
}

#[cfg(any(test, feature = "test-support"))]
async fn unsubscribe_pep_nodes_batch_inner(
    pool: &PgPool,
    owner_id: Uuid,
    node: &str,
    changes: &[(String, Option<String>)],
    expected: Option<&[(String, String)]>,
    outbox: &[super::PubSubOutboxInsert],
) -> Result<bool> {
    if changes.is_empty() {
        return Ok(false);
    }
    let mut canonical = Vec::with_capacity(changes.len());
    let mut unique = std::collections::BTreeSet::new();
    for (jid, subid) in changes {
        let jid = northstar_xmpp_types::jid::canonicalize(jid)?;
        if !unique.insert((jid.clone(), subid.clone())) {
            return Ok(false);
        }
        canonical.push((jid, subid.as_deref()));
    }
    let expected = if let Some(expected) = expected {
        if expected.len() != canonical.len() {
            return Ok(false);
        }
        let mut canonical_expected = Vec::with_capacity(expected.len());
        let mut unique_expected = std::collections::BTreeSet::new();
        for (jid, subid) in expected {
            let jid = northstar_xmpp_types::jid::canonicalize(jid)?;
            if subid.is_empty() || !unique_expected.insert(jid.clone()) {
                return Ok(false);
            }
            canonical_expected.push((jid, subid.clone()));
        }
        Some(canonical_expected)
    } else {
        None
    };
    let mut transaction = super::pubsub::begin_bounded_pubsub_mutation(pool).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 5))")
        .bind(format!("{owner_id}:{node}"))
        .execute(&mut *transaction)
        .await?;
    for (index, (jid, subid)) in canonical.iter().enumerate() {
        let stored: Option<String> = sqlx::query_scalar(
            "SELECT subid FROM pep_subscriptions WHERE owner_id=$1 AND node=$2 AND subscriber_jid=$3 FOR UPDATE",
        )
        .bind(owner_id)
        .bind(node)
        .bind(jid)
        .fetch_optional(&mut *transaction)
        .await?;
        if stored.as_deref().is_none()
            || subid.is_some_and(|expected| stored.as_deref() != Some(expected))
            || expected.as_ref().is_some_and(|expected| {
                expected[index].0 != *jid || stored.as_deref() != Some(expected[index].1.as_str())
            })
        {
            transaction.rollback().await?;
            return Ok(false);
        }
    }
    for (jid, subid) in canonical {
        let removed = sqlx::query("DELETE FROM pep_subscriptions WHERE owner_id=$1 AND node=$2 AND subscriber_jid=$3 AND ($4::TEXT IS NULL OR subid=$4)")
            .bind(owner_id)
            .bind(node)
            .bind(jid)
            .bind(subid)
            .execute(&mut *transaction)
            .await?;
        if removed.rows_affected() != 1 {
            transaction.rollback().await?;
            return Ok(false);
        }
    }
    super::enqueue_pubsub_outbox_in_transaction(&mut transaction, outbox).await?;
    transaction.commit().await?;
    Ok(true)
}

/// Returns explicit subscriptions which should receive a last-item event when
/// this exact resource becomes available. A bare subscription applies to all
/// of the subscriber's resources, while a full-JID subscription applies only
/// to the resource named by the subscription. A subscription of an earlier
/// account at a local address is not returned (see `pep_incarnation`).
pub async fn pep_subscriptions_for_available_resource(
    pool: &PgPool,
    subscriber_jid: &str,
    local_domain: &str,
) -> Result<Vec<PepPresenceSubscription>> {
    let subscriber_jid = northstar_xmpp_types::jid::canonical_session_key(subscriber_jid)?;
    let subscriber_bare = northstar_xmpp_types::jid::canonical_bare_key(&subscriber_jid)?;
    let rows = sqlx::query(concat!(
        "SELECT p.owner_id, u.username, p.node FROM pep_subscriptions p JOIN users u ON u.id=p.owner_id WHERE p.state='subscribed' AND p.subscriber_jid IN ($1,$2) AND ",
        crate::pep_subscription_is_current!("p", "$3"),
        " ORDER BY p.owner_id,p.node LIMIT 1000",
    ))
    .bind(&subscriber_jid)
    .bind(&subscriber_bare)
    .bind(local_domain)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .iter()
        .map(|row| PepPresenceSubscription {
            owner_id: row.get("owner_id"),
            owner_username: row.get("username"),
            node: row.get("node"),
        })
        .collect())
}

/// Atomically publishes a batch and applies the node's retention policy.
///
/// `false` means an explicit publish-options precondition did not match the
/// existing node. No item in the batch is written in that case.
#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::too_many_arguments)]
pub async fn publish_pep_items(
    pool: &PgPool,
    owner_id: Uuid,
    node: &str,
    requested: PepNodeConfig,
    enforce_preconditions: bool,
    items: &[(&str, &str)],
    quotas: PepQuotas,
    actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
) -> Result<PepPublishOutcome> {
    Ok(publish_pep_items_with_change(
        pool,
        owner_id,
        node,
        requested,
        enforce_preconditions,
        items,
        quotas,
        actor_credential,
    )
    .await?
    .0)
}

/// Returns whether the publication changed at least one requested item.  The
/// comparison and write share the owner advisory lock, so concurrent retries
/// cannot both be classified as a content change and emit duplicate events.
#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::too_many_arguments)]
pub async fn publish_pep_items_with_change(
    pool: &PgPool,
    owner_id: Uuid,
    node: &str,
    requested: PepNodeConfig,
    enforce_preconditions: bool,
    items: &[(&str, &str)],
    quotas: PepQuotas,
    actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
) -> Result<(PepPublishOutcome, bool)> {
    publish_pep_items_with_change_and_outbox(
        pool,
        owner_id,
        node,
        requested,
        enforce_preconditions,
        items,
        quotas,
        &[],
        actor_credential,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
#[cfg(any(test, feature = "test-support"))]
pub async fn publish_pep_items_with_change_and_outbox(
    pool: &PgPool,
    owner_id: Uuid,
    node: &str,
    requested: PepNodeConfig,
    enforce_preconditions: bool,
    items: &[(&str, &str)],
    quotas: PepQuotas,
    outbox: &[super::PubSubOutboxInsert],
    actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
) -> Result<(PepPublishOutcome, bool)> {
    publish_pep_items_with_change_and_outbox_policy(
        pool,
        owner_id,
        node,
        requested,
        enforce_preconditions,
        items,
        quotas,
        outbox,
        true,
        actor_credential,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
#[cfg(any(test, feature = "test-support"))]
async fn publish_pep_items_with_change_and_outbox_policy(
    pool: &PgPool,
    owner_id: Uuid,
    node: &str,
    requested: PepNodeConfig,
    enforce_preconditions: bool,
    items: &[(&str, &str)],
    quotas: PepQuotas,
    outbox: &[super::PubSubOutboxInsert],
    require_content_change: bool,
    actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
) -> Result<(PepPublishOutcome, bool)> {
    let mut transaction = super::pubsub::begin_bounded_pubsub_mutation(pool).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::TEXT, 2))")
        .bind(owner_id.to_string())
        .execute(&mut *transaction)
        .await?;
    let item_ids = items
        .iter()
        .map(|(item_id, _)| *item_id)
        .collect::<Vec<_>>();
    let previous = sqlx::query(
        "SELECT item_id,payload FROM pep_items WHERE owner_id=$1 AND node=$2 AND item_id=ANY($3) FOR UPDATE",
    )
    .bind(owner_id)
    .bind(node)
    .bind(&item_ids)
    .fetch_all(&mut *transaction)
    .await?
    .into_iter()
    .map(|row| (row.get::<String, _>("item_id"), row.get::<String, _>("payload")))
    .collect::<std::collections::HashMap<_, _>>();
    let changed = previous.len() != items.len()
        || items
            .iter()
            .any(|(item_id, payload)| previous.get(*item_id).map(String::as_str) != Some(*payload));
    let outcome = publish_pep_items_in_transaction(
        &mut transaction,
        owner_id,
        node,
        &requested,
        enforce_preconditions,
        items,
        quotas,
        actor_credential,
    )
    .await?;
    if outcome == PepPublishOutcome::Published {
        if changed || !require_content_change {
            super::enqueue_pubsub_outbox_in_transaction(&mut transaction, outbox).await?;
        }
        transaction.commit().await?;
    } else {
        transaction.rollback().await?;
    }
    Ok((outcome, outcome == PepPublishOutcome::Published && changed))
}

#[allow(clippy::too_many_arguments)]
pub async fn publish_pep_items_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    owner_id: Uuid,
    node: &str,
    requested: &PepNodeConfig,
    enforce_preconditions: bool,
    items: &[(&str, &str)],
    quotas: PepQuotas,
    actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
) -> Result<PepPublishOutcome> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pep_nodes WHERE owner_id = $1 AND node = $2)",
    )
    .bind(owner_id)
    .bind(node)
    .fetch_one(&mut **transaction)
    .await?;
    if !exists {
        let node_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM pep_nodes WHERE owner_id = $1")
                .bind(owner_id)
                .fetch_one(&mut **transaction)
                .await?;
        if node_count >= quotas.max_nodes {
            return Ok(PepPublishOutcome::QuotaExceeded);
        }
    }
    create_pep_node_row(transaction, owner_id, node, requested, actor_credential).await?;
    let actual = lock_pep_node_config(transaction, owner_id, node, true)
        .await?
        .context("PEP node owner is not an enabled account")?;
    let requested = northstar_pubsub_core::PepNodeConfig::from(requested.clone());
    let actual = northstar_pubsub_core::PepNodeConfig::from(actual);
    if let Some(rejection) = pep_publish_config_decision(
        &requested,
        enforce_preconditions,
        Some(&actual),
        items.len(),
    ) {
        return Ok(match rejection {
            PepPublishConfigRejection::PreconditionNotMet => PepPublishOutcome::PreconditionFailed,
            PepPublishConfigRejection::MaxItemsExceeded => PepPublishOutcome::MaxItemsExceeded,
        });
    }
    if actual.persist_items {
        let (item_ids, payloads): (Vec<&str>, Vec<&str>) = items.iter().copied().unzip();
        let published = sqlx::query_scalar::<_, Option<bool>>(
            "SELECT northstar_pep_items_publish($1,$2,$3,$4,$5)",
        )
        .bind(owner_id)
        .bind(node)
        .bind(&item_ids)
        .bind(&payloads)
        .bind(northstar_pubsub_core::presented_credential(
            actor_credential,
        ))
        .fetch_one(&mut **transaction)
        .await?;
        anyhow::ensure!(
            published == Some(true),
            "PEP items were not published to a locked node"
        );
    }
    let stored_bytes: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(octet_length(payload)), 0)::BIGINT FROM pep_items WHERE owner_id = $1",
    )
    .bind(owner_id)
    .fetch_one(&mut **transaction)
    .await?;
    if stored_bytes > quotas.max_storage_bytes {
        return Ok(PepPublishOutcome::QuotaExceeded);
    }
    Ok(PepPublishOutcome::Published)
}

pub async fn replace_pep_items_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    owner_id: Uuid,
    node: &str,
    config: &PepNodeConfig,
    items: &[(&str, &str)],
    quotas: PepQuotas,
    actor_credential: Option<&northstar_pubsub_core::PubSubActorCredential>,
) -> Result<PepPublishOutcome> {
    if items.len() > config.max_items as usize {
        return Ok(PepPublishOutcome::MaxItemsExceeded);
    }
    let node_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pep_nodes WHERE owner_id = $1")
        .bind(owner_id)
        .fetch_one(&mut **transaction)
        .await?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pep_nodes WHERE owner_id = $1 AND node = $2)",
    )
    .bind(owner_id)
    .bind(node)
    .fetch_one(&mut **transaction)
    .await?;
    if !exists && node_count >= quotas.max_nodes {
        return Ok(PepPublishOutcome::QuotaExceeded);
    }
    let (item_ids, payloads): (Vec<&str>, Vec<&str>) = items.iter().copied().unzip();
    let replaced = sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_pep_items_replace($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
    )
    .bind(owner_id)
    .bind(node)
    .bind(&config.access_model)
    .bind(config.max_items)
    .bind(config.persist_items)
    .bind(&config.send_last_published_item)
    .bind(config.deliver_notifications)
    .bind(&config.roster_groups_allowed)
    .bind(&config.access_whitelist)
    .bind(&item_ids)
    .bind(&payloads)
    .bind(northstar_pubsub_core::presented_credential(
        actor_credential,
    ))
    .fetch_one(&mut **transaction)
    .await?;
    anyhow::ensure!(
        replaced == Some(true),
        "PEP node items were not replaced for an enabled owner"
    );
    let stored_bytes: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(octet_length(payload)), 0)::BIGINT FROM pep_items WHERE owner_id = $1",
    )
    .bind(owner_id)
    .fetch_one(&mut **transaction)
    .await?;
    if stored_bytes > quotas.max_storage_bytes {
        return Ok(PepPublishOutcome::QuotaExceeded);
    }
    Ok(PepPublishOutcome::Published)
}

#[cfg(any(test, feature = "test-support"))]
pub async fn retract_pep_items(
    pool: &PgPool,
    owner_id: Uuid,
    node: &str,
    item_ids: &[&str],
) -> Result<Option<u64>> {
    retract_pep_items_with_outbox(pool, owner_id, node, item_ids, &[]).await
}

#[cfg(any(test, feature = "test-support"))]
pub async fn retract_pep_items_with_outbox(
    pool: &PgPool,
    owner_id: Uuid,
    node: &str,
    item_ids: &[&str],
    outbox: &[super::PubSubOutboxInsert],
) -> Result<Option<u64>> {
    let mut transaction = super::pubsub::begin_bounded_pubsub_mutation(pool).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::TEXT, 2))")
        .bind(owner_id.to_string())
        .execute(&mut *transaction)
        .await?;
    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM pep_nodes WHERE owner_id = $1 AND node = $2)",
    )
    .bind(owner_id)
    .bind(node)
    .fetch_one(&mut *transaction)
    .await?;
    if !exists {
        transaction.rollback().await?;
        return Ok(None);
    }
    let matched: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pep_items WHERE owner_id = $1 AND node = $2 AND item_id = ANY($3)",
    )
    .bind(owner_id)
    .bind(node)
    .bind(item_ids)
    .fetch_one(&mut *transaction)
    .await?;
    if matched != item_ids.len() as i64 {
        transaction.rollback().await?;
        return Ok(Some(0));
    }
    let result = sqlx::query(
        "DELETE FROM pep_items WHERE owner_id = $1 AND node = $2 AND item_id = ANY($3)",
    )
    .bind(owner_id)
    .bind(node)
    .bind(item_ids)
    .execute(&mut *transaction)
    .await?;
    super::enqueue_pubsub_outbox_in_transaction(&mut transaction, outbox).await?;
    transaction.commit().await?;
    Ok(Some(result.rows_affected()))
}

pub fn default_pep_node_config(node: &str) -> PepNodeConfig {
    (&northstar_pubsub_core::default_pep_node_config(node)).into()
}

pub async fn pep_items_with_timestamp(
    pool: &PgPool,
    owner_id: Uuid,
    node: &str,
    limit: i64,
) -> Result<Vec<PepItem>> {
    let rows = sqlx::query("SELECT item_id, payload, updated_at FROM pep_items WHERE owner_id=$1 AND node=$2 ORDER BY updated_at DESC, item_id DESC LIMIT $3")
        .bind(owner_id).bind(node).bind(limit.clamp(1, 100)).fetch_all(pool).await?;
    Ok(rows
        .iter()
        .map(|row| PepItem {
            item_id: row.get("item_id"),
            payload: row.get("payload"),
            updated_at: row.get("updated_at"),
        })
        .collect())
}
