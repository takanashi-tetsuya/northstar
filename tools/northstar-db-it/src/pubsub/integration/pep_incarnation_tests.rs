//! Explicit PEP subscriptions of local accounts belong to one account
//! incarnation (C9-06, migration 0168).

use super::integration_pool;
use northstar_pubsub_application::{PepSubscribeCommand, PubSubService};
use northstar_pubsub_core::{
    PepSubscribeOutcome, PepSubscribeSnapshot, PepSubscribeWrite, PepSubscriptionActor,
    PubSubAccount,
};
use northstar_workflows::pubsub_repository::{test_pubsub_service, PostgresPubSubRepository};
use sqlx::PgPool;
use uuid::Uuid;

const DOMAIN: &str = "example.test";

async fn account(pool: &PgPool, username: &str) -> PubSubAccount {
    let id = Uuid::new_v4();
    let auth_generation = sqlx::query_scalar(
        "INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test') RETURNING auth_generation",
    )
    .bind(id)
    .bind(username)
    .fetch_one(pool)
    .await
    .unwrap();
    PubSubAccount {
        id,
        username: username.to_owned(),
        auth_generation,
        stream_credential: Some(
            northstar_pubsub_postgres::issue_test_stream_credential(
                pool,
                id,
                &format!("{}@example.test/test", username),
            )
            .await
            .unwrap(),
        ),
    }
}

async fn open_node(pool: &PgPool, owner: Uuid, node: &str) {
    sqlx::query(
        "INSERT INTO pep_nodes(owner_id,node,access_model,max_items,send_last_published_item)
         VALUES($1,$2,'open',10,'on_sub_and_presence')",
    )
    .bind(owner)
    .bind(node)
    .execute(pool)
    .await
    .unwrap();
}

/// An unbound row as written before migration 0168, created at `at`.
async fn legacy_row(pool: &PgPool, owner: Uuid, node: &str, jid: &str, subid: &str, at: &str) {
    sqlx::query(
        "INSERT INTO pep_subscriptions(owner_id,node,subscriber_jid,subid,created_at,updated_at)
         VALUES($1,$2,$3,$4,$5::timestamptz,$5::timestamptz)",
    )
    .bind(owner)
    .bind(node)
    .bind(jid)
    .bind(subid)
    .bind(at)
    .execute(pool)
    .await
    .unwrap();
}

async fn subscribe(
    service: &PubSubService<PostgresPubSubRepository>,
    owner: &PubSubAccount,
    node: &str,
    jid: &str,
    local: Option<&PubSubAccount>,
    max_subscriptions: i64,
    peer: Option<&northstar_pubsub_core::PubSubActorCredential>,
) -> PepSubscribeOutcome {
    let subid = Uuid::new_v4().to_string();
    service
        .subscribe_pep_node(
            PepSubscribeCommand::from(PepSubscribeWrite {
                owner,
                actor: PepSubscriptionActor {
                    jid,
                    local_account: local,
                    peer_credential: peer,
                },
                node,
                subscriber_jid: jid,
                max_subscriptions,
                requested_subid: &subid,
            }),
            &|_: &PepSubscribeSnapshot| Ok(Vec::new()),
        )
        .await
        .unwrap()
        .outcome
}

fn subid(outcome: PepSubscribeOutcome) -> String {
    match outcome {
        PepSubscribeOutcome::Subscribed(subscription) => subscription.subid,
        other => panic!("subscription was not accepted: {other:?}"),
    }
}

async fn subscribers(
    service: &PubSubService<PostgresPubSubRepository>,
    owner: Uuid,
    node: &str,
) -> Vec<(String, String)> {
    let mut rows = service
        .pep_subscribers(owner, node)
        .await
        .unwrap()
        .into_iter()
        .map(|subscription| (subscription.jid, subscription.subid))
        .collect::<Vec<_>>();
    rows.sort();
    rows
}

async fn available_nodes(
    service: &PubSubService<PostgresPubSubRepository>,
    resource: &str,
) -> Vec<String> {
    service
        .pep_subscriptions_for_available_resource(resource)
        .await
        .unwrap()
        .into_iter()
        .map(|subscription| subscription.node)
        .collect()
}

async fn binding(pool: &PgPool, owner: Uuid, node: &str, jid: &str) -> Option<Option<Uuid>> {
    sqlx::query_scalar(
        "SELECT subscriber_user_id FROM pep_subscriptions
          WHERE owner_id=$1 AND node=$2 AND subscriber_jid=$3",
    )
    .bind(owner)
    .bind(node)
    .bind(jid)
    .fetch_optional(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_recreated_local_account_inherits_no_explicit_subscription() {
    let (_, pool) = integration_pool(4).await;
    let service = test_pubsub_service(pool.clone(), DOMAIN);
    let suffix = Uuid::new_v4().simple().to_string();
    let owner = account(&pool, &format!("pep-owner-{suffix}")).await;
    let node = format!("urn:test:pep:incarnation:{suffix}");
    open_node(&pool, owner.id, &node).await;
    let username = format!("pep-subscriber-{suffix}");
    let jid = format!("{username}@{DOMAIN}");
    let remote = format!("friend-{suffix}@remote.test");

    let first = account(&pool, &username).await;
    let first_subid = subid(subscribe(&service, &owner, &node, &jid, Some(&first), 10, None).await);
    // A remote subscriber is proven by its connection's peer credential (0249).
    let peer = crate::support::peer_pubsub_credential(&pool, "remote.test").await;
    let remote_subid =
        subid(subscribe(&service, &owner, &node, &remote, None, 10, Some(&peer)).await);
    assert_eq!(
        binding(&pool, owner.id, &node, &jid).await,
        Some(Some(first.id))
    );
    assert_eq!(binding(&pool, owner.id, &node, &remote).await, Some(None));
    assert_eq!(
        available_nodes(&service, &format!("{jid}/phone")).await,
        vec![node.clone()]
    );

    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(first.id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(binding(&pool, owner.id, &node, &jid).await, None);
    assert_eq!(
        subscribers(&service, owner.id, &node).await,
        vec![(remote.clone(), remote_subid.clone())]
    );

    let second = account(&pool, &username).await;
    assert!(available_nodes(&service, &format!("{jid}/phone"))
        .await
        .is_empty());
    let second_subid =
        subid(subscribe(&service, &owner, &node, &jid, Some(&second), 10, None).await);
    assert_ne!(second_subid, first_subid);
    assert_eq!(
        binding(&pool, owner.id, &node, &jid).await,
        Some(Some(second.id))
    );
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn rows_from_before_the_binding_count_only_for_the_account_that_made_them() {
    let (_, pool) = integration_pool(4).await;
    let service = test_pubsub_service(pool.clone(), DOMAIN);
    let suffix = Uuid::new_v4().simple().to_string();
    let owner = account(&pool, &format!("pep-legacy-owner-{suffix}")).await;
    let node = format!("urn:test:pep:legacy:{suffix}");
    let other_node = format!("urn:test:pep:legacy-other:{suffix}");
    open_node(&pool, owner.id, &node).await;
    open_node(&pool, owner.id, &other_node).await;

    // The current account made this subscription: it still counts, is reused
    // with its subid, and is bound on reuse.
    let kept = account(&pool, &format!("pep-kept-{suffix}")).await;
    let kept_jid = format!("{}@{DOMAIN}", kept.username);
    legacy_row(
        &pool,
        owner.id,
        &node,
        &kept_jid,
        &format!("kept-{suffix}"),
        "now",
    )
    .await;
    // An earlier account at this address made these; the current account
    // was created later, so they neither count nor fill its quota.
    let fresh = account(&pool, &format!("pep-fresh-{suffix}")).await;
    let fresh_jid = format!("{}@{DOMAIN}", fresh.username);
    for (index, target) in [&node, &other_node].into_iter().enumerate() {
        legacy_row(
            &pool,
            owner.id,
            target,
            &fresh_jid,
            &format!("stale-{index}-{suffix}"),
            "2000-01-01T00:00:00Z",
        )
        .await;
    }
    // A federated subscriber keeps its address-scoped row.
    let remote = format!("friend-{suffix}@remote.test");
    legacy_row(
        &pool,
        owner.id,
        &node,
        &remote,
        &format!("remote-{suffix}"),
        "2000-01-01T00:00:00Z",
    )
    .await;

    assert_eq!(
        subscribers(&service, owner.id, &node).await,
        vec![
            (remote.clone(), format!("remote-{suffix}")),
            (kept_jid.clone(), format!("kept-{suffix}")),
        ]
    );
    assert!(available_nodes(&service, &format!("{fresh_jid}/phone"))
        .await
        .is_empty());
    assert_eq!(
        available_nodes(&service, &format!("{kept_jid}/phone")).await,
        vec![node.clone()]
    );

    assert_eq!(
        subid(subscribe(&service, &owner, &node, &kept_jid, Some(&kept), 10, None).await),
        format!("kept-{suffix}")
    );
    assert_eq!(
        binding(&pool, owner.id, &node, &kept_jid).await,
        Some(Some(kept.id))
    );

    let replaced =
        subid(subscribe(&service, &owner, &node, &fresh_jid, Some(&fresh), 1, None).await);
    assert_ne!(replaced, format!("stale-0-{suffix}"));
    assert_eq!(
        binding(&pool, owner.id, &node, &fresh_jid).await,
        Some(Some(fresh.id))
    );
    assert_eq!(
        binding(&pool, owner.id, &other_node, &fresh_jid).await,
        Some(None)
    );
    assert!(subscribers(&service, owner.id, &other_node)
        .await
        .is_empty());
    assert_eq!(binding(&pool, owner.id, &node, &remote).await, Some(None));
}
