//! Migration 0228 moves every runtime write and row lock on
//! `pubsub_affiliations`, `pubsub_subscriptions` and `pubsub_digest_queue`
//! behind capability functions. Runtime keeps only SELECT on the tables, so
//! these tests call the routines with the arguments a compromised runtime
//! could choose and pin the invariants the routines now own. Effects are
//! checked in a later statement, and the lock tests show that every count or
//! limit check waits for the same lock the runtime holds.

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

// 0244: these tests pin the capabilities' own invariants with actors of
// another domain, which present no stream credential; the stream binding of
// hosted actors is in `pubsub::actor_binding`.
const DOMAIN: &str = "remote.test";

fn bare(prefix: &str) -> String {
    format!(
        "{prefix}-{}@{DOMAIN}",
        &Uuid::new_v4().simple().to_string()[..12]
    )
}

fn subid(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::new_v4().simple())
}

async fn create_node(connection: &mut PgConnection, id: Uuid, creator: &str, access_model: &str) {
    let created: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_pubsub_node_create($1,$2,$3,$4,'publishers',10,NULL,NULL,\
         TRUE,TRUE,TRUE,TRUE,'never','leaf',TRUE,FALSE,FALSE,NULL,NULL,1024,0,'owner','{}',\
         100,pg_catalog.clock_timestamp(),'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
    )
    .bind(id)
    .bind(format!("subscription-{}", id.simple()))
    .bind(creator)
    .bind(access_model)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(created, Some(true));
}

async fn committed_node(pool: &PgPool, creator: &str, access_model: &str) -> Uuid {
    let id = Uuid::new_v4();
    let mut connection = pool.acquire().await.unwrap();
    create_node(&mut connection, id, creator, access_model).await;
    id
}

async fn delete_node(pool: &PgPool, id: Uuid) {
    let mut cleanup = pool.acquire().await.unwrap();
    sqlx::query("DELETE FROM pubsub_digest_queue WHERE subscription_node_id=$1")
        .bind(id)
        .execute(&mut *cleanup)
        .await
        .unwrap();
    sqlx::query("DELETE FROM pubsub_nodes WHERE id=$1")
        .bind(id)
        .execute(&mut *cleanup)
        .await
        .unwrap();
}

#[allow(clippy::too_many_arguments)]
async fn subscribe(
    connection: &mut PgConnection,
    node: Uuid,
    requester: &str,
    subscriber: &str,
    state: &str,
    subid: &str,
    max_subscriptions: i64,
) -> Result<Option<bool>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT northstar_pubsub_subscribe($1,$2,$3,$4,$5,$6,$7,FALSE,NULL,NULL,NULL,NULL,\
         NULL,NULL,NULL,NULL,pg_catalog.clock_timestamp(),'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
    )
    .bind(node)
    .bind(requester)
    .bind(subscriber)
    .bind(state)
    .bind(subid)
    .bind(max_subscriptions)
    .bind(DOMAIN)
    .fetch_one(&mut *connection)
    .await
}

async fn owner_set(
    connection: &mut PgConnection,
    node: Uuid,
    requester: &str,
    changes: &[(&str, &str, Option<&str>)],
) -> Result<Option<bool>, sqlx::Error> {
    let jids: Vec<&str> = changes.iter().map(|change| change.0).collect();
    let states: Vec<&str> = changes.iter().map(|change| change.1).collect();
    let subids: Vec<Option<&str>> = changes.iter().map(|change| change.2).collect();
    sqlx::query_scalar(
        "SELECT northstar_pubsub_subscriptions_owner_set($1,$2,$3,$4,$5,\
         pg_catalog.clock_timestamp(),'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
    )
    .bind(node)
    .bind(requester)
    .bind(&jids)
    .bind(&states)
    .bind(&subids)
    .fetch_one(&mut *connection)
    .await
}

async fn affiliations_apply(
    connection: &mut PgConnection,
    node: Uuid,
    requester: &str,
    changes: &[(&str, &str)],
) -> Option<bool> {
    let (jids, affiliations): (Vec<&str>, Vec<&str>) = changes.iter().copied().unzip();
    sqlx::query_scalar(
        "SELECT northstar_pubsub_affiliations_apply($1,$2,$3,$4,pg_catalog.clock_timestamp(),'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
    )
    .bind(node)
    .bind(requester)
    .bind(&jids)
    .bind(&affiliations)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

async fn subscription_state(
    connection: &mut PgConnection,
    node: Uuid,
    subscriber: &str,
) -> Option<String> {
    sqlx::query_scalar("SELECT state::text FROM pubsub_subscriptions WHERE node_id=$1 AND jid=$2")
        .bind(node)
        .bind(subscriber)
        .fetch_optional(&mut *connection)
        .await
        .unwrap()
}

async fn queued_digests(connection: &mut PgConnection, node: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT pg_catalog.count(*) FROM pubsub_digest_queue WHERE subscription_node_id=$1",
    )
    .bind(node)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

fn assert_lock_timeout(error: sqlx::Error) {
    assert_eq!(
        error
            .as_database_error()
            .and_then(|database| database.code())
            .as_deref(),
        Some("55P03"),
        "{error}"
    );
}

async fn waiting_transaction(pool: &PgPool) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut transaction = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '300ms'")
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_subscribe_counts_every_resource_and_subscribes_only_the_requester() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    let owner = bare("owner");
    let subscriber = bare("subscriber");
    let first = Uuid::new_v4();
    let second = Uuid::new_v4();
    create_node(&mut transaction, first, &owner, "open").await;
    create_node(&mut transaction, second, &owner, "open").await;

    // Malformed input is refused before anything is read.
    for (requester, state) in [
        (format!("{subscriber}/resource"), "subscribed"),
        (subscriber.clone(), "unconfigured"),
    ] {
        assert_eq!(
            subscribe(
                &mut transaction,
                first,
                &requester,
                &format!("{subscriber}/a"),
                state,
                &subid("bad"),
                10,
            )
            .await
            .unwrap(),
            None
        );
    }
    // A requester cannot subscribe somebody else.
    let victim = bare("victim");
    assert_eq!(
        subscribe(
            &mut transaction,
            first,
            &subscriber,
            &format!("{victim}/a"),
            "subscribed",
            &subid("victim"),
            10,
        )
        .await
        .unwrap(),
        Some(false)
    );
    // The account limit counts every resource of the bare JID on every node.
    assert_eq!(
        subscribe(
            &mut transaction,
            first,
            &subscriber,
            &format!("{subscriber}/a"),
            "subscribed",
            &subid("a"),
            1,
        )
        .await
        .unwrap(),
        Some(true)
    );
    for (node, resource) in [(first, "b"), (second, "a"), (second, "b")] {
        assert_eq!(
            subscribe(
                &mut transaction,
                node,
                &subscriber,
                &format!("{subscriber}/{resource}"),
                "subscribed",
                &subid(resource),
                1,
            )
            .await
            .unwrap(),
            Some(false),
            "{resource} on {node} passed a full account limit"
        );
    }
    let live: i64 = sqlx::query_scalar(
        "SELECT pg_catalog.count(*) FROM pubsub_subscriptions \
         WHERE pg_catalog.split_part(jid,'/',1)=$1",
    )
    .bind(&subscriber)
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    assert_eq!(live, 1);
    assert_eq!(
        subscription_state(&mut transaction, first, &format!("{victim}/a")).await,
        None
    );
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_subscribe_waits_for_the_bare_jid_subscription_lock() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    let owner = bare("lock-owner");
    let subscriber = bare("lock-subscriber");
    let node = committed_node(&pool, &owner, "open").await;

    // Another resource of the same account holds the subscribe lock, so the
    // limit check must wait for it rather than count beside it.
    let mut first = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1, 2))")
        .bind(&subscriber)
        .execute(&mut *first)
        .await
        .unwrap();
    let mut second = waiting_transaction(&pool).await;
    let error = subscribe(
        &mut second,
        node,
        &subscriber,
        &format!("{subscriber}/b"),
        "subscribed",
        &subid("lock"),
        1,
    )
    .await
    .expect_err("subscription must wait for the bare JID's subscribe lock");
    assert_lock_timeout(error);
    second.rollback().await.unwrap();
    first.rollback().await.unwrap();
    delete_node(&pool, node).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_pending_subscriptions_are_approved_only_by_an_owner() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    let owner = bare("owner");
    let subscriber = bare("subscriber");
    let node = Uuid::new_v4();
    create_node(&mut transaction, node, &owner, "authorize").await;
    let full = format!("{subscriber}/a");
    let pending_subid = subid("pending");

    // An unaffiliated subscriber of an authorize node may only ask.
    assert_eq!(
        subscribe(
            &mut transaction,
            node,
            &subscriber,
            &full,
            "subscribed",
            &pending_subid,
            10
        )
        .await
        .unwrap(),
        Some(false)
    );
    assert_eq!(
        subscribe(
            &mut transaction,
            node,
            &subscriber,
            &full,
            "pending",
            &pending_subid,
            10
        )
        .await
        .unwrap(),
        Some(true)
    );
    // Neither the subscriber nor a stranger can approve the request, and
    // the owner path cannot be used to subscribe either.
    for requester in [subscriber.as_str(), "stranger@remote.test"] {
        let resolved: Option<bool> = sqlx::query_scalar(
            "SELECT northstar_pubsub_subscription_resolve($1,$2,$3,$4,TRUE,\
             pg_catalog.clock_timestamp(),'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
        )
        .bind(node)
        .bind(requester)
        .bind(&full)
        .bind(&pending_subid)
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
        assert_eq!(resolved, Some(false));
        assert_eq!(
            owner_set(
                &mut transaction,
                node,
                requester,
                &[(&full, "subscribed", Some(&pending_subid))],
            )
            .await
            .unwrap(),
            Some(false)
        );
    }
    assert_eq!(
        subscription_state(&mut transaction, node, &full)
            .await
            .as_deref(),
        Some("pending")
    );
    // Granting the subscriber publisher approves its pending request.
    assert_eq!(
        affiliations_apply(
            &mut transaction,
            node,
            &owner,
            &[(&subscriber, "publisher")]
        )
        .await,
        Some(true)
    );
    assert_eq!(
        subscription_state(&mut transaction, node, &full)
            .await
            .as_deref(),
        Some("subscribed")
    );
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_affiliations_keep_an_owner_and_purge_outcasts() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    let owner = bare("owner");
    let subscriber = bare("subscriber");
    let node = Uuid::new_v4();
    create_node(&mut transaction, node, &owner, "open").await;
    let full = format!("{subscriber}/a");
    assert_eq!(
        subscribe(
            &mut transaction,
            node,
            &subscriber,
            &full,
            "subscribed",
            &subid("a"),
            10
        )
        .await
        .unwrap(),
        Some(true)
    );
    let enqueued: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_pubsub_digest_snapshot_enqueue($1,$2,$3,'<event/>',1000,ARRAY['online'])",
    )
    .bind(Uuid::new_v4())
    .bind(node)
    .bind(&full)
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    assert_eq!(enqueued, Some(true));

    // Malformed lists, a non-owner and the removal of the last owner write
    // nothing.
    assert_eq!(
        affiliations_apply(
            &mut transaction,
            node,
            &owner,
            &[(&subscriber, "member"), (&subscriber, "member")]
        )
        .await,
        None
    );
    assert_eq!(
        affiliations_apply(&mut transaction, node, &owner, &[(&full, "member")]).await,
        None
    );
    assert_eq!(
        affiliations_apply(
            &mut transaction,
            node,
            &subscriber,
            &[(&subscriber, "owner")]
        )
        .await,
        Some(false)
    );
    assert_eq!(
        affiliations_apply(&mut transaction, node, &owner, &[(&owner, "member")]).await,
        Some(false)
    );
    // Handing ownership over in the same request keeps an owner.
    assert_eq!(
        affiliations_apply(
            &mut transaction,
            node,
            &owner,
            &[(&owner, "none"), (&subscriber, "owner")]
        )
        .await,
        Some(true)
    );
    let owners: Vec<String> = sqlx::query_scalar(
        "SELECT jid FROM pubsub_affiliations WHERE node_id=$1 AND affiliation='owner'",
    )
    .bind(node)
    .fetch_all(&mut *transaction)
    .await
    .unwrap();
    assert_eq!(owners, vec![subscriber.clone()]);
    // An outcast loses its subscriptions and queued digests.
    assert_eq!(
        affiliations_apply(
            &mut transaction,
            node,
            &subscriber,
            &[(&owner, "owner"), (&subscriber, "outcast")]
        )
        .await,
        Some(true)
    );
    assert_eq!(
        subscription_state(&mut transaction, node, &full).await,
        None
    );
    assert_eq!(queued_digests(&mut transaction, node).await, 0);
    assert_eq!(
        subscribe(
            &mut transaction,
            node,
            &subscriber,
            &full,
            "subscribed",
            &subid("b"),
            10
        )
        .await
        .unwrap(),
        Some(false)
    );
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_owner_subscription_changes_keep_the_node_limit() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    let owner = bare("owner");
    let node = Uuid::new_v4();
    create_node(&mut transaction, node, &owner, "open").await;
    let fill = format!("fill-{}", &Uuid::new_v4().simple().to_string()[..12]);
    fill_node(&mut transaction, node, &fill, 10_000, 0).await;
    let first_member = format!("{fill}-1@{DOMAIN}/a");
    let newcomer = format!("{owner}/a");
    let newcomer_subid = subid("newcomer");

    assert_eq!(
        owner_set(
            &mut transaction,
            node,
            &owner,
            &[(&newcomer, "subscribed", Some(&newcomer_subid))]
        )
        .await
        .unwrap(),
        Some(false)
    );
    assert_eq!(
        subscription_state(&mut transaction, node, &newcomer).await,
        None
    );
    // Removing one subscription in the same request makes room.
    assert_eq!(
        owner_set(
            &mut transaction,
            node,
            &owner,
            &[
                (&first_member, "none", None),
                (&newcomer, "subscribed", Some(&newcomer_subid)),
            ]
        )
        .await
        .unwrap(),
        Some(true)
    );
    let live: i64 =
        sqlx::query_scalar("SELECT pg_catalog.count(*) FROM pubsub_subscriptions WHERE node_id=$1")
            .bind(node)
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert_eq!(live, 10_000);
    assert_eq!(
        subscription_state(&mut transaction, node, &newcomer)
            .await
            .as_deref(),
        Some("subscribed")
    );
    transaction.rollback().await.unwrap();
}

/// An owner decides about the subscriptions that exist and adds only their own
/// JIDs (XEP-0060 section 8.8): nobody gets the events of a node without
/// having asked for them.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_an_owner_adds_only_their_own_subscriptions() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let owner = bare("adding-owner");
    let node = Uuid::new_v4();
    create_node(tx, node, &owner, "authorize").await;
    let requester = bare("asked");
    let pending = format!("{requester}/a");
    let pending_subid = subid("asked");
    assert_eq!(
        subscribe(
            tx,
            node,
            &requester,
            &pending,
            "pending",
            &pending_subid,
            10
        )
        .await
        .unwrap(),
        Some(true)
    );

    // An entity that did not ask is refused in every state, and the valid
    // change beside it is not made either. Another resource of a subscriber
    // did not ask either, nor did a JID that only looks like the owner's.
    let new_subid = subid("new");
    for stranger in [
        format!("{}/a", bare("stranger")),
        bare("stranger"),
        format!("{requester}/b"),
        requester.clone(),
        format!("{owner}.example/a"),
        DOMAIN.to_owned(),
    ] {
        for state in ["subscribed", "pending", "unconfigured"] {
            assert_eq!(
                owner_set(
                    tx,
                    node,
                    &owner,
                    &[
                        (&pending, "subscribed", Some(&pending_subid)),
                        (&stranger, state, Some(&new_subid)),
                    ]
                )
                .await
                .unwrap(),
                Some(false),
                "{stranger} {state}"
            );
            assert_eq!(subscription_state(tx, node, &stranger).await, None);
            assert_eq!(
                subscription_state(tx, node, &pending).await.as_deref(),
                Some("pending")
            );
        }
    }

    // Approving the request, and adding the owner's own JIDs, works.
    let own_full = format!("{owner}/desk");
    let own_subids = [subid("own"), subid("own")];
    assert_eq!(
        owner_set(
            tx,
            node,
            &owner,
            &[
                (&pending, "subscribed", Some(&pending_subid)),
                (&owner, "subscribed", Some(&own_subids[0])),
                (&own_full, "subscribed", Some(&own_subids[1])),
            ]
        )
        .await
        .unwrap(),
        Some(true)
    );
    for jid in [&pending, &owner, &own_full] {
        assert_eq!(
            subscription_state(tx, node, jid).await.as_deref(),
            Some("subscribed"),
            "{jid}"
        );
    }

    // An owner removes a subscription and cannot bring it back; removing one
    // that is not there stays harmless.
    assert_eq!(
        owner_set(tx, node, &owner, &[(&pending, "none", None)])
            .await
            .unwrap(),
        Some(true)
    );
    assert_eq!(
        owner_set(tx, node, &owner, &[(&pending, "none", None)])
            .await
            .unwrap(),
        Some(true)
    );
    assert_eq!(
        owner_set(
            tx,
            node,
            &owner,
            &[(&pending, "subscribed", Some(&new_subid))]
        )
        .await
        .unwrap(),
        Some(false)
    );

    // A lease that ran out is no subscription any more.
    let lapsed = format!("{}/a", bare("lapsed"));
    sqlx::query(
        "INSERT INTO pubsub_subscriptions(node_id,jid,state,subid,expire) \
         VALUES($1,$2,'subscribed',$3,pg_catalog.clock_timestamp()-interval '1 minute')",
    )
    .bind(node)
    .bind(&lapsed)
    .bind(subid("lapsed"))
    .execute(&mut *tx)
    .await
    .unwrap();
    assert_eq!(
        owner_set(
            tx,
            node,
            &owner,
            &[(&lapsed, "subscribed", Some(&new_subid))]
        )
        .await
        .unwrap(),
        Some(false)
    );
    transaction.rollback().await.unwrap();
}

/// One domain that this server does not host holds at most a quarter of the
/// 10,000 places, whether its users subscribe or an owner adds their own JIDs.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_one_remote_domain_takes_a_quarter_of_the_places() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let owner = "quarter-owner@other.test".to_owned();
    let node = Uuid::new_v4();
    create_node(tx, node, &owner, "open").await;
    // 2,499 places of the domain itself; an expired lease, a subdomain and a
    // domain with the same ending do not count.
    sqlx::query(
        "INSERT INTO pubsub_subscriptions(node_id,jid,state,subid,expire) \
         SELECT $1,CASE WHEN n = 1 THEN 'other.test/a' ELSE 'q-'||n||'@other.test/a' END, \
                'subscribed','quarter-'||n,NULL::timestamptz \
           FROM pg_catalog.generate_series(1,2499) n \
          UNION ALL VALUES \
                ($1,'lapsed@other.test/a','subscribed','quarter-lapsed', \
                 pg_catalog.clock_timestamp()-interval '1 minute'), \
                ($1,'q@sub.other.test/a','subscribed','quarter-sub',NULL), \
                ($1,'q@another.test/a','subscribed','quarter-another',NULL)",
    )
    .bind(node)
    .execute(&mut *tx)
    .await
    .unwrap();

    let mut subscribed = Vec::new();
    for (bare_jid, accepted) in [
        ("last@other.test", true),
        ("late@other.test", false),
        ("somebody@remote.test", true),
    ] {
        let place = subid("quarter");
        assert_eq!(
            subscribe(
                tx,
                node,
                bare_jid,
                &format!("{bare_jid}/a"),
                "subscribed",
                &place,
                10
            )
            .await
            .unwrap(),
            Some(accepted),
            "{bare_jid}"
        );
        subscribed.push(place);
    }
    // Who already holds a place subscribes again without needing another.
    assert_eq!(
        subscribe(
            tx,
            node,
            "last@other.test",
            "last@other.test/a",
            "subscribed",
            &subscribed[0],
            10
        )
        .await
        .unwrap(),
        Some(true)
    );

    // The owner's own JID counts for the same domain; a place that the same
    // request gives back can be used.
    let own = format!("{owner}/a");
    let own_subid = subid("own");
    assert_eq!(
        owner_set(tx, node, &owner, &[(&own, "subscribed", Some(&own_subid))])
            .await
            .unwrap(),
        Some(false)
    );
    assert_eq!(
        owner_set(
            tx,
            node,
            &owner,
            &[
                (&own, "subscribed", Some(&own_subid)),
                ("q-2@other.test/a", "none", None),
            ]
        )
        .await
        .unwrap(),
        Some(true)
    );
    let held: i64 = sqlx::query_scalar(
        "SELECT pg_catalog.count(*) FROM pubsub_subscriptions \
          WHERE node_id=$1 AND pg_catalog.split_part(jid,'/',1) ~ '(^|@)other[.]test$'",
    )
    .bind(node)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(held, 2_500);
    transaction.rollback().await.unwrap();

    // Users of this server are not limited by their domain.
    let local_owner = bare("quarter-owner");
    let local_node = committed_node(&pool, &local_owner, "open").await;
    sqlx::query(
        "INSERT INTO pubsub_subscriptions(node_id,jid,state,subid) \
         SELECT $1,'q-'||n||'@local.test/a','subscribed','quarter-'||n \
           FROM pg_catalog.generate_series(1,2500) n",
    )
    .bind(local_node)
    .execute(&pool)
    .await
    .unwrap();
    let local = format!("quarter-{}@local.test", Uuid::new_v4().simple());
    let account = crate::support::local_account(&pool, &local).await;
    let mut connection = pool.acquire().await.unwrap();
    let credential =
        crate::support::stream_credential_in(&mut connection, account, &format!("{local}/a")).await;
    let accepted: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_pubsub_subscribe($1,$2,$2||'/a','subscribed',$3,10,'local.test',FALSE,\
         NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,pg_catalog.clock_timestamp(),$4)",
    )
    .bind(local_node)
    .bind(&local)
    .bind(subid("quarter"))
    .bind(&credential)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(accepted, Some(true));
    drop(connection);
    delete_node(&pool, local_node).await;
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(account)
        .execute(&pool)
        .await
        .unwrap();
}

/// A node has at most 10,000 affiliations; a full node still takes changes
/// that do not add one.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_a_node_has_at_most_ten_thousand_affiliations() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let owner = bare("affiliation-owner");
    let node = Uuid::new_v4();
    create_node(tx, node, &owner, "open").await;
    // With the owner: 9,999.
    sqlx::query(
        "INSERT INTO pubsub_affiliations(node_id,jid,affiliation) \
         SELECT $1,'aff-'||n||'@remote.test','member' FROM pg_catalog.generate_series(1,9998) n",
    )
    .bind(node)
    .execute(&mut *tx)
    .await
    .unwrap();
    type Change = (&'static str, &'static str);
    let steps: [(&[Change], bool, i64); 6] = [
        (
            &[
                ("new-1@remote.test", "member"),
                ("new-2@remote.test", "outcast"),
            ],
            false,
            9_999,
        ),
        (&[("new-1@remote.test", "member")], true, 10_000),
        (&[("new-2@remote.test", "outcast")], false, 10_000),
        // Another role, and removing one that is not there, need no place.
        (
            &[
                ("aff-1@remote.test", "publisher"),
                ("nobody@remote.test", "none"),
            ],
            true,
            10_000,
        ),
        (
            &[
                ("new-2@remote.test", "outcast"),
                ("aff-2@remote.test", "none"),
            ],
            true,
            10_000,
        ),
        (&[("aff-3@remote.test", "none")], true, 9_999),
    ];
    for (changes, accepted, expected) in steps {
        assert_eq!(
            affiliations_apply(tx, node, &owner, changes).await,
            Some(accepted),
            "{changes:?}"
        );
        let held: i64 = sqlx::query_scalar(
            "SELECT pg_catalog.count(*) FROM pubsub_affiliations WHERE node_id=$1",
        )
        .bind(node)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(held, expected, "{changes:?}");
    }
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_owner_subscription_changes_wait_for_the_node_row_lock() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    let owner = bare("node-lock-owner");
    let node = committed_node(&pool, &owner, "open").await;

    let mut first = pool.begin().await.unwrap();
    let locked: Option<Uuid> = sqlx::query_scalar("SELECT northstar_pubsub_node_lock($1)")
        .bind(node)
        .fetch_one(&mut *first)
        .await
        .unwrap();
    assert_eq!(locked, Some(node));
    let mut second = waiting_transaction(&pool).await;
    let newcomer = format!("{}/a", bare("newcomer"));
    let error = owner_set(
        &mut second,
        node,
        &owner,
        &[(&newcomer, "subscribed", Some(&subid("node-lock")))],
    )
    .await
    .expect_err("the node subscription limit must be counted under the node row lock");
    assert_lock_timeout(error);
    second.rollback().await.unwrap();
    first.rollback().await.unwrap();
    delete_node(&pool, node).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_digest_queue_keeps_its_limits_under_the_recipient_lock() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    let owner = bare("digest-owner");
    let subscriber = format!("{}/a", bare("digest-subscriber"));

    // The recipient lock serializes every enqueue path.
    let mut first = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1, 3))")
        .bind(&subscriber)
        .execute(&mut *first)
        .await
        .unwrap();
    let mut second = waiting_transaction(&pool).await;
    let error = sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_pubsub_digest_snapshot_enqueue($1,$2,$3,'<event/>',1000,ARRAY['online'])",
    )
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4())
    .bind(&subscriber)
    .fetch_one(&mut *second)
    .await
    .expect_err("a digest enqueue must wait for the recipient lock");
    assert_lock_timeout(error);
    second.rollback().await.unwrap();
    first.rollback().await.unwrap();

    let mut transaction = pool.begin().await.unwrap();
    let node = Uuid::new_v4();
    create_node(&mut transaction, node, &owner, "open").await;
    let bare_subscriber = subscriber.split('/').next().unwrap().to_owned();
    assert_eq!(
        subscribe(
            &mut transaction,
            node,
            &bare_subscriber,
            &subscriber,
            "subscribed",
            &subid("digest"),
            10,
        )
        .await
        .unwrap(),
        Some(true)
    );
    sqlx::query(
        "UPDATE pubsub_subscriptions SET digest=TRUE, digest_frequency=1000 WHERE node_id=$1",
    )
    .bind(node)
    .execute(&mut *transaction)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO pubsub_digest_queue(id,subscription_node_id,subscriber_jid,event_xml,deliver_after) \
         SELECT gen_random_uuid(),$1,$2,'<event/>',now()+interval '1 hour' \
           FROM pg_catalog.generate_series(1,999)",
    )
    .bind(node)
    .bind(&subscriber)
    .execute(&mut *transaction)
    .await
    .unwrap();
    // The thousandth row fits; the next one, on every path, does not.
    let legacy = "SELECT northstar_pubsub_digest_enqueue($1,$2,'<event/>',1000)";
    for expected in [Some(true), Some(false)] {
        let enqueued: Option<bool> = sqlx::query_scalar(legacy)
            .bind(node)
            .bind(&subscriber)
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
        assert_eq!(enqueued, expected);
    }
    let snapshot: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_pubsub_digest_snapshot_enqueue($1,$2,$3,'<event/>',1000,ARRAY['online'])",
    )
    .bind(Uuid::new_v4())
    .bind(node)
    .bind(&subscriber)
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    assert_eq!(snapshot, Some(false));
    assert_eq!(queued_digests(&mut transaction, node).await, 1000);
    // Malformed input is refused.
    let empty: Option<bool> =
        sqlx::query_scalar("SELECT northstar_pubsub_digest_enqueue($1,$2,'',1000)")
            .bind(node)
            .bind(&subscriber)
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert_eq!(empty, None);
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_digest_release_and_acknowledge_touch_only_claimed_rows() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    sqlx::query("DELETE FROM pubsub_digest_queue")
        .execute(&mut *transaction)
        .await
        .unwrap();
    let node = Uuid::new_v4();
    create_node(&mut transaction, node, &bare("claim-owner"), "open").await;
    let subscriber = format!("{}/a", bare("claim-subscriber"));
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "INSERT INTO pubsub_digest_queue(id,subscription_node_id,subscriber_jid,event_xml,deliver_after) \
         SELECT gen_random_uuid(),$1,$2,'<event/>',now()-interval '1 minute' \
           FROM pg_catalog.generate_series(1,3) RETURNING id",
    )
    .bind(node)
    .bind(&subscriber)
    .fetch_all(&mut *transaction)
    .await
    .unwrap();

    for (sql, expected) in [
        (
            "SELECT northstar_pubsub_digests_acknowledge($1)",
            Some(0_i64),
        ),
        ("SELECT northstar_pubsub_digests_release($1)", Some(0)),
    ] {
        let touched: Option<i64> = sqlx::query_scalar(sql)
            .bind(&ids)
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
        assert_eq!(touched, expected, "{sql} acted on unclaimed digests");
    }
    let empty: Option<i64> =
        sqlx::query_scalar("SELECT northstar_pubsub_digests_acknowledge('{}')")
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert_eq!(empty, None);
    let refused: i64 =
        sqlx::query_scalar("SELECT pg_catalog.count(*) FROM northstar_pubsub_digests_claim(0)")
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert_eq!(refused, 0);
    assert_eq!(queued_digests(&mut transaction, node).await, 3);

    let claimed: Vec<Uuid> =
        sqlx::query_scalar("SELECT digest_id FROM northstar_pubsub_digests_claim(2)")
            .fetch_all(&mut *transaction)
            .await
            .unwrap();
    assert_eq!(claimed.len(), 2);
    let released: Option<i64> = sqlx::query_scalar("SELECT northstar_pubsub_digests_release($1)")
        .bind(&ids)
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(released, Some(2));
    let claimed: Vec<Uuid> =
        sqlx::query_scalar("SELECT digest_id FROM northstar_pubsub_digests_claim(1)")
            .fetch_all(&mut *transaction)
            .await
            .unwrap();
    assert_eq!(claimed.len(), 1);
    let acknowledged: Option<i64> =
        sqlx::query_scalar("SELECT northstar_pubsub_digests_acknowledge($1)")
            .bind(&ids)
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert_eq!(acknowledged, Some(1));
    assert_eq!(queued_digests(&mut transaction, node).await, 2);
    transaction.rollback().await.unwrap();
}

/// Fills `node` with `live` live subscriptions and `expired` expired leases,
/// each of a distinct account, the way the owner-limit test fills its node.
/// Fills a node from nine domains, because one remote domain gets at most a
/// quarter of the places. The first member and the expired ones are from
/// `DOMAIN`.
async fn fill_node(
    connection: &mut PgConnection,
    node: Uuid,
    prefix: &str,
    live: i64,
    expired: i64,
) {
    sqlx::query(
        "INSERT INTO pubsub_subscriptions(node_id,jid,state,subid,expire) \
         SELECT $1,$2||'-'||n||'@'||CASE WHEN n = 1 OR n > $3 THEN 'remote.test' \
                                         ELSE 'fill-'||(n % 8)||'.test' END||'/a', \
                'subscribed',$2||'-sub-'||n, \
                CASE WHEN n > $3 THEN pg_catalog.clock_timestamp() - interval '1 minute' END \
           FROM pg_catalog.generate_series(1,$3+$4) n",
    )
    .bind(node)
    .bind(prefix)
    .bind(live)
    .bind(expired)
    .execute(&mut *connection)
    .await
    .unwrap();
}

async fn live_node_subscriptions(connection: &mut PgConnection, node: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT pg_catalog.count(*) FROM pubsub_subscriptions \
          WHERE node_id=$1 AND (expire IS NULL OR expire > pg_catalog.clock_timestamp())",
    )
    .bind(node)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_subscribe_keeps_the_node_subscription_limit() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    let owner = bare("owner");
    let node = Uuid::new_v4();
    create_node(&mut transaction, node, &owner, "open").await;
    let fill = format!("fill-{}", &Uuid::new_v4().simple().to_string()[..12]);
    // 9,999 live subscriptions and one expired lease, which does not count.
    fill_node(&mut transaction, node, &fill, 9_999, 1).await;

    let last = bare("last");
    let last_full = format!("{last}/a");
    assert_eq!(
        subscribe(
            &mut transaction,
            node,
            &last,
            &last_full,
            "subscribed",
            &subid("last"),
            10
        )
        .await
        .unwrap(),
        Some(true),
        "the 10,000th live subscription must be accepted"
    );
    assert_eq!(
        live_node_subscriptions(&mut transaction, node).await,
        10_000
    );

    let late = bare("late");
    let late_full = format!("{late}/a");
    assert_eq!(
        subscribe(
            &mut transaction,
            node,
            &late,
            &late_full,
            "subscribed",
            &subid("late"),
            10
        )
        .await
        .unwrap(),
        Some(false),
        "the 10,001st live subscription must be refused"
    );
    assert_eq!(
        subscription_state(&mut transaction, node, &late_full).await,
        None
    );
    // The expired lease's account subscribes anew, so it needs a place too.
    let lapsed = format!("{fill}-10000@{DOMAIN}");
    assert_eq!(
        subscribe(
            &mut transaction,
            node,
            &lapsed,
            &format!("{lapsed}/a"),
            "subscribed",
            &subid("lapsed"),
            10
        )
        .await
        .unwrap(),
        Some(false)
    );

    // Subscribers that already hold a live subscription resubscribe with
    // their subid; they are not counted again, so a full node accepts them.
    let member = format!("{fill}-1@{DOMAIN}");
    assert_eq!(
        subscribe(
            &mut transaction,
            node,
            &member,
            &format!("{member}/a"),
            "subscribed",
            &format!("{fill}-sub-1"),
            10
        )
        .await
        .unwrap(),
        Some(true)
    );
    let last_subid: String =
        sqlx::query_scalar("SELECT subid FROM pubsub_subscriptions WHERE node_id=$1 AND jid=$2")
            .bind(node)
            .bind(&last_full)
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert_eq!(
        subscribe(
            &mut transaction,
            node,
            &last,
            &last_full,
            "subscribed",
            &last_subid,
            10
        )
        .await
        .unwrap(),
        Some(true)
    );
    assert_eq!(
        live_node_subscriptions(&mut transaction, node).await,
        10_000
    );
    transaction.rollback().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_subscribe_admits_one_of_two_concurrent_subscribers_for_the_last_place() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    let owner = bare("race-owner");
    let node = committed_node(&pool, &owner, "open").await;
    let fill = format!("race-{}", &Uuid::new_v4().simple().to_string()[..12]);
    {
        let mut connection = pool.acquire().await.unwrap();
        fill_node(&mut connection, node, &fill, 9_999, 0).await;
    }

    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
    let contenders = ["race-a", "race-b"].map(|prefix| {
        let pool = pool.clone();
        let barrier = barrier.clone();
        tokio::spawn(async move {
            let requester = bare(prefix);
            let subscriber = format!("{requester}/a");
            let mut transaction = pool.begin().await.unwrap();
            barrier.wait().await;
            let accepted = subscribe(
                &mut transaction,
                node,
                &requester,
                &subscriber,
                "subscribed",
                &subid(prefix),
                10,
            )
            .await
            .unwrap();
            // Hold the node lock for a while, so the other contender is
            // still waiting for it when this one commits.
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            transaction.commit().await.unwrap();
            accepted
        })
    });
    let mut outcomes = Vec::new();
    for contender in contenders {
        outcomes.push(contender.await.unwrap());
    }
    outcomes.sort();
    assert_eq!(outcomes, vec![Some(false), Some(true)]);
    {
        let mut connection = pool.acquire().await.unwrap();
        assert_eq!(live_node_subscriptions(&mut connection, node).await, 10_000);
        sqlx::query("DELETE FROM pubsub_subscriptions WHERE node_id=$1")
            .bind(node)
            .execute(&mut *connection)
            .await
            .unwrap();
    }
    delete_node(&pool, node).await;
}
