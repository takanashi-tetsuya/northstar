//! Migration 0215 moves every runtime write and row lock on `pubsub_nodes`,
//! `pubsub_items`, `pubsub_collection_members` and `pubsub_node_redirects`
//! behind capability functions. Runtime keeps only SELECT on the tables, so
//! these tests call the routines with the arguments a compromised runtime
//! could choose and pin the invariants the routines now own. Effects are
//! checked in a later statement, and the lock tests show that every count or
//! quota check waits for the same lock the runtime holds.

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

// 0244: these tests pin the capabilities' own invariants with actors of
// another domain, which present no stream credential; the stream binding of
// hosted actors is in `pubsub::actor_binding`.
const DOMAIN: &str = "remote.test";

fn jid(prefix: &str) -> String {
    format!(
        "{prefix}-{}@{DOMAIN}",
        &Uuid::new_v4().simple().to_string()[..12]
    )
}

fn node_name(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::new_v4().simple())
}

#[allow(clippy::too_many_arguments)]
async fn create_node(
    connection: &mut PgConnection,
    id: Uuid,
    node: &str,
    creator: &str,
    node_type: &str,
    max_items: i32,
    children_max: i32,
    max_nodes: i64,
) -> Option<bool> {
    sqlx::query_scalar(
        "SELECT northstar_pubsub_node_create($1,$2,$3,'open','publishers',$4,NULL,NULL,\
         TRUE,TRUE,TRUE,TRUE,'never',$5,TRUE,FALSE,FALSE,NULL,NULL,1024,$6,'owner','{}',\
         $7,pg_catalog.clock_timestamp(),'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
    )
    .bind(id)
    .bind(node)
    .bind(creator)
    .bind(max_items)
    .bind(node_type)
    .bind(children_max)
    .bind(max_nodes)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

async fn publish(
    connection: &mut PgConnection,
    node: Uuid,
    publisher: &str,
    items: &[(&str, &str)],
    max_storage_bytes: i64,
) -> Option<bool> {
    let (ids, payloads): (Vec<&str>, Vec<&str>) = items.iter().copied().unzip();
    sqlx::query_scalar(
        "SELECT northstar_pubsub_items_publish($1,$2,$3,$4,$5,pg_catalog.clock_timestamp(),'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
    )
    .bind(node)
    .bind(publisher)
    .bind(&ids)
    .bind(&payloads)
    .bind(max_storage_bytes)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

async fn edge_insert(
    connection: &mut PgConnection,
    collection: Uuid,
    child: Uuid,
    requester: &str,
) -> Option<bool> {
    sqlx::query_scalar(
        "SELECT northstar_pubsub_collection_edge_insert($1,$2,$3,pg_catalog.clock_timestamp(),'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
    )
    .bind(collection)
    .bind(child)
    .bind(requester)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

async fn stored_items(connection: &mut PgConnection, node: Uuid) -> Vec<String> {
    sqlx::query_scalar("SELECT item_id FROM pubsub_items WHERE node_id=$1 ORDER BY created_at")
        .bind(node)
        .fetch_all(&mut *connection)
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

async fn delete_creator_nodes(pool: &PgPool, creator: &str) {
    let mut cleanup = pool.acquire().await.unwrap();
    sqlx::query("DELETE FROM pubsub_nodes WHERE creator_jid=$1")
        .bind(creator)
        .execute(&mut *cleanup)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_node_create_rejects_bad_input_and_enforces_the_node_quota() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    let creator = jid("creator");
    let first = Uuid::new_v4();
    let name = node_name("quota");

    assert_eq!(
        create_node(
            &mut transaction,
            first,
            &name,
            &format!("{creator}/res"),
            "leaf",
            10,
            0,
            5
        )
        .await,
        None,
        "a full JID is not a node creator"
    );
    assert_eq!(
        create_node(&mut transaction, first, &name, &creator, "leaf", 0, 0, 5).await,
        None,
        "max_items must be positive"
    );
    assert_eq!(
        create_node(&mut transaction, first, &name, &creator, "leaf", 10, 0, -1).await,
        None,
        "a negative node quota is invalid"
    );
    assert_eq!(
        create_node(&mut transaction, first, &name, &creator, "leaf", 10, 0, 1).await,
        Some(true)
    );
    let owners: Vec<String> = sqlx::query_scalar(
        "SELECT jid FROM pubsub_affiliations WHERE node_id=$1 AND affiliation='owner'",
    )
    .bind(first)
    .fetch_all(&mut *transaction)
    .await
    .unwrap();
    assert_eq!(owners, vec![creator.clone()]);
    assert_eq!(
        create_node(
            &mut transaction,
            Uuid::new_v4(),
            &name,
            &jid("other"),
            "leaf",
            10,
            0,
            5
        )
        .await,
        Some(false),
        "a taken node name is refused"
    );
    assert_eq!(
        create_node(
            &mut transaction,
            Uuid::new_v4(),
            &node_name("quota"),
            &creator,
            "leaf",
            10,
            0,
            1
        )
        .await,
        Some(false),
        "the creator's node quota is full"
    );
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_node_create_waits_for_the_creator_node_quota_lock() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    let creator = jid("quota-lock");
    let mut first = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1, 0))")
        .bind(&creator)
        .execute(&mut *first)
        .await
        .unwrap();
    let mut second = waiting_transaction(&pool).await;
    let error = sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_pubsub_node_create($1,$2,$3,'open','publishers',10,NULL,NULL,\
         TRUE,TRUE,TRUE,TRUE,'never','leaf',TRUE,FALSE,FALSE,NULL,NULL,1024,0,'owner','{}',\
         5,pg_catalog.clock_timestamp(),'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
    )
    .bind(Uuid::new_v4())
    .bind(node_name("quota-lock"))
    .bind(&creator)
    .fetch_one(&mut *second)
    .await
    .expect_err("node creation must wait for the creator's node-quota lock");
    assert_lock_timeout(error);
    second.rollback().await.unwrap();
    first.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_items_follow_the_node_limits_and_the_publisher_authority() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    let creator = jid("publisher");
    let node = Uuid::new_v4();
    assert_eq!(
        create_node(
            &mut transaction,
            node,
            &node_name("items"),
            &creator,
            "leaf",
            2,
            0,
            5
        )
        .await,
        Some(true)
    );

    assert_eq!(
        publish(
            &mut transaction,
            node,
            &creator,
            &[("a", "<x/>"), ("a", "<y/>")],
            1 << 20
        )
        .await,
        None,
        "duplicate item ids are invalid"
    );
    assert_eq!(
        publish(&mut transaction, node, &creator, &[], 1 << 20).await,
        None,
        "an empty publication is invalid"
    );
    assert_eq!(
        publish(
            &mut transaction,
            node,
            &jid("stranger"),
            &[("a", "<x/>")],
            1 << 20
        )
        .await,
        Some(false),
        "publish_model=publishers refuses an unaffiliated publisher"
    );
    assert_eq!(
        publish(
            &mut transaction,
            Uuid::new_v4(),
            &creator,
            &[("a", "<x/>")],
            1 << 20
        )
        .await,
        Some(false),
        "an unknown node is an authority failure"
    );
    let oversized = "x".repeat(1025);
    assert_eq!(
        publish(
            &mut transaction,
            node,
            &creator,
            &[("big", &oversized)],
            1 << 20
        )
        .await,
        Some(false),
        "a payload larger than max_payload_size is refused"
    );
    assert_eq!(
        publish(
            &mut transaction,
            node,
            &creator,
            &[("a", "<a/>"), ("b", "<b/>"), ("c", "<c/>")],
            1 << 20
        )
        .await,
        Some(true)
    );
    assert_eq!(
        stored_items(&mut transaction, node).await,
        vec!["b".to_owned(), "c".to_owned()],
        "max_items keeps the newest items"
    );
    assert_eq!(
        publish(&mut transaction, node, &creator, &[("d", "<dddd/>")], 10).await,
        Some(false),
        "the creator's storage quota is full"
    );
    assert_eq!(
        stored_items(&mut transaction, node).await,
        vec!["b".to_owned(), "c".to_owned()],
        "a refused publication leaves the stored items as they were"
    );
    assert_eq!(
        publish(&mut transaction, node, &creator, &[("d", "<d/>")], 8).await,
        Some(true),
        "the quota counts the items the node keeps after trimming"
    );
    assert_eq!(
        stored_items(&mut transaction, node).await,
        vec!["c".to_owned(), "d".to_owned()]
    );
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_items_publish_waits_for_the_creator_storage_quota_lock() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    let creator = jid("storage-lock");
    let node = Uuid::new_v4();
    {
        let mut setup = pool.acquire().await.unwrap();
        assert_eq!(
            create_node(
                &mut setup,
                node,
                &node_name("storage"),
                &creator,
                "leaf",
                10,
                0,
                5
            )
            .await,
            Some(true)
        );
    }
    let mut first = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1, 1))")
        .bind(&creator)
        .execute(&mut *first)
        .await
        .unwrap();
    let mut second = waiting_transaction(&pool).await;
    let error = sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_pubsub_items_publish($1,$2,$3,$4,1048576,pg_catalog.clock_timestamp(),'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
    )
    .bind(node)
    .bind(&creator)
    .bind(vec!["a"])
    .bind(vec!["<a/>"])
    .fetch_one(&mut *second)
    .await
    .expect_err("publishing must wait for the creator's storage-quota lock");
    assert_lock_timeout(error);
    second.rollback().await.unwrap();
    first.rollback().await.unwrap();
    delete_creator_nodes(&pool, &creator).await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_collection_edges_follow_ownership_and_the_child_limit() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    let owner = jid("collection");
    let stranger = jid("stranger");
    let collection = Uuid::new_v4();
    let first_leaf = Uuid::new_v4();
    let second_leaf = Uuid::new_v4();
    for (id, kind, children_max) in [
        (collection, "collection", 1),
        (first_leaf, "leaf", 0),
        (second_leaf, "leaf", 0),
    ] {
        assert_eq!(
            create_node(
                &mut transaction,
                id,
                &node_name("graph"),
                &owner,
                kind,
                10,
                children_max,
                10
            )
            .await,
            Some(true)
        );
    }

    assert_eq!(
        edge_insert(&mut transaction, collection, collection, &owner).await,
        None,
        "a node is never its own child"
    );
    assert_eq!(
        edge_insert(
            &mut transaction,
            collection,
            first_leaf,
            &format!("{owner}/res")
        )
        .await,
        None,
        "a full JID is not a requester"
    );
    assert_eq!(
        edge_insert(&mut transaction, collection, first_leaf, &stranger).await,
        Some(false),
        "only an owner of the child associates it"
    );
    assert_eq!(
        edge_insert(&mut transaction, first_leaf, second_leaf, &owner).await,
        Some(false),
        "a leaf has no children"
    );
    assert_eq!(
        edge_insert(&mut transaction, collection, first_leaf, &owner).await,
        Some(true)
    );
    assert_eq!(
        edge_insert(&mut transaction, collection, first_leaf, &owner).await,
        Some(true),
        "an existing edge is kept"
    );
    assert_eq!(
        edge_insert(&mut transaction, collection, second_leaf, &owner).await,
        Some(false),
        "children_max is full"
    );
    let children: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pubsub_collection_members WHERE collection_node_id=$1",
    )
    .bind(collection)
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    assert_eq!(children, 1);

    let removed: Option<bool> =
        sqlx::query_scalar("SELECT northstar_pubsub_collection_edge_delete($1,$2,$3,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')")
            .bind(collection)
            .bind(first_leaf)
            .bind(&stranger)
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert_eq!(
        removed,
        Some(false),
        "a stranger cannot dissociate the child"
    );
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_collection_edge_insert_waits_for_the_collection_graph_lock() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    let mut first = pool.begin().await.unwrap();
    sqlx::query(
        "SELECT pg_catalog.pg_advisory_xact_lock(\
         pg_catalog.hashtextextended('pubsub-collection-graph', 0))",
    )
    .execute(&mut *first)
    .await
    .unwrap();
    let mut second = waiting_transaction(&pool).await;
    let error = sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_pubsub_collection_edge_insert($1,$2,$3,pg_catalog.clock_timestamp(),'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
    )
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4())
    .bind(jid("graph-lock"))
    .fetch_one(&mut *second)
    .await
    .expect_err("the child-limit check must wait for the collection-graph lock");
    assert_lock_timeout(error);
    second.rollback().await.unwrap();
    first.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_node_owner_operations_refuse_other_requesters() {
    let pool = crate::support::operation_mutation_pool().await;
    crate::support::hosted_domain_recorded(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    let owner = jid("owner");
    let stranger = jid("stranger");
    let node = Uuid::new_v4();
    assert_eq!(
        create_node(
            &mut transaction,
            node,
            &node_name("owned"),
            &owner,
            "leaf",
            10,
            0,
            5
        )
        .await,
        Some(true)
    );
    assert_eq!(
        publish(&mut transaction, node, &owner, &[("a", "<a/>")], 1 << 20).await,
        Some(true)
    );

    let locked: Option<Uuid> = sqlx::query_scalar("SELECT northstar_pubsub_node_lock($1)")
        .bind(Uuid::new_v4())
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(locked, None, "an unknown node locks nothing");

    let purged: Option<bool> = sqlx::query_scalar("SELECT northstar_pubsub_node_purge($1,$2,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')")
        .bind(node)
        .bind(&stranger)
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(purged, Some(false));
    let retracted: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_pubsub_items_retract($1,$2,$3,pg_catalog.clock_timestamp(),'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
    )
    .bind(node)
    .bind(&stranger)
    .bind(vec!["a"])
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    assert_eq!(
        retracted,
        Some(false),
        "a stranger cannot retract the owner's item"
    );
    let deleted: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_pubsub_node_delete($1,$2,NULL,pg_catalog.clock_timestamp(),'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
    )
    .bind(node)
    .bind(&stranger)
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    assert_eq!(deleted, Some(false));
    assert_eq!(
        stored_items(&mut transaction, node).await,
        vec!["a".to_owned()]
    );

    let released: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_pubsub_account_nodes_release($1,$2,'forged-claim',$3,'admin',1,$4)",
    )
    .bind(Uuid::new_v4())
    .bind(&owner)
    .bind(Uuid::new_v4())
    .bind(vec![0_u8; 32])
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    assert_eq!(
        released,
        Some(false),
        "a release for an unknown account is refused"
    );
    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM pubsub_nodes WHERE id=$1")
        .bind(node)
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(remaining, 1);
    transaction.rollback().await.unwrap();
}
