//! Migration 0206 moves every runtime write and row lock on `pep_nodes`,
//! `pep_items` and `pep_subscriptions` behind capability functions. Runtime
//! keeps only SELECT on the tables, so these tests call the routines directly
//! with the arguments a compromised runtime could choose, and pin the
//! invariants the routines now own. Each test runs in one transaction it
//! rolls back, and checks each effect in a later statement.

use sqlx::PgConnection;
use uuid::Uuid;

const DOMAIN: &str = "local.test";

async fn account(connection: &mut PgConnection, prefix: &str, disabled: bool) -> (Uuid, String) {
    let id = Uuid::new_v4();
    let username = format!("{prefix}-{}", &id.simple().to_string()[..12]);
    sqlx::query(
        "INSERT INTO users(id,username,password_hash,is_disabled) VALUES($1,$2,'test-only',$3)",
    )
    .bind(id)
    .bind(&username)
    .bind(disabled)
    .execute(&mut *connection)
    .await
    .unwrap();
    (id, username)
}

async fn create_node(
    connection: &mut PgConnection,
    owner: Uuid,
    node: &str,
    access_model: &str,
    max_items: i32,
    persist_items: bool,
    credential: Option<&str>,
) -> Option<bool> {
    sqlx::query_scalar(
        "SELECT northstar_pep_node_create($1,$2,$3,$4,$5,'on_sub',TRUE,'{}','{}',$6)",
    )
    .bind(owner)
    .bind(node)
    .bind(access_model)
    .bind(max_items)
    .bind(persist_items)
    .bind(credential)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

async fn publish(
    connection: &mut PgConnection,
    owner: Uuid,
    node: &str,
    items: &[(&str, &str)],
    credential: Option<&str>,
) -> Option<bool> {
    let (ids, payloads): (Vec<&str>, Vec<&str>) = items.iter().copied().unzip();
    sqlx::query_scalar("SELECT northstar_pep_items_publish($1,$2,$3,$4,$5)")
        .bind(owner)
        .bind(node)
        .bind(&ids)
        .bind(&payloads)
        .bind(credential)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn stored_items(connection: &mut PgConnection, owner: Uuid, node: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT item_id FROM pep_items WHERE owner_id=$1 AND node=$2 ORDER BY item_id",
    )
    .bind(owner)
    .bind(node)
    .fetch_all(&mut *connection)
    .await
    .unwrap()
}

async fn subscribe(
    connection: &mut PgConnection,
    owner: Uuid,
    node: &str,
    jid: &str,
    subid: &str,
    account: Option<Uuid>,
    credential: Option<&str>,
) -> Option<bool> {
    sqlx::query_scalar("SELECT northstar_pep_subscription_insert($1,$2,$3,$4,$5,$6)")
        .bind(owner)
        .bind(node)
        .bind(jid)
        .bind(subid)
        .bind(account)
        .bind(credential)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pep_items_follow_the_node_configuration_of_an_enabled_owner() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let (owner, owner_name) = account(tx, "pep-cap-owner", false).await;
    let owner_credential =
        crate::support::stream_credential_in(tx, owner, &format!("{owner_name}@{DOMAIN}/pep"))
            .await;
    let (disabled, _) = account(tx, "pep-cap-disabled", true).await;

    assert_eq!(
        create_node(tx, owner, "kept", "open", 2, true, Some(&owner_credential)).await,
        Some(true)
    );
    assert_eq!(
        create_node(tx, owner, "kept", "open", 2, true, Some(&owner_credential)).await,
        Some(false)
    );
    assert_eq!(
        create_node(
            tx,
            owner,
            "bad",
            "everyone",
            2,
            true,
            Some(&owner_credential)
        )
        .await,
        None
    );
    assert_eq!(
        create_node(tx, owner, "bad", "open", 101, true, Some(&owner_credential)).await,
        None
    );
    // 0244: a disabled account has no live stream, so nothing proves it.
    crate::support::assert_refused_in(
        tx,
        sqlx::query_scalar(
            "SELECT northstar_pep_node_create($1,'kept','open',2,TRUE,'on_sub',TRUE,'{}','{}','RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
        )
        .bind(disabled),
    )
    .await;
    // Another account's credential does not prove the owner.
    crate::support::assert_refused_in(
        tx,
        sqlx::query_scalar(
            "SELECT northstar_pep_node_create($1,'kept','open',2,TRUE,'on_sub',TRUE,'{}','{}',$2)",
        )
        .bind(disabled)
        .bind(&owner_credential),
    )
    .await;

    // A publish keeps only the node's item limit of newest items.
    assert_eq!(
        publish(
            tx,
            owner,
            "kept",
            &[("a", "1"), ("b", "2"), ("c", "3")],
            Some(&owner_credential)
        )
        .await,
        Some(true)
    );
    assert_eq!(stored_items(tx, owner, "kept").await, ["b", "c"]);
    assert_eq!(
        publish(tx, owner, "missing", &[("a", "1")], Some(&owner_credential)).await,
        Some(false)
    );
    let mismatched: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_pep_items_publish($1,'kept',ARRAY['a','b'],ARRAY['1'],$2)",
    )
    .bind(owner)
    .bind(&owner_credential)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(mismatched, None);

    // A node that does not persist items stores none.
    assert_eq!(
        create_node(
            tx,
            owner,
            "transient",
            "open",
            10,
            false,
            Some(&owner_credential)
        )
        .await,
        Some(true)
    );
    assert_eq!(
        publish(
            tx,
            owner,
            "transient",
            &[("a", "1")],
            Some(&owner_credential)
        )
        .await,
        Some(true)
    );
    assert!(stored_items(tx, owner, "transient").await.is_empty());

    // Reconfiguring trims to the new limit, and to nothing when items are no
    // longer persisted.
    assert_eq!(
        publish(tx, owner, "kept", &[("d", "4")], Some(&owner_credential)).await,
        Some(true)
    );
    let configure =
        "SELECT northstar_pep_node_configure($1,$2,'open',$3,$4,'on_sub',TRUE,'{}','{}',$5)";
    let configured: Option<bool> = sqlx::query_scalar(configure)
        .bind(owner)
        .bind("kept")
        .bind(1)
        .bind(true)
        .bind(&owner_credential)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(configured, Some(true));
    assert_eq!(stored_items(tx, owner, "kept").await.len(), 1);
    let configured: Option<bool> = sqlx::query_scalar(configure)
        .bind(owner)
        .bind("kept")
        .bind(5)
        .bind(false)
        .bind(&owner_credential)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(configured, Some(true));
    assert!(stored_items(tx, owner, "kept").await.is_empty());
    sqlx::query("UPDATE users SET is_disabled=TRUE WHERE id=$1")
        .bind(owner)
        .execute(&mut *tx)
        .await
        .unwrap();
    // Disabling the owner invalidates its stream credential (0240), so the
    // node is neither reconfigured nor published to nor replaced.
    crate::support::assert_refused_in(
        tx,
        sqlx::query_scalar(configure)
            .bind(owner)
            .bind("kept")
            .bind(5)
            .bind(true)
            .bind(&owner_credential),
    )
    .await;
    crate::support::assert_refused_in(
        tx,
        sqlx::query_scalar(
            "SELECT northstar_pep_items_publish($1,'transient',ARRAY['a'],ARRAY['1'],$2)",
        )
        .bind(owner)
        .bind(&owner_credential),
    )
    .await;
    crate::support::assert_refused_in(
        tx,
        sqlx::query_scalar(
            "SELECT northstar_pep_items_replace($1,'kept','open',5,TRUE,'on_sub',TRUE,'{}','{}',
                 ARRAY['x'],ARRAY['y'],$2)",
        )
        .bind(owner)
        .bind(&owner_credential),
    )
    .await;
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pep_subscriptions_bind_only_the_matching_enabled_account() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let (owner, owner_name) = account(tx, "pep-sub-owner", false).await;
    let owner_credential =
        crate::support::stream_credential_in(tx, owner, &format!("{owner_name}@{DOMAIN}/pep"))
            .await;
    let (subscriber, subscriber_name) = account(tx, "pep-sub-reader", false).await;
    let (disabled, disabled_name) = account(tx, "pep-sub-disabled", true).await;
    assert_eq!(
        create_node(tx, owner, "feed", "open", 10, true, Some(&owner_credential)).await,
        Some(true)
    );
    let subscriber_jid = format!("{subscriber_name}@{DOMAIN}/phone");
    let subscriber_credential =
        crate::support::stream_credential_in(tx, subscriber, &subscriber_jid).await;
    let insert = "SELECT northstar_pep_subscription_insert($1,$2,$3,$4,$5,$6)";

    // 0244: the subscriber's own stream proves the account and its bare JID.
    crate::support::assert_refused_in(
        tx,
        sqlx::query_scalar(insert)
            .bind(owner)
            .bind("feed")
            .bind("stranger@local.test")
            .bind("s0")
            .bind(subscriber)
            .bind(&subscriber_credential),
    )
    .await;
    crate::support::assert_refused_in(
        tx,
        sqlx::query_scalar(insert)
            .bind(owner)
            .bind("feed")
            .bind(format!("{disabled_name}@{DOMAIN}"))
            .bind("s1")
            .bind(disabled)
            .bind(Option::<String>::None),
    )
    .await;
    crate::support::assert_refused_in(
        tx,
        sqlx::query_scalar(insert)
            .bind(owner)
            .bind("feed")
            .bind(&subscriber_jid)
            .bind("s1")
            .bind(subscriber)
            .bind(&owner_credential),
    )
    .await;
    // A hosted subscriber without its account is never stored unbound.
    crate::support::assert_refused_in(
        tx,
        sqlx::query_scalar(insert)
            .bind(owner)
            .bind("feed")
            .bind(&subscriber_jid)
            .bind("s1")
            .bind(Option::<Uuid>::None)
            .bind(Option::<String>::None),
    )
    .await;
    assert_eq!(
        subscribe(
            tx,
            owner,
            "missing",
            &subscriber_jid,
            "s2",
            Some(subscriber),
            Some(&subscriber_credential)
        )
        .await,
        Some(false)
    );
    assert_eq!(
        subscribe(
            tx,
            owner,
            "feed",
            &subscriber_jid,
            "",
            None,
            Some(crate::support::remote_peer_secret())
        )
        .await,
        None
    );

    // An unbound row left by an earlier release is bound once, to the
    // matching account proven by its own stream only.
    sqlx::query(
        "INSERT INTO pep_subscriptions(owner_id,node,subscriber_jid,subid) VALUES($1,'feed',$2,'s3')",
    )
    .bind(owner)
    .bind(&subscriber_jid)
    .execute(&mut *tx)
    .await
    .unwrap();
    let bind = "SELECT northstar_pep_subscription_bind($1,'feed',$2,$3,$4)";
    crate::support::assert_refused_in(
        tx,
        sqlx::query_scalar(bind)
            .bind(owner)
            .bind(&subscriber_jid)
            .bind(owner)
            .bind(&owner_credential),
    )
    .await;
    crate::support::assert_refused_in(
        tx,
        sqlx::query_scalar(bind)
            .bind(owner)
            .bind(&subscriber_jid)
            .bind(subscriber)
            .bind(Option::<String>::None),
    )
    .await;
    let bound: Option<bool> = sqlx::query_scalar(bind)
        .bind(owner)
        .bind(&subscriber_jid)
        .bind(subscriber)
        .bind(&subscriber_credential)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(bound, Some(true));
    let rebound: Option<bool> = sqlx::query_scalar(bind)
        .bind(owner)
        .bind(&subscriber_jid)
        .bind(subscriber)
        .bind(&subscriber_credential)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(rebound, Some(false), "a bound subscription is not rebound");

    // A node holds at most 10,000 subscriptions.
    sqlx::query(
        "INSERT INTO pep_subscriptions(owner_id,node,subscriber_jid,subid)
         SELECT $1,'feed','remote'||n||'@remote.test','bulk-'||n
           FROM pg_catalog.generate_series(1,9999) n",
    )
    .bind(owner)
    .execute(&mut *tx)
    .await
    .unwrap();
    assert_eq!(
        subscribe(
            tx,
            owner,
            "feed",
            "late@remote.test",
            "late",
            None,
            Some(crate::support::remote_peer_secret())
        )
        .await,
        Some(false)
    );
    let deleted: Option<bool> =
        sqlx::query_scalar("SELECT northstar_pep_subscription_delete($1,'feed',$2,'other',$3)")
            .bind(owner)
            .bind(&subscriber_jid)
            .bind(&subscriber_credential)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(
        deleted,
        Some(false),
        "a delete with another subid removes nothing"
    );
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pep_roster_cancellation_removes_only_subscriptions_the_roster_no_longer_grants() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let (owner, owner_name) = account(tx, "pep-roster-owner", false).await;
    let owner_credential =
        crate::support::stream_credential_in(tx, owner, &format!("{owner_name}@{DOMAIN}/pep"))
            .await;
    let contact = "friend@remote.test";
    for (node, access_model) in [
        ("open-node", "open"),
        ("presence-node", "presence"),
        ("roster-node", "roster"),
    ] {
        assert_eq!(
            create_node(
                tx,
                owner,
                node,
                access_model,
                10,
                true,
                Some(&owner_credential)
            )
            .await,
            Some(true)
        );
        assert_eq!(
            subscribe(
                tx,
                owner,
                node,
                &format!("{contact}/a"),
                &format!("{node}-sub"),
                None,
                Some(crate::support::remote_peer_secret())
            )
            .await,
            Some(true)
        );
    }
    sqlx::query("UPDATE pep_nodes SET roster_groups_allowed=ARRAY['Friends'] WHERE owner_id=$1")
        .bind(owner)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO roster_items(owner_id,contact_jid,subscription,groups)
         VALUES($1,$2,'both','[\"Family\"]'::jsonb)",
    )
    .bind(owner)
    .bind(contact)
    .execute(&mut *tx)
    .await
    .unwrap();
    let cancel = "SELECT northstar_pep_subscriptions_cancel_inaccessible($1,$2)";
    let removed: Option<i64> = sqlx::query_scalar(cancel)
        .bind(owner)
        .bind(contact)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(
        removed,
        Some(1),
        "only the roster node lost its allowed group"
    );
    let remaining: Vec<String> =
        sqlx::query_scalar("SELECT node FROM pep_subscriptions WHERE owner_id=$1 ORDER BY node")
            .bind(owner)
            .fetch_all(&mut *tx)
            .await
            .unwrap();
    assert_eq!(remaining, ["open-node", "presence-node"]);
    let removed: Option<i64> = sqlx::query_scalar(cancel)
        .bind(owner)
        .bind(Option::<String>::None)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(removed, None);
    transaction.rollback().await.unwrap();
}

/// Migration 0207: inserting a subscription takes the node's audience
/// advisory lock itself, so a second insert into the same node that skipped
/// the runtime's lock waits for the first instead of counting the same free
/// slot under the 10,000-subscription limit.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pep_subscription_insert_waits_for_a_concurrent_insert_into_the_same_node() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut setup = pool.acquire().await.unwrap();
    let (owner, owner_name) = account(&mut setup, "pep-race", false).await;
    let owner_credential = crate::support::stream_credential_in(
        &mut setup,
        owner,
        &format!("{owner_name}@{DOMAIN}/pep"),
    )
    .await;
    assert_eq!(
        create_node(
            &mut setup,
            owner,
            "urn:race",
            "presence",
            10,
            true,
            Some(&owner_credential)
        )
        .await,
        Some(true)
    );
    drop(setup);
    // The first insert stays uncommitted and keeps the node's advisory lock.
    let mut first = pool.begin().await.unwrap();
    assert_eq!(
        subscribe(
            &mut first,
            owner,
            "urn:race",
            "a@remote.test/r",
            "sub-a",
            None,
            Some(crate::support::remote_peer_secret())
        )
        .await,
        Some(true)
    );
    let mut second = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '300ms'")
        .execute(&mut *second)
        .await
        .unwrap();
    let error = sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_pep_subscription_insert($1,$2,$3,$4,NULL,'RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix')",
    )
    .bind(owner)
    .bind("urn:race")
    .bind("b@remote.test/r")
    .bind("sub-b")
    .fetch_one(&mut *second)
    .await
    .expect_err("a concurrent insert into the same node must wait for its lock");
    assert_eq!(
        error
            .as_database_error()
            .and_then(|database| database.code())
            .as_deref(),
        Some("55P03"),
        "{error}"
    );
    second.rollback().await.unwrap();
    first.rollback().await.unwrap();
    let mut cleanup = pool.acquire().await.unwrap();
    sqlx::query("DELETE FROM pep_nodes WHERE owner_id=$1")
        .bind(owner)
        .execute(&mut *cleanup)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(owner)
        .execute(&mut *cleanup)
        .await
        .unwrap();
}

/// One domain that this server does not host holds at most a quarter of the
/// 10,000 places of a PEP node.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pep_one_remote_domain_takes_a_quarter_of_the_places() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let (owner, owner_name) = account(tx, "pep-quarter-owner", false).await;
    let owner_credential =
        crate::support::stream_credential_in(tx, owner, &format!("{owner_name}@{DOMAIN}/pep"))
            .await;
    assert_eq!(
        create_node(
            tx,
            owner,
            "quarter",
            "open",
            2,
            true,
            Some(&owner_credential)
        )
        .await,
        Some(true)
    );
    sqlx::query(
        "INSERT INTO pep_subscriptions(owner_id,node,subscriber_jid,subid) \
         SELECT $1,'quarter','q-'||n||'@remote.test','pep-quarter-'||n \
           FROM pg_catalog.generate_series(1,2499) n",
    )
    .bind(owner)
    .execute(&mut *tx)
    .await
    .unwrap();
    for (jid, accepted) in [
        ("last@remote.test", true),
        ("late@remote.test", false),
        ("somebody@other.test", true),
    ] {
        assert_eq!(
            subscribe(
                tx,
                owner,
                "quarter",
                jid,
                &format!("pep-quarter-{jid}"),
                None,
                Some(crate::support::remote_peer_secret())
            )
            .await,
            Some(accepted),
            "{jid}"
        );
    }
    transaction.rollback().await.unwrap();
}
