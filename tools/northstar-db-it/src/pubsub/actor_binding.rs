//! Migration 0244 binds the C2S actor of every PEP and PubSub capability that
//! changes a node, its items, its affiliations or its subscriptions to a
//! stream credential (0240). The runtime can read every account id and JID,
//! so these tests call the capabilities directly with the arguments a
//! compromised runtime could choose: a forged credential, another account's
//! or another stream's credential, none at all, and a credential whose lease
//! expired, whose stream disconnected, or whose account changed its password
//! or was disabled. Each test runs in one transaction it rolls back; every
//! refusal runs under a savepoint and is checked as 42501.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::support::{assert_refused_in, stream_credential_in};

const DOMAIN: &str = "local.test";

async fn account(connection: &mut PgConnection, prefix: &str) -> (Uuid, String) {
    let id = Uuid::new_v4();
    let username = format!("{prefix}-{}", &id.simple().to_string()[..12]);
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(id)
        .bind(&username)
        .execute(&mut *connection)
        .await
        .unwrap();
    (id, username)
}

/// A credential of the right shape that no stream holds.
fn forged() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

const PEP_CREATE: &str =
    "SELECT northstar_pep_node_create($1,$2,'open',10,TRUE,'on_sub',TRUE,'{}','{}',$3)";
const PEP_PUBLISH: &str = "SELECT northstar_pep_items_publish($1,$2,ARRAY['a'],ARRAY['<a/>'],$3)";
const PUBSUB_CREATE: &str =
    "SELECT northstar_pubsub_node_create($1,$2,$3,'open','publishers',10,NULL,NULL,\
     TRUE,TRUE,TRUE,TRUE,'never','leaf',TRUE,FALSE,FALSE,NULL,NULL,1024,0,'owner','{}',\
     100,pg_catalog.clock_timestamp(),$4)";
const PUBSUB_PUBLISH: &str = "SELECT northstar_pubsub_items_publish($1,$2,ARRAY['a'],\
     ARRAY['<a/>'],1048576,pg_catalog.clock_timestamp(),$3)";

async fn pep_create(
    connection: &mut PgConnection,
    owner: Uuid,
    node: &str,
    credential: Option<&str>,
) -> Option<bool> {
    sqlx::query_scalar(PEP_CREATE)
        .bind(owner)
        .bind(node)
        .bind(credential)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn pubsub_create(
    connection: &mut PgConnection,
    node: Uuid,
    creator: &str,
    credential: Option<&str>,
) -> Option<bool> {
    sqlx::query_scalar(PUBSUB_CREATE)
        .bind(node)
        .bind(format!("binding-{}", node.simple()))
        .bind(creator)
        .bind(credential)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

/// Every way a credential can fail to prove `owner`'s live stream, each
/// refused by `statement` for the same owner and node.
async fn refuse_every_unproven_pep_owner(
    connection: &mut PgConnection,
    statement: &'static str,
    owner: Uuid,
    owner_name: &str,
    node: &str,
) {
    let (other, other_name) = account(connection, "pep-bind-other").await;
    let other_credential =
        stream_credential_in(connection, other, &format!("{other_name}@{DOMAIN}/pep")).await;
    for credential in [None, Some(forged()), Some(other_credential)] {
        assert_refused_in(
            connection,
            sqlx::query_scalar(statement)
                .bind(owner)
                .bind(node)
                .bind(credential),
        )
        .await;
    }

    // Expired lease, disconnected stream, changed password, disabled account:
    // each is staged under a savepoint and undone after the refusal.
    let stages = [
        "UPDATE deployment_session_leases SET lease_until=clock_timestamp()-INTERVAL '1 second'
          WHERE user_id=$1",
        "DELETE FROM deployment_session_leases WHERE user_id=$1",
        "UPDATE users SET auth_generation=auth_generation+1 WHERE id=$1",
        "UPDATE users SET is_disabled=TRUE WHERE id=$1",
    ];
    for stage in stages {
        let credential =
            stream_credential_in(connection, owner, &format!("{owner_name}@{DOMAIN}/stage")).await;
        sqlx::query("SAVEPOINT stage")
            .execute(&mut *connection)
            .await
            .unwrap();
        sqlx::query(stage)
            .bind(owner)
            .execute(&mut *connection)
            .await
            .unwrap();
        assert_refused_in(
            connection,
            sqlx::query_scalar(statement)
                .bind(owner)
                .bind(node)
                .bind(&credential),
        )
        .await;
        sqlx::query("ROLLBACK TO SAVEPOINT stage")
            .execute(&mut *connection)
            .await
            .unwrap();
    }
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pep_owner_changes_need_a_live_stream_of_the_owner() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let (owner, owner_name) = account(tx, "pep-bind-owner").await;
    let credential = stream_credential_in(tx, owner, &format!("{owner_name}@{DOMAIN}/a")).await;

    refuse_every_unproven_pep_owner(tx, PEP_CREATE, owner, &owner_name, "feed").await;
    assert_eq!(
        pep_create(tx, owner, "feed", Some(&credential)).await,
        Some(true)
    );
    refuse_every_unproven_pep_owner(tx, PEP_PUBLISH, owner, &owner_name, "feed").await;

    // Another stream of the same account proves the owner too.
    let second = stream_credential_in(tx, owner, &format!("{owner_name}@{DOMAIN}/b")).await;
    let published: Option<bool> = sqlx::query_scalar(PEP_PUBLISH)
        .bind(owner)
        .bind("feed")
        .bind(&second)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(published, Some(true));

    // Purge, retract and delete, which never checked the owner before, now
    // need its stream as well.
    let (other, other_name) = account(tx, "pep-bind-stranger").await;
    let stranger = stream_credential_in(tx, other, &format!("{other_name}@{DOMAIN}/x")).await;
    for statement in [
        "SELECT northstar_pep_items_purge($1,'feed',$2)",
        "SELECT northstar_pep_items_retract($1,'feed',ARRAY['a'],$2)",
        "SELECT northstar_pep_node_delete($1,'feed',$2)",
    ] {
        for refused in [None, Some(stranger.as_str())] {
            assert_refused_in(tx, sqlx::query_scalar(statement).bind(owner).bind(refused)).await;
        }
    }
    let deleted: Option<bool> =
        sqlx::query_scalar("SELECT northstar_pep_node_delete($1,'feed',$2)")
            .bind(owner)
            .bind(&credential)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(deleted, Some(true));
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pep_subscriptions_are_changed_by_their_owner_or_subscriber_only() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let (owner, owner_name) = account(tx, "pep-bind-node").await;
    let owner_credential =
        stream_credential_in(tx, owner, &format!("{owner_name}@{DOMAIN}/a")).await;
    let (reader, reader_name) = account(tx, "pep-bind-reader").await;
    let reader_jid = format!("{reader_name}@{DOMAIN}/phone");
    let reader_credential = stream_credential_in(tx, reader, &reader_jid).await;
    let (third, third_name) = account(tx, "pep-bind-third").await;
    let third_credential =
        stream_credential_in(tx, third, &format!("{third_name}@{DOMAIN}/x")).await;
    assert_eq!(
        pep_create(tx, owner, "feed", Some(&owner_credential)).await,
        Some(true)
    );

    let insert = "SELECT northstar_pep_subscription_insert($1,'feed',$2,$3,$4,$5)";
    // The owner cannot subscribe a local reader on the reader's behalf.
    for credential in [None, Some(&owner_credential), Some(&third_credential)] {
        assert_refused_in(
            tx,
            sqlx::query_scalar(insert)
                .bind(owner)
                .bind(&reader_jid)
                .bind("s1")
                .bind(reader)
                .bind(credential),
        )
        .await;
    }
    let subscribed: Option<bool> = sqlx::query_scalar(insert)
        .bind(owner)
        .bind(&reader_jid)
        .bind("s1")
        .bind(reader)
        .bind(&reader_credential)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(subscribed, Some(true));
    // A remote subscriber carries its connection's peer-domain credential
    // (0249); none is refused, and a stream credential does not make a remote
    // JID local.
    let remote = "friend@remote.test/a";
    assert_refused_in(
        tx,
        sqlx::query_scalar(insert)
            .bind(owner)
            .bind(remote)
            .bind("r1")
            .bind(Option::<Uuid>::None)
            .bind(&reader_credential),
    )
    .await;
    assert_refused_in(
        tx,
        sqlx::query_scalar(insert)
            .bind(owner)
            .bind(remote)
            .bind("r1")
            .bind(Option::<Uuid>::None)
            .bind(Option::<String>::None),
    )
    .await;
    let subscribed: Option<bool> = sqlx::query_scalar(insert)
        .bind(owner)
        .bind(remote)
        .bind("r1")
        .bind(Option::<Uuid>::None)
        .bind(crate::support::remote_peer_secret())
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(subscribed, Some(true));

    let delete = "SELECT northstar_pep_subscription_delete($1,'feed',$2,NULL,$3)";
    let remote_peer = crate::support::remote_peer_secret().to_owned();
    for credential in [None, Some(&third_credential)] {
        assert_refused_in(
            tx,
            sqlx::query_scalar(delete)
                .bind(owner)
                .bind(&reader_jid)
                .bind(credential),
        )
        .await;
    }
    for (jid, credential) in [
        (reader_jid.as_str(), Some(&reader_credential)),
        (remote, Some(&remote_peer)),
    ] {
        let deleted: Option<bool> = sqlx::query_scalar(delete)
            .bind(owner)
            .bind(jid)
            .bind(credential)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(deleted, Some(true), "{jid}");
    }
    // The owner removes a reader's subscription with its own stream.
    let subscribed: Option<bool> = sqlx::query_scalar(insert)
        .bind(owner)
        .bind(&reader_jid)
        .bind("s2")
        .bind(reader)
        .bind(&reader_credential)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(subscribed, Some(true));
    let deleted: Option<bool> = sqlx::query_scalar(delete)
        .bind(owner)
        .bind(&reader_jid)
        .bind(&owner_credential)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(deleted, Some(true));
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_hosted_actors_need_a_live_stream_of_their_bare_jid() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let (alice, alice_name) = account(tx, "pubsub-bind-alice").await;
    let alice_jid = format!("{alice_name}@{DOMAIN}");
    let credential = stream_credential_in(tx, alice, &format!("{alice_jid}/a")).await;
    let (mallory, mallory_name) = account(tx, "pubsub-bind-mallory").await;
    let mallory_credential =
        stream_credential_in(tx, mallory, &format!("{mallory_name}@{DOMAIN}/m")).await;

    // Creating a node as a hosted JID.
    let refused_node = Uuid::new_v4();
    for presented in [None, Some(forged()), Some(mallory_credential.clone())] {
        assert_refused_in(
            tx,
            sqlx::query_scalar(PUBSUB_CREATE)
                .bind(refused_node)
                .bind("refused")
                .bind(&alice_jid)
                .bind(presented),
        )
        .await;
    }
    let node = Uuid::new_v4();
    assert_eq!(
        pubsub_create(tx, node, &alice_jid, Some(&credential)).await,
        Some(true)
    );

    // Publishing as the owner: every lapsed proof is refused.
    let stages = [
        "UPDATE deployment_session_leases SET lease_until=clock_timestamp()-INTERVAL '1 second'
          WHERE user_id=$1",
        "DELETE FROM deployment_session_leases WHERE user_id=$1",
        "UPDATE users SET auth_generation=auth_generation+1 WHERE id=$1",
        "UPDATE users SET is_disabled=TRUE WHERE id=$1",
    ];
    for stage in stages {
        let staged = stream_credential_in(tx, alice, &format!("{alice_jid}/stage")).await;
        sqlx::query("SAVEPOINT stage")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query(stage)
            .bind(alice)
            .execute(&mut *tx)
            .await
            .unwrap();
        assert_refused_in(
            tx,
            sqlx::query_scalar(PUBSUB_PUBLISH)
                .bind(node)
                .bind(&alice_jid)
                .bind(&staged),
        )
        .await;
        sqlx::query("ROLLBACK TO SAVEPOINT stage")
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    // Another stream of the same bare JID proves the actor too.
    let second = stream_credential_in(tx, alice, &format!("{alice_jid}/b")).await;
    let published: Option<bool> = sqlx::query_scalar(PUBSUB_PUBLISH)
        .bind(node)
        .bind(&alice_jid)
        .bind(&second)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(published, Some(true));

    // Owner operations named for Alice with Mallory's stream, or none.
    let owner_statements = [
        "SELECT northstar_pubsub_node_purge($1,$2,$3)",
        "SELECT northstar_pubsub_items_retract($1,$2,ARRAY['a'],pg_catalog.clock_timestamp(),$3)",
        "SELECT northstar_pubsub_node_delete($1,$2,NULL,pg_catalog.clock_timestamp(),$3)",
        "SELECT northstar_pubsub_affiliations_apply($1,$2,ARRAY['x@remote.test'],\
         ARRAY['publisher'],pg_catalog.clock_timestamp(),$3)",
        "SELECT northstar_pubsub_unsubscribe($1,$2,$2,'any',pg_catalog.clock_timestamp(),$3)",
    ];
    for statement in owner_statements {
        for presented in [None, Some(mallory_credential.as_str())] {
            assert_refused_in(
                tx,
                sqlx::query_scalar(statement)
                    .bind(node)
                    .bind(&alice_jid)
                    .bind(presented),
            )
            .await;
        }
    }
    let purged: Option<bool> = sqlx::query_scalar(owner_statements[0])
        .bind(node)
        .bind(&alice_jid)
        .bind(&credential)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(purged, Some(true));

    // An actor of another domain presents its connection's peer-domain
    // credential (0249); none, or a hosted stream's credential, is refused.
    let remote = "bob@remote.test";
    let remote_node = Uuid::new_v4();
    assert_refused_in(
        tx,
        sqlx::query_scalar(PUBSUB_CREATE)
            .bind(remote_node)
            .bind("remote-refused")
            .bind(remote)
            .bind(&credential),
    )
    .await;
    assert_refused_in(
        tx,
        sqlx::query_scalar(PUBSUB_CREATE)
            .bind(remote_node)
            .bind("remote-refused")
            .bind(remote)
            .bind(Option::<String>::None),
    )
    .await;
    assert_eq!(
        pubsub_create(
            tx,
            remote_node,
            remote,
            Some(crate::support::remote_peer_secret())
        )
        .await,
        Some(true)
    );
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn pubsub_actor_checks_fail_closed_without_a_hosted_domain() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    sqlx::query("DELETE FROM deployment_xmpp_domain")
        .execute(&mut *tx)
        .await
        .unwrap();
    for actor in ["anyone@local.test", "bob@remote.test"] {
        assert_refused_in(
            tx,
            sqlx::query_scalar(PUBSUB_CREATE)
                .bind(Uuid::new_v4())
                .bind(format!("unknown-domain-{}", Uuid::new_v4().simple()))
                .bind(actor)
                .bind(Option::<String>::None),
        )
        .await;
    }
    transaction.rollback().await.unwrap();
}
