//! Migration 0248: a remote actor is proven only by the peer-domain
//! credential of the S2S or component connection that verified its domain.

use northstar_room_postgres::cluster_muc::{authorize_muc_actor, MucActorCredential};
use northstar_room_postgres::muc::get_or_create_federated_muc_room;
use sqlx::PgPool;
use uuid::Uuid;
use zeroize::Zeroizing;

async fn pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("run this ignored test through scripts/muc-db-wsl.sh");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    crate::support::hosted_domain(&pool, "local.test").await;
    pool
}

/// Issue a credential as the auth pool would; `None` when it is refused.
async fn issue(
    pool: &PgPool,
    connection: Uuid,
    kind: &str,
    node: &str,
    domain: &str,
    method: &str,
) -> Option<MucActorCredential> {
    let credential = northstar_auth_core::new_session_token();
    let lease: Option<Uuid> =
        sqlx::query_scalar("SELECT northstar_peer_credential_issue($1,$2,$3,$4,$5,$6,600)")
            .bind(connection)
            .bind(kind)
            .bind(node)
            .bind(domain)
            .bind(method)
            .bind(northstar_auth_core::token_hash(&credential).as_slice())
            .fetch_one(pool)
            .await
            .unwrap();
    lease.map(|_| MucActorCredential::new(Zeroizing::new(credential)))
}

async fn add_domain(pool: &PgPool, connection: Uuid, domain: &str, method: &str) -> bool {
    sqlx::query_scalar("SELECT northstar_peer_credential_add_domain($1,$2,$3)")
        .bind(connection)
        .bind(domain)
        .bind(method)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Whether the credential proves `actor` for `room` in a fresh transaction.
async fn proves(
    pool: &PgPool,
    room: Uuid,
    actor: &str,
    credential: Option<&MucActorCredential>,
) -> bool {
    let mut tx = pool.begin().await.unwrap();
    let proven = authorize_muc_actor(&mut tx, room, actor, credential)
        .await
        .is_ok();
    tx.rollback().await.unwrap();
    proven
}

fn forged() -> MucActorCredential {
    MucActorCredential::new(Zeroizing::new(format!(
        "{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    )))
}

fn tag() -> String {
    Uuid::new_v4().simple().to_string()[..8].to_owned()
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires the disposable schema created by scripts/muc-db-wsl.sh"]
async fn remote_actors_need_the_credential_of_the_connection_that_verified_them() {
    let pool = pool().await;
    let room = Uuid::new_v4();
    let tag = tag();
    let alpha = format!("alpha-{tag}.test");
    let beta = format!("beta-{tag}.test");
    let gamma = format!("gamma-{tag}.test");
    let alpha_actor = format!("guest@{alpha}/x");
    let gamma_actor = format!("guest@{gamma}/x");
    let first = Uuid::new_v4();
    let second = Uuid::new_v4();
    let credential = issue(&pool, first, "s2s", "node-a", &alpha, "dialback")
        .await
        .unwrap();
    let other = issue(&pool, second, "s2s", "node-a", &beta, "sasl_external")
        .await
        .unwrap();

    assert!(proves(&pool, room, &alpha_actor, Some(&credential)).await);
    // A forged credential, another connection's, a domain the connection
    // never verified, or none at all proves nothing.
    assert!(!proves(&pool, room, &alpha_actor, Some(&forged())).await);
    assert!(!proves(&pool, room, &alpha_actor, Some(&other)).await);
    assert!(!proves(&pool, room, &alpha_actor, None).await);
    assert!(!proves(&pool, room, &gamma_actor, Some(&credential)).await);

    // One connection can verify several domains (dialback piggybacking, an
    // XEP-0225 bind); the credential proves each and loses one on release.
    assert!(add_domain(&pool, first, &gamma, "dialback").await);
    assert!(proves(&pool, room, &gamma_actor, Some(&credential)).await);
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT northstar_peer_domain_release($1,$2)")
            .bind(first)
            .bind(&gamma)
            .fetch_one(&pool)
            .await
            .unwrap()
    );
    assert!(!proves(&pool, room, &gamma_actor, Some(&credential)).await);
    assert!(proves(&pool, room, &alpha_actor, Some(&credential)).await);
    // A component method cannot add a domain to an S2S connection.
    assert!(!add_domain(&pool, first, &gamma, "component_bind").await);

    // Re-issuing on the live lease replaces the credential.
    let reissued = issue(&pool, first, "s2s", "node-a", &alpha, "dialback")
        .await
        .unwrap();
    assert!(proves(&pool, room, &alpha_actor, Some(&reissued)).await);
    assert!(!proves(&pool, room, &alpha_actor, Some(&credential)).await);
    // Another node, another kind or an unverified domain cannot re-issue it.
    assert!(issue(&pool, first, "s2s", "node-b", &alpha, "dialback")
        .await
        .is_none());
    assert!(issue(&pool, first, "s2s", "node-a", &gamma, "dialback")
        .await
        .is_none());
    assert!(issue(
        &pool,
        first,
        "component",
        "node-a",
        &alpha,
        "component_handshake"
    )
    .await
    .is_none());

    // Disconnection ends it.
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT northstar_peer_credential_release($1)")
            .bind(first)
            .fetch_one(&pool)
            .await
            .unwrap()
    );
    assert!(!proves(&pool, room, &alpha_actor, Some(&reissued)).await);
    assert!(!add_domain(&pool, first, &gamma, "dialback").await);
    pool.close().await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires the disposable schema created by scripts/muc-db-wsl.sh"]
async fn the_hosted_domain_is_never_a_peer_domain() {
    let pool = pool().await;
    let room = Uuid::new_v4();
    let connection = Uuid::new_v4();
    // No spelling of the hosted domain can be issued or added.
    for hosted in [
        "local.test",
        "LOCAL.test",
        "local.test.",
        "ｌｏｃａｌ.test",
        "local\u{3002}test",
    ] {
        assert!(
            issue(&pool, Uuid::new_v4(), "s2s", "node-a", hosted, "dialback")
                .await
                .is_none(),
            "{hosted} must not be a peer domain"
        );
        assert!(
            issue(
                &pool,
                Uuid::new_v4(),
                "component",
                "node-a",
                hosted,
                "component_handshake"
            )
            .await
            .is_none(),
            "{hosted} must not be a component domain"
        );
    }
    let peer = format!("peer-{}.test", tag());
    let credential = issue(&pool, connection, "s2s", "node-a", &peer, "dialback")
        .await
        .unwrap();
    assert!(!add_domain(&pool, connection, "local.test", "dialback").await);
    // A hosted actor cannot pose as remote with a peer credential.
    assert!(!proves(&pool, room, "someone@local.test/x", Some(&credential)).await);
    assert!(!proves(&pool, room, "someone@LOCAL.test/x", Some(&credential)).await);

    // Inputs the auth pool must never record.
    assert!(issue(
        &pool,
        Uuid::new_v4(),
        "s2s",
        "node-a",
        &peer,
        "component_bind"
    )
    .await
    .is_none());
    assert!(
        issue(&pool, Uuid::new_v4(), "relay", "node-a", &peer, "dialback")
            .await
            .is_none()
    );
    assert!(issue(&pool, Uuid::new_v4(), "s2s", "", &peer, "dialback")
        .await
        .is_none());
    let short: Option<Uuid> = sqlx::query_scalar(
        "SELECT northstar_peer_credential_issue($1,'s2s','node-a',$2,'dialback',$3,600)",
    )
    .bind(Uuid::new_v4())
    .bind(&peer)
    .bind(&[0_u8; 16][..])
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(short.is_none());
    for seconds in [29, 601] {
        let refused: Option<Uuid> = sqlx::query_scalar(
            "SELECT northstar_peer_credential_issue($1,'s2s','node-a',$2,'dialback',$3,$4)",
        )
        .bind(Uuid::new_v4())
        .bind(&peer)
        .bind(northstar_auth_core::token_hash(&northstar_auth_core::new_session_token()).as_slice())
        .bind(seconds)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(refused.is_none(), "lease of {seconds}s");
    }

    // Without the recorded hosted domain no peer domain is admissible.
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("DELETE FROM deployment_xmpp_domain")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(
        authorize_muc_actor(&mut tx, room, &format!("guest@{peer}/x"), Some(&credential))
            .await
            .is_err()
    );
    tx.rollback().await.unwrap();
    pool.close().await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires the disposable schema created by scripts/muc-db-wsl.sh"]
async fn peer_leases_renew_expire_and_are_reaped() {
    let pool = pool().await;
    let room = Uuid::new_v4();
    let peer = format!("lease-{}.test", tag());
    let actor = format!("guest@{peer}/x");
    let held = Uuid::new_v4();
    let lapsed = Uuid::new_v4();
    let held_credential = issue(&pool, held, "s2s", "node-a", &peer, "dialback")
        .await
        .unwrap();
    let lapsed_credential = issue(&pool, lapsed, "s2s", "node-a", &peer, "dialback")
        .await
        .unwrap();

    // Only the owning node renews, and only live leases.
    let renewed: Vec<Uuid> =
        sqlx::query_scalar("SELECT * FROM northstar_peer_leases_renew('node-b',$1,600)")
            .bind(vec![held, lapsed])
            .fetch_all(&pool)
            .await
            .unwrap();
    assert!(renewed.is_empty());
    sqlx::query(
        "UPDATE federation_peer_leases SET lease_until=clock_timestamp()-INTERVAL '1 second'
          WHERE connection_id=$1",
    )
    .bind(lapsed)
    .execute(&pool)
    .await
    .unwrap();
    let renewed: Vec<Uuid> =
        sqlx::query_scalar("SELECT * FROM northstar_peer_leases_renew('node-a',$1,600)")
            .bind(vec![held, lapsed])
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(renewed, vec![held]);

    // An expired lease proves nothing, even before it is reaped.
    assert!(proves(&pool, room, &actor, Some(&held_credential)).await);
    assert!(!proves(&pool, room, &actor, Some(&lapsed_credential)).await);
    let reaped: i64 = sqlx::query_scalar("SELECT northstar_peer_leases_reap(1000)")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(reaped >= 1);
    let left: i64 = sqlx::query_scalar(
        "SELECT pg_catalog.count(*) FROM federation_peer_leases WHERE connection_id=$1",
    )
    .bind(lapsed)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(left, 0);
    // After a missed renewal the node issues afresh on the same connection.
    let fresh = issue(&pool, lapsed, "s2s", "node-a", &peer, "dialback")
        .await
        .unwrap();
    assert!(proves(&pool, room, &actor, Some(&fresh)).await);
    pool.close().await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires the disposable schema created by scripts/muc-db-wsl.sh"]
async fn components_prove_the_domains_they_handshook_or_bound() {
    let pool = pool().await;
    let room = Uuid::new_v4();
    let tag = tag();
    let component = format!("component-{tag}.local-peer.test");
    let bound = format!("bound-{tag}.test");
    let connection = Uuid::new_v4();
    let credential = issue(
        &pool,
        connection,
        "component",
        "node-a",
        &component,
        "component_handshake",
    )
    .await
    .unwrap();
    assert!(
        proves(
            &pool,
            room,
            &format!("bot@{component}/r"),
            Some(&credential)
        )
        .await
    );
    assert!(!add_domain(&pool, connection, &bound, "dialback").await);
    assert!(add_domain(&pool, connection, &bound, "component_bind").await);
    assert!(proves(&pool, room, &format!("bot@{bound}/r"), Some(&credential)).await);
    // An unbind ends that domain only.
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT northstar_peer_domain_release($1,$2)")
            .bind(connection)
            .bind(&bound)
            .fetch_one(&pool)
            .await
            .unwrap()
    );
    assert!(!proves(&pool, room, &format!("bot@{bound}/r"), Some(&credential)).await);
    assert!(
        proves(
            &pool,
            room,
            &format!("bot@{component}/r"),
            Some(&credential)
        )
        .await
    );
    pool.close().await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires the disposable schema created by scripts/muc-db-wsl.sh"]
async fn a_federated_room_needs_its_creators_peer_credential() {
    let pool = pool().await;
    let peer = format!("creator-{}.test", tag());
    let creator = format!("owner@{peer}/x");
    let credential = crate::support::peer_credential(&pool, &peer).await;
    let elsewhere = crate::support::peer_credential(&pool, &format!("else-{}.test", tag())).await;
    let localpart = format!("federated-{}", tag());
    assert!(
        get_or_create_federated_muc_room(&pool, &localpart, &creator, None)
            .await
            .is_err()
    );
    assert!(
        get_or_create_federated_muc_room(&pool, &localpart, &creator, Some(&forged()))
            .await
            .is_err()
    );
    assert!(
        get_or_create_federated_muc_room(&pool, &localpart, &creator, Some(&elsewhere))
            .await
            .is_err()
    );
    let (_, created) =
        get_or_create_federated_muc_room(&pool, &localpart, &creator, Some(&credential))
            .await
            .unwrap();
    assert!(created);
    pool.close().await;
}

/// Whether a private actor proof accepts `actor` with `credential`; it
/// raises 42501 otherwise.
async fn proof_accepts(
    pool: &PgPool,
    sql: &'static str,
    actor: &str,
    credential: Option<&str>,
) -> bool {
    let mut tx = pool.begin().await.unwrap();
    let result = sqlx::query(sql)
        .bind(actor)
        .bind(credential)
        .execute(&mut *tx)
        .await;
    tx.rollback().await.unwrap();
    match result {
        Ok(_) => true,
        Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("42501") => false,
        Err(error) => panic!("unexpected proof error for {actor}: {error}"),
    }
}

/// The proofs every PubSub, PEP and MIX capability goes through (0249).
const REMOTE_PROOFS: &[(&str, &str)] = &[
    ("stream", "SELECT northstar_stream_jid_require($1,$2)"),
    (
        "PEP subscriber",
        "SELECT northstar_pep_subscriber_require($1,NULL,$2)",
    ),
    (
        "PEP subscription",
        "SELECT northstar_pep_subscription_actor_require(gen_random_uuid(),$1,$2)",
    ),
];

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires the disposable schema created by scripts/muc-db-wsl.sh"]
async fn remote_pubsub_pep_and_mix_actors_need_their_peer_credential() {
    let pool = pool().await;
    let tag = tag();
    let alpha = format!("alpha-{tag}.test");
    let beta = format!("beta-{tag}.test");
    let gamma = format!("gamma-{tag}.test");
    let first = Uuid::new_v4();
    let credential = issue(&pool, first, "s2s", "node-a", &alpha, "dialback")
        .await
        .unwrap();
    let other = issue(&pool, Uuid::new_v4(), "s2s", "node-a", &beta, "dialback")
        .await
        .unwrap();
    let actor = format!("guest@{alpha}");
    let forged = forged();
    for (label, sql) in REMOTE_PROOFS {
        assert!(
            proof_accepts(&pool, sql, &actor, Some(credential.as_str())).await,
            "{label}"
        );
        assert!(!proof_accepts(&pool, sql, &actor, None).await, "{label}");
        assert!(
            !proof_accepts(&pool, sql, &actor, Some(forged.as_str())).await,
            "{label}: forged"
        );
        assert!(
            !proof_accepts(&pool, sql, &actor, Some(other.as_str())).await,
            "{label}: another connection's"
        );
        assert!(
            !proof_accepts(
                &pool,
                sql,
                &format!("guest@{gamma}"),
                Some(credential.as_str())
            )
            .await,
            "{label}: unverified domain"
        );
        // A hosted account is never proven by a peer credential.
        assert!(
            !proof_accepts(&pool, sql, "someone@local.test", Some(credential.as_str())).await,
            "{label}: hosted"
        );
    }
    // A MIX change keyed by an unknown participant still needs a credential
    // that proves a stream or a live peer connection.
    let unknown_participant = "SELECT northstar_mix_participant_require(gen_random_uuid(),gen_random_uuid(),$2) WHERE $1 IS NOT NULL";
    assert!(
        proof_accepts(
            &pool,
            unknown_participant,
            &actor,
            Some(credential.as_str())
        )
        .await
    );
    assert!(!proof_accepts(&pool, unknown_participant, &actor, Some(forged.as_str())).await);

    // After disconnection and after expiry nothing is proven.
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT northstar_peer_credential_release($1)")
            .bind(first)
            .fetch_one(&pool)
            .await
            .unwrap()
    );
    for (label, sql) in REMOTE_PROOFS {
        assert!(
            !proof_accepts(&pool, sql, &actor, Some(credential.as_str())).await,
            "{label}: released"
        );
    }
    sqlx::query(
        "UPDATE federation_peer_leases SET lease_until=clock_timestamp()-INTERVAL '1 second'
          WHERE credential_digest=sha256(convert_to($1,'UTF8'))",
    )
    .bind(other.as_str())
    .execute(&pool)
    .await
    .unwrap();
    for (label, sql) in REMOTE_PROOFS {
        assert!(
            !proof_accepts(&pool, sql, &format!("guest@{beta}"), Some(other.as_str())).await,
            "{label}: expired"
        );
    }
    pool.close().await;
}
