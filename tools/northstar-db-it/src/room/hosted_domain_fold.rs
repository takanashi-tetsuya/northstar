//! Migration 0247: another spelling of the hosted domain is still the hosted
//! domain, so a hosted account cannot pass as a remote actor without its own
//! stream credential, and a remote domain the database cannot see is in
//! Rust's canonical form is refused.

use northstar_room_postgres::cluster_muc::{authorize_muc_actor, MucActorCredential};
use northstar_xmpp_types::jid::prepare_domainpart;
use sqlx::PgPool;
use uuid::Uuid;

const VICTIM: &str = "fold-victim@local.test/Phone";

/// Spellings of `fold-victim@local.test/Phone` that a canonicalizing client
/// reads as the victim, or that the database cannot prove are not.
const HOSTED_SPELLINGS: &[&str] = &[
    "fold-victim@LOCAL.TEST/Phone",
    "fold-victim@Local.Test/Phone",
    "fold-victim@\u{ff4c}ocal.test/Phone",
    "fold-victim@\u{ff2c}\u{ff2f}\u{ff23}\u{ff21}\u{ff2c}.\u{ff54}\u{ff45}\u{ff53}\u{ff54}/Phone",
    "fold-victim@local.test./Phone",
    "fold-victim@local.test\u{3002}/Phone",
    "fold-victim@local.test\u{ff0e}/Phone",
    "fold-victim@local\u{3002}test/Phone",
    "fold-victim@LOCAL.TEST./Phone",
    "FOLD-VICTIM@local.test/Phone",
    "Fold-Victim@local.test/Phone",
    "fold-victim@lo\u{ad}cal.test/Phone",
    "fold-victim@local.test../Phone",
    "fold-victim@xn--local-test.test/Phone",
];

/// Canonical domains of other servers that stay remote.
const REMOTE: &[&str] = &[
    "guest@remote.test/x",
    "guest@b\u{fc}cher.example/x",
    "guest@stra\u{df}e.example/x",
    "guest@\u{4f8b}\u{3048}.jp/x",
    "guest@192.0.2.1/x",
    "guest@[2001:db8::1]/x",
];

/// Non-canonical spellings of other servers, which Rust never stores or
/// routes; the database refuses them rather than guess.
const NON_CANONICAL_REMOTE: &[&str] = &[
    "guest@REMOTE.test/x",
    "guest@remote.test./x",
    "guest@xn--bcher-kva.example/x",
    "guest@B\u{dc}CHER.example/x",
    "guest@bu\u{308}cher.example/x",
    "guest@exa_mple.test/x",
    "guest@[2001:DB8::1]/x",
    "guest@[2001:0db8::1]/x",
    "guest@192.000.2.1/x",
    "guest@remote.test@other.test/x",
];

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

async fn account(pool: &PgPool, username: &str) -> Uuid {
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test')")
        .bind(Uuid::new_v4())
        .bind(username)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query_scalar("SELECT id FROM users WHERE username=$1")
        .bind(username)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn is_hosted(pool: &PgPool, jid: &str) -> Option<bool> {
    sqlx::query_scalar("SELECT northstar_jid_is_hosted($1)")
        .bind(jid)
        .fetch_one(pool)
        .await
        .unwrap()
}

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

/// Whether a private 0244 actor proof accepts the actor; it raises 42501
/// otherwise.
async fn helper_accepts(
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
        Err(error) => panic!("unexpected actor proof error for {actor}: {error}"),
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires the disposable schema created by scripts/muc-db-wsl.sh"]
async fn hosted_spellings_need_the_hosted_accounts_own_credential() {
    let pool = pool().await;
    account(&pool, "fold-victim").await;
    let room = Uuid::new_v4();
    let credential = crate::support::muc_actor(&pool, VICTIM).await.unwrap();
    let secret = credential.as_str().to_string();

    assert_eq!(is_hosted(&pool, VICTIM).await, Some(true));
    assert!(proves(&pool, room, VICTIM, Some(&credential)).await);
    for spelling in HOSTED_SPELLINGS {
        // Never remote: either hosted (a credential for exactly this JID is
        // needed, and none exists) or refused as malformed.
        assert_ne!(is_hosted(&pool, spelling).await, Some(false), "{spelling}");
        assert!(!proves(&pool, room, spelling, None).await, "{spelling}");
        assert!(
            !proves(&pool, room, spelling, Some(&credential)).await,
            "{spelling}"
        );
        let bare = spelling.split('/').next().unwrap();
        for (label, sql) in [
            ("stream", "SELECT northstar_stream_jid_require($1,$2)"),
            (
                "PEP subscriber",
                "SELECT northstar_pep_subscriber_require($1,NULL,$2)",
            ),
            (
                "PEP subscription",
                "SELECT northstar_pep_subscription_actor_require(gen_random_uuid(),$1,$2)",
            ),
        ] {
            assert!(
                !helper_accepts(&pool, sql, bare, None).await,
                "{label}: {spelling}"
            );
        }
        assert!(
            !helper_accepts(
                &pool,
                "SELECT northstar_stream_jid_require($1,$2)",
                bare,
                Some(&secret)
            )
            .await,
            "{spelling}"
        );
        // A federated MUC creator cannot be a hosted account.
        let reserved: Option<bool> = sqlx::query_scalar(
            "SELECT northstar_muc_room_reserve($1,$2,NULL,$3,decode(repeat('ab',32),'hex'),$4)",
        )
        .bind(Uuid::new_v4())
        .bind(format!("fold-{}", Uuid::new_v4().simple()))
        .bind(bare)
        .bind(format!("{bare}/x"))
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_ne!(reserved, Some(true), "{spelling}");
    }
    assert!(
        helper_accepts(
            &pool,
            "SELECT northstar_stream_jid_require($1,$2)",
            "fold-victim@local.test",
            Some(&secret)
        )
        .await
    );

    for remote in REMOTE {
        assert_eq!(is_hosted(&pool, remote).await, Some(false), "{remote}");
        // Since 0248 a canonical remote MUC actor needs the peer credential
        // of the connection that verified its domain.
        assert!(!proves(&pool, room, remote, None).await, "{remote}");
        let domain = northstar_xmpp_types::jid::CanonicalJid::parse(remote)
            .unwrap()
            .domainpart()
            .to_owned();
        let peer = crate::support::peer_credential(&pool, &domain).await;
        assert!(proves(&pool, room, remote, Some(&peer)).await, "{remote}");
        // Since 0249 so does a remote PubSub, PEP or MIX actor.
        let bare = remote.split('/').next().unwrap();
        assert!(
            !helper_accepts(
                &pool,
                "SELECT northstar_stream_jid_require($1,$2)",
                bare,
                None
            )
            .await,
            "{remote}"
        );
        assert!(
            helper_accepts(
                &pool,
                "SELECT northstar_stream_jid_require($1,$2)",
                bare,
                Some(peer.as_str())
            )
            .await,
            "{remote}"
        );
    }
    for remote in NON_CANONICAL_REMOTE {
        assert_eq!(is_hosted(&pool, remote).await, None, "{remote}");
        assert!(!proves(&pool, room, remote, None).await, "{remote}");
    }
    let unrecorded: i64 = sqlx::query_scalar(
        "SELECT pg_catalog.count(*) FROM muc_rooms WHERE localpart LIKE 'fold-%'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(unrecorded, 0);
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires the disposable schema created by scripts/muc-db-wsl.sh"]
async fn remote_actor_branches_all_ask_the_hosted_domain_fold() {
    let pool = pool().await;
    // Every SQL routine that lets an actor through as remote decides it with
    // northstar_jid_is_hosted, directly or through northstar_stream_jid_require.
    // Since 0248 a federated room creator or occupancy needs the 'remote'
    // authority northstar_muc_actor_authorize records, and the peer-credential
    // proofs ask the fold for every domain they admit; since 0249 the two PEP
    // proofs decide a remote subscriber through northstar_remote_actor_connection.
    // The PubSub routines of 0262 ask it whose share of a node or of the event
    // outbox an address uses, and those of 0266 whose delivery and whose part of
    // the offline queue it is.
    let direct: Vec<String> = sqlx::query_scalar(
        "SELECT proc.proname::TEXT FROM pg_proc proc
          WHERE proc.pronamespace = current_schema()::regnamespace
            AND proc.prosrc LIKE '%northstar_jid_is_hosted(%'
            AND proc.proname <> 'northstar_jid_is_hosted'
          ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        direct,
        [
            "northstar_muc_actor_authorize",
            "northstar_offline_queue_share",
            "northstar_peer_domain_admissible",
            "northstar_pep_subscription_insert",
            "northstar_pubsub_outbox_publisher",
            "northstar_pubsub_outbox_subscriber",
            "northstar_pubsub_subscribe",
            "northstar_pubsub_subscriptions_owner_set",
            "northstar_remote_actor_connection",
            "northstar_stream_jid_require",
        ]
    );
    // The 0243 string comparison is gone.
    let body: String = sqlx::query_scalar(
        "SELECT prosrc FROM pg_proc
          WHERE oid = 'northstar_jid_is_hosted(text)'::regprocedure",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(body.contains("northstar_xmpp_domain_canonical"));
    assert!(!body.contains("RETURN bare = hosted"));
}

/// Label contexts in which a code point may appear unchanged; the same ones
/// the list in 0247 was generated from.
const CONTEXTS: &[(&str, &str)] = &[
    ("", ""),
    ("a", "b"),
    ("a", ""),
    ("\u{5d0}", "\u{5d0}"),
    ("\u{628}", "\u{628}"),
    ("\u{915}", "\u{915}"),
    ("\u{915}\u{94d}", "\u{937}"),
];

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires the disposable schema created by scripts/muc-db-wsl.sh"]
async fn listed_domain_code_points_are_unchanged_by_idna() {
    let pool = pool().await;
    let list: String = sqlx::query_scalar("SELECT northstar_xmpp_domain_code_points()::TEXT")
        .fetch_one(&pool)
        .await
        .unwrap();
    let mut listed = 0_usize;
    for range in list
        .trim_matches(|character| character == '{' || character == '}')
        .split("),")
    {
        let range = range.trim_matches(|character| matches!(character, '[' | ')'));
        let (start, end) = range.split_once(',').unwrap();
        let (start, end): (u32, u32) = (start.parse().unwrap(), end.parse().unwrap());
        for code_point in start..end {
            let character = char::from_u32(code_point).unwrap();
            assert!(
                CONTEXTS.iter().any(|(before, after)| {
                    let domain = format!("{before}{character}{after}.example");
                    prepare_domainpart(&domain).is_ok_and(|prepared| prepared == domain)
                }),
                "U+{code_point:04X} is listed in 0247 but IDNA maps or refuses it"
            );
            listed += 1;
        }
    }
    assert!(
        listed > 100_000,
        "the 0247 code point list is too short: {listed}"
    );
}
