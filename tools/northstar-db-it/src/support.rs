//! Schema setup shared by the suites: the whole migration set, and isolated ordinary-role fixtures for
//! repository command tests.

/// Apply every migration (and the identity data migrations) to the test schema.
pub(crate) async fn migrate(pool: &sqlx::PgPool) -> anyhow::Result<()> {
    northstar_workflows::identity_migration::migrate_for_tests(pool).await?;
    // A suite shares one schema across tests: renew the fixtures' remote peer
    // credential once an earlier test recorded the hosted domain. A pool
    // whose role may not issue it simply skips this.
    if let Ok(mut connection) = pool.acquire().await {
        let _ = ensure_remote_peer(&mut connection).await;
    }
    Ok(())
}

pub(crate) async fn operation_mutation_pool() -> sqlx::PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let role = std::env::var("TEST_DATABASE_ROLE").ok();
    let expected_schema = std::env::var("TEST_DATABASE_SCHEMA")
        .expect("set TEST_DATABASE_SCHEMA to the isolated mutation fixture schema");
    // The API operations and repository conformance suites each create one random fixture schema.
    assert!(
        ["northstar_api_operations_it_", "northstar_conformance_it_"]
            .iter()
            .any(|prefix| expected_schema
                .strip_prefix(prefix)
                .is_some_and(|suffix| suffix.len() == 32
                    && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())))
    );
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .after_connect(move |connection, _| {
            let role = role.clone();
            let expected_schema = expected_schema.clone();
            Box::pin(async move {
                if let Some(role) = &role {
                    sqlx::query("SELECT pg_catalog.set_config('role',$1,FALSE)")
                        .bind(role)
                        .execute(&mut *connection)
                        .await?;
                }
                let schema: Option<String> = sqlx::query_scalar("SELECT current_schema()")
                    .fetch_one(&mut *connection).await?;
                let (current_role, superuser, bypass_rls): (String, bool, bool) = sqlx::query_as(
                    "SELECT rolname,rolsuper,rolbypassrls FROM pg_catalog.pg_roles WHERE rolname=current_user",
                ).fetch_one(&mut *connection).await?;
                if schema.as_deref() != Some(expected_schema.as_str())
                    || superuser || bypass_rls || role.as_ref().is_some_and(|role| role != &current_role)
                {
                    return Err(sqlx::Error::Protocol(
                        "mutation tests require an ordinary role and their random isolated schema on every connection".into(),
                    ));
                }
                Ok(())
            })
        })
        .connect(&url).await.unwrap();
    migrate(&pool).await.unwrap();
    pool
}

/// Wait for PostgreSQL, rather than the task scheduler, to attest that an
/// operation reached a particular lock. The fixture role owns both sessions.
pub(crate) async fn blocked_backend(pool: &sqlx::PgPool, blocker: i32) -> i32 {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let pid: Option<i32> = sqlx::query_scalar(
                "SELECT pid FROM pg_stat_activity
                 WHERE $1=ANY(pg_blocking_pids(pid)) ORDER BY pid LIMIT 1",
            )
            .bind(blocker)
            .fetch_optional(pool)
            .await
            .unwrap();
            if let Some(pid) = pid {
                return pid;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("repository operation did not reach the database lock")
}

pub(crate) mod delivery;
pub(crate) mod entropy;

/// The account holding a local bare JID's address, created when absent.
/// Hosted MIX roles of a local address bind an existing account (C9-03), so
/// fixtures that create or administer channels as a local address need one.
pub(crate) async fn local_account(pool: &sqlx::PgPool, bare_jid: &str) -> uuid::Uuid {
    let username = bare_jid
        .split_once('@')
        .map(|(localpart, _)| localpart)
        .expect("local bare JID");
    for _ in 0..3 {
        sqlx::query(
            "INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')
             ON CONFLICT (username) DO NOTHING",
        )
        .bind(uuid::Uuid::new_v4())
        .bind(username)
        .execute(pool)
        .await
        .unwrap();
        if let Some(id) = sqlx::query_scalar("SELECT id FROM users WHERE username=$1")
            .bind(username)
            .fetch_optional(pool)
            .await
            .unwrap()
        {
            return id;
        }
    }
    panic!("fixture account {username} vanished while it was created")
}

/// The fixture bearer of an account: its id in simple form, twice, which has
/// the 64 alphanumeric characters of a real bearer.
pub(crate) fn fixture_bearer(user: uuid::Uuid) -> String {
    format!("{0}{0}", user.simple())
}

/// Give `user` a live one-hour API session whose bearer is
/// `fixture_bearer(user)`. The fixture role owns the schema, so it writes
/// the row directly; the digest is the runtime's `BearerDigest`. Migration
/// 0236 binds the REST administrator and owner capabilities to such a bearer.
pub(crate) async fn issue_fixture_session<'e, E>(executor: E, user: uuid::Uuid) -> String
where
    E: sqlx::PgExecutor<'e>,
{
    let bearer = fixture_bearer(user);
    sqlx::query(
        "INSERT INTO api_sessions(id,user_id,token_hash,expires_at)
         VALUES($1,$2,$3,clock_timestamp()+interval '1 hour')",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(user)
    .bind(
        northstar_auth_core::api_session::BearerDigest::of(&bearer)
            .as_bytes()
            .as_slice(),
    )
    .execute(executor)
    .await
    .expect("insert a fixture API session");
    bearer
}

/// A live lease for `full_jid` and a stream credential the authentication
/// login issued for it (migration 0240), as a bound stream of `user_id` at
/// `auth_generation` holds. Reuses the lease a test already made for the JID.
pub(crate) async fn stream_credential(
    pool: &sqlx::PgPool,
    user_id: uuid::Uuid,
    full_jid: &str,
    auth_generation: i64,
) -> String {
    let full_jid = northstar_xmpp_types::jid::canonical_session_key(full_jid).unwrap();
    let connection_id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO deployment_session_leases(lease_id,connection_id,user_id,full_jid,lease_until)
         VALUES($1,$1,$2,$3,clock_timestamp()+INTERVAL '10 minutes')
         ON CONFLICT (full_jid) DO UPDATE SET lease_until=EXCLUDED.lease_until
         RETURNING connection_id",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(user_id)
    .bind(&full_jid)
    .fetch_one(pool)
    .await
    .unwrap();
    let credential = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let issued: bool =
        sqlx::query_scalar("SELECT northstar_stream_credential_issue($1,$2,$3,$4,$5)")
            .bind(connection_id)
            .bind(user_id)
            .bind(&full_jid)
            .bind(auth_generation)
            .bind(northstar_auth_core::token_hash(&credential))
            .fetch_one(pool)
            .await
            .unwrap();
    assert!(issued, "the test stream credential must be issued");
    credential
}

/// Set the deployment registration policy the way a node does at startup
/// (migration 0242). The fixture login executes every partition, so it
/// applies the policy on its own connection.
pub(crate) async fn apply_registration_policy(
    pool: &sqlx::PgPool,
    invitation_required: bool,
    rate_per_hour: u32,
) {
    northstar_auth_postgres::issuance::AuthIssuer::same_connection()
        .apply_registration_policy(pool, invitation_required, rate_per_hour)
        .await
        .expect("apply the registration policy");
}

/// Record the hosted XMPP domain as the migrator does at startup (0243), so
/// the database can tell hosted actors, which need a stream credential, from
/// remote ones.
pub(crate) async fn hosted_domain(pool: &sqlx::PgPool, domain: &str) {
    northstar_workflows::identity_migration::record_hosted_domain(pool, domain)
        .await
        .unwrap();
    ensure_remote_peer(&mut pool.acquire().await.unwrap())
        .await
        .unwrap();
}

/// Records a hosted domain that no MIX fixture actor uses, so the fixtures'
/// `example.test` actors act as remote actors, which present the fixtures'
/// peer credential (0249). `room::mix_actor_binding` tests hosted actors.
pub(crate) async fn mix_hosted_elsewhere(pool: &sqlx::PgPool) {
    sqlx::query(
        "INSERT INTO deployment_xmpp_domain(singleton,domain) VALUES(TRUE,'hosted.invalid')
         ON CONFLICT (singleton) DO NOTHING",
    )
    .execute(pool)
    .await
    .unwrap();
    ensure_remote_peer(&mut pool.acquire().await.unwrap())
        .await
        .unwrap();
}

/// The stream credential a MIX actor's stream would present (0245): `None`
/// for an actor of another domain or without an account, as
/// [`muc_actor`] decides. A bare JID acts from a `mix` resource.
pub(crate) async fn mix_actor(
    pool: &sqlx::PgPool,
    jid: &str,
) -> Option<northstar_room_postgres::cluster_muc::MucActorCredential> {
    if jid.contains('/') {
        muc_actor(pool, jid).await
    } else {
        muc_actor(pool, &format!("{jid}/mix")).await
    }
}

/// The stream credential of a local account's stream, for a MIX-PAM change
/// that names the account (0245); the lease keeps an existing connection.
pub(crate) async fn mix_account_credential(
    pool: &sqlx::PgPool,
    user_id: uuid::Uuid,
    full_jid: &str,
) -> northstar_room_postgres::cluster_muc::MucActorCredential {
    let session_key = northstar_xmpp_types::jid::canonical_session_key(full_jid).unwrap();
    let connection: Option<uuid::Uuid> =
        sqlx::query_scalar("SELECT connection_id FROM deployment_session_leases WHERE full_jid=$1")
            .bind(&session_key)
            .fetch_optional(pool)
            .await
            .unwrap();
    muc_credential_on(
        pool,
        user_id,
        full_jid,
        connection.unwrap_or_else(uuid::Uuid::new_v4),
    )
    .await
}

type MucCredentialKey = (String, String, uuid::Uuid, i64);

/// Test credentials by schema, full JID, connection and generation.
static MUC_CREDENTIALS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<MucCredentialKey, String>>,
> = std::sync::LazyLock::new(Default::default);

/// A stream credential whose lease is the given connection, for tests that
/// also commit an occupancy for that connection. An existing lease for the
/// full JID moves to the connection, as an XEP-0198 transfer would.
pub(crate) async fn muc_credential_on(
    pool: &sqlx::PgPool,
    user_id: uuid::Uuid,
    full_jid: &str,
    connection_id: uuid::Uuid,
) -> northstar_room_postgres::cluster_muc::MucActorCredential {
    let full_jid = northstar_xmpp_types::jid::canonical_session_key(full_jid).unwrap();
    let generation: i64 = sqlx::query_scalar("SELECT auth_generation FROM users WHERE id=$1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap();
    let leased: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO deployment_session_leases(lease_id,connection_id,user_id,full_jid,lease_until)
         VALUES($1,$1,$2,$3,clock_timestamp()+INTERVAL '10 minutes')
         ON CONFLICT (full_jid) DO UPDATE
           SET connection_id=EXCLUDED.connection_id,user_id=EXCLUDED.user_id,
               lease_until=EXCLUDED.lease_until
         RETURNING connection_id",
    )
    .bind(connection_id)
    .bind(user_id)
    .bind(&full_jid)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(leased, connection_id);
    // Issuing again replaces the lease's credential, as a stream does after
    // resumption, so reuse the one already issued while it is still current.
    let schema: String = sqlx::query_scalar("SELECT current_schema()")
        .fetch_one(pool)
        .await
        .unwrap();
    let cache_key = (schema, full_jid.clone(), connection_id, generation);
    let cached = MUC_CREDENTIALS.lock().unwrap().get(&cache_key).cloned();
    if let Some(cached) = cached {
        let current: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM stream_credentials
                            WHERE connection_id=$1 AND auth_generation=$2
                              AND credential_digest=$3)",
        )
        .bind(connection_id)
        .bind(generation)
        .bind(northstar_auth_core::token_hash(&cached).as_slice())
        .fetch_one(pool)
        .await
        .unwrap();
        if current {
            return northstar_room_postgres::cluster_muc::MucActorCredential::new(
                zeroize::Zeroizing::new(cached),
            );
        }
    }
    let credential = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let issued: bool =
        sqlx::query_scalar("SELECT northstar_stream_credential_issue($1,$2,$3,$4,$5)")
            .bind(connection_id)
            .bind(user_id)
            .bind(&full_jid)
            .bind(generation)
            .bind(northstar_auth_core::token_hash(&credential))
            .fetch_one(pool)
            .await
            .unwrap();
    assert!(issued, "the test MUC stream credential must be issued");
    MUC_CREDENTIALS
        .lock()
        .unwrap()
        .insert(cache_key, credential.clone());
    northstar_room_postgres::cluster_muc::MucActorCredential::new(zeroize::Zeroizing::new(
        credential,
    ))
}

/// Peer-domain credentials the fixtures issued (migration 0248), by schema
/// and connection.
static PEER_CREDENTIALS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<(String, uuid::Uuid), String>>,
> = std::sync::LazyLock::new(Default::default);

/// The connection a fixture's remote domain arrives on when the test names
/// none, by schema and domain.
static PEER_CONNECTIONS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<(String, String), uuid::Uuid>>,
> = std::sync::LazyLock::new(Default::default);

/// The peer-domain credential an S2S connection that authenticated `domain`
/// would hold (migration 0248), issued as the authentication login does; the
/// connection keeps one credential for every domain it proves.
pub(crate) async fn peer_credential_on(
    pool: &sqlx::PgPool,
    domain: &str,
    connection_id: uuid::Uuid,
) -> northstar_room_postgres::cluster_muc::MucActorCredential {
    let schema: String = sqlx::query_scalar("SELECT current_schema()")
        .fetch_one(pool)
        .await
        .unwrap();
    let cached = PEER_CREDENTIALS
        .lock()
        .unwrap()
        .get(&(schema.clone(), connection_id))
        .cloned();
    let live = match &cached {
        Some(cached) => sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM federation_peer_leases
                            WHERE connection_id=$1 AND credential_digest=$2
                              AND lease_until>clock_timestamp())",
        )
        .bind(connection_id)
        .bind(northstar_auth_core::token_hash(cached).as_slice())
        .fetch_one(pool)
        .await
        .unwrap(),
        None => false,
    };
    let credential = if let (true, Some(cached)) = (live, cached) {
        let added: bool =
            sqlx::query_scalar("SELECT northstar_peer_credential_add_domain($1,$2,'dialback')")
                .bind(connection_id)
                .bind(domain)
                .fetch_one(pool)
                .await
                .unwrap();
        assert!(added, "the test peer domain {domain} must be admissible");
        cached
    } else {
        let credential = northstar_auth_core::new_session_token();
        let issued: Option<uuid::Uuid> = sqlx::query_scalar(
            "SELECT northstar_peer_credential_issue($1,'s2s','db-it',$2,'dialback',$3,600)",
        )
        .bind(connection_id)
        .bind(domain)
        .bind(northstar_auth_core::token_hash(&credential).as_slice())
        .fetch_one(pool)
        .await
        .unwrap();
        assert!(
            issued.is_some(),
            "the test peer credential for {domain} must be issued"
        );
        PEER_CREDENTIALS
            .lock()
            .unwrap()
            .insert((schema, connection_id), credential.clone());
        credential
    };
    northstar_room_postgres::cluster_muc::MucActorCredential::new(zeroize::Zeroizing::new(
        credential,
    ))
}

/// As [`peer_credential_on`], on the connection this test's `domain` uses.
pub(crate) async fn peer_credential(
    pool: &sqlx::PgPool,
    domain: &str,
) -> northstar_room_postgres::cluster_muc::MucActorCredential {
    let schema: String = sqlx::query_scalar("SELECT current_schema()")
        .fetch_one(pool)
        .await
        .unwrap();
    let connection_id = *PEER_CONNECTIONS
        .lock()
        .unwrap()
        .entry((schema, domain.to_owned()))
        .or_insert_with(uuid::Uuid::new_v4);
    peer_credential_on(pool, domain, connection_id).await
}

/// As [`peer_credential`], for a PubSub or PEP actor (migration 0249).
pub(crate) async fn peer_pubsub_credential(
    pool: &sqlx::PgPool,
    domain: &str,
) -> northstar_pubsub_core::PubSubActorCredential {
    let credential = peer_credential(pool, domain).await;
    northstar_pubsub_core::PubSubActorCredential::from_secret(credential.as_str().to_owned())
}

/// The credential a MUC actor's node would present: a hosted actor's own
/// stream credential, or the peer-domain credential of the connection a
/// remote actor arrives on (0248). `None` when the hosted domain is unknown,
/// the JID is not canonical or the hosted account does not exist. The
/// account is the hosted user whose username is the JID's localpart; an
/// existing lease keeps its connection.
pub(crate) async fn muc_actor(
    pool: &sqlx::PgPool,
    full_jid: &str,
) -> Option<northstar_room_postgres::cluster_muc::MucActorCredential> {
    let session_key = northstar_xmpp_types::jid::canonical_session_key(full_jid).unwrap();
    let connection: Option<uuid::Uuid> =
        sqlx::query_scalar("SELECT connection_id FROM deployment_session_leases WHERE full_jid=$1")
            .bind(&session_key)
            .fetch_optional(pool)
            .await
            .unwrap();
    if connection.is_none() {
        let jid = northstar_xmpp_types::jid::CanonicalJid::parse(full_jid).unwrap();
        let hosted: Option<bool> = sqlx::query_scalar("SELECT northstar_jid_is_hosted($1)")
            .bind(jid.to_string())
            .fetch_one(pool)
            .await
            .unwrap();
        if hosted == Some(false) {
            return Some(peer_credential(pool, jid.domainpart()).await);
        }
    }
    muc_actor_on(
        pool,
        full_jid,
        connection.unwrap_or_else(uuid::Uuid::new_v4),
    )
    .await
}

/// As [`muc_actor`], with the lease on the given connection, for an actor that
/// joins or already occupies a room on that connection.
pub(crate) async fn muc_actor_on(
    pool: &sqlx::PgPool,
    full_jid: &str,
    connection_id: uuid::Uuid,
) -> Option<northstar_room_postgres::cluster_muc::MucActorCredential> {
    let jid = northstar_xmpp_types::jid::CanonicalJid::parse(full_jid).unwrap();
    let hosted: Option<bool> = sqlx::query_scalar("SELECT northstar_jid_is_hosted($1)")
        .bind(jid.to_string())
        .fetch_one(pool)
        .await
        .unwrap();
    if hosted == Some(false) {
        return Some(peer_credential_on(pool, jid.domainpart(), connection_id).await);
    }
    if hosted != Some(true) {
        return None;
    }
    let user_id: Option<uuid::Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE username=$1")
        .bind(jid.localpart().unwrap())
        .fetch_optional(pool)
        .await
        .unwrap();
    Some(muc_credential_on(pool, user_id?, full_jid, connection_id).await)
}

/// The credential for an actor that acts through its own room occupancy.
pub(crate) async fn muc_target_actor(
    pool: &sqlx::PgPool,
    target: &northstar_room_core::ClusterMucOccupancyTarget,
) -> Option<northstar_room_postgres::cluster_muc::MucActorCredential> {
    muc_actor_on(pool, &target.full_jid, target.connection_uuid).await
}

/// Attach the joining stream's credential to a cluster MUC join built by a
/// synchronous fixture: the lease is the join's own connection.
pub(crate) async fn prove_cluster_join<'a>(
    pool: &sqlx::PgPool,
    mut join: northstar_room_postgres::cluster_muc::ClusterMucJoin<'a>,
) -> northstar_room_postgres::cluster_muc::ClusterMucJoin<'a> {
    join.actor_credential = muc_actor_on(pool, join.full_jid, join.connection_uuid).await;
    join
}

/// As [`prove_cluster_join`], for the application's join command.
pub(crate) async fn prove_core_join<'a>(
    pool: &sqlx::PgPool,
    mut join: northstar_room_core::ClusterMucJoin<'a>,
) -> northstar_room_core::ClusterMucJoin<'a> {
    join.actor_credential = muc_actor_on(pool, join.full_jid, join.connection_uuid).await;
    join
}

/// An owned MUC actor proof for the direct room mutation helpers.
pub(crate) struct OwnedMucProof {
    full_jid: String,
    credential: Option<northstar_room_postgres::cluster_muc::MucActorCredential>,
}

impl OwnedMucProof {
    pub(crate) fn proof(&self) -> northstar_room_postgres::muc::MucActorProof<'_> {
        northstar_room_postgres::muc::MucActorProof {
            full_jid: &self.full_jid,
            credential: self.credential.as_ref(),
        }
    }
}

/// A current owner of the room acting from a fixture stream: a hosted owner
/// presents its stream credential, a federated owner presents none.
pub(crate) async fn room_owner(pool: &sqlx::PgPool, room_id: uuid::Uuid) -> OwnedMucProof {
    // A fixture that never recorded the hosted domain acts as local.test.
    sqlx::query(
        "INSERT INTO deployment_xmpp_domain(singleton,domain) VALUES(TRUE,'local.test')
         ON CONFLICT (singleton) DO NOTHING",
    )
    .execute(pool)
    .await
    .unwrap();
    let local: Option<String> = sqlx::query_scalar(
        "SELECT account.username FROM muc_affiliations affiliation
           JOIN users account ON account.id=affiliation.user_id
          WHERE affiliation.room_id=$1 AND affiliation.affiliation='owner'
          ORDER BY account.username LIMIT 1",
    )
    .bind(room_id)
    .fetch_optional(pool)
    .await
    .unwrap();
    let federated: Option<String> = sqlx::query_scalar(
        "SELECT jid FROM muc_external_affiliations
          WHERE room_id=$1 AND affiliation='owner' ORDER BY jid LIMIT 1",
    )
    .bind(room_id)
    .fetch_optional(pool)
    .await
    .unwrap();
    let full_jid = match (local, federated) {
        (Some(username), _) => {
            let domain: String = sqlx::query_scalar("SELECT northstar_hosted_domain()")
                .fetch_one(pool)
                .await
                .unwrap();
            format!("{username}@{domain}/fixture-owner")
        }
        (None, Some(federated)) => format!("{federated}/fixture-owner"),
        // A fixture room without owners: a remote actor, which the direct
        // table-writing helpers accept and the capabilities do not.
        (None, None) => "fixture-owner@fixture.invalid/fixture-owner".to_owned(),
    };
    let credential = muc_actor(pool, &full_jid).await;
    OwnedMucProof {
        full_jid,
        credential,
    }
}

/// Record, as the fixture's owner role, the `system` authority that a lifecycle
/// lock helper records after checking its predicate (0243), for tests that
/// stage a concurrent system retirement by hand.
pub(crate) async fn record_system_muc_authority(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    room_id: uuid::Uuid,
) {
    sqlx::query(
        "INSERT INTO muc_transaction_authorities(transaction_id,room_id,source)
         VALUES(pg_current_xact_id(),$1,'system')",
    )
    .bind(room_id)
    .execute(&mut **tx)
    .await
    .unwrap();
}

/// Records `local.test` as the hosted domain unless a domain is recorded
/// (0243): without one, every MUC actor check fails closed.
pub(crate) async fn record_test_hosted_domain(connection: &mut sqlx::PgConnection) {
    let recorded = sqlx::query(
        "INSERT INTO deployment_xmpp_domain(singleton,domain) VALUES(TRUE,'local.test')
         ON CONFLICT (singleton) DO NOTHING",
    )
    .execute(&mut *connection)
    .await
    .unwrap()
    .rows_affected();
    // Only the first recording issues the remote peer credential: this runs
    // inside test transactions, and re-issuing would wait for every
    // transaction that holds the peer lease's proof lock.
    if recorded == 1 {
        seed_remote_peer(connection).await;
    }
}

/// The peer-domain credential every fixture's remote actor presents unless
/// a test names its own connection: one live S2S connection that verified
/// the remote test domains (migrations 0248, 0249). [`remote_peer`] returns
/// it; it is issued again, and so renewed, whenever a fixture records the
/// hosted domain.
const REMOTE_PEER_CREDENTIAL: &str =
    "RemotePeerFixtureRemotePeerFixtureRemotePeerFixtureRemotePeerFix";
const REMOTE_PEER_CONNECTION: uuid::Uuid =
    uuid::Uuid::from_u128(0x0000_0000_0000_4000_8000_0000_0000_00ee);
const REMOTE_PEER_DOMAINS: &[&str] = &[
    "accounts.test",
    "b.test",
    "banned.invalid",
    "bravo.test",
    "component.example.test",
    "component.test",
    "conference.example.test",
    "conference.local.test",
    "d.test",
    "d0.test",
    "d1.test",
    "evil.test",
    "example.invalid",
    "example.test",
    "fixture.invalid",
    "fresh.test",
    "legacy.test",
    "local.example",
    "local.test",
    "mix.example.test",
    "mix.local.test",
    "mix.preference.test",
    "mix.remote.test",
    "mix.test",
    "muc.example.test",
    "other.test",
    "outbox.example",
    "plaintext.remote.test",
    "preference.test",
    "privacy.test",
    "projection.test",
    "remote.example",
    "remote.example.test",
    "remote.invalid",
    "remote.test",
    "spam.test",
    "spam.invalid",
    "tomb.test",
    "x.test",
    "example.org",
    "example.com",
    "example.net",
];

/// Issue the fixtures' remote peer credential in this schema; domains that
/// are the hosted one are refused by the database and skipped.
pub(crate) async fn seed_remote_peer(connection: &mut sqlx::PgConnection) {
    try_seed_remote_peer(connection).await.unwrap();
}

/// Issue the fixtures' remote peer credential unless a lease with more than
/// five minutes left already holds it, so a long suite never sees it lapse
/// and a re-issue never waits behind a running test's proof lock.
async fn ensure_remote_peer(connection: &mut sqlx::PgConnection) -> sqlx::Result<()> {
    let current: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM federation_peer_leases
                        WHERE connection_id=$1
                          AND lease_until>clock_timestamp()+INTERVAL '300 seconds')",
    )
    .bind(REMOTE_PEER_CONNECTION)
    .fetch_one(&mut *connection)
    .await?;
    if current {
        return Ok(());
    }
    try_seed_remote_peer(connection).await
}

async fn try_seed_remote_peer(connection: &mut sqlx::PgConnection) -> sqlx::Result<()> {
    let digest = northstar_auth_core::token_hash(REMOTE_PEER_CREDENTIAL);
    let issued: Option<uuid::Uuid> = sqlx::query_scalar(
        "SELECT northstar_peer_credential_issue($1,'s2s','db-it','example.test','dialback',$2,600)",
    )
    .bind(REMOTE_PEER_CONNECTION)
    .bind(digest.as_slice())
    .fetch_one(&mut *connection)
    .await?;
    if issued.is_none() {
        // The hosted domain is unknown here, or is example.test itself.
        return Ok(());
    }
    sqlx::query(
        "SELECT northstar_peer_credential_add_domain($1,domain,'dialback')
           FROM pg_catalog.unnest($2::text[]) domain",
    )
    .bind(REMOTE_PEER_CONNECTION)
    .bind(REMOTE_PEER_DOMAINS)
    .execute(&mut *connection)
    .await?;
    Ok(())
}

/// The fixtures' remote peer credential, in whichever form the call site
/// takes it.
pub(crate) trait RemotePeer {
    fn remote_peer() -> Self;
}

static REMOTE_PUBSUB_PEER: std::sync::LazyLock<northstar_pubsub_core::PubSubActorCredential> =
    std::sync::LazyLock::new(|| {
        northstar_pubsub_core::PubSubActorCredential::from_secret(REMOTE_PEER_CREDENTIAL.to_owned())
    });
static REMOTE_MUC_PEER: std::sync::LazyLock<
    northstar_room_postgres::cluster_muc::MucActorCredential,
> = std::sync::LazyLock::new(|| {
    northstar_room_postgres::cluster_muc::MucActorCredential::new(zeroize::Zeroizing::new(
        REMOTE_PEER_CREDENTIAL.to_owned(),
    ))
});

impl RemotePeer for Option<&'static northstar_pubsub_core::PubSubActorCredential> {
    fn remote_peer() -> Self {
        Some(&REMOTE_PUBSUB_PEER)
    }
}
impl RemotePeer for Option<northstar_pubsub_core::PubSubActorCredential> {
    fn remote_peer() -> Self {
        Some(REMOTE_PUBSUB_PEER.clone())
    }
}
impl RemotePeer for Option<&'static northstar_room_postgres::cluster_muc::MucActorCredential> {
    fn remote_peer() -> Self {
        Some(&REMOTE_MUC_PEER)
    }
}
impl RemotePeer for Option<northstar_room_postgres::cluster_muc::MucActorCredential> {
    fn remote_peer() -> Self {
        Some(REMOTE_MUC_PEER.clone())
    }
}

/// The fixtures' remote peer credential as text, for SQL binds.
pub(crate) fn remote_peer_secret() -> &'static str {
    REMOTE_PEER_CREDENTIAL
}

/// The credential a fixture's remote actor presents (see [`seed_remote_peer`]).
pub(crate) fn remote_peer<T: RemotePeer>() -> T {
    T::remote_peer()
}

/// Records `user` as the stream actor of `room` in the caller's transaction,
/// replacing an earlier one, so a test can call a reviewed MUC capability
/// directly (0243). Only the table owner can write these rows; the runtime
/// proves its actor with `northstar_muc_actor_authorize` and a live stream
/// credential, which `room::muc_actor_binding` tests.
pub(crate) async fn prove_muc_actor_directly(
    connection: &mut sqlx::PgConnection,
    room_id: uuid::Uuid,
    user_id: uuid::Uuid,
    full_jid: &str,
    stream: uuid::Uuid,
) {
    record_test_hosted_domain(connection).await;
    sqlx::query(
        "DELETE FROM muc_transaction_authorities
          WHERE transaction_id=pg_current_xact_id() AND room_id=$1 AND source='stream'",
    )
    .bind(room_id)
    .execute(&mut *connection)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO muc_transaction_authorities(
             transaction_id,room_id,source,actor_user_id,actor_bare_jid,actor_full_jid,actor_connection)
         VALUES(pg_current_xact_id(),$1,'stream',$2,split_part($3,'/',1),$3,$4)",
    )
    .bind(room_id)
    .bind(user_id)
    .bind(full_jid)
    .bind(stream)
    .execute(&mut *connection)
    .await
    .unwrap();
}

/// Records a remote actor's authority for `room` in the caller's transaction,
/// as `northstar_muc_actor_authorize` does for a peer credential (0248).
pub(crate) async fn prove_remote_muc_actor_directly(
    connection: &mut sqlx::PgConnection,
    room_id: uuid::Uuid,
    full_jid: &str,
    peer_connection: uuid::Uuid,
) {
    record_test_hosted_domain(connection).await;
    sqlx::query(
        "INSERT INTO muc_transaction_authorities(
             transaction_id,room_id,source,actor_bare_jid,actor_full_jid,actor_connection)
         VALUES(pg_current_xact_id(),$1,'remote',split_part($2,'/',1),$2,$3)",
    )
    .bind(room_id)
    .bind(full_jid)
    .bind(peer_connection)
    .execute(&mut *connection)
    .await
    .unwrap();
}

/// Records a system authority for `room` in the caller's transaction (0243),
/// as the runtime's own retirement and expiry paths do through a lock helper.
pub(crate) async fn prove_muc_system_directly(
    connection: &mut sqlx::PgConnection,
    room_id: uuid::Uuid,
) {
    sqlx::query(
        "INSERT INTO muc_transaction_authorities(transaction_id,room_id,source)
         VALUES(pg_current_xact_id(),$1,'system') ON CONFLICT DO NOTHING",
    )
    .bind(room_id)
    .execute(&mut *connection)
    .await
    .unwrap();
}

/// Issues, in the caller's transaction, a stream credential for a live lease
/// of `full_jid` held by `user_id`, and records `local.test` as the hosted
/// domain unless one is recorded (0244 PEP and PubSub tests). An existing
/// lease for the full JID moves to a new connection.
pub(crate) async fn stream_credential_in(
    connection: &mut sqlx::PgConnection,
    user_id: uuid::Uuid,
    full_jid: &str,
) -> String {
    record_test_hosted_domain(connection).await;
    let full_jid = northstar_xmpp_types::jid::canonical_session_key(full_jid).unwrap();
    let generation: i64 = sqlx::query_scalar("SELECT auth_generation FROM users WHERE id=$1")
        .bind(user_id)
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    let connection_id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO deployment_session_leases(lease_id,connection_id,user_id,full_jid,lease_until)
         VALUES($1,$1,$2,$3,clock_timestamp()+INTERVAL '10 minutes')
         ON CONFLICT (full_jid) DO UPDATE
           SET connection_id=EXCLUDED.connection_id,user_id=EXCLUDED.user_id,
               lease_until=EXCLUDED.lease_until
         RETURNING connection_id",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(user_id)
    .bind(&full_jid)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    let credential = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let issued: bool =
        sqlx::query_scalar("SELECT northstar_stream_credential_issue($1,$2,$3,$4,$5)")
            .bind(connection_id)
            .bind(user_id)
            .bind(&full_jid)
            .bind(generation)
            .bind(northstar_auth_core::token_hash(&credential))
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert!(issued, "the test stream credential must be issued");
    credential
}

/// Asserts that a capability refused its caller's actor with 42501.
pub(crate) fn assert_actor_refused<T: std::fmt::Debug>(result: Result<T, sqlx::Error>) {
    let error = result.expect_err("the capability must refuse an unproven actor");
    assert_eq!(
        error
            .as_database_error()
            .and_then(|database| database.code())
            .as_deref(),
        Some("42501"),
        "{error}"
    );
}

/// Runs a statement under a savepoint and asserts the 42501 refusal, so the
/// caller's transaction stays usable.
pub(crate) async fn assert_refused_in(
    connection: &mut sqlx::PgConnection,
    statement: sqlx::query::QueryScalar<
        '_,
        sqlx::Postgres,
        Option<bool>,
        sqlx::postgres::PgArguments,
    >,
) {
    sqlx::query("SAVEPOINT actor_refusal")
        .execute(&mut *connection)
        .await
        .unwrap();
    assert_actor_refused(statement.fetch_one(&mut *connection).await);
    sqlx::query("ROLLBACK TO SAVEPOINT actor_refusal")
        .execute(&mut *connection)
        .await
        .unwrap();
}

/// Records `local.test` as the hosted domain, committed, unless one is
/// recorded. PubSub tests whose actors use another domain then act as remote
/// actors, which present no stream credential (0244).
pub(crate) async fn hosted_domain_recorded(pool: &sqlx::PgPool) {
    let mut connection = pool.acquire().await.unwrap();
    record_test_hosted_domain(&mut connection).await;
}
