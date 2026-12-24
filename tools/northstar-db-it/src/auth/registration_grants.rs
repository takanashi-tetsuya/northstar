//! Migration 0242 takes the registration decision away from the runtime
//! login: `northstar_user_register` reads the invitation requirement and the
//! hourly limit from `registration_policy`, hashes the invitation itself, and
//! writes an account only after consuming a one-time `registration` grant
//! from the authentication login, bound to the account id, the username, the
//! password hash and the SCRAM verifiers. These tests call the capability
//! directly with the arguments a compromised runtime could choose.

use northstar_auth_core as auth;
use northstar_auth_postgres::issuance::registration_digest;
use northstar_auth_postgres::users::{prepare_registration, PreparedRegistration};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::str::FromStr;
use uuid::Uuid;

const PASSWORD: &str = "registration-grant-password";

struct Schema {
    admin: PgPool,
    pool: PgPool,
    name: String,
}

impl Schema {
    async fn create() -> Self {
        let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL");
        let options = PgConnectOptions::from_str(&url).unwrap();
        let admin = PgPoolOptions::new()
            .max_connections(2)
            .connect_with(options.clone())
            .await
            .unwrap();
        let name = format!("northstar_registration_grant_{}", Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {name}")))
            .execute(&admin)
            .await
            .unwrap();
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(options.options([("search_path", name.as_str())]))
            .await
            .unwrap();
        northstar_postgres::MIGRATOR.run(&pool).await.unwrap();
        northstar_operations_postgres::admin_commands::initialize_admin_runtime_settings(
            &pool, false, false, false,
        )
        .await
        .unwrap();
        Self { admin, pool, name }
    }

    async fn remove(self) {
        self.pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA {} CASCADE",
            self.name
        )))
        .execute(&self.admin)
        .await
        .unwrap();
    }
}

async fn prepared(username: &str) -> PreparedRegistration {
    prepare_registration(
        &auth::LifecycleEntropy::default(),
        username,
        PASSWORD,
        auth::MIN_SCRAM_ITERATIONS,
        false,
    )
    .await
    .unwrap()
}

fn digest_of(registration: &PreparedRegistration) -> [u8; 32] {
    digest_named(registration, &registration.username)
}

fn digest_named(registration: &PreparedRegistration, username: &str) -> [u8; 32] {
    let creds = &registration.credentials;
    let iterations = i32::try_from(creds.scram_iterations).unwrap();
    registration_digest(
        username,
        &creds.hash,
        (
            creds.scram_salt.as_slice(),
            iterations,
            creds.scram_stored_key.as_slice(),
            creds.scram_server_key.as_slice(),
        ),
        None,
    )
}

async fn apply_policy(pool: &PgPool, invitation_required: bool, rate_per_hour: i32) {
    sqlx::query_scalar::<_, Option<bool>>("SELECT northstar_registration_policy_apply($1,$2)")
        .bind(invitation_required)
        .bind(rate_per_hour)
        .fetch_one(pool)
        .await
        .unwrap()
        .expect("a valid policy is applied");
}

async fn issue(pool: &PgPool, account: Uuid, username: &str, digest: &[u8]) -> Option<Uuid> {
    sqlx::query_scalar("SELECT northstar_auth_registration_grant_issue($1,$2,$3)")
        .bind(account)
        .bind(username)
        .bind(digest)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Call the capability with `registration`'s own account id and verifiers,
/// `username` and `password_hash` as given, `invitation` and `grant`.
async fn register(
    pool: &PgPool,
    registration: &PreparedRegistration,
    username: &str,
    password_hash: &str,
    invitation: Option<&str>,
    grant: Option<Uuid>,
) -> String {
    let creds = &registration.credentials;
    sqlx::query_scalar(
        "SELECT northstar_user_register($1,$2,$3,$4,$5,$6,$7,NULL,NULL,NULL,NULL,$8,NULL,$9)",
    )
    .bind(registration.account_id)
    .bind(username)
    .bind(password_hash)
    .bind(&creds.scram_salt)
    .bind(i32::try_from(creds.scram_iterations).unwrap())
    .bind(&creds.scram_stored_key)
    .bind(&creds.scram_server_key)
    .bind(invitation)
    .bind(grant)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn account_exists(pool: &PgPool, username: &str) -> bool {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE username=$1)")
        .bind(username)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL schema"]
async fn registration_refuses_a_forged_expired_foreign_or_replayed_grant() {
    let schema = Schema::create().await;
    let pool = &schema.pool;
    apply_policy(pool, false, 1000).await;

    let alice = prepared("alice").await;
    let alice_hash = alice.credentials.hash.clone();
    let digest = digest_of(&alice);
    // The Rust digest is the one the database computes.
    let database_digest: Vec<u8> = sqlx::query_scalar(
        "SELECT northstar_registration_material_digest($1,$2,$3,$4,$5,$6,NULL,NULL,NULL,NULL)",
    )
    .bind(&alice.username)
    .bind(&alice_hash)
    .bind(&alice.credentials.scram_salt)
    .bind(i32::try_from(alice.credentials.scram_iterations).unwrap())
    .bind(&alice.credentials.scram_stored_key)
    .bind(&alice.credentials.scram_server_key)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(database_digest, digest.to_vec());

    // No grant, or a forged one.
    assert_eq!(
        register(pool, &alice, "alice", &alice_hash, None, None).await,
        "grant_rejected"
    );
    assert_eq!(
        register(
            pool,
            &alice,
            "alice",
            &alice_hash,
            None,
            Some(Uuid::new_v4())
        )
        .await,
        "grant_rejected"
    );

    // Another registration's grant: another account id and username.
    let bob = prepared("bob").await;
    let bob_grant = issue(pool, bob.account_id, "bob", &digest_of(&bob))
        .await
        .unwrap();
    assert_eq!(
        register(pool, &alice, "alice", &alice_hash, None, Some(bob_grant)).await,
        "grant_rejected"
    );
    // A grant for alice's account but another username: the username is
    // bound through the digest, so the grant names "alice2" throughout.
    let renamed = issue(
        pool,
        alice.account_id,
        "alice2",
        &digest_named(&alice, "alice2"),
    )
    .await
    .unwrap();
    assert_eq!(
        register(pool, &alice, "alice", &alice_hash, None, Some(renamed)).await,
        "grant_rejected"
    );
    let grant = issue(pool, alice.account_id, "alice", &digest)
        .await
        .unwrap();
    assert_eq!(
        register(
            pool,
            &alice,
            "alice",
            "$argon2id$v=19$m=19456,t=2,p=1$forged",
            None,
            Some(grant)
        )
        .await,
        "grant_rejected"
    );
    // An expired grant.
    let expired = issue(pool, alice.account_id, "alice", &digest)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE auth_issuance_grants
            SET created_at=clock_timestamp()-INTERVAL '2 minutes',
                expires_at=clock_timestamp()-INTERVAL '1 minute'
          WHERE id=$1",
    )
    .bind(expired)
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(
        register(pool, &alice, "alice", &alice_hash, None, Some(expired)).await,
        "grant_rejected"
    );
    assert!(!account_exists(pool, "alice").await);

    // A grant for exactly this registration is written once.
    let grant = issue(pool, alice.account_id, "alice", &digest)
        .await
        .unwrap();
    assert_eq!(
        register(pool, &alice, "alice", &alice_hash, None, Some(grant)).await,
        "created"
    );
    assert!(account_exists(pool, "alice").await);
    // Replaying the consumed grant for another registration writes nothing.
    let carol = prepared("carol").await;
    let carol_hash = carol.credentials.hash.clone();
    assert_eq!(
        register(pool, &carol, "carol", &carol_hash, None, Some(grant)).await,
        "grant_rejected"
    );
    assert!(!account_exists(pool, "carol").await);
    // The authentication login refuses a taken id or username.
    assert!(issue(pool, alice.account_id, "dave", &digest)
        .await
        .is_none());
    assert!(issue(pool, Uuid::new_v4(), "alice", &digest)
        .await
        .is_none());

    schema.remove().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL schema"]
async fn registration_follows_the_database_policy_and_hashes_the_invitation_itself() {
    let schema = Schema::create().await;
    let pool = &schema.pool;
    // Fail-closed seed: an invitation is required until a node applies its
    // configuration.
    let (seeded_invitation, seeded_rate): (bool, i32) =
        sqlx::query_as("SELECT invitation_required,rate_per_hour FROM registration_policy")
            .fetch_one(pool)
            .await
            .unwrap();
    assert!(seeded_invitation);
    assert_eq!(seeded_rate, 20);

    let invitation = "registration-grant-invitation";
    sqlx::query(
        "INSERT INTO invitation_tokens(id,token_hash,label,max_uses)
         VALUES($1,sha256(convert_to($2,'UTF8')),'registration-grant',5)",
    )
    .bind(Uuid::new_v4())
    .bind(invitation)
    .execute(pool)
    .await
    .unwrap();
    let stored_digest_hex: String = sqlx::query_scalar(
        "SELECT encode(token_hash,'hex') FROM invitation_tokens WHERE label='registration-grant'",
    )
    .fetch_one(pool)
    .await
    .unwrap();

    let erin = prepared("erin").await;
    let erin_hash = erin.credentials.hash.clone();
    let erin_grant = issue(pool, erin.account_id, "erin", &digest_of(&erin))
        .await
        .unwrap();
    // Invitation required by the database: none, or the readable digest in
    // place of the invitation, is refused, and the grant survives.
    assert_eq!(
        register(pool, &erin, "erin", &erin_hash, None, Some(erin_grant)).await,
        "invitation_rejected"
    );
    assert_eq!(
        register(
            pool,
            &erin,
            "erin",
            &erin_hash,
            Some(&stored_digest_hex),
            Some(erin_grant)
        )
        .await,
        "invitation_rejected"
    );
    assert_eq!(
        register(
            pool,
            &erin,
            "erin",
            &erin_hash,
            Some(invitation),
            Some(erin_grant)
        )
        .await,
        "created"
    );
    let uses: i32 = sqlx::query_scalar(
        "SELECT use_count FROM invitation_tokens WHERE label='registration-grant'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(uses, 1);

    // The hourly limit is the database's: one admission an hour.
    apply_policy(pool, false, 1).await;
    let frank = prepared("frank").await;
    let frank_hash = frank.credentials.hash.clone();
    let frank_grant = issue(pool, frank.account_id, "frank", &digest_of(&frank))
        .await
        .unwrap();
    assert_eq!(
        register(pool, &frank, "frank", &frank_hash, None, Some(frank_grant)).await,
        "rate_limited"
    );
    apply_policy(pool, false, 2).await;
    assert_eq!(
        register(pool, &frank, "frank", &frank_hash, None, Some(frank_grant)).await,
        "created"
    );
    // Each change of the policy is audited; applying the same values again
    // changes nothing.
    let unchanged: Option<bool> =
        sqlx::query_scalar("SELECT northstar_registration_policy_apply(false,2)")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(unchanged, Some(false));
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action='registration.policy.apply'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(audited, 2);

    // A closed registration is refused at issuance and at registration.
    sqlx::query("UPDATE admin_runtime_settings SET enabled=TRUE WHERE key='registration_closed'")
        .execute(pool)
        .await
        .unwrap();
    let grace = prepared("grace").await;
    assert!(issue(pool, grace.account_id, "grace", &digest_of(&grace))
        .await
        .is_none());
    let grace_hash = grace.credentials.hash.clone();
    assert_eq!(
        register(pool, &grace, "grace", &grace_hash, None, None).await,
        "closed"
    );

    schema.remove().await;
}

/// A server that requires an invitation must not tell a stranger which names
/// are taken, and a taken name must not use an invitation up.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL schema"]
async fn a_taken_name_is_told_only_to_the_holder_of_a_valid_invitation() {
    let schema = Schema::create().await;
    let pool = &schema.pool;
    apply_policy(pool, false, 1000).await;
    let taken = prepared("taken").await;
    let taken_hash = taken.credentials.hash.clone();
    let grant = issue(pool, taken.account_id, "taken", &digest_of(&taken)).await;
    assert_eq!(
        register(pool, &taken, "taken", &taken_hash, None, grant).await,
        "created"
    );
    apply_policy(pool, true, 1000).await;
    for (label, uses, revoked, expired) in [
        ("valid", 0, false, false),
        ("used", 1, false, false),
        ("revoked", 0, true, false),
        ("expired", 0, false, true),
    ] {
        sqlx::query(
            "INSERT INTO invitation_tokens(id,token_hash,label,max_uses,use_count,revoked_at,expires_at)
             VALUES($1,sha256(convert_to($2,'UTF8')),$2,1,$3,
                    CASE WHEN $4 THEN clock_timestamp() END,
                    CASE WHEN $5 THEN clock_timestamp()-INTERVAL '1 minute' END)",
        )
        .bind(Uuid::new_v4())
        .bind(label)
        .bind(uses)
        .bind(revoked)
        .bind(expired)
        .execute(pool)
        .await
        .unwrap();
    }

    let stranger = prepared("free").await;
    let hash = stranger.credentials.hash.clone();
    for invitation in [
        None,
        Some("unknown"),
        Some("used"),
        Some("revoked"),
        Some("expired"),
    ] {
        for name in ["taken", "free"] {
            assert_eq!(
                register(pool, &stranger, name, &hash, invitation, None).await,
                "invitation_rejected",
                "{name} with {invitation:?}"
            );
        }
    }

    assert_eq!(
        register(pool, &stranger, "taken", &hash, Some("valid"), None).await,
        "username_taken"
    );
    let uses = || {
        sqlx::query_scalar::<_, i32>("SELECT use_count FROM invitation_tokens WHERE label='valid'")
            .fetch_one(pool)
    };
    assert_eq!(uses().await.unwrap(), 0);
    let grant = issue(pool, stranger.account_id, "free", &digest_of(&stranger)).await;
    assert_eq!(
        register(pool, &stranger, "free", &hash, Some("valid"), grant).await,
        "created"
    );
    assert_eq!(uses().await.unwrap(), 1);

    schema.remove().await;
}
