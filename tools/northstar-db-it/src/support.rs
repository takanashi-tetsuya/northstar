//! Schema setup shared by the suites: the whole migration set, and isolated ordinary-role fixtures for
//! repository command tests.

/// Apply every migration (and the identity data migrations) to the test schema.
pub(crate) async fn migrate(pool: &sqlx::PgPool) -> anyhow::Result<()> {
    northstar_workflows::identity_migration::migrate_for_tests(pool).await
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
