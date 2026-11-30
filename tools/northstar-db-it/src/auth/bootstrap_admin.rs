//! The configured bootstrap administrator is created once in an empty
//! database. A node that loses a concurrent bootstrap to another node with
//! the same configuration observes the winner instead of failing startup
//! (C9-19); a different or non-administrator account still fails.

use northstar_auth_core as auth;
use northstar_auth_postgres::users::{ensure_bootstrap_admin_account, BootstrapAdminOutcome};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::str::FromStr;
use std::time::Duration;
use uuid::Uuid;

/// `users::authority_gate`: the account-authority advisory lock.
const ACCOUNT_AUTHORITY_GATE: i64 = 5_645_368_709_120_101;

struct Schema {
    admin: PgPool,
    pool: PgPool,
    name: String,
}

impl Schema {
    /// A freshly migrated schema whose users table is empty.
    async fn create() -> Self {
        let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL");
        let options = PgConnectOptions::from_str(&url).unwrap();
        let admin = PgPoolOptions::new()
            .max_connections(2)
            .connect_with(options.clone())
            .await
            .unwrap();
        let name = format!("northstar_bootstrap_{}", Uuid::new_v4().simple());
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

async fn ensure(pool: &PgPool, username: &str) -> anyhow::Result<BootstrapAdminOutcome> {
    ensure_bootstrap_admin_account(
        pool,
        username,
        "bootstrap-administrator-password",
        auth::MIN_SCRAM_ITERATIONS,
        false,
    )
    .await
}

async fn password_hash(pool: &PgPool, username: &str) -> String {
    sqlx::query_scalar("SELECT password_hash FROM users WHERE username=$1 AND is_admin")
        .bind(username)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn bootstrap_audits(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE action='admin.bootstrap'")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL schema"]
async fn concurrent_nodes_with_one_configuration_create_one_administrator() {
    let schema = Schema::create().await;
    let pool = &schema.pool;

    let (first, second) = tokio::join!(ensure(pool, "root"), ensure(pool, "root"));
    let outcomes = [first.unwrap(), second.unwrap()];
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| **outcome == BootstrapAdminOutcome::Created)
            .count(),
        1,
        "{outcomes:?}"
    );
    assert_eq!(bootstrap_audits(pool).await, 1);
    let hash = password_hash(pool, "root").await;

    // A restart with the same configuration changes nothing.
    assert_eq!(
        ensure(pool, "root").await.unwrap(),
        BootstrapAdminOutcome::Current
    );
    assert_eq!(password_hash(pool, "root").await, hash);
    assert_eq!(bootstrap_audits(pool).await, 1);

    // Another configured name never bootstraps a non-empty deployment.
    let error = ensure(pool, "other").await.unwrap_err().to_string();
    assert!(error.contains("requires an empty users table"), "{error}");

    // Nor does an existing non-administrator at the configured address.
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,'member','unused')")
        .bind(Uuid::new_v4())
        .execute(pool)
        .await
        .unwrap();
    let error = ensure(pool, "member").await.unwrap_err().to_string();
    assert!(error.contains("non-admin account"), "{error}");
    assert_eq!(bootstrap_audits(pool).await, 1);

    schema.remove().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL schema"]
async fn a_node_refused_by_the_capability_observes_the_committed_winner() {
    let schema = Schema::create().await;
    let pool = schema.pool.clone();

    // The winner holds the authority gate with its administrator not yet
    // committed, so the contender reads no account, hashes its password and
    // then waits inside the capability.
    let mut winner = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(ACCOUNT_AUTHORITY_GATE)
        .execute(&mut *winner)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO users(id,username,password_hash,is_admin)
         VALUES($1,'root','winner-hash',TRUE)",
    )
    .bind(Uuid::new_v4())
    .execute(&mut *winner)
    .await
    .unwrap();
    let contender = tokio::spawn({
        let pool = pool.clone();
        async move { ensure(&pool, "root").await }
    });

    let mut waiting = false;
    for _ in 0..3_000 {
        waiting = sqlx::query_scalar(
            "SELECT EXISTS(
                 SELECT 1 FROM pg_locks
                  WHERE locktype='advisory' AND NOT granted
                    AND database=(SELECT oid FROM pg_database
                                   WHERE datname=current_database())
                    AND classid=($1 >> 32)::oid
                    AND objid=($1 & 4294967295)::oid)",
        )
        .bind(ACCOUNT_AUTHORITY_GATE)
        .fetch_one(&schema.admin)
        .await
        .unwrap();
        if waiting || contender.is_finished() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(waiting, "the contender never reached the authority gate");
    winner.commit().await.unwrap();

    assert_eq!(
        contender.await.unwrap().unwrap(),
        BootstrapAdminOutcome::Current
    );
    assert_eq!(password_hash(&pool, "root").await, "winner-hash");
    assert_eq!(bootstrap_audits(&pool).await, 0);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users")
            .fetch_one(&pool)
            .await
            .unwrap(),
        1
    );

    drop(pool);
    schema.remove().await;
}
