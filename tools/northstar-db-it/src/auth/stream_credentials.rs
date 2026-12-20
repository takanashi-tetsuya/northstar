//! Migration 0240: stream credentials from the authentication login, and
//! the XEP-0133 command sessions that need them. Each test calls the routines
//! the way a compromised runtime or command caller could, so the refusals
//! hold for any caller.

use northstar_operations_postgres::admin_commands::{
    begin_admin_command_execution, create_admin_command_session, AdminCommandExecutionState,
};
use sqlx::PgPool;
use uuid::Uuid;

const WAIT: std::time::Duration = std::time::Duration::from_secs(5);
const DOMAIN: &str = "example.test";
const NODE: &str = "http://jabber.org/protocol/admin#announce";

async fn credential_pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(8)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    pool
}

struct Admin {
    id: Uuid,
    username: String,
}

impl Admin {
    async fn create(pool: &PgPool) -> Self {
        let id = Uuid::new_v4();
        let username = format!("stream-cred-{}", &id.simple().to_string()[..10]);
        sqlx::query(
            "INSERT INTO users(id,username,password_hash,is_admin) VALUES($1,$2,'test-only',TRUE)",
        )
        .bind(id)
        .bind(&username)
        .execute(pool)
        .await
        .unwrap();
        Self { id, username }
    }

    fn jid(&self, resource: &str) -> String {
        format!("{}@{DOMAIN}/{resource}", self.username)
    }
}

async fn open_session(
    pool: &PgPool,
    admin: &Admin,
    resource: &str,
    generation: i64,
    credential: &str,
) -> Option<zeroize::Zeroizing<String>> {
    create_admin_command_session(
        pool,
        admin.id,
        &admin.jid(resource),
        DOMAIN,
        generation,
        NODE,
        "form",
        credential,
    )
    .await
    .unwrap()
}

async fn connection_of(pool: &PgPool, full_jid: &str) -> Uuid {
    sqlx::query_scalar("SELECT connection_id FROM deployment_session_leases WHERE full_jid=$1")
        .bind(full_jid)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn forged_and_foreign_stream_credentials_open_no_command_session() {
    let pool = credential_pool().await;
    let admin = Admin::create(&pool).await;
    let other_admin = Admin::create(&pool).await;
    let console =
        crate::support::stream_credential(&pool, admin.id, &admin.jid("console"), 0).await;
    let phone = crate::support::stream_credential(&pool, admin.id, &admin.jid("phone"), 0).await;
    let foreign =
        crate::support::stream_credential(&pool, other_admin.id, &other_admin.jid("console"), 0)
            .await;

    let forged = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    assert!(open_session(&pool, &admin, "console", 0, &forged)
        .await
        .is_none());
    assert!(open_session(&pool, &admin, "console", 0, "")
        .await
        .is_none());
    // The same account's other stream, and another account's stream.
    assert!(open_session(&pool, &admin, "console", 0, &phone)
        .await
        .is_none());
    assert!(open_session(&pool, &admin, "console", 0, &foreign)
        .await
        .is_none());
    assert!(open_session(&pool, &admin, "console", 0, &console)
        .await
        .is_some());

    // XEP-0198 moving the lease to another connection ends the credential.
    sqlx::query("UPDATE deployment_session_leases SET connection_id=$2 WHERE full_jid=$1")
        .bind(admin.jid("console"))
        .bind(Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap();
    assert!(open_session(&pool, &admin, "console", 0, &console)
        .await
        .is_none());

    // Issuance needs a live lease of exactly the named connection.
    let unleased_issue: Result<bool, _> =
        sqlx::query_scalar("SELECT northstar_stream_credential_issue($1,$2,$3,0,$4)")
            .bind(Uuid::new_v4())
            .bind(admin.id)
            .bind(admin.jid("console"))
            .bind(northstar_auth_core::token_hash(&forged))
            .fetch_one(&pool)
            .await;
    assert!(!unleased_issue.unwrap(), "no live lease of that connection");
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn expired_leases_password_changes_and_disables_end_stream_credentials() {
    let pool = credential_pool().await;

    let admin = Admin::create(&pool).await;
    let expired =
        crate::support::stream_credential(&pool, admin.id, &admin.jid("console"), 0).await;
    sqlx::query(
        "UPDATE deployment_session_leases SET lease_until=clock_timestamp()-INTERVAL '1 second'
          WHERE full_jid=$1",
    )
    .bind(admin.jid("console"))
    .execute(&pool)
    .await
    .unwrap();
    assert!(open_session(&pool, &admin, "console", 0, &expired)
        .await
        .is_none());

    // A password change through the auth capability advances the generation.
    let changed = Admin::create(&pool).await;
    let before =
        crate::support::stream_credential(&pool, changed.id, &changed.jid("console"), 0).await;
    sqlx::query(
        "UPDATE users SET password_hash='$argon2id$northstar-db-it-stream-before' WHERE id=$1",
    )
    .bind(changed.id)
    .execute(&pool)
    .await
    .unwrap();
    let changed_ok: bool = sqlx::query_scalar(
        "SELECT northstar_user_change_password_stream($1,0,
           '$argon2id$northstar-db-it-stream-after-change',
           decode(repeat('31',16),'hex'),4096,decode(repeat('32',32),'hex'),
           decode(repeat('33',32),'hex'),NULL,NULL,NULL,NULL)",
    )
    .bind(changed.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(changed_ok);
    assert!(open_session(&pool, &changed, "console", 1, &before)
        .await
        .is_none());
    assert!(open_session(&pool, &changed, "console", 0, &before)
        .await
        .is_none());
    let after =
        crate::support::stream_credential(&pool, changed.id, &changed.jid("console"), 1).await;
    assert!(open_session(&pool, &changed, "console", 1, &after)
        .await
        .is_some());

    // Disabling the account ends its credential.
    let disabled = Admin::create(&pool).await;
    let credential =
        crate::support::stream_credential(&pool, disabled.id, &disabled.jid("console"), 0).await;
    sqlx::query("UPDATE users SET is_disabled=TRUE WHERE id=$1")
        .bind(disabled.id)
        .execute(&pool)
        .await
        .unwrap();
    let bound: Option<Uuid> =
        sqlx::query_scalar("SELECT northstar_stream_credential_bind_actor($1,$2,$3,0)")
            .bind(&credential)
            .bind(disabled.id)
            .bind(disabled.jid("console"))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(bound.is_none());
}

/// Start an execution on a fresh credential-bound session and return its
/// claim token and target digest.
async fn started_claim(pool: &PgPool, admin: &Admin, credential: &str) -> (String, Vec<u8>) {
    let bearer = open_session(pool, admin, "console", 0, credential)
        .await
        .expect("a live credential opens a command session");
    let digest = [Uuid::new_v4().into_bytes(), Uuid::new_v4().into_bytes()].concat();
    let AdminCommandExecutionState::Started(claim) = begin_admin_command_execution(
        pool,
        bearer.as_str(),
        admin.id,
        &admin.jid("console"),
        0,
        NODE,
        &digest,
    )
    .await
    .unwrap() else {
        panic!("the execution must start")
    };
    (claim.token.to_string(), digest)
}

async fn authorize(
    executor: impl sqlx::PgExecutor<'_>,
    admin: &Admin,
    claim: &str,
    digest: &[u8],
) -> Option<Uuid> {
    sqlx::query_scalar("SELECT northstar_admin_command_authorize_claim($1,$2,$3,0,$4,$5)")
        .bind(claim)
        .bind(admin.id)
        .bind(&admin.username)
        .bind(NODE)
        .bind(digest)
        .fetch_one(executor)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_disconnect_waits_for_a_running_command_and_then_ends_its_claim() {
    let pool = credential_pool().await;
    let admin = Admin::create(&pool).await;
    let credential =
        crate::support::stream_credential(&pool, admin.id, &admin.jid("console"), 0).await;
    let (claim, digest) = started_claim(&pool, &admin, &credential).await;
    let connection = connection_of(&pool, &admin.jid("console")).await;

    // A running command holds the lease; the concurrent release waits for it.
    let mut running = pool.begin().await.unwrap();
    assert!(authorize(&mut *running, &admin, &claim, &digest)
        .await
        .is_some());
    let release_pool = pool.clone();
    let release = tokio::spawn(async move {
        northstar_session_postgres::capacity::release_live_session(&release_pool, connection)
            .await
            .unwrap()
    });
    let waited = tokio::time::timeout(WAIT, async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM pg_stat_activity
                  WHERE wait_event_type='Lock' AND query LIKE '%northstar_session_release_live%'
                    AND query NOT LIKE '%pg_stat_activity%' AND pid<>pg_backend_pid())",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            if waiting || release.is_finished() {
                return waiting;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or(false);
    assert!(
        waited,
        "the disconnect did not wait for the running command"
    );
    running.commit().await.unwrap();
    assert!(release.await.unwrap());

    // The stream is gone: its credential row cascaded and the claim is dead.
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM stream_credentials WHERE connection_id=$1")
            .bind(connection)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(remaining, 0);
    assert!(authorize(&pool, &admin, &claim, &digest).await.is_none());
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn concurrent_disconnects_and_commands_never_run_a_command_without_a_live_stream() {
    let pool = credential_pool().await;
    for _ in 0..8 {
        let admin = Admin::create(&pool).await;
        let credential =
            crate::support::stream_credential(&pool, admin.id, &admin.jid("console"), 0).await;
        let (claim, digest) = started_claim(&pool, &admin, &credential).await;
        let connection = connection_of(&pool, &admin.jid("console")).await;

        // Race a revocation (disconnect) against the command's claim. Either
        // the command locked the live lease first, or it sees no stream.
        let revoke_pool = pool.clone();
        let revoke = tokio::spawn(async move {
            sqlx::query_scalar::<_, bool>("SELECT northstar_stream_credential_revoke($1)")
                .bind(connection)
                .fetch_one(&revoke_pool)
                .await
                .unwrap()
        });
        let mut command = pool.begin().await.unwrap();
        let authorized = authorize(&mut *command, &admin, &claim, &digest).await;
        let credential_present: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM stream_credentials WHERE connection_id=$1)",
        )
        .bind(connection)
        .fetch_one(&mut *command)
        .await
        .unwrap();
        command.commit().await.unwrap();
        assert!(revoke.await.unwrap());
        if authorized.is_some() {
            assert!(
                credential_present,
                "a command ran without its stream credential"
            );
        }
        assert!(authorize(&pool, &admin, &claim, &digest).await.is_none());
    }
}
