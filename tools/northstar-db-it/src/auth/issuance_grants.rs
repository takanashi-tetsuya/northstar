//! Migration 0239: the authentication login issues one-time grants, and API
//! session creation, FAST issuance and SCRAM login upgrades consume them.
//! Each test calls the routines directly with the arguments a compromised
//! runtime could choose, so the refusals hold for any caller, not only for
//! the Rust adapter.

use northstar_auth_postgres::issuance::{scram_verifier_digest, AuthIssuer, GrantPurpose};
use sqlx::PgPool;
use uuid::Uuid;

const WAIT: std::time::Duration = std::time::Duration::from_secs(5);

async fn grant_pool() -> PgPool {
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

/// An enabled account at generation 0 with an Argon2id-shaped hash.
async fn grant_account(pool: &PgPool, prefix: &str) -> Uuid {
    let user_id = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,$3)")
        .bind(user_id)
        .bind(format!("{prefix}-{}", &user_id.simple().to_string()[..10]))
        .bind(password_hash(user_id))
        .execute(pool)
        .await
        .unwrap();
    user_id
}

fn password_hash(user_id: Uuid) -> String {
    format!("$argon2id$northstar-db-it-grant-{}", user_id.simple())
}

fn digest() -> Vec<u8> {
    [Uuid::new_v4().into_bytes(), Uuid::new_v4().into_bytes()].concat()
}

async fn issue(
    pool: &PgPool,
    purpose: &str,
    user_id: Uuid,
    generation: i64,
    material: &[u8],
) -> Option<Uuid> {
    sqlx::query_scalar("SELECT northstar_auth_grant_issue($1,$2,$3,$4)")
        .bind(purpose)
        .bind(user_id)
        .bind(generation)
        .bind(material)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn create_session(
    pool: &PgPool,
    user_id: Uuid,
    generation: i64,
    token_hash: &[u8],
    grant: Option<Uuid>,
) -> bool {
    sqlx::query_scalar::<_, Option<northstar_time::DateTime<northstar_time::Utc>>>(
        "SELECT northstar_api_session_create($1,$2,$3,$4,1,NULL,$5)",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(generation)
    .bind(token_hash)
    .bind(grant)
    .fetch_one(pool)
    .await
    .unwrap()
    .is_some()
}

async fn live_grants(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM auth_issuance_grants WHERE user_id=$1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn grant_issuance_refuses_stale_disabled_unknown_and_malformed_requests() {
    let pool = grant_pool().await;
    let user_id = grant_account(&pool, "grant-issue").await;

    assert!(issue(&pool, "api_session", user_id, 1, &digest())
        .await
        .is_none());
    assert!(issue(&pool, "api_session", Uuid::new_v4(), 0, &digest())
        .await
        .is_none());
    assert!(issue(&pool, "admin", user_id, 0, &digest()).await.is_none());
    assert!(issue(&pool, "api_session", user_id, 0, &[7; 31])
        .await
        .is_none());
    sqlx::query("UPDATE users SET is_disabled=TRUE WHERE id=$1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(issue(&pool, "api_session", user_id, 0, &digest())
        .await
        .is_none());
    sqlx::query("UPDATE users SET is_disabled=FALSE WHERE id=$1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(live_grants(&pool, user_id).await, 0);

    // One account holds at most 64 live grants; expired grants stop counting
    // and the next issuance deletes them.
    for _ in 0..64 {
        assert!(issue(&pool, "fast_token", user_id, 0, &digest())
            .await
            .is_some());
    }
    assert!(issue(&pool, "fast_token", user_id, 0, &digest())
        .await
        .is_none());
    sqlx::query(
        "UPDATE auth_issuance_grants
            SET created_at=clock_timestamp()-INTERVAL '2 minutes',
                expires_at=clock_timestamp()-INTERVAL '1 minute'
          WHERE user_id=$1",
    )
    .bind(user_id)
    .execute(&pool)
    .await
    .unwrap();
    assert!(issue(&pool, "fast_token", user_id, 0, &digest())
        .await
        .is_some());
    assert_eq!(live_grants(&pool, user_id).await, 1);
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_grant_writes_only_its_own_material_once() {
    let pool = grant_pool().await;
    let user_id = grant_account(&pool, "grant-consume").await;
    let other_user = grant_account(&pool, "grant-other").await;
    let material = digest();

    // No grant, a forged grant, and grants for another purpose, account,
    // generation or digest all leave api_sessions untouched.
    assert!(!create_session(&pool, user_id, 0, &material, None).await);
    assert!(!create_session(&pool, user_id, 0, &material, Some(Uuid::new_v4())).await);
    let fast_grant = issue(&pool, "fast_token", user_id, 0, &material).await;
    assert!(!create_session(&pool, user_id, 0, &material, fast_grant).await);
    let other_grant = issue(&pool, "api_session", other_user, 0, &material).await;
    assert!(!create_session(&pool, user_id, 0, &material, other_grant).await);
    let other_digest = issue(&pool, "api_session", user_id, 0, &digest()).await;
    assert!(!create_session(&pool, user_id, 0, &material, other_digest).await);
    let grant = issue(&pool, "api_session", user_id, 0, &material).await;
    sqlx::query("UPDATE users SET auth_generation=1 WHERE id=$1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(!create_session(&pool, user_id, 1, &material, grant).await);
    sqlx::query("UPDATE users SET auth_generation=0 WHERE id=$1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    // A refused attempt does not spend the grant: back at its generation it
    // writes exactly once.
    assert!(create_session(&pool, user_id, 0, &material, grant).await);
    assert!(!create_session(&pool, user_id, 0, &material, grant).await);

    // An expired grant is refused.
    let late_material = digest();
    let late = issue(&pool, "api_session", user_id, 0, &late_material).await;
    sqlx::query(
        "UPDATE auth_issuance_grants
            SET created_at=clock_timestamp()-INTERVAL '2 minutes',
                expires_at=clock_timestamp()-INTERVAL '1 second'
          WHERE id=$1",
    )
    .bind(late)
    .execute(&pool)
    .await
    .unwrap();
    assert!(!create_session(&pool, user_id, 0, &late_material, late).await);
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM api_sessions WHERE user_id=$1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sessions, 1);
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn concurrent_consumers_of_one_grant_have_one_winner() {
    let pool = grant_pool().await;
    let user_id = grant_account(&pool, "grant-race").await;
    let material = digest();
    let grant = issue(&pool, "api_session", user_id, 0, &material).await;
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let pool = pool.clone();
        let material = material.clone();
        tasks.push(tokio::spawn(async move {
            create_session(&pool, user_id, 0, &material, grant).await
        }));
    }
    let mut winners = 0;
    for task in tasks {
        if task.await.unwrap() {
            winners += 1;
        }
    }
    assert_eq!(winners, 1);
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn issuance_never_waits_for_a_transaction_holding_the_account_row() {
    let pool = grant_pool().await;
    let user_id = grant_account(&pool, "grant-lock").await;
    let mut held = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM users WHERE id=$1 FOR UPDATE")
        .bind(user_id)
        .execute(&mut *held)
        .await
        .unwrap();
    // The dedicated issuer runs on another connection while `held` keeps the
    // row; it must answer, not wait for `held` to end.
    let issuer = AuthIssuer::dedicated(pool.clone());
    let material = digest();
    let grant = tokio::time::timeout(
        WAIT,
        issuer.grant_in_tx(&mut held, GrantPurpose::ApiSession, user_id, 0, &material),
    )
    .await
    .expect("grant issuance waited for the account row")
    .unwrap();
    assert!(grant.is_some());
    // The holder consumes it inside its own transaction.
    let created: Option<northstar_time::DateTime<northstar_time::Utc>> =
        sqlx::query_scalar("SELECT northstar_api_session_create($1,$2,0,$3,1,NULL,$4)")
            .bind(Uuid::new_v4())
            .bind(user_id)
            .bind(&material)
            .bind(grant)
            .fetch_one(&mut *held)
            .await
            .unwrap();
    assert!(created.is_some());
    held.commit().await.unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn scram_upgrades_need_a_grant_for_exactly_their_verifier_set() {
    let pool = grant_pool().await;
    for with_sha1 in [false, true] {
        let user_id = grant_account(&pool, "grant-scram").await;
        let salt = [0x61_u8; 16];
        let stored = [0x62_u8; 32];
        let server = [0x63_u8; 32];
        let sha1_salt = [0x71_u8; 16];
        let sha1_stored = [0x72_u8; 20];
        let sha1_server = [0x73_u8; 20];
        let sha1 = with_sha1.then_some((&sha1_salt[..], 4096, &sha1_stored[..], &sha1_server[..]));
        let apply = |grant: Option<Uuid>| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, bool>(
                    "SELECT northstar_user_apply_login($1,$2,0,$3,4096,$4,$5,$6,$7,$8,$9,$10)",
                )
                .bind(user_id)
                .bind(password_hash(user_id))
                .bind(&salt[..])
                .bind(&stored[..])
                .bind(&server[..])
                .bind(with_sha1.then_some(&sha1_salt[..]))
                .bind(with_sha1.then_some(4096_i32))
                .bind(with_sha1.then_some(&sha1_stored[..]))
                .bind(with_sha1.then_some(&sha1_server[..]))
                .bind(grant)
                .fetch_one(&pool)
                .await
            }
        };

        // Without a grant, or with a grant for another verifier set, the
        // upgrade fails closed with 28000 and changes nothing.
        for grant in [
            None,
            issue(&pool, "scram_upgrade", user_id, 0, &digest()).await,
        ] {
            let error = apply(grant).await.expect_err("ungranted SCRAM upgrade");
            let code = error
                .as_database_error()
                .and_then(|database| database.code())
                .map(|code| code.into_owned());
            assert_eq!(code.as_deref(), Some("28000"));
        }

        // The Rust digest is the one the database computes.
        let material = scram_verifier_digest((&salt[..], 4096, &stored[..], &server[..]), sha1);
        let grant = issue(&pool, "scram_upgrade", user_id, 0, &material).await;
        assert!(grant.is_some());
        assert!(apply(grant).await.unwrap());
        let written: bool = sqlx::query_scalar(
            "SELECT scram_sha256_stored_key=$2
                AND (scram_sha1_stored_key IS NOT NULL)=$3
               FROM users WHERE id=$1",
        )
        .bind(user_id)
        .bind(&stored[..])
        .bind(with_sha1)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(written);
        assert!(apply(grant).await.is_err(), "a SCRAM grant was reused");
    }
}
