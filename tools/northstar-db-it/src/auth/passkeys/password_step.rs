//! The password step of passkey management verifies only: it never prepares
//! or publishes the SCRAM upgrade a login on the same account would (C8-19).

use super::*;
use northstar_auth_core as auth;

const PASSWORD: &str = "passkey registration password step";

async fn migrated_pool() -> sqlx::PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    pool
}

/// The whole account row, so any write by the verification shows.
async fn account_row(pool: &sqlx::PgPool, id: Uuid) -> String {
    sqlx::query_scalar("SELECT to_jsonb(account)::TEXT FROM users account WHERE id=$1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn passkey_password_verification_never_prepares_or_publishes_a_login_upgrade() {
    use northstar_auth_postgres::users::{create_user, prepare_login, verify_login_password};
    let pool = migrated_pool().await;
    let suffix = &Uuid::new_v4().simple().to_string()[..10];
    let username = format!("passkeypw{suffix}");
    let account = create_user(
        &pool,
        &username,
        PASSWORD,
        false,
        false,
        auth::MIN_SCRAM_ITERATIONS,
        false,
    )
    .await
    .unwrap();
    // A login under a stronger profile would derive and publish new SCRAM
    // verifiers for this account.
    let login = prepare_login(&pool, &username, PASSWORD, 10_000, true)
        .await
        .unwrap()
        .expect("the password is correct");
    assert!(login.scram_upgrade.is_some());
    drop(login);

    let repository =
        PostgresPasskeyRepository::new(pool.clone(), Arc::new(Zeroizing::new(vec![0x5a; 32])));
    let actor = |auth_generation| PasskeyActor {
        id: account.id,
        username: &username,
        auth_generation,
        session_token: "unused by the password step",
    };
    let before = account_row(&pool, account.id).await;
    assert!(repository
        .verify_password(&actor(account.auth_generation), PASSWORD)
        .await
        .unwrap());
    assert!(!repository
        .verify_password(&actor(account.auth_generation), "a different password")
        .await
        .unwrap());
    // The proof belongs to the actor's authorization, not to a newer one.
    assert!(!repository
        .verify_password(&actor(account.auth_generation + 1), PASSWORD)
        .await
        .unwrap());
    assert_eq!(
        verify_login_password(&pool, &format!("absent{suffix}"), PASSWORD)
            .await
            .unwrap(),
        None
    );
    // Neither the verifiers nor the last-login time moved.
    assert_eq!(account_row(&pool, account.id).await, before);

    sqlx::query("UPDATE users SET is_disabled=TRUE WHERE id=$1")
        .bind(account.id)
        .execute(&pool)
        .await
        .unwrap();
    let disabled = account_row(&pool, account.id).await;
    assert_eq!(
        verify_login_password(&pool, &username, PASSWORD)
            .await
            .unwrap(),
        None
    );
    assert_eq!(account_row(&pool, account.id).await, disabled);

    // A malformed stored verifier is an integrity failure, not a refusal.
    sqlx::query(
        "UPDATE users SET password_hash='not-a-phc-verifier',is_disabled=FALSE WHERE id=$1",
    )
    .bind(account.id)
    .execute(&pool)
    .await
    .unwrap();
    assert!(verify_login_password(&pool, &username, PASSWORD)
        .await
        .is_err());
}
