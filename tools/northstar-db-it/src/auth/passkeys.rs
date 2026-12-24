use northstar_auth_application::passkeys::*;
use northstar_auth_postgres::passkeys::*;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use std::str::FromStr;
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroizing;

mod issue_fence;
mod password_step;
mod sign_in;

/// The account's complete credential set, as a ceremony start reads it.
async fn snapshot(pool: &sqlx::PgPool, user: Uuid) -> Vec<CredentialRevision> {
    let mut keys = credentials(pool, user)
        .await
        .unwrap()
        .into_iter()
        .map(|key| CredentialRevision {
            id: key.id,
            revision: key.revision,
        })
        .collect::<Vec<_>>();
    keys.sort_unstable();
    keys
}

/// A stored credential in the form the accept capability updates.
fn credential(counter: u32) -> serde_json::Value {
    serde_json::json!({"cred":{"cred_id":"fixture","counter":counter,
        "backup_eligible":false,"backup_state":false}})
}

fn issued(issue: ChallengeIssue) -> Uuid {
    match issue {
        ChallengeIssue::Issued(id) => id,
        other => panic!("expected an issued challenge, got {other:?}"),
    }
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL schema"]
async fn ceremonies_are_single_use_and_key_removal_fences_sessions() {
    let options = PgConnectOptions::from_str(&std::env::var("TEST_DATABASE_URL").unwrap()).unwrap();
    let admin = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(options.clone())
        .await
        .unwrap();
    let schema = format!("northstar_passkeys_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(options.options([("search_path", schema.as_str())]))
        .await
        .unwrap();
    northstar_postgres::MIGRATOR.run(&pool).await.unwrap();
    let user = Uuid::new_v4();
    let generation: i64 = sqlx::query_scalar(
        "INSERT INTO users(id,username,password_hash)
        VALUES($1,'alice','unused') RETURNING auth_generation",
    )
    .bind(user)
    .fetch_one(&pool)
    .await
    .unwrap();
    let token = northstar_auth_postgres::users::create_api_session(&pool, user, 1)
        .await
        .unwrap();
    let session = northstar_auth_core::token_hash(&token);
    let state = serde_json::json!({"fixture":"database lifecycle; signature verification is tested separately"});
    assert_eq!(
        challenge(
            &pool,
            user,
            generation,
            "register",
            Some(&"0".repeat(64)),
            &[],
            &state
        )
        .await
        .unwrap(),
        ChallengeIssue::Refused
    );
    let id = issued(
        challenge(
            &pool,
            user,
            generation,
            "register",
            Some(&token),
            &[],
            &state,
        )
        .await
        .unwrap(),
    );
    assert!(consume(&pool, id, "login", None).await.unwrap().is_none());
    assert!(consume(&pool, id, "register", Some(&[0; 32]))
        .await
        .unwrap()
        .is_none());
    let (left, right) = tokio::join!(
        consume(&pool, id, "register", Some(&session)),
        consume(&pool, id, "register", Some(&session))
    );
    assert_eq!(
        usize::from(left.unwrap().is_some()) + usize::from(right.unwrap().is_some()),
        1
    );
    assert!(consume(&pool, id, "register", Some(&session))
        .await
        .unwrap()
        .is_none());
    let expired = issued(
        challenge(&pool, user, generation, "login", None, &[], &state)
            .await
            .unwrap(),
    );
    sqlx::query("UPDATE webauthn_challenges SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1")
        .bind(expired).execute(&pool).await.unwrap();
    assert!(consume(&pool, expired, "login", None)
        .await
        .unwrap()
        .is_none());

    let credential_id = Uuid::new_v4();
    let id = register(
        &pool,
        user,
        generation,
        &token,
        credential_id.as_bytes(),
        &credential(0),
        "Laptop",
    )
    .await
    .unwrap()
    .unwrap();
    assert!(register(
        &pool,
        user,
        generation,
        &token,
        credential_id.as_bytes(),
        &credential(0),
        "Duplicate"
    )
    .await
    .unwrap()
    .is_none());
    let repository = PostgresPasskeyRepository::new(
        pool.clone(),
        Arc::new(Zeroizing::new(
            northstar_auth_core::new_session_token().into_bytes(),
        )),
    );
    assert_eq!(repository.account("Alice").await.unwrap().unwrap().id, user);
    let actor = PasskeyActor {
        id: user,
        username: "alice",
        auth_generation: generation,
        session_token: &token,
    };
    assert_eq!(
        repository
            .authorized_credentials(&actor)
            .await
            .unwrap()
            .unwrap()
            .len(),
        1
    );
    assert!(repository
        .authorized_credentials(&PasskeyActor {
            auth_generation: generation + 1,
            ..actor
        })
        .await
        .unwrap()
        .is_none());
    let revision = credentials(&pool, user).await.unwrap()[0].revision;
    let device_id = Uuid::new_v4();
    let unused = credential(0);
    let commit = || PasskeyLoginCommit {
        user_id: user,
        auth_generation: generation,
        credential_id: id,
        credential_revision: revision,
        credential: &unused,
        counter: 0,
        device_id,
        fast_token_ttl_days: 1,
        fast_strong_reauth_max_days: 1,
        session_ttl_hours: 1,
    };
    // Fail after accepting the credential and issuing FAST, before the API
    // session can commit. All three writes must roll back together.
    sqlx::query("ALTER TABLE api_sessions ADD CONSTRAINT passkey_fixture_reject_session CHECK (FALSE) NOT VALID")
        .execute(&pool).await.unwrap();
    assert!(repository.complete_login(commit()).await.is_err());
    assert_eq!(
        credentials(&pool, user).await.unwrap()[0].revision,
        revision
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM fast_tokens")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM api_sessions")
            .fetch_one(&pool)
            .await
            .unwrap(),
        1
    );
    sqlx::query("ALTER TABLE api_sessions DROP CONSTRAINT passkey_fixture_reject_session")
        .execute(&pool)
        .await
        .unwrap();
    let logged_in = repository.complete_login(commit()).await.unwrap().unwrap();
    assert_eq!(logged_in.username, "alice");
    assert!(
        northstar_auth_postgres::users::user_for_token(&pool, &logged_in.token)
            .await
            .unwrap()
            .is_some()
    );
    assert!(repository.complete_login(commit()).await.unwrap().is_none());
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM fast_tokens")
            .fetch_one(&pool)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM api_sessions")
            .fetch_one(&pool)
            .await
            .unwrap(),
        2
    );

    let old_revision = credentials(&pool, user).await.unwrap()[0].revision;
    let mut tx = pool.begin().await.unwrap();
    assert!(accept(
        &mut tx,
        user,
        generation,
        id,
        old_revision,
        &credential(1),
        1
    )
    .await
    .unwrap());
    tx.commit().await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    assert!(!accept(
        &mut tx,
        user,
        generation,
        id,
        old_revision,
        &credential(2),
        2
    )
    .await
    .unwrap());
    let current_revision = credentials(&pool, user).await.unwrap()[0].revision;
    assert!(!accept(
        &mut tx,
        user,
        generation,
        id,
        current_revision,
        &credential(1),
        1
    )
    .await
    .unwrap());
    assert!(!accept(
        &mut tx,
        user,
        generation + 1,
        id,
        current_revision,
        &credential(2),
        2
    )
    .await
    .unwrap());
    tx.rollback().await.unwrap();
    let current = snapshot(&pool, user).await;
    let pending = issued(
        challenge(&pool, user, generation, "login", None, &current, &state)
            .await
            .unwrap(),
    );
    assert_eq!(
        remove(&pool, user, generation, &token, id).await.unwrap(),
        Some(generation + 1)
    );
    assert!(credentials(&pool, user).await.unwrap().is_empty());
    assert!(
        northstar_auth_postgres::users::user_for_token(&pool, &token)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        northstar_auth_postgres::users::user_for_token(&pool, &logged_in.token)
            .await
            .unwrap()
            .is_none()
    );
    assert!(consume(&pool, pending, "login", None)
        .await
        .unwrap()
        .is_none());
    let mut tx = pool.begin().await.unwrap();
    assert!(!accept(
        &mut tx,
        user,
        generation,
        id,
        current_revision,
        &credential(2),
        2
    )
    .await
    .unwrap());
    tx.rollback().await.unwrap();

    pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&admin)
        .await
        .unwrap();
    admin.close().await;
}
