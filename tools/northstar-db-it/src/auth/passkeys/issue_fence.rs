//! A ceremony challenge is issued only while the credential set its options
//! were prepared from is current (C8-07).

use super::*;

async fn fence_pool() -> sqlx::PgPool {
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

async fn challenges(pool: &sqlx::PgPool, user: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM webauthn_challenges WHERE user_id=$1")
        .bind(user)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_challenge_is_issued_only_while_its_credential_snapshot_is_current() {
    let pool = fence_pool().await;
    let user = Uuid::new_v4();
    let generation: i64 = sqlx::query_scalar(
        "INSERT INTO users(id,username,password_hash)
        VALUES($1,$2,'unused') RETURNING auth_generation",
    )
    .bind(user)
    .bind(format!("passkeyfence{}", &user.simple().to_string()[..10]))
    .fetch_one(&pool)
    .await
    .unwrap();
    let token = northstar_auth_postgres::users::create_api_session(&pool, user, 1)
        .await
        .unwrap();
    let session = northstar_auth_core::token_hash(&token);
    let state = serde_json::json!({"fixture":"challenge issue fence"});

    // A key added after registration options were prepared from an empty
    // set: they would neither exclude it nor count it against the cap.
    let empty = snapshot(&pool, user).await;
    assert!(empty.is_empty());
    let laptop = register(
        &pool,
        user,
        generation,
        &session,
        b"issue-fence-laptop",
        &state,
        "Laptop",
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        challenge(
            &pool,
            user,
            generation,
            "register",
            Some(&session),
            &empty,
            &state
        )
        .await
        .unwrap(),
        ChallengeIssue::Stale
    );
    assert_eq!(challenges(&pool, user).await, 0);
    let one = snapshot(&pool, user).await;
    assert_eq!(one.len(), 1);
    issued(
        challenge(
            &pool,
            user,
            generation,
            "register",
            Some(&session),
            &one,
            &state,
        )
        .await
        .unwrap(),
    );

    // A use that advanced the key's revision after login options were
    // prepared: their credential version could never be accepted.
    let mut used = pool.begin().await.unwrap();
    assert!(accept(
        &mut used,
        user,
        generation,
        laptop,
        one[0].revision,
        &state,
        1
    )
    .await
    .unwrap());
    used.commit().await.unwrap();
    assert_eq!(
        challenge(&pool, user, generation, "login", None, &one, &state)
            .await
            .unwrap(),
        ChallengeIssue::Stale
    );
    assert_eq!(challenges(&pool, user).await, 1);
    let advanced = snapshot(&pool, user).await;
    assert_ne!(advanced, one);
    issued(
        challenge(&pool, user, generation, "login", None, &advanced, &state)
            .await
            .unwrap(),
    );
    assert_eq!(challenges(&pool, user).await, 2);

    // A refused account is reported apart from a stale snapshot.
    assert_eq!(
        challenge(
            &pool,
            user,
            generation + 1,
            "login",
            None,
            &advanced,
            &state
        )
        .await
        .unwrap(),
        ChallengeIssue::Refused
    );
    assert_eq!(challenges(&pool, user).await, 2);
}
