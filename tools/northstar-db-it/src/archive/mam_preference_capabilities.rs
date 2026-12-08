//! The migration 0180 MAM preference capability holds its invariants against
//! any caller, not only the Rust adapter: runtime has no other way to write
//! `mam_preferences` or `mam_preference_jids`, so each test calls the routine
//! directly with the arguments a compromised runtime could choose.

use sqlx::PgPool;
use uuid::Uuid;

async fn preference_pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    pool
}

/// An enabled account, its name and its authorization generation, written
/// as the schema owner.
async fn account(pool: &PgPool, prefix: &str) -> (Uuid, String, i64) {
    let user_id = Uuid::new_v4();
    let username = format!("{prefix}-{}", &user_id.simple().to_string()[..10]);
    let generation = sqlx::query_scalar(
        "INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')
         RETURNING auth_generation",
    )
    .bind(user_id)
    .bind(&username)
    .fetch_one(pool)
    .await
    .unwrap();
    (user_id, username, generation)
}

async fn replace(
    pool: &PgPool,
    account: (Uuid, &str, i64),
    default_policy: &str,
    always: &[Option<String>],
    never: &[Option<String>],
) -> Option<bool> {
    sqlx::query_scalar("SELECT northstar_mam_preferences_replace($1,$2,$3,$4,$5,$6)")
        .bind(account.0)
        .bind(account.1)
        .bind(account.2)
        .bind(default_policy)
        .bind(always)
        .bind(never)
        .fetch_one(pool)
        .await
        .unwrap()
}

fn jids(values: &[&str]) -> Vec<Option<String>> {
    values
        .iter()
        .map(|value| Some((*value).to_owned()))
        .collect()
}

/// The stored default policy and `(jid, policy)` rows, in JID order.
async fn stored(pool: &PgPool, user_id: Uuid) -> (Option<String>, Vec<(String, String)>) {
    let default_policy =
        sqlx::query_scalar("SELECT default_policy FROM mam_preferences WHERE user_id=$1")
            .bind(user_id)
            .fetch_optional(pool)
            .await
            .unwrap();
    let rows =
        sqlx::query_as("SELECT jid,policy FROM mam_preference_jids WHERE user_id=$1 ORDER BY jid")
            .bind(user_id)
            .fetch_all(pool)
            .await
            .unwrap();
    (default_policy, rows)
}

async fn forget(pool: &PgPool, ids: &[Uuid]) {
    sqlx::query("DELETE FROM users WHERE id=ANY($1)")
        .bind(ids)
        .execute(pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_replacement_requires_the_current_account_and_replaces_both_lists() {
    let pool = preference_pool().await;
    let (user_id, username, generation) = account(&pool, "mam-prefs").await;
    let (other, other_name, other_generation) = account(&pool, "mam-other").await;
    let current = (user_id, username.as_str(), generation);
    let always = jids(&["alice@example.test"]);
    let never = jids(&["mallory@example.test", "room@muc.example.test"]);

    // Another name or a stale generation writes nothing.
    for stale in [
        (user_id, other_name.as_str(), generation),
        (user_id, username.as_str(), generation + 1),
    ] {
        assert_eq!(
            replace(&pool, stale, "never", &always, &never).await,
            Some(false)
        );
    }
    assert_eq!(stored(&pool, user_id).await, (None, Vec::new()));

    // The policy and both lists are written together.
    assert_eq!(
        replace(&pool, current, "roster", &always, &never).await,
        Some(true)
    );
    assert_eq!(
        stored(&pool, user_id).await,
        (
            Some("roster".to_owned()),
            vec![
                ("alice@example.test".to_owned(), "always".to_owned()),
                ("mallory@example.test".to_owned(), "never".to_owned()),
                ("room@muc.example.test".to_owned(), "never".to_owned()),
            ]
        )
    );

    // A second replacement removes every JID it does not list, and moves a
    // JID between the lists.
    assert_eq!(
        replace(
            &pool,
            current,
            "always",
            &[],
            &jids(&["alice@example.test"])
        )
        .await,
        Some(true)
    );
    assert_eq!(
        stored(&pool, user_id).await,
        (
            Some("always".to_owned()),
            vec![("alice@example.test".to_owned(), "never".to_owned())]
        )
    );

    // The other account's replacement and a disabled account leave each
    // other's rows untouched.
    assert_eq!(
        replace(
            &pool,
            (other, other_name.as_str(), other_generation),
            "never",
            &[],
            &[]
        )
        .await,
        Some(true)
    );
    sqlx::query("UPDATE users SET is_disabled=TRUE WHERE id=$1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        replace(&pool, current, "never", &[], &[]).await,
        Some(false)
    );
    assert_eq!(stored(&pool, user_id).await.0.as_deref(), Some("always"));
    assert_eq!(
        stored(&pool, other).await,
        (Some("never".to_owned()), Vec::new())
    );
    forget(&pool, &[user_id, other]).await;
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_replacement_refuses_malformed_or_oversized_lists() {
    let pool = preference_pool().await;
    let (user_id, username, generation) = account(&pool, "mam-bounds").await;
    let current = (user_id, username.as_str(), generation);
    let five_hundred: Vec<Option<String>> = (0..500)
        .map(|index| Some(format!("contact-{index}@example.test")))
        .collect();
    let mut five_hundred_one = five_hundred.clone();
    five_hundred_one.push(Some("one-more@example.test".to_owned()));

    for (default_policy, always, never) in [
        ("sometimes", Vec::new(), Vec::new()),
        ("always", five_hundred_one.clone(), Vec::new()),
        (
            "always",
            jids(&["a@example.test"]),
            jids(&["a@example.test"]),
        ),
        (
            "always",
            jids(&["a@example.test", "a@example.test"]),
            Vec::new(),
        ),
        ("always", vec![None], Vec::new()),
        ("always", Vec::new(), jids(&[""])),
        ("always", Vec::new(), vec![Some("x".repeat(3072))]),
    ] {
        assert_eq!(
            replace(&pool, current, default_policy, &always, &never).await,
            None,
            "{default_policy} with {} and {} JIDs",
            always.len(),
            never.len()
        );
    }
    assert_eq!(
        replace(&pool, (user_id, username.as_str(), -1), "always", &[], &[]).await,
        None
    );
    let nested: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_mam_preferences_replace($1,$2,$3,'always',
                ARRAY[ARRAY['a@example.test'],ARRAY['b@example.test']],ARRAY[]::TEXT[])",
    )
    .bind(user_id)
    .bind(&username)
    .bind(generation)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(nested, None);
    assert_eq!(stored(&pool, user_id).await, (None, Vec::new()));

    // Five hundred JIDs split across the lists fit.
    assert_eq!(
        replace(
            &pool,
            current,
            "never",
            &five_hundred[..250],
            &five_hundred[250..]
        )
        .await,
        Some(true)
    );
    assert_eq!(stored(&pool, user_id).await.1.len(), 500);
    forget(&pool, &[user_id]).await;
}
