//! Registration invitations are deployment-owned (C9-21): demoting,
//! disabling or deleting the administrator who created one leaves it
//! redeemable until it expires, runs out of uses or is revoked, and an
//! account later created at the creator's address is never its creator.

use northstar_auth_core as auth;
use northstar_auth_postgres::users::create_user_with_invitation;
use northstar_workflows::account_lifecycle::delete_user_with_roster;
use uuid::Uuid;

async fn redeem(pool: &sqlx::PgPool, username: &str, token: &str) -> Uuid {
    create_user_with_invitation(
        pool,
        username,
        "invitation-issuer-password",
        Some(token),
        true,
        1_000_000,
        auth::MIN_SCRAM_ITERATIONS,
    )
    .await
    .unwrap_or_else(|error| panic!("invitation redemption for {username} failed: {error}"))
    .id
}

async fn creator(pool: &sqlx::PgPool, invitation: Uuid) -> Option<Uuid> {
    sqlx::query_scalar("SELECT created_by FROM invitation_tokens WHERE id=$1")
        .bind(invitation)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn an_invitation_outlives_its_creators_demotion_disablement_and_deletion() {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .unwrap();
    crate::support::migrate(&pool).await.unwrap();
    northstar_operations_postgres::admin_commands::initialize_admin_runtime_settings(
        &pool, false, false, false,
    )
    .await
    .unwrap();

    let suffix = Uuid::new_v4().simple().to_string();
    let issuer = Uuid::new_v4();
    let issuer_name = format!("inviter{}", &suffix[..12]);
    sqlx::query(
        "INSERT INTO users(id,username,password_hash,is_admin)
         VALUES($1,$2,'invitation-issuer',TRUE)",
    )
    .bind(issuer)
    .bind(&issuer_name)
    .execute(&pool)
    .await
    .unwrap();
    let token = format!("invitation-issuer-{suffix}");
    let invitation = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO invitation_tokens(id,token_hash,label,created_by,max_uses)
         VALUES($1,$2,'issuer lifecycle',$3,4)",
    )
    .bind(invitation)
    .bind(auth::token_hash(&token))
    .bind(issuer)
    .execute(&pool)
    .await
    .unwrap();

    let mut redeemed = Vec::new();
    sqlx::query("UPDATE users SET is_admin=FALSE WHERE id=$1")
        .bind(issuer)
        .execute(&pool)
        .await
        .unwrap();
    redeemed.push(redeem(&pool, &format!("demoted{}", &suffix[..12]), &token).await);
    sqlx::query("UPDATE users SET is_disabled=TRUE WHERE id=$1")
        .bind(issuer)
        .execute(&pool)
        .await
        .unwrap();
    redeemed.push(redeem(&pool, &format!("disabled{}", &suffix[..12]), &token).await);
    assert_eq!(creator(&pool, invitation).await, Some(issuer));

    assert!(delete_user_with_roster(
        &northstar_workflows::roster::WorkflowRosterEffects,
        &pool,
        issuer,
        "example.test",
    )
    .await
    .unwrap()
    .is_some());
    assert_eq!(creator(&pool, invitation).await, None);
    redeemed.push(redeem(&pool, &format!("deleted{}", &suffix[..12]), &token).await);

    // A new administrator at the creator's address does not become the
    // invitation's creator: attribution is by account, not by address.
    let successor = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users(id,username,password_hash,is_admin)
         VALUES($1,$2,'invitation-issuer',TRUE)",
    )
    .bind(successor)
    .bind(&issuer_name)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(creator(&pool, invitation).await, None);
    assert_eq!(
        sqlx::query_scalar::<_, i32>("SELECT use_count FROM invitation_tokens WHERE id=$1")
            .bind(invitation)
            .fetch_one(&pool)
            .await
            .unwrap(),
        3
    );

    // Later tests in this runner count enabled administrators and
    // registrations; leave neither behind.
    redeemed.push(successor);
    sqlx::query("DELETE FROM users WHERE id=ANY($1)")
        .bind(&redeemed)
        .execute(&pool)
        .await
        .unwrap();
}
