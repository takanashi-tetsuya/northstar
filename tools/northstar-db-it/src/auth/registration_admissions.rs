//! Public registration admissions (C9-10, C9-11, migration 0169): the hourly
//! limit counts admissions, which outlive their accounts and exclude accounts
//! created outside public registration, and an invitation's deadline is
//! judged when its row is held.

use northstar_auth_core as auth;
use northstar_auth_postgres::users::{
    create_user_with_invitation, create_user_with_invitation_in_tx, prepare_registration,
    registrations_last_hour, RegistrationError, User,
};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::str::FromStr;
use std::time::Duration;
use uuid::Uuid;

const PASSWORD: &str = "registration-admission-password";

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
        let name = format!("northstar_registration_{}", Uuid::new_v4().simple());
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

async fn register(
    pool: &PgPool,
    username: &str,
    invitation: Option<&str>,
    rate: u32,
) -> Result<User, RegistrationError> {
    create_user_with_invitation(
        pool,
        username,
        PASSWORD,
        invitation,
        invitation.is_some(),
        rate,
        auth::MIN_SCRAM_ITERATIONS,
    )
    .await
}

async fn ledger_rows(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM public_registration_admissions")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn delete_account(pool: &PgPool, id: Uuid) {
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL schema"]
async fn the_hourly_limit_counts_public_admissions_that_outlive_their_accounts() {
    let schema = Schema::create().await;
    let pool = &schema.pool;

    // Accounts made by an administrator or the bootstrap path use no public
    // quota, however many were created this hour.
    for name in ["operator", "staff1", "staff2"] {
        sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'unused')")
            .bind(Uuid::new_v4())
            .bind(name)
            .execute(pool)
            .await
            .unwrap();
    }
    let first = register(pool, "first", None, 2).await.unwrap();
    assert_eq!(registrations_last_hour(pool).await.unwrap(), 1);

    // A registration whose transaction rolls back consumes nothing.
    let prepared = prepare_registration(
        &auth::LifecycleEntropy::default(),
        "abandoned",
        PASSWORD,
        auth::MIN_SCRAM_ITERATIONS,
        false,
    )
    .await
    .unwrap();
    let mut abandoned = pool.begin().await.unwrap();
    create_user_with_invitation_in_tx(
        &mut abandoned,
        &northstar_auth_postgres::issuance::AuthIssuer::same_connection(),
        prepared,
        None,
        None,
    )
    .await
    .unwrap();
    abandoned.rollback().await.unwrap();
    assert_eq!(registrations_last_hour(pool).await.unwrap(), 1);

    // Deleting registered accounts gives no admission back.
    let second = register(pool, "second", None, 2).await.unwrap();
    delete_account(pool, first.id).await;
    delete_account(pool, second.id).await;
    assert_eq!(registrations_last_hour(pool).await.unwrap(), 2);
    assert!(matches!(
        register(pool, "third", None, 2).await,
        Err(RegistrationError::RateLimited)
    ));

    // Admissions older than the window are pruned by the next admission.
    sqlx::query(
        "UPDATE public_registration_admissions
            SET admitted_at=clock_timestamp()-INTERVAL '61 minutes'",
    )
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(registrations_last_hour(pool).await.unwrap(), 0);
    let third = register(pool, "third", None, 2).await.unwrap();
    assert_eq!(ledger_rows(pool).await, 1);
    assert_eq!(
        sqlx::query_scalar::<_, Uuid>("SELECT account_id FROM public_registration_admissions")
            .fetch_one(pool)
            .await
            .unwrap(),
        third.id
    );

    schema.remove().await;
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL for a disposable PostgreSQL schema"]
async fn an_invitation_that_expires_while_its_row_is_held_is_rejected() {
    let schema = Schema::create().await;
    let pool = schema.pool.clone();
    let token = format!("held-invitation-{}", Uuid::new_v4().simple());
    let invitation = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO invitation_tokens(id,token_hash,label,max_uses,expires_at)
         VALUES($1,$2,'held',5,clock_timestamp()+INTERVAL '3 seconds')",
    )
    .bind(invitation)
    .bind(auth::token_hash(&token))
    .execute(&pool)
    .await
    .unwrap();

    // An administrator transaction holds the invitation row past its
    // deadline while a registration that started before it waits.
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM invitation_tokens WHERE id=$1 FOR UPDATE")
        .bind(invitation)
        .execute(&mut *holder)
        .await
        .unwrap();
    let registrant = tokio::spawn({
        let pool = pool.clone();
        let token = token.clone();
        async move { register(&pool, "latecomer", Some(&token), 1_000_000).await }
    });

    let mut waited_before_deadline = false;
    for _ in 0..2_000 {
        waited_before_deadline = sqlx::query_scalar(
            "SELECT EXISTS(
                 SELECT 1 FROM pg_stat_activity activity
                  WHERE activity.wait_event_type='Lock'
                    AND activity.query LIKE '%northstar_user_register%'
                    AND activity.pid<>pg_backend_pid())
               AND clock_timestamp()<(SELECT expires_at FROM invitation_tokens WHERE id=$1)",
        )
        .bind(invitation)
        .fetch_one(&pool)
        .await
        .unwrap();
        if waited_before_deadline || registrant.is_finished() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        waited_before_deadline,
        "the registration did not wait for the invitation row before its deadline"
    );
    loop {
        let expired: bool = sqlx::query_scalar(
            "SELECT clock_timestamp()>expires_at FROM invitation_tokens WHERE id=$1",
        )
        .bind(invitation)
        .fetch_one(&pool)
        .await
        .unwrap();
        if expired {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    holder.commit().await.unwrap();

    assert!(matches!(
        registrant.await.unwrap(),
        Err(RegistrationError::InvitationRejected)
    ));
    assert_eq!(
        sqlx::query_scalar::<_, i32>("SELECT use_count FROM invitation_tokens WHERE id=$1")
            .bind(invitation)
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
    assert!(
        !sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM users)")
            .fetch_one(&pool)
            .await
            .unwrap()
    );
    assert_eq!(ledger_rows(&pool).await, 0);

    drop(pool);
    schema.remove().await;
}
