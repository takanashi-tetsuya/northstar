//! The cluster safety sweep decides on account states and device epochs read
//! by one statement (C8-12).

use northstar_session_application::session_authority_sweep::{
    SessionAuthoritySnapshot, SessionAuthoritySweepRepository, SessionAuthoritySweepService,
    StaleAuthority,
};
use northstar_workflows::session_authority_sweep_repository::PostgresSessionAuthoritySweepRepository;
use sqlx::PgPool;
use uuid::Uuid;

async fn sweep_pool() -> PgPool {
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

async fn account(pool: &PgPool, disabled: bool) -> (Uuid, i64) {
    let user_id = Uuid::new_v4();
    let generation = sqlx::query_scalar(
        "INSERT INTO users(id,username,password_hash,is_disabled)
         VALUES($1,$2,'test-only',$3) RETURNING auth_generation",
    )
    .bind(user_id)
    .bind(format!("sweep-{}", &user_id.simple().to_string()[..10]))
    .bind(disabled)
    .fetch_one(pool)
    .await
    .unwrap();
    (user_id, generation)
}

async fn publish_epoch(pool: &PgPool, user_id: Uuid, device_id: Uuid, epoch: i64) {
    sqlx::query("INSERT INTO user_agent_login_epochs(user_id,device_id,epoch) VALUES($1,$2,$3)")
        .bind(user_id)
        .bind(device_id)
        .bind(epoch)
        .execute(pool)
        .await
        .unwrap();
}

fn session(
    user_id: Uuid,
    auth_generation: i64,
    device: Option<(Uuid, i64)>,
) -> SessionAuthoritySnapshot {
    SessionAuthoritySnapshot {
        user_id,
        auth_generation: auth_generation.into(),
        device_id: device.map(|(device_id, _)| device_id),
        device_epoch: device.map(|(_, epoch)| epoch),
    }
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn one_statement_projects_requested_accounts_and_published_devices() {
    use StaleAuthority::*;
    let pool = sweep_pool().await;
    let (active, generation) = account(&pool, false).await;
    let (disabled, disabled_generation) = account(&pool, true).await;
    let missing = Uuid::new_v4();
    let (phone, laptop, unpublished) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    publish_epoch(&pool, active, phone, 5).await;
    publish_epoch(&pool, active, laptop, 2).await;
    let repository = PostgresSessionAuthoritySweepRepository::new(pool.clone());

    let projection = repository
        .authority_projection(
            &[active, disabled, missing],
            &[(active, phone), (active, unpublished)],
        )
        .await
        .unwrap();
    assert_eq!(
        projection.accounts.len(),
        2,
        "a missing account stays absent"
    );
    let state = projection.accounts[&active];
    assert_eq!(
        (state.auth_generation.get(), state.is_disabled),
        (generation, false)
    );
    let state = projection.accounts[&disabled];
    assert_eq!(
        (state.auth_generation.get(), state.is_disabled),
        (disabled_generation, true)
    );
    // Only requested devices with a published epoch are projected.
    assert_eq!(
        projection.device_epochs,
        std::collections::HashMap::from([((active, phone), 5)])
    );
    let empty = repository.authority_projection(&[], &[]).await.unwrap();
    assert!(empty.accounts.is_empty() && empty.device_epochs.is_empty());

    let service = SessionAuthoritySweepService::new(repository);
    assert_eq!(
        service
            .stale_sessions(&[
                session(active, generation, Some((phone, 5))),
                session(active, generation, Some((phone, 4))),
                session(active, generation + 1, Some((laptop, 2))),
                session(disabled, disabled_generation, None),
                session(missing, 1, Some((phone, 5))),
                session(active, generation, Some((unpublished, 1))),
                session(active, generation, Some((laptop, 2))),
            ])
            .await
            .unwrap(),
        [
            None,
            Some(ReplacedDevice),
            Some(Credential),
            Some(Credential),
            Some(Credential),
            Some(ReplacedDevice),
            None,
        ]
    );
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_sweep_sees_a_committed_disable_and_replacement_together_or_not_at_all() {
    let pool = sweep_pool().await;
    let (alice, alice_generation) = account(&pool, false).await;
    let (bob, bob_generation) = account(&pool, false).await;
    let device = Uuid::new_v4();
    publish_epoch(&pool, bob, device, 1).await;
    let service = SessionAuthoritySweepService::new(PostgresSessionAuthoritySweepRepository::new(
        pool.clone(),
    ));
    let sessions = [
        session(alice, alice_generation, None),
        session(bob, bob_generation, Some((device, 1))),
    ];

    // One transaction disables Alice and publishes a later login of Bob's
    // device. Before it commits the sweep sees neither change, after it both:
    // never Bob's replacement without Alice's disable.
    let mut change = pool.begin().await.unwrap();
    sqlx::query("UPDATE users SET is_disabled=TRUE WHERE id=$1")
        .bind(alice)
        .execute(&mut *change)
        .await
        .unwrap();
    sqlx::query("UPDATE user_agent_login_epochs SET epoch=2 WHERE user_id=$1 AND device_id=$2")
        .bind(bob)
        .bind(device)
        .execute(&mut *change)
        .await
        .unwrap();
    assert_eq!(
        service.stale_sessions(&sessions).await.unwrap(),
        [None, None]
    );
    change.commit().await.unwrap();
    assert_eq!(
        service.stale_sessions(&sessions).await.unwrap(),
        [
            Some(StaleAuthority::Credential),
            Some(StaleAuthority::ReplacedDevice)
        ]
    );
}
