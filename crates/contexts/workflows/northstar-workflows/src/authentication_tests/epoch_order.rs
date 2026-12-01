//! Device-epoch publication order (C8-01, C8-04).

use super::*;

pub(super) async fn epoch_pool() -> PgPool {
    let pool = isolated_pool().await;
    northstar_session_postgres::capacity::reconcile_deployment_capacity(
        &pool,
        northstar_session_postgres::capacity::DeploymentCapacityConfiguration {
            epoch: 1,
            accounts: 8,
            muc_rooms: 8,
            muc_rooms_per_owner: 4,
            live_sessions: 8,
            sessions_per_account: 8,
            resumable_sessions: 8,
        },
    )
    .await
    .unwrap();
    pool
}

pub(super) fn epoch_service(
    pool: &PgPool,
) -> AuthenticationService<crate::authentication_effects::PostgresAuthenticationRepository> {
    AuthenticationService::new(
        crate::authentication_effects::PostgresAuthenticationRepository::new(
            pool.clone(),
            Arc::new(Zeroizing::new(vec![0x61; 32])),
            crate::authentication_effects::WorkflowAuthenticationEffects,
        ),
        Arc::new(Zeroizing::new(vec![0xa6; 32])),
        auth::MIN_SCRAM_ITERATIONS,
        false,
    )
}

/// Reserve a live session for `connection_id` and stage its device epoch.
async fn staged_login(
    pool: &PgPool,
    (user_id, auth_generation): (Uuid, i64),
    device_id: Uuid,
    connection_id: Uuid,
    full_jid: &str,
) -> StagedLoginEpoch {
    reserve_test_live_session(pool, connection_id, user_id, auth_generation, full_jid).await;
    let mut tx =
        northstar_auth_postgres::users::lock_auth_generation(pool, user_id, auth_generation)
            .await
            .unwrap()
            .unwrap();
    let staged = stage_login_epoch_in_transaction(
        &mut tx,
        user_id,
        Some(device_id),
        auth_generation,
        connection_id,
    )
    .await
    .unwrap()
    .unwrap();
    tx.commit().await.unwrap();
    staged
}

fn bound_receipt(staged: StagedLoginEpoch, full_jid: &str) -> CredentialCommitReceipt {
    CredentialCommitReceipt::new(
        None,
        Some(staged),
        Some(BindingPublication {
            connection_id: staged.connection_id,
            user_id: staged.user_id,
            auth_generation: staged.auth_generation,
            full_jid: full_jid.to_owned(),
            lease_seconds: 120,
        }),
    )
}

async fn durable_epoch(pool: &PgPool, user_id: Uuid, device_id: Uuid) -> Option<i64> {
    sqlx::query_scalar(
        "SELECT epoch FROM user_agent_login_epochs WHERE user_id=$1 AND device_id=$2",
    )
    .bind(user_id)
    .bind(device_id)
    .fetch_optional(pool)
    .await
    .unwrap()
}

async fn stage_count(pool: &PgPool, operation_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM user_agent_login_epoch_stages WHERE operation_id=$1")
        .bind(operation_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL; creates and removes a random isolated schema"]
async fn a_superseded_login_epoch_stage_publishes_nothing() {
    let pool = epoch_pool().await;
    let username = format!("superseded-{}", &Uuid::new_v4().simple().to_string()[..10]);
    let account = create_account(&pool, &username, "superseded correct horse battery").await;
    let service = epoch_service(&pool);
    let device_id = Uuid::new_v4();
    let older_jid = format!("{username}@example.test/older");
    let newer_jid = format!("{username}@example.test/newer");
    let older = staged_login(&pool, account, device_id, Uuid::new_v4(), &older_jid).await;
    let newer = staged_login(&pool, account, device_id, Uuid::new_v4(), &newer_jid).await;
    assert!(older.epoch < newer.epoch);

    // The later stage publishes first.
    assert!(matches!(
        service
            .publish_credential_commit(&bound_receipt(newer, &newer_jid))
            .await,
        AuthenticationResult::Authenticated(Some(epoch)) if epoch == newer.epoch
    ));
    // The earlier stage lost: it neither installs its own epoch nor receives
    // the winner's, and its binding rolls back with the refusal.
    assert!(matches!(
        service
            .publish_credential_commit(&bound_receipt(older, &older_jid))
            .await,
        AuthenticationResult::ExpiredCredentials
    ));
    assert_eq!(
        durable_epoch(&pool, account.0, device_id).await,
        Some(newer.epoch)
    );
    assert_eq!(stage_count(&pool, older.operation_id).await, 1);
    assert_eq!(stage_count(&pool, newer.operation_id).await, 0);
    for connection_id in [older.connection_id, newer.connection_id] {
        assert!(
            northstar_session_postgres::capacity::release_live_session(&pool, connection_id)
                .await
                .unwrap()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires TEST_DATABASE_URL; creates and removes a random isolated schema"]
async fn epoch_publication_waits_for_the_account_before_its_stage() {
    let pool = epoch_pool().await;
    let username = format!("cascade-{}", &Uuid::new_v4().simple().to_string()[..10]);
    let account = create_account(&pool, &username, "cascade correct horse battery").await;
    let device_id = Uuid::new_v4();
    let full_jid = format!("{username}@example.test/pending");
    let staged = staged_login(&pool, account, device_id, Uuid::new_v4(), &full_jid).await;

    // Final deletion holds the account, then its cascade removes the stage.
    let mut deletion = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM users WHERE id=$1 FOR UPDATE")
        .bind(account.0)
        .execute(&mut *deletion)
        .await
        .unwrap();
    let publication = tokio::spawn({
        let service = epoch_service(&pool);
        let receipt = bound_receipt(staged, &full_jid);
        async move { service.publish_credential_commit(&receipt).await }
    });
    let mut waiting = false;
    for _ in 0..2_000 {
        waiting = sqlx::query_scalar(
            "SELECT EXISTS(
                 SELECT 1 FROM pg_stat_activity
                  WHERE datname=current_database() AND wait_event_type='Lock'
                    AND query LIKE '%northstar_lock_user_rows_update%'
                    AND pid<>pg_backend_pid())",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        if waiting || publication.is_finished() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(waiting, "the publication did not wait for the account lock");
    // The publication waits for the account before it locks the stage, so
    // the cascade proceeds instead of deadlocking.
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(account.0)
        .execute(&mut *deletion)
        .await
        .expect("deletion cascades through a stage publication is not holding");
    deletion.commit().await.unwrap();
    assert!(matches!(
        publication.await.unwrap(),
        AuthenticationResult::ExpiredCredentials
    ));
    assert_eq!(durable_epoch(&pool, account.0, device_id).await, None);
    assert_eq!(stage_count(&pool, staged.operation_id).await, 0);
}
