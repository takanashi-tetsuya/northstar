//! Users-first session lock order for SM creation (C10-04) and the read-only
//! live binding fence used by privacy-list selection (C10-06).

use super::*;
use northstar_roster_application::privacy::PrivacySelectionOutcome;
use northstar_roster_core::RosterActor;
use northstar_session_postgres::capacity::{
    check_live_binding_in_transaction, release_live_session, reserve_live_session_in_transaction,
    LiveSessionReservation,
};
use std::time::Duration;

async fn lock_order_pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .unwrap();
    crate::identity_migration::migrate_for_tests(&pool)
        .await
        .unwrap();
    pool
}

async fn insert_user(pool: &PgPool, prefix: &str) -> (Uuid, String) {
    let user_id = Uuid::new_v4();
    let username = format!("{prefix}{}", &user_id.simple().to_string()[..10]);
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(user_id)
        .bind(&username)
        .execute(pool)
        .await
        .unwrap();
    (user_id, username)
}

fn plain_snapshot() -> SmSessionSnapshot {
    SmSessionSnapshot {
        inbound_h: 0,
        outbound_h: 0,
        acked_h: 0,
        available: true,
        carbons: false,
        priority: 0,
        blocklist_requested: false,
        roster_requested: false,
        roster_version: None,
        active_privacy_list: None,
        privacy_requested: false,
        peer_ip: "192.0.2.44".parse().unwrap(),
        user_agent_id: None,
        joined_rooms: Vec::new(),
        directed_presence: Vec::new(),
        last_presence: None,
        unacked: Vec::new(),
    }
}

async fn count(pool: &PgPool, sql: &'static str, id: Uuid) -> i64 {
    sqlx::query_scalar(sql)
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn reserve(pool: &PgPool, connection_id: Uuid, user_id: Uuid, full_jid: &str) {
    let mut tx = pool.begin().await.unwrap();
    assert_eq!(
        reserve_live_session_in_transaction(&mut tx, connection_id, user_id, full_jid, 120, false)
            .await
            .unwrap(),
        LiveSessionReservation::Reserved
    );
    tx.commit().await.unwrap();
}

async fn fence(pool: &PgPool, connection_id: Uuid, user_id: Uuid, full_jid: &str) -> bool {
    let mut tx = pool.begin().await.unwrap();
    let live = check_live_binding_in_transaction(&mut tx, connection_id, user_id, full_jid)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    live
}

async fn lease_times(pool: &PgPool, connection_id: Uuid) -> (String, String) {
    sqlx::query_as(
        "SELECT lease_until::text,updated_at::text FROM deployment_session_leases
          WHERE connection_id=$1",
    )
    .bind(connection_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn sm_creation_waits_for_an_uncommitted_credential_change_and_then_refuses() {
    let pool = lock_order_pool().await;
    let (user_id, username) = insert_user(&pool, "smlock").await;
    let full_jid = format!("{username}@example.test/Desk");
    let connection_id = Uuid::new_v4();

    // A password change, disable or compromise revocation holds the account
    // row while it revokes the account's streams.
    let mut credential_change = pool.begin().await.unwrap();
    sqlx::query("UPDATE users SET auth_generation=auth_generation+1 WHERE id=$1")
        .bind(user_id)
        .execute(&mut *credential_change)
        .await
        .unwrap();

    let create_pool = pool.clone();
    let create_jid = full_jid.clone();
    let create = tokio::spawn(async move {
        create_sm_session(
            &create_pool,
            &SessionEntropy::default(),
            &[0x31; 32],
            user_id,
            0,
            &create_jid,
            "Desk",
            "example.test",
            connection_id,
            &plain_snapshot(),
            300,
            30,
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !create.is_finished(),
        "SM creation must wait on the account row before reserving its lease"
    );
    let lease_sql =
        "SELECT pg_catalog.count(*) FROM deployment_session_leases WHERE connection_id=$1";
    assert_eq!(count(&pool, lease_sql, connection_id).await, 0);

    credential_change.commit().await.unwrap();
    let error = create.await.unwrap().unwrap_err();
    assert!(
        error
            .to_string()
            .contains("durable SM authorization changed"),
        "{error:#}"
    );
    let sm_sql = "SELECT pg_catalog.count(*) FROM sm_resume_sessions WHERE user_id=$1";
    assert_eq!(count(&pool, lease_sql, connection_id).await, 0);
    assert_eq!(count(&pool, sm_sql, user_id).await, 0);

    // The current generation still creates the stream and its lease.
    create_sm_session(
        &pool,
        &SessionEntropy::default(),
        &[0x32; 32],
        user_id,
        1,
        &full_jid,
        "Desk",
        "example.test",
        connection_id,
        &plain_snapshot(),
        300,
        30,
    )
    .await
    .unwrap();
    assert_eq!(count(&pool, lease_sql, connection_id).await, 1);
    assert_eq!(count(&pool, sm_sql, user_id).await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn the_live_binding_fence_share_locks_the_exact_lease_without_moving_it() {
    let pool = lock_order_pool().await;
    let (user_id, username) = insert_user(&pool, "smfence").await;
    let (other_user, _) = insert_user(&pool, "smfenceother").await;
    let full_jid = format!("{username}@example.test/Desk");
    let connection_id = Uuid::new_v4();
    reserve(&pool, connection_id, user_id, &full_jid).await;
    let before = lease_times(&pool, connection_id).await;

    assert!(fence(&pool, connection_id, user_id, &full_jid).await);
    assert!(!fence(&pool, Uuid::new_v4(), user_id, &full_jid).await);
    assert!(!fence(&pool, connection_id, other_user, &full_jid).await);
    let other_resource = format!("{username}@example.test/Phone");
    assert!(!fence(&pool, connection_id, user_id, &other_resource).await);

    // A plain select (no checkpoint) commits through the fence and leaves the
    // lease exactly as it was.
    sqlx::query("INSERT INTO privacy_lists(owner_id,name) VALUES($1,'trusted')")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();
    let actor = RosterActor {
        account_id: user_id,
        auth_generation: 0,
        connection_id,
        full_jid: full_jid.clone(),
    };
    assert!(matches!(
        crate::sm_repository::activate_privacy_selection(&pool, &actor, Some("trusted"), None)
            .await
            .unwrap(),
        PrivacySelectionOutcome::Updated
    ));
    assert_eq!(lease_times(&pool, connection_id).await, before);

    // While the fence is held, other share locks proceed, an exclusive lock
    // is refused and the connection's release waits for the commit.
    let mut held = pool.begin().await.unwrap();
    assert!(
        check_live_binding_in_transaction(&mut held, connection_id, user_id, &full_jid)
            .await
            .unwrap()
    );
    let mut probe = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM deployment_session_leases WHERE connection_id=$1 FOR SHARE NOWAIT")
        .bind(connection_id)
        .fetch_one(&mut *probe)
        .await
        .unwrap();
    probe.rollback().await.unwrap();
    let mut probe = pool.begin().await.unwrap();
    let refused = sqlx::query(
        "SELECT 1 FROM deployment_session_leases WHERE connection_id=$1 FOR UPDATE NOWAIT",
    )
    .bind(connection_id)
    .fetch_one(&mut *probe)
    .await
    .unwrap_err();
    assert_eq!(
        refused
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some("55P03")
    );
    probe.rollback().await.unwrap();
    let release_pool = pool.clone();
    let release =
        tokio::spawn(async move { release_live_session(&release_pool, connection_id).await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!release.is_finished(), "release must wait for the fence");
    assert_eq!(lease_times(&pool, connection_id).await, before);
    held.commit().await.unwrap();
    assert!(release.await.unwrap().unwrap());

    // Without a live binding the selection is refused.
    assert!(matches!(
        crate::sm_repository::activate_privacy_selection(&pool, &actor, None, None)
            .await
            .unwrap(),
        PrivacySelectionOutcome::Conflict
    ));

    // An expired lease does not pass the fence.
    let expired = Uuid::new_v4();
    let expired_jid = format!("{username}@example.test/Laptop");
    reserve(&pool, expired, user_id, &expired_jid).await;
    sqlx::query(
        "UPDATE deployment_session_leases
            SET lease_until=clock_timestamp()-INTERVAL '1 second'
          WHERE connection_id=$1",
    )
    .bind(expired)
    .execute(&pool)
    .await
    .unwrap();
    assert!(!fence(&pool, expired, user_id, &expired_jid).await);
    assert!(release_live_session(&pool, expired).await.unwrap());
}
