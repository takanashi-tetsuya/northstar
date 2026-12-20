//! Migration 0227 moves every runtime write on `admin_runtime_settings` behind
//! two capability functions. Runtime keeps only SELECT on the table, so these
//! tests call the routines directly with the arguments a compromised runtime
//! could choose, and pin the invariants the routines now own: a setting
//! changes only for an enabled administrator with a current generation, every
//! change writes its audit row, startup seeding can only close registration,
//! and a change waits on the per-setting lock the REST registration command
//! holds.

use sqlx::{PgPool, Row};
use uuid::Uuid;

async fn user(pool: &PgPool, is_admin: bool, is_disabled: bool) -> (Uuid, i64) {
    let id = Uuid::new_v4();
    let generation: i64 = sqlx::query_scalar(
        "INSERT INTO users(id,username,password_hash,is_admin,is_disabled)
         VALUES($1,$2,'test-only',$3,$4) RETURNING auth_generation",
    )
    .bind(id)
    .bind(format!("setting-cap-{}", &id.simple().to_string()[..12]))
    .bind(is_admin)
    .bind(is_disabled)
    .fetch_one(pool)
    .await
    .unwrap();
    // Migration 0237: a setting changes only with the administrator's own
    // live bearer, so every fixture account holds one.
    crate::support::issue_fixture_session(pool, id).await;
    (id, generation)
}

async fn set(
    pool: &PgPool,
    actor: Uuid,
    generation: i64,
    key: &str,
    enabled: bool,
) -> Option<bool> {
    sqlx::query_scalar(
        "SELECT northstar_admin_runtime_setting_set($1,$2,$3,$4,NULL,'rest',
         repeat(replace($1::text,'-',''),2))",
    )
    .bind(actor)
    .bind(generation)
    .bind(key)
    .bind(enabled)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn setting(pool: &PgPool, key: &str) -> (bool, i64) {
    let row = sqlx::query("SELECT enabled,revision FROM admin_runtime_settings WHERE key=$1")
        .bind(key)
        .fetch_one(pool)
        .await
        .unwrap();
    (row.get("enabled"), row.get("revision"))
}

async fn audit_rows(pool: &PgPool, actor: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM audit_log
          WHERE actor_id=$1 AND action='admin.runtime_setting.set'",
    )
    .bind(actor)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn runtime_settings_change_only_for_an_enabled_current_administrator_with_an_audit_row() {
    let pool = crate::support::operation_mutation_pool().await;
    let seeded: Option<bool> =
        sqlx::query_scalar("SELECT northstar_admin_runtime_settings_initialize(FALSE,FALSE,FALSE)")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(seeded, Some(true));
    let (admin, admin_generation) = user(&pool, true, false).await;
    let (member, member_generation) = user(&pool, false, false).await;
    let (disabled, disabled_generation) = user(&pool, true, true).await;

    // Invalid input returns NULL and changes nothing.
    assert_eq!(
        set(&pool, admin, admin_generation, "maintenance", true).await,
        None
    );
    let invalid_source: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_admin_runtime_setting_set($1,$2,'island_mode',TRUE,NULL,'cli',
         repeat(replace($1::text,'-',''),2))",
    )
    .bind(admin)
    .bind(admin_generation)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(invalid_source, None);

    // A member, a disabled administrator and a stale generation are refused.
    let before = setting(&pool, "island_mode").await;
    assert_eq!(
        set(&pool, member, member_generation, "island_mode", true).await,
        Some(false)
    );
    assert_eq!(
        set(&pool, disabled, disabled_generation, "island_mode", true).await,
        Some(false)
    );
    assert_eq!(
        set(&pool, admin, admin_generation + 1, "island_mode", true).await,
        Some(false)
    );
    assert_eq!(setting(&pool, "island_mode").await, before);
    assert_eq!(audit_rows(&pool, member).await, 0);
    assert_eq!(audit_rows(&pool, disabled).await, 0);
    assert_eq!(audit_rows(&pool, admin).await, 0);

    // The enabled administrator changes the setting and writes one audit row.
    assert_eq!(
        set(&pool, admin, admin_generation, "island_mode", true).await,
        Some(true)
    );
    assert_eq!(setting(&pool, "island_mode").await, (true, before.1 + 1));
    let details: serde_json::Value = sqlx::query_scalar(
        "SELECT details FROM audit_log
          WHERE actor_id=$1 AND action='admin.runtime_setting.set' AND target='island_mode'",
    )
    .bind(admin)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(details, serde_json::json!({"enabled":true,"source":"rest"}));

    // Startup seeding never opens registration or changes island mode.
    assert_eq!(
        set(&pool, admin, admin_generation, "registration_closed", false).await,
        Some(true)
    );
    let seeded: Option<bool> =
        sqlx::query_scalar("SELECT northstar_admin_runtime_settings_initialize(FALSE,FALSE,FALSE)")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(seeded, Some(true));
    assert!(setting(&pool, "island_mode").await.0);
    assert!(!setting(&pool, "registration_closed").await.0);
    let seeded: Option<bool> =
        sqlx::query_scalar("SELECT northstar_admin_runtime_settings_initialize(FALSE,FALSE,TRUE)")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(seeded, Some(true));
    assert!(setting(&pool, "registration_closed").await.0);
    assert!(setting(&pool, "island_mode").await.0);
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn runtime_setting_change_waits_on_the_per_setting_lock() {
    let pool = crate::support::operation_mutation_pool().await;
    sqlx::query("SELECT northstar_admin_runtime_settings_initialize(FALSE,FALSE,FALSE)")
        .execute(&pool)
        .await
        .unwrap();
    let (admin, generation) = user(&pool, true, false).await;

    // Another transaction holds the lock the REST registration command takes.
    let mut holder = pool.begin().await.unwrap();
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(
             'northstar:admin-runtime-setting:registration_closed',0))",
    )
    .execute(&mut *holder)
    .await
    .unwrap();

    let waiter_pool = pool.clone();
    let waiter = tokio::spawn(async move {
        set(&waiter_pool, admin, generation, "registration_closed", true).await
    });
    let mut waited = false;
    for _ in 0..100 {
        waited = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_locks
                            WHERE locktype='advisory' AND NOT granted)",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        if waited {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        waited,
        "the setting change did not wait on the per-setting lock"
    );
    assert!(!waiter.is_finished());
    assert_eq!(audit_rows(&pool, admin).await, 0);

    holder.commit().await.unwrap();
    assert_eq!(waiter.await.unwrap(), Some(true));
    assert!(setting(&pool, "registration_closed").await.0);
    assert_eq!(audit_rows(&pool, admin).await, 1);
}
