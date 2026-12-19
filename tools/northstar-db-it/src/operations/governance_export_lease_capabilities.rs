//! Migration 0210 moves every runtime write and row lock on
//! `governance_export_leases` and `legal_hold_export_display_cutoffs` behind
//! capability functions, and serializes writers of one account's retention
//! policy. Runtime keeps only SELECT on the two lease tables, so these tests
//! call the routines directly with the arguments a compromised runtime could
//! choose, and pin the invariants the routines now own: only an enabled
//! administrator opens a lease, only its opener locks or completes it, a
//! lease waits for the same writer barriers the runtime took, and a
//! completion has one winner.

use sqlx::{PgConnection, Row};
use uuid::Uuid;

const LEASE_SECONDS: i32 = 900;

async fn account(connection: &mut PgConnection, prefix: &str, admin: bool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users(id,username,password_hash,is_admin,is_disabled)
         VALUES($1,$2,'test-only',$3,FALSE)",
    )
    .bind(id)
    .bind(format!("{prefix}-{}", &id.simple().to_string()[..12]))
    .bind(admin)
    .execute(&mut *connection)
    .await
    .unwrap();
    // Migration 0236: the REST capabilities also need one of the account's
    // own live API sessions; every fixture account gets one.
    crate::support::issue_fixture_session(&mut *connection, id).await;
    id
}

async fn active_hold(connection: &mut PgConnection, admin: Uuid, member: Uuid) -> Uuid {
    let hold = Uuid::new_v4();
    let outcome: Option<String> = sqlx::query_scalar(
        "SELECT northstar_legal_hold_create($1,$2,'export hold','ref','reason',$2,
                ARRAY['personal_archive_owner'],ARRAY[$3]::uuid[],repeat(replace($1::text,'-',''),2))",
    )
    .bind(admin)
    .bind(hold)
    .bind(member)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(outcome.as_deref(), Some("created"));
    hold
}

async fn open_hold_lease(
    connection: &mut PgConnection,
    actor: Uuid,
    hold: Uuid,
    export: Uuid,
    seconds: i32,
) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query(
        "SELECT lease_max_display_sequence
           FROM northstar_legal_hold_export_lease_open($1,$2,$3,$4,
                                                      repeat(replace($1::text,'-',''),2))",
    )
    .bind(actor)
    .bind(hold)
    .bind(export)
    .bind(seconds)
    .fetch_optional(&mut *connection)
    .await
    .map(|row| row.map(|row| row.get("lease_max_display_sequence")))
}

async fn lock_lease(
    connection: &mut PgConnection,
    actor: Uuid,
    export: Uuid,
    kind: &str,
) -> Option<Option<Uuid>> {
    sqlx::query(
        "SELECT lease_hold_id FROM northstar_governance_export_lease_lock($1,$2,$3,
         repeat(replace($1::text,'-',''),2))",
    )
    .bind(actor)
    .bind(export)
    .bind(kind)
    .fetch_optional(&mut *connection)
    .await
    .unwrap()
    .map(|row| row.get("lease_hold_id"))
}

async fn complete(
    connection: &mut PgConnection,
    actor: Uuid,
    export: Uuid,
    kind: &str,
) -> Option<bool> {
    sqlx::query_scalar(
        "SELECT northstar_governance_export_lease_complete($1,$2,$3,
         repeat(replace($1::text,'-',''),2))",
    )
    .bind(actor)
    .bind(export)
    .bind(kind)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

fn lock_timeout(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .and_then(|database| database.code())
        .as_deref()
        == Some("55P03")
}

async fn wait_for_ungranted(connection: &mut PgConnection, locktype: &str) -> bool {
    for _ in 0..100 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_locks
                            WHERE locktype=$1 AND NOT granted)",
        )
        .bind(locktype)
        .fetch_one(&mut *connection)
        .await
        .unwrap();
        if waiting {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    false
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn export_leases_open_only_for_an_admin_and_only_their_opener_locks_or_completes_them() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let admin = account(tx, "lease-admin", true).await;
    let other_admin = account(tx, "lease-other-admin", true).await;
    let member = account(tx, "lease-member", false).await;
    let hold = active_hold(tx, admin, member).await;

    // Invalid input: no row and nothing written.
    for seconds in [0, LEASE_SECONDS + 1] {
        assert_eq!(
            open_hold_lease(tx, admin, hold, Uuid::new_v4(), seconds)
                .await
                .unwrap(),
            None
        );
    }
    // A member, or a hold that does not exist, opens nothing.
    assert_eq!(
        open_hold_lease(tx, member, hold, Uuid::new_v4(), LEASE_SECONDS)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        open_hold_lease(tx, admin, Uuid::new_v4(), Uuid::new_v4(), LEASE_SECONDS)
            .await
            .unwrap(),
        None
    );
    let empty = sqlx::query(
        "SELECT 1 FROM northstar_audit_export_lease_open($1,$2,$3,$4,$5,
         repeat(replace($1::text,'-',''),2))",
    )
    .bind(admin)
    .bind(Uuid::new_v4())
    .bind(northstar_time::Utc::now())
    .bind(northstar_time::Utc::now() - northstar_time::Duration::seconds(1))
    .bind(LEASE_SECONDS)
    .fetch_optional(&mut *tx)
    .await
    .unwrap();
    assert!(empty.is_none(), "an inverted audit range must open nothing");

    // The legal hold lease always carries its display cutoff and a
    // database-chosen expiry.
    let export = Uuid::new_v4();
    let cutoff = open_hold_lease(tx, admin, hold, export, LEASE_SECONDS)
        .await
        .unwrap()
        .expect("an administrator opens a lease on an active hold");
    let row = sqlx::query(
        "SELECT lease.expires_at-lease.snapshot_at AS lifetime,lease.hold_id,
                cutoff.max_display_sequence
           FROM governance_export_leases lease
           JOIN legal_hold_export_display_cutoffs cutoff ON cutoff.export_id=lease.id
          WHERE lease.id=$1",
    )
    .bind(export)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(row.get::<Option<Uuid>, _>("hold_id"), Some(hold));
    assert_eq!(row.get::<i64, _>("max_display_sequence"), cutoff);
    let lifetime: sqlx::postgres::types::PgInterval = row.get("lifetime");
    assert_eq!(lifetime.microseconds, i64::from(LEASE_SECONDS) * 1_000_000);

    // Only the opener locks or completes it, and only under its own kind.
    assert_eq!(
        lock_lease(tx, admin, export, "legal_hold").await,
        Some(Some(hold))
    );
    assert_eq!(
        lock_lease(tx, other_admin, export, "legal_hold").await,
        None
    );
    assert_eq!(lock_lease(tx, admin, export, "audit").await, None);
    assert_eq!(lock_lease(tx, admin, export, "bogus").await, None);
    assert_eq!(
        complete(tx, member, export, "legal_hold").await,
        Some(false)
    );
    assert_eq!(
        complete(tx, other_admin, export, "legal_hold").await,
        Some(false)
    );
    assert_eq!(complete(tx, admin, export, "audit").await, Some(false));
    assert_eq!(complete(tx, admin, export, "bogus").await, None);
    assert_eq!(complete(tx, admin, export, "legal_hold").await, Some(true));
    assert_eq!(complete(tx, admin, export, "legal_hold").await, Some(false));

    // The audit lease records the caller's range and a high-water mark.
    let audit_export = Uuid::new_v4();
    let audit = sqlx::query(
        "SELECT lease_snapshot_max_id FROM northstar_audit_export_lease_open($1,$2,NULL,NULL,$3,
         repeat(replace($1::text,'-',''),2))",
    )
    .bind(admin)
    .bind(audit_export)
    .bind(LEASE_SECONDS)
    .fetch_optional(&mut *tx)
    .await
    .unwrap()
    .expect("an administrator opens an audit lease");
    assert!(audit.get::<i64, _>("lease_snapshot_max_id") >= 0);
    assert_eq!(
        lock_lease(tx, admin, audit_export, "audit").await,
        Some(None)
    );
    transaction.rollback().await.unwrap();
}

/// Opening a lease takes the writer barriers the runtime took, so it waits
/// for an uncommitted archive or audit writer instead of choosing a snapshot
/// that a backdated row could still enter.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn export_lease_open_waits_for_an_uncommitted_archive_or_audit_writer() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut setup = pool.begin().await.unwrap();
    let admin = account(&mut setup, "lease-barrier-admin", true).await;
    let member = account(&mut setup, "lease-barrier-member", false).await;
    let hold = active_hold(&mut setup, admin, member).await;
    setup.commit().await.unwrap();
    for (writer, audit) in [
        (
            "INSERT INTO message_archive(id,owner_id,peer_jid,peer_full_jid,stanza,encrypted)
             VALUES(gen_random_uuid(),$1,'peer@local.test','peer@local.test/d','<message/>',FALSE)",
            false,
        ),
        (
            "INSERT INTO audit_log(actor_id,action,target,details)
             VALUES($1,'test.lease.barrier',NULL,'{}'::jsonb)",
            true,
        ),
    ] {
        let mut first = pool.begin().await.unwrap();
        sqlx::query(writer)
            .bind(member)
            .execute(&mut *first)
            .await
            .unwrap();
        let mut second = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL lock_timeout = '300ms'")
            .execute(&mut *second)
            .await
            .unwrap();
        let error = if audit {
            sqlx::query(
                "SELECT 1 FROM northstar_audit_export_lease_open($1,$2,NULL,NULL,$3,
         repeat(replace($1::text,'-',''),2))",
            )
            .bind(admin)
            .bind(Uuid::new_v4())
            .bind(LEASE_SECONDS)
            .fetch_optional(&mut *second)
            .await
            .map(|_| ())
        } else {
            open_hold_lease(&mut second, admin, hold, Uuid::new_v4(), LEASE_SECONDS)
                .await
                .map(|_| ())
        }
        .expect_err("opening a lease must wait for the uncommitted writer");
        assert!(lock_timeout(&error), "audit={audit}: {error}");
        second.rollback().await.unwrap();
        first.rollback().await.unwrap();
    }
}

/// Two pages finishing one export have one winner: the second waits on the
/// first's lease row and then finds it completed.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn export_lease_completion_has_one_winner() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut setup = pool.begin().await.unwrap();
    let admin = account(&mut setup, "lease-winner-admin", true).await;
    let member = account(&mut setup, "lease-winner-member", false).await;
    let hold = active_hold(&mut setup, admin, member).await;
    let export = Uuid::new_v4();
    open_hold_lease(&mut setup, admin, hold, export, LEASE_SECONDS)
        .await
        .unwrap()
        .expect("lease");
    setup.commit().await.unwrap();
    let mut first = pool.begin().await.unwrap();
    assert_eq!(
        complete(&mut first, admin, export, "legal_hold").await,
        Some(true)
    );
    let second_pool = pool.clone();
    let second = tokio::spawn(async move {
        let mut second = second_pool.begin().await.unwrap();
        let outcome = complete(&mut second, admin, export, "legal_hold").await;
        second.commit().await.unwrap();
        outcome
    });
    let mut probe = pool.acquire().await.unwrap();
    assert!(
        wait_for_ungranted(&mut probe, "transactionid").await,
        "the second completion never waited for the first"
    );
    first.commit().await.unwrap();
    assert_eq!(second.await.unwrap(), Some(false));
}

/// With no policy row yet, FOR UPDATE locks nothing. The advisory lock keyed
/// on the account makes the owner's change wait for an administrator's
/// pending one, so the owner compares against 365 days, not "no row", and
/// cannot lengthen what the administrator set.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn user_retention_policy_owner_waits_for_an_admin_setting_the_first_policy() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut setup = pool.acquire().await.unwrap();
    let admin = account(&mut setup, "retention-serial-admin", true).await;
    let owner = account(&mut setup, "retention-serial-owner", false).await;
    drop(setup);
    let mut first = pool.begin().await.unwrap();
    let applied: String = sqlx::query_scalar(
        "SELECT outcome FROM northstar_user_retention_policy_apply($1,$2,365,NULL,NULL,0,0,0,
         repeat(replace($1::text,'-',''),2))",
    )
    .bind(admin)
    .bind(owner)
    .fetch_one(&mut *first)
    .await
    .unwrap();
    assert_eq!(applied, "applied");
    let second_pool = pool.clone();
    let second = tokio::spawn(async move {
        let mut second = second_pool.begin().await.unwrap();
        let outcome: String = sqlx::query_scalar(
            "SELECT outcome FROM northstar_user_retention_policy_apply($1,$1,400,NULL,NULL,0,0,0,
             repeat(replace($1::text,'-',''),2))",
        )
        .bind(owner)
        .fetch_one(&mut *second)
        .await
        .unwrap();
        second.commit().await.unwrap();
        outcome
    });
    let mut probe = pool.acquire().await.unwrap();
    assert!(
        wait_for_ungranted(&mut probe, "advisory").await,
        "the owner's change never waited on the account's policy lock"
    );
    first.commit().await.unwrap();
    assert_eq!(second.await.unwrap(), "forbidden");
    let days: Option<i32> = sqlx::query_scalar(
        "SELECT personal_mam_days FROM user_retention_policies WHERE user_id=$1",
    )
    .bind(owner)
    .fetch_one(&mut *probe)
    .await
    .unwrap();
    assert_eq!(days, Some(365));
    sqlx::query("DELETE FROM users WHERE id=ANY($1)")
        .bind(vec![admin, owner])
        .execute(&mut *probe)
        .await
        .unwrap();
}
