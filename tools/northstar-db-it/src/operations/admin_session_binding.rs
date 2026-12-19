//! Migration 0236 binds the REST administrator and account-owner
//! capabilities to the caller's own API session bearer. Runtime can read
//! every administrator's id and every session's digest, so these tests call
//! the routines directly with the arguments a compromised runtime could
//! choose: a made-up bearer, the stored digest itself, another account's
//! bearer, an expired one, and the bearer of an administrator who is
//! disabled or demoted, before and while the call runs.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::support::{fixture_bearer, issue_fixture_session};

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
    id
}

async fn hold(connection: &mut PgConnection, admin: Uuid, member: Uuid) -> Uuid {
    let hold = Uuid::new_v4();
    let outcome: Option<String> = sqlx::query_scalar(
        "SELECT northstar_legal_hold_create($1,$2,'binding hold','ref','reason',$2,
                ARRAY['personal_archive_owner'],ARRAY[$3]::uuid[],$4)",
    )
    .bind(admin)
    .bind(hold)
    .bind(member)
    .bind(fixture_bearer(admin))
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(outcome.as_deref(), Some("created"));
    hold
}

/// TRUE only when the binding holds: the hold exists and is not released.
async fn lock_export(
    connection: &mut PgConnection,
    actor: Uuid,
    hold: Uuid,
    bearer: Option<&str>,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT northstar_lock_legal_hold_export($1,$2,FALSE,$3)")
        .bind(actor)
        .bind(hold)
        .bind(bearer)
        .fetch_one(&mut *connection)
        .await
}

async fn clear(connection: &mut PgConnection, actor: Uuid, bearer: &str) -> Option<bool> {
    sqlx::query_scalar::<_, Option<bool>>(
        "SELECT authorized FROM northstar_offline_messages_clear($1,$2)",
    )
    .bind(actor)
    .bind(bearer)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

async fn own_retention(connection: &mut PgConnection, actor: Uuid, bearer: &str) -> String {
    sqlx::query_scalar(
        "SELECT outcome FROM northstar_user_retention_policy_apply($1,$1,30,NULL,NULL,0,0,0,$2)",
    )
    .bind(actor)
    .bind(bearer)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

async fn stored_digest_hex(connection: &mut PgConnection, user: Uuid) -> String {
    sqlx::query_scalar("SELECT encode(token_hash,'hex') FROM api_sessions WHERE user_id=$1 LIMIT 1")
        .bind(user)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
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
async fn admin_capabilities_refuse_a_forged_foreign_or_expired_bearer() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let admin = account(tx, "binding-admin", true).await;
    let other_admin = account(tx, "binding-other-admin", true).await;
    let member = account(tx, "binding-member", false).await;
    let expired = account(tx, "binding-expired", true).await;
    for user in [admin, other_admin, member, expired] {
        issue_fixture_session(&mut *tx, user).await;
    }
    sqlx::query(
        "UPDATE api_sessions SET expires_at=clock_timestamp()-interval '1 second' WHERE user_id=$1",
    )
    .bind(expired)
    .execute(&mut *tx)
    .await
    .unwrap();
    let held = hold(tx, admin, member).await;

    // The administrator's own live bearer passes.
    assert!(lock_export(tx, admin, held, Some(&fixture_bearer(admin)))
        .await
        .unwrap());

    // Malformed bearers never reach a lookup.
    let short = fixture_bearer(admin)[..63].to_owned();
    let punctuated = format!("{}-", &fixture_bearer(admin)[..63]);
    for bearer in [
        None,
        Some(""),
        Some(short.as_str()),
        Some(punctuated.as_str()),
    ] {
        assert!(
            !lock_export(tx, admin, held, bearer).await.unwrap(),
            "{bearer:?}"
        );
    }
    // A made-up bearer of the right shape, and the digest runtime can read
    // from api_sessions, are not bearers.
    let forged = "A".repeat(64);
    let digest = stored_digest_hex(tx, admin).await;
    assert_eq!(digest.len(), 64);
    for bearer in [forged.as_str(), digest.as_str()] {
        assert!(!lock_export(tx, admin, held, Some(bearer)).await.unwrap());
        assert_eq!(clear(tx, admin, bearer).await, Some(false));
    }
    // Another administrator's live bearer does not act for this one, nor
    // this one's for the other.
    assert!(
        !lock_export(tx, admin, held, Some(&fixture_bearer(other_admin)))
            .await
            .unwrap()
    );
    assert!(
        !lock_export(tx, other_admin, held, Some(&fixture_bearer(admin)))
            .await
            .unwrap()
    );
    assert!(
        lock_export(tx, other_admin, held, Some(&fixture_bearer(other_admin)))
            .await
            .unwrap()
    );
    // A member's live bearer is the member's own, but the member is no
    // administrator.
    assert!(
        !lock_export(tx, member, held, Some(&fixture_bearer(member)))
            .await
            .unwrap()
    );
    assert_eq!(
        clear(tx, member, &fixture_bearer(member)).await,
        Some(false)
    );
    // An expired session no longer authorizes its administrator.
    assert!(
        !lock_export(tx, expired, held, Some(&fixture_bearer(expired)))
            .await
            .unwrap()
    );

    // The account-owner capabilities bind the same way: an account changes
    // its own policy only with its own bearer.
    assert_eq!(
        own_retention(tx, member, &fixture_bearer(member)).await,
        "applied"
    );
    assert_eq!(
        own_retention(tx, member, &fixture_bearer(admin)).await,
        "forbidden"
    );
    assert_eq!(own_retention(tx, member, &forged).await, "forbidden");
    let member_digest = stored_digest_hex(tx, member).await;
    assert_eq!(own_retention(tx, member, &member_digest).await, "forbidden");

    // A disabled or demoted administrator keeps a live session row, but the
    // binding refuses it; a demoted account still owns its own policy.
    sqlx::query("UPDATE users SET is_admin=FALSE WHERE id=$1")
        .bind(other_admin)
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(
        !lock_export(tx, other_admin, held, Some(&fixture_bearer(other_admin)))
            .await
            .unwrap()
    );
    assert_eq!(
        own_retention(tx, other_admin, &fixture_bearer(other_admin)).await,
        "applied"
    );
    sqlx::query("UPDATE users SET is_disabled=TRUE WHERE id=$1")
        .bind(admin)
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(!lock_export(tx, admin, held, Some(&fixture_bearer(admin)))
        .await
        .unwrap());
    assert_eq!(clear(tx, admin, &fixture_bearer(admin)).await, Some(false));
    assert_eq!(
        own_retention(tx, admin, &fixture_bearer(admin)).await,
        "forbidden"
    );
    transaction.rollback().await.unwrap();
}

/// The binding holds the actor row FOR KEY SHARE and the session FOR SHARE
/// until commit. A logout or a demotion that starts after the capability
/// waits for it; one that is already in progress makes the capability wait
/// and then refuse.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn concurrent_revocation_waits_for_or_refuses_an_admin_capability() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut setup = pool.begin().await.unwrap();
    let admin = account(&mut setup, "binding-race-admin", true).await;
    let demoted = account(&mut setup, "binding-race-demoted", true).await;
    let member = account(&mut setup, "binding-race-member", false).await;
    for user in [admin, demoted, member] {
        issue_fixture_session(&mut *setup, user).await;
    }
    let held = hold(&mut setup, admin, member).await;
    setup.commit().await.unwrap();
    let digest = |user: Uuid| {
        northstar_auth_core::api_session::BearerDigest::of(&fixture_bearer(user))
            .as_bytes()
            .to_vec()
    };

    // 1. The capability first: a logout of the same session waits for it.
    let mut first = pool.begin().await.unwrap();
    assert!(
        lock_export(&mut first, admin, held, Some(&fixture_bearer(admin)))
            .await
            .unwrap()
    );
    let logout_pool = pool.clone();
    let admin_digest = digest(admin);
    let logout = tokio::spawn(async move {
        let mut tx = logout_pool.begin().await.unwrap();
        let ended: bool = sqlx::query_scalar("SELECT northstar_api_session_logout($1,$2)")
            .bind(admin_digest)
            .bind(Uuid::new_v4())
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        ended
    });
    let mut probe = pool.acquire().await.unwrap();
    assert!(
        wait_for_ungranted(&mut probe, "transactionid").await,
        "the logout never waited for the capability's session lock"
    );
    first.commit().await.unwrap();
    assert!(logout.await.unwrap());
    let mut after = pool.acquire().await.unwrap();
    assert!(
        !lock_export(&mut after, admin, held, Some(&fixture_bearer(admin)))
            .await
            .unwrap()
    );

    // 2. A logout in progress: the capability waits, then refuses.
    issue_fixture_session(&mut *after, admin).await;
    let mut revoking = pool.begin().await.unwrap();
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT northstar_api_session_logout($1,$2)")
            .bind(digest(admin))
            .bind(Uuid::new_v4())
            .fetch_one(&mut *revoking)
            .await
            .unwrap()
    );
    let waiting_pool = pool.clone();
    let waiting = tokio::spawn(async move {
        let mut tx = waiting_pool.begin().await.unwrap();
        let locked = lock_export(&mut tx, admin, held, Some(&fixture_bearer(admin)))
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        locked
    });
    assert!(
        wait_for_ungranted(&mut probe, "transactionid").await,
        "the capability never waited for the uncommitted logout"
    );
    revoking.commit().await.unwrap();
    assert!(!waiting.await.unwrap());

    // 3. A demotion that already locked the administrator FOR UPDATE: the
    // capability waits on the users row, then sees the demotion.
    let mut demoting = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM users WHERE id=$1 FOR UPDATE")
        .bind(demoted)
        .execute(&mut *demoting)
        .await
        .unwrap();
    sqlx::query("UPDATE users SET is_admin=FALSE WHERE id=$1")
        .bind(demoted)
        .execute(&mut *demoting)
        .await
        .unwrap();
    let demoted_pool = pool.clone();
    let blocked = tokio::spawn(async move {
        let mut tx = demoted_pool.begin().await.unwrap();
        let locked = lock_export(&mut tx, demoted, held, Some(&fixture_bearer(demoted)))
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        locked
    });
    assert!(
        wait_for_ungranted(&mut probe, "transactionid").await,
        "the capability never waited for the locked administrator row"
    );
    demoting.commit().await.unwrap();
    assert!(!blocked.await.unwrap());

    // 4. The capability first again: a FOR UPDATE demotion waits for its
    // KEY SHARE lock.
    sqlx::query("UPDATE users SET is_admin=TRUE WHERE id=$1")
        .bind(demoted)
        .execute(&mut *probe)
        .await
        .unwrap();
    let mut holding = pool.begin().await.unwrap();
    assert!(
        lock_export(&mut holding, demoted, held, Some(&fixture_bearer(demoted)))
            .await
            .unwrap()
    );
    let demote_pool = pool.clone();
    let demote = tokio::spawn(async move {
        let mut tx = demote_pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM users WHERE id=$1 FOR UPDATE")
            .bind(demoted)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.rollback().await.unwrap();
    });
    assert!(
        wait_for_ungranted(&mut probe, "transactionid").await,
        "a demotion never waited for the capability's account lock"
    );
    holding.commit().await.unwrap();
    demote.await.unwrap();
}
