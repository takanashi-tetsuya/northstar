//! The migration 0177 invitation capabilities hold their invariants against
//! any caller, not only the administrator repository: runtime has no other
//! way to write or lock `invitation_tokens`, so each test calls the routines
//! directly with the arguments a compromised runtime could choose.

use sqlx::PgPool;
use uuid::Uuid;

struct Accounts {
    admin: Uuid,
    member: Uuid,
    disabled_admin: Uuid,
}

async fn accounts(pool: &PgPool, prefix: &str) -> Accounts {
    let accounts = Accounts {
        admin: Uuid::new_v4(),
        member: Uuid::new_v4(),
        disabled_admin: Uuid::new_v4(),
    };
    for (id, admin, disabled) in [
        (accounts.admin, true, false),
        (accounts.member, false, false),
        (accounts.disabled_admin, true, true),
    ] {
        sqlx::query(
            "INSERT INTO users(id,username,password_hash,is_admin,is_disabled)
             VALUES($1,$2,'test-only',$3,$4)",
        )
        .bind(id)
        .bind(format!("{prefix}-{}", &id.simple().to_string()[..12]))
        .bind(admin)
        .bind(disabled)
        .execute(pool)
        .await
        .unwrap();
        // Migration 0237: every account holds a live API session, so the
        // refusals below are about the actor, not a missing bearer.
        crate::support::issue_fixture_session(pool, id).await;
    }
    accounts
}

/// Remove the fixture's invitations and accounts; their audit rows stay,
/// detached from the deleted actors.
async fn forget(pool: &PgPool, accounts: &Accounts, invitations: &[Uuid]) {
    sqlx::query("DELETE FROM invitation_tokens WHERE id=ANY($1)")
        .bind(invitations)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id=ANY($1)")
        .bind([accounts.admin, accounts.member, accounts.disabled_admin])
        .execute(pool)
        .await
        .unwrap();
}

#[allow(clippy::too_many_arguments)]
async fn create<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    actor: Uuid,
    id: Uuid,
    token_hash: &[u8],
    label: &str,
    max_uses: i32,
    expires_in_hours: Option<i32>,
    request_id: Option<Uuid>,
) -> bool {
    sqlx::query_scalar(
        "SELECT northstar_invitation_create($1,$2,$3,$4,$5,$6,$7,
         repeat(replace($1::text,'-',''),2))",
    )
    .bind(actor)
    .bind(id)
    .bind(token_hash)
    .bind(label)
    .bind(max_uses)
    .bind(expires_in_hours)
    .bind(request_id)
    .fetch_one(executor)
    .await
    .unwrap()
}

async fn revoke<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    actor: Uuid,
    id: Uuid,
    request_id: Option<Uuid>,
) -> Option<String> {
    sqlx::query_scalar(
        "SELECT northstar_invitation_revoke($1,$2,$3,repeat(replace($1::text,'-',''),2))",
    )
    .bind(actor)
    .bind(id)
    .bind(request_id)
    .fetch_one(executor)
    .await
    .unwrap()
}

async fn hold_active<'e, E: sqlx::PgExecutor<'e>>(executor: E, id: Uuid) -> bool {
    sqlx::query_scalar("SELECT northstar_invitation_hold_active($1)")
        .bind(id)
        .fetch_one(executor)
        .await
        .unwrap()
}

async fn invitation_exists(pool: &PgPool, id: Uuid) -> bool {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM invitation_tokens WHERE id=$1)")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The `(action, outcome)` audit rows written for one invitation.
async fn audits(pool: &PgPool, id: Uuid) -> Vec<(String, Option<String>)> {
    sqlx::query_as(
        "SELECT action::TEXT, details->>'outcome' FROM audit_log
          WHERE target=$1 AND action LIKE 'admin.invitation.%' ORDER BY id",
    )
    .bind(id.to_string())
    .fetch_all(pool)
    .await
    .unwrap()
}

fn hash(byte: u8) -> Vec<u8> {
    vec![byte; 32]
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn invitation_creation_admits_only_enabled_administrators_and_bounded_invitations() {
    let pool = crate::support::operation_mutation_pool().await;
    let accounts = accounts(&pool, "invite-create").await;
    let refused = Uuid::new_v4();
    let request = Uuid::new_v4();
    let long_label = "x".repeat(129);

    for (token_hash, label, max_uses, expires) in [
        (vec![0x31; 31], "bounded", 1, Some(1)),
        (hash(0x32), "", 1, Some(1)),
        (hash(0x33), long_label.as_str(), 1, Some(1)),
        (hash(0x34), "bad\nlabel", 1, Some(1)),
        (hash(0x35), "bad\u{0085}label", 1, Some(1)),
        (hash(0x36), "bad\u{202e}label", 1, Some(1)),
        (hash(0x37), "bounded", 0, Some(1)),
        (hash(0x38), "bounded", 100_001, Some(1)),
        (hash(0x39), "bounded", 1, Some(0)),
        (hash(0x3a), "bounded", 1, Some(8761)),
    ] {
        assert!(
            !create(
                &pool,
                accounts.admin,
                refused,
                &token_hash,
                label,
                max_uses,
                expires,
                Some(request)
            )
            .await,
            "{label:?} {max_uses} {expires:?} must be refused"
        );
    }
    for actor in [accounts.member, accounts.disabled_admin, Uuid::new_v4()] {
        assert!(
            !create(
                &pool,
                actor,
                refused,
                &hash(0x3b),
                "bounded",
                1,
                Some(1),
                None
            )
            .await
        );
    }
    assert!(!invitation_exists(&pool, refused).await);
    assert!(audits(&pool, refused).await.is_empty());

    // The widest accepted invitation: a 128-character label, the use ceiling
    // and the longest expiry, with its audit row in the same transaction.
    let widest = Uuid::new_v4();
    let label = "\u{1d11e}".repeat(128);
    assert!(
        create(
            &pool,
            accounts.admin,
            widest,
            &hash(0x3c),
            &label,
            100_000,
            Some(8760),
            Some(request)
        )
        .await
    );
    let (created_by, max_uses, hours): (Option<Uuid>, i32, f64) = sqlx::query_as(
        "SELECT created_by,max_uses,
                EXTRACT(EPOCH FROM expires_at-clock_timestamp())::float8/3600
           FROM invitation_tokens WHERE id=$1",
    )
    .bind(widest)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((created_by, max_uses), (Some(accounts.admin), 100_000));
    assert!(hours > 8759.9 && hours <= 8760.0);
    let audited: (Option<Uuid>, Option<Uuid>, serde_json::Value) = sqlx::query_as(
        "SELECT actor_id,request_id,details FROM audit_log
          WHERE target=$1 AND action='admin.invitation.create'",
    )
    .bind(widest.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        audited,
        (
            Some(accounts.admin),
            Some(request),
            serde_json::json!({"label": label, "max_uses": 100_000}),
        )
    );

    // Without an expiry the invitation never expires.
    let unbounded = Uuid::new_v4();
    assert!(
        create(
            &pool,
            accounts.admin,
            unbounded,
            &hash(0x3d),
            "open",
            1,
            None,
            None
        )
        .await
    );
    let expires: Option<northstar_time::DateTime<northstar_time::Utc>> =
        sqlx::query_scalar("SELECT expires_at FROM invitation_tokens WHERE id=$1")
            .bind(unbounded)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(expires, None);
    forget(&pool, &accounts, &[widest, unbounded]).await;
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn invitation_revocation_is_audited_and_never_undone() {
    let pool = crate::support::operation_mutation_pool().await;
    let accounts = accounts(&pool, "invite-revoke").await;
    let id = Uuid::new_v4();
    assert!(
        create(
            &pool,
            accounts.admin,
            id,
            &hash(0x41),
            "revocable",
            2,
            Some(1),
            None
        )
        .await
    );

    // Someone other than an enabled administrator changes and audits nothing.
    for actor in [accounts.member, accounts.disabled_admin, Uuid::new_v4()] {
        assert_eq!(revoke(&pool, actor, id, None).await, None);
    }
    assert_eq!(audits(&pool, id).await.len(), 1);
    assert!(hold_active(&pool, id).await);

    let unknown = Uuid::new_v4();
    assert_eq!(
        revoke(&pool, accounts.admin, unknown, None)
            .await
            .as_deref(),
        Some("not_found")
    );
    assert_eq!(
        audits(&pool, unknown).await,
        [(
            "admin.invitation.revoke".to_owned(),
            Some("not_found".to_owned())
        )]
    );
    let request = Uuid::new_v4();
    assert_eq!(
        revoke(&pool, accounts.admin, id, Some(request))
            .await
            .as_deref(),
        Some("revoked")
    );
    let revoked_at: Option<northstar_time::DateTime<northstar_time::Utc>> =
        sqlx::query_scalar("SELECT revoked_at FROM invitation_tokens WHERE id=$1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(revoked_at.is_some());
    assert_eq!(
        revoke(&pool, accounts.admin, id, None).await.as_deref(),
        Some("already_revoked")
    );
    let again: Option<northstar_time::DateTime<northstar_time::Utc>> =
        sqlx::query_scalar("SELECT revoked_at FROM invitation_tokens WHERE id=$1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(again, revoked_at);
    assert!(!hold_active(&pool, id).await);
    assert_eq!(
        audits(&pool, id).await,
        [
            ("admin.invitation.create".to_owned(), None),
            (
                "admin.invitation.revoke".to_owned(),
                Some("revoked".to_owned())
            ),
            (
                "admin.invitation.revoke".to_owned(),
                Some("already_revoked".to_owned())
            ),
        ]
    );
    let revocation_request: Option<Uuid> = sqlx::query_scalar(
        "SELECT request_id FROM audit_log
          WHERE target=$1 AND details->>'outcome'='revoked'",
    )
    .bind(id.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(revocation_request, Some(request));
    forget(&pool, &accounts, &[id]).await;
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_held_invitation_is_active_and_fences_revocation_until_commit() {
    let pool = crate::support::operation_mutation_pool().await;
    let accounts = accounts(&pool, "invite-hold").await;
    let [active, exhausted, expired] = [Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()];
    for (id, byte) in [(active, 0x51), (exhausted, 0x52), (expired, 0x53)] {
        assert!(
            create(
                &pool,
                accounts.admin,
                id,
                &hash(byte),
                "held",
                2,
                Some(1),
                None
            )
            .await
        );
    }
    sqlx::query("UPDATE invitation_tokens SET use_count=max_uses WHERE id=$1")
        .bind(exhausted)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE invitation_tokens SET expires_at=clock_timestamp()-INTERVAL '1 second'
          WHERE id=$1",
    )
    .bind(expired)
    .execute(&pool)
    .await
    .unwrap();
    assert!(!hold_active(&pool, Uuid::new_v4()).await);
    assert!(!hold_active(&pool, exhausted).await);
    assert!(!hold_active(&pool, expired).await);

    // A replay holding the active invitation delays a concurrent revocation
    // until it commits; the revocation then applies exactly once.
    let mut replay = pool.begin().await.unwrap();
    let replay_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *replay)
        .await
        .unwrap();
    assert!(hold_active(&mut *replay, active).await);
    let revoking = {
        let pool = pool.clone();
        let admin = accounts.admin;
        tokio::spawn(async move { revoke(&pool, admin, active, None).await })
    };
    crate::support::blocked_backend(&pool, replay_pid).await;
    assert!(!revoking.is_finished());
    replay.commit().await.unwrap();
    assert_eq!(revoking.await.unwrap().as_deref(), Some("revoked"));
    assert!(!hold_active(&pool, active).await);
    forget(&pool, &accounts, &[active, exhausted, expired]).await;
}
