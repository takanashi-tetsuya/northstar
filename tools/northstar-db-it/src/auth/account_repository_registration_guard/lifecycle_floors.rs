//! Account lifecycle floors from migration 0166: deletion is irreversible
//! once quiesced, self-service deletion keeps one enabled administrator, and
//! the operator break-glass restores an administrator.

use super::*;
use northstar_workflows::account_lifecycle::{
    promote_administrator_break_glass, reset_password_break_glass, BreakGlassPasswordReset,
    BreakGlassPromotion,
};

fn floor_guard(pool: &sqlx::PgPool) -> Arc<northstar_abuse_application::guard::AbuseGuard> {
    Arc::new(northstar_workflows::abuse_effects::persistent_guard(
        AbuseConfig {
            base_work_factor: 1,
            max_work_factor: 16,
            window: Duration::from_secs(60),
            cooldown_step: Duration::from_secs(60),
            max_wait: Duration::from_secs(8),
            message_free_burst: 6,
            approximate_max_device_seconds: 8,
        },
        pool.clone(),
        Some(b"lifecycle-floor-conformance-secret-32-bytes"),
        None,
    ))
}

fn floor_service(
    pool: &sqlx::PgPool,
    guard: &Arc<northstar_abuse_application::guard::AbuseGuard>,
) -> AccountService<WorkflowAccountRepository> {
    AccountService::new(
        WorkflowAccountRepository::new(
            pool.clone(),
            "example.test".into(),
            Arc::clone(guard),
            northstar_workflows::roster::WorkflowRosterEffects,
        ),
        false,
        1_000_000,
        northstar_auth_core::MIN_SCRAM_ITERATIONS,
        false,
    )
}

async fn insert_account(pool: &sqlx::PgPool, id: Uuid, username: &str, admin: bool) {
    sqlx::query(
        "INSERT INTO users(id,username,password_hash,is_admin) VALUES($1,$2,'floor-verifier',$3)",
    )
    .bind(id)
    .bind(username)
    .bind(admin)
    .execute(pool)
    .await
    .unwrap();
}

/// One guarded self-removal with its own actor, so admission penalties of
/// one request never affect another.
async fn self_remove(
    service: &AccountService<WorkflowAccountRepository>,
    guard: &northstar_abuse_application::guard::AbuseGuard,
    user: Uuid,
    actor: &str,
) -> (DeletionQuiesceOutcome, PowProof) {
    let actors = vec![format!("user:{actor}")];
    let intent = PowIntent::xmpp(
        AbuseAction::PasswordChange,
        "/xmpp/account-remove",
        actor.as_bytes(),
    );
    let challenge = guard
        .issue_v2(AbuseAction::PasswordChange, actor, &actors, &intent)
        .await
        .unwrap();
    let proof = solve_pow(&challenge);
    let outcome = service
        .quiesce_for_deletion(DeletionQuiesceRequest {
            subject: actor,
            actors: &actors,
            proof: Some(&proof),
            intent: &intent,
            user_id: user,
            expected_auth_generation: 0,
        })
        .await
        .unwrap();
    (outcome, proof)
}

async fn account_state(pool: &sqlx::PgPool, user: Uuid) -> (bool, i64, bool) {
    sqlx::query_as(
        "SELECT account.is_disabled,account.auth_generation,
                EXISTS(SELECT 1 FROM account_deletion_requests request
                        WHERE request.user_id=account.id)
           FROM users account WHERE account.id=$1",
    )
    .bind(user)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn proof_retained(pool: &sqlx::PgPool, proof: &PowProof) -> bool {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM abuse_pow_challenges WHERE id=$1)")
        .bind(proof.challenge_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn the_last_enabled_administrator_cannot_remove_itself_and_keeps_its_proof() {
    let pool = crate::support::operation_mutation_pool().await;
    let guard = floor_guard(&pool);
    let service = floor_service(&pool, &guard);
    // Migration 0242: the registration policy is the database's.
    crate::support::apply_registration_policy(&pool, false, 1_000_000).await;
    let (first, second, third) = (
        Uuid::from_u128(0x573_216601),
        Uuid::from_u128(0x573_216602),
        Uuid::from_u128(0x573_216603),
    );
    insert_account(&pool, first, "floor-first", true).await;

    let (outcome, proof) = self_remove(&service, &guard, first, "floor-sole").await;
    assert!(matches!(
        outcome,
        DeletionQuiesceOutcome::LastEnabledAdministrator
    ));
    assert_eq!(account_state(&pool, first).await, (false, 0, false));
    assert!(
        proof_retained(&pool, &proof).await,
        "a refused removal restores its one-use proof"
    );

    // Two enabled administrators removing themselves concurrently serialize
    // on the administrator gate: exactly one may leave.
    insert_account(&pool, second, "floor-second", true).await;
    let ((left, _), (right, _)) = tokio::join!(
        self_remove(&service, &guard, first, "floor-race-first"),
        self_remove(&service, &guard, second, "floor-race-second"),
    );
    let outcomes = [&left, &right];
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| matches!(outcome, DeletionQuiesceOutcome::Quiesced))
            .count(),
        1,
        "{outcomes:?}"
    );
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| matches!(outcome, DeletionQuiesceOutcome::LastEnabledAdministrator))
            .count(),
        1,
        "{outcomes:?}"
    );
    let enabled_admins: i64 =
        sqlx::query_scalar("SELECT count(*) FROM users WHERE is_admin AND NOT is_disabled")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(enabled_admins, 1);

    // An ordinary account is never held back by the floor.
    insert_account(&pool, third, "floor-member", false).await;
    let (outcome, _) = self_remove(&service, &guard, third, "floor-member").await;
    assert!(matches!(outcome, DeletionQuiesceOutcome::Quiesced));
    assert_eq!(account_state(&pool, third).await, (true, 1, true));

    sqlx::query("DELETE FROM users WHERE id=ANY($1)")
        .bind([first, second, third])
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn a_pending_deletion_cannot_be_reenabled_by_either_administrator_transport() {
    let pool = crate::support::operation_mutation_pool().await;
    let (admin, deleting, disabled) = (
        Uuid::from_u128(0x573_216611),
        Uuid::from_u128(0x573_216612),
        Uuid::from_u128(0x573_216613),
    );
    insert_account(&pool, admin, "floor-operator", true).await;
    insert_account(&pool, deleting, "floor-leaving", false).await;
    insert_account(&pool, disabled, "floor-paused", false).await;
    let token = northstar_auth_postgres::users::create_api_session(&pool, admin, 1)
        .await
        .unwrap();
    let quiesced: bool = sqlx::query_scalar("SELECT northstar_user_quiesce_deletion($1,0)")
        .bind(deleting)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(quiesced);
    assert_eq!(account_state(&pool, deleting).await, (true, 1, true));

    let rest = |target: Uuid, disabled: bool| {
        let (pool, token) = (pool.clone(), token.clone());
        async move {
            let mut tx = pool.begin().await.unwrap();
            let result = northstar_auth_postgres::users::set_user_status_admin_in_tx(
                &mut tx,
                admin,
                0,
                &token,
                target,
                Some(disabled),
                None,
            )
            .await;
            if result.is_ok() {
                tx.commit().await.unwrap();
            } else {
                tx.rollback().await.unwrap();
            }
            result
        }
    };
    let xep = |target: Uuid, username: &'static str, action: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT northstar_admin_user_lifecycle($1,'floor-operator',0,$2,$3,$4)",
            )
            .bind(admin)
            .bind(target)
            .bind(username)
            .bind(action)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };

    assert!(matches!(
        rest(deleting, false).await,
        Err(northstar_auth_postgres::users::UserStatusError::PendingDeletion)
    ));
    assert_eq!(
        xep(deleting, "floor-leaving", "reenable").await,
        "pending_deletion"
    );
    assert_eq!(
        account_state(&pool, deleting).await,
        (true, 1, true),
        "both refusals leave the deletion boundary untouched"
    );

    // An account an administrator disabled, with no deletion intent, is still
    // re-enabled by either transport.
    rest(disabled, true).await.unwrap();
    assert_eq!(xep(disabled, "floor-paused", "reenable").await, "applied");
    assert_eq!(account_state(&pool, disabled).await, (false, 2, false));
    assert_eq!(xep(disabled, "floor-paused", "disable").await, "applied");
    rest(disabled, false).await.unwrap();
    assert_eq!(account_state(&pool, disabled).await, (false, 4, false));

    sqlx::query("DELETE FROM users WHERE id=ANY($1)")
        .bind([admin, deleting, disabled])
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn break_glass_resets_a_password_and_revokes_the_sessions() {
    let pool = crate::support::operation_mutation_pool().await;
    let (member, disabled, deleting) = (
        Uuid::from_u128(0x573_216631),
        Uuid::from_u128(0x573_216632),
        Uuid::from_u128(0x573_216633),
    );
    insert_account(&pool, member, "reset-member", false).await;
    insert_account(&pool, disabled, "reset-paused", false).await;
    insert_account(&pool, deleting, "reset-leaving", false).await;
    sqlx::query("UPDATE users SET is_disabled=TRUE WHERE id=$1")
        .bind(disabled)
        .execute(&pool)
        .await
        .unwrap();
    let quiesced: bool = sqlx::query_scalar("SELECT northstar_user_quiesce_deletion($1,0)")
        .bind(deleting)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(quiesced);
    northstar_auth_postgres::users::create_api_session(&pool, member, 1)
        .await
        .unwrap();

    let password = northstar_auth_core::temporary_password(&northstar_auth_core::OsEntropy);
    let credentials = northstar_auth_core::hash_password(&password, true, 4_096, true).unwrap();
    for (username, expected) in [
        ("reset-nobody", BreakGlassPasswordReset::Missing),
        ("reset-leaving", BreakGlassPasswordReset::PendingDeletion),
        (
            "reset-paused",
            BreakGlassPasswordReset::Applied { disabled: true },
        ),
        (
            "reset-member",
            BreakGlassPasswordReset::Applied { disabled: false },
        ),
    ] {
        assert_eq!(
            reset_password_break_glass(&pool, username, &credentials)
                .await
                .unwrap(),
            expected,
            "{username}"
        );
    }
    let (verifier, generation, is_disabled, sessions): (String, i64, bool, i64) = sqlx::query_as(
        "SELECT account.password_hash,account.auth_generation,account.is_disabled,
                (SELECT count(*) FROM api_sessions session WHERE session.user_id=account.id)
           FROM users account WHERE account.id=$1",
    )
    .bind(member)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(northstar_auth_core::verify_password(&verifier, &password).unwrap());
    assert_eq!((generation, is_disabled, sessions), (1, false, 0));
    let audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log
          WHERE actor_id IS NULL AND action='operator.user.password.reset' AND target=ANY($1)",
    )
    .bind([member, disabled, deleting].map(|id| id.to_string()))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audits, 2, "only applied resets are audited");

    sqlx::query("DELETE FROM users WHERE id=ANY($1)")
        .bind([member, disabled, deleting])
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires the ordinary-role random schema and TEST_DATABASE_URL"]
async fn break_glass_promotes_only_an_enabled_account_and_revokes_its_sessions() {
    let pool = crate::support::operation_mutation_pool().await;
    let (member, disabled, deleting) = (
        Uuid::from_u128(0x573_216621),
        Uuid::from_u128(0x573_216622),
        Uuid::from_u128(0x573_216623),
    );
    insert_account(&pool, member, "glass-member", false).await;
    insert_account(&pool, disabled, "glass-paused", false).await;
    insert_account(&pool, deleting, "glass-leaving", false).await;
    sqlx::query("UPDATE users SET is_disabled=TRUE WHERE id=$1")
        .bind(disabled)
        .execute(&pool)
        .await
        .unwrap();
    let quiesced: bool = sqlx::query_scalar("SELECT northstar_user_quiesce_deletion($1,0)")
        .bind(deleting)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(quiesced);
    northstar_auth_postgres::users::create_api_session(&pool, member, 1)
        .await
        .unwrap();

    for (username, expected) in [
        ("glass-nobody", BreakGlassPromotion::Missing),
        ("glass-paused", BreakGlassPromotion::Disabled),
        ("glass-leaving", BreakGlassPromotion::PendingDeletion),
        ("glass-member", BreakGlassPromotion::Promoted),
        ("glass-member", BreakGlassPromotion::AlreadyAdministrator),
    ] {
        assert_eq!(
            promote_administrator_break_glass(&pool, username)
                .await
                .unwrap(),
            expected,
            "{username}"
        );
    }
    let (admin, generation, sessions): (bool, i64, i64) = sqlx::query_as(
        "SELECT account.is_admin,account.auth_generation,
                (SELECT count(*) FROM api_sessions session WHERE session.user_id=account.id)
           FROM users account WHERE account.id=$1",
    )
    .bind(member)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((admin, generation, sessions), (true, 1, 0));
    let audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log
          WHERE actor_id IS NULL AND action='operator.user.promote' AND target=$1",
    )
    .bind(member.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audits, 1, "only the applied promotion is audited");
    let untouched: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM users WHERE id=ANY($1) AND NOT is_admin AND auth_generation<=1",
    )
    .bind([disabled, deleting])
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(untouched, 2);

    sqlx::query("DELETE FROM users WHERE id=ANY($1)")
        .bind([member, disabled, deleting])
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
}
