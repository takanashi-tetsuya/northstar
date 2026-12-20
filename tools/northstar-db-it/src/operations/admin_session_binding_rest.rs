//! Migration 0237 binds the remaining REST administrator capabilities to the
//! caller's own API session bearer: the invitation, moderation, runtime
//! setting and reconciliation capabilities through the 0236 helper, and the
//! account-status, credential-revocation and upload dead-letter capabilities,
//! which compared the session digest before, by hashing the bearer
//! themselves. Runtime can read every administrator's id, generation and
//! session digest, so these tests call the routines directly with the
//! arguments a compromised runtime could choose.

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::support::{fixture_bearer, issue_fixture_session};

/// One call of a migration 0237 capability. Each answers differently when
/// the binding refuses than when it admits the actor, so `admitted` can tell
/// the two apart without changing anything the next call depends on.
#[derive(Clone, Copy, Debug)]
enum Capability {
    InvitationCreate,
    InvitationRevoke(Uuid),
    Moderation,
    RuntimeSetting,
    OperationReconcile(Uuid),
    TargetReconcile(Uuid),
    AccountStatus(Uuid),
    CredentialRevocation(Uuid),
    UploadRetry,
}

/// The capabilities an admitted call leaves callable again. Credential
/// revocation and the upload retry are checked on their own.
fn repeatable(operation: Uuid, target: Uuid, member: Uuid, invitation: Uuid) -> [Capability; 7] {
    [
        Capability::InvitationCreate,
        Capability::InvitationRevoke(invitation),
        Capability::Moderation,
        Capability::RuntimeSetting,
        Capability::OperationReconcile(operation),
        Capability::TargetReconcile(target),
        Capability::AccountStatus(member),
    ]
}

async fn account(pool: &PgPool, prefix: &str, admin: bool) -> (Uuid, i64) {
    let id = Uuid::new_v4();
    let generation = sqlx::query_scalar(
        "INSERT INTO users(id,username,password_hash,is_admin,is_disabled)
         VALUES($1,$2,'test-only',$3,FALSE) RETURNING auth_generation",
    )
    .bind(id)
    .bind(format!("{prefix}-{}", &id.simple().to_string()[..12]))
    .bind(admin)
    .fetch_one(pool)
    .await
    .unwrap();
    issue_fixture_session(pool, id).await;
    (id, generation)
}

/// A pending target of `operation`, written as the owning fixture role.
async fn target(pool: &PgPool, operation: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO api_operation_targets(id,operation_id,target_key,ordinal,deadline_at)
         VALUES($1,$2,'binding-target',0,clock_timestamp()+interval '1 hour')",
    )
    .bind(id)
    .bind(operation)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn admitted(
    connection: &mut PgConnection,
    capability: Capability,
    actor: Uuid,
    generation: i64,
    bearer: Option<&str>,
) -> bool {
    match capability {
        Capability::InvitationCreate => sqlx::query_scalar::<_, bool>(
            "SELECT northstar_invitation_create($1,$2,$3,'binding',1,1,NULL,$4)",
        )
        .bind(actor)
        .bind(Uuid::new_v4())
        .bind(Uuid::new_v4().as_bytes().repeat(2))
        .bind(bearer)
        .fetch_one(&mut *connection)
        .await
        .unwrap(),
        // A refused revocation answers NULL; an admitted one names an outcome.
        Capability::InvitationRevoke(invitation) => sqlx::query_scalar::<_, Option<String>>(
            "SELECT northstar_invitation_revoke($1,$2,NULL,$3)",
        )
        .bind(actor)
        .bind(invitation)
        .bind(bearer)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
        .is_some(),
        // A refused update returns no row; an admitted one on a missing
        // record answers not_found.
        Capability::Moderation => sqlx::query_scalar::<_, String>(
            "SELECT outcome FROM northstar_abuse_moderation_update(
                 'report',$1,$2,'reviewing','',NULL,$3)",
        )
        .bind(Uuid::new_v4())
        .bind(actor)
        .bind(bearer)
        .fetch_optional(&mut *connection)
        .await
        .unwrap()
        .is_some(),
        Capability::RuntimeSetting => sqlx::query_scalar::<_, Option<bool>>(
            "SELECT northstar_admin_runtime_setting_set($1,$2,'island_mode',FALSE,NULL,'rest',$3)",
        )
        .bind(actor)
        .bind(generation)
        .bind(bearer)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
            == Some(true),
        // The operation is pending: a refused reconciler sees not_found, an
        // admitted one not_indeterminate.
        Capability::OperationReconcile(operation) => {
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT northstar_api_operation_reconcile($1,$2,$3,TRUE,NULL,NULL,$4)",
            )
            .bind(operation)
            .bind(actor)
            .bind(generation)
            .bind(bearer)
            .fetch_one(&mut *connection)
            .await
            .unwrap()
            .as_deref()
                == Some("not_indeterminate")
        }
        Capability::TargetReconcile(target) => {
            sqlx::query_scalar::<_, String>(
                "SELECT outcome FROM northstar_api_operation_target_reconcile(
                 $1,$2,$3,TRUE,NULL,NULL,$4)",
            )
            .bind(target)
            .bind(actor)
            .bind(generation)
            .bind(bearer)
            .fetch_one(&mut *connection)
            .await
            .unwrap()
                == "not_indeterminate"
        }
        // Re-enabling an enabled member changes nothing but answers its
        // generation; -2 is the refusal.
        Capability::AccountStatus(member) => {
            sqlx::query_scalar::<_, i64>(
                "SELECT northstar_user_set_status_api($1,$2,$3,$4,FALSE,NULL)",
            )
            .bind(actor)
            .bind(generation)
            .bind(bearer)
            .bind(member)
            .fetch_one(&mut *connection)
            .await
            .unwrap()
                >= 0
        }
        Capability::CredentialRevocation(victim) => {
            sqlx::query_scalar::<_, i64>(
                "SELECT northstar_user_revoke_compromised_credentials_api($1,$2,$3,$4)",
            )
            .bind(actor)
            .bind(generation)
            .bind(bearer)
            .bind(victim)
            .fetch_one(&mut *connection)
            .await
            .unwrap()
                >= 0
        }
        // No such dead letter: an admitted administrator learns only that it
        // is unavailable.
        Capability::UploadRetry => {
            let outcome: String = sqlx::query_scalar(
                "SELECT northstar_upload_retry_dead_letter($1,$2,$3,'storage_job',$4,NULL,$5)",
            )
            .bind(actor)
            .bind(generation)
            .bind(bearer)
            .bind(i64::MAX)
            .bind(Uuid::new_v4())
            .fetch_one(&mut *connection)
            .await
            .unwrap();
            assert!(
                matches!(outcome.as_str(), "unavailable" | "unauthorized"),
                "{outcome}"
            );
            outcome == "unavailable"
        }
    }
}

async fn stored_digest_hex(connection: &mut PgConnection, user: Uuid) -> String {
    sqlx::query_scalar("SELECT encode(token_hash,'hex') FROM api_sessions WHERE user_id=$1 LIMIT 1")
        .bind(user)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn wait_for_ungranted(connection: &mut PgConnection) -> bool {
    for _ in 0..100 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_locks
                            WHERE locktype='transactionid' AND NOT granted)",
        )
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
async fn remaining_rest_admin_capabilities_refuse_a_forged_foreign_or_expired_bearer() {
    let pool = crate::support::operation_mutation_pool().await;
    let (admin, generation) = account(&pool, "rest-binding-admin", true).await;
    let (other_admin, other_generation) = account(&pool, "rest-binding-other", true).await;
    let (member, member_generation) = account(&pool, "rest-binding-member", false).await;
    let (expired, expired_generation) = account(&pool, "rest-binding-expired", true).await;
    let (disabled, disabled_generation) = account(&pool, "rest-binding-disabled", true).await;
    let (victim, _) = account(&pool, "rest-binding-victim", false).await;
    sqlx::query(
        "UPDATE api_sessions SET expires_at=clock_timestamp()-interval '1 second' WHERE user_id=$1",
    )
    .bind(expired)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE users SET is_disabled=TRUE WHERE id=$1")
        .bind(disabled)
        .execute(&pool)
        .await
        .unwrap();
    let operation = super::api_operation_capabilities::enqueue(&pool, admin).await;
    let pending_target = target(&pool, operation).await;
    let mut connection = pool.acquire().await.unwrap();
    let invitation = Uuid::new_v4();
    let created: bool = sqlx::query_scalar(
        "SELECT northstar_invitation_create($1,$2,$3,'binding revoke',1,1,NULL,$4)",
    )
    .bind(admin)
    .bind(invitation)
    .bind(invitation.as_bytes().repeat(2))
    .bind(fixture_bearer(admin))
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert!(created);

    let forged = "A".repeat(64);
    let digest = stored_digest_hex(&mut connection, admin).await;
    assert_eq!(digest.len(), 64);
    let short = fixture_bearer(admin)[..63].to_owned();
    let other_bearer = fixture_bearer(other_admin);
    let mut capabilities = repeatable(operation, pending_target, member, invitation).to_vec();
    capabilities.extend([
        Capability::CredentialRevocation(victim),
        Capability::UploadRetry,
    ]);
    for capability in capabilities {
        // Malformed, made-up and digest bearers, and another administrator's
        // live bearer, do not act for this administrator.
        for bearer in [
            None,
            Some(short.as_str()),
            Some(forged.as_str()),
            Some(digest.as_str()),
            Some(other_bearer.as_str()),
        ] {
            assert!(
                !admitted(&mut connection, capability, admin, generation, bearer).await,
                "{capability:?} {bearer:?}"
            );
        }
        // This administrator's bearer does not act for the other one.
        assert!(
            !admitted(
                &mut connection,
                capability,
                other_admin,
                other_generation,
                Some(&fixture_bearer(admin))
            )
            .await,
            "{capability:?} crossed"
        );
        // A member's own live bearer, an expired session and a disabled
        // administrator's live session are refused.
        for (actor, actor_generation) in [
            (member, member_generation),
            (expired, expired_generation),
            (disabled, disabled_generation),
        ] {
            assert!(
                !admitted(
                    &mut connection,
                    capability,
                    actor,
                    actor_generation,
                    Some(&fixture_bearer(actor))
                )
                .await,
                "{capability:?} {actor}"
            );
        }
    }
    // Nothing above revoked the invitation or the victim's session.
    let victim_sessions: i64 =
        sqlx::query_scalar("SELECT count(*) FROM api_sessions WHERE user_id=$1")
            .bind(victim)
            .fetch_one(&mut *connection)
            .await
            .unwrap();
    assert_eq!(victim_sessions, 1);

    // The administrator's own live bearer passes every capability.
    for capability in repeatable(operation, pending_target, member, invitation) {
        assert!(
            admitted(
                &mut connection,
                capability,
                admin,
                generation,
                Some(&fixture_bearer(admin))
            )
            .await,
            "{capability:?}"
        );
    }
    assert!(
        admitted(
            &mut connection,
            Capability::UploadRetry,
            admin,
            generation,
            Some(&fixture_bearer(admin))
        )
        .await
    );
    assert!(
        admitted(
            &mut connection,
            Capability::CredentialRevocation(victim),
            admin,
            generation,
            Some(&fixture_bearer(admin))
        )
        .await
    );
    let revoked: Option<bool> =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM invitation_tokens WHERE id=$1")
            .bind(invitation)
            .fetch_optional(&mut *connection)
            .await
            .unwrap();
    assert_eq!(revoked, Some(true));
}

/// Both binding styles hold the administrator's session until commit: a
/// logout that starts after the capability waits for it, and one already in
/// progress makes the capability wait and then refuse.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn concurrent_logout_waits_for_or_refuses_the_remaining_rest_capabilities() {
    let pool = crate::support::operation_mutation_pool().await;
    let (admin, generation) = account(&pool, "rest-binding-race", true).await;
    let digest = northstar_auth_core::api_session::BearerDigest::of(&fixture_bearer(admin))
        .as_bytes()
        .to_vec();
    let mut probe = pool.acquire().await.unwrap();
    for capability in [Capability::UploadRetry, Capability::RuntimeSetting] {
        // 1. The capability first: the logout waits for its session lock.
        let mut first = pool.begin().await.unwrap();
        assert!(
            admitted(
                &mut first,
                capability,
                admin,
                generation,
                Some(&fixture_bearer(admin))
            )
            .await,
            "{capability:?}"
        );
        let logout_pool = pool.clone();
        let logout_digest = digest.clone();
        let logout = tokio::spawn(async move {
            let mut tx = logout_pool.begin().await.unwrap();
            let ended: bool = sqlx::query_scalar("SELECT northstar_api_session_logout($1,$2)")
                .bind(logout_digest)
                .bind(Uuid::new_v4())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            ended
        });
        assert!(
            wait_for_ungranted(&mut probe).await,
            "the logout never waited for {capability:?}"
        );
        first.commit().await.unwrap();
        assert!(logout.await.unwrap());
        assert!(
            !admitted(
                &mut probe,
                capability,
                admin,
                generation,
                Some(&fixture_bearer(admin))
            )
            .await,
            "{capability:?} after logout"
        );

        // 2. A logout in progress: the capability waits, then refuses.
        issue_fixture_session(&mut *probe, admin).await;
        let mut revoking = pool.begin().await.unwrap();
        assert!(
            sqlx::query_scalar::<_, bool>("SELECT northstar_api_session_logout($1,$2)")
                .bind(&digest)
                .bind(Uuid::new_v4())
                .fetch_one(&mut *revoking)
                .await
                .unwrap()
        );
        let waiting_pool = pool.clone();
        let waiting = tokio::spawn(async move {
            let mut tx = waiting_pool.begin().await.unwrap();
            let admitted = admitted(
                &mut tx,
                capability,
                admin,
                generation,
                Some(&fixture_bearer(admin)),
            )
            .await;
            tx.rollback().await.unwrap();
            admitted
        });
        assert!(
            wait_for_ungranted(&mut probe).await,
            "{capability:?} never waited for the uncommitted logout"
        );
        revoking.commit().await.unwrap();
        assert!(!waiting.await.unwrap(), "{capability:?}");
        issue_fixture_session(&mut *probe, admin).await;
    }
}
