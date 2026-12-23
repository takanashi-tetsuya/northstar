//! An administrator replaces the forgotten password of another account over REST.

use super::*;

const ROUTE: &str = "/api/v1/admin/users/{id}/password";
const NEW_PASSWORD: &str = "a-new-password-for-a-test";

async fn generation_and_verifier(pool: &PgPool, account: Uuid) -> (i64, String) {
    sqlx::query_as("SELECT auth_generation,password_hash FROM users WHERE id=$1")
        .bind(account)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn an_administrator_resets_the_password_of_another_account_only() {
    let (pool, store, actor, session) = fixture().await;
    let service =
        AccountAdminService::new(PostgresAccountAdminRepository::new(store, 4_096, false));
    let target_user = user(&pool, 5).await;
    northstar_auth_postgres::users::create_api_session(&pool, target_user, 1)
        .await
        .unwrap();
    let before = generation_and_verifier(&pool, target_user).await;

    let request = Request::new(&actor, &session, "POST", ROUTE, target_user.as_bytes());
    let response = committed(
        service
            .reset_password(request.admission(), target_user, NEW_PASSWORD)
            .await
            .unwrap(),
    );
    let (generation, verifier) = generation_and_verifier(&pool, target_user).await;
    assert_eq!(generation, before.0 + 1);
    assert!(northstar_auth_core::verify_password(&verifier, NEW_PASSWORD).unwrap());
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM api_sessions WHERE user_id=$1")
        .bind(target_user)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sessions, 0);
    let (kind, target): (String, String) =
        sqlx::query_as("SELECT kind,target FROM api_operation_journal WHERE id=$1")
            .bind(operation_id(&response))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(kind, "admin.user_session_cleanup");
    assert_eq!(
        target,
        format!("user:{target_user}:generation:{}", before.0)
    );
    let audit: Value = sqlx::query_scalar(
        "SELECT details FROM audit_log
          WHERE actor_id=$1 AND action='admin.user.password.change' AND target=$2",
    )
    .bind(actor)
    .bind(target_user.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audit["source"], "rest");
    assert!(!audit.to_string().contains(NEW_PASSWORD));

    // The exact retry replays the stored response and changes nothing again.
    assert!(matches!(
        service
            .reset_password(request.admission(), target_user, NEW_PASSWORD)
            .await
            .unwrap(),
        ApiMutationOutcome::Replay(_)
    ));
    assert_eq!(
        generation_and_verifier(&pool, target_user).await,
        (generation, verifier.clone())
    );

    // Refusals keep no reservation and change nothing.
    let own_before = generation_and_verifier(&pool, actor).await;
    let own = Request::new(&actor, &session, "POST", ROUTE, actor.as_bytes());
    let ApiMutationOutcome::Rejected(ApiMutationRejection::BadRequest(message)) = service
        .reset_password(own.admission(), actor, NEW_PASSWORD)
        .await
        .unwrap()
    else {
        panic!("an administrator session must not replace its own password")
    };
    assert_eq!(
        message,
        northstar_auth_postgres::users::PasswordResetError::SelfMutation.to_string()
    );
    assert_unretained(&pool, own.request_id).await;
    assert_eq!(generation_and_verifier(&pool, actor).await, own_before);

    let absent = Uuid::new_v4();
    let missing = Request::new(&actor, &session, "POST", ROUTE, absent.as_bytes());
    assert!(matches!(
        service
            .reset_password(missing.admission(), absent, NEW_PASSWORD)
            .await
            .unwrap(),
        ApiMutationOutcome::Rejected(ApiMutationRejection::BadRequest("user does not exist"))
    ));
    assert_unretained(&pool, missing.request_id).await;

    let plain = user(&pool, 0).await;
    let plain_session = northstar_auth_postgres::users::create_api_session(&pool, plain, 1)
        .await
        .unwrap();
    let unauthorized = Request::new(
        &plain,
        &plain_session,
        "POST",
        ROUTE,
        target_user.as_bytes(),
    );
    assert!(matches!(
        service
            .reset_password(unauthorized.admission(), target_user, NEW_PASSWORD)
            .await
            .unwrap(),
        ApiMutationOutcome::Rejected(ApiMutationRejection::Forbidden)
    ));
    assert_unretained(&pool, unauthorized.request_id).await;

    let quiesced: bool = sqlx::query_scalar("SELECT northstar_user_quiesce_deletion($1,$2)")
        .bind(target_user)
        .bind(generation)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(quiesced);
    let deleting = Request::new(&actor, &session, "POST", ROUTE, target_user.as_bytes());
    assert!(matches!(
        service
            .reset_password(deleting.admission(), target_user, NEW_PASSWORD)
            .await
            .unwrap(),
        ApiMutationOutcome::Rejected(ApiMutationRejection::Conflict(_))
    ));
    assert_unretained(&pool, deleting.request_id).await;
    assert_eq!(
        generation_and_verifier(&pool, target_user).await.1,
        verifier
    );
}
