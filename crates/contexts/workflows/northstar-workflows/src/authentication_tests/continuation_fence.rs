//! Deviceless bound continuations recheck their account (C8-02).

use super::epoch_order::{epoch_pool, epoch_service};
use super::*;

async fn bump_generation(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar(
        "UPDATE users SET auth_generation=auth_generation+1 WHERE id=$1
         RETURNING auth_generation",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL; creates and removes a random isolated schema"]
async fn a_deviceless_binding_publication_rechecks_its_account() {
    let pool = epoch_pool().await;
    let username = format!("bindfence-{}", &Uuid::new_v4().simple().to_string()[..10]);
    let (user_id, admitted) =
        create_account(&pool, &username, "bindfence correct horse battery").await;
    let service = epoch_service(&pool);
    let binding = |connection_id: Uuid, auth_generation: i64, resource: &str| {
        CredentialCommitReceipt::new(
            None,
            None,
            Some(BindingPublication {
                connection_id,
                user_id,
                auth_generation,
                full_jid: format!("{username}@example.test/{resource}"),
                lease_seconds: 120,
            }),
        )
    };

    // Phase two finalized the binding; the password changes before the
    // transport-success publication.
    let stale = Uuid::new_v4();
    let stale_jid = format!("{username}@example.test/stale");
    reserve_test_live_session(&pool, stale, user_id, admitted, &stale_jid).await;
    let current = bump_generation(&pool, user_id).await;
    assert!(matches!(
        service
            .publish_credential_commit(&binding(stale, admitted, "stale"))
            .await,
        AuthenticationResult::ExpiredCredentials
    ));

    // A binding admitted under the current generation still publishes.
    let fresh = Uuid::new_v4();
    let fresh_jid = format!("{username}@example.test/fresh");
    reserve_test_live_session(&pool, fresh, user_id, current, &fresh_jid).await;
    assert!(matches!(
        service
            .publish_credential_commit(&binding(fresh, current, "fresh"))
            .await,
        AuthenticationResult::Authenticated(None)
    ));
    for connection_id in [stale, fresh] {
        assert!(
            northstar_session_postgres::capacity::release_live_session(&pool, connection_id)
                .await
                .unwrap()
        );
    }
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL; creates and removes a random isolated schema"]
async fn a_deviceless_inline_resume_publication_rechecks_its_account() {
    let pool = epoch_pool().await;
    let username = format!("resumefence-{}", &Uuid::new_v4().simple().to_string()[..10]);
    let (user_id, admitted) =
        create_account(&pool, &username, "resumefence correct horse battery").await;
    let service = epoch_service(&pool);
    let resumed = |auth_generation: i64| {
        CredentialCommitReceipt::resumed(
            None,
            None,
            AuthenticationFence {
                user_id,
                auth_generation,
            },
        )
    };

    assert!(matches!(
        service.publish_credential_commit(&resumed(admitted)).await,
        AuthenticationResult::Authenticated(None)
    ));
    let current = bump_generation(&pool, user_id).await;
    assert!(matches!(
        service.publish_credential_commit(&resumed(admitted)).await,
        AuthenticationResult::ExpiredCredentials
    ));
    // A disabled account refuses even its current generation.
    sqlx::query("UPDATE users SET is_disabled=true WHERE id=$1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        service.publish_credential_commit(&resumed(current)).await,
        AuthenticationResult::ExpiredCredentials
    ));
}
