//! C9-16: disabling and re-enabling keep an account's passkeys and unconsumed
//! OMEMO transfers; the explicit compromise revocation removes them together
//! with every session credential.

use super::*;

const ROUTE: &str = "/api/v1/admin/users/{id}/revoke_credentials";

struct Retained {
    live_transfer: Uuid,
    consumed_transfer: Uuid,
}

/// 32 bytes no other fixture uses, for columns with unique digests.
fn unique_digest() -> Vec<u8> {
    [*Uuid::new_v4().as_bytes(), *Uuid::new_v4().as_bytes()].concat()
}

/// Seed one of each credential the account keeps across routine changes.
async fn retained_credentials(pool: &PgPool, account: Uuid, generation: i64) -> Retained {
    for label in ["phone", "laptop"] {
        sqlx::query(
            "INSERT INTO webauthn_credentials(user_id,credential_id,credential,label)
             VALUES($1,$2,'{}'::JSONB,$3)",
        )
        .bind(account)
        .bind(unique_digest())
        .bind(label)
        .execute(pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO webauthn_challenges(user_id,auth_generation,kind,session_hash,state)
         VALUES($1,$2,'login',NULL,'{}'::JSONB)",
    )
    .bind(account)
    .bind(generation)
    .execute(pool)
    .await
    .unwrap();
    let consumed_transfer = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO omemo_recovery_transfers(
             id,user_id,generation,source_device_id,package_sha256,state,
             consumer_commitment,consumed_auth_generation,
             created_at,prepared_at,consumed_at,expires_at)
         VALUES($1,$2,2,7,$3,'consumed',$4,1,
                clock_timestamp()-INTERVAL '2 hours',clock_timestamp()-INTERVAL '2 hours',
                clock_timestamp()-INTERVAL '1 hour',clock_timestamp()+INTERVAL '1 day')",
    )
    .bind(consumed_transfer)
    .bind(account)
    .bind(unique_digest())
    .bind(unique_digest())
    .execute(pool)
    .await
    .unwrap();
    let live_transfer = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO omemo_recovery_transfers(id,user_id,generation,source_device_id,state,expires_at)
         VALUES($1,$2,3,7,'preparing',clock_timestamp()+INTERVAL '1 day')",
    )
    .bind(live_transfer)
    .bind(account)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO omemo_recovery_poll_capabilities(transfer_id,user_id,secret_hash,expires_at)
         SELECT id,user_id,$3,expires_at+INTERVAL '1 day'
           FROM omemo_recovery_transfers WHERE id=$1 AND user_id=$2",
    )
    .bind(live_transfer)
    .bind(account)
    .bind(unique_digest())
    .execute(pool)
    .await
    .unwrap();
    Retained {
        live_transfer,
        consumed_transfer,
    }
}

/// Seed the session credentials a revocation ends: an API bearer, a FAST
/// token and a resumable stream at `generation`. Returns the FAST token and
/// stream ids.
async fn session_credentials(pool: &PgPool, account: Uuid, generation: i64) -> (Uuid, Uuid) {
    northstar_auth_postgres::users::create_api_session(pool, account, 1)
        .await
        .unwrap();
    let fast_token = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO fast_tokens
         (id,user_id,device_id,mechanism,channel_binding,slot,derivation_nonce,token_hash,
          expires_at,auth_generation,strong_auth_at,chain_expires_at)
         VALUES($1,$2,$3,'HT-SHA-256-NONE','none','current',$4,$5,
                NOW()+INTERVAL '1 day',$6,NOW(),NOW()+INTERVAL '1 day')",
    )
    .bind(fast_token)
    .bind(account)
    .bind(Uuid::new_v4())
    .bind(unique_digest())
    .bind(unique_digest())
    .bind(generation)
    .execute(pool)
    .await
    .unwrap();
    let stream = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO sm_resume_sessions
         (id,token_hash,user_id,auth_generation,full_jid,resource,connection_id,
          resume_timeout_seconds,peer_ip,live_lease_until,expires_at,resumable)
         VALUES($1,$2,$3,$4,$5,'phone',$6,300,'127.0.0.1',
                NOW()+INTERVAL '5 minutes',NOW()+INTERVAL '5 minutes',TRUE)",
    )
    .bind(stream)
    .bind(unique_digest())
    .bind(account)
    .bind(generation)
    .bind(format!(
        "account-target-{}@accounts.test/phone",
        account.simple()
    ))
    .bind(Uuid::new_v4())
    .execute(pool)
    .await
    .unwrap();
    (fast_token, stream)
}

/// (passkeys, pending passkey ceremonies, state of the live transfer, whether
/// its capability still ends one day after its deadline).
async fn retained_state(pool: &PgPool, account: Uuid, live: Uuid) -> (i64, i64, String, bool) {
    sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM webauthn_credentials WHERE user_id=$1),
                (SELECT COUNT(*) FROM webauthn_challenges WHERE user_id=$1),
                transfer.state::TEXT,
                capability.expires_at=transfer.expires_at+INTERVAL '1 day'
           FROM omemo_recovery_transfers transfer
           JOIN omemo_recovery_poll_capabilities capability
             ON capability.transfer_id=transfer.id
          WHERE transfer.id=$2",
    )
    .bind(account)
    .bind(live)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn compromise_revocation_removes_credentials_that_routine_changes_keep() {
    let (pool, store, actor, session) = fixture().await;
    let service =
        AccountAdminService::new(PostgresAccountAdminRepository::new(store, 4_096, false));
    let target_user = user(&pool, 5).await;
    let retained = retained_credentials(&pool, target_user, 5).await;

    // Disabling blocks use and re-enabling restores it; neither removes a
    // passkey or touches an unconsumed transfer.
    for disabled in [true, false] {
        let request = Request::new(
            &actor,
            &session,
            "PATCH",
            "/api/v1/admin/users/{id}",
            target_user.as_bytes(),
        );
        let patch = UserStatusPatch {
            disabled: Some(disabled),
            admin: None,
        };
        assert!(matches!(
            service
                .update_user(request.admission(), target_user, patch)
                .await
                .unwrap(),
            ApiMutationOutcome::Committed(_)
        ));
        assert_eq!(
            retained_state(&pool, target_user, retained.live_transfer).await,
            (2, 1, "preparing".to_owned(), true)
        );
    }
    let before: (i64, String) =
        sqlx::query_as("SELECT auth_generation,password_hash FROM users WHERE id=$1")
            .bind(target_user)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(before.0, 7);
    let (fast_token, stream) = session_credentials(&pool, target_user, 7).await;

    // The revocation ends every session credential, removes the passkeys and
    // pending ceremonies, and revokes the unconsumed transfer.
    let request = Request::new(&actor, &session, "POST", ROUTE, target_user.as_bytes());
    let response = committed(
        service
            .revoke_compromised_credentials(request.admission(), target_user)
            .await
            .unwrap(),
    );
    let id = operation_id(&response);
    let row = sqlx::query("SELECT kind,target,payload FROM api_operation_journal WHERE id=$1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(row.get::<String, _>("kind"), "admin.user_session_cleanup");
    assert_eq!(
        row.get::<String, _>("target"),
        format!("user:{target_user}:generation:7")
    );
    assert_eq!(
        row.get::<Value, _>("payload"),
        json!({"user_id":target_user,"auth_generation":7})
    );
    let after: (i64, String, bool, bool) = sqlx::query_as(
        "SELECT auth_generation,password_hash,is_disabled,is_admin FROM users WHERE id=$1",
    )
    .bind(target_user)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(after, (8, before.1.clone(), false, false));
    let sessions_ended: (bool, bool, bool) = sqlx::query_as(
        "SELECT NOT EXISTS(SELECT 1 FROM api_sessions WHERE user_id=$1),
                (SELECT revoked_at IS NOT NULL FROM fast_tokens WHERE id=$2),
                (SELECT NOT resumable FROM sm_resume_sessions WHERE id=$3)",
    )
    .bind(target_user)
    .bind(fast_token)
    .bind(stream)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(sessions_ended, (true, true, true));
    let (passkeys, ceremonies, state, deadline_lifetime) =
        retained_state(&pool, target_user, retained.live_transfer).await;
    assert_eq!(
        (passkeys, ceremonies, state.as_str(), deadline_lifetime),
        (0, 0, "revoked", false)
    );
    // Revoked before its deadline, the transfer reads revoked, and its poll
    // capability lasts at most one more day.
    let revoked_early: bool = sqlx::query_scalar(
        "SELECT transfer.revoked_at<transfer.expires_at
                AND capability.expires_at<=clock_timestamp()+INTERVAL '24 hours'
           FROM omemo_recovery_transfers transfer
           JOIN omemo_recovery_poll_capabilities capability
             ON capability.transfer_id=transfer.id
          WHERE transfer.id=$1",
    )
    .bind(retained.live_transfer)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(revoked_early);
    assert_eq!(
        sqlx::query_scalar::<_, String>(
            "SELECT state::TEXT FROM omemo_recovery_transfers WHERE id=$1"
        )
        .bind(retained.consumed_transfer)
        .fetch_one(&pool)
        .await
        .unwrap(),
        "consumed"
    );
    assert_eq!(
        sqlx::query_scalar::<_, Value>(
            "SELECT details FROM audit_log
              WHERE action='admin.user.credentials.revoke' AND target=$1"
        )
        .bind(target_user.to_string())
        .fetch_one(&pool)
        .await
        .unwrap(),
        json!({"passkeys":2,"omemo_transfers":1,"source":"rest"})
    );

    // The exact retry replays the stored response and revokes nothing again.
    let ApiMutationOutcome::Replay(replay) = service
        .revoke_compromised_credentials(request.admission(), target_user)
        .await
        .unwrap()
    else {
        panic!("the revocation must replay")
    };
    assert_eq!(
        (replay.status, replay.headers, replay.body),
        (response.status, response.headers, response.body)
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT auth_generation FROM users WHERE id=$1")
            .bind(target_user)
            .fetch_one(&pool)
            .await
            .unwrap(),
        8
    );

    // Refusals keep no reservation and change nothing.
    let own = Request::new(&actor, &session, "POST", ROUTE, actor.as_bytes());
    let ApiMutationOutcome::Rejected(ApiMutationRejection::BadRequest(message)) = service
        .revoke_compromised_credentials(own.admission(), actor)
        .await
        .unwrap()
    else {
        panic!("an administrator must not revoke its own credentials")
    };
    assert_eq!(
        message,
        northstar_auth_postgres::users::CompromiseRevocationError::SelfMutation.to_string()
    );
    assert_unretained(&pool, own.request_id).await;
    let absent = Uuid::new_v4();
    let missing = Request::new(&actor, &session, "POST", ROUTE, absent.as_bytes());
    assert!(matches!(
        service
            .revoke_compromised_credentials(missing.admission(), absent)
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
            .revoke_compromised_credentials(unauthorized.admission(), target_user)
            .await
            .unwrap(),
        ApiMutationOutcome::Rejected(ApiMutationRejection::Forbidden)
    ));
    assert_unretained(&pool, unauthorized.request_id).await;
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT auth_generation FROM users WHERE id=$1")
            .bind(target_user)
            .fetch_one(&pool)
            .await
            .unwrap(),
        8
    );
}
