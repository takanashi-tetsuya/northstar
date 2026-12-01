//! C9-13/C9-14: the source poll judges one database time, and an expired
//! transfer reads `expired` whether or not, and by whom, it was swept.

use super::super::*;

/// Insert a `preparing` transfer whose deadline passed `deadline_hours_ago`
/// hours ago, with the poll capability prepare issues for it (one day past
/// the deadline). Transfer deadlines are immutable, so an expired transfer
/// can only be written directly.
async fn insert_expired_transfer(
    pool: &PgPool,
    user_id: Uuid,
    canonical_account: &str,
    generation: i64,
    deadline_hours_ago: i32,
    poll_secret: &[u8; 32],
) -> Uuid {
    let transfer_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO omemo_recovery_transfers(\
             id,user_id,generation,source_device_id,state,created_at,expires_at) \
         VALUES($1,$2,$3,7,'preparing',\
                clock_timestamp()-make_interval(hours=>$4+1),\
                clock_timestamp()-make_interval(hours=>$4))",
    )
    .bind(transfer_id)
    .bind(user_id)
    .bind(generation)
    .bind(deadline_hours_ago)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO omemo_recovery_poll_capabilities(\
             transfer_id,user_id,secret_hash,created_at,expires_at) \
         SELECT id,user_id,$3,created_at,expires_at+INTERVAL '1 day' \
           FROM omemo_recovery_transfers WHERE id=$1 AND user_id=$2",
    )
    .bind(transfer_id)
    .bind(user_id)
    .bind(omemo_recovery_poll_secret_hash(canonical_account, transfer_id, poll_secret).as_slice())
    .execute(pool)
    .await
    .unwrap();
    transfer_id
}

async fn polled_state(pool: &PgPool, transfer_id: Uuid, poll_secret: &[u8; 32]) -> Option<String> {
    poll_omemo_recovery_transfer(pool, "localhost", transfer_id, poll_secret)
        .await
        .unwrap()
        .map(|status| status.state)
}

/// The state the authenticated transfer read reports.
async fn read_state(pool: &PgPool, user_id: Uuid, transfer_id: Uuid) -> String {
    let mut tx = pool.begin().await.unwrap();
    let transfer = omemo_recovery_transfer_in_tx(&mut tx, user_id, transfer_id)
        .await
        .unwrap()
        .unwrap();
    tx.rollback().await.unwrap();
    transfer.observed_state().to_owned()
}

/// Row versions of the transfer and its capability, to show a poll writes
/// nothing.
async fn row_versions(pool: &PgPool, transfer_id: Uuid) -> (String, Option<String>) {
    sqlx::query_as(
        "SELECT transfer.xmin::text,capability.xmin::text \
           FROM omemo_recovery_transfers transfer \
           LEFT JOIN omemo_recovery_poll_capabilities capability \
             ON capability.transfer_id=transfer.id \
          WHERE transfer.id=$1",
    )
    .bind(transfer_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Whether the capability still ends exactly one day after the transfer
/// deadline, the lifetime prepare issued.
async fn capability_keeps_deadline_lifetime(pool: &PgPool, transfer_id: Uuid) -> bool {
    sqlx::query_scalar(
        "SELECT capability.expires_at=transfer.expires_at+INTERVAL '1 day' \
           FROM omemo_recovery_poll_capabilities capability \
           JOIN omemo_recovery_transfers transfer ON transfer.id=capability.transfer_id \
          WHERE transfer.id=$1",
    )
    .bind(transfer_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL; exercises expiry projection across every sweeper"]
async fn postgres_omemo_recovery_expiry_reads_the_same_before_and_after_any_sweep() {
    let Some(url) = std::env::var("TEST_DATABASE_URL").ok() else {
        return;
    };
    let pool = PgPool::connect(&url).await.unwrap();
    northstar_postgres::MIGRATOR.run(&pool).await.unwrap();
    let username = format!("omemo-expiry-{}", Uuid::new_v4().simple());
    let user = crate::users::create_user(
        &pool,
        &username,
        "test password 123",
        false,
        false,
        4_096,
        false,
    )
    .await
    .unwrap();
    let token = crate::users::create_api_session(&pool, user.id, 1)
        .await
        .unwrap();
    let canonical_account = format!("{}@localhost", user.username);
    let secret = [5_u8; 32];

    // A capability past its own lifetime polls as unavailable, and the
    // janitor prunes it while expiring its transfer.
    let lapsed =
        insert_expired_transfer(&pool, user.id, &canonical_account, 1_001, 48, &secret).await;
    assert_eq!(polled_state(&pool, lapsed, &secret).await, None);
    cleanup_omemo_recovery_transfers(&pool, 10_000)
        .await
        .unwrap();
    assert_eq!(row_versions(&pool, lapsed).await.1, None);
    assert_eq!(read_state(&pool, user.id, lapsed).await, "expired");

    // Janitor: an unswept expired transfer reads expired, the poll writes
    // nothing, and the swept row still reads expired with the capability
    // lifetime unchanged.
    let swept =
        insert_expired_transfer(&pool, user.id, &canonical_account, 1_002, 1, &secret).await;
    let before = row_versions(&pool, swept).await;
    assert_eq!(
        polled_state(&pool, swept, &secret).await.as_deref(),
        Some("expired")
    );
    assert_eq!(row_versions(&pool, swept).await, before);
    cleanup_omemo_recovery_transfers(&pool, 10_000)
        .await
        .unwrap();
    assert_eq!(
        polled_state(&pool, swept, &secret).await.as_deref(),
        Some("expired")
    );
    assert_eq!(read_state(&pool, user.id, swept).await, "expired");
    assert!(capability_keeps_deadline_lifetime(&pool, swept).await);

    // Inline expiry by a mutation stores the same outcome.
    let sealed =
        insert_expired_transfer(&pool, user.id, &canonical_account, 1_003, 1, &secret).await;
    assert!(matches!(
        seal_omemo_recovery_transfer(
            &pool,
            user.id,
            user.auth_generation,
            &token,
            sealed,
            &[9_u8; 32],
        )
        .await
        .unwrap(),
        SealOmemoRecovery::Expired
    ));
    assert_eq!(
        polled_state(&pool, sealed, &secret).await.as_deref(),
        Some("expired")
    );
    assert_eq!(read_state(&pool, user.id, sealed).await, "expired");
    assert!(capability_keeps_deadline_lifetime(&pool, sealed).await);

    // Revoking a transfer that had already expired does not turn it into
    // an operator revocation.
    let late = insert_expired_transfer(&pool, user.id, &canonical_account, 1_004, 1, &secret).await;
    assert_eq!(
        revoke_omemo_recovery_transfer(&pool, user.id, user.auth_generation, &token, late)
            .await
            .unwrap(),
        RevokeOmemoRecovery::Revoked
    );
    assert_eq!(
        polled_state(&pool, late, &secret).await.as_deref(),
        Some("expired")
    );
    assert!(capability_keeps_deadline_lifetime(&pool, late).await);

    // Preparing the next transfer sweeps the expired one the same way.
    let replaced =
        insert_expired_transfer(&pool, user.id, &canonical_account, 1_005, 1, &secret).await;
    let live_secret = [6_u8; 32];
    let PrepareOmemoRecovery::Prepared(live) = prepare_omemo_recovery_transfer(
        &pool,
        PrepareOmemoRecoveryRequest {
            user_id: user.id,
            canonical_account: &canonical_account,
            expected_auth_generation: user.auth_generation,
            presented_session: &token,
            transfer_id: Uuid::new_v4(),
            source_device_id: 7,
            poll_secret: &live_secret,
        },
    )
    .await
    .unwrap() else {
        panic!("a transfer was not prepared after the expired one was swept")
    };
    assert_eq!(
        polled_state(&pool, replaced, &secret).await.as_deref(),
        Some("expired")
    );
    assert_eq!(read_state(&pool, user.id, replaced).await, "expired");

    // Only a revocation before the deadline reads revoked, and it shortens
    // the capability to one day after the revocation, well before one day
    // after the deadline.
    assert_eq!(
        polled_state(&pool, live.id, &live_secret).await.as_deref(),
        Some("preparing")
    );
    assert_eq!(
        revoke_omemo_recovery_transfer(&pool, user.id, user.auth_generation, &token, live.id)
            .await
            .unwrap(),
        RevokeOmemoRecovery::Revoked
    );
    assert_eq!(
        polled_state(&pool, live.id, &live_secret).await.as_deref(),
        Some("revoked")
    );
    assert_eq!(read_state(&pool, user.id, live.id).await, "revoked");
    let shortened: bool = sqlx::query_scalar(
        "SELECT capability.expires_at<=clock_timestamp()+INTERVAL '1 day' \
                AND capability.expires_at<transfer.expires_at+INTERVAL '1 day' \
           FROM omemo_recovery_poll_capabilities capability \
           JOIN omemo_recovery_transfers transfer ON transfer.id=capability.transfer_id \
          WHERE transfer.id=$1",
    )
    .bind(live.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(shortened);

    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(user.id)
        .execute(&pool)
        .await
        .unwrap();
}
