use super::*;

#[test]
fn consumer_commitment_matches_browser_vector() {
    let transfer_id = Uuid::parse_str("018f47bb-2f50-7cc3-9a8c-bf68c988c131").unwrap();
    let commitment =
        omemo_recovery_consumer_commitment("alice@example.org", transfer_id, &[0x5a_u8; 32]);
    assert_eq!(
        commitment
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
        "4b5b22fa2705912b121f4f33c0b2633552f051d9bd1fb3980c8a4b5a6c7c85a3"
    );
}

#[test]
fn migration_keeps_secrets_out_and_fences_terminal_rows() {
    let migration = include_str!("../../../../../../migrations/0093_omemo_recovery_transfer.sql");
    assert!(migration.contains("package_sha256 BYTEA"));
    assert!(migration.contains("terminal OMEMO recovery transfer is immutable"));
    assert!(migration.contains("CREATE UNIQUE INDEX omemo_recovery_transfers_one_active_idx"));
    assert!(migration.contains("latest_consumed_generation BIGINT NOT NULL"));
    assert!(migration.contains("OMEMO recovery consumer fence is immutable"));
    assert!(migration.contains("omemo_recovery_poll_capabilities"));
    assert!(migration.contains("consumer_commitment BYTEA"));
    for forbidden_column in [
        "passphrase text",
        "private_key bytea",
        "derived_key bytea",
        "plaintext bytea",
        "consumer_secret bytea",
        "poll_secret bytea",
    ] {
        assert!(!migration.to_ascii_lowercase().contains(forbidden_column));
    }
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL; exercises one-time generation/seal/consume/replay fencing"]
async fn postgres_omemo_recovery_transfer_is_monotonic_and_single_consumer() {
    let Some(url) = std::env::var("TEST_DATABASE_URL").ok() else {
        return;
    };
    let pool = PgPool::connect(&url).await.unwrap();
    northstar_postgres::MIGRATOR.run(&pool).await.unwrap();
    let username = format!("omemo-recovery-{}", Uuid::new_v4().simple());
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
    let first_id = Uuid::new_v4();
    let canonical_account = format!("{}@localhost", user.username);
    let first_poll_secret = [3_u8; 32];
    let first = prepare_omemo_recovery_transfer(
        &pool,
        PrepareOmemoRecoveryRequest {
            user_id: user.id,
            canonical_account: &canonical_account,
            expected_auth_generation: user.auth_generation,
            presented_session: &token,
            transfer_id: first_id,
            source_device_id: 7,
            poll_secret: &first_poll_secret,
        },
    )
    .await
    .unwrap();
    let PrepareOmemoRecovery::Prepared(first) = first else {
        panic!("first transfer was not prepared")
    };
    assert_eq!(
        first.expires_at - first.created_at,
        northstar_time::Duration::days(7)
    );
    assert!(matches!(
        prepare_omemo_recovery_transfer(
            &pool,
            PrepareOmemoRecoveryRequest {
                user_id: user.id,
                canonical_account: &canonical_account,
                expected_auth_generation: user.auth_generation,
                presented_session: &token,
                transfer_id: first_id,
                source_device_id: 7,
                poll_secret: &first_poll_secret,
            },
        )
        .await
        .unwrap(),
        PrepareOmemoRecovery::Replay(_)
    ));
    let digest = [9_u8; 32];
    assert!(matches!(
        seal_omemo_recovery_transfer(
            &pool,
            user.id,
            user.auth_generation,
            &token,
            first_id,
            &digest,
        )
        .await
        .unwrap(),
        SealOmemoRecovery::Sealed(_)
    ));
    let consumer_secret = [7_u8; 32];
    let consumer_commitment =
        omemo_recovery_consumer_commitment(&canonical_account, first_id, &consumer_secret);
    assert!(matches!(
        consume_omemo_recovery_transfer(
            &pool,
            ConsumeOmemoRecoveryRequest {
                user_id: user.id,
                canonical_account: &canonical_account,
                expected_auth_generation: user.auth_generation,
                presented_session: &token,
                transfer_id: first_id,
                consumer_secret: &consumer_secret,
                package_sha256: &digest,
            },
        )
        .await
        .unwrap(),
        ConsumeOmemoRecovery::Consumed(_)
    ));
    let rotated = crate::users::find_user_by_id(&pool, user.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rotated.auth_generation, user.auth_generation + 1);
    let replay_token = crate::users::create_api_session(&pool, user.id, 1)
        .await
        .unwrap();
    assert!(matches!(
        consume_omemo_recovery_transfer(
            &pool,
            ConsumeOmemoRecoveryRequest {
                user_id: user.id,
                canonical_account: &canonical_account,
                expected_auth_generation: rotated.auth_generation,
                presented_session: &replay_token,
                transfer_id: first_id,
                consumer_secret: &consumer_secret,
                package_sha256: &digest,
            },
        )
        .await
        .unwrap(),
        ConsumeOmemoRecovery::Replay(_)
    ));
    let authority = omemo_recovery_authority(&pool, user.id).await.unwrap();
    assert_eq!(authority.latest_consumed_generation, first.generation);
    assert_eq!(authority.latest_consumed_transfer_id, Some(first_id));
    assert_eq!(
        authority.latest_consumer_commitment,
        Some(consumer_commitment)
    );
    assert_eq!(
        poll_omemo_recovery_transfer(&pool, "localhost", first_id, &first_poll_secret)
            .await
            .unwrap()
            .unwrap()
            .state,
        "consumed"
    );
    assert!(matches!(
        consume_omemo_recovery_transfer(
            &pool,
            ConsumeOmemoRecoveryRequest {
                user_id: user.id,
                canonical_account: &canonical_account,
                expected_auth_generation: rotated.auth_generation,
                presented_session: &replay_token,
                transfer_id: first_id,
                consumer_secret: &[8_u8; 32],
                package_sha256: &digest,
            },
        )
        .await
        .unwrap(),
        ConsumeOmemoRecovery::Conflict
    ));
    let second = prepare_omemo_recovery_transfer(
        &pool,
        PrepareOmemoRecoveryRequest {
            user_id: user.id,
            canonical_account: &canonical_account,
            expected_auth_generation: rotated.auth_generation,
            presented_session: &replay_token,
            transfer_id: Uuid::new_v4(),
            source_device_id: 7,
            poll_secret: &[4_u8; 32],
        },
    )
    .await
    .unwrap();
    let PrepareOmemoRecovery::Prepared(second) = second else {
        panic!("second transfer was not prepared")
    };
    assert_eq!(second.generation, first.generation + 1);
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(user.id)
        .execute(&pool)
        .await
        .unwrap();
}

mod expiry;
mod historical_replay;
