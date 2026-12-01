//! C9-15: an exact consume retry returns its historical receipt, even after
//! a newer generation was consumed, without becoming current authority.

use super::super::*;

struct Consumer<'a> {
    pool: &'a PgPool,
    user_id: Uuid,
    canonical_account: &'a str,
}

impl Consumer<'_> {
    async fn bearer(&self) -> (i64, String) {
        let user = crate::users::find_user_by_id(self.pool, self.user_id)
            .await
            .unwrap()
            .unwrap();
        let token = crate::users::create_api_session(self.pool, self.user_id, 1)
            .await
            .unwrap();
        (user.auth_generation, token)
    }

    /// Prepare and seal a transfer, then consume it with `secret`.
    async fn complete(&self, digest: [u8; 32], secret: [u8; 32]) -> OmemoRecoveryTransfer {
        let (generation, token) = self.bearer().await;
        let transfer_id = Uuid::new_v4();
        assert!(matches!(
            prepare_omemo_recovery_transfer(
                self.pool,
                PrepareOmemoRecoveryRequest {
                    user_id: self.user_id,
                    canonical_account: self.canonical_account,
                    expected_auth_generation: generation,
                    presented_session: &token,
                    transfer_id,
                    source_device_id: 7,
                    poll_secret: &[digest[0]; 32],
                },
            )
            .await
            .unwrap(),
            PrepareOmemoRecovery::Prepared(_)
        ));
        assert!(matches!(
            seal_omemo_recovery_transfer(
                self.pool,
                self.user_id,
                generation,
                &token,
                transfer_id,
                &digest
            )
            .await
            .unwrap(),
            SealOmemoRecovery::Sealed(_)
        ));
        let ConsumeOmemoRecovery::Consumed(consumed) =
            self.consume(transfer_id, digest, secret).await
        else {
            panic!("the sealed transfer was not consumed")
        };
        consumed
    }

    async fn consume(
        &self,
        transfer_id: Uuid,
        digest: [u8; 32],
        secret: [u8; 32],
    ) -> ConsumeOmemoRecovery {
        let (generation, token) = self.bearer().await;
        consume_omemo_recovery_transfer(
            self.pool,
            ConsumeOmemoRecoveryRequest {
                user_id: self.user_id,
                canonical_account: self.canonical_account,
                expected_auth_generation: generation,
                presented_session: &token,
                transfer_id,
                consumer_secret: &secret,
                package_sha256: &digest,
            },
        )
        .await
        .unwrap()
    }
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL; exercises historical consume replay after a newer generation"]
async fn postgres_omemo_recovery_replays_a_superseded_consume_as_history() {
    let Some(url) = std::env::var("TEST_DATABASE_URL").ok() else {
        return;
    };
    let pool = PgPool::connect(&url).await.unwrap();
    northstar_postgres::MIGRATOR.run(&pool).await.unwrap();
    let username = format!("omemo-history-{}", Uuid::new_v4().simple());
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
    let canonical_account = format!("{}@localhost", user.username);
    let consumer = Consumer {
        pool: &pool,
        user_id: user.id,
        canonical_account: &canonical_account,
    };
    let (older_digest, older_secret) = ([1_u8; 32], [11_u8; 32]);
    let (newer_digest, newer_secret) = ([2_u8; 32], [12_u8; 32]);
    let older = consumer.complete(older_digest, older_secret).await;
    let newer = consumer.complete(newer_digest, newer_secret).await;
    assert!(newer.generation > older.generation);

    // The exact retry of the superseded consume returns its receipt under
    // the current bearer. It allocates no generation, keeps the newest
    // high-water mark and revokes nothing.
    let (generation_before, current_token) = consumer.bearer().await;
    let ConsumeOmemoRecovery::Replay(receipt) = consumption_for(
        &pool,
        user.id,
        &canonical_account,
        generation_before,
        &current_token,
        older.id,
        older_digest,
        older_secret,
    )
    .await
    else {
        panic!("the exact superseded consume must replay its receipt")
    };
    assert_eq!(
        (receipt.id, receipt.generation, receipt.state.as_str()),
        (older.id, older.generation, "consumed")
    );
    assert_eq!(
        receipt.consumed_auth_generation,
        older.consumed_auth_generation
    );
    let authority = omemo_recovery_authority(&pool, user.id).await.unwrap();
    assert_eq!(authority.latest_consumed_generation, newer.generation);
    assert_eq!(authority.latest_consumed_transfer_id, Some(newer.id));
    assert_eq!(authority.next_generation, newer.generation + 1);
    let user_after = crate::users::find_user_by_id(&pool, user.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(user_after.auth_generation, generation_before);
    let bearer_kept: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM api_sessions WHERE token_hash=$1)")
            .bind(northstar_auth_core::token_hash(&current_token))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(bearer_kept, "a replay must not revoke the current bearer");

    // Any other secret for the superseded transfer conflicts.
    assert_eq!(
        consumer.consume(older.id, older_digest, [13_u8; 32]).await,
        ConsumeOmemoRecovery::Conflict
    );
    assert!(matches!(
        consumer.consume(newer.id, newer_digest, newer_secret).await,
        ConsumeOmemoRecovery::Replay(_)
    ));

    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(user.id)
        .execute(&pool)
        .await
        .unwrap();
}

#[allow(clippy::too_many_arguments)]
async fn consumption_for(
    pool: &PgPool,
    user_id: Uuid,
    canonical_account: &str,
    expected_auth_generation: i64,
    presented_session: &str,
    transfer_id: Uuid,
    digest: [u8; 32],
    secret: [u8; 32],
) -> ConsumeOmemoRecovery {
    consume_omemo_recovery_transfer(
        pool,
        ConsumeOmemoRecoveryRequest {
            user_id,
            canonical_account,
            expected_auth_generation,
            presented_session,
            transfer_id,
            consumer_secret: &secret,
            package_sha256: &digest,
        },
    )
    .await
    .unwrap()
}
