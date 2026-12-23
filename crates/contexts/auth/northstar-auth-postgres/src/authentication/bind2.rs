//! Bind 2 archive-boundary reads under the authentication fence. The
//! stream reads them after the binding commits, so the metadata it reports
//! is never older than the binding (C8-13).

use super::*;

impl<E: AuthenticationEffects> PostgresAuthenticationRepository<E> {
    pub async fn bind2_archive_boundaries_with_hook<F, Fut>(
        &self,
        user_id: Uuid,
        expected_auth_generation: i64,
        after_account_locked: F,
    ) -> AuthenticationResult<(Option<ArchiveBoundary>, Option<ArchiveBoundary>)>
    where
        F: FnOnce(AuthenticationFence) -> Fut,
        Fut: Future<Output = ()>,
    {
        let mut connection = match self.pool.acquire().await {
            Ok(connection) => connection,
            Err(error) => return AuthenticationResult::BackendFailure(error.into()),
        };
        // A cancelled SQLx BEGIN can leave a server-side transaction that the
        // pool does not track. Close the connection on cancellation, and reset
        // any transaction left by an earlier borrower before starting ours.
        // PostgreSQL accepts a nested BEGIN with only a warning, so a plain
        // BEGIN here could silently retain READ COMMITTED isolation.
        connection.close_on_drop();
        let (result, clean) = async {
            // A lone ROLLBACK warns on every sign-in, because normally there is
            // nothing to reset; paired with BEGIN it only warns when there is.
            // BEGIN fails in an aborted transaction, which the second ROLLBACK
            // still ends.
            if sqlx::raw_sql("BEGIN; ROLLBACK")
                .execute(&mut *connection)
                .await
                .is_err()
            {
                if let Err(error) = sqlx::query("ROLLBACK").execute(&mut *connection).await {
                    return (AuthenticationResult::BackendFailure(error.into()), false);
                }
            }
            let mut transaction = match connection
                .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ")
                .await
            {
                Ok(transaction) => transaction,
                Err(error) => return (AuthenticationResult::BackendFailure(error.into()), false),
            };
            let state = sqlx::query(
                "SELECT locked.auth_generation,locked.is_disabled,current_setting('transaction_isolation') AS isolation
                   FROM northstar_lock_user_rows_share(ARRAY[$1::uuid]) locked",
            )
            .bind(user_id)
            .fetch_optional(&mut *transaction)
            .await;
            let row = match state {
                Ok(Some(row)) => row,
                Ok(None) => {
                    return match transaction.rollback().await {
                        Ok(()) => (AuthenticationResult::StaleGeneration, true),
                        Err(error) => (AuthenticationResult::BackendFailure(error.into()), false),
                    };
                }
                Err(error) => return (AuthenticationResult::BackendFailure(error.into()), false),
            };
            let isolation = match row.try_get::<String, _>("isolation") {
                Ok(value) => value,
                Err(error) => return (AuthenticationResult::BackendFailure(error.into()), false),
            };
            if isolation != "repeatable read" {
                return (
                    AuthenticationResult::BackendFailure(anyhow::anyhow!(
                        "Bind 2 archive metadata read did not enter repeatable read isolation"
                    )),
                    false,
                );
            }
            let auth_generation = match row.try_get::<i64, _>("auth_generation") {
                Ok(value) => value,
                Err(error) => return (AuthenticationResult::BackendFailure(error.into()), false),
            };
            let is_disabled = match row.try_get::<bool, _>("is_disabled") {
                Ok(value) => value,
                Err(error) => return (AuthenticationResult::BackendFailure(error.into()), false),
            };
            if is_disabled || auth_generation != expected_auth_generation {
                return match transaction.rollback().await {
                    Ok(()) if is_disabled => (AuthenticationResult::Disabled, true),
                    Ok(()) => (AuthenticationResult::StaleGeneration, true),
                    Err(error) => (AuthenticationResult::BackendFailure(error.into()), false),
                };
            }
            after_account_locked(AuthenticationFence {
                user_id,
                auth_generation,
            })
            .await;
            let boundaries = match self.effects.archive_boundaries_visible(
                &mut transaction,
                user_id,
            )
            .await
            {
                Ok(boundaries) => boundaries,
                Err(error) => return (AuthenticationResult::BackendFailure(error), false),
            };
            match transaction.commit().await {
                Ok(()) => (AuthenticationResult::Authenticated(boundaries), true),
                Err(error) => (AuthenticationResult::BackendFailure(error.into()), false),
            }
        }
        .await;
        if clean {
            connection.return_to_pool().await;
        }
        result
    }
}
