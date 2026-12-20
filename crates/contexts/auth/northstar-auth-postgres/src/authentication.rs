//! Credential reads and atomic SASL/FAST generation, token and binding fences.
use crate::effects::AuthenticationEffects;
use northstar_auth_application::authentication::*;
use northstar_auth_core as auth;
use sqlx::{Connection, PgPool, Row};
use std::{future::Future, sync::Arc};
use uuid::Uuid;
use zeroize::Zeroizing;

mod bind2;
mod epoch_publication;
mod fast_commit;

#[cfg(any(test, feature = "test-support"))]
pub use epoch_publication::stage_login_epoch_in_transaction;
pub use epoch_publication::stage_login_epoch_in_transaction_observed;

#[derive(Clone)]
pub struct PostgresAuthenticationRepository<E> {
    pool: PgPool,
    fast_token_secret: Arc<Zeroizing<Vec<u8>>>,
    effects: E,
    issuance: auth::IssuanceEntropy,
    issuer: crate::issuance::AuthIssuer,
}
impl<E> PostgresAuthenticationRepository<E> {
    pub fn new(pool: PgPool, fast_token_secret: Arc<Zeroizing<Vec<u8>>>, effects: E) -> Self {
        Self {
            pool,
            fast_token_secret,
            effects,
            issuance: auth::IssuanceEntropy::default(),
            issuer: crate::issuance::AuthIssuer::same_connection(),
        }
    }

    /// Issues the FAST and SCRAM upgrade grants (migration 0239) through
    /// `issuer`, in production the dedicated `northstar_auth` pool.
    pub fn with_auth_issuer(mut self, issuer: crate::issuance::AuthIssuer) -> Self {
        self.issuer = issuer;
        self
    }

    /// Draws the FAST tokens and login epoch stages this repository issues
    /// from `issuance` instead of the operating system (C8-17).
    pub fn with_issuance_entropy(mut self, issuance: auth::IssuanceEntropy) -> Self {
        self.issuance = issuance;
        self
    }
}
impl<E: AuthenticationEffects> PostgresAuthenticationRepository<E> {
    pub async fn authenticate_plain_with_hook<F, Fut>(
        &self,
        username: &str,
        password: &str,
        policy: AuthenticationPolicy,
        after_password_verified: F,
    ) -> AuthenticationResult<AuthenticatedAccount>
    where
        F: FnOnce(AuthenticationFence) -> Fut,
        Fut: Future<Output = ()>,
    {
        let prepared = match crate::users::prepare_login(
            &self.pool,
            username,
            password,
            policy.scram_iterations,
            policy.scram_sha1_enabled,
        )
        .await
        {
            Ok(Some(prepared)) => prepared,
            Ok(None) => return self.classify_unknown_username(username).await,
            Err(error) if auth::is_password_verifier_integrity_error(&error) => {
                // Keep the integrity fault observable to operators without
                // exposing a distinct SASL result for the affected account.
                // prepare_login has already paid the bounded dummy-Argon2
                // cost, so the wire result and gross work profile match an
                // ordinary credential failure.
                tracing::error!(
                    ?error,
                    "stored password verifier failed integrity validation"
                );
                return self.classify_unknown_username(username).await;
            }
            Err(error) => return AuthenticationResult::BackendFailure(error),
        };
        let fence = AuthenticationFence {
            user_id: prepared.user.id,
            auth_generation: prepared.user.auth_generation,
        };
        // Copy only session identity/status fields. Do not duplicate the
        // reusable Argon2 verifier held by PreparedLogin.
        let authenticated_user = sanitized_user(&prepared.user);
        after_password_verified(fence).await;
        let mut transaction = match self.pool.begin().await {
            Ok(transaction) => transaction,
            Err(error) => return AuthenticationResult::BackendFailure(error.into()),
        };
        match crate::users::apply_prepared_login_in_tx(&mut transaction, &self.issuer, prepared)
            .await
        {
            Ok(true) => {
                if let Err(error) = transaction.commit().await {
                    return AuthenticationResult::BackendFailure(error.into());
                }
                AuthenticationResult::Authenticated(authenticated_user)
            }
            Ok(false) => {
                let classification = self
                    .classify_exact_account_state_in_transaction(&mut transaction, fence)
                    .await;
                let rollback = transaction.rollback().await;
                match (classification, rollback) {
                    (AuthenticationResult::Authenticated(()), Ok(())) => {
                        AuthenticationResult::UnknownCredentials
                    }
                    (AuthenticationResult::UnknownCredentials, Ok(())) => {
                        AuthenticationResult::UnknownCredentials
                    }
                    (AuthenticationResult::Disabled, Ok(())) => AuthenticationResult::Disabled,
                    (AuthenticationResult::StaleGeneration, Ok(())) => {
                        AuthenticationResult::StaleGeneration
                    }
                    (AuthenticationResult::ExpiredCredentials, Ok(())) => {
                        AuthenticationResult::ExpiredCredentials
                    }
                    (AuthenticationResult::ReplayedCredentials, Ok(())) => {
                        AuthenticationResult::ReplayedCredentials
                    }
                    (AuthenticationResult::IntegrityFailure, Ok(())) => {
                        AuthenticationResult::IntegrityFailure
                    }
                    (AuthenticationResult::BackendFailure(error), Ok(())) => {
                        AuthenticationResult::BackendFailure(error)
                    }
                    (_, Err(error)) => AuthenticationResult::BackendFailure(error.into()),
                }
            }
            Err(error) => AuthenticationResult::BackendFailure(error),
        }
    }
    async fn classify_unknown_username<T>(&self, username: &str) -> AuthenticationResult<T> {
        let username = match auth::normalize_username(username) {
            Ok(username) => username,
            Err(_) => return AuthenticationResult::UnknownCredentials,
        };
        match sqlx::query("SELECT is_disabled FROM users WHERE username=$1")
            .bind(username)
            .fetch_optional(&self.pool)
            .await
        {
            Ok(Some(row)) => match row.try_get::<bool, _>("is_disabled") {
                Ok(true) => AuthenticationResult::Disabled,
                Ok(false) => AuthenticationResult::UnknownCredentials,
                Err(error) => AuthenticationResult::BackendFailure(error.into()),
            },
            Ok(None) => AuthenticationResult::UnknownCredentials,
            Err(error) => AuthenticationResult::BackendFailure(error.into()),
        }
    }
    async fn classify_exact_account_state_in_transaction(
        &self,
        transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        fence: AuthenticationFence,
    ) -> AuthenticationResult<()> {
        match sqlx::query("SELECT auth_generation,is_disabled FROM users WHERE id=$1")
            .bind(fence.user_id)
            .fetch_optional(&mut **transaction)
            .await
        {
            Ok(Some(row)) => {
                let auth_generation = match row.try_get::<i64, _>("auth_generation") {
                    Ok(value) => value,
                    Err(error) => return AuthenticationResult::BackendFailure(error.into()),
                };
                let is_disabled = match row.try_get::<bool, _>("is_disabled") {
                    Ok(value) => value,
                    Err(error) => return AuthenticationResult::BackendFailure(error.into()),
                };
                if is_disabled {
                    AuthenticationResult::Disabled
                } else if auth_generation != fence.auth_generation {
                    AuthenticationResult::StaleGeneration
                } else {
                    AuthenticationResult::Authenticated(())
                }
            }
            Ok(None) => AuthenticationResult::StaleGeneration,
            Err(error) => AuthenticationResult::BackendFailure(error.into()),
        }
    }
}
impl<E: AuthenticationEffects> AuthenticationRepository for PostgresAuthenticationRepository<E> {
    async fn scram_credentials(
        &self,
        username: &str,
        algorithm: auth::ScramAlgorithm,
    ) -> AuthenticationResult<ScramCredentialSet> {
        let query = match algorithm {
            auth::ScramAlgorithm::Sha256 => {
                "SELECT id,auth_generation,is_disabled,
                        scram_sha256_salt AS salt,
                        scram_sha256_iterations AS iterations,
                        scram_sha256_stored_key AS stored_key,
                        scram_sha256_server_key AS server_key
                   FROM users WHERE username=$1"
            }
            auth::ScramAlgorithm::Sha1 => {
                "SELECT id,auth_generation,is_disabled,
                        scram_sha1_salt AS salt,
                        scram_sha1_iterations AS iterations,
                        scram_sha1_stored_key AS stored_key,
                        scram_sha1_server_key AS server_key
                   FROM users WHERE username=$1"
            }
        };
        let row = match sqlx::query(query)
            .bind(username)
            .fetch_optional(&self.pool)
            .await
        {
            Ok(Some(row)) => row,
            Ok(None) => return AuthenticationResult::UnknownCredentials,
            Err(error) => return AuthenticationResult::BackendFailure(error.into()),
        };
        let disabled = match row.try_get::<bool, _>("is_disabled") {
            Ok(disabled) => disabled,
            Err(error) => return AuthenticationResult::BackendFailure(error.into()),
        };
        if disabled {
            return AuthenticationResult::Disabled;
        }
        let values = (
            row.try_get::<Option<Vec<u8>>, _>("salt")
                .map(|value| value.map(Zeroizing::new)),
            row.try_get::<Option<i32>, _>("iterations"),
            row.try_get::<Option<Vec<u8>>, _>("stored_key")
                .map(|value| value.map(Zeroizing::new)),
            row.try_get::<Option<Vec<u8>>, _>("server_key")
                .map(|value| value.map(Zeroizing::new)),
        );
        let (mut salt, iterations, mut stored_key, mut server_key) = match values {
            (Ok(Some(salt)), Ok(Some(iterations)), Ok(Some(stored_key)), Ok(Some(server_key))) => {
                (salt, iterations, stored_key, server_key)
            }
            (Ok(None), Ok(None), Ok(None), Ok(None)) => {
                return AuthenticationResult::UnknownCredentials;
            }
            (Err(error), _, _, _)
            | (_, Err(error), _, _)
            | (_, _, Err(error), _)
            | (_, _, _, Err(error)) => {
                return AuthenticationResult::BackendFailure(error.into());
            }
            _ => {
                return AuthenticationResult::BackendFailure(anyhow::anyhow!(
                    "stored SCRAM verifier is incomplete"
                ));
            }
        };
        let iterations = match u32::try_from(iterations) {
            Ok(iterations)
                if (auth::MIN_SCRAM_ITERATIONS..=auth::MAX_SCRAM_ITERATIONS)
                    .contains(&iterations)
                    && !salt.is_empty()
                    && stored_key.len() == algorithm.key_len()
                    && server_key.len() == algorithm.key_len() =>
            {
                iterations
            }
            _ => {
                return AuthenticationResult::BackendFailure(anyhow::anyhow!(
                    "stored SCRAM verifier is invalid"
                ));
            }
        };
        let fence = match (
            row.try_get::<Uuid, _>("id"),
            row.try_get::<i64, _>("auth_generation"),
        ) {
            (Ok(user_id), Ok(auth_generation)) => AuthenticationFence {
                user_id,
                auth_generation,
            },
            (Err(error), _) | (_, Err(error)) => {
                return AuthenticationResult::BackendFailure(error.into());
            }
        };
        AuthenticationResult::Authenticated(ScramCredentialSet::from_verifier(
            fence,
            std::mem::take(&mut *salt),
            iterations,
            std::mem::take(&mut *stored_key),
            std::mem::take(&mut *server_key),
        ))
    }
    async fn authenticate_plain(
        &self,
        username: &str,
        password: &str,
        policy: AuthenticationPolicy,
    ) -> AuthenticationResult<AuthenticatedAccount> {
        self.authenticate_plain_with_hook(username, password, policy, |_| async {})
            .await
    }
    async fn account_by_id(&self, user_id: Uuid) -> anyhow::Result<Option<LoadedAccount>> {
        load_sanitized_user_by_id(&self.pool, user_id).await
    }
    async fn account_by_username(&self, username: &str) -> anyhow::Result<Option<LoadedAccount>> {
        load_sanitized_user_by_username(&self.pool, username).await
    }
    async fn generation_state(&self, fence: AuthenticationFence) -> AuthenticationResult<()> {
        let mut transaction = match self.pool.begin().await {
            Ok(transaction) => transaction,
            Err(error) => return AuthenticationResult::BackendFailure(error.into()),
        };
        let result = self
            .classify_exact_account_state_in_transaction(&mut transaction, fence)
            .await;
        match transaction.rollback().await {
            Ok(()) => result,
            Err(error) => AuthenticationResult::BackendFailure(error.into()),
        }
    }
    async fn bind2_archive_boundaries(
        &self,
        user_id: Uuid,
        expected_auth_generation: i64,
    ) -> AuthenticationResult<(Option<ArchiveBoundary>, Option<ArchiveBoundary>)> {
        self.bind2_archive_boundaries_with_hook(user_id, expected_auth_generation, |_| async {})
            .await
    }
    async fn authenticate_fast(
        &self,
        request: FastProofRequest<'_>,
    ) -> AuthenticationResult<FastAuthenticationSuccess> {
        self.authenticate_fast_with_hook(request, |_| async {})
            .await
    }
    async fn commit_fast_with_login_epoch(
        &self,
        user_id: Uuid,
        expected_auth_generation: i64,
        plan: &FastCommitPlan,
        device_id: Option<Uuid>,
        connection_id: Uuid,
    ) -> AuthenticationResult<CredentialCommitReceipt> {
        self.commit_fast_with_login_epoch_inner(
            user_id,
            expected_auth_generation,
            plan,
            device_id,
            connection_id,
            None,
        )
        .await
    }
    async fn commit_fast_with_login_epoch_observed(
        &self,
        user_id: Uuid,
        expected_auth_generation: i64,
        plan: &FastCommitPlan,
        device_id: Option<Uuid>,
        connection_id: Uuid,
        invocation: &publication::CredentialInvocation<'_>,
    ) -> AuthenticationResult<CredentialCommitReceipt> {
        self.commit_fast_with_login_epoch_inner(
            user_id,
            expected_auth_generation,
            plan,
            device_id,
            connection_id,
            Some(invocation),
        )
        .await
    }
    async fn publish_credential_commit(
        &self,
        receipt: &CredentialCommitReceipt,
    ) -> AuthenticationResult<Option<i64>> {
        self.publish_credential_commit_inner(receipt, None).await
    }
    async fn publish_credential_commit_observed(
        &self,
        invocation: &publication::Invocation<'_>,
    ) -> AuthenticationResult<Option<i64>> {
        if invocation.enter_repository().is_err() {
            return AuthenticationResult::IntegrityFailure;
        }
        self.publish_credential_commit_inner(invocation.receipt(), Some(invocation))
            .await
    }
}
async fn load_sanitized_user_by_username(
    pool: &PgPool,
    username: &str,
) -> anyhow::Result<Option<LoadedAccount>> {
    let row = sqlx::query(
        "SELECT id,username,is_disabled,auth_generation
           FROM users WHERE username=$1",
    )
    .bind(username)
    .fetch_optional(pool)
    .await?;
    row.as_ref().map(sanitized_user_from_row).transpose()
}

async fn load_sanitized_user_by_id(
    pool: &PgPool,
    user_id: Uuid,
) -> anyhow::Result<Option<LoadedAccount>> {
    let row = sqlx::query(
        "SELECT id,username,is_disabled,auth_generation
           FROM users WHERE id=$1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    row.as_ref().map(sanitized_user_from_row).transpose()
}

async fn load_sanitized_user_by_username_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    username: &str,
) -> anyhow::Result<Option<LoadedAccount>> {
    let row = sqlx::query(
        // Usernames are immutable, so resolving the id without a lock and
        // locking it through the runtime row-lock capability is equivalent to
        // the direct FOR SHARE the runtime role is not privileged to take.
        "SELECT locked.id,locked.username,locked.is_disabled,locked.auth_generation
           FROM northstar_lock_user_rows_share(ARRAY(
                SELECT account.id FROM users account WHERE account.username=$1
           )) locked
          WHERE locked.username=$1",
    )
    .bind(username)
    .fetch_optional(&mut **transaction)
    .await?;
    row.as_ref().map(sanitized_user_from_row).transpose()
}

fn sanitized_user_from_row(row: &sqlx::postgres::PgRow) -> anyhow::Result<LoadedAccount> {
    Ok(LoadedAccount {
        account: AuthenticatedAccount {
            id: row.try_get("id")?,
            username: row.try_get("username")?,
            auth_generation: row.try_get("auth_generation")?,
        },
        is_disabled: row.try_get("is_disabled")?,
    })
}

fn sanitized_user(user: &crate::users::User) -> AuthenticatedAccount {
    AuthenticatedAccount {
        id: user.id,
        username: user.username.clone(),
        auth_generation: user.auth_generation,
    }
}

impl From<crate::fast::IssuedFastToken> for IssuedFastToken {
    fn from(issued: crate::fast::IssuedFastToken) -> Self {
        Self {
            token: issued.token,
            expires_at: issued.expires_at,
        }
    }
}
impl From<crate::fast::FastTokenIssue> for FastTokenIssue {
    fn from(issue: crate::fast::FastTokenIssue) -> Self {
        Self {
            device_id: issue.device_id,
            mechanism: issue.mechanism,
            ttl_days: issue.ttl_days,
            strong_reauth_max_days: issue.strong_reauth_max_days,
            inherited_chain: issue.inherited_chain,
        }
    }
}
impl From<FastTokenIssue> for crate::fast::FastTokenIssue {
    fn from(issue: FastTokenIssue) -> Self {
        Self {
            device_id: issue.device_id,
            mechanism: issue.mechanism,
            ttl_days: issue.ttl_days,
            strong_reauth_max_days: issue.strong_reauth_max_days,
            inherited_chain: issue.inherited_chain,
        }
    }
}
impl From<&FastTokenIssue> for crate::fast::FastTokenIssue {
    fn from(issue: &FastTokenIssue) -> Self {
        Self {
            device_id: issue.device_id,
            mechanism: issue.mechanism,
            ttl_days: issue.ttl_days,
            strong_reauth_max_days: issue.strong_reauth_max_days,
            inherited_chain: issue.inherited_chain,
        }
    }
}
impl From<crate::fast::FastCommitPlan> for FastCommitPlan {
    fn from(plan: crate::fast::FastCommitPlan) -> Self {
        Self {
            token: plan.token,
            invalidate: plan.invalidate,
            issue: plan.issue.map(Into::into),
        }
    }
}
impl From<FastCommitPlan> for crate::fast::FastCommitPlan {
    fn from(plan: FastCommitPlan) -> Self {
        Self {
            token: plan.token,
            invalidate: plan.invalidate,
            issue: plan.issue.map(Into::into),
        }
    }
}
impl From<&FastCommitPlan> for crate::fast::FastCommitPlan {
    fn from(plan: &FastCommitPlan) -> Self {
        Self {
            token: plan.token,
            invalidate: plan.invalidate,
            issue: plan.issue.as_ref().map(Into::into),
        }
    }
}
