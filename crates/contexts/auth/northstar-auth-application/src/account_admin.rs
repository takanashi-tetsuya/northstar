//! Account mutations, registration policy and exact-session administrative commands.
use anyhow::Result;
use northstar_operations_core::api_mutations::{
    AdminMutationAdmission, ApiMutationOutcome, ApiMutationRejection, StoredApiResponse,
};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone, Copy)]
pub struct UserStatusPatch {
    pub disabled: Option<bool>,
    pub admin: Option<bool>,
}

pub trait AccountAdminRepository: Send + Sync {
    fn update_user(
        &self,
        admission: AdminMutationAdmission<'_>,
        user_id: Uuid,
        patch: UserStatusPatch,
    ) -> impl std::future::Future<Output = Result<ApiMutationOutcome<StoredApiResponse>>> + Send;
    /// Revoke a compromised account's sessions, enrolled passkeys and
    /// unconsumed OMEMO transfers. Routine password changes and disabling
    /// keep the passkeys and transfers (C9-16); this is the explicit path.
    fn revoke_compromised_credentials(
        &self,
        admission: AdminMutationAdmission<'_>,
        user_id: Uuid,
    ) -> impl std::future::Future<Output = Result<ApiMutationOutcome<StoredApiResponse>>> + Send;
    /// Replace the forgotten password of another account and end its
    /// sessions. `password` already satisfies the password policy.
    fn reset_password(
        &self,
        admission: AdminMutationAdmission<'_>,
        user_id: Uuid,
        password: &str,
    ) -> impl std::future::Future<Output = Result<ApiMutationOutcome<StoredApiResponse>>> + Send;
    fn clear_offline_messages(
        &self,
        admission: AdminMutationAdmission<'_>,
    ) -> impl std::future::Future<Output = Result<ApiMutationOutcome<StoredApiResponse>>> + Send;
}

#[derive(Clone)]
pub struct AccountAdminService<R> {
    repository: R,
}
impl<R: AccountAdminRepository> AccountAdminService<R> {
    pub fn new(repository: R) -> Self {
        Self { repository }
    }
    pub async fn update_user(
        &self,
        admission: AdminMutationAdmission<'_>,
        user_id: Uuid,
        patch: UserStatusPatch,
    ) -> Result<ApiMutationOutcome<StoredApiResponse>> {
        if patch.disabled.is_none() && patch.admin.is_none() {
            return Ok(ApiMutationOutcome::Rejected(
                ApiMutationRejection::BadRequest("user patch is empty"),
            ));
        }
        self.repository.update_user(admission, user_id, patch).await
    }
    pub async fn revoke_compromised_credentials(
        &self,
        admission: AdminMutationAdmission<'_>,
        user_id: Uuid,
    ) -> Result<ApiMutationOutcome<StoredApiResponse>> {
        self.repository
            .revoke_compromised_credentials(admission, user_id)
            .await
    }
    pub async fn reset_password(
        &self,
        admission: AdminMutationAdmission<'_>,
        user_id: Uuid,
        password: &str,
    ) -> Result<ApiMutationOutcome<StoredApiResponse>> {
        if northstar_auth_core::validate_password(password).is_err()
            || !northstar_auth_core::prepare_password(password)
                .is_ok_and(|prepared| northstar_auth_core::validate_password(&prepared).is_ok())
        {
            return Ok(ApiMutationOutcome::Rejected(
                ApiMutationRejection::BadRequest("password input is invalid"),
            ));
        }
        self.repository
            .reset_password(admission, user_id, password)
            .await
    }
    pub async fn clear_offline_messages(
        &self,
        admission: AdminMutationAdmission<'_>,
    ) -> Result<ApiMutationOutcome<StoredApiResponse>> {
        self.repository.clear_offline_messages(admission).await
    }
}

pub trait RegistrationAdminRepository: Send + Sync {
    fn set_registration(
        &self,
        admission: AdminMutationAdmission<'_>,
        enabled: bool,
    ) -> impl std::future::Future<Output = Result<ApiMutationOutcome<StoredApiResponse>>> + Send;
    fn current_registration_closed(&self)
        -> impl std::future::Future<Output = Result<bool>> + Send;
}

pub trait RegistrationCache: Send + Sync {
    fn dependency_locked(&self) -> bool;
    fn apply_current_closed(&self, closed: bool);
}

impl<T: RegistrationCache + ?Sized> RegistrationCache for Arc<T> {
    fn dependency_locked(&self) -> bool {
        (**self).dependency_locked()
    }
    fn apply_current_closed(&self, closed: bool) {
        (**self).apply_current_closed(closed)
    }
}

#[derive(Clone)]
pub struct RegistrationAdminService<R, C> {
    repository: R,
    cache: C,
}
impl<R: RegistrationAdminRepository, C: RegistrationCache> RegistrationAdminService<R, C> {
    pub fn new(repository: R, cache: C) -> Self {
        Self { repository, cache }
    }
    pub async fn set_registration(
        &self,
        admission: AdminMutationAdmission<'_>,
        enabled: bool,
    ) -> Result<ApiMutationOutcome<StoredApiResponse>> {
        if enabled && self.cache.dependency_locked() {
            return Ok(ApiMutationOutcome::Rejected(ApiMutationRejection::Conflict(
                "registration cannot be opened while invitation-only mode is dependency-locked by WEB_CLIENT_ENABLED=false".into(),
            )));
        }
        let outcome = self.repository.set_registration(admission, enabled).await?;
        let committed_action = match &outcome {
            ApiMutationOutcome::Committed(_) => "registration_toggle",
            ApiMutationOutcome::Replay(_) => "idempotency_replay",
            ApiMutationOutcome::Rejected(_) => return Ok(outcome),
        };
        // Another request may have changed the durable flag since this response.
        // In particular, replay bytes cannot be used to refresh discovery state.
        match self.repository.current_registration_closed().await {
            Ok(closed) => self.cache.apply_current_closed(closed),
            Err(error) => tracing::error!(
                ?error,
                committed_action,
                "failed to refresh registration cache after committed administrator mutation"
            ),
        }
        Ok(outcome)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionKickSnapshot {
    pub user_id: Uuid,
    pub auth_generation: i64,
    pub connection_id: Uuid,
}

pub trait AdminSessionLookup: Send + Sync {
    /// Called only after admission and replay lookup. The returned value owns
    /// its identity; no live-session map guard can cross a database await.
    fn exact_connection(&self, connection_id: Uuid) -> Option<SessionKickSnapshot>;
}

impl<T: AdminSessionLookup + ?Sized> AdminSessionLookup for Arc<T> {
    fn exact_connection(&self, connection_id: Uuid) -> Option<SessionKickSnapshot> {
        (**self).exact_connection(connection_id)
    }
}

pub trait SessionAdminRepository: Send + Sync {
    fn kick_session<L: AdminSessionLookup>(
        &self,
        admission: AdminMutationAdmission<'_>,
        connection_id: Uuid,
        sessions: &L,
    ) -> impl std::future::Future<Output = Result<ApiMutationOutcome<StoredApiResponse>>> + Send;
}

#[derive(Clone)]
pub struct SessionAdminService<R, L> {
    repository: R,
    sessions: L,
}
impl<R: SessionAdminRepository, L: AdminSessionLookup> SessionAdminService<R, L> {
    pub fn new(repository: R, sessions: L) -> Self {
        Self {
            repository,
            sessions,
        }
    }
    pub async fn kick_session(
        &self,
        admission: AdminMutationAdmission<'_>,
        connection_id: Uuid,
    ) -> Result<ApiMutationOutcome<StoredApiResponse>> {
        if connection_id.is_nil() {
            return Ok(ApiMutationOutcome::Rejected(
                ApiMutationRejection::BadRequest("connection id must not be nil"),
            ));
        }
        self.repository
            .kick_session(admission, connection_id, &self.sessions)
            .await
    }
}

#[cfg(test)]
#[path = "account_admin_tests.rs"]
mod tests;
