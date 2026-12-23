//! Account status and cleanup intents share their durable admission transaction.
use crate::admin_accounts as db;
use crate::admin_dispatch_repository::AdminCommandStore;
use crate::admin_mutations::{
    enqueue_operation_response_in_tx, AdminMutationStart, AdminMutationStore, AdminOperationIntent,
};
use anyhow::Result;
use northstar_auth_application::account_admin::*;
use northstar_operations_application::operations::AuthorizationPolicy;
use northstar_operations_core::api_mutations::*;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Clone)]
pub struct PostgresAccountAdminRepository {
    mutations: AdminMutationStore,
    scram_iterations: u32,
    scram_sha1_enabled: bool,
}
impl PostgresAccountAdminRepository {
    /// The SCRAM settings are those of every other password verifier.
    pub fn new(
        mutations: AdminMutationStore,
        scram_iterations: u32,
        scram_sha1_enabled: bool,
    ) -> Self {
        Self {
            mutations,
            scram_iterations,
            scram_sha1_enabled,
        }
    }
}

impl AccountAdminRepository for PostgresAccountAdminRepository {
    async fn update_user(
        &self,
        admission: AdminMutationAdmission<'_>,
        user_id: Uuid,
        patch: UserStatusPatch,
    ) -> Result<ApiMutationOutcome<StoredApiResponse>> {
        let (mut tx, lease) = match self.mutations.start_account_authority(&admission).await? {
            AdminMutationStart::Ready(tx, lease) => (tx, lease),
            AdminMutationStart::Finished(outcome) => return Ok(outcome),
        };
        let outcome = async {
            let actor = &admission.authority;
            let previous_auth_generation =
                match northstar_auth_postgres::users::set_user_status_admin_in_tx(
                    &mut tx,
                    actor.user_id,
                    actor.auth_generation,
                    actor.session_token,
                    user_id,
                    patch.disabled,
                    patch.admin,
                )
                .await
                {
                    Ok(generation) => generation,
                    Err(error) => {
                        // These failures did not retain an idempotency reservation in
                        // the HTTP implementation, so they remain retryable here.
                        let rejection = match error {
                        northstar_auth_postgres::users::UserStatusError::NotFound =>
                            ApiMutationRejection::BadRequest("user does not exist"),
                        northstar_auth_postgres::users::UserStatusError::LastAdministrator
                        | northstar_auth_postgres::users::UserStatusError::PendingDeletion =>
                            ApiMutationRejection::Conflict(error.to_string()),
                        northstar_auth_postgres::users::UserStatusError::SelfMutation => ApiMutationRejection::BadRequest(
                            "an administrator cannot disable or demote the account authorizing this request",
                        ),
                        northstar_auth_postgres::users::UserStatusError::Unauthorized => ApiMutationRejection::Forbidden,
                        northstar_auth_postgres::users::UserStatusError::Internal(error) => return Err(error),
                    };
                        tx.rollback().await?;
                        return Ok(ApiMutationOutcome::Rejected(rejection));
                    }
                };
            let response = if patch.disabled == Some(true) {
                let target = format!("user:{user_id}:generation:{previous_auth_generation}");
                let (response, _) = enqueue_operation_response_in_tx(
                    &mut tx,
                    &admission,
                    &lease,
                    AdminOperationIntent {
                        kind: "admin.user_session_cleanup",
                        target: Some(&target),
                        policy: AuthorizationPolicy::CommittedConsequence,
                        payload: &json!({"user_id":user_id,"auth_generation":previous_auth_generation}),
                    },
                )
                .await?;
                response
            } else {
                StoredApiResponse::json(200, json!({"updated":true}))?
            };
            self.mutations.finish(tx, &lease, response).await
        }
        .await;
        self.mutations.settle(&lease, outcome).await
    }

    async fn revoke_compromised_credentials(
        &self,
        admission: AdminMutationAdmission<'_>,
        user_id: Uuid,
    ) -> Result<ApiMutationOutcome<StoredApiResponse>> {
        use northstar_auth_postgres::users::CompromiseRevocationError as Error;
        let (mut tx, lease) = match self.mutations.start_account_authority(&admission).await? {
            AdminMutationStart::Ready(tx, lease) => (tx, lease),
            AdminMutationStart::Finished(outcome) => return Ok(outcome),
        };
        let outcome = async {
            let actor = &admission.authority;
            let previous_auth_generation =
                match northstar_auth_postgres::users::revoke_compromised_credentials_admin_in_tx(
                    &mut tx,
                    actor.user_id,
                    actor.auth_generation,
                    actor.session_token,
                    user_id,
                )
                .await
                {
                    Ok(generation) => generation,
                    Err(error) => {
                        // As for status changes, a refusal keeps no reservation.
                        let rejection = match error {
                            Error::NotFound => ApiMutationRejection::BadRequest("user does not exist"),
                            Error::SelfMutation => ApiMutationRejection::BadRequest(
                                "an administrator cannot revoke the credentials of the account authorizing this request",
                            ),
                            Error::Unauthorized => ApiMutationRejection::Forbidden,
                            Error::Internal(error) => return Err(error),
                        };
                        tx.rollback().await?;
                        return Ok(ApiMutationOutcome::Rejected(rejection));
                    }
                };
            // The revocation committed with the reservation; disconnecting the
            // streams that authenticated at the old generation is its durable
            // consequence, exactly as for a disable.
            let target = format!("user:{user_id}:generation:{previous_auth_generation}");
            let (response, _) = enqueue_operation_response_in_tx(
                &mut tx,
                &admission,
                &lease,
                AdminOperationIntent {
                    kind: "admin.user_session_cleanup",
                    target: Some(&target),
                    policy: AuthorizationPolicy::CommittedConsequence,
                    payload: &json!({"user_id":user_id,"auth_generation":previous_auth_generation}),
                },
            )
            .await?;
            self.mutations.finish(tx, &lease, response).await
        }
        .await;
        self.mutations.settle(&lease, outcome).await
    }

    async fn reset_password(
        &self,
        admission: AdminMutationAdmission<'_>,
        user_id: Uuid,
        password: &str,
    ) -> Result<ApiMutationOutcome<StoredApiResponse>> {
        use northstar_auth_postgres::users::PasswordResetError as Error;
        // The verifier work runs before the transaction, which holds the
        // account-authority gate.
        let password = zeroize::Zeroizing::new(password.to_owned());
        let (iterations, sha1_enabled) = (self.scram_iterations, self.scram_sha1_enabled);
        let hashed = northstar_security::password_work::run(move || {
            northstar_auth_core::hash_password(&password, true, iterations, sha1_enabled)
        })
        .await;
        let credentials = match hashed {
            Ok(credentials) => credentials,
            Err(error) => {
                let error = anyhow::Error::from(error);
                if northstar_security::password_work::is_overloaded(&error) {
                    return Ok(ApiMutationOutcome::Rejected(
                        ApiMutationRejection::Unavailable(
                            "password capacity is temporarily exhausted; retry later".into(),
                        ),
                    ));
                }
                return Err(error.context("password hashing task failed"));
            }
        };
        let (mut tx, lease) = match self.mutations.start_account_authority(&admission).await? {
            AdminMutationStart::Ready(tx, lease) => (tx, lease),
            AdminMutationStart::Finished(outcome) => return Ok(outcome),
        };
        let outcome = async {
            let actor = &admission.authority;
            let previous_auth_generation =
                match northstar_auth_postgres::users::reset_password_admin_in_tx(
                    &mut tx,
                    actor.user_id,
                    actor.auth_generation,
                    actor.session_token,
                    user_id,
                    &credentials,
                    Some(lease.request_id),
                )
                .await
                {
                    Ok(generation) => generation,
                    Err(error) => {
                        // As for status changes, a refusal keeps no reservation.
                        let rejection = match error {
                            Error::NotFound => ApiMutationRejection::BadRequest("user does not exist"),
                            Error::SelfMutation => ApiMutationRejection::BadRequest(
                                "change your own password in the account settings, where the current one is checked",
                            ),
                            Error::PendingDeletion => {
                                ApiMutationRejection::Conflict(error.to_string())
                            }
                            Error::Unauthorized => ApiMutationRejection::Forbidden,
                            Error::Internal(error) => return Err(error),
                        };
                        tx.rollback().await?;
                        return Ok(ApiMutationOutcome::Rejected(rejection));
                    }
                };
            let target = format!("user:{user_id}:generation:{previous_auth_generation}");
            let (response, _) = enqueue_operation_response_in_tx(
                &mut tx,
                &admission,
                &lease,
                AdminOperationIntent {
                    kind: "admin.user_session_cleanup",
                    target: Some(&target),
                    policy: AuthorizationPolicy::CommittedConsequence,
                    payload: &json!({"user_id":user_id,"auth_generation":previous_auth_generation}),
                },
            )
            .await?;
            self.mutations.finish(tx, &lease, response).await
        }
        .await;
        self.mutations.settle(&lease, outcome).await
    }

    async fn clear_offline_messages(
        &self,
        admission: AdminMutationAdmission<'_>,
    ) -> Result<ApiMutationOutcome<StoredApiResponse>> {
        let (mut tx, lease) = match self.mutations.start(&admission).await? {
            AdminMutationStart::Ready(tx, lease) => (tx, lease),
            AdminMutationStart::Finished(outcome) => return Ok(outcome),
        };
        let outcome = async {
            let removed = match db::clear_offline_messages_in_tx(
                &mut tx,
                admission.authority.user_id,
                admission.authority.session_token,
                Some(lease.request_id),
            )
            .await
            {
                Ok(removed) => removed,
                Err(error)
                    if error
                        .downcast_ref::<db::OfflineMessagesTransportOwned>()
                        .is_some() =>
                {
                    tx.rollback().await?;
                    return Ok(ApiMutationOutcome::Rejected(
                        ApiMutationRejection::Conflict(error.to_string()),
                    ));
                }
                Err(error)
                    if error
                        .downcast_ref::<db::OfflineMessagesClearForbidden>()
                        .is_some() =>
                {
                    tx.rollback().await?;
                    return Ok(ApiMutationOutcome::Rejected(
                        ApiMutationRejection::Forbidden,
                    ));
                }
                Err(error) => return Err(error),
            };
            let response = StoredApiResponse::json(200, json!({"cleared":true,"removed":removed}))?;
            self.mutations.finish(tx, &lease, response).await
        }
        .await;
        self.mutations.settle(&lease, outcome).await
    }
}

#[derive(Clone)]
pub struct PostgresRegistrationAdminRepository {
    command: AdminCommandStore,
    settings_pool: PgPool,
}
impl PostgresRegistrationAdminRepository {
    pub fn new(command: AdminCommandStore, settings_pool: PgPool) -> Self {
        Self {
            command,
            settings_pool,
        }
    }
}
impl RegistrationAdminRepository for PostgresRegistrationAdminRepository {
    async fn set_registration(
        &self,
        admission: AdminMutationAdmission<'_>,
        enabled: bool,
    ) -> Result<ApiMutationOutcome<StoredApiResponse>> {
        self.command
            .dispatch(
                admission,
                northstar_operations_postgres::api_control::AdminCommandRoute::Registration,
                Some(enabled),
            )
            .await
    }
    async fn current_registration_closed(&self) -> Result<bool> {
        let (_, closed) = northstar_operations_postgres::admin_commands::admin_runtime_settings(
            &self.settings_pool,
        )
        .await?;
        Ok(closed)
    }
}

#[derive(Clone)]
pub struct PostgresSessionAdminRepository {
    mutations: AdminMutationStore,
}
impl PostgresSessionAdminRepository {
    pub fn new(mutations: AdminMutationStore) -> Self {
        Self { mutations }
    }
}
impl SessionAdminRepository for PostgresSessionAdminRepository {
    async fn kick_session<L: AdminSessionLookup>(
        &self,
        admission: AdminMutationAdmission<'_>,
        connection_id: Uuid,
        sessions: &L,
    ) -> Result<ApiMutationOutcome<StoredApiResponse>> {
        let (mut tx, lease) = match self.mutations.start(&admission).await? {
            AdminMutationStart::Ready(tx, lease) => (tx, lease),
            AdminMutationStart::Finished(outcome) => return Ok(outcome),
        };
        let outcome = async {
            let Some(session) = sessions.exact_connection(connection_id) else {
                let response = error_response(400, "bad_request", "session does not exist")?;
                return self.mutations.finish(tx, &lease, response).await;
            };
            anyhow::ensure!(
                session.connection_id == connection_id,
                "session lookup changed connection identity"
            );
            let target = format!("connection:{connection_id}");
            let payload = json!({
                "user_id":session.user_id,
                "auth_generation":session.auth_generation,
                "connection_id":session.connection_id.to_string(),
            });
            let (response, _) = enqueue_operation_response_in_tx(
                &mut tx,
                &admission,
                &lease,
                AdminOperationIntent {
                    kind: "admin.session_kick",
                    target: Some(&target),
                    policy: AuthorizationPolicy::ReauthorizeUntilEffect,
                    payload: &payload,
                },
            )
            .await?;
            self.mutations.finish(tx, &lease, response).await
        }
        .await;
        self.mutations.settle(&lease, outcome).await
    }
}
