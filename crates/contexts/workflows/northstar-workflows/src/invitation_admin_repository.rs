//! Invitation resources, audit and encrypted replay commit in one transaction.
use crate::admin_mutations::{AdminMutationStart, AdminMutationStore};
use anyhow::Result;
use northstar_auth_application::invitation_admin::*;
use northstar_auth_core::{LifecycleEntropy, NewInvitation};
use northstar_operations_core::api_mutations::*;
use uuid::Uuid;

#[derive(Clone)]
pub struct PostgresInvitationAdminRepository {
    mutations: AdminMutationStore,
    lifecycle: LifecycleEntropy,
}
impl PostgresInvitationAdminRepository {
    pub fn new(mutations: AdminMutationStore) -> Self {
        Self {
            mutations,
            lifecycle: LifecycleEntropy::default(),
        }
    }

    /// Where invitation ids and tokens come from. The default is the
    /// operating system CSPRNG (C9-17). A replayed request draws nothing.
    pub fn with_lifecycle_entropy(mut self, lifecycle: LifecycleEntropy) -> Self {
        self.lifecycle = lifecycle;
        self
    }
}
impl InvitationAdminRepository for PostgresInvitationAdminRepository {
    async fn create(
        &self,
        command: CreateInvitationCommand<'_>,
    ) -> Result<ApiMutationOutcome<StoredApiResponse>> {
        let (mut tx, lease) = match self.mutations.start(&command.admission).await? {
            AdminMutationStart::Ready(tx, lease) => (tx, lease),
            AdminMutationStart::Finished(outcome) => return Ok(outcome),
        };
        let outcome = async {
            let NewInvitation { id, token } = self.lifecycle.invitation();
            northstar_operations_postgres::reports::create_invitation_in_tx(
                &mut tx,
                command.admission.authority.user_id,
                command.admission.authority.session_token,
                id,
                &token,
                command.label,
                command.max_uses,
                command.expires_in_hours,
                Some(lease.request_id),
            )
            .await?;
            let response = StoredApiResponse::json(
                201,
                serde_json::json!({"id":id,"token":token,"shown_once":true}),
            )?
            .with_optional_replay_resource_id(Some(id));
            self.mutations.finish(tx, &lease, response).await
        }
        .await;
        self.mutations.settle(&lease, outcome).await
    }

    async fn revoke(
        &self,
        admission: AdminMutationAdmission<'_>,
        id: Uuid,
    ) -> Result<ApiMutationOutcome<StoredApiResponse>> {
        let (mut tx, lease) = match self.mutations.start(&admission).await? {
            AdminMutationStart::Ready(tx, lease) => (tx, lease),
            AdminMutationStart::Finished(outcome) => return Ok(outcome),
        };
        let outcome = async {
            let outcome = northstar_operations_postgres::reports::revoke_invitation_in_tx(
                &mut tx,
                admission.authority.user_id,
                admission.authority.session_token,
                id,
                Some(lease.request_id),
            )
            .await?;
            let response = match outcome {
                northstar_operations_postgres::reports::InvitationRevokeOutcome::NotFound => {
                    error_response(404, "not_found", "invitation does not exist")?
                }
                northstar_operations_postgres::reports::InvitationRevokeOutcome::Revoked
                | northstar_operations_postgres::reports::InvitationRevokeOutcome::AlreadyRevoked => {
                    StoredApiResponse::json(
                        200,
                        serde_json::json!({"revoked":true,"already_revoked":outcome == northstar_operations_postgres::reports::InvitationRevokeOutcome::AlreadyRevoked}),
                    )?
                }
            };
            self.mutations.finish(tx, &lease, response).await
        }
        .await;
        self.mutations.settle(&lease, outcome).await
    }
}
