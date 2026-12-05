//! Post-commit teardown of every session of a deleted account. Credential
//! changes revoke below their committed generation instead
//! (`account_generation_teardown`).

use crate::node::{
    adapters::session_cleanup_sm_revoker::SessionCleanupSmRevoker, AccountRevocationRoutes,
    ServerNode,
};
use northstar_auth_application::account_teardown::{
    disconnect_account, AccountGenerationService, AccountTeardownEffects, GenerationCutoff,
};
use northstar_auth_postgres::account_teardown_repository::PostgresAccountGenerationRepository;
use northstar_cluster::ClusterAccountTeardownNotifier;
use std::sync::Arc;
use uuid::Uuid;

pub(crate) struct AccountTeardownRuntime {
    routes: AccountRevocationRoutes,
    sm: SessionCleanupSmRevoker,
    generation: AccountGenerationService<PostgresAccountGenerationRepository>,
    notifier: ClusterAccountTeardownNotifier,
}

impl ServerNode {
    pub(crate) fn account_teardown_runtime(&self) -> AccountTeardownRuntime {
        AccountTeardownRuntime {
            routes: AccountRevocationRoutes::new(Arc::clone(self.session.live().sessions())),
            sm: self.session_cleanup_sm_revoker(),
            generation: AccountGenerationService::new(PostgresAccountGenerationRepository::new(
                self.pool.clone(),
            )),
            notifier: self.cluster_account_teardown_notifier(),
        }
    }
}

impl AccountTeardownEffects for AccountTeardownRuntime {
    fn revoke_local_routes(&self, user_id: Uuid, bare_account_jid: &str) {
        self.routes.revoke(
            user_id,
            bare_account_jid,
            None,
            northstar_stream::transport::TerminationReason::AccountRemoved,
        );
    }

    async fn revoke_sm_sessions(&self, user_id: Uuid) -> anyhow::Result<usize> {
        self.sm.revoke_user_with_teardown(user_id).await
    }

    async fn teardown_cutoff(&self, user_id: Uuid) -> anyhow::Result<GenerationCutoff> {
        self.generation.teardown_cutoff(user_id).await
    }

    async fn notify_generation_teardown(
        &self,
        bare_account_jid: &str,
        user_id: Uuid,
        cutoff: GenerationCutoff,
    ) -> anyhow::Result<()> {
        self.notifier
            .send_account_generation_teardown(bare_account_jid, user_id, cutoff.wire_generation())
            .await
    }
}

impl AccountTeardownRuntime {
    pub(crate) async fn disconnect_account(&self, user_id: Uuid, bare_account_jid: &str) {
        disconnect_account(self, user_id, bare_account_jid).await;
    }
}
