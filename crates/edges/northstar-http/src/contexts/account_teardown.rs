//! Post-commit account teardown port for credential REST routes; the composition root implements it.

use futures::future::BoxFuture;
use std::sync::Arc;
use uuid::Uuid;

/// Revokes every session of an account older than a committed auth generation, in order.
pub trait AccountGenerationTeardown: Send + Sync {
    fn run<'a>(
        &'a self,
        user_id: Uuid,
        bare_account_jid: &'a str,
        auth_generation_exclusive: i64,
    ) -> BoxFuture<'a, ()>;
}

#[derive(Clone)]
pub struct AccountGenerationTeardownContext {
    teardown: Arc<dyn AccountGenerationTeardown>,
}

impl AccountGenerationTeardownContext {
    pub fn new(teardown: Arc<dyn AccountGenerationTeardown>) -> Self {
        Self { teardown }
    }

    pub async fn run(&self, user_id: Uuid, bare_account_jid: &str, auth_generation_exclusive: i64) {
        self.teardown
            .run(user_id, bare_account_jid, auth_generation_exclusive)
            .await
    }
}
