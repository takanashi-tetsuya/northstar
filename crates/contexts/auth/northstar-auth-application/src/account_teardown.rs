//! Read the committed authorization generation before cross-node teardown.

use anyhow::Result;
use std::future::Future;
use uuid::Uuid;

/// Which of an account's sessions a committed change tears down (C9-18).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GenerationCutoff {
    /// Sessions authorized below this committed generation.
    Below(i64),
    /// The account no longer exists: every session.
    AccountRemoved,
}

impl GenerationCutoff {
    /// The generation sent to other nodes, which tear down sessions below
    /// it. A removed account is sent as the largest generation, which no
    /// session reaches.
    pub fn wire_generation(self) -> i64 {
        match self {
            Self::Below(generation) => generation,
            Self::AccountRemoved => i64::MAX,
        }
    }
}

/// Effects of a committed account deletion, which replaces every session of the account.
pub trait AccountTeardownEffects: Send + Sync {
    fn revoke_local_routes(&self, user_id: Uuid, bare_account_jid: &str);
    fn revoke_sm_sessions(&self, user_id: Uuid) -> impl Future<Output = Result<usize>> + Send;
    fn teardown_cutoff(
        &self,
        user_id: Uuid,
    ) -> impl Future<Output = Result<GenerationCutoff>> + Send;
    fn notify_generation_teardown(
        &self,
        bare_account_jid: &str,
        user_id: Uuid,
        cutoff: GenerationCutoff,
    ) -> impl Future<Output = Result<()>> + Send;
}

pub async fn disconnect_account(
    effects: &impl AccountTeardownEffects,
    user_id: Uuid,
    bare_account_jid: &str,
) {
    effects.revoke_local_routes(user_id, bare_account_jid);
    if let Err(error) = effects.revoke_sm_sessions(user_id).await {
        tracing::error!(?error, %user_id, "failed to revoke durable SM sessions");
    }
    // Credentials are already committed. A read failure leaves the
    // periodic generation sweep responsible for cross-node teardown.
    let cutoff = match effects.teardown_cutoff(user_id).await {
        Ok(cutoff) => cutoff,
        Err(error) => {
            tracing::error!(?error, %user_id, "could not load the post-mutation auth generation");
            return;
        }
    };
    if let Err(error) = effects
        .notify_generation_teardown(bare_account_jid, user_id, cutoff)
        .await
    {
        tracing::error!(
            ?error,
            %user_id,
            ?cutoff,
            "cross-node account revocation was not acknowledged; maintenance will retry"
        );
    }
}

pub trait AccountGenerationRepository: Send + Sync {
    fn generation(&self, user_id: Uuid) -> impl Future<Output = Result<Option<i64>>> + Send;
}

pub struct AccountGenerationService<R> {
    repository: R,
}

impl<R: AccountGenerationRepository> AccountGenerationService<R> {
    pub fn new(repository: R) -> Self {
        Self { repository }
    }

    /// The cutoff of the account's committed generation, or every session
    /// once the account is gone.
    pub async fn teardown_cutoff(&self, user_id: Uuid) -> Result<GenerationCutoff> {
        Ok(match self.repository.generation(user_id).await? {
            Some(generation) => GenerationCutoff::Below(generation),
            None => GenerationCutoff::AccountRemoved,
        })
    }
}

/// The outcome of the XEP-0077 account deletion commit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FinalizeAccountDeletion {
    Deleted,
    Missing,
    /// Another finalizer holds, or took over, the lease on the committed
    /// deletion request and completes it. The account stays quiesced: a
    /// pending deletion cannot be re-enabled.
    Pending,
    /// Upload storage capacity was held by another transaction. Nothing was
    /// deleted and the lease was released, so the deletion can be retried;
    /// the account stays quiesced (C9-18).
    CapacityBusy,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    const ACCOUNT_JID: &str = "alice@example.test";
    const USER_ID: Uuid = Uuid::from_u128(42);

    #[derive(Debug, PartialEq)]
    enum Call {
        Local(Uuid, String),
        Sm(Uuid),
        Cutoff(Uuid),
        Notify(String, Uuid, GenerationCutoff),
    }

    #[derive(Clone, Copy)]
    enum Failure {
        Sm,
        Generation,
        Notification,
    }

    struct RecordingEffects {
        calls: Mutex<Vec<Call>>,
        failure: Option<Failure>,
    }

    impl AccountTeardownEffects for RecordingEffects {
        fn revoke_local_routes(&self, user_id: Uuid, bare_account_jid: &str) {
            self.calls
                .lock()
                .unwrap()
                .push(Call::Local(user_id, bare_account_jid.to_owned()));
        }

        async fn revoke_sm_sessions(&self, user_id: Uuid) -> Result<usize> {
            self.calls.lock().unwrap().push(Call::Sm(user_id));
            if matches!(self.failure, Some(Failure::Sm)) {
                anyhow::bail!("SM revocation failed");
            }
            Ok(2)
        }

        async fn teardown_cutoff(&self, user_id: Uuid) -> Result<GenerationCutoff> {
            self.calls.lock().unwrap().push(Call::Cutoff(user_id));
            if matches!(self.failure, Some(Failure::Generation)) {
                anyhow::bail!("generation read failed");
            }
            Ok(GenerationCutoff::Below(73))
        }

        async fn notify_generation_teardown(
            &self,
            bare_account_jid: &str,
            user_id: Uuid,
            cutoff: GenerationCutoff,
        ) -> Result<()> {
            self.calls.lock().unwrap().push(Call::Notify(
                bare_account_jid.to_owned(),
                user_id,
                cutoff,
            ));
            if matches!(self.failure, Some(Failure::Notification)) {
                anyhow::bail!("notification failed");
            }
            Ok(())
        }
    }

    async fn recorded_disconnect(failure: Option<Failure>) -> Vec<Call> {
        let effects = RecordingEffects {
            calls: Mutex::new(Vec::new()),
            failure,
        };
        disconnect_account(&effects, USER_ID, ACCOUNT_JID).await;
        effects.calls.into_inner().unwrap()
    }

    fn all_calls() -> Vec<Call> {
        vec![
            Call::Local(USER_ID, ACCOUNT_JID.to_owned()),
            Call::Sm(USER_ID),
            Call::Cutoff(USER_ID),
            Call::Notify(ACCOUNT_JID.to_owned(), USER_ID, GenerationCutoff::Below(73)),
        ]
    }

    #[tokio::test]
    async fn disconnect_account_runs_effects_in_order_with_committed_generation() {
        assert_eq!(recorded_disconnect(None).await, all_calls());
    }

    #[tokio::test]
    async fn disconnect_account_continues_after_sm_revoke_error() {
        assert_eq!(recorded_disconnect(Some(Failure::Sm)).await, all_calls());
    }

    #[tokio::test]
    async fn disconnect_account_stops_before_notification_on_generation_error() {
        assert_eq!(
            recorded_disconnect(Some(Failure::Generation)).await,
            all_calls()[..3]
        );
    }

    #[tokio::test]
    async fn disconnect_account_returns_normally_after_notification_error() {
        assert_eq!(
            recorded_disconnect(Some(Failure::Notification)).await,
            all_calls()
        );
    }

    struct Stub(Option<i64>);

    impl AccountGenerationRepository for Stub {
        async fn generation(&self, _user_id: Uuid) -> Result<Option<i64>> {
            Ok(self.0)
        }
    }

    #[tokio::test]
    async fn deleted_account_uses_full_revocation_fence() {
        let service = AccountGenerationService::new(Stub(None));
        let cutoff = service.teardown_cutoff(Uuid::new_v4()).await.unwrap();
        assert_eq!(cutoff, GenerationCutoff::AccountRemoved);
        assert_eq!(cutoff.wire_generation(), i64::MAX);
    }

    #[tokio::test]
    async fn a_present_account_tears_down_below_its_committed_generation() {
        let service = AccountGenerationService::new(Stub(Some(5)));
        let cutoff = service.teardown_cutoff(Uuid::new_v4()).await.unwrap();
        assert_eq!(cutoff, GenerationCutoff::Below(5));
        assert_eq!(cutoff.wire_generation(), 5);
    }
}
