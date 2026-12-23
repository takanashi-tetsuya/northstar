//! PostgreSQL implementation of the anti-abuse persistence port.

use crate::effects::AbuseEffects;
use crate::{actor_state, challenge_cleanup, challenge_issuance, message_admission, verification};
use northstar_abuse_application::guard::{
    AbuseGuard, AbusePersistence, AbusePersistenceFuture, IssueDecision, MessageAdmissionCandidate,
    RequirementPolicy, StateUpdate, VerificationPolicy,
};
use northstar_abuse_policy::admission_execution::AdmissionCommitObserver;
use northstar_abuse_policy::message_admission::MessageAdmissionStart;
use northstar_abuse_policy::{MessageAdmissionRequest, MessageDedupeIdentity};
use sqlx::PgPool;
use uuid::Uuid;

pub struct PostgresAbusePersistence<E> {
    pool: PgPool,
    effects: E,
}

impl<E> PostgresAbusePersistence<E> {
    pub fn new(pool: PgPool, effects: E) -> Self {
        Self { pool, effects }
    }
}

impl<E: AbuseEffects> AbusePersistence for PostgresAbusePersistence<E> {
    fn issue<'a>(
        &'a self,
        request: northstar_abuse_application::guard::records::IssueRequest,
        decide: IssueDecision<'a>,
    ) -> AbusePersistenceFuture<'a, northstar_abuse_policy::PowChallenge> {
        Box::pin(async move { challenge_issuance::issue(&self.pool, request, decide).await })
    }

    fn verify<'a>(
        &'a self,
        actor_state_keys: &'a [String],
        challenge_id: Option<Uuid>,
        decide: VerificationPolicy<'a>,
        witness: Option<&'a dyn AdmissionCommitObserver>,
    ) -> AbusePersistenceFuture<
        'a,
        std::result::Result<
            northstar_abuse_policy::WorkRequirement,
            northstar_abuse_policy::GuardError,
        >,
    > {
        Box::pin(async move {
            verification::verify(&self.pool, actor_state_keys, challenge_id, decide, witness).await
        })
    }

    fn advance_requirement<'a>(
        &'a self,
        actor_state_keys: &'a [String],
        decide: RequirementPolicy<'a>,
    ) -> AbusePersistenceFuture<'a, northstar_abuse_policy::WorkRequirement> {
        Box::pin(async move {
            actor_state::advance_requirement(&self.pool, actor_state_keys, decide).await
        })
    }

    fn update_states<'a>(
        &'a self,
        actor_state_keys: &'a [String],
        update: StateUpdate<'a>,
    ) -> AbusePersistenceFuture<'a, ()> {
        Box::pin(
            async move { actor_state::update_states(&self.pool, actor_state_keys, update).await },
        )
    }

    fn marked_beyond<'a>(
        &'a self,
        actor_state_keys: &'a [String],
        remaining: std::time::Duration,
    ) -> AbusePersistenceFuture<'a, bool> {
        Box::pin(async move {
            let remaining = i64::try_from(remaining.as_secs())?;
            actor_state::marked_beyond(&self.pool, actor_state_keys, remaining).await
        })
    }

    fn begin_message_admission<'a, 'r: 'a>(
        &'a self,
        guard: &'a AbuseGuard,
        request: &'a MessageAdmissionRequest<'r>,
        candidates: &'a [MessageAdmissionCandidate],
        offline_dedupe: MessageDedupeIdentity,
        witness: &'a dyn AdmissionCommitObserver,
    ) -> AbusePersistenceFuture<'a, MessageAdmissionStart> {
        Box::pin(async move {
            message_admission::begin_message_admission(
                &self.pool,
                guard,
                request,
                candidates,
                offline_dedupe,
                witness,
            )
            .await
        })
    }

    fn cleanup<'a>(
        &'a self,
        window_seconds: u64,
        stale_seconds: u64,
    ) -> AbusePersistenceFuture<'a, ()> {
        Box::pin(async move {
            challenge_cleanup::cleanup(&self.pool, &self.effects, window_seconds, stale_seconds)
                .await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{PgPool, PostgresAbusePersistence};

    #[test]
    fn persistence_adapter_owns_the_pool() {
        fn pool<E>(adapter: &PostgresAbusePersistence<E>) -> &PgPool {
            &adapter.pool
        }

        let _ = pool::<()>;
    }
}
