//! Capability-injected room application boundary.

#![forbid(unsafe_code)]

pub mod cluster_muc_delivery_item;
pub mod cluster_muc_delivery_read;
pub mod cluster_muc_outbox_claim;
pub mod cluster_muc_outbox_housekeeping;
pub mod cluster_muc_outbox_preclaim;
pub mod cluster_muc_outbox_settlement;
pub mod cluster_muc_receipt_claim;
pub mod discussion;
pub mod locked_muc_expiry;
pub mod mix;
pub mod mix_muc;
pub mod mix_service;
pub mod muc_delivery;
pub mod muc_service;
pub mod operation_muc_wake;
pub mod room_delivery_policy;
pub mod sm_teardown_muc;

use northstar_room_core::{
    MucDiscussion, MucDiscussionAdmission, MucRetractionMutation, MucRetractionOutcome,
};
use std::{collections::VecDeque, future::Future, pin::Pin};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MucRetractionCommand<'a> {
    pub mutation: MucRetractionMutation<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MucRetractionValidationError {
    EmptySenderJid,
    EmptyNick,
    EmptyTombstone,
    EmptyActionStanza,
}

pub fn validate_muc_retraction_command(
    cmd: &MucRetractionCommand<'_>,
) -> Result<(), MucRetractionValidationError> {
    if cmd.mutation.sender_jid.trim().is_empty() {
        return Err(MucRetractionValidationError::EmptySenderJid);
    }
    if cmd.mutation.nick.trim().is_empty() {
        return Err(MucRetractionValidationError::EmptyNick);
    }
    if cmd.mutation.tombstone.trim().is_empty() {
        return Err(MucRetractionValidationError::EmptyTombstone);
    }
    if cmd.mutation.action_stanza.trim().is_empty() {
        return Err(MucRetractionValidationError::EmptyActionStanza);
    }
    Ok(())
}

/// Request-owned ordered side effects produced only after a room transaction
/// commits. Admission is bounded before execution and sealing prevents a late
/// caller from appending work while effects are running.
#[derive(Debug)]
pub struct PostCommitPlan<T, const CAPACITY: usize> {
    effects: VecDeque<T>,
    sealed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PostCommitAdmissionError {
    Full,
    Sealed,
}

impl<T, const CAPACITY: usize> Default for PostCommitPlan<T, CAPACITY> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const CAPACITY: usize> PostCommitPlan<T, CAPACITY> {
    pub fn new() -> Self {
        Self {
            effects: VecDeque::with_capacity(CAPACITY),
            sealed: false,
        }
    }

    pub fn try_push(&mut self, effect: T) -> Result<(), PostCommitAdmissionError> {
        if self.sealed {
            return Err(PostCommitAdmissionError::Sealed);
        }
        if self.effects.len() >= CAPACITY {
            return Err(PostCommitAdmissionError::Full);
        }
        self.effects.push_back(effect);
        Ok(())
    }

    pub fn seal(&mut self) {
        self.sealed = true;
    }

    pub async fn run<E, Execute, ExecuteFuture, OnFailure>(
        mut self,
        mut execute: Execute,
        mut on_failure: OnFailure,
    ) where
        Execute: FnMut(T) -> ExecuteFuture,
        ExecuteFuture: Future<Output = Result<(), E>>,
        OnFailure: FnMut(E),
    {
        self.seal();
        while let Some(effect) = self.effects.pop_front() {
            if let Err(error) = execute(effect).await {
                on_failure(error);
            }
        }
    }
}

pub type RepositoryFuture<'a, E> =
    Pin<Box<dyn Future<Output = Result<MucDiscussionAdmission, E>> + Send + 'a>>;

pub trait MucDiscussionRepository: Send + Sync {
    type Error;

    fn admit_discussion<'a>(
        &'a self,
        command: &'a MucDiscussion,
    ) -> RepositoryFuture<'a, Self::Error>;

    /// Compatibility returns remain returned-only. The PostgreSQL adapter
    /// overrides this with the actual transaction's COMMIT observations.
    fn admit_discussion_observed<'a>(
        &'a self,
        request: &'a discussion::Request,
    ) -> RepositoryFuture<'a, Self::Error> {
        self.admit_discussion(request.command())
    }
}

#[derive(Clone)]
pub struct RoomApplication<R> {
    repository: R,
    configured_domain: String,
}

impl<R> RoomApplication<R>
where
    R: MucDiscussionRepository,
{
    pub fn new(repository: R, configured_domain: impl Into<String>) -> Self {
        Self {
            repository,
            configured_domain: configured_domain.into(),
        }
    }

    pub async fn admit_discussion(
        &self,
        command: &MucDiscussion,
    ) -> Result<MucDiscussionAdmission, R::Error> {
        if !command.authority_is_consistent(&self.configured_domain) {
            return Ok(MucDiscussionAdmission::Unauthorized);
        }
        self.repository.admit_discussion(command).await
    }

    pub fn prepare_discussion(&self, command: MucDiscussion) -> discussion::PreparedDiscussion {
        discussion::PreparedDiscussion::new(command, self.configured_domain.clone())
    }

    pub async fn admit_discussion_observed(
        &self,
        request: &discussion::Request,
    ) -> Result<discussion::Completion, discussion::AdmissionError<R::Error>> {
        use discussion::AdmissionError;
        if !request
            .valid_for_domain(&self.configured_domain)
            .map_err(AdmissionError::Observation)?
        {
            return request
                .refuse_invalid_authority()
                .map_err(AdmissionError::Observation);
        }
        request.start().map_err(AdmissionError::Observation)?;
        match self.repository.admit_discussion_observed(request).await {
            Ok(outcome) => request
                .returned(outcome)
                .map_err(AdmissionError::Observation),
            Err(error) => {
                request.failed().map_err(AdmissionError::Observation)?;
                Err(AdmissionError::Repository(error))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use northstar_room_core::{MucActorAuthority, MucActorPrincipal};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use std::task::{Context, Poll, Waker};
    use uuid::Uuid;

    struct Repository {
        calls: Arc<AtomicUsize>,
    }

    fn block_on<F: Future>(future: F) -> F::Output {
        let mut context = Context::from_waker(Waker::noop());
        let mut future = Box::pin(future);
        loop {
            match future.as_mut().poll(&mut context) {
                Poll::Ready(output) => return output,
                Poll::Pending => std::thread::yield_now(),
            }
        }
    }

    impl MucDiscussionRepository for Repository {
        type Error = ();

        fn admit_discussion<'a>(
            &'a self,
            command: &'a MucDiscussion,
        ) -> RepositoryFuture<'a, Self::Error> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Box::pin(async move {
                Ok(MucDiscussionAdmission::Stored {
                    id: command.id,
                    archived: command.archive_eligible,
                })
            })
        }
    }

    fn command(domain: &str) -> MucDiscussion {
        let bare = format!("alice@{domain}");
        let full = format!("{bare}/phone");
        MucDiscussion {
            id: Uuid::from_u128(1),
            room_id: Uuid::from_u128(2),
            actor_scope: bare.clone(),
            origin_id: None,
            sender_jid: full.clone(),
            nick: "Alice".to_owned(),
            stanza: "<message/>".to_owned(),
            encrypted: false,
            archive_eligible: true,
            unarchived_stanza_bytes: None,
            retention_days: 0,
            authority: MucActorAuthority {
                expected_room_epoch: Uuid::from_u128(3),
                principal: MucActorPrincipal::Local {
                    user_id: Uuid::from_u128(4),
                    local_domain: domain.to_owned(),
                },
                actor_scope: bare,
                full_jid: full,
                nick: "Alice".to_owned(),
                occupant_incarnation: Uuid::from_u128(5),
                connection_uuid: Uuid::from_u128(6),
                expected_role: "participant".to_owned(),
                expected_affiliation: "member".to_owned(),
                cluster_target: None,
            },
        }
    }

    #[test]
    fn malformed_authority_never_reaches_the_repository() {
        let calls = Arc::new(AtomicUsize::new(0));
        let application = RoomApplication::new(
            Repository {
                calls: Arc::clone(&calls),
            },
            "local.test",
        );
        let result = block_on(application.admit_discussion(&command("evil.test"))).unwrap();
        assert_eq!(result, MucDiscussionAdmission::Unauthorized);
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn valid_authority_invokes_one_repository_operation() {
        let calls = Arc::new(AtomicUsize::new(0));
        let application = RoomApplication::new(
            Repository {
                calls: Arc::clone(&calls),
            },
            "local.test",
        );
        let result = block_on(application.admit_discussion(&command("local.test"))).unwrap();
        assert_eq!(
            result,
            MucDiscussionAdmission::Stored {
                id: Uuid::from_u128(1),
                archived: true,
            }
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn post_commit_plan_is_bounded_and_sealed() {
        let mut plan = PostCommitPlan::<u8, 1>::new();
        assert_eq!(plan.try_push(1), Ok(()));
        assert_eq!(plan.try_push(2), Err(PostCommitAdmissionError::Full));
        plan.seal();
        assert_eq!(plan.try_push(3), Err(PostCommitAdmissionError::Sealed));
    }

    #[test]
    fn post_commit_plan_preserves_order_across_failures() {
        let mut plan = PostCommitPlan::<u8, 3>::new();
        plan.try_push(1).unwrap();
        plan.try_push(2).unwrap();
        plan.try_push(3).unwrap();
        let observed = std::cell::RefCell::new(Vec::new());
        let failures = std::cell::RefCell::new(Vec::new());
        block_on(plan.run(
            |value| {
                observed.borrow_mut().push(value);
                async move {
                    if value == 2 {
                        Err(value)
                    } else {
                        Ok(())
                    }
                }
            },
            |error| failures.borrow_mut().push(error),
        ));
        assert_eq!(*observed.borrow(), vec![1, 2, 3]);
        assert_eq!(*failures.borrow(), vec![2]);
    }

    #[test]
    fn retraction_command_validation() {
        let auth = MucActorAuthority {
            expected_room_epoch: Uuid::nil(),
            principal: MucActorPrincipal::Local {
                user_id: Uuid::nil(),
                local_domain: "example.com".to_string(),
            },
            actor_scope: "user@example.com".to_string(),
            full_jid: "user@example.com/res".to_string(),
            nick: "User".to_string(),
            occupant_incarnation: Uuid::nil(),
            connection_uuid: Uuid::nil(),
            expected_role: "participant".to_string(),
            expected_affiliation: "member".to_string(),
            cluster_target: None,
        };
        let retract_cmd = MucRetractionCommand {
            mutation: MucRetractionMutation {
                action_id: Uuid::new_v4(),
                room_id: Uuid::new_v4(),
                target_id: Uuid::new_v4(),
                expected_stanza: "<message/>",
                actor_scope: "user@example.com",
                sender_jid: "user@example.com/res",
                nick: "User",
                tombstone: "<apply-to/>",
                action_stanza: "<message/>",
                reason: Some("moderation"),
                kind: northstar_room_core::MucRetractionKind::Moderator,
                authority: auth,
                actor_credential: None,
            },
        };
        assert!(validate_muc_retraction_command(&retract_cmd).is_ok());
    }
}

#[cfg(test)]
mod muc_stanza_tests;

#[cfg(test)]
mod post_commit_plan_tests;
