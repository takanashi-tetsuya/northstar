use super::*;
use futures::FutureExt;
use std::{future::pending, io::Write, panic::AssertUnwindSafe, sync::Mutex, task::Poll};

#[tokio::test]
async fn supplied_session_frame_keeps_registered_room_owners_through_actual_retirement() {
    use northstar_room_application::mix_service::foreground::fixture as mix_fixture;
    use northstar_room_application::muc_service::discussion::fixture as muc_fixture;

    for complete in [false, true] {
        let id = Uuid::from_u128(if complete { 701 } else { 702 });
        let frame = FrameExecution::for_saved_case(ClientTransport::Tcp, "<message/>", id);
        frame.enter(Stage::MucPolicy);
        let before = frame.observation_for_saved_case();
        let sessions = SessionExecutions::for_saved_frame(frame.clone());
        let current = sessions.current.as_ref().unwrap();
        assert!(Arc::ptr_eq(&current.0, &frame.0));
        assert_eq!(current.observation_for_saved_case(), before);
        let auth = sessions.auth_origin().unwrap();
        assert!(Arc::ptr_eq(&auth.0, &frame.0));
        assert_eq!(
            sessions.direct_operation().unwrap().snapshot().operation,
            id
        );

        let application = muc_fixture::application(muc_fixture::Cut::Return);
        let muc_prepared = application.prepare_discussion(muc_fixture::command(false, false));
        let mix_prepared = mix_fixture::prepared(false);
        let muc = sessions.muc_discussion(&muc_prepared).unwrap().unwrap();
        let mix = sessions
            .mix_foreground(|| Ok(mix_prepared.clone()))
            .unwrap()
            .unwrap();
        // Wrapping a populated frame must preserve its already-owned slots.
        let rewrapped = SessionExecutions::for_saved_frame(frame.clone());
        let muc_again = rewrapped.muc_discussion(&muc_prepared).unwrap().unwrap();
        let mix_again = rewrapped
            .mix_foreground(|| Ok(mix_prepared.clone()))
            .unwrap()
            .unwrap();
        assert_eq!(muc_again.snapshot(), muc.snapshot());
        assert_eq!(mix_again.snapshot(), mix.snapshot());
        assert!(muc.snapshot().terminal.is_none());
        assert!(mix.snapshot().terminal.is_none());

        let muc_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mix_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let muc_marker = MucChildDropMarker {
            owner: muc.clone(),
            dropped: muc_dropped.clone(),
        };
        let mix_marker = MixChildDropMarker {
            owner: mix.clone(),
            dropped: mix_dropped.clone(),
        };
        let mut runner = Box::pin(frame.run(async {
            let _muc_marker = muc_marker;
            let _mix_marker = mix_marker;
            sessions.enter(Stage::MixAdmission);
            if !complete {
                pending::<()>().await;
            }
            Ok(())
        }));
        if complete {
            assert!(matches!(futures::poll!(&mut runner), Poll::Ready(Ok(()))));
        } else {
            assert!(futures::poll!(&mut runner).is_pending());
        }
        drop(runner);
        assert!(muc_dropped.load(Ordering::Relaxed));
        assert!(mix_dropped.load(Ordering::Relaxed));
        assert_eq!(
            muc.snapshot().terminal,
            Some(if complete {
                discussion::TerminalReason::Completed
            } else {
                discussion::TerminalReason::Cancelled
            })
        );
        assert_eq!(
            mix.snapshot().terminal,
            Some(if complete {
                foreground::TerminalReason::Completed
            } else {
                foreground::TerminalReason::Cancelled
            })
        );
        assert_eq!(muc_again.snapshot(), muc.snapshot());
        assert_eq!(mix_again.snapshot(), mix.snapshot());
        assert_eq!(
            frame.observation_for_saved_case(),
            FrameObservation {
                operation_id: id,
                stage_raw: Stage::MixAdmission as u8,
                outcome_raw: if complete {
                    Outcome::Completed as u8
                } else {
                    Outcome::Cancelled as u8
                },
            }
        );
    }
}

#[tokio::test]
async fn supplied_retired_session_frame_preserves_existing_authority_guards_and_slots() {
    use northstar_room_application::mix_service::foreground::fixture as mix_fixture;
    use northstar_room_application::muc_service::discussion::fixture as muc_fixture;

    for complete in [false, true] {
        for populated in [false, true] {
            let frame = FrameExecution::for_saved_case(
                ClientTransport::Tcp,
                "<message/>",
                Uuid::from_u128(801),
            );
            let application = muc_fixture::application(muc_fixture::Cut::Return);
            let muc_prepared = application.prepare_discussion(muc_fixture::command(false, false));
            let mix_prepared = mix_fixture::prepared(false);
            let initial = SessionExecutions::for_saved_frame(frame.clone());
            let owners = populated.then(|| {
                (
                    initial.muc_discussion(&muc_prepared).unwrap().unwrap(),
                    initial
                        .mix_foreground(|| Ok(mix_prepared.clone()))
                        .unwrap()
                        .unwrap(),
                )
            });
            frame.enter(Stage::MucAdmission);
            if complete {
                frame.run(async { Ok(()) }).await.unwrap();
            } else {
                drop(frame.run(pending::<anyhow::Result<()>>()));
            }
            drop(initial);
            let before = frame.observation_for_saved_case();
            let direct_before = frame.direct_operation().snapshot();
            let room_before = owners
                .as_ref()
                .map(|(muc, mix)| (muc.snapshot(), mix.snapshot()));
            let reused = SessionExecutions::for_saved_frame(frame.clone());
            assert!(Arc::ptr_eq(&reused.current.as_ref().unwrap().0, &frame.0));
            assert!(reused.auth_origin().is_none());
            assert!(reused.direct_operation().is_none());
            assert!(matches!(
                reused.muc_discussion(&muc_prepared),
                Err(discussion::Rejected::Retired)
            ));
            let preparation_calls = std::cell::Cell::new(0);
            assert!(matches!(
                reused.mix_foreground(|| {
                    preparation_calls.set(preparation_calls.get() + 1);
                    Ok(mix_prepared.clone())
                }),
                Err(foreground::Rejected::Retired)
            ));
            assert_eq!(preparation_calls.get(), 0);
            assert!(matches!(
                frame.0.muc_discussion.register(&muc_prepared),
                Err(discussion::Rejected::Retired)
            ));
            assert!(matches!(
                frame.0.mix_foreground.register(&mix_prepared),
                Err(foreground::Rejected::Retired)
            ));
            assert_eq!(frame.observation_for_saved_case(), before);
            assert_eq!(frame.direct_operation().snapshot(), direct_before);
            assert_eq!(
                owners
                    .as_ref()
                    .map(|(muc, mix)| (muc.snapshot(), mix.snapshot())),
                room_before
            );
        }
    }
}

#[test]
fn copied_frame_observation_keeps_actual_identity_and_stage_without_retaining_owner() {
    let supplied_id = Uuid::from_u128(501);
    let supplied = FrameExecution::for_saved_case(ClientTransport::Tcp, "<message/>", supplied_id);
    assert_eq!(supplied.operation_id(), supplied_id);
    for frame in [execution(), supplied] {
        let operation_id = frame.operation_id();
        let owners = Arc::strong_count(&frame.0);
        let initial = frame.observation_for_saved_case();
        let copied = initial;
        assert_eq!(
            initial,
            FrameObservation {
                operation_id,
                stage_raw: Stage::Validation as u8,
                outcome_raw: Outcome::Pending as u8,
            }
        );
        for stage in [Stage::Handler, Stage::SmCheckpoint, Stage::MessageRouting] {
            frame.enter(stage);
            assert_eq!(
                frame.observation_for_saved_case(),
                FrameObservation {
                    operation_id,
                    stage_raw: stage as u8,
                    outcome_raw: Outcome::Pending as u8,
                }
            );
        }
        assert_eq!(copied, initial);
        assert_eq!(copied.stage_raw, Stage::Validation as u8);
        assert_eq!(Arc::strong_count(&frame.0), owners);
    }
}

#[tokio::test(start_paused = true)]
async fn copied_frame_observation_follows_actual_runner_retirement_after_child_drop() {
    #[derive(Clone, Copy)]
    enum Cut {
        Unpolled,
        Pending,
        Completed,
        Failed,
        TimedOut,
        Panicked,
    }
    for (cut, expected_outcome, expected_terminal) in [
        (Cut::Unpolled, Outcome::Cancelled, TerminalReason::Cancelled),
        (Cut::Pending, Outcome::Cancelled, TerminalReason::Cancelled),
        (
            Cut::Completed,
            Outcome::Completed,
            TerminalReason::Completed,
        ),
        (
            Cut::Failed,
            Outcome::BackendFailure,
            TerminalReason::BackendFailure,
        ),
        (Cut::TimedOut, Outcome::TimedOut, TerminalReason::TimedOut),
        (Cut::Panicked, Outcome::Panicked, TerminalReason::Panicked),
    ] {
        let frame = execution();
        let owner = frame.direct_operation();
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let marker = ChildDropMarker {
            owner: owner.clone(),
            dropped: dropped.clone(),
        };
        let child_frame = frame.clone();
        let mut runner = Box::pin(frame.run(async move {
            let _marker = marker;
            child_frame.enter(Stage::MessageRouting);
            match cut {
                Cut::Completed => Ok(()),
                Cut::Failed => Err(anyhow::anyhow!("controlled observation failure")),
                Cut::Panicked => panic!("controlled observation poll panic"),
                _ => pending::<anyhow::Result<()>>().await,
            }
        }));
        // Every possible writer is local to this test. No task is spawned;
        // the runner and its captured clone are idle at these read cuts.
        match cut {
            Cut::Unpolled => {}
            Cut::Pending | Cut::TimedOut => {
                assert!(futures::poll!(&mut runner).is_pending());
                let pending = frame.observation_for_saved_case();
                assert_eq!(pending.operation_id, frame.operation_id());
                assert_eq!(pending.stage_raw, Stage::MessageRouting as u8);
                assert_eq!(pending.outcome_raw, Outcome::Pending as u8);
                if matches!(cut, Cut::TimedOut) {
                    tokio::time::advance(FRAME_BUDGET).await;
                    assert!(matches!(
                        futures::poll!(&mut runner),
                        Poll::Ready(Err(FrameFailure::TimedOut))
                    ));
                }
            }
            Cut::Completed => {
                assert!(matches!(futures::poll!(&mut runner), Poll::Ready(Ok(()))));
            }
            Cut::Failed => {
                assert!(matches!(
                    futures::poll!(&mut runner),
                    Poll::Ready(Err(FrameFailure::Backend(_)))
                ));
            }
            Cut::Panicked => {
                assert!(AssertUnwindSafe(&mut runner).catch_unwind().await.is_err());
            }
        }
        drop(runner);
        assert!(dropped.load(Ordering::Relaxed));
        assert_eq!(owner.snapshot().terminal, Some(expected_terminal));
        assert_eq!(
            frame.observation_for_saved_case(),
            FrameObservation {
                operation_id: frame.operation_id(),
                stage_raw: if matches!(cut, Cut::Unpolled) {
                    Stage::Validation as u8
                } else {
                    Stage::MessageRouting as u8
                },
                outcome_raw: expected_outcome as u8,
            }
        );
    }
}

#[tokio::test]
async fn copied_frame_observation_keeps_prior_outcome_during_pending_publication() {
    let frame = execution();
    frame
        .run(async {
            frame.enter(Stage::Handler);
            Ok(())
        })
        .await
        .unwrap();
    let completed = frame.observation_for_saved_case();
    let mut publication =
        Box::pin(frame.observe_publication(async { pending::<PublicationResult>().await }));
    assert!(futures::poll!(&mut publication).is_pending());
    // This local, unspawned future cannot advance between these reads.
    // Publication entry changes the stage, not the prior frame outcome.
    assert_eq!(
        frame.observation_for_saved_case(),
        FrameObservation {
            operation_id: frame.operation_id(),
            stage_raw: Stage::AuthPublication as u8,
            outcome_raw: Outcome::Completed as u8,
        }
    );
    drop(publication);
    assert_eq!(
        frame.observation_for_saved_case(),
        FrameObservation {
            operation_id: frame.operation_id(),
            stage_raw: Stage::AuthPublication as u8,
            outcome_raw: Outcome::Cancelled as u8,
        }
    );
    assert_eq!(completed.stage_raw, Stage::Handler as u8);
    assert_eq!(completed.outcome_raw, Outcome::Completed as u8);
}

#[tokio::test]
async fn copied_frame_observation_follows_actual_publication_results() {
    for (result, expected_outcome, expected_success) in [
        (PublicationResult::Completed, Outcome::Completed, true),
        (
            PublicationResult::BackendFailure,
            Outcome::BackendFailure,
            false,
        ),
        (
            PublicationResult::IntegrityRejected,
            Outcome::IntegrityRejected,
            false,
        ),
        (
            PublicationResult::CredentialRejected,
            Outcome::CredentialRejected,
            false,
        ),
        (
            PublicationResult::RouteRejected,
            Outcome::RouteRejected,
            false,
        ),
        (
            PublicationResult::CompletedWithDeferredNotification,
            Outcome::CompletedWithDeferredNotification,
            true,
        ),
    ] {
        let frame = execution();
        frame.run(async { Ok(()) }).await.unwrap();
        let stage = if matches!(result, PublicationResult::CompletedWithDeferredNotification) {
            Stage::ReplacementNotification
        } else {
            Stage::CapsPublication
        };
        assert_eq!(
            frame
                .observe_publication(async {
                    frame.enter(stage);
                    result
                })
                .await,
            expected_success
        );
        assert_eq!(
            frame.observation_for_saved_case(),
            FrameObservation {
                operation_id: frame.operation_id(),
                stage_raw: stage as u8,
                outcome_raw: expected_outcome as u8,
            }
        );
    }
}

#[test]
fn copied_frame_observation_preserves_literal_unknown_raw_values() {
    let frame = execution();
    for (stage_raw, outcome_raw) in [(18, 10), (254, 255), (255, 254)] {
        // Test-only malformed-state injection. No runner or other frame
        // clone exists; the getter must not coerce either unknown byte.
        frame.0.stage.store(stage_raw, Ordering::Relaxed);
        frame.0.outcome.store(outcome_raw, Ordering::Relaxed);
        assert_eq!(
            frame.observation_for_saved_case(),
            FrameObservation {
                operation_id: frame.operation_id(),
                stage_raw,
                outcome_raw,
            }
        );
        assert_eq!(frame.0.stage.load(Ordering::Relaxed), stage_raw);
        assert_eq!(frame.0.outcome.load(Ordering::Relaxed), outcome_raw);
    }
}

struct CredentialChildDrop {
    observation: publication::CredentialObservation,
    dropped: Arc<std::sync::atomic::AtomicBool>,
    panic_on_drop: bool,
}
impl Drop for CredentialChildDrop {
    fn drop(&mut self) {
        assert!(
            self.observation.snapshot().handler.is_none(),
            "credential handler retired before child destruction"
        );
        self.dropped.store(true, Ordering::Relaxed);
        assert!(
            !self.panic_on_drop,
            "controlled credential child destructor panic"
        );
    }
}
#[derive(Clone, Copy)]
enum CredentialFrameCut {
    Unpolled,
    Preparation,
    Rollback,
    Commit,
    ReturnedReceipt,
    Timeout,
    PollPanic,
    DropPanic,
}
#[tokio::test(start_paused = true)]
async fn credential_attempts_survive_actual_frame_pending_timeout_and_unwind_cuts() {
    use northstar_auth_application::authentication::{
        AuthenticationResult, CredentialCommitReceipt, FastCommitPlan,
    };
    use publication::{
        CredentialCall, CredentialInvocation, CredentialKind, CredentialPreparation,
        CredentialReturned, CredentialRollbackSite, CredentialTerminal, HandlerReturn,
        PreparationResult,
    };
    for cut in [
        CredentialFrameCut::Unpolled,
        CredentialFrameCut::Preparation,
        CredentialFrameCut::Rollback,
        CredentialFrameCut::Commit,
        CredentialFrameCut::ReturnedReceipt,
        CredentialFrameCut::Timeout,
        CredentialFrameCut::PollPanic,
        CredentialFrameCut::DropPanic,
    ] {
        let frame = FrameExecution::new(ClientTransport::Tcp, "<authenticate/>");
        let prepared = frame
            .prepare_credential(CredentialKind::UnboundFast, Uuid::from_u128(3))
            .unwrap();
        let observation = prepared.observation();
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let marker = CredentialChildDrop {
            observation: observation.clone(),
            dropped: dropped.clone(),
            panic_on_drop: matches!(cut, CredentialFrameCut::DropPanic),
        };
        let origin = frame.clone();
        let mut runner = Box::pin(frame.run(async move {
            let _marker = marker;
            let plan = FastCommitPlan::default();
            let invocation = prepared.fast(
                Uuid::from_u128(2),
                northstar_session_application::AuthGeneration::new(7),
                &plan,
                None,
                Uuid::from_u128(3),
            )?;
            invocation.enter_fast(
                Uuid::from_u128(2),
                northstar_session_application::AuthGeneration::new(7),
                &plan,
                None,
                Uuid::from_u128(3),
            )?;
            CredentialInvocation::begin(
                Some(&invocation),
                std::future::ready(Ok::<(), std::io::Error>(())),
            )
            .await
            .map_err(publication::credential_error)?;
            CredentialInvocation::eligibility(
                Some(&invocation),
                std::future::ready(Ok::<_, std::io::Error>(Some(true))),
            )
            .await
            .map_err(publication::credential_error)?;
            invocation.transaction_returned();
            invocation.preparation_entered(CredentialPreparation::Stage);
            if matches!(cut, CredentialFrameCut::Preparation) {
                pending::<()>().await;
            }
            invocation.stage_returned(&Ok(None));
            invocation.preparation_entered(CredentialPreparation::Fast);
            invocation.preparation_returned(
                CredentialPreparation::Fast,
                if matches!(cut, CredentialFrameCut::Rollback) {
                    PreparationResult::Absent
                } else {
                    PreparationResult::Present
                },
            );
            if matches!(cut, CredentialFrameCut::Rollback) {
                CredentialInvocation::rollback(
                    Some(&invocation),
                    CredentialRollbackSite::FastExpired,
                    pending::<std::result::Result<(), std::io::Error>>(),
                )
                .await
                .map_err(publication::credential_error)?;
            }
            CredentialInvocation::commit(Some(&invocation), async {
                if !matches!(cut, CredentialFrameCut::ReturnedReceipt) {
                    assert!(
                        !matches!(cut, CredentialFrameCut::PollPanic),
                        "controlled credential poll panic"
                    );
                    pending::<()>().await;
                }
                Ok::<(), std::io::Error>(())
            })
            .await
            .map_err(publication::credential_error)?;
            let receipt = CredentialCommitReceipt::new(None, None, None);
            invocation.constructed(&receipt);
            let result = AuthenticationResult::Authenticated(receipt);
            invocation.fast_returned(&result);
            drop(invocation);
            let AuthenticationResult::Authenticated(receipt) = result else {
                unreachable!()
            };
            let owner = crate::auth_publication::KnownCredentialOwner::from_observed(
                receipt,
                origin.clone(),
                Uuid::from_u128(3),
                &prepared,
            )?;
            origin.retain_auth_receipt(owner.observation().clone())?;
            let _owner = owner;
            pending::<()>().await;
            Ok(())
        }));
        if matches!(cut, CredentialFrameCut::PollPanic) {
            assert!(AssertUnwindSafe(runner.as_mut())
                .catch_unwind()
                .await
                .is_err());
        } else if !matches!(cut, CredentialFrameCut::Unpolled) {
            assert!(futures::poll!(&mut runner).is_pending());
        }
        if matches!(cut, CredentialFrameCut::Timeout) {
            tokio::time::advance(frame.0.policy.budget + std::time::Duration::from_millis(1)).await;
            assert!(matches!(runner.as_mut().await, Err(FrameFailure::TimedOut)));
        }
        let dropped_runner = std::panic::catch_unwind(AssertUnwindSafe(|| drop(runner)));
        assert_eq!(
            dropped_runner.is_err(),
            matches!(cut, CredentialFrameCut::DropPanic)
        );
        assert!(dropped.load(Ordering::Relaxed));
        let snapshot = observation.snapshot();
        assert_eq!(
            snapshot.handler,
            Some(match cut {
                CredentialFrameCut::Timeout => HandlerReturn::TimedOut,
                CredentialFrameCut::PollPanic | CredentialFrameCut::DropPanic =>
                    HandlerReturn::Panicked,
                _ => HandlerReturn::Cancelled,
            })
        );
        assert_eq!(
            snapshot.commit,
            match cut {
                CredentialFrameCut::Unpolled
                | CredentialFrameCut::Preparation
                | CredentialFrameCut::Rollback => CredentialCall::NotEntered,
                CredentialFrameCut::ReturnedReceipt => CredentialCall::Ok,
                _ => CredentialCall::Entered,
            }
        );
        assert_eq!(
            snapshot.rollback,
            if matches!(cut, CredentialFrameCut::Rollback) {
                Some((CredentialRollbackSite::FastExpired, CredentialCall::Entered))
            } else {
                None
            }
        );
        assert_eq!(
            snapshot.returned,
            if matches!(cut, CredentialFrameCut::ReturnedReceipt) {
                Some(CredentialReturned::Authenticated)
            } else {
                None
            }
        );
        if matches!(cut, CredentialFrameCut::Unpolled) {
            assert!(!snapshot.service_started);
            assert!(snapshot.call_terminal.is_none());
        }
        if matches!(cut, CredentialFrameCut::ReturnedReceipt) {
            assert!(snapshot.transferred);
            assert_eq!(snapshot.call_terminal, Some(CredentialTerminal::Returned));
        }
        assert!(frame
            .prepare_credential(CredentialKind::Resume, Uuid::from_u128(3))
            .is_err());
    }
}
#[tokio::test]
async fn credential_registration_closes_atomically_before_retirement_snapshots() {
    let frame = FrameExecution::new(ClientTransport::Tcp, "<authenticate/>");
    let first = frame
        .prepare_credential(publication::CredentialKind::Resume, Uuid::from_u128(3))
        .unwrap();
    let original = first.observation().snapshot();
    assert!(frame
        .prepare_credential(publication::CredentialKind::Resume, Uuid::from_u128(3))
        .is_err());
    assert_eq!(first.observation().snapshot(), original);
    let retained = {
        let attempts = frame.0.credential_attempts.lock().unwrap();
        assert_eq!(attempts.slots.iter().flatten().count(), 1);
        attempts.slots[publication::CredentialKind::Resume.index()]
            .as_ref()
            .unwrap()
            .clone()
    };
    assert_eq!(retained.snapshot().attempt, original.attempt);
    frame.run(async { Ok(()) }).await.unwrap();
    assert!(frame.0.credential_attempts.lock().unwrap().closed);
    assert!(frame
        .prepare_credential(publication::CredentialKind::Binding, Uuid::from_u128(3))
        .is_err());
    assert_eq!(
        first.observation().snapshot().handler,
        Some(publication::HandlerReturn::Completed)
    );
    assert_eq!(
        frame
            .0
            .credential_attempts
            .lock()
            .unwrap()
            .slots
            .iter()
            .flatten()
            .count(),
        1
    );
}

#[tokio::test]
async fn supplied_frame_identity_preserves_initial_policy_and_actual_runner_retirement() {
    let id = Uuid::from_u128(101);
    let raw = "<message type='chat'/>";
    let frame = FrameExecution::for_saved_case(ClientTransport::Tcp, raw, id);
    let policy = Policy::for_frame(ClientTransport::Tcp, raw);
    assert_eq!(frame.0.operation_id, id);
    assert_eq!(frame.0.policy.budget, policy.budget);
    assert_eq!(frame.0.policy.transport, policy.transport);
    assert_eq!(frame.0.policy.operation, policy.operation);
    assert_eq!(
        frame.0.stage.load(Ordering::Relaxed),
        Stage::Validation as u8
    );
    assert_eq!(
        frame.0.outcome.load(Ordering::Relaxed),
        Outcome::Pending as u8
    );
    let retained = frame.direct_operation();
    let mut runner = Box::pin(frame.run(async {
        let request = northstar_abuse_policy::MessageAdmissionRequest {
            actor_id: Uuid::from_u128(1),
            account_bare: "alice@example.test",
            normalized_target: "bob@example.test",
            origin_id: None,
            normalized_payload: raw,
            pow_intent_payload: raw,
            subject: "message",
            actors: &[],
            proof: None,
        };
        let _issued = retained.begin(&request).unwrap();
        pending::<()>().await;
        Ok(())
    }));
    assert!(retained.snapshot().reservation.is_none());
    assert!(futures::poll!(&mut runner).is_pending());
    drop(runner);
    let snapshot = retained.snapshot();
    assert_eq!(snapshot.terminal, Some(TerminalReason::Cancelled));
    let begin = snapshot.reservation.unwrap();
    assert_eq!(begin.witness.effect().correlation.operation, id);
    assert!(!begin.effect_started);
    assert!(matches!(
        begin.witness.knowledge(),
        northstar_abuse_policy::admission_execution::Knowledge::NoCommitRequested
    ));
}

#[derive(Clone, Default)]
struct TraceCapture(Arc<Mutex<Vec<u8>>>);

impl Write for TraceCapture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl TraceCapture {
    fn install() -> (Self, tracing::subscriber::DefaultGuard) {
        Self::install_with_filter("off,northstar_server::xmpp::frame_execution=debug")
    }

    fn install_with_filter(filter: &str) -> (Self, tracing::subscriber::DefaultGuard) {
        // While only one subscriber is registered, a callsite takes its interest from the
        // subscriber of whichever thread hits it first: a test thread without one caches
        // `never`, and this capture then misses the callsite's events. A global no-op
        // subscriber keeps a second one registered, so a callsite's interest combines every
        // live subscriber.
        static GLOBAL_NO_OP: std::sync::Once = std::sync::Once::new();
        GLOBAL_NO_OP.call_once(|| {
            // Any other global subscriber would serve as well.
            let _ = tracing::subscriber::set_global_default(
                tracing::subscriber::NoSubscriber::default(),
            );
        });
        let capture = Self::default();
        let writer = capture.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .json()
            .with_ansi(false)
            .with_target(true)
            .with_env_filter(filter)
            .with_writer(move || writer.clone())
            .finish();
        // These tests use Tokio's current-thread runtime. The subscriber
        // is local to this test thread, including its awaited futures.
        let guard = tracing::subscriber::set_default(subscriber);
        (capture, guard)
    }

    fn events(&self) -> Vec<serde_json::Value> {
        let bytes = self.0.lock().unwrap();
        std::str::from_utf8(&bytes)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

fn assert_one_trace_pair(
    events: &[serde_json::Value],
    operation_id: Uuid,
    phase: &str,
    expected_outcome: &str,
    expected_stage: &str,
) -> serde_json::Value {
    let operation_id = operation_id.to_string();
    let phase_events = events
        .iter()
        .filter(|event| {
            event["fields"]["operation_id"] == operation_id && event["fields"]["phase"] == phase
        })
        .collect::<Vec<_>>();
    let starts = phase_events
        .iter()
        .filter(|event| event["fields"]["message"] == "C2S execution started")
        .collect::<Vec<_>>();
    let terminals = phase_events
        .iter()
        .filter(|event| event["fields"]["message"] == "C2S execution finished")
        .collect::<Vec<_>>();
    assert_eq!(starts.len(), 1, "one start for {operation_id}/{phase}");
    assert_eq!(
        terminals.len(),
        1,
        "one terminal for {operation_id}/{phase}"
    );
    let terminal = terminals[0];
    assert_eq!(terminal["fields"]["outcome"], expected_outcome);
    assert_eq!(terminal["fields"]["stage"], expected_stage);
    assert_eq!(
        terminal["level"],
        if expected_outcome == "completed" {
            "DEBUG"
        } else {
            "WARN"
        }
    );
    assert_eq!(
        starts[0]["fields"]["sequence"],
        terminal["fields"]["sequence"]
    );
    assert_eq!(starts[0]["fields"]["outcome"], "pending");
    for event in &phase_events {
        assert_eq!(event["target"], "northstar_server::xmpp::frame_execution");
        let fields = event["fields"].as_object().unwrap();
        assert_eq!(fields.len(), 11, "bounded event field allowlist");
        for name in [
            "message",
            "operation_id",
            "sequence",
            "transport",
            "operation",
            "phase",
            "stage",
            "outcome",
            "elapsed_ms",
            "bounded",
            "budget_ms",
        ] {
            assert!(fields.contains_key(name), "missing event field {name}");
        }
    }
    (**terminal).clone()
}

fn execution() -> FrameExecution {
    FrameExecution::new(ClientTransport::Tcp, "<message/>")
}

fn outcome(execution: &FrameExecution) -> u8 {
    execution.0.outcome.load(Ordering::Relaxed)
}

struct MixChildDropMarker {
    owner: foreground::Observation,
    dropped: Arc<std::sync::atomic::AtomicBool>,
}
impl Drop for MixChildDropMarker {
    fn drop(&mut self) {
        assert_eq!(
            self.owner.snapshot().terminal,
            None,
            "MIX owner retired before child destruction"
        );
        self.dropped.store(true, Ordering::Relaxed);
    }
}

#[tokio::test(start_paused = true)]
async fn mix_foreground_receipt_survives_actual_frame_boundaries_without_generic_finalize() {
    use northstar_room_application::mix::{KnowledgeClass, ReturnClass, Wake};
    use northstar_room_application::mix_service::foreground::fixture;
    use northstar_room_application::mix_service::foreground::fixture::{Calls, Cut};
    for cut in 0..9 {
        let effect_cut = match cut {
            1 => Cut::BeforeCommit,
            2 => Cut::DuringCommit,
            3 | 7 => Cut::AfterReceipt,
            5 => Cut::PanicAfterReceipt,
            8 => Cut::FailAfterReceipt,
            _ => Cut::Return,
        };
        let prepared = fixture::prepared(false);
        let mut sessions = SessionExecutions::default();
        let execution = sessions.begin(ClientTransport::Tcp, "<message type='groupchat'/>");
        let owner = sessions
            .mix_foreground(|| Ok(prepared.clone()))
            .unwrap()
            .unwrap();
        let request = owner
            .store_request(fixture::command(false), fixture::publisher_identity())
            .unwrap();
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let marker = MixChildDropMarker {
            owner: owner.clone(),
            dropped: dropped.clone(),
        };
        let calls = Arc::new(Calls::default());
        let child_calls = calls.clone();
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        let child_gate = gate.clone();
        let mut runner = Box::pin(execution.run(async move {
            let _marker = marker;
            let _admission = child_gate.lock().await;
            let completion = fixture::admit(&request, effect_cut, true, &child_calls).await?;
            if cut == 4 {
                pending::<()>().await;
            }
            let (_, wake) = completion.into_wake(request.observation())?;
            if let Some(wake) = wake {
                wake.invoke(|| {
                    child_calls.wake.fetch_add(1, Ordering::Relaxed);
                })?;
            }
            Ok(())
        }));
        match cut {
            0 => {}
            5 => {
                let payload = AssertUnwindSafe(&mut runner)
                    .catch_unwind()
                    .await
                    .unwrap_err();
                assert_eq!(
                    payload.downcast_ref::<&str>(),
                    Some(&"MIX receipt-before-return panic")
                );
            }
            6 => assert!(matches!(futures::poll!(&mut runner), Poll::Ready(Ok(())))),
            8 => assert!(matches!(
                futures::poll!(&mut runner),
                Poll::Ready(Err(FrameFailure::Backend(_)))
            )),
            _ => {
                assert!(futures::poll!(&mut runner).is_pending());
                assert!(gate.try_lock().is_err());
                if cut == 7 {
                    tokio::time::advance(FRAME_BUDGET).await;
                    assert!(matches!(
                        futures::poll!(&mut runner),
                        Poll::Ready(Err(FrameFailure::TimedOut))
                    ));
                }
            }
        }
        drop(runner);
        assert!(dropped.load(Ordering::Relaxed));
        assert!(gate.try_lock().is_ok());
        assert_eq!(
            calls.repository.load(Ordering::Relaxed),
            usize::from(cut != 0)
        );
        assert_eq!(calls.commit.load(Ordering::Relaxed), usize::from(cut >= 2));
        assert_eq!(calls.wake.load(Ordering::Relaxed), usize::from(cut == 6));
        let summary = owner.snapshot().summary();
        assert_eq!(
            summary.knowledge,
            match cut {
                0 | 1 => KnowledgeClass::NoCommitRequested,
                2 => KnowledgeClass::CommitCallEntered,
                _ => KnowledgeClass::ReceiptKnown,
            }
        );
        assert_eq!(
            summary.returned,
            match cut {
                4 | 6 => ReturnClass::Stored,
                8 => ReturnClass::Error,
                _ => ReturnClass::NotReturned,
            }
        );
        assert_eq!(
            summary.wake,
            match cut {
                4 => Wake::Ready,
                6 => Wake::Invoked,
                _ => Wake::Unavailable,
            }
        );
        assert_eq!(
            summary.terminal,
            Some(match cut {
                5 => foreground::TerminalReason::Panicked,
                6 => foreground::TerminalReason::Completed,
                7 => foreground::TerminalReason::TimedOut,
                8 => foreground::TerminalReason::BackendFailure,
                _ => foreground::TerminalReason::Cancelled,
            })
        );
        assert!(execution
            .direct_operation()
            .snapshot()
            .finalization
            .is_none());
        assert!(matches!(
            sessions.mix_foreground(|| Ok(prepared.clone())),
            Err(foreground::Rejected::Retired)
        ));
    }
}

#[tokio::test]
async fn mix_foreground_slot_rejects_conflicts_and_retirement_without_legacy_fallback() {
    use northstar_room_application::mix_service::foreground::fixture;
    let prepared = fixture::prepared(false);
    let copied_input = fixture::prepared(false);
    let mut sessions = SessionExecutions::default();
    assert!(sessions
        .mix_foreground(|| Ok(prepared.clone()))
        .unwrap()
        .is_none());
    let preparation_calls = std::cell::Cell::new(0);
    assert!(sessions
        .mix_foreground(|| {
            preparation_calls.set(preparation_calls.get() + 1);
            Err(foreground::Rejected::Input)
        })
        .unwrap()
        .is_none());
    assert_eq!(
        preparation_calls.get(),
        0,
        "absent frame must not validate observed ingress"
    );
    let first = sessions.begin(ClientTransport::Bosh, "<message/>");
    let owner = sessions
        .mix_foreground(|| Ok(prepared.clone()))
        .unwrap()
        .unwrap();
    assert!(matches!(
        sessions.mix_foreground(|| Ok(copied_input.clone())),
        Err(foreground::Rejected::Input)
    ));
    drop(first.run(async { pending::<anyhow::Result<()>>().await }));
    let frozen = owner.snapshot();
    assert!(matches!(
        sessions.mix_foreground(|| Ok(prepared.clone())),
        Err(foreground::Rejected::Retired)
    ));
    assert!(matches!(
        sessions.mix_foreground(|| {
            preparation_calls.set(preparation_calls.get() + 1);
            Ok(prepared.clone())
        }),
        Err(foreground::Rejected::Retired)
    ));
    assert_eq!(
        preparation_calls.get(),
        0,
        "retired frame must reject before preparation"
    );
    assert!(matches!(
        first.0.mix_foreground.register(&prepared),
        Err(foreground::Rejected::Retired)
    ));
    let next = sessions.begin(ClientTransport::Bosh, "<message/>");
    let next_owner = sessions
        .mix_foreground(|| Ok(copied_input.clone()))
        .unwrap()
        .unwrap();
    next.run(async { Ok(()) }).await.unwrap();
    assert_eq!(owner.snapshot(), frozen);
    assert_eq!(
        next_owner.snapshot().terminal,
        Some(foreground::TerminalReason::Completed)
    );
    let empty = sessions.begin(ClientTransport::Bosh, "<iq/>");
    empty.run(async { Ok(()) }).await.unwrap();
    assert!(matches!(
        empty.0.mix_foreground.register(&prepared),
        Err(foreground::Rejected::Retired)
    ));
}

struct MucChildDropMarker {
    owner: discussion::Observation,
    dropped: Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for MucChildDropMarker {
    fn drop(&mut self) {
        assert_eq!(
            self.owner.snapshot().terminal,
            None,
            "MUC owner retired before child destruction"
        );
        self.dropped.store(true, Ordering::Relaxed);
    }
}

#[tokio::test(start_paused = true)]
async fn muc_receipt_return_and_terminal_survive_actual_frame_drop_timeout_and_panic() {
    use northstar_room_application::discussion::{
        AcceptanceClass, AdmissionError, KnowledgeClass, ReturnClass,
    };
    use northstar_room_application::muc_service::discussion::fixture;
    use northstar_room_application::muc_service::discussion::fixture::Cut;
    for cut in 0..9 {
        let application = fixture::application(match cut {
            1 => Cut::BeforeCommit,
            2 => Cut::DuringCommit,
            3 | 7 => Cut::AfterReceipt,
            5 => Cut::PanicAfterReceipt,
            8 => Cut::FailAfterReceipt,
            _ => Cut::Return,
        });
        let prepared = application.prepare_discussion(fixture::command(false, false));
        let mut sessions = SessionExecutions::default();
        let execution = sessions.begin(ClientTransport::Tcp, "<message type='groupchat'/>");
        let owner = sessions.muc_discussion(&prepared).unwrap().unwrap();
        let request = owner.request().unwrap();
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let marker = MucChildDropMarker {
            owner: owner.clone(),
            dropped: dropped.clone(),
        };
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        let child_gate = gate.clone();
        let mut runner = Box::pin(execution.run(async move {
            let _marker = marker;
            let _authority = child_gate.lock().await;
            let _completion = application
                .admit_discussion_observed(&request)
                .await
                .map_err(|error| match error {
                    AdmissionError::Observation(error) => anyhow::Error::from(error),
                    AdmissionError::Repository(error) => error,
                })?;
            if cut == 4 {
                pending::<()>().await;
            }
            Ok(())
        }));
        match cut {
            0 => {}
            5 => {
                let payload = AssertUnwindSafe(&mut runner)
                    .catch_unwind()
                    .await
                    .unwrap_err();
                assert_eq!(
                    payload.downcast_ref::<&str>(),
                    Some(&"MUC receipt-before-return panic")
                );
            }
            6 => assert!(matches!(futures::poll!(&mut runner), Poll::Ready(Ok(())))),
            8 => assert!(matches!(
                futures::poll!(&mut runner),
                Poll::Ready(Err(FrameFailure::Backend(_)))
            )),
            _ => {
                assert!(futures::poll!(&mut runner).is_pending());
                assert!(gate.try_lock().is_err());
                if cut == 7 {
                    tokio::time::advance(FRAME_BUDGET).await;
                    assert!(matches!(
                        futures::poll!(&mut runner),
                        Poll::Ready(Err(FrameFailure::TimedOut))
                    ));
                }
            }
        }
        drop(runner);
        assert!(dropped.load(Ordering::Relaxed));
        assert!(gate.try_lock().is_ok());
        let summary = owner.snapshot().summary();
        assert_eq!(
            summary.knowledge,
            match cut {
                0 | 1 => KnowledgeClass::NoCommitRequested,
                2 => KnowledgeClass::CommitCallEntered,
                _ => KnowledgeClass::ReceiptKnown,
            }
        );
        assert_eq!(
            summary.receipt_class,
            (cut >= 3).then_some(AcceptanceClass::Volatile)
        );
        assert_eq!(
            summary.returned,
            match cut {
                4 | 6 => ReturnClass::Stored,
                8 => ReturnClass::Error,
                _ => ReturnClass::NotReturned,
            }
        );
        assert_eq!(
            summary.terminal,
            Some(match cut {
                5 => discussion::TerminalReason::Panicked,
                6 => discussion::TerminalReason::Completed,
                7 => discussion::TerminalReason::TimedOut,
                8 => discussion::TerminalReason::BackendFailure,
                _ => discussion::TerminalReason::Cancelled,
            })
        );
        assert!(matches!(
            sessions.muc_discussion(&prepared),
            Err(discussion::Rejected::Retired)
        ));
    }
}

#[tokio::test]
async fn muc_slot_distinguishes_legacy_absence_conflict_and_retired_frames() {
    use northstar_room_application::muc_service::discussion::fixture;
    use northstar_room_application::muc_service::discussion::fixture::Cut;
    let application = fixture::application(Cut::Return);
    let prepared = application.prepare_discussion(fixture::command(true, true));
    let conflicting = application.prepare_discussion(fixture::command(true, true));
    let mut sessions = SessionExecutions::default();
    assert!(sessions.muc_discussion(&prepared).unwrap().is_none());
    let original = sessions.begin(ClientTransport::Bosh, "<message/>");
    let owner = sessions.muc_discussion(&prepared).unwrap().unwrap();
    assert!(matches!(
        sessions.muc_discussion(&conflicting),
        Err(discussion::Rejected::Input)
    ));
    assert!(!owner.snapshot().repository_started);
    drop(original.run(async { pending::<anyhow::Result<()>>().await }));
    let before = owner.snapshot();
    assert!(matches!(
        sessions.muc_discussion(&prepared),
        Err(discussion::Rejected::Retired)
    ));
    assert!(matches!(
        original.0.muc_discussion.register(&prepared),
        Err(discussion::Rejected::Retired)
    ));
    let next = sessions.begin(ClientTransport::Bosh, "<message/>");
    let next_owner = sessions.muc_discussion(&conflicting).unwrap().unwrap();
    next.run(async { Ok(()) }).await.unwrap();
    assert_eq!(owner.snapshot(), before);
    assert_eq!(
        next_owner.snapshot().terminal,
        Some(discussion::TerminalReason::Completed)
    );
    assert!(matches!(
        sessions.muc_discussion(&conflicting),
        Err(discussion::Rejected::Retired)
    ));
    let empty = sessions.begin(ClientTransport::Bosh, "<iq/>");
    empty.run(async { Ok(()) }).await.unwrap();
    assert!(matches!(
        empty.0.muc_discussion.register(&prepared),
        Err(discussion::Rejected::Retired)
    ));
}

struct ChildDropMarker {
    owner: DirectOperationHandle,
    dropped: Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for ChildDropMarker {
    fn drop(&mut self) {
        assert_eq!(
            self.owner.snapshot().terminal,
            None,
            "owner retired before child destruction"
        );
        self.dropped.store(true, Ordering::Relaxed);
    }
}

#[tokio::test(start_paused = true)]
async fn outer_owner_retires_after_child_drop_at_every_runner_boundary() {
    for cut in 0..5 {
        let execution = execution();
        let owner = execution.direct_operation();
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let marker = ChildDropMarker {
            owner: owner.clone(),
            dropped: dropped.clone(),
        };
        let child = async move {
            let _marker = marker;
            if cut == 4 {
                std::panic::panic_any("frame-child-original-panic");
            }
            if cut != 3 {
                pending::<()>().await;
            }
            Ok(())
        };
        let mut runner = Box::pin(execution.run(child));
        if cut == 1 {
            assert!(futures::poll!(&mut runner).is_pending());
        } else if cut == 2 {
            assert!(futures::poll!(&mut runner).is_pending());
            tokio::time::advance(FRAME_BUDGET).await;
            assert!(matches!(
                futures::poll!(&mut runner),
                Poll::Ready(Err(FrameFailure::TimedOut))
            ));
        } else if cut == 3 {
            assert!(matches!(futures::poll!(&mut runner), Poll::Ready(Ok(()))));
        } else if cut == 4 {
            let payload = AssertUnwindSafe(&mut runner)
                .catch_unwind()
                .await
                .unwrap_err();
            assert_eq!(
                payload.downcast_ref::<&str>(),
                Some(&"frame-child-original-panic")
            );
        }
        drop(runner);
        assert!(dropped.load(Ordering::Relaxed));
        assert_eq!(
            owner.snapshot().terminal,
            Some(match cut {
                0 | 1 => TerminalReason::Cancelled,
                2 => TerminalReason::TimedOut,
                3 => TerminalReason::Completed,
                4 => TerminalReason::Panicked,
                _ => unreachable!(),
            })
        );
    }
}

#[tokio::test]
async fn single_child_destructor_panic_keeps_order_and_original_payload() {
    struct PanickingChild {
        owner: DirectOperationHandle,
        dropped: Arc<std::sync::atomic::AtomicBool>,
    }
    impl Future for PanickingChild {
        type Output = Result<anyhow::Result<()>, tokio::time::error::Elapsed>;
        fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
            Poll::Ready(Ok(Ok(())))
        }
    }
    impl Drop for PanickingChild {
        fn drop(&mut self) {
            assert_eq!(self.owner.snapshot().terminal, None);
            self.dropped.store(true, Ordering::Relaxed);
            std::panic::panic_any("frame-drop-original-panic");
        }
    }
    let execution = execution();
    let owner = execution.direct_operation();
    let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut runner = Box::pin(FrameRunner {
        child: Some(Box::pin(PanickingChild {
            owner: owner.clone(),
            dropped: dropped.clone(),
        })),
        observation: Observation::new(execution, "frame", Some(FRAME_BUDGET)),
        poll_in_progress: false,
    });
    let payload = AssertUnwindSafe(&mut runner)
        .catch_unwind()
        .await
        .unwrap_err();
    assert_eq!(
        payload.downcast_ref::<&str>(),
        Some(&"frame-drop-original-panic")
    );
    assert!(dropped.load(Ordering::Relaxed));
    assert_eq!(
        owner.snapshot().terminal,
        None,
        "outer runner has not been destroyed"
    );
    drop(runner);
    assert_eq!(owner.snapshot().terminal, Some(TerminalReason::Panicked));
}

#[tokio::test]
async fn replacing_current_frame_preserves_the_old_retained_owner_and_terminal() {
    let mut executions = SessionExecutions::default();
    let original = executions.begin(ClientTransport::Bosh, "<message/>");
    let old_owner = original.direct_operation();
    let request = northstar_abuse_policy::MessageAdmissionRequest {
        actor_id: Uuid::from_u128(100),
        account_bare: "alice@example.test",
        normalized_target: "bob@example.test/resource",
        origin_id: Some("origin"),
        normalized_payload: "<message/>",
        pow_intent_payload: "<message/>",
        subject: "message",
        actors: &[],
        proof: None,
    };
    let _effect = old_owner.begin(&request).unwrap();
    let runner = original.run(async { pending::<anyhow::Result<()>>().await });
    drop(runner);
    let old_snapshot = old_owner.snapshot();
    let later = executions.begin(ClientTransport::Bosh, "<iq/>");
    later.run(async { Ok(()) }).await.unwrap();
    assert_eq!(old_owner.snapshot(), old_snapshot);
    assert_eq!(old_snapshot.terminal, Some(TerminalReason::Cancelled));
    assert!(!old_snapshot.reservation.unwrap().effect_started);
    assert_ne!(
        old_snapshot.operation,
        later.direct_operation().snapshot().operation
    );
    drop(executions);
    assert_eq!(
        old_owner.snapshot().terminal,
        Some(TerminalReason::Cancelled)
    );
}

#[tokio::test]
async fn completed_frame_leaves_convenience_calls_without_a_retired_owner() {
    let mut executions = SessionExecutions::default();
    let original = executions.begin(ClientTransport::Tcp, "<message/>");
    let retained = executions.direct_operation().expect("active frame owner");
    original.run(async { Ok(()) }).await.unwrap();
    let terminal = retained.snapshot();
    // ProtocolSession::message_operation uses this exact selector. A
    // direct handle() call after process_frame() therefore keeps using the
    // convenience service path instead of attaching the retired operation.
    assert!(executions.direct_operation().is_none());
    let later = executions.begin(ClientTransport::Tcp, "<message/>");
    assert!(executions.direct_operation().is_some());
    later.run(async { Ok(()) }).await.unwrap();
    assert!(executions.direct_operation().is_none());
    assert_eq!(retained.snapshot(), terminal);
}

#[test]
fn websocket_inline_sasl2_has_a_separate_bounded_handler_budget() {
    for frame in [
        "<authenticate xmlns='urn:xmpp:sasl:2'><bind xmlns='urn:xmpp:bind:0'/></authenticate>",
        "<s:authenticate xmlns:s='urn:xmpp:sasl:2'><resume xmlns='urn:xmpp:sm:3'/></s:authenticate>",
    ] {
        assert_eq!(
            (Policy::for_frame(ClientTransport::WebSocket, frame).budget, Policy::for_frame(ClientTransport::WebSocket, frame).operation),
            (INLINE_AUTH_BUDGET, "sasl2_inline_auth")
        );
    }
    for frame in [
        "<message xmlns='jabber:client'><body>authenticate</body></message>",
        "<authenticate xmlns='urn:xmpp:sasl:2'/>",
        "<authenticate xmlns='urn:other'><bind xmlns='urn:xmpp:bind:0'/></authenticate>",
        "<s:authenticate xmlns:s='urn:other'><bind xmlns='urn:xmpp:bind:0'/></s:authenticate>",
        "<authenticate xmlns='urn:xmpp:sasl:2'><bind xmlns='urn:other'/></authenticate>",
        "<authenticate xmlns='urn:xmpp:sasl:2'><bind",
    ] {
        assert_eq!(
            (
                Policy::for_frame(ClientTransport::WebSocket, frame).budget,
                Policy::for_frame(ClientTransport::WebSocket, frame).operation
            ),
            (FRAME_BUDGET, "stream_frame")
        );
    }
}

#[test]
fn policy_preserves_transport_specific_inline_auth_budget() {
    let inline =
        "<authenticate xmlns='urn:xmpp:sasl:2'><bind xmlns='urn:xmpp:bind:0'/></authenticate>";
    for transport in [ClientTransport::Tcp, ClientTransport::Bosh] {
        assert_eq!(Policy::for_frame(transport, inline).budget, FRAME_BUDGET);
    }
    let websocket = Policy::for_frame(ClientTransport::WebSocket, inline);
    assert_eq!(websocket.budget, INLINE_AUTH_BUDGET);
    assert_eq!(websocket.operation, "sasl2_inline_auth");
    for ordinary in ["<message/>", "<authenticate/>", "not XML"] {
        assert_eq!(
            Policy::for_frame(ClientTransport::WebSocket, ordinary).budget,
            FRAME_BUDGET
        );
    }
}

#[test]
fn frame_budget_is_five_seconds_and_inline_authentication_eight() {
    assert_eq!(FRAME_BUDGET, Duration::from_secs(5));
    assert_eq!(INLINE_AUTH_BUDGET, Duration::from_secs(8));
}

#[tokio::test]
async fn deferred_publication_retains_origin_after_later_bosh_frame() {
    let mut executions = SessionExecutions::default();
    let origin = executions.begin(ClientTransport::Bosh, "<authenticate/>");
    let publication = executions.auth_origin().unwrap();
    origin.run(async { Ok(()) }).await.unwrap();
    let later = executions.begin(ClientTransport::Bosh, "<iq/>");
    later.run(async { Ok(()) }).await.unwrap();
    assert_ne!(origin.0.operation_id, later.0.operation_id);

    assert_eq!(publication.0.operation_id, origin.0.operation_id);
    assert_eq!(publication.0.sequence, origin.0.sequence);
    assert!(
        publication
            .observe_publication(async {
                publication.enter(Stage::CapsPublication);
                PublicationResult::Completed
            })
            .await
    );
    assert_eq!(
        Stage::from_raw(origin.0.stage.load(Ordering::Relaxed)),
        Stage::CapsPublication
    );
    assert_eq!(
        Stage::from_raw(later.0.stage.load(Ordering::Relaxed)),
        Stage::Validation
    );
    assert!(executions.auth_origin().is_none());
}

#[tokio::test]
async fn successful_and_failed_frames_keep_typed_outcomes_and_stage() {
    let execution = execution();
    let value = execution
        .run(async {
            execution.enter(Stage::Handler);
            Ok(42)
        })
        .await
        .unwrap();
    assert_eq!(value, 42);
    assert_eq!(outcome(&execution), Outcome::Completed as u8);
    let failed = execution
        .run(async {
            execution.enter(Stage::SmCheckpoint);
            Err::<(), _>(anyhow::anyhow!("injected failure"))
        })
        .await;
    assert!(matches!(failed, Err(FrameFailure::Backend(_))));
    assert_eq!(outcome(&execution), Outcome::BackendFailure as u8);
    assert_eq!(
        Stage::from_raw(execution.0.stage.load(Ordering::Relaxed)),
        Stage::SmCheckpoint
    );
}

#[tokio::test(start_paused = true)]
async fn pending_frame_times_out_at_its_policy_budget() {
    let execution = execution();
    let started = tokio::time::Instant::now();
    let result = execution
        .run(async {
            execution.enter(Stage::Handler);
            pending::<anyhow::Result<()>>().await
        })
        .await;
    assert!(matches!(result, Err(FrameFailure::TimedOut)));
    assert_eq!(started.elapsed(), FRAME_BUDGET);
    assert_eq!(outcome(&execution), Outcome::TimedOut as u8);
}

/// C11-05: a budget that runs out during the SM checkpoint is told apart, so
/// the transports can still deliver the counted stanza's reply.
#[tokio::test(start_paused = true)]
async fn a_budget_that_expires_in_the_sm_checkpoint_says_so() {
    let execution = execution();
    let result = execution
        .run(async {
            execution.enter(Stage::SmCheckpoint);
            pending::<anyhow::Result<()>>().await
        })
        .await;
    assert!(matches!(result, Err(FrameFailure::CheckpointTimedOut)));
    assert_eq!(outcome(&execution), Outcome::TimedOut as u8);
}

#[tokio::test]
async fn enclosing_cancellation_observes_last_stage_once() {
    let execution = execution();
    let mut future = Box::pin(execution.run(async {
        execution.enter(Stage::SmCheckpoint);
        pending::<anyhow::Result<()>>().await
    }));
    assert!(matches!(futures::poll!(&mut future), Poll::Pending));
    drop(future);
    assert_eq!(outcome(&execution), Outcome::Cancelled as u8);
    assert_eq!(
        Stage::from_raw(execution.0.stage.load(Ordering::Relaxed)),
        Stage::SmCheckpoint
    );
}

#[tokio::test(start_paused = true)]
async fn publication_is_observed_without_introducing_a_deadline() {
    let execution = execution();
    assert!(
        execution
            .observe_publication(async {
                execution.enter(Stage::CapsPublication);
                tokio::time::sleep(FRAME_BUDGET * 2).await;
                PublicationResult::Completed
            })
            .await
    );
    assert_eq!(outcome(&execution), Outcome::Completed as u8);
    assert!(
        !execution
            .observe_publication(async { PublicationResult::RouteRejected })
            .await
    );
    assert_eq!(outcome(&execution), Outcome::RouteRejected as u8);
}
#[tokio::test]
async fn credential_trace_retains_bounded_facts_without_private_request_receipt_or_error_data() {
    use northstar_auth_application::authentication::{
        CredentialCommitReceipt, FastCommitPlan, IssuedFastToken,
    };
    use northstar_session_application::sm::{
        ActivatedSmSession, BindingFinalizationOutcome, SmResumeFinalizationCommit,
        SmResumeFinalizationOutcome, SmResumeFinalizationRequest,
    };
    let (capture, _subscriber) =
        TraceCapture::install_with_filter("off,northstar_server::xmpp::auth_credential=debug");
    let bearer = "PRIVATE_FAST_BEARER_71829";
    let key = "private-credential@example.test/resource";
    let privacy = "PRIVATE_RESUME_PRIVACY_731";
    let error = "PRIVATE_DATABASE_ERROR_826";
    let claim = Uuid::from_u128(873621);
    let xml = format!("<authenticate jid='{key}'><token>{bearer}</token></authenticate>");
    let frame = FrameExecution::new(ClientTransport::Tcp, &xml);
    let resume = frame
        .prepare_credential(publication::CredentialKind::Resume, Uuid::from_u128(3))
        .unwrap();
    let binding = frame
        .prepare_credential(publication::CredentialKind::Binding, Uuid::from_u128(3))
        .unwrap();
    let result = frame
        .run(async {
            let plan = FastCommitPlan::default();
            let request = SmResumeFinalizationRequest {
                session_id: Uuid::from_u128(6),
                claim_token: claim,
                connection_id: Uuid::from_u128(3),
                user_id: Uuid::from_u128(2),
                expected_auth_generation: northstar_session_application::AuthGeneration::new(7),
                client_h: 1,
                acknowledged_count: 0,
                peer_ip: "192.0.2.19".parse().unwrap(),
                user_agent_id: None,
                active_privacy_list: Some(privacy),
                ttl_seconds: 90,
                live_lease_seconds: 43,
                max_stanzas: 17,
                max_bytes: 801,
                fast_plan: Some(&plan),
            };
            let invocation = resume.resume(&request)?;
            invocation.enter_resume(&request)?;
            // Deliberately contradictory raw success is retained diagnostically.
            // There is no COMMIT witness and it grants no publication owner.
            let receipt = CredentialCommitReceipt::new(
                Some(IssuedFastToken {
                    token: zeroize::Zeroizing::new(bearer.to_owned()),
                    expires_at: northstar_time::Utc::now(),
                }),
                None,
                None,
            );
            invocation.constructed(&receipt);
            invocation.resume_returned(&Ok(SmResumeFinalizationOutcome::Committed(Box::new(
                SmResumeFinalizationCommit {
                    activated: ActivatedSmSession {
                        outbound_h: 1,
                        unacked: Vec::new(),
                    },
                    receipt,
                },
            ))));
            drop(invocation);
            let invocation = binding.binding(
                Uuid::from_u128(3),
                Uuid::from_u128(2),
                northstar_session_application::AuthGeneration::new(7),
                key,
                43,
                None,
                None,
            )?;
            invocation.enter_binding(
                Uuid::from_u128(3),
                Uuid::from_u128(2),
                northstar_session_application::AuthGeneration::new(7),
                key,
                43,
                None,
                None,
            )?;
            let result: anyhow::Result<BindingFinalizationOutcome> = Err(anyhow::anyhow!(error));
            invocation.binding_returned(&result);
            Ok(())
        })
        .await;
    assert!(result.is_ok());
    let events = capture.events();
    assert_eq!(events.len(), 2);
    let rendered = serde_json::to_string(&events).unwrap();
    let claim_text = claim.to_string();
    for private in [bearer, key, privacy, error, "192.0.2.19", &claim_text, &xml] {
        assert!(
            !rendered.contains(private),
            "credential trace leaked private input"
        );
    }
    for event in events {
        assert_eq!(event["target"], "northstar_server::xmpp::auth_credential");
        assert!(event["fields"].get("commit").is_some());
        assert!(event["fields"].get("returned").is_some());
        assert!(event["fields"].get("handler").is_some());
        assert_eq!(event["fields"].as_object().unwrap().len(), 15);
    }
}

#[tokio::test(start_paused = true)]
async fn actual_trace_terminal_cardinality_and_privacy_cover_every_exit() {
    let (capture, _subscriber) = TraceCapture::install();
    let private_jid = "private-trace-user@secret.example/resource";
    let private_secret = "DO_NOT_LOG_TRACE_SECRET_61f64";
    let private_xml =
        format!("<message to='{private_jid}'><body>{private_secret}</body></message>");
    let mut expected = Vec::new();

    let completed = FrameExecution::new(ClientTransport::WebSocket, &private_xml);
    expected.push((completed.0.operation_id, "completed", "handler"));
    completed
        .run(async {
            completed.enter(Stage::Handler);
            Ok(())
        })
        .await
        .unwrap();
    // Dropping an already completed observation must not emit cancellation.
    drop(completed);

    let failed = FrameExecution::new(ClientTransport::WebSocket, &private_xml);
    expected.push((
        failed.0.operation_id,
        "backend_failure",
        "message_admission",
    ));
    assert!(matches!(
        failed
            .run(async {
                failed.enter(Stage::MessageAdmission);
                Err::<(), _>(anyhow::anyhow!(
                    "backend rejected {private_jid}: {private_secret}"
                ))
            })
            .await,
        Err(FrameFailure::Backend(_))
    ));
    drop(failed);

    let timed_out = FrameExecution::new(ClientTransport::WebSocket, &private_xml);
    expected.push((timed_out.0.operation_id, "timed_out", "message_routing"));
    assert!(matches!(
        timed_out
            .run(async {
                timed_out.enter(Stage::MessageRouting);
                pending::<anyhow::Result<()>>().await
            })
            .await,
        Err(FrameFailure::TimedOut)
    ));
    drop(timed_out);

    let cancelled = FrameExecution::new(ClientTransport::WebSocket, &private_xml);
    expected.push((cancelled.0.operation_id, "cancelled", "sm_checkpoint"));
    let mut unfinished = Box::pin(cancelled.run(async {
        cancelled.enter(Stage::SmCheckpoint);
        pending::<anyhow::Result<()>>().await
    }));
    assert!(matches!(futures::poll!(&mut unfinished), Poll::Pending));
    drop(unfinished);
    drop(cancelled);

    let panicked = FrameExecution::new(ClientTransport::WebSocket, &private_xml);
    expected.push((panicked.0.operation_id, "panicked", "handler"));
    let caught = AssertUnwindSafe(panicked.run(async {
        panicked.enter(Stage::Handler);
        panic!("injected frame panic");
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    }))
    .catch_unwind()
    .await;
    assert!(caught.is_err());
    drop(panicked);

    let events = capture.events();
    for (operation_id, terminal_outcome, stage) in expected {
        let terminal =
            assert_one_trace_pair(&events, operation_id, "frame", terminal_outcome, stage);
        assert_eq!(terminal["fields"]["bounded"], true);
        assert_eq!(terminal["fields"]["budget_ms"], 5000);
    }
    assert_eq!(
        events
            .iter()
            .filter(|event| event["fields"]["message"] == "C2S execution finished")
            .count(),
        5
    );
    let serialized = serde_json::to_string(&events).unwrap();
    for private_value in [private_xml.as_str(), private_jid, private_secret] {
        assert!(
            !serialized.contains(private_value),
            "dedicated trace leaked private input"
        );
    }
}

#[tokio::test]
async fn actual_trace_pairs_deferred_bosh_publication_with_its_origin() {
    let (capture, _subscriber) = TraceCapture::install();
    let mut executions = SessionExecutions::default();
    let origin = executions.begin(ClientTransport::Bosh, "<authenticate/>");
    let publication = executions.auth_origin().unwrap();
    origin
        .run(async {
            executions.enter(Stage::Handler);
            Ok(())
        })
        .await
        .unwrap();
    let later = executions.begin(ClientTransport::Bosh, "<iq/>");
    later.run(async { Ok(()) }).await.unwrap();
    assert!(
        publication
            .observe_publication(async {
                publication.enter(Stage::CapsPublication);
                PublicationResult::Completed
            })
            .await
    );
    drop(publication);
    drop(executions);

    let events = capture.events();
    assert_one_trace_pair(
        &events,
        origin.0.operation_id,
        "frame",
        "completed",
        "handler",
    );
    let terminal = assert_one_trace_pair(
        &events,
        origin.0.operation_id,
        "publication",
        "completed",
        "caps_publication",
    );
    assert_eq!(terminal["fields"]["bounded"], false);
    assert_eq!(terminal["fields"]["budget_ms"], 0);
    assert_one_trace_pair(
        &events,
        later.0.operation_id,
        "frame",
        "completed",
        "validation",
    );
    assert!(!events.iter().any(|event| event["fields"]["operation_id"]
        == later.0.operation_id.to_string()
        && event["fields"]["phase"] == "publication"));
    assert_eq!(
        events
            .iter()
            .filter(|event| event["fields"]["message"] == "C2S execution finished")
            .count(),
        3
    );
}
#[tokio::test(start_paused = true)]
async fn pending_publication_outlives_frame_budget_until_owner_cancels() {
    let (capture, _subscriber) = TraceCapture::install();
    let execution = execution();
    let mut publication = Box::pin(execution.observe_publication(async {
        execution.enter(Stage::CapsPublication);
        pending::<PublicationResult>().await
    }));
    assert!(matches!(futures::poll!(&mut publication), Poll::Pending));
    tokio::time::advance(FRAME_BUDGET * 2).await;
    assert!(matches!(futures::poll!(&mut publication), Poll::Pending));
    assert_eq!(outcome(&execution), Outcome::Pending as u8);
    assert!(!capture
        .events()
        .iter()
        .any(|event| { event["fields"]["message"] == "C2S execution finished" }));
    drop(publication);
    let terminal = assert_one_trace_pair(
        &capture.events(),
        execution.0.operation_id,
        "publication",
        "cancelled",
        "caps_publication",
    );
    assert_eq!(terminal["fields"]["bounded"], false);
    assert_eq!(terminal["fields"]["budget_ms"], 0);
    assert_eq!(terminal["fields"]["elapsed_ms"], 10000);
}

#[tokio::test]
async fn actual_publication_trace_classifies_transport_results_without_payload() {
    let (capture, _subscriber) = TraceCapture::install();
    let secret = "PUBLICATION_PRIVATE_PAYLOAD_04cf";
    let private_jid = "publication-private@secret.example/resource";
    let xml = format!("<authenticate xmlns='urn:xmpp:sasl:2'><secret>{secret}:{private_jid}</secret></authenticate>");
    let cases = [
        (PublicationResult::Completed, "completed", true),
        (PublicationResult::BackendFailure, "backend_failure", false),
        (
            PublicationResult::IntegrityRejected,
            "integrity_rejected",
            false,
        ),
        (
            PublicationResult::CredentialRejected,
            "credential_rejected",
            false,
        ),
        (PublicationResult::RouteRejected, "route_rejected", false),
        (
            PublicationResult::CompletedWithDeferredNotification,
            "completed_with_deferred_notification",
            true,
        ),
    ];
    let mut expected = Vec::new();
    for transport in [
        ClientTransport::Tcp,
        ClientTransport::WebSocket,
        ClientTransport::Bosh,
    ] {
        for (result, label, transport_succeeded) in cases {
            let execution = FrameExecution::new(transport, &xml);
            execution.run(async { Ok(()) }).await.unwrap();
            let stage = if result == PublicationResult::CompletedWithDeferredNotification {
                Stage::ReplacementNotification
            } else {
                Stage::AuthPublication
            };
            assert_eq!(
                execution
                    .observe_publication(async {
                        execution.enter(stage);
                        result
                    })
                    .await,
                transport_succeeded
            );
            expected.push((execution.0.operation_id, label, stage));
        }
    }
    let events = capture.events();
    for (operation_id, label, stage) in expected {
        assert_one_trace_pair(&events, operation_id, "frame", "completed", "validation");
        let terminal =
            assert_one_trace_pair(&events, operation_id, "publication", label, stage.label());
        assert_eq!(terminal["fields"]["bounded"], false);
        assert_eq!(terminal["fields"]["budget_ms"], 0);
    }
    let serialized = serde_json::to_string(&events).unwrap();
    for private in [secret, private_jid, xml.as_str()] {
        assert!(!serialized.contains(private));
    }
}

#[tokio::test]
async fn actual_publication_cancel_and_panic_keep_exact_last_stage() {
    let (capture, _subscriber) = TraceCapture::install();
    let mut expected = Vec::new();
    for transport in [
        ClientTransport::Tcp,
        ClientTransport::WebSocket,
        ClientTransport::Bosh,
    ] {
        for stage in [
            Stage::AuthPublication,
            Stage::CapsPublication,
            Stage::ReplacementNotification,
        ] {
            let cancelled = FrameExecution::new(transport, "<authenticate/>");
            let mut future = Box::pin(cancelled.observe_publication(async {
                cancelled.enter(stage);
                pending::<PublicationResult>().await
            }));
            assert!(matches!(futures::poll!(&mut future), Poll::Pending));
            drop(future);
            expected.push((cancelled.0.operation_id, "cancelled", stage));
            let panicked = FrameExecution::new(transport, "<authenticate/>");
            let caught = AssertUnwindSafe(panicked.observe_publication(async {
                panicked.enter(stage);
                panic!("injected publication panic");
                #[allow(unreachable_code)]
                PublicationResult::Completed
            }))
            .catch_unwind()
            .await;
            assert!(caught.is_err());
            expected.push((panicked.0.operation_id, "panicked", stage));
        }
    }
    let events = capture.events();
    for (operation_id, label, stage) in expected {
        let terminal =
            assert_one_trace_pair(&events, operation_id, "publication", label, stage.label());
        assert_eq!(terminal["fields"]["bounded"], false);
        assert_eq!(terminal["fields"]["budget_ms"], 0);
    }
}

#[tokio::test]
async fn actual_room_stage_traces_retain_failure_and_cancel_without_payload() {
    let (capture, _subscriber) = TraceCapture::install();
    let secret = "ROOM_PRIVATE_PAYLOAD_87dc";
    let xml = format!("<message to='private-room@secret.example'><body>{secret}</body></message>");
    let mut expected = Vec::new();
    for stage in [
        Stage::MucPolicy,
        Stage::MucGateWait,
        Stage::MucAuthority,
        Stage::MucAdmission,
        Stage::MucClusterFanout,
        Stage::MucLocalFanout,
        Stage::MixPolicy,
        Stage::MixAdmission,
    ] {
        assert_eq!(Stage::from_raw(stage as u8), stage);
        let failed = FrameExecution::new(ClientTransport::WebSocket, &xml);
        assert!(matches!(
            failed
                .run(async {
                    failed.enter(stage);
                    Err::<(), _>(anyhow::anyhow!("{secret}"))
                })
                .await,
            Err(FrameFailure::Backend(_))
        ));
        expected.push((failed.0.operation_id, "backend_failure", stage));
        let cancelled = FrameExecution::new(ClientTransport::WebSocket, &xml);
        let mut future = Box::pin(cancelled.run(async {
            cancelled.enter(stage);
            pending::<anyhow::Result<()>>().await
        }));
        assert!(matches!(futures::poll!(&mut future), Poll::Pending));
        drop(future);
        expected.push((cancelled.0.operation_id, "cancelled", stage));
    }
    let events = capture.events();
    for (operation_id, label, stage) in expected {
        assert_one_trace_pair(&events, operation_id, "frame", label, stage.label());
    }
    let serialized = serde_json::to_string(&events).unwrap();
    for private in [secret, "private-room@secret.example", xml.as_str()] {
        assert!(!serialized.contains(private));
    }
}

#[tokio::test]
async fn abnormal_terminal_remains_visible_under_existing_crate_info_filter() {
    let (capture, _subscriber) = TraceCapture::install_with_filter("northstar_server=info");
    let execution = execution();
    assert!(matches!(
        execution
            .run(async {
                execution.enter(Stage::MessageRouting);
                Err::<(), _>(anyhow::anyhow!("private backend details"))
            })
            .await,
        Err(FrameFailure::Backend(_))
    ));
    drop(execution);
    let events = capture.events();
    assert_eq!(
        events.len(),
        1,
        "success/progress observations remain opt-in"
    );
    assert_eq!(
        events[0]["target"],
        "northstar_server::xmpp::frame_execution"
    );
    assert_eq!(events[0]["level"], "WARN");
    assert_eq!(events[0]["fields"]["message"], "C2S execution finished");
    assert_eq!(events[0]["fields"]["outcome"], "backend_failure");
    assert!(!serde_json::to_string(&events)
        .unwrap()
        .contains("private backend details"));
}

#[tokio::test(start_paused = true)]
async fn frame_deadlines_start_on_first_poll_and_use_five_or_eight_seconds() {
    let inline =
        "<authenticate xmlns='urn:xmpp:sasl:2'><bind xmlns='urn:xmpp:bind:0'/></authenticate>";
    for (label, transport, xml, seconds) in [
        ("tcp inline", ClientTransport::Tcp, inline, 5),
        ("bosh inline", ClientTransport::Bosh, inline, 5),
        ("websocket bind", ClientTransport::WebSocket, inline, 8),
        (
            "websocket resume",
            ClientTransport::WebSocket,
            "<authenticate xmlns='urn:xmpp:sasl:2'><resume xmlns='urn:xmpp:sm:3'/></authenticate>",
            8,
        ),
        (
            "ordinary websocket",
            ClientTransport::WebSocket,
            "<message/>",
            5,
        ),
        (
            "noninline authentication",
            ClientTransport::WebSocket,
            "<authenticate xmlns='urn:xmpp:sasl:2'/>",
            5,
        ),
        (
            "foreign bind namespace",
            ClientTransport::WebSocket,
            "<authenticate xmlns='urn:xmpp:sasl:2'><bind xmlns='urn:other'/></authenticate>",
            5,
        ),
    ] {
        let frame = FrameExecution::for_saved_case(transport, xml, Uuid::from_u128(820));
        let polled = std::cell::Cell::new(false);
        let mut runner = Box::pin(frame.run(async {
            polled.set(true);
            frame.enter(Stage::Handler);
            pending::<anyhow::Result<()>>().await
        }));
        tokio::time::advance(Duration::from_secs(20)).await;
        assert!(!polled.get(), "{label}: construction polled the child");
        assert_eq!(outcome(&frame), Outcome::Pending as u8, "{label}");
        assert!(futures::poll!(&mut runner).is_pending(), "{label}");
        assert!(polled.get(), "{label}");
        tokio::time::advance(Duration::from_secs(seconds) - Duration::from_millis(1)).await;
        assert!(
            futures::poll!(&mut runner).is_pending(),
            "{label}: expired early"
        );
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(
            matches!(
                futures::poll!(&mut runner),
                Poll::Ready(Err(FrameFailure::TimedOut))
            ),
            "{label}: did not expire at {seconds} seconds"
        );
        drop(runner);
        assert_eq!(outcome(&frame), Outcome::TimedOut as u8, "{label}");
        assert_eq!(
            frame.0.stage.load(Ordering::Relaxed),
            Stage::Handler as u8,
            "{label}"
        );
    }
}

#[test]
fn auth_receipt_registration_rejects_foreign_frames_without_consuming_the_slot() {
    use crate::auth_publication::KnownCredentialOwner;
    use northstar_auth_application::authentication::CredentialCommitReceipt;

    let original = FrameExecution::for_saved_case(
        ClientTransport::Bosh,
        "<authenticate/>",
        Uuid::from_u128(821),
    );
    let later =
        FrameExecution::for_saved_case(ClientTransport::Bosh, "<iq/>", Uuid::from_u128(822));
    let owner = KnownCredentialOwner::from_returned(
        CredentialCommitReceipt::new(None, None, None),
        Some(original.clone()),
        Uuid::from_u128(823),
    );
    let observation = owner.observation().clone();
    assert_eq!(
        later
            .retain_auth_receipt(observation.clone())
            .unwrap_err()
            .to_string(),
        "auth receipt belongs to another frame"
    );
    assert!(later.0.auth_receipt.lock().unwrap().is_none());
    original.retain_auth_receipt(observation.clone()).unwrap();
    assert_eq!(
        original
            .retain_auth_receipt(observation.clone())
            .unwrap_err()
            .to_string(),
        "frame already returned a credential receipt"
    );
    assert_eq!(
        original
            .0
            .auth_receipt
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .snapshot(),
        observation.snapshot()
    );
}

#[test]
fn production_frames_mint_fresh_identities_and_bind_each_direct_owner_to_its_frame() {
    let first = FrameExecution::new(ClientTransport::Tcp, "<message/>");
    let second = FrameExecution::new(ClientTransport::Tcp, "<message/>");
    assert!(!first.operation_id().is_nil());
    assert!(!second.operation_id().is_nil());
    assert_ne!(first.operation_id(), second.operation_id());
    assert!(second.0.sequence > first.0.sequence);
    for frame in [first, second] {
        assert_eq!(frame.0.policy.budget, Duration::from_secs(5));
        assert_eq!(
            frame.0.stage.load(Ordering::Relaxed),
            Stage::Validation as u8
        );
        assert_eq!(outcome(&frame), Outcome::Pending as u8);
        assert!(frame.0.auth_receipt.lock().unwrap().is_none());
        let direct = frame.direct_operation();
        let request = northstar_abuse_policy::MessageAdmissionRequest {
            actor_id: Uuid::from_u128(1),
            account_bare: "alice@example.test",
            normalized_target: "bob@example.test",
            origin_id: None,
            normalized_payload: "<message/>",
            pow_intent_payload: "<message/>",
            subject: "message",
            actors: &[],
            proof: None,
        };
        let _admission = direct.begin(&request).unwrap();
        assert_eq!(
            direct
                .snapshot()
                .reservation
                .unwrap()
                .witness
                .effect()
                .correlation
                .operation,
            frame.operation_id()
        );
    }
}
