use super::fixture::*;
use super::*;
use northstar_auth_application::authentication::publication::{HandlerReturn, Knowledge, Returned};
use northstar_auth_application::authentication::{BindingPublication, StagedLoginEpoch};
use std::{
    panic::AssertUnwindSafe,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

async fn observed_unbound_owner(frame: &FrameExecution, connection: Uuid) -> KnownCredentialOwner {
    use northstar_auth_application::authentication::publication::{
        CredentialInvocation, CredentialKind, CredentialPreparation, PreparationResult,
    };
    use northstar_auth_application::authentication::FastCommitPlan;
    let prepared = frame
        .prepare_credential(CredentialKind::UnboundFast, connection)
        .unwrap();
    let plan = FastCommitPlan::default();
    let invocation = prepared
        .fast(
            Uuid::from_u128(2),
            northstar_session_application::AuthGeneration::new(7),
            &plan,
            None,
            connection,
        )
        .unwrap();
    invocation
        .enter_fast(
            Uuid::from_u128(2),
            northstar_session_application::AuthGeneration::new(7),
            &plan,
            None,
            connection,
        )
        .unwrap();
    CredentialInvocation::begin(Some(&invocation), std::future::ready(Ok::<(), ()>(())))
        .await
        .unwrap();
    CredentialInvocation::eligibility(
        Some(&invocation),
        std::future::ready(Ok::<_, ()>(Some(true))),
    )
    .await
    .unwrap();
    invocation.transaction_returned();
    invocation.preparation_entered(CredentialPreparation::Stage);
    invocation.stage_returned(&Ok(None));
    invocation.preparation_entered(CredentialPreparation::Fast);
    invocation.preparation_returned(CredentialPreparation::Fast, PreparationResult::Present);
    CredentialInvocation::commit(Some(&invocation), std::future::ready(Ok::<(), ()>(())))
        .await
        .unwrap();
    let receipt = CredentialCommitReceipt::new(None, None, None);
    invocation.constructed(&receipt);
    let result = AuthenticationResult::Authenticated(receipt);
    invocation.fast_returned(&result);
    drop(invocation);
    let AuthenticationResult::Authenticated(receipt) = result else {
        unreachable!()
    };
    KnownCredentialOwner::from_observed(receipt, frame.clone(), connection, &prepared).unwrap()
}
#[tokio::test]
async fn unknown_resume_and_successful_fallback_keep_distinct_original_frame_attempts() {
    {
        use northstar_auth_application::authentication::publication::{
            CredentialCall, CredentialKind, CredentialReturned,
        };
        let frame = FrameExecution::for_saved_case(
            crate::transport::ClientTransport::Bosh,
            "<authenticate/>",
            Uuid::from_u128(700),
        );
        let prepared = frame
            .prepare_credential(CredentialKind::Resume, Uuid::from_u128(302))
            .unwrap();
        let request = northstar_session_application::sm::SmResumeFinalizationRequest {
            session_id: Uuid::from_u128(21),
            claim_token: Uuid::from_u128(22),
            connection_id: Uuid::from_u128(302),
            user_id: Uuid::from_u128(2),
            expected_auth_generation: northstar_session_application::AuthGeneration::new(7),
            client_h: 4,
            acknowledged_count: 1,
            peer_ip: "192.0.2.8".parse().unwrap(),
            user_agent_id: None,
            active_privacy_list: None,
            ttl_seconds: 90,
            live_lease_seconds: 43,
            max_stanzas: 11,
            max_bytes: 901,
            fast_plan: None,
        };
        let invocation = prepared.resume(&request).unwrap();
        invocation.enter_resume(&request).unwrap();
        let receipt = CredentialCommitReceipt::new(None, None, None);
        invocation.constructed(&receipt);
        let result = Ok(
            northstar_session_application::sm::SmResumeFinalizationOutcome::Committed(Box::new(
                northstar_session_application::sm::SmResumeFinalizationCommit {
                    activated: northstar_session_application::sm::ActivatedSmSession {
                        outbound_h: 1,
                        unacked: Vec::new(),
                    },
                    receipt,
                },
            )),
        );
        invocation.resume_returned(&result);
        drop(invocation);
        let Ok(northstar_session_application::sm::SmResumeFinalizationOutcome::Committed(commit)) =
            result
        else {
            unreachable!()
        };
        let error = KnownCredentialOwner::from_observed(
            commit.receipt,
            frame,
            Uuid::from_u128(302),
            &prepared,
        )
        .err()
        .expect("missing witness must reject ownership");
        assert!(credential_handoff_failed(&error));
        assert!(!credential_handoff_failed(&anyhow::anyhow!(
            "synthetic ordinary repository error"
        )));
        let snapshot = prepared.observation().snapshot();
        assert_eq!(snapshot.returned, Some(CredentialReturned::ResumeCommitted));
        assert_eq!(snapshot.commit, CredentialCall::NotEntered);
        assert!(!snapshot.return_matches);
        assert!(!snapshot.transferred);
    }
    use northstar_auth_application::authentication::publication::{
        CredentialCall, CredentialInvocation, CredentialKind, CredentialPreparation,
        CredentialReturned, PreparationResult,
    };
    let frame = FrameExecution::for_saved_case(
        crate::transport::ClientTransport::Bosh,
        "<authenticate/>",
        Uuid::from_u128(701),
    );
    let prepared = frame
        .prepare_credential(CredentialKind::Resume, Uuid::from_u128(302))
        .unwrap();
    let resume = prepared.observation();
    let request = northstar_session_application::sm::SmResumeFinalizationRequest {
        session_id: Uuid::from_u128(21),
        claim_token: Uuid::from_u128(22),
        connection_id: Uuid::from_u128(302),
        user_id: Uuid::from_u128(2),
        expected_auth_generation: northstar_session_application::AuthGeneration::new(7),
        client_h: 4,
        acknowledged_count: 1,
        peer_ip: "192.0.2.8".parse().unwrap(),
        user_agent_id: None,
        active_privacy_list: Some("private-resume-list"),
        ttl_seconds: 90,
        live_lease_seconds: 43,
        max_stanzas: 11,
        max_bytes: 901,
        fast_plan: None,
    };
    let invocation = prepared.resume(&request).unwrap();
    invocation.enter_resume(&request).unwrap();
    CredentialInvocation::begin(Some(&invocation), std::future::ready(Ok::<(), ()>(())))
        .await
        .unwrap();
    CredentialInvocation::eligibility(
        Some(&invocation),
        std::future::ready(Ok::<_, ()>(Some(true))),
    )
    .await
    .unwrap();
    invocation.transaction_returned();
    invocation.preparation_entered(CredentialPreparation::Stage);
    invocation.stage_returned(&Ok(None));
    for operation in [
        CredentialPreparation::Activation,
        CredentialPreparation::Privacy,
    ] {
        invocation.preparation_entered(operation);
        invocation.preparation_returned(operation, PreparationResult::Present);
    }
    assert!(
        CredentialInvocation::commit(Some(&invocation), std::future::ready(Err::<(), ()>(())))
            .await
            .is_err()
    );
    invocation.resume_returned(&Err(anyhow::anyhow!("synthetic lost resume COMMIT reply")));
    drop(invocation);
    let owner = observed_unbound_owner(&frame, Uuid::from_u128(302)).await;
    let publication = owner.observation().clone();
    let fallback = publication.credential().unwrap();
    frame.retain_auth_receipt(publication.clone()).unwrap();
    let holder = frame
        .run(async move {
            owner.seal(
                "<success/>",
                CapturedEffects {
                    route: RouteIntent::Unbound,
                    caps: None,
                    notification: None,
                },
            )
        })
        .await
        .unwrap();
    assert_eq!(resume.snapshot().commit, CredentialCall::Err);
    assert_eq!(resume.snapshot().returned, Some(CredentialReturned::Error));
    assert_eq!(resume.snapshot().ordinal, 0);
    assert!(!resume.snapshot().transferred);
    assert_eq!(fallback.snapshot().ordinal, 1);
    assert_eq!(fallback.snapshot().commit, CredentialCall::Ok);
    assert!(fallback.snapshot().transferred);
    assert_ne!(resume.snapshot().attempt, fallback.snapshot().attempt);
    assert_eq!(resume.snapshot().frame, fallback.snapshot().frame);
    assert_eq!(resume.snapshot().handler, Some(HandlerReturn::Completed));
    assert_eq!(fallback.snapshot().handler, Some(HandlerReturn::Completed));
    assert_eq!(publication.snapshot().terminal, None);
    drop(holder);
    assert_eq!(publication.snapshot().terminal, Some(Terminal::Abandoned));
    assert_eq!(resume.snapshot().commit, CredentialCall::Err);
}

fn selected(holders: &[(&str, &AuthControlHolder)], rid: u64) -> SelectedControls {
    let mut selected = SelectedControls::new(
        holders
            .iter()
            .map(|(control, holder)| (*control, Some(*holder))),
    )
    .unwrap();
    selected.begin_exposure(rid).unwrap();
    selected.exposure(rid, true).unwrap();
    selected
}

#[tokio::test]
async fn observed_control_joins_anchor_actual_bytes_and_native_or_bosh_transfer() {
    for native in [false, true] {
        let connection = Uuid::from_u128(302);
        let frame_id = Uuid::from_u128(720);
        let frame = FrameExecution::for_saved_case(
            if native {
                crate::transport::ClientTransport::Tcp
            } else {
                crate::transport::ClientTransport::Bosh
            },
            "<authenticate/>",
            frame_id,
        );
        let owner = observed_unbound_owner(&frame, connection).await;
        let publication = owner.observation().clone();
        let credential = publication.credential().unwrap();
        let credential_joins = credential.joins();
        let receipt_id = owner.receipt.as_ref().unwrap().publication_identity();
        assert_eq!(credential_joins.constructed_receipt, Some(receipt_id));
        assert_eq!(credential_joins.returned_receipt, Some(receipt_id));
        assert_eq!(credential_joins.transferred_receipt, Some(receipt_id));
        let control = "<success note='é'/>";
        let holder = owner
            .seal(
                control,
                CapturedEffects {
                    route: RouteIntent::Unbound,
                    caps: None,
                    notification: None,
                },
            )
            .unwrap();
        let joins = holder.join_observation();
        let alias = holder.join_observation();
        let introduced = joins.snapshot().introduced.unwrap();
        assert_eq!(introduced.control, publication.snapshot().control);
        assert_eq!(introduced.connection, connection);
        assert_eq!(introduced.frame, Some(frame_id));
        assert_eq!(introduced.receipt, receipt_id);
        assert_eq!(introduced.length, control.len());
        assert_eq!(
            introduced.digest,
            <[u8; 32]>::from(Sha256::digest(control.as_bytes())),
        );
        assert_ne!(introduced.length, control.chars().count());
        assert_eq!(introduced.publication.receipt, receipt_id);
        assert_eq!(introduced.publication.frame, Some(frame_id));
        assert_eq!(
            introduced.publication.credential,
            Some(credential_joins.owner),
        );
        assert_eq!(introduced.publication.begun_receipt, None);
        assert_eq!(joins.snapshot().transferred, None);
        let before = publication.snapshot();
        assert_eq!(joins.snapshot(), alias.snapshot());
        assert_eq!(publication.snapshot(), before);
        assert_eq!(credential.joins(), credential_joins);
        assert!(holder.validate_control("<changed/>").is_err());
        assert_eq!(joins.snapshot().introduced, Some(introduced));
        assert_eq!(joins.snapshot().transferred, None);

        let owners = if native {
            holder.recording().unwrap();
            vec![holder
                .clone()
                .write(control.to_owned(), |actual| async move {
                    assert_eq!(actual, control);
                    Ok(())
                })
                .await
                .unwrap()]
        } else {
            let selection = selected(&[(control, &holder)], 17);
            assert_eq!(joins.snapshot().transferred, None);
            selection.take_all().unwrap()
        };
        let transferred = joins.snapshot();
        assert_eq!(transferred.introduced, Some(introduced));
        assert_eq!(transferred.transferred, Some(introduced));
        assert_eq!(owners[0].receipt().publication_identity(), receipt_id);
        assert!(holder.recording().is_err());
        assert_eq!(joins.snapshot(), transferred);
        assert!(publish_unbound_fixture(owners).await);
        assert_eq!(publication.joins().begun_receipt, Some(receipt_id));
        assert_eq!(publication.snapshot().terminal, Some(Terminal::Completed));
        assert_eq!(joins.snapshot(), transferred);
        assert_eq!(alias.snapshot(), transferred);
    }
}

#[test]
fn control_join_read_handle_does_not_retain_authority_or_invent_credential_history() {
    let (holder, publication) = fixture_control("<success/>", Uuid::from_u128(302));
    let joins = holder.join_observation();
    let before = joins.snapshot();
    let introduced = before.introduced.unwrap();
    assert_eq!(introduced.frame, None);
    assert_eq!(introduced.publication.credential, None);
    assert_eq!(introduced.receipt, publication.joins().receipt);
    assert_eq!(before.transferred, None);
    let before_publication = publication.snapshot();
    for _ in 0..3 {
        assert_eq!(joins.snapshot(), before);
        assert_eq!(publication.snapshot(), before_publication);
    }
    drop(holder);
    assert_eq!(publication.snapshot().terminal, Some(Terminal::Abandoned));
    assert_eq!(joins.snapshot(), before);
    assert_eq!(publication.joins().begun_receipt, None);
}

#[tokio::test]
async fn control_joins_expose_reassigned_receipts_after_sealed_introduction() {
    let connection = Uuid::from_u128(302);
    let frame = FrameExecution::for_saved_case(
        crate::transport::ClientTransport::Bosh,
        "<authenticate/>",
        Uuid::from_u128(730),
    );
    let first = observed_unbound_owner(&frame, connection)
        .await
        .seal(
            "<success id='1'/>",
            CapturedEffects {
                route: RouteIntent::Unbound,
                caps: None,
                notification: None,
            },
        )
        .unwrap();
    let second_frame = FrameExecution::for_saved_case(
        crate::transport::ClientTransport::Bosh,
        "<authenticate/>",
        Uuid::from_u128(731),
    );
    let second = observed_unbound_owner(&second_frame, connection)
        .await
        .seal(
            "<success id='2'/>",
            CapturedEffects {
                route: RouteIntent::Unbound,
                caps: None,
                notification: None,
            },
        )
        .unwrap();
    let observations = [first.join_observation(), second.join_observation()];
    let introduced = observations
        .each_ref()
        .map(|observation| observation.snapshot().introduced.unwrap());
    assert_ne!(introduced[0].control, introduced[1].control);
    assert_ne!(introduced[0].receipt, introduced[1].receipt);
    assert_ne!(introduced[0].digest, introduced[1].digest);
    assert_eq!(introduced[0].publication.credential.unwrap().ordinal, 0);
    assert_eq!(introduced[1].publication.credential.unwrap().ordinal, 0);
    assert_ne!(introduced[0].frame, introduced[1].frame);
    assert_ne!(
        introduced[0].publication.credential.unwrap().attempt,
        introduced[1].publication.credential.unwrap().attempt,
    );

    // Reassign real receipts only after both control introductions. The
    // original control, frame and attempt associations remain unchanged.
    {
        let mut first = first.0.pending.lock().unwrap();
        let mut second = second.0.pending.lock().unwrap();
        std::mem::swap(
            &mut first.pending.as_mut().unwrap().receipt,
            &mut second.pending.as_mut().unwrap().receipt,
        );
    }
    let owners = selected(
        &[
            ("<success id='1'/>", &first),
            ("<success id='2'/>", &second),
        ],
        18,
    )
    .take_all()
    .unwrap();
    for (index, owner) in owners.into_iter().enumerate() {
        let observed = observations[index].snapshot();
        assert_eq!(observed.introduced, Some(introduced[index]));
        let transferred = observed.transferred.unwrap();
        assert_eq!(transferred.control, introduced[index].control);
        assert_eq!(transferred.digest, introduced[index].digest);
        assert_eq!(transferred.frame, introduced[index].frame);
        assert_eq!(transferred.connection, introduced[index].connection);
        assert_eq!(transferred.publication, introduced[index].publication);
        assert_eq!(transferred.receipt, introduced[1 - index].receipt);
        assert_ne!(transferred.receipt, transferred.publication.receipt);
        assert_eq!(transferred.receipt, owner.receipt().publication_identity());
        let publication = owner.observation().clone();
        let mut port = FakePort::new(connection, Cut::Success);
        assert_eq!(
            owner.publish(&mut port).await,
            PublicationResult::IntegrityRejected,
        );
        assert_eq!(port.events, ["rejected"]);
        assert_eq!(publication.joins().begun_receipt, None);
        assert_eq!(observations[index].snapshot(), observed);
    }
}

#[tokio::test]
async fn sealed_bytes_and_aliases_cannot_start_another_native_write() {
    let (holder, observation) = fixture_control("<success/>", Uuid::from_u128(302));
    let alias = holder.clone();
    holder.recording().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let observed_calls = calls.clone();
    assert!(alias
        .clone()
        .write("<different/>".to_owned(), move |_| async move {
            observed_calls.fetch_add(1, Ordering::Relaxed);
            Ok(())
        })
        .await
        .is_err());
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    let owner = holder
        .write("<success/>".to_owned(), |_| async { Ok(()) })
        .await
        .unwrap();
    assert!(alias.recording().is_err());
    let observed_calls = calls.clone();
    assert!(alias
        .write("<success/>".to_owned(), move |_| async move {
            observed_calls.fetch_add(1, Ordering::Relaxed);
            Ok(())
        })
        .await
        .is_err());
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    assert_eq!(observation.snapshot().transport, Transport::Written);
    assert!(publish_unbound_fixture(vec![owner]).await);
    assert_eq!(observation.snapshot().publication, Knowledge::NotRequired);
}

#[test]
fn duplicate_ids_addresses_and_changed_controls_fail_before_holder_locks() {
    let connection = Uuid::from_u128(302);
    let (first, _) = fixture_control("<success/>", connection);
    let alias = first.clone();
    assert!(
        SelectedControls::new([("<success/>", Some(&first)), ("<success/>", Some(&alias))])
            .is_err()
    );
    assert!(SelectedControls::new([("<changed/>", Some(&first))]).is_err());
    let (mut second, _) = fixture_control("<success/>", connection);
    let distinct = Arc::get_mut(&mut second.0).unwrap();
    distinct.id = first.0.id;
    distinct.observation = first.0.observation.clone();
    assert!(!Arc::ptr_eq(&first.0, &second.0));
    assert_eq!(
        SelectedControls::new([("<success/>", Some(&first)), ("<success/>", Some(&second))])
            .err()
            .unwrap()
            .to_string(),
        "duplicate auth control holder in selection"
    );
    assert!(first.0.pending.lock().unwrap().pending.is_some());
    assert!(second.0.pending.lock().unwrap().pending.is_some());
}

#[test]
fn selection_requires_its_own_exposure_and_validates_every_holder_before_take() {
    let connection = Uuid::from_u128(302);
    let (first, _) = fixture_control("<success id='1'/>", connection);
    let (second, _) = fixture_control("<success id='2'/>", connection);
    let selection = selected(
        &[
            ("<success id='1'/>", &first),
            ("<success id='2'/>", &second),
        ],
        10,
    );
    let replacement = SelectedControls::new([("<success id='1'/>", Some(&first))]).unwrap();
    assert!(
        replacement.take_all().is_err(),
        "a fresh selection cannot steal prior exposure authority"
    );
    // Controlled stale state in the second holder must not consume the first.
    second.0.pending.lock().unwrap().phase = HolderPhase::Taken;
    assert!(selection.take_all().is_err());
    assert!(first.0.pending.lock().unwrap().pending.is_some());
    assert!(second.0.pending.lock().unwrap().pending.is_some());
}

#[tokio::test]
async fn unbound_selected_control_does_not_take_queued_bind_owner() {
    use northstar_auth_application::authentication::publication::{
        CredentialCall, CredentialInvocation, CredentialKind, CredentialPreparation,
        PreparationResult,
    };
    let connection = Uuid::from_u128(302);
    let unbound_frame = FrameExecution::for_saved_case(
        crate::transport::ClientTransport::Bosh,
        "<authenticate/>",
        Uuid::from_u128(710),
    );
    let u_owner = observed_unbound_owner(&unbound_frame, connection).await;
    let u = u_owner.observation().clone();
    let unbound = u_owner
        .seal(
            "<success/>",
            CapturedEffects {
                route: RouteIntent::Unbound,
                caps: None,
                notification: None,
            },
        )
        .unwrap();
    let bound_frame = FrameExecution::for_saved_case(
        crate::transport::ClientTransport::Bosh,
        "<iq/>",
        Uuid::from_u128(711),
    );
    let prepared = bound_frame
        .prepare_credential(CredentialKind::Binding, connection)
        .unwrap();
    let invocation = prepared
        .binding(
            connection,
            Uuid::from_u128(303),
            northstar_session_application::AuthGeneration::new(2),
            "fixture@example.test/captured",
            120,
            Some(Uuid::from_u128(304)),
            None,
        )
        .unwrap();
    invocation
        .enter_binding(
            connection,
            Uuid::from_u128(303),
            northstar_session_application::AuthGeneration::new(2),
            "fixture@example.test/captured",
            120,
            Some(Uuid::from_u128(304)),
            None,
        )
        .unwrap();
    CredentialInvocation::begin(Some(&invocation), std::future::ready(Ok::<(), ()>(())))
        .await
        .unwrap();
    CredentialInvocation::eligibility(
        Some(&invocation),
        std::future::ready(Ok::<_, ()>(Some(true))),
    )
    .await
    .unwrap();
    invocation.transaction_returned();
    invocation.preparation_entered(CredentialPreparation::Binding);
    invocation.preparation_returned(CredentialPreparation::Binding, PreparationResult::Present);
    invocation.preparation_entered(CredentialPreparation::Stage);
    let stage = StagedLoginEpoch {
        operation_id: Uuid::from_u128(301),
        connection_id: connection,
        user_id: Uuid::from_u128(303),
        device_id: Uuid::from_u128(304),
        auth_generation: 2,
        epoch: 999,
    };
    invocation.stage_id(stage.operation_id);
    invocation.stage_returned(&Ok(Some(stage)));
    CredentialInvocation::commit(Some(&invocation), std::future::ready(Ok::<(), ()>(())))
        .await
        .unwrap();
    let receipt = CredentialCommitReceipt::new(
        None,
        Some(stage),
        Some(BindingPublication {
            connection_id: connection,
            user_id: Uuid::from_u128(303),
            auth_generation: 2,
            full_jid: "fixture@example.test/captured".to_owned(),
            lease_seconds: 120,
        }),
    );
    invocation.constructed(&receipt);
    let result =
        Ok(northstar_session_application::sm::BindingFinalizationOutcome::Committed { receipt });
    invocation.binding_returned(&result);
    drop(invocation);
    let Ok(northstar_session_application::sm::BindingFinalizationOutcome::Committed { receipt }) =
        result
    else {
        unreachable!()
    };
    let owner =
        KnownCredentialOwner::from_observed(receipt, bound_frame, connection, &prepared).unwrap();
    let b = owner.observation().clone();
    let bound = owner
        .seal(
            "<iq type='result'/>",
            fixture_bound_effects(connection, true),
        )
        .unwrap();
    let u_credential = u.credential().unwrap();
    let b_credential = b.credential().unwrap();
    assert_eq!(u_credential.snapshot().commit, CredentialCall::Ok);
    assert_eq!(b_credential.snapshot().commit, CredentialCall::Ok);
    assert_ne!(
        u_credential.snapshot().attempt,
        b_credential.snapshot().attempt
    );
    let prior = b.snapshot();
    let prior_credential = b_credential.snapshot();
    let owners = selected(&[("<success/>", &unbound)], 10)
        .take_all()
        .unwrap();
    assert!(publish_unbound_fixture(owners).await);
    assert_eq!(u.snapshot().publication, Knowledge::NotRequired);
    assert_eq!(u.snapshot().terminal, Some(Terminal::Completed));
    assert_eq!(b.snapshot(), prior);
    assert_eq!(b_credential.snapshot(), prior_credential);
    assert!(bound.0.pending.lock().unwrap().pending.is_some());
}

#[tokio::test]
async fn shared_sequence_uses_captured_effects_and_preserves_deferred_success() {
    for cut in [Cut::Success, Cut::NotifyError] {
        let connection = Uuid::from_u128(302);
        let (holder, observation) = fixture_bound_control("<success/>", connection, true);
        let mut owners = selected(&[("<success/>", &holder)], 10).take_all().unwrap();
        let mut port = FakePort::new(connection, cut);
        let result = owners.pop().unwrap().publish(&mut port).await;
        assert_eq!(
            result,
            if matches!(cut, Cut::NotifyError) {
                PublicationResult::CompletedWithDeferredNotification
            } else {
                PublicationResult::Completed
            }
        );
        assert_eq!(
            &port.events[..6],
            [
                "service",
                "repository",
                "route",
                "activate",
                "caps",
                "local_notification"
            ]
        );
        assert_eq!(port.caps_generation, Some(9));
        assert_eq!(
            port.notification,
            Some((
                "fixture@example.test".to_owned(),
                Uuid::from_u128(303),
                Uuid::from_u128(304),
                "fixture@example.test/captured".to_owned(),
                7
            ))
        );
        assert_eq!(
            observation.snapshot().publication,
            Knowledge::ReceiptKnown(Some(7))
        );
        assert_eq!(
            observation.snapshot().returned,
            Some(Returned::Authenticated(Some(7)))
        );
        assert!(observation.completed());
    }
}

#[tokio::test]
async fn failed_or_unwitnessed_publication_never_starts_route_effects() {
    for cut in [
        Cut::BeforeCommit,
        Cut::CommitError,
        Cut::BareSuccess,
        Cut::WrongReturn,
    ] {
        let connection = Uuid::from_u128(302);
        let (holder, observation) = fixture_bound_control("<success/>", connection, false);
        let owner = selected(&[("<success/>", &holder)], 10)
            .take_all()
            .unwrap()
            .pop()
            .unwrap();
        let mut port = FakePort::new(connection, cut);
        assert!(!owner.publish(&mut port).await.transport_succeeded());
        assert!(!port.events.contains(&"route"));
        assert_eq!(
            observation.snapshot().transport,
            Transport::BoshAccepted { rid: 10 }
        );
        assert_eq!(
            observation.snapshot().publication,
            match cut {
                Cut::CommitError => Knowledge::CommitCallEntered,
                Cut::WrongReturn => Knowledge::ReceiptKnown(Some(7)),
                _ => Knowledge::BeforeCommit,
            }
        );
    }
}

#[tokio::test]
async fn fifo_failure_keeps_completed_prefix_and_retires_only_selected_suffix() {
    let connection = Uuid::from_u128(302);
    let (u, u_observation) = fixture_control("<success id='u'/>", connection);
    let (b, b_observation) = fixture_bound_control("<success id='b'/>", connection, false);
    let (suffix, suffix_observation) = fixture_control("<success id='suffix'/>", connection);
    let (_queued, queued_observation) = fixture_control("<success id='queued'/>", connection);
    let prior = queued_observation.snapshot();
    let mut owners = selected(
        &[
            ("<success id='u'/>", &u),
            ("<success id='b'/>", &b),
            ("<success id='suffix'/>", &suffix),
        ],
        10,
    )
    .take_all()
    .unwrap()
    .into_iter();
    let mut port = FakePort::new(connection, Cut::RouteRejected);
    assert_eq!(
        owners.next().unwrap().publish(&mut port).await,
        PublicationResult::Completed
    );
    assert_eq!(
        owners.next().unwrap().publish(&mut port).await,
        PublicationResult::RouteRejected
    );
    drop(owners);
    assert_eq!(u_observation.snapshot().terminal, Some(Terminal::Completed));
    assert_eq!(
        b_observation.snapshot().publication,
        Knowledge::ReceiptKnown(Some(7))
    );
    assert_eq!(
        suffix_observation.snapshot().terminal,
        Some(Terminal::ExposedNotAttempted)
    );
    assert_eq!(
        suffix_observation.snapshot().publication,
        Knowledge::NotStarted
    );
    assert_eq!(queued_observation.snapshot(), prior);
}

#[test]
fn commit_or_caps_cancel_keeps_transport_and_prior_publication_facts() {
    for cut in [Cut::CommitPending, Cut::CapsPending] {
        let connection = Uuid::from_u128(302);
        let (holder, observation) = fixture_bound_control("<success/>", connection, false);
        let owner = selected(&[("<success/>", &holder)], 10)
            .take_all()
            .unwrap()
            .pop()
            .unwrap();
        let mut port = FakePort::new(connection, cut);
        let mut future = Box::pin(owner.publish(&mut port));
        assert!(poll_once(future.as_mut()).is_pending());
        drop(future);
        let snapshot = observation.snapshot();
        assert_eq!(snapshot.terminal, Some(Terminal::Cancelled));
        assert_eq!(snapshot.transport, Transport::BoshAccepted { rid: 10 });
        assert_eq!(
            snapshot.publication,
            if matches!(cut, Cut::CommitPending) {
                Knowledge::CommitCallEntered
            } else {
                Knowledge::ReceiptKnown(Some(7))
            }
        );
        assert_eq!(
            snapshot.effects.caps_entered,
            matches!(cut, Cut::CapsPending)
        );
        assert!(!snapshot.effects.caps_returned);
    }
}

#[tokio::test]
async fn completed_handler_transfers_publication_lifetime_to_its_control() {
    let execution = FrameExecution::for_saved_case(
        crate::transport::ClientTransport::Bosh,
        "<authenticate/>",
        Uuid::from_u128(350),
    );
    let owner = observed_unbound_owner(&execution, Uuid::from_u128(302)).await;
    let observation = owner.observation().clone();
    let credential = observation.credential().unwrap();
    assert!(credential.snapshot().transferred);

    let wrong = FrameExecution::for_saved_case(
        crate::transport::ClientTransport::Bosh,
        "<iq/>",
        Uuid::from_u128(351),
    );
    assert_eq!(
        wrong
            .retain_auth_receipt(observation.clone())
            .unwrap_err()
            .to_string(),
        "auth receipt belongs to another frame"
    );
    wrong.run(async { Ok(()) }).await.unwrap();
    assert_eq!(observation.snapshot().handler, None);
    execution.retain_auth_receipt(observation.clone()).unwrap();
    let holder = execution
        .run(async move {
            owner.seal(
                "<success/>",
                CapturedEffects {
                    route: RouteIntent::Unbound,
                    caps: None,
                    notification: None,
                },
            )
        })
        .await
        .unwrap();
    assert_eq!(
        observation.snapshot().handler,
        Some(HandlerReturn::Completed)
    );
    assert_eq!(
        credential.snapshot().handler,
        Some(HandlerReturn::Completed)
    );
    assert_eq!(
        credential.snapshot().commit,
        northstar_auth_application::authentication::publication::CredentialCall::Ok
    );
    assert_eq!(observation.snapshot().terminal, None);
    assert_eq!(observation.snapshot().frame, Some(Uuid::from_u128(350)));
    let owners = selected(&[("<success/>", &holder)], 10).take_all().unwrap();
    assert!(publish_unbound_fixture(owners).await);
    assert_eq!(
        observation.snapshot().handler,
        Some(HandlerReturn::Completed)
    );
    assert_eq!(observation.snapshot().terminal, Some(Terminal::Completed));
}

struct PanicChild {
    _owner: OwnedPublication,
    ready: bool,
    panic_poll: bool,
    dropped: Arc<AtomicBool>,
}
impl Future for PanicChild {
    type Output = PublicationResult;
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
        if self.panic_poll {
            panic!("controlled auth poll panic");
        }
        if self.ready {
            Poll::Ready(PublicationResult::Completed)
        } else {
            Poll::Pending
        }
    }
}
impl Drop for PanicChild {
    fn drop(&mut self) {
        assert_eq!(
            self._owner.observation().snapshot().terminal,
            None,
            "child must be destroyed before publication retirement"
        );
        self.dropped.store(true, Ordering::Release);
        if !self.panic_poll {
            panic!("controlled auth child destructor panic");
        }
    }
}
#[test]
fn publication_child_drop_and_caught_poll_panics_retire_after_destruction() {
    for (ready, panic_poll) in [(false, false), (true, false), (false, true)] {
        let connection = Uuid::from_u128(302);
        let (holder, observation) = fixture_control("<success/>", connection);
        let owner = selected(&[("<success/>", &holder)], 10)
            .take_all()
            .unwrap()
            .pop()
            .unwrap();
        let dropped = Arc::new(AtomicBool::new(false));
        let child_dropped = dropped.clone();
        let mut future = Box::pin(owner.run(move |owner| PanicChild {
            _owner: owner,
            ready,
            panic_poll,
            dropped: child_dropped,
        }));
        let polled = std::panic::catch_unwind(AssertUnwindSafe(|| poll_once(future.as_mut())));
        if ready || panic_poll {
            assert!(polled.is_err());
        } else {
            assert!(matches!(polled, Ok(Poll::Pending)));
        }
        let _ = std::panic::catch_unwind(AssertUnwindSafe(|| drop(future)));
        assert!(dropped.load(Ordering::Acquire));
        assert_eq!(observation.snapshot().terminal, Some(Terminal::Panicked));
    }
}

struct CloneProbe<T>(std::marker::PhantomData<T>);
trait NotClone {
    fn is_clone(&self) -> bool {
        false
    }
}
impl<T> NotClone for CloneProbe<T> {}
impl<T: Clone> CloneProbe<T> {
    fn is_clone(&self) -> bool {
        true
    }
}
struct CopyProbe<T>(std::marker::PhantomData<T>);
trait NotCopy {
    fn is_copy(&self) -> bool {
        false
    }
}
impl<T> NotCopy for CopyProbe<T> {}
impl<T: Copy> CopyProbe<T> {
    fn is_copy(&self) -> bool {
        true
    }
}

#[test]
fn known_credential_owner_has_one_consuming_owner() {
    assert!(!CloneProbe::<KnownCredentialOwner>(std::marker::PhantomData).is_clone());
    assert!(CloneProbe::<String>(std::marker::PhantomData).is_clone());
    assert!(!CopyProbe::<KnownCredentialOwner>(std::marker::PhantomData).is_copy());
    assert!(CopyProbe::<u64>(std::marker::PhantomData).is_copy());
}

#[test]
fn owned_publication_has_one_consuming_owner() {
    assert!(!CloneProbe::<OwnedPublication>(std::marker::PhantomData).is_clone());
    assert!(CloneProbe::<String>(std::marker::PhantomData).is_clone());
    assert!(!CopyProbe::<OwnedPublication>(std::marker::PhantomData).is_copy());
    assert!(CopyProbe::<u64>(std::marker::PhantomData).is_copy());
}

#[test]
fn selected_controls_have_one_consuming_owner() {
    assert!(!CloneProbe::<SelectedControls>(std::marker::PhantomData).is_clone());
    assert!(CloneProbe::<String>(std::marker::PhantomData).is_clone());
    assert!(!CopyProbe::<SelectedControls>(std::marker::PhantomData).is_copy());
    assert!(CopyProbe::<u64>(std::marker::PhantomData).is_copy());
}

#[test]
fn credential_attempt_has_one_consuming_owner() {
    assert!(!CloneProbe::<CredentialAttempt>(std::marker::PhantomData).is_clone());
    assert!(CloneProbe::<String>(std::marker::PhantomData).is_clone());
    assert!(!CopyProbe::<CredentialAttempt>(std::marker::PhantomData).is_copy());
    assert!(CopyProbe::<u64>(std::marker::PhantomData).is_copy());
}

#[test]
fn selections_start_unexposed_and_release_locks_before_returning_fifo_owners() {
    let empty = SelectedControls::empty();
    assert!(empty.is_empty());
    assert!(!empty.exposed);
    assert!(empty.proof.is_none());
    let connection = Uuid::from_u128(302);
    let (first, a) = fixture_control("<success id='a'/>", connection);
    let (second, b) = fixture_control("<success id='b'/>", connection);
    let mut selection = SelectedControls::new([
        ("<success id='b'/>", Some(&second)),
        ("<message/>", None),
        ("<success id='a'/>", Some(&first)),
    ])
    .unwrap();
    assert!(!selection.is_empty());
    assert!(!selection.exposed);
    assert!(selection.proof.is_none());
    assert_eq!(
        selection
            .observations()
            .iter()
            .map(|o| o.snapshot().control)
            .collect::<Vec<_>>(),
        vec![b.snapshot().control, a.snapshot().control]
    );
    // Poison is a deterministic witness of an attempted lock. Validation must
    // reject aliases before touching either holder's state mutex.
    let poisoned = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let _guard = first.0.pending.lock().unwrap();
        panic!("selection lock witness");
    }));
    assert!(poisoned.is_err());
    let duplicate = std::panic::catch_unwind(AssertUnwindSafe(|| {
        SelectedControls::new([
            ("<success id='a'/>", Some(&first)),
            ("<success id='a'/>", Some(&first)),
        ])
    }));
    first.0.pending.clear_poison();
    assert!(duplicate
        .expect("duplicate validation acquired a holder lock")
        .is_err());
    selection.begin_exposure(44).unwrap();
    selection.exposure(44, true).unwrap();
    let owners = selection.take_all().unwrap();
    assert_eq!(
        owners
            .iter()
            .map(|owner| owner.observation().snapshot().control)
            .collect::<Vec<_>>(),
        vec![b.snapshot().control, a.snapshot().control]
    );
    for holder in [&first, &second] {
        let state = holder
            .0
            .pending
            .try_lock()
            .expect("selection retained a holder lock");
        assert!(state.pending.is_none());
        assert!(matches!(state.phase, HolderPhase::Taken));
    }
}

#[tokio::test]
async fn sealed_final_envelope_rejects_equal_length_mutations_before_io() {
    let connection = Uuid::from_u128(302);
    let control = "<success id='a'/>";
    for (label, changed) in [
        ("digest", "<success id='b'/>"),
        ("length", "<success id='a'/> "),
        ("old inline envelope", "<resumed/>"),
    ] {
        let (holder, observation) = fixture_control(control, connection);
        holder.recording().unwrap();
        let calls = AtomicUsize::new(0);
        let result = holder
            .clone()
            .write(changed.to_owned(), |_| async {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(())
            })
            .await;
        assert!(result.is_err(), "{label}");
        assert_eq!(calls.load(Ordering::Relaxed), 0, "{label}");
        assert_eq!(
            observation.snapshot().transport,
            Transport::Recording,
            "{label}"
        );
        assert!(
            holder.validate_connection(Uuid::from_u128(999)).is_err(),
            "{label}"
        );
        let owner = holder
            .write(control.to_owned(), |bytes| async move {
                assert_eq!(bytes, control);
                Ok(())
            })
            .await
            .unwrap();
        let mut port = FakePort::new(Uuid::from_u128(999), Cut::Success);
        assert_eq!(
            owner.publish(&mut port).await,
            PublicationResult::RouteRejected,
            "{label}"
        );
        assert_eq!(port.events, ["rejected"], "{label}");
        assert!(!observation.completed(), "{label}");
    }
}

async fn receipt_for_attempt(
    attempt: &CredentialAttempt,
    connection: Uuid,
) -> CredentialCommitReceipt {
    use northstar_auth_application::authentication::publication::{
        CredentialInvocation, CredentialPreparation, PreparationResult,
    };
    let prepared = attempt.prepared().expect("observed credential attempt");
    let plan = northstar_auth_application::authentication::FastCommitPlan::default();
    let invocation = prepared
        .fast(
            Uuid::from_u128(2),
            northstar_session_application::AuthGeneration::new(7),
            &plan,
            None,
            connection,
        )
        .unwrap();
    invocation
        .enter_fast(
            Uuid::from_u128(2),
            northstar_session_application::AuthGeneration::new(7),
            &plan,
            None,
            connection,
        )
        .unwrap();
    CredentialInvocation::begin(Some(&invocation), std::future::ready(Ok::<(), ()>(())))
        .await
        .unwrap();
    CredentialInvocation::eligibility(
        Some(&invocation),
        std::future::ready(Ok::<_, ()>(Some(true))),
    )
    .await
    .unwrap();
    invocation.transaction_returned();
    invocation.preparation_entered(CredentialPreparation::Stage);
    invocation.stage_returned(&Ok(None));
    invocation.preparation_entered(CredentialPreparation::Fast);
    invocation.preparation_returned(CredentialPreparation::Fast, PreparationResult::Present);
    CredentialInvocation::commit(Some(&invocation), std::future::ready(Ok::<(), ()>(())))
        .await
        .unwrap();
    let receipt = CredentialCommitReceipt::new(None, None, None);
    invocation.constructed(&receipt);
    let returned = AuthenticationResult::Authenticated(receipt);
    invocation.fast_returned(&returned);
    drop(invocation);
    let AuthenticationResult::Authenticated(receipt) = returned else {
        unreachable!()
    };
    receipt
}

#[tokio::test]
async fn credential_handoff_keeps_the_captured_frame_and_never_downgrades_a_mismatch() {
    use crate::frame_execution::SessionExecutions;
    use crate::transport::ClientTransport;
    use northstar_auth_application::authentication::publication::CredentialKind;
    let connection = Uuid::from_u128(302);
    for label in ["captured origin", "different receipt"] {
        let original = FrameExecution::for_saved_case(
            ClientTransport::Bosh,
            "<authenticate/>",
            Uuid::from_u128(830),
        );
        let mut frames = SessionExecutions::for_saved_frame(original.clone());
        let attempt = CredentialAttempt::new(
            frames.auth_origin(),
            connection,
            CredentialKind::UnboundFast,
        )
        .unwrap();
        let credential = attempt.prepared().unwrap().observation();
        assert_eq!(credential.snapshot().frame, Uuid::from_u128(830), "{label}");
        assert!(!credential.snapshot().service_started, "{label}");
        let receipt = receipt_for_attempt(&attempt, connection).await;
        let later = frames.begin(ClientTransport::Bosh, "<iq/>");
        let handed_off = attempt.into_owner(if label == "different receipt" {
            CredentialCommitReceipt::new(None, None, None)
        } else {
            receipt
        });
        if label == "different receipt" {
            let Err(error) = handed_off else {
                panic!("observed mismatch became a compatibility owner")
            };
            assert!(credential_handoff_failed(&error));
            assert!(!credential.snapshot().transferred);
        } else {
            let owner = handed_off.unwrap();
            assert_eq!(
                owner.origin().unwrap().operation_id(),
                original.operation_id()
            );
            assert_eq!(
                owner.observation().snapshot().frame,
                Some(original.operation_id())
            );
            assert!(credential.snapshot().transferred);
            assert!(later
                .retain_auth_receipt(owner.observation().clone())
                .is_err());
            original
                .retain_auth_receipt(owner.observation().clone())
                .unwrap();
        }
    }
    let compatibility =
        CredentialAttempt::new(None, connection, CredentialKind::UnboundFast).unwrap();
    assert!(compatibility.prepared().is_none());
    let owner = compatibility
        .into_owner(CredentialCommitReceipt::new(None, None, None))
        .unwrap();
    assert!(owner.origin().is_none());
    assert!(owner.observation().credential().is_none());
}

struct CapturedPort {
    inner: FakePort,
    lifecycle: Arc<AtomicU8>,
    gate: Arc<tokio::sync::Mutex<()>>,
    generation: Arc<AtomicU64>,
    label: &'static str,
}

impl PublicationPort for CapturedPort {
    fn connection(&self) -> Uuid {
        self.inner.connection
    }
    async fn publish(&mut self, invocation: &Invocation<'_>) -> AuthenticationResult<Option<i64>> {
        if self.label == "credential rejected" {
            invocation.enter_service().unwrap();
            let result = AuthenticationResult::StaleGeneration;
            let _ = invocation.returned(&result);
            self.inner.events.push("service");
            result
        } else {
            self.inner.publish(invocation).await
        }
    }
    fn epoch_and_mapping(&mut self, route: &BoundRoute, epoch: Option<i64>) -> bool {
        assert!(Arc::ptr_eq(&route.lifecycle, &self.lifecycle));
        self.inner.epoch_and_mapping(route, epoch)
    }
    fn activate(&mut self, route: &BoundRoute) -> bool {
        assert!(Arc::ptr_eq(&route.lifecycle, &self.lifecycle));
        assert_eq!(route.connection, Uuid::from_u128(302));
        assert_eq!(route.user, Uuid::from_u128(303));
        assert_eq!(route.generation, 2);
        let activated = self.inner.activate(route);
        activated && self.label != "activation rejected"
    }
    async fn caps(&mut self, intent: Option<CapsIntent>) {
        let intent = intent.expect("captured presence");
        assert!(Arc::ptr_eq(&intent.gate, &self.gate));
        assert!(Arc::ptr_eq(&intent.generation, &self.generation));
        self.inner.caps(Some(intent)).await;
    }
    fn notify_local(&mut self, intent: &NotificationIntent, epoch: i64) {
        self.inner.notify_local(intent, epoch);
    }
    async fn notify_remote(&mut self, intent: &NotificationIntent, epoch: i64) -> Result<()> {
        assert_eq!(intent.account, "fixture@example.test");
        assert_eq!(intent.user, Uuid::from_u128(303));
        assert_eq!(intent.device, Uuid::from_u128(304));
        assert_eq!(intent.excluded_key, "fixture@example.test/captured");
        assert_eq!(epoch, 7);
        if self.label == "pending notification" {
            self.inner.events.push("remote_notification");
            std::future::pending().await
        } else {
            self.inner.notify_remote(intent, epoch).await
        }
    }
    fn rejected(&mut self, result: PublicationResult, error: Option<&anyhow::Error>) {
        self.inner.rejected(result, error);
    }
    fn notification_deferred(&mut self, error: &anyhow::Error) {
        self.inner.notification_deferred(error);
    }
}

fn captured_publication(
    label: &'static str,
    cut: Cut,
) -> (OwnedPublication, Observation, CapturedPort) {
    let connection = Uuid::from_u128(302);
    let (holder, observation) = fixture_bound_control("<success/>", connection, true);
    let mut owners = selected(&[("<success/>", &holder)], 77).take_all().unwrap();
    let owner = owners.pop().unwrap();
    let effects = owner.captured_effects();
    let RouteIntent::Bound(route) = &effects.route else {
        panic!("bound fixture")
    };
    let caps = effects.caps.as_ref().unwrap();
    let port = CapturedPort {
        inner: FakePort::new(connection, cut),
        lifecycle: Arc::clone(&route.lifecycle),
        gate: Arc::clone(&caps.gate),
        generation: Arc::clone(&caps.generation),
        label,
    };
    (owner, observation, port)
}

#[tokio::test]
async fn publication_preserves_captured_pointers_and_classifies_each_failure_before_effects() {
    for (label, cut, expected, events) in [
        (
            "success",
            Cut::Success,
            PublicationResult::Completed,
            vec![
                "service",
                "repository",
                "route",
                "activate",
                "caps",
                "local_notification",
                "remote_notification",
            ],
        ),
        (
            "backend rejected",
            Cut::BeforeCommit,
            PublicationResult::BackendFailure,
            vec!["service", "rejected"],
        ),
        (
            "integrity rejected",
            Cut::BareSuccess,
            PublicationResult::IntegrityRejected,
            vec!["service", "repository", "rejected"],
        ),
        (
            "credential rejected",
            Cut::Success,
            PublicationResult::CredentialRejected,
            vec!["service", "rejected"],
        ),
        (
            "mapping rejected",
            Cut::RouteRejected,
            PublicationResult::RouteRejected,
            vec!["service", "repository", "route", "rejected"],
        ),
        (
            "activation rejected",
            Cut::Success,
            PublicationResult::RouteRejected,
            vec!["service", "repository", "route", "activate", "rejected"],
        ),
        (
            "notification deferred",
            Cut::NotifyError,
            PublicationResult::CompletedWithDeferredNotification,
            vec![
                "service",
                "repository",
                "route",
                "activate",
                "caps",
                "local_notification",
                "remote_notification",
                "deferred",
            ],
        ),
    ] {
        let (owner, observation, mut port) = captured_publication(label, cut);
        assert_eq!(owner.publish(&mut port).await, expected, "{label}");
        assert_eq!(port.inner.events, events, "{label}");
        assert_eq!(
            observation.completed(),
            expected.transport_succeeded(),
            "{label}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn pending_notification_has_no_frame_deadline_and_keeps_authoritative_publication() {
    let (owner, observation, mut port) = captured_publication("pending notification", Cut::Success);
    let mut publishing = Box::pin(owner.publish(&mut port));
    assert!(poll_once(publishing.as_mut()).is_pending());
    tokio::time::advance(std::time::Duration::from_secs(20)).await;
    assert!(poll_once(publishing.as_mut()).is_pending());
    let snapshot = observation.snapshot();
    assert_eq!(snapshot.publication, Knowledge::ReceiptKnown(Some(7)));
    assert_eq!(snapshot.returned, Some(Returned::Authenticated(Some(7))));
    assert_eq!(snapshot.terminal, None);
    drop(publishing);
    assert_eq!(observation.snapshot().terminal, Some(Terminal::Cancelled));
    assert_eq!(
        observation.snapshot().publication,
        Knowledge::ReceiptKnown(Some(7))
    );
    assert_eq!(
        port.inner.events,
        [
            "service",
            "repository",
            "route",
            "activate",
            "caps",
            "local_notification",
            "remote_notification"
        ]
    );
}
