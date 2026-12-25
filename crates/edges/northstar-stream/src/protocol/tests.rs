use super::*;
use std::sync::Mutex;
use uuid::Uuid;

mod account_change_reply;
mod attempt_disposition;
mod bind2_metadata;
mod deletion_outcome;
mod fast_advertisement;
mod federated_caps_admission;
mod host;
mod received_roster;
mod repository;
mod sasl2_failure_profile;
mod session_entropy;
mod sm_ack_request;

use host::TestHost;

#[tokio::test]
async fn protocol_sm_entries_retain_distinct_turns_and_actual_returned_outcomes() {
    use northstar_delivery_core::sm_ownership::{Purpose, Terminal};
    let host = TestHost::new();
    let mut session = host.session();
    let item = crate::outbound::OutboundItem::plain("<message/>".to_owned());
    assert!(!session.record_outbound_item(&item).await.unwrap());
    let record = session.sm.current_operation.as_ref().unwrap().clone();
    assert_eq!(record.snapshot().scope.purpose, Purpose::Record);
    assert_eq!(record.snapshot().scope.connection_id, session.connection_id);
    assert_eq!(record.snapshot().terminal, Some(Terminal::Returned));
    session
        .record_outbound_with_source("<presence/>", None)
        .await
        .unwrap();
    let source = session.sm.current_operation.as_ref().unwrap().clone();
    assert_eq!(source.snapshot().scope.purpose, Purpose::Record);
    session.checkpoint_sm().await.unwrap();
    let checkpoint = session.sm.current_operation.as_ref().unwrap().clone();
    assert_eq!(checkpoint.snapshot().scope.purpose, Purpose::Checkpoint);
    assert!(session.acknowledge(0).await.unwrap());
    let ack = session.sm.current_operation.as_ref().unwrap().clone();
    assert_eq!(ack.snapshot().scope.purpose, Purpose::Acknowledge { h: 0 });
    assert_eq!(ack.snapshot().terminal, Some(Terminal::Returned));
    assert_eq!(record.snapshot().scope.purpose, Purpose::Record);
    assert_eq!(source.snapshot().terminal, Some(Terminal::Returned));
    assert_eq!(checkpoint.snapshot().terminal, Some(Terminal::Returned));
    assert!(host.events.lock().unwrap().is_empty());
}

#[tokio::test]
async fn what_was_not_sent_joins_the_replay_of_a_suspended_stream_or_ends_it() {
    let host = TestHost::new();
    let governor = northstar_session_application::sm_capacity::SmMemoryGovernor::new(
        1024 * 1024,
        512 * 1024,
        16,
        256 * 1024,
        Arc::new(northstar_session_application::sm_capacity::SmCapacityMetrics::default()),
    )
    .unwrap();
    let bob = "<presence from='bob@example.test/Phone'><show>away</show></presence>";
    let carol = "<presence from='carol@example.test/Desk'><show>dnd</show></presence>";
    let message = "<message from='room@conference.example.test/bob'><body>1</body></message>";
    let all = [message, bob, carol];
    for (max_unacked_stanzas, kept) in [(32, 3), (3, 3), (2, 2), (0, 0)] {
        let mut session = host.session();
        session.sm.enabled = true;
        session.sm.outbound_h = 7;
        session.sm_runtime_policy.buffer.max_unacked_stanzas = max_unacked_stanzas;
        session.sm.capacity = Some(
            governor
                .try_reserve_live(session.sm_resident_bytes().unwrap())
                .unwrap(),
        );
        session.set_csi_active(false);
        for stanza in [bob, carol] {
            let item = crate::outbound::OutboundItem::plain(stanza.to_owned());
            assert!(session.csi_filter_outbound(item).is_none());
        }
        // The transport ends with two messages in its queue. The sender of one
        // of them waits for its receipt and delivers it again.
        let (queue, mut transport) = tokio::sync::mpsc::channel(8);
        let (receipt, _) = tokio::sync::mpsc::unbounded_channel();
        for item in [
            crate::outbound::OutboundItem::plain(message.to_owned()),
            crate::outbound::OutboundItem::with_transport_receipt(message.to_owned(), receipt),
        ] {
            queue.try_send(item).unwrap();
        }
        crate::session::StreamSession::keep_unsent(&mut session, &mut transport).await;
        assert!(queue.is_closed());
        assert_eq!(session.flush_unsent_into_sm(), kept == all.len());
        let replay = session
            .sm
            .unacked
            .iter()
            .map(|entry| entry.stanza.as_str())
            .collect::<Vec<_>>();
        assert_eq!(replay, all[..kept], "{max_unacked_stanzas}");
        assert!(session
            .sm
            .unacked
            .iter()
            .all(|entry| entry.source.is_none()));
        assert_eq!(session.sm.outbound_h, 7 + kept as u32);
        let reserved = session.sm.capacity.as_ref().unwrap().reserved_bytes();
        assert_eq!(Some(reserved), session.sm_resident_bytes());
        // Nothing is added a second time.
        if kept == all.len() {
            assert!(session.flush_unsent_into_sm());
        }
        assert_eq!(session.sm.unacked.len(), kept);
        // Something found no room in the queue and is lost.
        session.outbound.disconnect_backpressured_transport();
        assert!(!session.flush_unsent_into_sm());
    }
}

#[tokio::test]
async fn protocol_auth_adapter_publishes_only_the_captured_principal_and_route() {
    use crate::auth_publication::{
        CapturedEffects, KnownCredentialOwner, RouteIntent, SelectedControls,
    };
    use northstar_auth_application::authentication::{BindingPublication, CredentialCommitReceipt};
    for label in [
        "current",
        "missing principal",
        "user",
        "generation",
        "key",
        "lifecycle",
    ] {
        let host = TestHost::new();
        let mut session = host.session();
        let key = "fixture@example.test/captured";
        let user_id = Uuid::from_u128(303);
        let (route, _receiver) = crate::local_routes::session::test_online_session(
            user_id,
            2,
            session.connection_id,
            "captured",
            4,
        );
        route.routable.store(false, Ordering::Release);
        session.route_lifecycle = Arc::clone(&route.lifecycle);
        session.disconnect = route.disconnect.clone();
        host.routes.insert(key.to_owned(), route);
        session.authenticated = Some(
            northstar_auth_application::authentication::AuthenticatedAccount {
                id: user_id,
                username: "fixture".to_owned(),
                auth_generation: 2,
            },
        );
        session.registered_key = Some(key.to_owned());
        session.full_jid = Some(key.to_owned());
        let original = session
            .frame_executions
            .begin(ClientTransport::Bosh, "<iq/>");
        let owner = KnownCredentialOwner::from_returned(
            CredentialCommitReceipt::new(
                None,
                None,
                Some(BindingPublication {
                    connection_id: session.connection_id,
                    user_id,
                    auth_generation: 2,
                    full_jid: key.to_owned(),
                    lease_seconds: 30,
                }),
            ),
            Some(original.clone()),
            session.connection_id,
        );
        let observation = owner.observation().clone();
        original.retain_auth_receipt(observation.clone()).unwrap();
        session.pending_credential_commit = Some(owner);
        let holder = session
            .seal_auth_control("<iq type='result'/>", false)
            .unwrap();
        let mut selected = SelectedControls::new([("<iq type='result'/>", Some(&holder))]).unwrap();
        selected.begin_exposure(41).unwrap();
        selected.exposure(41, true).unwrap();
        let owner = selected.take_all().unwrap().pop().unwrap();
        original.run(async { Ok(()) }).await.unwrap();
        let later = session
            .frame_executions
            .begin(ClientTransport::Bosh, "<message/>");
        match label {
            "missing principal" => session.authenticated = None,
            "user" => session.authenticated.as_mut().unwrap().id = Uuid::from_u128(999),
            "generation" => session.authenticated.as_mut().unwrap().auth_generation += 1,
            "key" => session.registered_key = Some("fixture@example.test/replacement".to_owned()),
            "lifecycle" => session.route_lifecycle = Arc::new(AtomicU8::new(0)),
            "current" => {}
            _ => unreachable!(),
        }
        session.sm.resume_allowed = true;
        assert_eq!(
            session
                .publish_committed_authentication_and_route(owner)
                .await,
            label == "current",
            "{label}"
        );
        assert_eq!(
            host.events.lock().unwrap().as_slice(),
            ["publication repository"],
            "{label}"
        );
        assert_eq!(
            host.routes
                .get(key)
                .unwrap()
                .routable
                .load(Ordering::Acquire),
            label == "current",
            "{label}"
        );
        assert_eq!(
            session.user_agent_epoch,
            if label == "current" { Some(7) } else { None },
            "{label}"
        );
        assert_eq!(
            observation.snapshot().frame,
            Some(original.operation_id()),
            "{label}"
        );
        assert_ne!(
            observation.snapshot().frame,
            Some(later.operation_id()),
            "{label}"
        );
        assert_eq!(session.sm.resume_allowed, label == "current", "{label}");
        assert_eq!(
            session
                .frame_executions
                .auth_origin()
                .unwrap()
                .operation_id(),
            later.operation_id(),
            "{label}: publication changed the later frame"
        );

        // Compatibility explicitly has no origin even while another frame is current.
        if label == "current" {
            let owner = KnownCredentialOwner::from_returned(
                CredentialCommitReceipt::new(None, None, None),
                None,
                session.connection_id,
            );
            let holder = owner
                .seal(
                    "<success/>",
                    CapturedEffects {
                        route: RouteIntent::Unbound,
                        caps: None,
                        notification: None,
                    },
                )
                .unwrap();
            holder.recording().unwrap();
            let owner = holder
                .write("<success/>".to_owned(), |_| async { Ok(()) })
                .await
                .unwrap();
            assert!(
                session
                    .publish_committed_authentication_and_route(owner)
                    .await
            );
            assert_eq!(
                host.events.lock().unwrap().as_slice(),
                ["publication repository"]
            );
            assert_eq!(
                session
                    .frame_executions
                    .auth_origin()
                    .unwrap()
                    .operation_id(),
                later.operation_id()
            );
        }
    }
}

#[tokio::test]
async fn authentication_entries_create_and_drop_owned_timers_before_early_returns() {
    let host = TestHost::new();
    let mut session = host.session();
    session.secure_transport = false;
    let document = roxmltree::Document::parse("<authenticate xmlns='urn:xmpp:sasl:2'/>").unwrap();
    session
        .authenticate2(document.root_element())
        .await
        .unwrap();
    assert_eq!(Arc::strong_count(&host.timer), 1);
    let document = roxmltree::Document::parse("<response xmlns='urn:xmpp:sasl:2'/>").unwrap();
    session
        .sasl2_response(document.root_element())
        .await
        .unwrap();
    assert_eq!(Arc::strong_count(&host.timer), 1);
    let document = roxmltree::Document::parse("<abort xmlns='urn:xmpp:sasl:2'/>").unwrap();
    let _ = session.sasl2_abort(document.root_element());
    assert_eq!(Arc::strong_count(&host.timer), 1);
    assert_eq!(
        host.events.lock().unwrap().as_slice(),
        [
            "authentication timer",
            "authentication timer",
            "authentication timer"
        ]
    );
}

struct CleanupChildDrop(Arc<Mutex<Vec<&'static str>>>);
impl Drop for CleanupChildDrop {
    fn drop(&mut self) {
        self.0.lock().unwrap().push("child drop");
    }
}

#[tokio::test]
async fn protocol_finalization_quiesces_before_dropping_children_and_finishing() {
    let host = TestHost::new();
    let mut session = host.session();
    let marker = CleanupChildDrop(Arc::clone(&host.events));
    session
        .defer_after_transport("owner-test", async move {
            let _marker = marker;
            std::future::pending::<()>().await;
        })
        .unwrap();
    session.finalize().await;
    assert_eq!(session.route_lifecycle.load(Ordering::Acquire), 1);
    assert!(session.local_quiesced);
    assert_eq!(
        host.events.lock().unwrap().as_slice(),
        ["quiesce", "child drop", "finish"]
    );
    session.finalize().await;
    assert_eq!(
        host.events.lock().unwrap().as_slice(),
        ["quiesce", "child drop", "finish"]
    );
}

#[tokio::test]
async fn bind_and_resume_finalizers_receive_original_identity_and_preserve_replacements() {
    for label in ["binding", "resume"] {
        let host = TestHost::new();
        let mut session = host.session();
        let user = northstar_auth_application::authentication::AuthenticatedAccount {
            id: Uuid::from_u128(303),
            username: "fixture".to_owned(),
            auth_generation: 2,
        };
        session.authenticated = Some(user.clone());
        let frame = session
            .frame_executions
            .begin(ClientTransport::Bosh, "<iq/>");
        if label == "binding" {
            assert!(matches!(
                session
                    .bind_resource_internal(&user, "captured".to_owned())
                    .await
                    .unwrap(),
                Err(misc::ResourceBindingFailure::CredentialsExpired)
            ));
            assert_eq!(
                host.events.lock().unwrap().as_slice(),
                ["bind reserved", "bind finalized", "bind released"]
            );
        } else {
            let action = session
                .resume_values("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", 3)
                .await
                .unwrap();
            let Action::Send(xml) = action else {
                panic!("resume failure must return a control")
            };
            assert!(xml.contains("item-not-found"));
            assert_eq!(
                host.events.lock().unwrap().as_slice(),
                ["resume claimed", "resume finalized", "resume released"]
            );
        }
        let replacement = host.routes.get("fixture@example.test/captured").unwrap();
        assert_eq!(replacement.connection_id, Uuid::from_u128(999), "{label}");
        assert_eq!(replacement.auth_generation, 3, "{label}");
        assert_eq!(replacement.lifecycle.load(Ordering::Acquire), 0, "{label}");
        assert!(!replacement.disconnect.is_cancelled(), "{label}");
        assert!(session.pending_credential_commit.is_none(), "{label}");
        frame.run(async { Ok(()) }).await.unwrap();
    }
}

#[tokio::test]
async fn frame_ingress_dispatches_original_client_bytes_separately_from_authoritative_rewrites() {
    let host = TestHost::new();
    let mut session = host.session();
    session.authenticated = Some(
        northstar_auth_application::authentication::AuthenticatedAccount {
            id: Uuid::from_u128(303),
            username: "fixture".to_owned(),
            auth_generation: 2,
        },
    );
    session.full_jid = Some("fixture@example.test/captured".to_owned());
    session.negotiation.open(None, Some("ja".to_owned()));
    let client = "<message from='mallory@example.test/Other' to='bob@example.test'><body>exact client commitment</body></message>";
    assert!(matches!(
        session.process_frame(client).await.unwrap(),
        Action::None
    ));
    let original = host.frames.lock().unwrap()[0].clone();
    {
        let messages = host.messages.lock().unwrap();
        assert_eq!(messages.len(), 1);
        let (routed, received_client, operation) = &messages[0];
        assert_eq!(received_client, client);
        assert_eq!(*operation, original.operation_id());
        let document = roxmltree::Document::parse(routed).unwrap();
        let root = document.root_element();
        assert_eq!(
            root.attribute("from"),
            Some("fixture@example.test/captured")
        );
        assert_eq!(
            root.attribute(("http://www.w3.org/XML/1998/namespace", "lang")),
            Some("ja")
        );
        assert_ne!(routed, received_client);
    }
    assert!(session.frame_executions.auth_origin().is_none());
    assert!(matches!(
        session.process_frame("<broken").await.unwrap(),
        Action::CloseWith(_)
    ));
    assert_eq!(
        host.frames.lock().unwrap()[0].operation_id(),
        original.operation_id()
    );
    assert_eq!(host.messages.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn password_change_and_removal_forward_proofless_body_commitments_and_original_generation() {
    let host = TestHost::new();
    let mut session = host.session();
    session.authenticated = Some(
        northstar_auth_application::authentication::AuthenticatedAccount {
            id: Uuid::from_u128(303),
            username: "fixture".to_owned(),
            auth_generation: 2,
        },
    );
    session.registered_key = Some("fixture@example.test/captured".to_owned());
    for (label, payload, condition) in [
        (
            "password",
            "<password>correct-horse-battery</password>",
            "resource-constraint",
        ),
        ("removal", "<remove/>", "registration-required"),
    ] {
        let xml = format!("<query xmlns='jabber:iq:register'>{payload}<pow xmlns='urn:northstar:pow:1' challenge='00000000-0000-0000-0000-000000000055' nonce='42'/></query>");
        let document = roxmltree::Document::parse(&xml).unwrap();
        let action = session
            .change_password("account-change", document.root_element())
            .await
            .unwrap();
        let Action::Send(xml) = action else {
            panic!("{label}: expected refusal IQ")
        };
        assert!(xml.contains(condition), "{label}");
    }
    assert_eq!(
        host.events.lock().unwrap().as_slice(),
        ["password guarded", "deletion guarded"]
    );
}

#[derive(Clone, Default)]
struct ResumeErrorCapture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for ResumeErrorCapture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl ResumeErrorCapture {
    fn install() -> (Self, tracing::subscriber::DefaultGuard) {
        // Match the frame trace fixture: a second registered subscriber keeps
        // callsite interest from depending on which test thread visits first.
        static GLOBAL_NO_OP: std::sync::Once = std::sync::Once::new();
        GLOBAL_NO_OP.call_once(|| {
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
            .with_max_level(tracing::Level::ERROR)
            .with_writer(move || writer.clone())
            .finish();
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

#[tokio::test]
async fn inline_resume_error_falls_back_to_a_distinct_unbound_attempt_on_the_original_frame() {
    use crate::auth_publication::SelectedControls;
    use crate::wire::sasl2::{parse_authenticate, Sasl2Context};
    use northstar_session_core::publication::{CredentialKind, HandlerReturn, Terminal};
    let (errors, _subscriber) = ResumeErrorCapture::install();
    let mut host = TestHost::new();
    Arc::get_mut(&mut host).unwrap().resume_error = true;
    let mut session = host.session();
    let frame = crate::frame_execution::FrameExecution::for_saved_case(
        ClientTransport::Bosh,
        "<authenticate/>",
        Uuid::from_u128(850),
    );
    session.frame_executions =
        crate::frame_execution::SessionExecutions::for_saved_frame(frame.clone());
    let document = roxmltree::Document::parse(
        "<authenticate xmlns='urn:xmpp:sasl:2' mechanism='PLAIN'><resume xmlns='urn:xmpp:sm:3' previd='AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8' h='3'/></authenticate>",
    ).unwrap();
    session.sasl2_state = Some(Sasl2Context {
        request: parse_authenticate(document.root_element()).unwrap(),
        fast_should_rotate: false,
        awaiting_initial_response: false,
        fast_token: None,
        fast_invalidate: false,
        authenticated_generation: Some(2),
        inherited_fast_chain: None,
    });
    let user = northstar_auth_application::authentication::AuthenticatedAccount {
        id: Uuid::from_u128(303),
        username: "fixture".to_owned(),
        auth_generation: 2,
    };
    let action = session.complete_sasl2(user, None, false).await.unwrap();
    let Action::SendManyThenActivate(replies) = action else {
        panic!("unknown inline resume must still seal the fallback success")
    };
    let (bytes, holder) = replies.into_parts();
    assert!(bytes[0].contains("success"));
    // The SM wire builder normalizes the unrecognized internal-server-error
    // condition to undefined-condition. The error event distinguishes the
    // Unknown arm from Ok(_), which produces the same wire condition.
    let unknown_errors = errors
        .events()
        .into_iter()
        .filter(|event| event["fields"]["message"] == "inline SM resumption backend failed")
        .collect::<Vec<_>>();
    assert_eq!(unknown_errors.len(), 1, "Unknown arm was not entered");
    assert_eq!(
        unknown_errors[0]["fields"]["error"],
        "unknown resume COMMIT reply"
    );
    let success = roxmltree::Document::parse(&bytes[0]).unwrap();
    let failed = success
        .root_element()
        .children()
        .find(|node| {
            node.is_element()
                && node.tag_name().name() == "failed"
                && node.tag_name().namespace() == Some("urn:xmpp:sm:3")
        })
        .expect("inline resume failure");
    let condition = failed.first_element_child().unwrap();
    assert_eq!(condition.tag_name().name(), "undefined-condition");
    assert_eq!(
        condition.tag_name().namespace(),
        Some("urn:ietf:params:xml:ns:xmpp-stanzas")
    );
    holder.validate_control(&bytes[0]).unwrap();
    assert!(holder.validate_control("<resumed/>").is_err());
    let observation = SelectedControls::new([(bytes[0].as_str(), Some(&holder))])
        .unwrap()
        .observations()
        .pop()
        .unwrap();
    let credential = observation.credential().unwrap();
    let snapshot = credential.snapshot();
    assert_eq!(snapshot.kind, CredentialKind::UnboundFast);
    assert_eq!(snapshot.ordinal, 1);
    assert_eq!(snapshot.frame, Uuid::from_u128(850));
    assert!(snapshot.transferred);
    frame.run(async { Ok(()) }).await.unwrap();
    assert_eq!(
        credential.snapshot().handler,
        Some(HandlerReturn::Completed)
    );
    let later = session
        .frame_executions
        .begin(ClientTransport::Bosh, "<iq/>");
    let mut selection = SelectedControls::new([(bytes[0].as_str(), Some(&holder))]).unwrap();
    selection.begin_exposure(51).unwrap();
    selection.exposure(51, true).unwrap();
    let owner = selection.take_all().unwrap().pop().unwrap();
    assert!(
        session
            .publish_committed_authentication_and_route(owner)
            .await
    );
    assert_eq!(observation.snapshot().terminal, Some(Terminal::Completed));
    assert_eq!(observation.snapshot().frame, Some(frame.operation_id()));
    assert_ne!(observation.snapshot().frame, Some(later.operation_id()));
    assert_eq!(
        host.events.lock().unwrap().as_slice(),
        [
            "resume claimed",
            "resume finalized",
            "resume error returned",
            "resume released",
            "unbound committed"
        ]
    );
}

#[tokio::test]
async fn captured_caps_waits_on_original_gate_and_revalidates_original_connection() {
    use crate::auth_publication::{KnownCredentialOwner, PublicationPort as _, SelectedControls};
    use northstar_auth_application::authentication::{BindingPublication, CredentialCommitReceipt};
    use northstar_protocol_runtime::caps::CapsObservationOwner;
    use northstar_session_core::LocalCapsEpoch;
    let key = "fixture@example.test/captured";
    for label in ["current", "replaced connection", "replaced gate"] {
        let host = TestHost::new();
        let mut session = host.session();
        let (route, _receiver) = crate::local_routes::session::test_online_session(
            Uuid::from_u128(303),
            2,
            session.connection_id,
            "captured",
            4,
        );
        let gate = Arc::clone(&route.mix_presence_gate);
        let generation = Arc::clone(&route.caps_observation_generation);
        generation.store(11, Ordering::Release);
        session.route_lifecycle = Arc::clone(&route.lifecycle);
        session.presence.mix_presence_gate = Arc::clone(&gate);
        session.presence.caps_observation_generation = Arc::clone(&generation);
        session.presence.resumed_caps_presence = Some("<presence/>".to_owned());
        session.user_agent_id = Some(Uuid::from_u128(304));
        host.routes.insert(key.to_owned(), route);
        session.authenticated = Some(
            northstar_auth_application::authentication::AuthenticatedAccount {
                id: Uuid::from_u128(303),
                username: "fixture".to_owned(),
                auth_generation: 2,
            },
        );
        session.registered_key = Some(key.to_owned());
        session.pending_credential_commit = Some(KnownCredentialOwner::from_returned(
            CredentialCommitReceipt::new(
                None,
                Some(
                    northstar_auth_application::authentication::StagedLoginEpoch {
                        operation_id: Uuid::from_u128(301),
                        connection_id: session.connection_id,
                        user_id: Uuid::from_u128(303),
                        device_id: Uuid::from_u128(304),
                        auth_generation: 2,
                        epoch: 999,
                    },
                ),
                Some(BindingPublication {
                    connection_id: session.connection_id,
                    user_id: Uuid::from_u128(303),
                    auth_generation: 2,
                    full_jid: key.to_owned(),
                    lease_seconds: 30,
                }),
            ),
            None,
            session.connection_id,
        ));
        let holder = session.seal_auth_control("<resumed/>", true).unwrap();
        assert!(session.presence.resumed_caps_presence.is_none(), "{label}");
        let mut selection = SelectedControls::new([("<resumed/>", Some(&holder))]).unwrap();
        selection.begin_exposure(61).unwrap();
        selection.exposure(61, true).unwrap();
        let mut owner = selection.take_all().unwrap().pop().unwrap();
        let notification = owner.captured_effects().notification.as_ref().unwrap();
        assert_eq!(notification.account, "fixture@example.test", "{label}");
        assert_eq!(notification.user, Uuid::from_u128(303), "{label}");
        assert_eq!(notification.device, Uuid::from_u128(304), "{label}");
        assert_eq!(notification.excluded_key, key, "{label}");
        let intent = owner.effects().caps.take().unwrap();
        assert!(Arc::ptr_eq(&intent.gate, &gate), "{label}");
        assert!(Arc::ptr_eq(&intent.generation, &generation), "{label}");
        assert_eq!(intent.presence, "<presence/>", "{label}");
        assert_eq!(intent.key, key, "{label}");
        assert_eq!(intent.connection, Uuid::from_u128(302), "{label}");
        let newer_generation = Arc::new(AtomicU64::new(99));
        session.presence.mix_presence_gate = Arc::new(tokio::sync::Mutex::new(()));
        session.presence.caps_observation_generation = Arc::clone(&newer_generation);
        let held = gate.lock().await;
        let mut port = SessionAuthPublication {
            session: &mut session,
        };
        let mut publishing = Box::pin(port.caps(Some(intent)));
        assert!(
            futures::poll!(&mut publishing).is_pending(),
            "{label}: used a later gate"
        );
        if label == "replaced connection" {
            host.replace_route();
        } else if label == "replaced gate" {
            host.routes.get_mut(key).unwrap().mix_presence_gate =
                Arc::new(tokio::sync::Mutex::new(()));
        }
        drop(held);
        publishing.await;
        assert_eq!(newer_generation.load(Ordering::Acquire), 99, "{label}");
        assert_eq!(
            generation.load(Ordering::Acquire),
            if label == "current" { 12 } else { 11 },
            "{label}"
        );
        assert_eq!(
            host.caps.owner(key),
            if label == "current" {
                Some(CapsObservationOwner::Local(LocalCapsEpoch {
                    connection_id: Uuid::from_u128(302),
                    generation: 12,
                }))
            } else {
                None
            },
            "{label}"
        );
    }
}

#[tokio::test]
async fn standalone_and_inline_resume_seal_only_their_final_transport_envelopes() {
    use crate::wire::sasl2::{parse_authenticate, Sasl2Context};
    for label in ["standalone", "inline"] {
        let mut host = TestHost::new();
        Arc::get_mut(&mut host).unwrap().resume_success = true;
        let mut session = host.session();
        let user = northstar_auth_application::authentication::AuthenticatedAccount {
            id: Uuid::from_u128(303),
            username: "fixture".to_owned(),
            auth_generation: 2,
        };
        let action = if label == "standalone" {
            session.authenticated = Some(user);
            session
                .resume_values("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", 3)
                .await
                .unwrap()
        } else {
            let document = roxmltree::Document::parse(
                "<authenticate xmlns='urn:xmpp:sasl:2' mechanism='PLAIN'><resume xmlns='urn:xmpp:sm:3' previd='AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8' h='3'/></authenticate>",
            ).unwrap();
            session.sasl2_state = Some(Sasl2Context {
                request: parse_authenticate(document.root_element()).unwrap(),
                fast_should_rotate: false,
                awaiting_initial_response: false,
                fast_token: None,
                fast_invalidate: false,
                authenticated_generation: Some(2),
                inherited_fast_chain: None,
            });
            session.complete_sasl2(user, None, false).await.unwrap()
        };
        let Action::Resume(payload) = action else {
            panic!("{label}: expected a replay payload")
        };
        let document = roxmltree::Document::parse(payload.control()).unwrap();
        assert_eq!(
            document.root_element().tag_name().name(),
            if label == "inline" {
                "success"
            } else {
                "resumed"
            },
            "{label}"
        );
        assert!(payload.activate_route, "{label}");
        let holder = payload
            .auth_publication
            .as_ref()
            .expect("terminal resume control owns publication")
            .clone();
        holder.validate_control(payload.control()).unwrap();
        if label == "inline" {
            let old_control = northstar_xep_0198::build_resumed(
                "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
                5,
                None,
            );
            assert!(
                holder.validate_control(&old_control).is_err(),
                "{label}: sealed the old inner control"
            );
        }
        assert!(session.pending_credential_commit.is_none(), "{label}");
        assert!(
            !host
                .routes
                .get("fixture@example.test/captured")
                .unwrap()
                .routable
                .load(Ordering::Acquire),
            "{label}"
        );
        holder.recording().unwrap();
        let control = payload.control().to_owned();
        let owner = holder
            .write(control.clone(), |written| async move {
                assert_eq!(written, control);
                Ok(())
            })
            .await
            .unwrap();
        assert!(
            session
                .publish_committed_authentication_and_route(owner)
                .await,
            "{label}"
        );
        assert!(
            host.routes
                .get("fixture@example.test/captured")
                .unwrap()
                .routable
                .load(Ordering::Acquire),
            "{label}"
        );
    }
}

#[tokio::test]
async fn contradictory_resume_success_closes_without_starting_an_unbound_fallback() {
    use crate::wire::sasl2::{parse_authenticate, Sasl2Context};
    let mut host = TestHost::new();
    Arc::get_mut(&mut host).unwrap().resume_contradiction = true;
    let mut session = host.session();
    let original = crate::frame_execution::FrameExecution::for_saved_case(
        ClientTransport::Bosh,
        "<authenticate/>",
        Uuid::from_u128(851),
    );
    session.frame_executions =
        crate::frame_execution::SessionExecutions::for_saved_frame(original.clone());
    let document = roxmltree::Document::parse(
        "<authenticate xmlns='urn:xmpp:sasl:2' mechanism='PLAIN'><resume xmlns='urn:xmpp:sm:3' previd='AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8' h='3'/></authenticate>",
    ).unwrap();
    session.sasl2_state = Some(Sasl2Context {
        request: parse_authenticate(document.root_element()).unwrap(),
        fast_should_rotate: false,
        awaiting_initial_response: false,
        fast_token: None,
        fast_invalidate: false,
        authenticated_generation: Some(2),
        inherited_fast_chain: None,
    });
    let user = northstar_auth_application::authentication::AuthenticatedAccount {
        id: Uuid::from_u128(303),
        username: "fixture".to_owned(),
        auth_generation: 2,
    };
    assert!(matches!(
        session.complete_sasl2(user, None, false).await.unwrap(),
        Action::Close
    ));
    assert!(session.pending_credential_commit.is_none());
    assert!(!session.sm.resume_allowed);
    assert_eq!(host.events.lock().unwrap().as_slice(), ["resume claimed"]);
    // A fallback would already occupy this fixed-kind slot.
    let fallback = original
        .prepare_credential(
            northstar_session_core::publication::CredentialKind::UnboundFast,
            session.connection_id,
        )
        .unwrap();
    assert!(!fallback.observation().snapshot().service_started);
}

#[tokio::test]
async fn registration_transports_issue_only_body_bound_challenges_after_metered_submissions() {
    for label in ["legacy form", "iterative stream"] {
        let host = TestHost::new();
        let mut session = host.session();
        if label == "iterative stream" {
            let selection = roxmltree::Document::parse(
                "<register xmlns='urn:xmpp:register:0'><flow id='northstar-pow-v2'/></register>",
            )
            .unwrap();
            let Action::Send(initial) = session
                .handle_ibr_register(selection.root_element())
                .await
                .unwrap()
            else {
                panic!("initial registration form")
            };
            assert!(!initial.contains("urn:northstar:pow:challenge-id"));
            assert!(host.events.lock().unwrap().is_empty());
        }
        for proof in [false, true] {
            let form_type = if label == "legacy form" {
                "jabber:iq:register"
            } else {
                "urn:xmpp:register:0"
            };
            let mut fields = format!("<field var='FORM_TYPE' type='hidden'><value>{form_type}</value></field><field var='username'><value>fixture</value></field><field var='password'><value>correct-horse-battery</value></field><field var='urn:northstar:pow:version'><value>2</value></field>");
            if proof {
                fields.push_str("<field var='urn:northstar:pow:challenge-id'><value>00000000-0000-0000-0000-000000000055</value></field><field var='urn:northstar:pow:nonce'><value>42</value></field>");
            }
            let form = format!("<x xmlns='jabber:x:data' type='submit'>{fields}</x>");
            let xml = if label == "legacy form" {
                format!("<query xmlns='jabber:iq:register'>{form}</query>")
            } else {
                format!("<response xmlns='urn:xmpp:register:0'>{form}</response>")
            };
            let document = roxmltree::Document::parse(&xml).unwrap();
            let action = if label == "legacy form" {
                session
                    .register("registration", document.root_element())
                    .await
                    .unwrap()
            } else {
                session
                    .handle_ibr_response(document.root_element())
                    .await
                    .unwrap()
            };
            let Action::Send(challenge) = action else {
                panic!("{label}: metered submission must return a challenge")
            };
            roxmltree::Document::parse(&challenge).unwrap();
            assert!(challenge.contains("urn:northstar:pow:2"), "{label}");
            assert!(
                challenge.contains("00000000-0000-0000-0000-000000000055"),
                "{label}"
            );
            let expected = northstar_abuse_policy::PowIntent::xmpp_registration(
                "fixture",
                "correct-horse-battery",
                None,
            );
            assert!(
                challenge.contains(&expected.body_sha256_base64url()),
                "{label}"
            );
            let expected_calls = if proof { 4 } else { 2 };
            assert_eq!(host.events.lock().unwrap().len(), expected_calls, "{label}");
        }
        assert_eq!(
            host.events.lock().unwrap().as_slice(),
            [
                "registration guard",
                "registration challenge",
                "registration guard",
                "registration challenge"
            ],
            "{label}"
        );
    }
}

#[tokio::test]
async fn a_cached_registration_closure_withholds_offers_but_never_refuses_a_submission() {
    // C9-09: another node may already have reopened registration while this
    // node's cache still reads closed. The cache withholds forms and flows;
    // a submission in an open flow reaches the repository, which reads the
    // live setting.
    let host = TestHost::new();
    let mut session = host.session();
    let selection = roxmltree::Document::parse(
        "<register xmlns='urn:xmpp:register:0'><flow id='northstar-pow-v2'/></register>",
    )
    .unwrap();
    let Action::Send(_) = session
        .handle_ibr_register(selection.root_element())
        .await
        .unwrap()
    else {
        panic!("registration flow offered while the cache is open")
    };
    host.registration_hint_closed
        .store(true, std::sync::atomic::Ordering::Release);

    let empty = roxmltree::Document::parse("<query xmlns='jabber:iq:register'/>").unwrap();
    let Action::Send(form) = session
        .registration_form("form", empty.root_element())
        .await
        .unwrap()
    else {
        panic!("form request answered")
    };
    assert!(form.contains("service-unavailable"), "{form}");
    let flows = roxmltree::Document::parse("<register xmlns='urn:xmpp:register:0'/>").unwrap();
    let Action::Send(flows) = session.ibr_flows_iq("flows", flows.root_element()) else {
        panic!("flow list answered")
    };
    assert!(!flows.contains("northstar-pow-v2"), "{flows}");

    let fields = "<field var='username'><value>fixture</value></field><field var='password'><value>correct-horse-battery</value></field><field var='urn:northstar:pow:version'><value>2</value></field>";
    let stream = format!(
        "<response xmlns='urn:xmpp:register:0'><x xmlns='jabber:x:data' type='submit'><field var='FORM_TYPE' type='hidden'><value>urn:xmpp:register:0</value></field>{fields}</x></response>"
    );
    let stream = roxmltree::Document::parse(&stream).unwrap();
    let Action::Send(challenge) = session
        .handle_ibr_response(stream.root_element())
        .await
        .unwrap()
    else {
        panic!("stream submission must reach the repository")
    };
    assert!(challenge.contains("urn:northstar:pow:2"), "{challenge}");
    let legacy = format!(
        "<query xmlns='jabber:iq:register'><x xmlns='jabber:x:data' type='submit'><field var='FORM_TYPE' type='hidden'><value>jabber:iq:register</value></field>{fields}</x></query>"
    );
    let legacy = roxmltree::Document::parse(&legacy).unwrap();
    let Action::Send(challenge) = session
        .register("legacy", legacy.root_element())
        .await
        .unwrap()
    else {
        panic!("legacy submission must reach the repository")
    };
    assert!(challenge.contains("urn:northstar:pow:2"), "{challenge}");
    assert_eq!(
        host.events.lock().unwrap().as_slice(),
        [
            "registration guard",
            "registration challenge",
            "registration guard",
            "registration challenge"
        ]
    );
}

#[tokio::test]
async fn a_ping_is_answered_while_somebody_fills_in_the_registration_form() {
    let host = TestHost::new();
    let mut session = host.session();
    session.negotiation.open(None, None);
    let ping = "<iq xmlns='jabber:client' type='get' id='p1'><ping xmlns='urn:xmpp:ping'/></iq>";
    assert!(matches!(
        session.handle(ping).await.unwrap(),
        Action::CloseWith(error) if error.contains("not-authorized")
    ));

    let mut session = host.session();
    session.negotiation.open(None, None);
    let empty = roxmltree::Document::parse("<query xmlns='jabber:iq:register'/>").unwrap();
    session
        .registration_form("form", empty.root_element())
        .await
        .unwrap();
    let Action::Send(pong) = session.handle(ping).await.unwrap() else {
        panic!("ping answered")
    };
    let pong = roxmltree::Document::parse(&pong).unwrap();
    assert_eq!(pong.root_element().attribute("type"), Some("result"));
    assert_eq!(pong.root_element().attribute("id"), Some("p1"));
    let message =
        "<message xmlns='jabber:client' to='alice@example.test'><body>hi</body></message>";
    assert!(matches!(
        session.handle(message).await.unwrap(),
        Action::CloseWith(error) if error.contains("not-authorized")
    ));
}

/// Gajim registers by sending the offered form back with the answers in it:
/// the descriptions and `required` markers stay, and the optional invitation
/// it left blank has no value.
#[tokio::test]
async fn a_client_registers_by_sending_the_offered_form_back() {
    let host = TestHost::new();
    let mut session = host.session();
    let empty = roxmltree::Document::parse("<query xmlns='jabber:iq:register'/>").unwrap();
    let Action::Send(offered) = session
        .registration_form("form", empty.root_element())
        .await
        .unwrap()
    else {
        panic!("form request answered")
    };
    // The person has time to fill it in, and asking again gives no more.
    let deadline = session.registration_deadline().unwrap();
    let left = deadline.duration_since(crate::transport_clock::Instant::now());
    assert!(left > std::time::Duration::from_secs(290), "{left:?}");
    session
        .registration_form("again", empty.root_element())
        .await
        .unwrap();
    assert_eq!(session.registration_deadline(), Some(deadline));
    let offered = roxmltree::Document::parse(&offered).unwrap();
    let form = offered
        .descendants()
        .find(|node| node.has_tag_name(("jabber:x:data", "x")))
        .expect("registration offers a data form");
    assert!(form
        .children()
        .any(|node| node.has_tag_name(("jabber:x:data", "instructions"))));

    let answer = |password: &str| {
        let form = &offered.input_text()[form.range()];
        let filled = form
            .replacen("type=\"form\"", "type=\"submit\"", 1)
            .replacen("type='form'", "type='submit'", 1)
            .replace(
                "label=\"Username\">",
                "label=\"Username\"><value>fixture</value>",
            )
            .replace(
                "label='Username'>",
                "label='Username'><value>fixture</value>",
            )
            .replace(
                "label=\"Password\">",
                &format!("label=\"Password\"><value>{password}</value>"),
            )
            .replace(
                "label='Password'>",
                &format!("label='Password'><value>{password}</value>"),
            );
        format!("<query xmlns='jabber:iq:register'>{filled}</query>")
    };
    let short = answer("too-short");
    let short = roxmltree::Document::parse(&short).unwrap();
    let Action::Send(refused) = session
        .register("short", short.root_element())
        .await
        .unwrap()
    else {
        panic!("submission answered")
    };
    assert!(refused.contains("not-acceptable"), "{refused}");
    assert!(refused.contains("10 to 1024 characters"), "{refused}");
    assert!(host.events.lock().unwrap().is_empty());

    let accepted = answer("correct-horse-battery");
    let accepted = roxmltree::Document::parse(&accepted).unwrap();
    session
        .register("filled", accepted.root_element())
        .await
        .unwrap();
    assert_eq!(
        host.events.lock().unwrap().as_slice(),
        ["registration guard"]
    );
}

#[tokio::test]
async fn replacement_notifications_filter_local_routes_and_forward_captured_remote_identity() {
    use crate::auth_publication::{NotificationIntent, PublicationPort as _};
    let host = TestHost::new();
    let mut session = host.session();
    let user = Uuid::from_u128(303);
    let device = Uuid::from_u128(304);
    let excluded = "fixture@example.test/captured";
    let mut disconnects = Vec::new();
    for (ordinal, label, route_user, route_device, epoch, cancelled) in [
        (1, "older", user, Some(device), Some(6), true),
        (2, "equal", user, Some(device), Some(7), false),
        (3, "newer", user, Some(device), Some(8), false),
        (4, "no epoch", user, Some(device), None, false),
        (
            5,
            "different device",
            user,
            Some(Uuid::from_u128(999)),
            Some(6),
            false,
        ),
        (
            6,
            "different user",
            Uuid::from_u128(998),
            Some(device),
            Some(6),
            false,
        ),
        (7, "captured", user, Some(device), Some(6), false),
    ] {
        let (mut route, _receiver) = crate::local_routes::session::test_online_session(
            route_user,
            2,
            Uuid::from_u128(ordinal),
            label,
            4,
        );
        route.user_agent_id = route_device;
        route.user_agent_epoch = epoch;
        disconnects.push((label, route.disconnect.clone(), cancelled));
        host.routes
            .insert(format!("fixture@example.test/{label}"), route);
    }
    let intent = NotificationIntent {
        account: "fixture@example.test".to_owned(),
        user,
        device,
        excluded_key: excluded.to_owned(),
    };
    let mut port = SessionAuthPublication {
        session: &mut session,
    };
    port.notify_local(&intent, 7);
    for (label, token, cancelled) in disconnects {
        assert_eq!(token.is_cancelled(), cancelled, "{label}");
    }
    port.notify_remote(&intent, 7).await.unwrap();
    assert_eq!(
        host.events.lock().unwrap().as_slice(),
        ["remote notification"]
    );
}

#[tokio::test]
async fn protocol_muc_accessor_preserves_absence_conflict_and_retirement_errors() {
    use northstar_room_application::muc_service::discussion::{fixture, Rejected};
    let host = TestHost::new();
    let mut session = host.session();
    let application = fixture::application(fixture::Cut::Return);
    let prepared = application.prepare_discussion(fixture::command(true, true));
    let conflicting = application.prepare_discussion(fixture::command(true, true));
    assert!(session
        .muc_discussion_operation(&prepared)
        .unwrap()
        .is_none());
    let frame = session
        .frame_executions
        .begin(ClientTransport::Bosh, "<message/>");
    let original = session
        .muc_discussion_operation(&prepared)
        .unwrap()
        .unwrap();
    assert!(matches!(
        session.muc_discussion_operation(&conflicting),
        Err(Rejected::Input)
    ));
    frame.run(async { Ok(()) }).await.unwrap();
    let retired = original.snapshot();
    assert!(matches!(
        session.muc_discussion_operation(&prepared),
        Err(Rejected::Retired)
    ));
    assert_eq!(original.snapshot(), retired);
}

#[tokio::test]
async fn protocol_receipt_handoff_retains_the_attempt_captured_before_a_later_frame() {
    use northstar_auth_application::authentication::{AuthenticationResult, FastCommitPlan};
    use northstar_session_core::publication::CredentialKind;
    let host = TestHost::new();
    let mut session = host.session();
    let original = crate::frame_execution::FrameExecution::for_saved_case(
        ClientTransport::Bosh,
        "<authenticate/>",
        Uuid::from_u128(860),
    );
    session.frame_executions =
        crate::frame_execution::SessionExecutions::for_saved_frame(original.clone());
    let attempt = session
        .prepare_credential_attempt(CredentialKind::UnboundFast)
        .unwrap();
    let plan = FastCommitPlan::default();
    let AuthenticationResult::Authenticated(receipt) = host
        .authentication
        .commit_fast_with_login_epoch_observed(
            Uuid::from_u128(303),
            2,
            &plan,
            None,
            session.connection_id,
            attempt.prepared(),
        )
        .await
    else {
        panic!("credential fixture did not commit")
    };
    let later = session
        .frame_executions
        .begin(ClientTransport::Bosh, "<iq/>");
    session.retain_credential_commit(receipt, attempt).unwrap();
    let owner = session.pending_credential_commit.as_ref().unwrap();
    assert_eq!(
        owner.origin().unwrap().operation_id(),
        original.operation_id()
    );
    assert_eq!(
        owner.observation().snapshot().frame,
        Some(original.operation_id())
    );
    assert_eq!(
        owner.observation().credential().unwrap().snapshot().frame,
        original.operation_id()
    );
    assert_ne!(
        owner.observation().snapshot().frame,
        Some(later.operation_id())
    );
    assert_eq!(
        session
            .frame_executions
            .auth_origin()
            .unwrap()
            .operation_id(),
        later.operation_id()
    );
    assert_eq!(
        host.events.lock().unwrap().as_slice(),
        ["unbound committed"]
    );
}

fn prepare_inline_bind2(
    session: &mut ProtocolSession<TestHost>,
) -> northstar_auth_application::authentication::AuthenticatedAccount {
    use crate::wire::sasl2::{parse_authenticate, Sasl2Context};
    let document = roxmltree::Document::parse(
        "<authenticate xmlns='urn:xmpp:sasl:2' mechanism='PLAIN'><bind xmlns='urn:xmpp:bind:0'><tag>captured</tag></bind></authenticate>",
    ).unwrap();
    session.sasl2_state = Some(Sasl2Context {
        request: parse_authenticate(document.root_element()).unwrap(),
        fast_should_rotate: false,
        awaiting_initial_response: false,
        fast_token: None,
        fast_invalidate: false,
        authenticated_generation: Some(2),
        inherited_fast_chain: None,
    });
    northstar_auth_application::authentication::AuthenticatedAccount {
        id: Uuid::from_u128(303),
        username: "fixture".to_owned(),
        auth_generation: 2,
    }
}

#[tokio::test(start_paused = true)]
async fn bind2_defers_the_same_busy_replay_until_transport_publication() {
    let host = TestHost::new();
    let mut session = host.session();
    let user = prepare_inline_bind2(&mut session);
    let action = session.complete_sasl2(user, None, false).await.unwrap();
    let Action::SendManyThenActivate(replies) = action else {
        panic!("Bind 2 must return a sealed success")
    };
    assert_eq!(host.repository.replay_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        host.repository
            .archive_boundary_calls
            .load(Ordering::SeqCst),
        1
    );
    let key = session.full_jid.as_deref().unwrap();
    assert!(host.routes.get(key).unwrap().bind2_mam_catchup);
    let (bytes, holder) = replies.into_parts();
    assert!(bytes[0].contains(concat!(
        "<metadata xmlns='urn:xmpp:mam:2'>",
        "<start id='00000000-0000-0000-0000-000000000001' timestamp='2023-11-14T22:13:20.000Z'/>",
        "<end id='00000000-0000-0000-0000-000000000002' timestamp='2023-11-14T22:13:21.000Z'/>",
        "</metadata>"
    )));
    holder.recording().unwrap();
    let owner = holder
        .write(bytes[0].clone(), |_| async { Ok(()) })
        .await
        .unwrap();
    assert!(
        session
            .publish_committed_authentication_and_route(owner)
            .await
    );
    assert_eq!(host.repository.replay_calls.load(Ordering::SeqCst), 0);
    let completed = host.repository.replay_finished.notified();
    session.start_post_action_tasks();
    tokio::time::timeout(std::time::Duration::from_secs(2), completed)
        .await
        .expect("Bind 2 did not run its deferred busy replay");
    assert_eq!(host.repository.replay_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        host.events.lock().unwrap().as_slice(),
        [
            "bind reserved",
            "bind finalized",
            "archive boundaries",
            "publication repository",
            "replay busy",
            "replay acquired",
            "replay page",
            "replay finish",
        ]
    );
    let key = host.repository.binding.lock().unwrap().clone().unwrap();
    assert_eq!(session.full_jid.as_deref(), Some(key.as_str()));
    assert!(host
        .routes
        .get(&key)
        .unwrap()
        .routable
        .load(Ordering::Acquire));
    session.finalize().await;
}

/// Nobody is told about the end of a client that never sent presence. When it has sent
/// `unavailable`, not everybody may have got it.
#[tokio::test]
async fn cleanup_knows_whether_the_resource_was_available() {
    for (transitions, seen) in [(0, false), (1, true), (2, true)] {
        let host = TestHost::with_auth_profile(false, false);
        let mut session = host.session();
        let available = Arc::new(AtomicBool::new(transitions == 1));
        session.available = Some(available);
        session
            .presence
            .availability_generation
            .store(transitions, Ordering::Release);
        session.finalize().await;
        let events = host.events.lock().unwrap();
        assert_eq!(events.contains(&"others may see it"), seen, "{transitions}");
        assert!(events.contains(&"finish"));
    }
    // A resumed stream goes on with the presence of the connection before it.
    let host = TestHost::with_auth_profile(false, false);
    let mut session = host.session();
    session.available = Some(Arc::new(AtomicBool::new(true)));
    session.finalize().await;
    assert!(host.events.lock().unwrap().contains(&"others may see it"));
}

#[tokio::test]
async fn bind2_without_mam_skips_archive_metadata_and_catchup() {
    let host = TestHost::with_auth_profile(false, false);
    let mut session = host.session();
    let user = prepare_inline_bind2(&mut session);
    let action = session.complete_sasl2(user, None, false).await.unwrap();
    let Action::SendManyThenActivate(replies) = action else {
        panic!("Bind 2 must return a sealed success");
    };
    let (bytes, holder) = replies.into_parts();
    let document = roxmltree::Document::parse(&bytes[0]).unwrap();
    let bound = document
        .root_element()
        .children()
        .find(|node| node.has_tag_name(("urn:xmpp:bind:0", "bound")))
        .unwrap();
    assert!(!bound
        .children()
        .any(|node| node.has_tag_name(("urn:xmpp:mam:2", "metadata"))));
    assert_eq!(
        host.repository
            .archive_boundary_calls
            .load(Ordering::SeqCst),
        0
    );
    let key = session.full_jid.as_deref().unwrap();
    assert!(!host.routes.get(key).unwrap().bind2_mam_catchup);
    holder.recording().unwrap();
    let owner = holder
        .write(bytes[0].clone(), |_| async { Ok(()) })
        .await
        .unwrap();
    assert!(
        session
            .publish_committed_authentication_and_route(owner)
            .await
    );
    session.finalize().await;
}

#[tokio::test]
async fn bind2_without_mam_rejects_a_stale_account_generation() {
    let host = TestHost::with_auth_profile(false, true);
    let mut session = host.session();
    let user = prepare_inline_bind2(&mut session);
    let Action::Send(reply) = session.complete_sasl2(user, None, false).await.unwrap() else {
        panic!("a stale account must receive a SASL2 failure");
    };
    assert_eq!(
        reply,
        crate::wire::sasl2::failure_xml("credentials-expired", None)
    );
    assert_eq!(
        host.repository
            .archive_boundary_calls
            .load(Ordering::SeqCst),
        0
    );
    assert!(host.routes.is_empty());
    assert!(host.events.lock().unwrap().is_empty());
}
