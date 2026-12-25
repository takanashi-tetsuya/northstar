//! XMPP over WebSocket (RFC 7395): the framing open and close elements, bounded live and terminal writes, the
//! closing sequence and the per-connection driver.

use super::host::C2sHost;
use super::{
    direct_delivery, finish_protocol_session, native_stream_limits, websocket_action,
    BackpressureDisconnectMetric, LiveWriteCancellation, NativeTransportPolicy, PeerIdleTracker,
    WEBSOCKET_TERMINAL_WRITE_TIMEOUT, XMPP_WRITE_TIMEOUT,
};
use axum::extract::ws::{Message, WebSocket};
use futures::FutureExt;
use northstar_stream::frame_execution::FrameFailure;
use northstar_stream::max_xmpp_frame_bytes;
use northstar_stream::session::StreamSession;
use northstar_stream::transport::{ClientTransport, TerminationReason};
use northstar_stream::transport_clock;
use northstar_stream::transport_parsing::{
    take_websocket_frame, websocket_close_has_content,
    websocket_has_invalid_stream_header_namespace, WEBSOCKET_FRAMING_NS,
};
use northstar_xml_builder::rewrite::stanza_without_stream;
use northstar_xml_builder::stream::StreamErrorCondition;
use northstar_xml_framing::XmlEntityFramer;
use std::{future::Future, panic::AssertUnwindSafe, sync::Arc, time::Duration};
use tokio::sync::mpsc;

pub(super) fn websocket_server_open(domain: &str) -> String {
    northstar_xml_builder::XmlElement::new("open")
        .attr("xmlns", WEBSOCKET_FRAMING_NS)
        .attr("from", domain)
        .attr("id", northstar_xml_builder::stream::stream_id())
        .attr("version", "1.0")
        .attr("xml:lang", "en")
        .finish()
}

pub(super) fn websocket_close() -> String {
    northstar_xml_builder::XmlElement::new("close")
        .attr("xmlns", WEBSOCKET_FRAMING_NS)
        .finish()
}

/// One message of the stream. It is a document of its own, so a stanza names
/// the namespace that a TCP stream declares once for all of them.
pub(super) fn websocket_text(xml: &str) -> Message {
    Message::Text(stanza_without_stream(xml).into_owned().into())
}

pub(super) async fn websocket_send_live(
    socket: &mut WebSocket,
    message: Message,
    cancellation: &LiveWriteCancellation<'_>,
) -> bool {
    bounded_websocket_live_write(socket.send(message), cancellation).await
}

pub(super) async fn bounded_websocket_live_write<F, E>(
    write: F,
    cancellation: &LiveWriteCancellation<'_>,
) -> bool
where
    F: Future<Output = std::result::Result<(), E>>,
{
    tokio::select! {
        biased;
        _ = cancellation.cancelled() => false,
        result = tokio::time::timeout(XMPP_WRITE_TIMEOUT, write) => {
            matches!(result, Ok(Ok(())))
        }
    }
}

pub(super) async fn websocket_send_terminal(socket: &mut WebSocket, message: Message) -> bool {
    bounded_websocket_terminal_write(socket.send(message)).await
}

pub(super) async fn bounded_websocket_terminal_write<F, T, E>(write: F) -> bool
where
    F: Future<Output = std::result::Result<T, E>>,
{
    matches!(
        tokio::time::timeout(WEBSOCKET_TERMINAL_WRITE_TIMEOUT, write).await,
        Ok(Ok(_))
    )
}

#[derive(Default)]
pub(super) struct WebSocketTerminalSequence {
    pub(super) started: bool,
}

impl WebSocketTerminalSequence {
    pub(super) fn begin(&mut self) -> bool {
        if self.started {
            false
        } else {
            self.started = true;
            true
        }
    }

    pub(super) fn has_started(&self) -> bool {
        self.started
    }
}

pub(super) fn needs_shutdown_terminal_sequence(
    actor_shutdown: bool,
    session_disconnect: bool,
    terminal: &WebSocketTerminalSequence,
) -> bool {
    (actor_shutdown || session_disconnect) && !terminal.has_started()
}

pub(super) async fn websocket_fatal_error(
    socket: &mut WebSocket,
    domain: &str,
    opening: bool,
    error: String,
    terminal: &mut WebSocketTerminalSequence,
) {
    if !terminal.begin() {
        return;
    }
    // RFC 7395 section 3.5 requires a server opening frame before an error
    // raised while the peer's opening frame is being processed.
    if opening
        && !websocket_send_terminal(socket, websocket_text(&websocket_server_open(domain))).await
    {
        return;
    }
    if !websocket_send_terminal(socket, websocket_text(&error)).await {
        return;
    }
    if !websocket_send_terminal(socket, websocket_text(&websocket_close())).await {
        return;
    }
    // Sending the XMPP <close/> is not the WebSocket closing handshake.
    let _ = websocket_send_terminal(socket, Message::Close(None)).await;
}

/// Ends a stream that a revocation or shutdown stopped with the stream error
/// that names why (RFC 6120 section 4.9.3), then both closes. Unlike TCP, a
/// WebSocket message is never cut short, so this also follows a stopped
/// live write.
pub(super) async fn websocket_terminate<P: StreamSession>(
    socket: &mut WebSocket,
    session: &P,
    reason: TerminationReason,
    terminal: &mut WebSocketTerminalSequence,
) {
    let domain = session.local_domain().to_owned();
    websocket_fatal_error(
        socket,
        &domain,
        !session.is_stream_open(),
        northstar_xml_builder::stream::stream_error(reason.stream_condition()),
        terminal,
    )
    .await;
}

pub(super) async fn websocket_orderly_close(
    socket: &mut WebSocket,
    stream_opened: bool,
    terminal: &mut WebSocketTerminalSequence,
) {
    websocket_send_many_and_close(socket, Vec::new(), stream_opened, terminal).await;
}

pub(super) async fn websocket_send_many_and_close(
    socket: &mut WebSocket,
    replies: Vec<String>,
    stream_opened: bool,
    terminal: &mut WebSocketTerminalSequence,
) {
    if !terminal.begin() {
        return;
    }

    // An explicit terminal action owns its complete ordered output sequence.
    // Account deletion and password replacement deliberately disconnect every
    // resource before returning this action, so live-send cancellation must
    // not overtake the final IQ response. Each write remains independently
    // bounded by WEBSOCKET_TERMINAL_WRITE_TIMEOUT.
    for message in websocket_terminal_messages(replies, stream_opened) {
        if !websocket_send_terminal(socket, message).await {
            return;
        }
    }
}

pub(super) fn websocket_terminal_messages(
    replies: Vec<String>,
    stream_opened: bool,
) -> Vec<Message> {
    let mut messages = Vec::with_capacity(replies.len() + usize::from(stream_opened) + 1);
    messages.extend(replies.iter().map(|reply| websocket_text(reply)));
    if stream_opened {
        messages.push(websocket_text(&websocket_close()));
    }
    messages.push(Message::Close(None));
    messages
}

pub async fn websocket_connection<H: C2sHost>(
    mut socket: WebSocket,
    host: Arc<H>,
    peer_ip: std::net::IpAddr,
    actor_shutdown: tokio_util::sync::CancellationToken,
) {
    host.record_c2s_websocket_connection();
    let (tx, mut rx) = mpsc::channel(512);
    let transport_policy = NativeTransportPolicy::from_host(&*host);
    let stream_limits = native_stream_limits(&transport_policy.limits);
    let mut session = host.open_session(
        northstar_stream::outbound::OutboundSender::new(tx),
        true,
        ClientTransport::WebSocket,
        Some(stream_limits),
        peer_ip,
    );
    let mut framer = XmlEntityFramer::default();
    let signals = session.termination_signals();
    let send_cancellation = LiveWriteCancellation {
        actor_shutdown: &actor_shutdown,
        signals: &signals,
    };
    let _backpressure_metric = BackpressureDisconnectMetric {
        telemetry: transport_policy.backpressure_telemetry.clone(),
        signals: signals.clone(),
    };
    let mut authentication_watch = tokio::time::interval(Duration::from_secs(1));
    let mut sm_lease_watch = tokio::time::interval(transport_policy.sm_lease_poll_interval);
    sm_lease_watch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut peer_idle = PeerIdleTracker::new(
        stream_limits,
        session.is_authenticated(),
        transport_clock::Instant::now(),
    );
    let mut terminal_sequence = WebSocketTerminalSequence::default();
    let transport = AssertUnwindSafe(async {
        loop {
        peer_idle.synchronize_authentication(
            session.is_authenticated(),
            transport_clock::Instant::now(),
        );
        let sm_window_open = session.sm_window_open();
        peer_idle.synchronize_sm_window(sm_window_open, transport_clock::Instant::now());
        let resource_bind_deadline = session.resource_bind_deadline();
        let idle_deadline = peer_idle.close_at(session.registration_deadline());
        let probe_at = peer_idle.probe_at();
        let ack_overdue_at = peer_idle.ack_overdue_at(session.sm_ack_requested_at());
        tokio::select! {
            _ = actor_shutdown.cancelled() => {
                let reason = send_cancellation
                    .termination()
                    .unwrap_or(TerminationReason::Shutdown);
                websocket_terminate(&mut socket, &session, reason, &mut terminal_sequence).await;
                break;
            }
            _ = signals.backpressured() => {
                tracing::warn!(%peer_ip, "closed slow WebSocket XMPP client after an ordered outbound delivery could not be queued; recoverable messages remain available for replay and committed state will resynchronize after reconnect");
                break;
            }
            // After the loop, a stream that is revoked for good loses its resumption.
            _ = signals.revoked() => {
                let reason = signals.revocation_reason();
                websocket_terminate(&mut socket, &session, reason, &mut terminal_sequence).await;
                break;
            }
            _ = tokio::time::sleep_until(idle_deadline) => {
                session.forbid_sm_resume();
                tracing::debug!(%peer_ip, authenticated = session.is_authenticated(), "closed byte-idle WebSocket XMPP connection at the advertised XEP-0478 limit");
                let opening = !session.is_stream_open();
                let domain = session.local_domain().to_owned();
                websocket_fatal_error(
                    &mut socket,
                    &domain,
                    opening,
                    northstar_xml_builder::stream::stream_error(StreamErrorCondition::PolicyViolation),
                    &mut terminal_sequence,
                ).await;
                break;
            }
            _ = transport_clock::sleep_until(ack_overdue_at) => {
                // The stream stays resumable: the client may come back on another network.
                tracing::debug!(peer_ip = %session.peer_ip(), "closed XMPP connection that left an XEP-0198 request unanswered");
                let opening = !session.is_stream_open();
                let domain = session.local_domain().to_owned();
                websocket_fatal_error(
                    &mut socket,
                    &domain,
                    opening,
                    northstar_xml_builder::stream::stream_error(StreamErrorCondition::ConnectionTimeout),
                    &mut terminal_sequence,
                ).await;
                break;
            }
            _ = transport_clock::sleep_until(probe_at) => {
                peer_idle.probe_sent();
                if let Some(probe) = session.liveness_probe(transport_clock::Instant::now()) {
                    if !websocket_send_live(&mut socket, websocket_text(&probe), &send_cancellation).await {
                        break;
                    }
                }
            }
            _ = authentication_watch.tick(), if !session.is_authenticated() => {
                if session.unauthenticated_timed_out(transport_clock::Instant::now()) {
                    tracing::debug!(%peer_ip, "closed unauthenticated WebSocket after deadline");
                    session.forbid_sm_resume();
                    let opening = !session.is_stream_open();
                    let domain = session.local_domain().to_owned();
                    websocket_fatal_error(
                        &mut socket,
                        &domain,
                        opening,
                        northstar_xml_builder::stream::stream_error(StreamErrorCondition::PolicyViolation),
                        &mut terminal_sequence,
                    ).await;
                    break;
                }
            }
            _ = sm_lease_watch.tick(), if session.has_sm_session() => {
                if session.checkpoint_sm().await.is_err() {
                    session.forbid_sm_resume();
                    let opening = !session.is_stream_open();
                    let domain = session.local_domain().to_owned();
                    websocket_fatal_error(
                        &mut socket,
                        &domain,
                        opening,
                        northstar_xml_builder::stream::stream_error(StreamErrorCondition::InternalServerError),
                        &mut terminal_sequence,
                    ).await;
                    break;
                }
            }
            _ = transport_clock::sleep_until(resource_bind_deadline) => {
                session.forbid_sm_resume();
                let opening = !session.is_stream_open();
                let domain = session.local_domain().to_owned();
                websocket_fatal_error(
                    &mut socket,
                    &domain,
                    opening,
                    northstar_xml_builder::stream::stream_error(StreamErrorCondition::PolicyViolation),
                    &mut terminal_sequence,
                ).await;
                break;
            }
            incoming = socket.recv() => {
                if matches!(&incoming, Some(Ok(_))) {
                    peer_idle.note_peer_traffic(
                        session.is_authenticated(),
                        transport_clock::Instant::now(),
                    );
                }
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        let frame = match take_websocket_frame(
                            text.as_str(),
                            &mut framer,
                            max_xmpp_frame_bytes(session.is_authenticated()),
                        ) {
                            Ok(frame) => frame,
                            Err(error) => {
                                tracing::debug!(?error, "invalid WebSocket XMPP framing");
                                session.forbid_sm_resume();
                                let condition = northstar_xml_builder::stream::framing_error_condition(&error);
                                let opening = !session.is_stream_open();
                                let domain = session.local_domain().to_owned();
                                websocket_fatal_error(
                                    &mut socket,
                                    &domain,
                                    opening,
                                    northstar_xml_builder::stream::stream_error(condition),
                                    &mut terminal_sequence,
                                ).await;
                                break;
                            }
                        };
                        if websocket_has_invalid_stream_header_namespace(&frame) {
                            session.forbid_sm_resume();
                            let opening = !session.is_stream_open();
                            let domain = session.local_domain().to_owned();
                            websocket_fatal_error(
                                &mut socket,
                                &domain,
                                opening,
                                northstar_xml_builder::stream::stream_error(StreamErrorCondition::InvalidNamespace),
                                &mut terminal_sequence,
                            ).await;
                            break;
                        }
                        if websocket_close_has_content(&frame) {
                            session.forbid_sm_resume();
                            let opening = !session.is_stream_open();
                            let domain = session.local_domain().to_owned();
                            websocket_fatal_error(
                                &mut socket,
                                &domain,
                                opening,
                                northstar_xml_builder::stream::stream_error(StreamErrorCondition::NotWellFormed),
                                &mut terminal_sequence,
                            ).await;
                            break;
                        }
                        let opening = !session.is_stream_open();
                        let stream_was_opened = session.is_stream_open();
                        // C11-05: a frame that timed out during its counted
                        // stanza's SM checkpoint still sends the reply, then
                        // closes with connection-timeout and stays resumable.
                        let mut checkpoint_timed_out = false;
                        let action = match session.process_frame(&frame).await {
                            Ok(action) => Ok(action),
                            Err(FrameFailure::Backend(error)) => Err(error),
                            Err(FrameFailure::TimedOut) => {
                                Err(anyhow::anyhow!("XMPP protocol/backend operation timed out"))
                            }
                            Err(FrameFailure::CheckpointTimedOut) => {
                                tracing::warn!(peer_ip = %session.peer_ip(), "XMPP frame timed out during its SM checkpoint");
                                match session.take_checkpoint_reply() {
                                    Some(reply) => {
                                        checkpoint_timed_out = true;
                                        Ok(reply)
                                    }
                                    None => Err(anyhow::anyhow!(
                                        "XMPP SM checkpoint timed out without its reply"
                                    )),
                                }
                            }
                        };
                        if stream_was_opened
                            && !session.is_stream_open()
                            && session.is_authenticated()
                        {
                            framer.reset_entity();
                        }
                        if !websocket_action::apply(
                            &mut socket,
                            &mut session,
                            action,
                            opening,
                            &mut terminal_sequence,
                            &send_cancellation,
                        )
                        .await
                        {
                            break;
                        }
                        if checkpoint_timed_out {
                            let opening = !session.is_stream_open();
                            let domain = session.local_domain().to_owned();
                            websocket_fatal_error(
                                &mut socket,
                                &domain,
                                opening,
                                northstar_xml_builder::stream::stream_error(StreamErrorCondition::ConnectionTimeout),
                                &mut terminal_sequence,
                            ).await;
                            break;
                        }
                        if !websocket_request_sm_ack(&mut socket, &mut session, &send_cancellation).await {
                            break;
                        }
                        session.start_post_action_tasks();
                    },
                    Some(Ok(Message::Ping(value))) => {
                        if !websocket_send_live(
                            &mut socket,
                            Message::Pong(value),
                                    &send_cancellation,
                        ).await {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(frame))) => {
                        // A WebSocket-only close is an implicit XMPP close.
                        // Preserve the resumable stream lease if XEP-0198 was
                        // negotiated, and complete the WebSocket handshake.
                        if terminal_sequence.begin() {
                            let _ = websocket_send_terminal(
                                &mut socket,
                                Message::Close(frame),
                            ).await;
                        }
                        break;
                    }
                    None | Some(Err(_)) => break,
                    Some(Ok(Message::Binary(payload))) => {
                        tracing::debug!(
                            payload_bytes = payload.len(),
                            "rejected binary WebSocket XMPP message before XML processing"
                        );
                        session.forbid_sm_resume();
                        let opening = !session.is_stream_open();
                        let domain = session.local_domain().to_owned();
                        websocket_fatal_error(
                            &mut socket,
                            &domain,
                            opening,
                            northstar_xml_builder::stream::stream_error(StreamErrorCondition::UnsupportedStanzaType),
                            &mut terminal_sequence,
                        ).await;
                        break;
                    }
                    _ => {}
                }
            }
            outgoing = rx.recv(), if sm_window_open => {
                let Some(mut outgoing) = outgoing else { break; };
                outgoing.leave_queue();
                let outgoing = session.csi_filter_outbound(outgoing);
                if let Some(outgoing) = outgoing {
                    let opening = !session.is_stream_open();
                    if !websocket_record_and_send_item(
                        &mut socket,
                        &mut session,
                        &outgoing,
                        opening,
                        &mut terminal_sequence,
                        &send_cancellation,
                    )
                    .await
                        || !websocket_request_sm_ack(&mut socket, &mut session, &send_cancellation).await
                    {
                        break;
                    }
                }
            }
        }
    }
    })
    .catch_unwind()
    .await;
    // A session-policy disconnect can win while a socket write is pending.
    // Preserve resumability for transport/backpressure failures, but never for
    // an explicit administrative or certificate-driven session revocation.
    if signals.forbids_resumption() {
        session.forbid_sm_resume();
    }
    if needs_shutdown_terminal_sequence(
        actor_shutdown.is_cancelled(),
        signals.is_revoked(),
        &terminal_sequence,
    ) {
        let reason = send_cancellation
            .termination()
            .unwrap_or(TerminationReason::Shutdown);
        websocket_terminate(&mut socket, &session, reason, &mut terminal_sequence).await;
    }
    finish_protocol_session(&mut session, &mut rx, transport).await;
}

/// Asks for the acknowledgement of what was just written, unless a request is already on the way. False once the write
/// failed or was stopped by a termination.
async fn websocket_request_sm_ack<P: StreamSession>(
    socket: &mut WebSocket,
    session: &mut P,
    cancellation: &LiveWriteCancellation<'_>,
) -> bool {
    match session.take_sm_ack_request(transport_clock::Instant::now()) {
        Some(request) => websocket_send_live(socket, websocket_text(request), cancellation).await,
        None => true,
    }
}

pub(super) async fn websocket_record_and_send_item<
    P: StreamSession + direct_delivery::DirectWritePort,
>(
    socket: &mut WebSocket,
    session: &mut P,
    item: &northstar_stream::outbound::OutboundItem,
    opening: bool,
    terminal: &mut WebSocketTerminalSequence,
    cancellation: &LiveWriteCancellation<'_>,
) -> bool {
    let observation = northstar_delivery_core::native_write::Observation::new(item.durable_source);
    direct_delivery::NativeWriteRunner::new(observation.clone(), async move {
        let lease =
            match direct_delivery::DirectWriteLease::prepare(session, item, &observation).await {
                Ok(lease) => lease,
                Err(error)
                    if error
                        .downcast_ref::<northstar_stream::outbound::DurableDeliverySuperseded>()
                        .is_some() =>
                {
                    tracing::debug!(
                        ?error,
                        "superseded durable WebSocket item skipped before write"
                    );
                    return true;
                }
                Err(error) => {
                    tracing::error!(?error, "failed to prepare durable WebSocket write");
                    session.forbid_sm_resume();
                    let domain = session.local_domain().to_owned();
                    websocket_fatal_error(
                        socket,
                        &domain,
                        opening,
                        northstar_xml_builder::stream::stream_error(
                            StreamErrorCondition::InternalServerError,
                        ),
                        terminal,
                    )
                    .await;
                    return false;
                }
            };
        let written = match lease
            .write(|stanza| async move {
                anyhow::ensure!(
                    websocket_send_live(socket, websocket_text(stanza), cancellation).await,
                    "native WebSocket write did not complete"
                );
                Ok(())
            })
            .await
        {
            Ok(written) => written,
            Err(_) => return false,
        };
        written.settle(session).await;
        true
    })
    .await
}
