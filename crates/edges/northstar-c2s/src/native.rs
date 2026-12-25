//! Native XMPP over TCP: the plain listener with STARTTLS, direct TLS (XEP-0368), the TLS handshake and its
//! channel-binding evidence, and the byte-stream driver that frames, executes and writes one protocol session.

use super::host::C2sHost;
use super::{
    direct_delivery, finish_protocol_session, native_stream_limits, tcp_action,
    BackpressureDisconnectMetric, LiveWriteCancellation, NativeTransportPolicy, PeerIdleTracker,
    CLIENT_ACCEPT_RESOURCE_BACKOFF, XMPP_WRITE_TIMEOUT,
};
use anyhow::{Context, Result};
use futures::FutureExt;
use northstar_runtime::accept::accept_or_back_off;
use northstar_stream::frame_execution::FrameFailure;
use northstar_stream::max_xmpp_frame_bytes;
use northstar_stream::session::StreamSession;
use northstar_stream::transport::{
    ClientTransport, SessionTerminationSignals, StreamLimits, TerminationReason, TlsSessionEvidence,
};
use northstar_stream::transport_clock;
use northstar_xml_builder::stream::StreamErrorCondition;
use northstar_xml_framing::XmlEntityFramer;
use std::{net::SocketAddr, panic::AssertUnwindSafe, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};
use tokio_rustls::TlsAcceptor;

pub async fn serve_tcp<H: C2sHost>(
    host: Arc<H>,
    cancel: tokio_util::sync::CancellationToken,
    listener: TcpListener,
) -> Result<()> {
    let address = listener
        .local_addr()
        .context("could not inspect XMPP listener")?;
    tracing::info!(%address, "XMPP TCP listener ready");
    loop {
        let Some((stream, peer)) = accept_or_back_off(
            "XMPP",
            &cancel,
            host.connection_actors(),
            CLIENT_ACCEPT_RESOURCE_BACKOFF,
            || listener.accept(),
        )
        .await?
        else {
            return Ok(());
        };
        let host = host.clone();
        let Some(connection_guard) = host.acquire_client_connection(peer.ip()) else {
            tracing::debug!(%peer, "rejected XMPP connection at the configured capacity limit");
            continue;
        };
        let actors = host.connection_actors().clone();
        let actor_shutdown = actors.shutdown_token().child_token();
        let peer_label = peer.to_string();
        let result = actors.try_spawn(
            northstar_runtime::connection_actors::ConnectionActorKind::C2sTcp,
            Some(peer_label),
            async move {
                let _connection_guard = connection_guard;
                host.record_c2s_tcp_connection();
                let tls_host = host.clone();
                let load_tls = move || NativeTlsSnapshot::current(&*tls_host, false);
                if let Err(error) =
                    tcp_connection(stream, peer, host, load_tls, actor_shutdown).await
                {
                    tracing::debug!(%peer, ?error, "XMPP connection closed with error");
                }
            },
        );
        if let Err(error) = result {
            tracing::debug!(%peer, ?error, "rejected XMPP connection actor admission");
        }
    }
}

pub async fn serve_xmpps_tcp<H: C2sHost>(
    host: Arc<H>,
    cancel: tokio_util::sync::CancellationToken,
    listener: TcpListener,
) -> Result<()> {
    let address = listener
        .local_addr()
        .context("could not inspect XMPPS listener")?;
    tracing::info!(%address, "XMPPS Direct TLS listener ready");
    loop {
        let Some((stream, peer)) = accept_or_back_off(
            "XMPPS",
            &cancel,
            host.connection_actors(),
            CLIENT_ACCEPT_RESOURCE_BACKOFF,
            || listener.accept(),
        )
        .await?
        else {
            return Ok(());
        };
        let host = host.clone();
        let Some(connection_guard) = host.acquire_client_connection(peer.ip()) else {
            tracing::debug!(%peer, "rejected XMPPS connection at the configured capacity limit");
            continue;
        };
        let actors = host.connection_actors().clone();
        let actor_shutdown = actors.shutdown_token().child_token();
        let peer_label = peer.to_string();
        let result = actors.try_spawn(
            northstar_runtime::connection_actors::ConnectionActorKind::C2sDirectTls,
            Some(peer_label),
            async move {
                let _connection_guard = connection_guard;
                host.record_c2s_tcp_connection();
                let tls = NativeTlsSnapshot::current(&*host, true);
                if let Err(error) =
                    xmpps_tcp_connection(stream, peer, host, tls, actor_shutdown).await
                {
                    tracing::debug!(%peer, ?error, "XMPPS connection closed with error");
                }
            },
        );
        if let Err(error) = result {
            tracing::debug!(%peer, ?error, "rejected XMPPS connection actor admission");
        }
    }
}

/// The TLS acceptor and channel-binding inputs of one handshake, read from the certificate generation that is current
/// when the handshake starts.
pub(super) struct NativeTlsSnapshot {
    pub(super) acceptor: TlsAcceptor,
    pub(super) tls_server_end_point: Option<Vec<u8>>,
    pub(super) generation: u64,
}

impl NativeTlsSnapshot {
    pub(super) fn current<H: C2sHost>(host: &H, direct_tls: bool) -> Self {
        let material = host.tls_context().c2s_snapshot(direct_tls);
        Self {
            acceptor: TlsAcceptor::from(material.server_config.clone()),
            tls_server_end_point: material.tls_server_end_point.clone(),
            generation: material.generation,
        }
    }
}

pub(super) async fn xmpps_tcp_connection<H: C2sHost>(
    stream: TcpStream,
    peer: SocketAddr,
    host: Arc<H>,
    tls: NativeTlsSnapshot,
    actor_shutdown: tokio_util::sync::CancellationToken,
) -> Result<()> {
    stream.set_nodelay(true)?;
    let transport_policy = NativeTransportPolicy::from_host(&*host);
    let secure = tokio::select! {
        _ = actor_shutdown.cancelled() => return Ok(()),
        result = tokio::time::timeout(transport_policy.limits.tls_handshake, tls.acceptor.accept(stream)) => {
            result.context("Direct TLS handshake timed out")?.context("Direct TLS handshake failed")?
        }
    };
    if !northstar_security::tls::direct_tls_sni_matches(
        secure.get_ref().1.server_name(),
        host.local_domain(),
    ) {
        anyhow::bail!("client Direct TLS SNI does not match the XMPP domain");
    }
    if secure
        .get_ref()
        .1
        .alpn_protocol()
        .is_some_and(|protocol| protocol != b"xmpp-client")
    {
        anyhow::bail!("client selected an invalid ALPN protocol");
    }
    let (tx, mut rx) = mpsc::channel(512);
    let stream_limits = native_stream_limits(&transport_policy.limits);
    let evidence = tls_session_evidence(
        &secure,
        tls.tls_server_end_point,
        tls.generation,
        host.local_domain(),
    )?;
    let mut session = host.open_session(
        northstar_stream::outbound::OutboundSender::new(tx),
        false,
        ClientTransport::Tcp,
        Some(stream_limits),
        peer.ip(),
    );
    session.activate_tls(evidence);
    tracing::debug!(%peer, "XMPPS connection established");
    let transport = AssertUnwindSafe(drive_io(
        secure,
        &transport_policy,
        &mut session,
        &mut rx,
        &actor_shutdown,
        stream_limits,
    ))
    .catch_unwind()
    .await;
    finish_protocol_session(&mut session, &mut rx, transport)
        .await
        .map(|_| ())
}

/// Drives a plain stream; `load_tls` runs only if the client sends `<starttls/>`.
pub(super) async fn tcp_connection<H: C2sHost, L: FnOnce() -> NativeTlsSnapshot>(
    stream: TcpStream,
    peer: SocketAddr,
    host: Arc<H>,
    load_tls: L,
    actor_shutdown: tokio_util::sync::CancellationToken,
) -> Result<()> {
    stream.set_nodelay(true)?;
    let (tx, mut rx) = mpsc::channel(512);
    let transport_policy = NativeTransportPolicy::from_host(&*host);
    let stream_limits = native_stream_limits(&transport_policy.limits);
    let mut session = host.open_session(
        northstar_stream::outbound::OutboundSender::new(tx),
        false,
        ClientTransport::Tcp,
        Some(stream_limits),
        peer.ip(),
    );
    let transport = AssertUnwindSafe(async {
        let outcome = drive_io(
            stream,
            &transport_policy,
            &mut session,
            &mut rx,
            &actor_shutdown,
            stream_limits,
        )
        .await?;
        let DriveOutcome::Upgrade(mut plain) = outcome else {
            return Ok(());
        };
        // STARTTLS is a transport transition, not a session exit. Keep this
        // exact ProtocolSession alive through the handshake and finalize it
        // only after the upgraded transport (or the handshake itself) ends.
        // A plain stream can negotiate for a while before it upgrades, so the
        // certificate generation is read now rather than at accept.
        let tls = load_tls();
        send(&mut plain, &northstar_xml_builder::stream::starttls_proceed()).await?;
        let secure = tokio::select! {
            _ = actor_shutdown.cancelled() => return Ok(()),
            result = tokio::time::timeout(transport_policy.limits.tls_handshake, tls.acceptor.accept(plain)) => {
                result.context("STARTTLS handshake timed out")?.context("TLS handshake failed")?
            }
        };
        let evidence = tls_session_evidence(
            &secure,
            tls.tls_server_end_point,
            tls.generation,
            session.local_domain(),
        )?;
        session.activate_tls(evidence);
        tracing::debug!(%peer, "XMPP connection upgraded to TLS");
        let _ = drive_io(
            secure,
            &transport_policy,
            &mut session,
            &mut rx,
            &actor_shutdown,
            stream_limits,
        )
        .await?;
        Ok(())
    })
    .catch_unwind()
    .await;
    finish_protocol_session(&mut session, &mut rx, transport).await
}

pub(super) fn channel_bindings(
    secure: &tokio_rustls::server::TlsStream<TcpStream>,
    tls_server_end_point: Option<Vec<u8>>,
) -> Result<Option<northstar_auth_core::ChannelBindings>> {
    let tls_exporter = secure
        .get_ref()
        .1
        .export_keying_material([0_u8; 32], b"EXPORTER-Channel-Binding", Some(&[]))
        .map(|value| value.to_vec())
        .map_err(|error| {
            tracing::debug!(?error, "TLS exporter channel binding is unavailable");
            error
        })
        .ok();
    northstar_auth_core::ChannelBindings::from_available(tls_server_end_point, tls_exporter)
}

pub(super) fn tls_session_evidence(
    secure: &tokio_rustls::server::TlsStream<TcpStream>,
    tls_server_end_point: Option<Vec<u8>>,
    generation: u64,
    domain: &str,
) -> Result<TlsSessionEvidence> {
    let connection = secure.get_ref().1;
    let channel_bindings = channel_bindings(secure, tls_server_end_point)?;
    let client_certificate_identities = connection
        .peer_certificates()
        .map(|certificates| {
            northstar_security::tls::c2s_client_xmpp_identities(certificates, domain)
        })
        .transpose()?
        .unwrap_or_default();
    let client_certificate_chain = connection
        .peer_certificates()
        .map(<[_]>::to_vec)
        .unwrap_or_default();
    Ok(TlsSessionEvidence {
        channel_bindings,
        client_certificate_identities,
        client_certificate_chain,
        generation,
    })
}

pub(super) enum DriveOutcome<S> {
    Upgrade(S),
    Done,
}

pub(super) async fn drive_io<S, P>(
    io: S,
    transport_policy: &NativeTransportPolicy,
    session: &mut P,
    rx: &mut mpsc::Receiver<northstar_stream::outbound::OutboundItem>,
    actor_shutdown: &tokio_util::sync::CancellationToken,
    stream_limits: StreamLimits,
) -> Result<DriveOutcome<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
    P: StreamSession + direct_delivery::DirectWritePort,
{
    let signals = session.termination_signals();
    let outcome = drive_io_until_exit(
        io,
        transport_policy,
        session,
        rx,
        actor_shutdown,
        stream_limits,
        &signals,
    )
    .await;
    // A revocation can also stop a pending live write or win alongside any
    // other exit. As on WebSocket, a revoked stream is never left resumable.
    if signals.forbids_resumption() {
        session.forbid_sm_resume();
    }
    outcome
}

async fn drive_io_until_exit<S, P>(
    mut io: S,
    transport_policy: &NativeTransportPolicy,
    session: &mut P,
    rx: &mut mpsc::Receiver<northstar_stream::outbound::OutboundItem>,
    actor_shutdown: &tokio_util::sync::CancellationToken,
    stream_limits: StreamLimits,
    signals: &SessionTerminationSignals,
) -> Result<DriveOutcome<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
    P: StreamSession + direct_delivery::DirectWritePort,
{
    let cancellation = LiveWriteCancellation {
        actor_shutdown,
        signals,
    };
    let _backpressure_metric = BackpressureDisconnectMetric {
        telemetry: transport_policy.backpressure_telemetry.clone(),
        signals: signals.clone(),
    };
    let mut buffer = String::new();
    let mut framer = XmlEntityFramer::default();
    let mut pending_utf8 = Vec::new();
    let mut bytes = [0u8; 8192];
    let mut peer_idle = PeerIdleTracker::new(
        stream_limits,
        session.is_authenticated(),
        transport_clock::Instant::now(),
    );
    let mut authentication_watch = tokio::time::interval(Duration::from_secs(1));
    let mut sm_lease_watch = tokio::time::interval(transport_policy.sm_lease_poll_interval);
    sm_lease_watch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        // A termination that has already fired wins over input that is
        // readable and output that is queued, so a revoked stream writes no
        // further item. The select below stays fair between input and output;
        // a termination that fires during a write cancels the write itself.
        if let Some(reason) = cancellation.termination() {
            tcp_terminate(&mut io, session, reason).await;
            return Ok(DriveOutcome::Done);
        }
        if signals.is_backpressured() {
            return Ok(backpressure_exit(session));
        }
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
                // Process shutdown is a transport loss, not a policy revoke;
                // keep an already-negotiated SM stream eligible for resume.
                let reason = cancellation.termination().unwrap_or(TerminationReason::Shutdown);
                tcp_terminate(&mut io, session, reason).await;
                return Ok(DriveOutcome::Done);
            }
            _ = signals.backpressured() => return Ok(backpressure_exit(session)),
            // `drive_io` forbids resume for a stream that is revoked for good.
            _ = signals.revoked() => {
                tcp_terminate(&mut io, session, signals.revocation_reason()).await;
                return Ok(DriveOutcome::Done);
            }
            _ = tokio::time::sleep_until(idle_deadline) => {
                session.forbid_sm_resume();
                tracing::debug!(peer_ip = %session.peer_ip(), authenticated = session.is_authenticated(), "closed byte-idle XMPP connection at the advertised XEP-0478 limit");
                let opening = !session.is_stream_open();
                let domain = session.local_domain().to_owned();
                let _ = tcp_fatal_error(
                    &mut io,
                    &domain,
                    opening,
                    &northstar_xml_builder::stream::stream_error(StreamErrorCondition::PolicyViolation),
                ).await;
                return Ok(DriveOutcome::Done);
            }
            _ = transport_clock::sleep_until(ack_overdue_at) => {
                // The stream stays resumable: the client may come back on another network.
                tracing::debug!(peer_ip = %session.peer_ip(), "closed XMPP connection that left an XEP-0198 request unanswered");
                tcp_connection_timeout(&mut io, session).await;
                return Ok(DriveOutcome::Done);
            }
            _ = transport_clock::sleep_until(probe_at) => {
                peer_idle.probe_sent();
                if let Some(probe) = session.liveness_probe(transport_clock::Instant::now()) {
                    if unless_cancelled(tcp_send_live(&mut io, &probe, &cancellation).await)?.is_none() {
                        return Ok(DriveOutcome::Done);
                    }
                }
            }
            _ = authentication_watch.tick(), if !session.is_authenticated() => {
                if session.unauthenticated_timed_out(transport_clock::Instant::now()) {
                    tracing::debug!(peer_ip = %session.peer_ip(), "closed unauthenticated XMPP connection after deadline");
                    return Ok(DriveOutcome::Done);
                }
            }
            _ = sm_lease_watch.tick(), if session.has_sm_session() => {
                if let Err(error) = session.checkpoint_sm().await {
                    tcp_internal_backend_error(
                        &mut io,
                        session,
                        !session.is_stream_open(),
                        "checkpoint XEP-0198 state",
                        &error,
                    ).await;
                    return Ok(DriveOutcome::Done);
                }
            }
            _ = transport_clock::sleep_until(resource_bind_deadline) => {
                session.forbid_sm_resume();
                let domain = session.local_domain().to_owned();
                let _ = tcp_fatal_error(
                    &mut io,
                    &domain,
                    !session.is_stream_open(),
                    &northstar_xml_builder::stream::stream_error(StreamErrorCondition::PolicyViolation),
                ).await;
                return Ok(DriveOutcome::Done);
            }
            read = io.read(&mut bytes) => {
                let count = read?;
                if count == 0 {
                    if !pending_utf8.is_empty() { anyhow::bail!("XMPP stream ended inside a UTF-8 character"); }
                    return Ok(DriveOutcome::Done);
                }
                peer_idle.note_peer_traffic(
                    session.is_authenticated(),
                    transport_clock::Instant::now(),
                );
                pending_utf8.extend_from_slice(&bytes[..count]);
                if let Err(error) = append_utf8(&mut pending_utf8, &mut buffer) {
                    tracing::debug!(?error, peer_ip = %session.peer_ip(), "invalid UTF-8 in XMPP stream");
                    session.forbid_sm_resume();
                    let opening = !session.is_stream_open();
                    tcp_fatal_error(
                        &mut io,
                        session.local_domain(),
                        opening,
                        &northstar_xml_builder::stream::stream_error(StreamErrorCondition::UnsupportedEncoding),
                    )
                    .await?;
                    return Ok(DriveOutcome::Done);
                }
                loop {
                    // XEP-0388 deliberately forbids the otherwise legal XMPP
                    // whitespace keepalive while a SASL2 exchange is active.
                    // `take_frame` normally consumes leading XML whitespace, so
                    // enforce this at the transport boundary before framing can
                    // discard it (including between coalesced TCP frames).
                    if session.sasl2_in_progress() && starts_with_xml_whitespace(&buffer) {
                        tracing::debug!(peer_ip = %session.peer_ip(), "closed connection after whitespace during SASL2 negotiation");
                        return Ok(DriveOutcome::Done);
                    }
                    let frame = match framer.take_frame(&mut buffer) {
                        Ok(Some(frame)) => {
                            if frame.len() > max_xmpp_frame_bytes(session.is_authenticated()) {
                                tracing::debug!(peer_ip = %session.peer_ip(), "XMPP frame exceeded the size limit");
                                session.forbid_sm_resume();
                                let opening = !session.is_stream_open();
                                tcp_fatal_error(
                                    &mut io,
                                    session.local_domain(),
                                    opening,
                                    &northstar_xml_builder::stream::stream_error(StreamErrorCondition::PolicyViolation),
                                )
                                .await?;
                                return Ok(DriveOutcome::Done);
                            }
                            frame
                        }
                        Ok(None) => {
                            // Bound only the incomplete top-level element.
                            // Several coalesced, individually valid stanzas
                            // must not be rejected as one oversized stanza.
                            if buffer.len() + pending_utf8.len() > max_xmpp_frame_bytes(session.is_authenticated()) {
                                tracing::debug!(peer_ip = %session.peer_ip(), "incomplete XMPP frame exceeded the size limit");
                                session.forbid_sm_resume();
                                let opening = !session.is_stream_open();
                                tcp_fatal_error(
                                    &mut io,
                                    session.local_domain(),
                                    opening,
                                    &northstar_xml_builder::stream::stream_error(StreamErrorCondition::PolicyViolation),
                                )
                                .await?;
                                return Ok(DriveOutcome::Done);
                            }
                            break;
                        }
                        Err(error) => {
                            tracing::debug!(?error, peer_ip = %session.peer_ip(), "invalid XMPP framing");
                            session.forbid_sm_resume();
                            let condition = northstar_xml_builder::stream::framing_error_condition(&error);
                            let opening = !session.is_stream_open();
                            tcp_fatal_error(
                                &mut io,
                                session.local_domain(),
                                opening,
                                &northstar_xml_builder::stream::stream_error(condition),
                            )
                            .await?;
                            return Ok(DriveOutcome::Done);
                        }
                    };
                    let opening = !session.is_stream_open();
                    let stream_was_open = session.is_stream_open();
                    let action = match session.process_frame(&frame).await {
                        Ok(action) => action,
                        Err(FrameFailure::Backend(error)) => {
                            tracing::error!(?error, peer_ip = %session.peer_ip(), "XMPP protocol/backend failure");
                            session.forbid_sm_resume();
                            tcp_fatal_error(
                                &mut io,
                                session.local_domain(),
                                opening,
                                &northstar_xml_builder::stream::stream_error(StreamErrorCondition::InternalServerError),
                            )
                            .await?;
                            return Ok(DriveOutcome::Done);
                        }
                        Err(FrameFailure::TimedOut) => {
                            session.forbid_sm_resume();
                            let error = anyhow::anyhow!("XMPP protocol/backend operation timed out");
                            tcp_internal_backend_error(
                                &mut io,
                                session,
                                opening,
                                "process inbound stanza",
                                &error,
                            ).await;
                            return Ok(DriveOutcome::Done);
                        }
                        Err(FrameFailure::CheckpointTimedOut) => {
                            tcp_checkpoint_timeout(&mut io, session, opening, &cancellation).await?;
                            return Ok(DriveOutcome::Done);
                        }
                    };
                    let xml_entity_restarted = stream_was_open && !session.is_stream_open();
                    match tcp_action::apply(&mut io, session, action, opening, &cancellation).await? {
                        tcp_action::TcpActionDisposition::Continue => {
                            if !tcp_request_sm_ack(&mut io, session, &cancellation).await? {
                                return Ok(DriveOutcome::Done);
                            }
                        }
                        tcp_action::TcpActionDisposition::Close => {
                            return Ok(DriveOutcome::Done);
                        }
                        tcp_action::TcpActionDisposition::Upgrade => {
                            return Ok(DriveOutcome::Upgrade(io));
                        }
                    }
                    if xml_entity_restarted {
                        // A successful legacy SASL exchange closes the first
                        // XML stream but keeps the transport. RFC 6120 then
                        // starts a fresh XML entity, which is the only point
                        // at which another XML declaration becomes legal.
                        framer.reset_entity();
                    }
                    // Any worker that writes to this session's bounded outbound
                    // channel starts only after the action/control frame above
                    // has reached the transport, avoiding a self-channel stall.
                    session.start_post_action_tasks();
                    // One read can hold many stanzas, and each can add to the
                    // queue: a room sends every message back to its sender.
                    for _ in 0..OUTPUT_PER_FRAME {
                        if !session.is_stream_open() || !session.sm_window_open() {
                            break;
                        }
                        let Ok(outgoing) = rx.try_recv() else { break };
                        if !tcp_deliver(&mut io, session, outgoing, &cancellation).await? {
                            return Ok(DriveOutcome::Done);
                        }
                    }
                }
            }
            outgoing = rx.recv(), if sm_window_open => {
                let Some(outgoing) = outgoing else { return Ok(DriveOutcome::Done); };
                if !tcp_deliver(&mut io, session, outgoing, &cancellation).await? {
                    return Ok(DriveOutcome::Done);
                }
            }
        }
    }
}

/// How much of the queue is written after each stanza of the client, so that
/// the queue does not grow while the client sends faster than it is answered.
const OUTPUT_PER_FRAME: usize = 16;

/// Writes one item of the queue. False once a termination has stopped the write.
async fn tcp_deliver<S: AsyncWrite + Unpin, P: StreamSession + direct_delivery::DirectWritePort>(
    io: &mut S,
    session: &mut P,
    mut outgoing: northstar_stream::outbound::OutboundItem,
    cancellation: &LiveWriteCancellation<'_>,
) -> Result<bool> {
    outgoing.leave_queue();
    let Some(outgoing) = session.csi_filter_outbound(outgoing) else {
        return Ok(true);
    };
    let opening = !session.is_stream_open();
    Ok(
        tcp_record_and_send_item(io, session, &outgoing, opening, cancellation).await?
            && tcp_request_sm_ack(io, session, cancellation).await?,
    )
}

fn backpressure_exit<S, P: StreamSession>(session: &P) -> DriveOutcome<S> {
    tracing::warn!(peer_ip = %session.peer_ip(), "closed slow XMPP client after an ordered outbound delivery could not be queued; recoverable messages remain available for replay and committed state will resynchronize after reconnect");
    DriveOutcome::Done
}

pub(super) fn append_utf8(pending: &mut Vec<u8>, output: &mut String) -> Result<()> {
    match std::str::from_utf8(pending) {
        Ok(text) => {
            output.push_str(text);
            pending.clear();
            Ok(())
        }
        Err(error) if error.error_len().is_none() => {
            let valid = error.valid_up_to();
            output
                .push_str(std::str::from_utf8(&pending[..valid]).context("invalid UTF-8 prefix")?);
            pending.drain(..valid);
            Ok(())
        }
        Err(_) => anyhow::bail!("XMPP stream is not valid UTF-8"),
    }
}

pub(super) fn starts_with_xml_whitespace(value: &str) -> bool {
    value
        .as_bytes()
        .first()
        .is_some_and(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
}

/// Writes one stanza and flushes it under the write deadline. Tooling Stage 4 harnesses write through it.
pub async fn send<S: AsyncWrite + Unpin>(io: &mut S, stanza: &str) -> Result<()> {
    tokio::time::timeout(XMPP_WRITE_TIMEOUT, async {
        io.write_all(stanza.as_bytes()).await?;
        io.flush().await
    })
    .await
    .context("XMPP write timed out")??;
    Ok(())
}

/// A live TCP write that shutdown, revocation or backpressure stopped first.
#[derive(Debug)]
pub(super) struct LiveWriteCancelled;

impl std::fmt::Display for LiveWriteCancelled {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("live XMPP write stopped by session termination")
    }
}

impl std::error::Error for LiveWriteCancelled {}

/// Writes one live stanza as [`send`] does, unless shutdown, revocation or backpressure fires first. The signals are
/// polled before the socket, so a stream that is already revoked writes no byte. `bounded_websocket_live_write` is the
/// WebSocket counterpart. Terminal close sequences keep using [`send`].
pub(super) async fn tcp_send_live<S: AsyncWrite + Unpin>(
    io: &mut S,
    stanza: &str,
    cancellation: &LiveWriteCancellation<'_>,
) -> Result<()> {
    tokio::select! {
        biased;
        _ = cancellation.cancelled() => Err(LiveWriteCancelled.into()),
        result = send(io, stanza) => result,
    }
}

/// `None` when a live write was cancelled: the caller closes without a stream error, as on WebSocket.
pub(super) fn unless_cancelled<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.is::<LiveWriteCancelled>() => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn tcp_server_open(domain: &str) -> String {
    northstar_xml_builder::XmlElement::new("stream:stream")
        .attr("from", domain)
        .attr("id", northstar_xml_builder::stream::stream_id())
        .attr("version", "1.0")
        .attr("xml:lang", "en")
        .attr("xmlns", "jabber:client")
        .attr("xmlns:stream", "http://etherx.jabber.org/streams")
        .open()
}

pub(super) async fn tcp_fatal_error<S: AsyncWrite + Unpin>(
    io: &mut S,
    domain: &str,
    opening: bool,
    error: &str,
) -> Result<()> {
    // RFC 6120 section 4.9.1.2 requires an opening response before a stream
    // error raised while processing the initiating stream header.
    if opening {
        send(io, &tcp_server_open(domain)).await?;
    }
    send(io, error).await?;
    send(io, &northstar_xml_builder::stream::stream_close()).await
}

/// Ends a stream that a revocation or shutdown stopped between writes with
/// the stream error that names why (RFC 6120 section 4.9.3) and the closing
/// tag. A stream stopped inside a live write closes without them instead
/// ([`unless_cancelled`]): nothing can follow its partial stanza.
async fn tcp_terminate<S: AsyncWrite + Unpin, P: StreamSession>(
    io: &mut S,
    session: &P,
    reason: TerminationReason,
) {
    let domain = session.local_domain().to_owned();
    let _ = tcp_fatal_error(
        io,
        &domain,
        !session.is_stream_open(),
        &northstar_xml_builder::stream::stream_error(reason.stream_condition()),
    )
    .await;
}

/// Asks for the acknowledgement of what was just written, unless a request is already on the way. False once the write
/// was stopped by a termination.
async fn tcp_request_sm_ack<S: AsyncWrite + Unpin, P: StreamSession>(
    io: &mut S,
    session: &mut P,
    cancellation: &LiveWriteCancellation<'_>,
) -> Result<bool> {
    let Some(request) = session.take_sm_ack_request(transport_clock::Instant::now()) else {
        return Ok(true);
    };
    Ok(unless_cancelled(tcp_send_live(io, request, cancellation).await)?.is_some())
}

pub(super) async fn tcp_record_and_send<S: AsyncWrite + Unpin, P: StreamSession>(
    io: &mut S,
    session: &mut P,
    stanza: &str,
    opening: bool,
    cancellation: &LiveWriteCancellation<'_>,
) -> Result<bool> {
    if let Err(error) = session.record_outbound(stanza).await {
        tcp_internal_backend_error(io, session, opening, "record outbound stanza", &error).await;
        return Ok(false);
    }
    Ok(unless_cancelled(tcp_send_live(io, stanza, cancellation).await)?.is_some())
}

pub(super) async fn tcp_record_and_send_auth<S: AsyncWrite + Unpin, P: StreamSession>(
    io: &mut S,
    session: &mut P,
    stanza: String,
    holder: northstar_stream::auth_publication::AuthControlHolder,
    opening: bool,
    cancellation: &LiveWriteCancellation<'_>,
) -> Result<Option<northstar_stream::auth_publication::OwnedPublication>> {
    holder.validate_connection(session.connection_id())?;
    holder.validate_control(&stanza)?;
    holder.recording()?;
    if let Err(error) = session.record_outbound(&stanza).await {
        tcp_internal_backend_error(io, session, opening, "record outbound stanza", &error).await;
        return Ok(None);
    }
    unless_cancelled(
        holder
            .write(stanza, |stanza| async move {
                tcp_send_live(io, &stanza, cancellation).await
            })
            .await,
    )
}

pub(super) async fn tcp_record_and_send_item<
    S: AsyncWrite + Unpin,
    P: StreamSession + direct_delivery::DirectWritePort,
>(
    io: &mut S,
    session: &mut P,
    item: &northstar_stream::outbound::OutboundItem,
    opening: bool,
    cancellation: &LiveWriteCancellation<'_>,
) -> Result<bool> {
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
                        "superseded durable TCP item skipped before socket write"
                    );
                    return Ok(true);
                }
                Err(error) => {
                    tcp_internal_backend_error(
                        io,
                        session,
                        opening,
                        "prepare durable direct write",
                        &error,
                    )
                    .await;
                    return Ok(false);
                }
            };
        let Some(written) = unless_cancelled(
            lease
                .write(|stanza| tcp_send_live(io, stanza, cancellation))
                .await,
        )?
        else {
            return Ok(false);
        };
        written.settle(session).await;
        Ok(true)
    })
    .await
}
/// A frame whose budget ended while its counted stanza's SM checkpoint was
/// written (C11-05): the stanza's reply is sent, then the stream closes with
/// `connection-timeout` and stays resumable.
async fn tcp_checkpoint_timeout<
    S: AsyncWrite + Unpin,
    P: StreamSession + direct_delivery::DirectWritePort,
>(
    io: &mut S,
    session: &mut P,
    opening: bool,
    cancellation: &LiveWriteCancellation<'_>,
) -> Result<()> {
    tracing::warn!(peer_ip = %session.peer_ip(), "XMPP frame timed out during its SM checkpoint");
    let Some(reply) = session.take_checkpoint_reply() else {
        let error = anyhow::anyhow!("XMPP SM checkpoint timed out without its reply");
        tcp_internal_backend_error(io, session, opening, "process inbound stanza", &error).await;
        return Ok(());
    };
    if !matches!(
        tcp_action::apply(io, session, reply, opening, cancellation).await?,
        tcp_action::TcpActionDisposition::Continue
    ) {
        return Ok(());
    }
    tcp_connection_timeout(io, session).await;
    Ok(())
}

/// Ends a stream with `connection-timeout`; it stays resumable. The peer may be gone, so a failed write is no error.
async fn tcp_connection_timeout<S: AsyncWrite + Unpin, P: StreamSession>(io: &mut S, session: &P) {
    let domain = session.local_domain().to_owned();
    let _ = tcp_fatal_error(
        io,
        &domain,
        !session.is_stream_open(),
        &northstar_xml_builder::stream::stream_error(StreamErrorCondition::ConnectionTimeout),
    )
    .await;
}

pub(super) async fn tcp_internal_backend_error<S: AsyncWrite + Unpin, P: StreamSession>(
    io: &mut S,
    session: &mut P,
    opening: bool,
    operation: &'static str,
    error: &anyhow::Error,
) {
    tracing::error!(?error, operation, peer_ip = %session.peer_ip(), "XMPP transport/backend failure");
    session.forbid_sm_resume();
    let domain = session.local_domain().to_owned();
    // The original backend error is authoritative; a broken or stalled peer
    // must not keep the task alive while the terminal response is attempted.
    let _ = tcp_fatal_error(
        io,
        &domain,
        opening,
        &northstar_xml_builder::stream::stream_error(StreamErrorCondition::InternalServerError),
    )
    .await;
}
