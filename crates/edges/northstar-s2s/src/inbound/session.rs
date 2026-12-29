//! Run inbound listeners and connection actors with authenticated stream management and resumption.

use crate::host::S2sHost;
use northstar_runtime::accept::accept_or_back_off;
use northstar_xml_builder::XmlElement;

use super::*;

pub async fn wait_for_federation_shutdown(cancel: &tokio_util::sync::CancellationToken) {
    cancel.cancelled().await;
}

pub async fn serve_s2s_tls<H: S2sHost>(
    state: Arc<H>,
    cancel: tokio_util::sync::CancellationToken,
    listener: Option<TcpListener>,
) -> Result<()> {
    if !state.s2s_federation_enabled() {
        wait_for_federation_shutdown(&cancel).await;
        return Ok(());
    }
    let listener = listener.context("S2S Direct TLS listener was not activated")?;
    let address = listener
        .local_addr()
        .context("could not inspect S2S Direct TLS listener")?;
    tracing::info!(%address, "XMPP S2S Direct TLS listener ready");
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            accepted = accept_or_back_off(
                "S2S Direct TLS",
                &cancel,
                state.connection_actors(),
                crate::ACCEPT_RESOURCE_BACKOFF,
                || listener.accept(),
            ) => {
                let Some((stream, peer)) = accepted? else { return Ok(()) };
                let Some(connection_permit) = state.s2s_admission().try_admit_inbound(peer.ip()) else {
                    tracing::debug!(%peer, "rejected XMPPS federation connection at a capacity limit");
                    continue;
                };
                let (tls_config, tls_generation) = s2s_server_config(state.tls_context(), true)?;
                let acceptor = TlsAcceptor::from(tls_config);
                let state = Arc::clone(&state);
                let actors = state.connection_actors().clone();
                let actor_shutdown = actors.shutdown_token().child_token();
                let actor = inbound_xmpps_actor(
                    stream,
                    peer,
                    Arc::clone(&state),
                    acceptor,
                    tls_generation,
                    connection_permit,
                    actor_shutdown,
                );
                let result = actors.try_spawn(
                    northstar_runtime::connection_actors::ConnectionActorKind::S2sInboundDirectTls,
                    Some(peer.to_string()),
                    actor,
                );
                if let Err(error) = result {
                    tracing::debug!(%peer, ?error, "rejected inbound XMPPS actor admission");
                }
            }
        }
    }
}

/// Accept inbound S2S connections until `cancel` fires. The outbox is
/// drained by [`crate::outbox_worker::serve`], never by this accept loop.
pub async fn serve<H: S2sHost>(
    state: Arc<H>,
    cancel: tokio_util::sync::CancellationToken,
    listener: Option<TcpListener>,
) -> Result<()> {
    if !state.s2s_federation_enabled() {
        tracing::warn!("server-to-server federation is disabled by policy");
        // This task is selected by main as a long-lived listener.
        wait_for_federation_shutdown(&cancel).await;
        return Ok(());
    }
    let listener = listener.context("S2S listener was not activated")?;
    let address = listener
        .local_addr()
        .context("could not inspect S2S listener")?;
    tracing::info!(%address, "XMPP S2S listener ready");
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            accepted = accept_or_back_off(
                "S2S",
                &cancel,
                state.connection_actors(),
                crate::ACCEPT_RESOURCE_BACKOFF,
                || listener.accept(),
            ) => {
                let Some((stream, peer)) = accepted? else { return Ok(()) };
                let Some(connection_permit) = state.s2s_admission().try_admit_inbound(peer.ip()) else {
                    tracing::debug!(%peer, "rejected federation connection at a capacity limit");
                    continue;
                };
                let (tls_config, tls_generation) = s2s_server_config(state.tls_context(), false)?;
                let acceptor = TlsAcceptor::from(tls_config);
                let state = Arc::clone(&state);
                let actors = state.connection_actors().clone();
                let actor_shutdown = actors.shutdown_token().child_token();
                let actor = inbound_starttls_actor(
                    stream,
                    peer,
                    Arc::clone(&state),
                    acceptor,
                    tls_generation,
                    connection_permit,
                    actor_shutdown,
                );
                let result = actors.try_spawn(
                    northstar_runtime::connection_actors::ConnectionActorKind::S2sInboundStartTls,
                    Some(peer.to_string()),
                    actor,
                );
                if let Err(error) = result {
                    tracing::debug!(%peer, ?error, "rejected inbound S2S actor admission");
                }
            }
        }
    }
}

pub async fn inbound_xmpps_actor<H: S2sHost>(
    stream: TcpStream,
    peer: std::net::SocketAddr,
    state: Arc<H>,
    acceptor: TlsAcceptor,
    tls_generation: u64,
    connection_permit: crate::admission::InboundConnectionPermit,
    actor_shutdown: tokio_util::sync::CancellationToken,
) {
    let _connection_permit = connection_permit;
    state.s2s_inbound_connection_telemetry().started();
    let connection = AssertUnwindSafe(inbound_xmpps_connection(
        stream,
        peer.ip(),
        Arc::clone(&state),
        acceptor,
        tls_generation,
    ))
    .catch_unwind();
    tokio::pin!(connection);
    let shutdown = actor_shutdown.cancelled_owned();
    tokio::pin!(shutdown);
    let result = tokio::select! {
        _ = &mut shutdown => Ok(Ok(())),
        result = &mut connection => result,
    };
    if let Ok(Err(error)) = &result {
        tracing::debug!(%peer, ?error, "inbound XMPPS federation stream closed");
    }
    state.s2s_inbound_connection_telemetry().finished();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

pub async fn inbound_starttls_actor<H: S2sHost>(
    stream: TcpStream,
    peer: std::net::SocketAddr,
    state: Arc<H>,
    acceptor: TlsAcceptor,
    tls_generation: u64,
    connection_permit: crate::admission::InboundConnectionPermit,
    actor_shutdown: tokio_util::sync::CancellationToken,
) {
    let _connection_permit = connection_permit;
    state.s2s_inbound_connection_telemetry().started();
    let connection = AssertUnwindSafe(inbound_connection(
        stream,
        peer.ip(),
        Arc::clone(&state),
        acceptor,
        tls_generation,
    ))
    .catch_unwind();
    tokio::pin!(connection);
    let shutdown = actor_shutdown.cancelled_owned();
    tokio::pin!(shutdown);
    let result = tokio::select! {
        _ = &mut shutdown => Ok(Ok(())),
        result = &mut connection => result,
    };
    if let Ok(Err(error)) = &result {
        tracing::debug!(%peer, ?error, "inbound federation stream closed");
    }
    state.s2s_inbound_connection_telemetry().finished();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn drive_authenticated_inbound<H: S2sHost>(
    secure: tokio_rustls::server::TlsStream<TcpStream>,
    state: Arc<H>,
    authenticated_domain: String,
    local_domain: String,
    bidi_enabled: bool,
    peer_limits: AdvertisedStreamLimits,
    input: S2sInputState,
    via_external: bool,
    peer_certificates: Vec<tokio_rustls::rustls::pki_types::CertificateDer<'static>>,
    tls_generation: u64,
) -> Result<()> {
    let connection_id = uuid::Uuid::new_v4();
    let disconnect = tokio_util::sync::CancellationToken::new();
    let certificate_session = if via_external {
        Some(state.tls_context().register_certificate_session(
            connection_id,
            northstar_security::tls::CertificateSessionKind::InboundS2s,
            peer_certificates,
            tls_generation,
            disconnect.clone(),
        )?)
    } else {
        None
    };
    if disconnect.is_cancelled() {
        anyhow::bail!("inbound S2S certificate was explicitly revoked before route activation");
    }
    let (sender, receiver) = mpsc::channel(256);
    let domain = prepare_domainpart(&authenticated_domain)
        .context("authenticated S2S domain became invalid")?;
    let local_domain =
        prepare_domainpart(&local_domain).context("local S2S stream domain became invalid")?;
    let route_key = bidi_connection_key(&local_domain, &domain)
        .context("bidirectional S2S route domains became invalid")?;
    state
        .peer_connection_authenticated(
            connection_id,
            crate::host::PeerConnectionKind::S2s,
            &domain,
            if via_external {
                crate::host::PeerDomainMethod::SaslExternal
            } else {
                crate::host::PeerDomainMethod::Dialback
            },
        )
        .await;
    state.s2s_peer_failures().exists(&domain);
    let dispatch = state.s2s_outbox_dispatch_context();
    if let Err(error) =
        crate::outbound::retry_after_peer_returned(dispatch.service(), &dispatch.registry, &domain)
            .await
    {
        tracing::warn!(peer_domain = %domain, ?error, "stanzas for a returned peer wait for their next attempt");
    }
    let scope = crate::resume::Scope {
        local: local_domain.clone(),
        remote: domain,
        external: via_external,
        bidi: bidi_enabled,
    };
    let revoked = disconnect.clone();
    let transport = crate::resume::Transport {
        stream: secure,
        input,
        limits: peer_limits,
        disconnect,
        _certificate: certificate_session,
    };
    let result = AssertUnwindSafe(drive_authenticated_inbound_inner(
        transport,
        Arc::clone(&state),
        scope,
        connection_id,
        sender,
        receiver,
    ))
    .catch_unwind()
    .await;
    state
        .s2s_connection_registry()
        .remove_bidirectional_if_connection(&route_key, connection_id);
    if revoked.is_cancelled() {
        state.federated_caps_connection_closed(connection_id).await;
    } else {
        state.federated_caps_stream_ended(connection_id);
    }
    state.peer_connection_closed(connection_id).await;
    let cleanup = AssertUnwindSafe(async {
        if revoked.is_cancelled() {
            state
                .federated_muc_connection_closed(&authenticated_domain, connection_id)
                .await
        } else {
            Ok(())
        }
    })
    .catch_unwind()
    .await;
    match result {
        Ok(result) => match cleanup {
            Ok(Ok(())) => result,
            Ok(Err(error)) => {
                tracing::warn!(
                    peer_domain = %authenticated_domain,
                    %connection_id,
                    ?error,
                    "failed to clean up federated MUC occupants after S2S disconnect"
                );
                result
            }
            Err(panic) => std::panic::resume_unwind(panic),
        },
        Err(panic) => {
            match cleanup {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::warn!(
                    peer_domain = %authenticated_domain,
                    %connection_id,
                    ?error,
                    "failed to clean up federated MUC occupants after S2S actor panic"
                ),
                Err(_) => tracing::error!(
                    peer_domain = %authenticated_domain,
                    %connection_id,
                    "federated MUC cleanup also panicked while unwinding an S2S actor panic"
                ),
            }
            std::panic::resume_unwind(panic)
        }
    }
}

pub fn publish_inbound_route<H: S2sHost>(
    state: &H,
    scope: &crate::resume::Scope,
    connection_id: uuid::Uuid,
    sender: &mpsc::Sender<FederationEnvelope>,
    disconnect: &tokio_util::sync::CancellationToken,
) -> bool {
    if !scope.bidi {
        return false;
    }
    let key = bidi_connection_key(&scope.local, &scope.remote).expect("prepared stream domains");
    let registered = state
        .s2s_connection_registry()
        .register_bidirectional_if_vacant(
            key,
            BidiS2sSession::new(
                connection_id,
                scope.local.clone(),
                sender.clone(),
                disconnect.clone(),
            ),
        )
        .is_ok();
    if registered {
        state.federation_outbox().wake_outbox();
    }
    registered
}

pub fn initial_bidi_route_admissible(
    sm_enabled: bool,
    application_stanza_seen: bool,
    negotiation_deadline_elapsed: bool,
    suspended_owner_exists: bool,
) -> bool {
    sm_enabled
        || application_stanza_seen
        || (negotiation_deadline_elapsed && !suspended_owner_exists)
}

pub async fn reject_resume(
    mut request: crate::resume::Request,
    condition: &'static str,
    reason: &'static str,
) {
    // Keep this diagnostic independent of the resume ID, peer counter and
    // stanza contents: fixture logs are retained after a failed stress run.
    tracing::debug!(condition, reason, "rejected inbound S2S resumption");
    let _ = crate::sm::failed(&mut request.transport.stream, condition).await;
    let _ = request.result.send(Err(Box::new(request.transport)));
}

pub async fn accept_resume<H: S2sHost>(
    state: &H,
    sm: &mut crate::sm::StreamManagement,
    registration: &mut crate::resume::Registration,
    scope: &crate::resume::Scope,
    mut request: crate::resume::Request,
) -> Result<Option<crate::resume::Transport>> {
    if request.result.is_closed() {
        return Ok(None);
    }
    if registration.expired() {
        reject_resume(request, "item-not-found", "resume-window-expired").await;
        return Ok(None);
    }
    if request.epoch != registration.epoch || request.transport.disconnect.is_cancelled() {
        reject_resume(
            request,
            "unexpected-request",
            "owner-generation-or-certificate-changed",
        )
        .await;
        return Ok(None);
    }
    if let Err(error) = sm.validate_resume(request.h, request.transport.limits.max_bytes) {
        let reason = match error.to_string().as_str() {
            "S2S peer acknowledged unsent stanzas" => "invalid-handled-count",
            "S2S replay is unavailable" => "unreplayable-pending-stanza",
            "S2S replay exceeds peer limit" => "replay-exceeds-peer-limit",
            _ => "unknown-validation-error",
        };
        reject_resume(request, "policy-violation", reason).await;
        return Ok(None);
    }
    anyhow::ensure!(
        !state.island_mode_enabled() && state.federation_domain_allowed(&scope.remote),
        "federation disabled during resumption"
    );
    sm.renew(state).await?;
    if registration.expired() {
        reject_resume(
            request,
            "item-not-found",
            "resume-window-expired-after-renewal",
        )
        .await;
        return Ok(None);
    }
    sm.acknowledge(state, request.h).await?;
    registration.advance();
    if request.result.send(Ok(())).is_err() {
        anyhow::bail!("S2S resume requester disappeared");
    }
    write_xml(
        &mut request.transport.stream,
        &XmlElement::new("resumed")
            .attr("xmlns", northstar_federation_core::sm::NS)
            .attr("previd", &registration.id)
            .attr("h", sm.received().to_string())
            .finish(),
    )
    .await?;
    sm.replay(state, &mut request.transport.stream).await?;
    Ok(Some(request.transport))
}

pub async fn drive_authenticated_inbound_inner<H: S2sHost>(
    transport: crate::resume::Transport,
    state: Arc<H>,
    scope: crate::resume::Scope,
    connection_id: uuid::Uuid,
    sender: mpsc::Sender<FederationEnvelope>,
    mut outgoing: mpsc::Receiver<FederationEnvelope>,
) -> Result<()> {
    let route_key =
        bidi_connection_key(&scope.local, &scope.remote).expect("prepared stream domains");
    let mut transport = Some(transport);
    let mut sm = crate::sm::StreamManagement::with_budget(
        state.s2s_resumption().replay_budget(&scope.remote),
    );
    let (resume_sender, mut resumes) = mpsc::channel::<crate::resume::Request>(1);
    let mut registration: Option<crate::resume::Registration> = None;
    let mut used = false;
    let mut suspended_until = None;
    let mut resume_window = crate::resume::WINDOW;
    let result = async {
    loop {
        if state.island_mode_enabled() || !state.federation_domain_allowed(&scope.remote) {
            anyhow::bail!("S2S stream is denied by federation policy");
        }
        if transport.is_none() {
            let deadline = suspended_until.context("missing S2S resume deadline")?;
            loop {
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => anyhow::bail!("S2S resume window expired"),
                    request = resumes.recv() => {
                        let request = request.context("S2S resume owner closed")?;
                        if let Some(resumed) = tokio::time::timeout_at(deadline, accept_resume(state.as_ref(), &mut sm, registration.as_mut().expect("registered resume owner"), &scope, request)).await.context("S2S resume window expired")?? {
                            transport = Some(resumed);
                            suspended_until = None;
                            break;
                        }
                    }
                }
            }
        }
        let current = transport.as_mut().expect("active S2S transport");
        if current.disconnect.is_cancelled() { anyhow::bail!("inbound S2S certificate was explicitly revoked"); }
        // A newly authenticated stream may still send <resume/>. Publishing
        // its BIDI route now could deliver an outbox stanza before <resumed/>,
        // which makes the peer reject an otherwise valid resumption. Wait for
        // the first SM command or application stanza before routing on it.
        let mut registered = if initial_bidi_route_admissible(sm.is_enabled(), used, false, false) {
            publish_inbound_route(state.as_ref(), &scope, connection_id, &sender, &current.disconnect)
        } else {
            false
        };
        let mut initial_negotiation_complete = sm.is_enabled() || used;
        let mut initial_negotiation_deadline = tokio::time::Instant::now() + northstar_federation_core::IO_TIMEOUT;
        let peer_limits = current.limits;
        let mut incoming_idle_deadline = tokio::time::Instant::now() + S2S_AUTHENTICATED_IDLE_TIMEOUT;
        let keepalive_period = keepalive_interval_for_peer(peer_limits);
        let mut keepalive = tokio::time::interval_at(tokio::time::Instant::now() + keepalive_period, keepalive_period);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // A successful handoff restarts this loop with a freshly authenticated transport.
        let mut restart = false;
        let active_result: Result<Option<crate::resume::Request>> = async {
        loop {
            let current = transport.as_mut().expect("active S2S transport");
            tokio::select! {
                biased;
                _ = current.disconnect.cancelled() => {
                    let _ = send_stream_error(&mut current.stream, "not-authorized").await;
                    anyhow::bail!("inbound S2S certificate was explicitly revoked");
                }
                _ = tokio::time::sleep_until(initial_negotiation_deadline), if !initial_negotiation_complete => {
                    // A peer may use BIDI without SM or sending a stanza of
                    // its own. Admit its route after the negotiation window,
                    // but preserve a suspended owner's full resume window.
                    if initial_bidi_route_admissible(
                        sm.is_enabled(),
                        used,
                        true,
                        state.s2s_resumption().has_suspended_scope(&scope),
                    ) {
                        initial_negotiation_complete = true;
                        registered = publish_inbound_route(state.as_ref(), &scope, connection_id, &sender, &current.disconnect);
                    } else {
                        initial_negotiation_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
                    }
                }
                _ = tokio::time::sleep_until(sm.deadline()), if sm.is_enabled() => anyhow::bail!("S2S acknowledgement timed out"),
                request = resumes.recv(), if registration.is_some() => return Ok(request),
                frame = read_frame_until_idle_deadline(&mut current.stream, &mut current.input,
                    S2S_AUTHENTICATED_IDLE_TIMEOUT, &mut incoming_idle_deadline) => {
                    let frame = match frame {
                        Ok(Some(frame)) => frame,
                        Ok(None) => { let _ = write_xml(&mut current.stream, &XmlElement::new("stream:stream").close()).await; return Ok(None); }
                        Err(error) => {
                            if let Some(condition) = s2s_read_stream_error_condition(&error) { let _ = send_stream_error(&mut current.stream, condition).await; }
                            return Err(error);
                        }
                    };
                    if frame.starts_with("</stream:stream") {
                        let _ = write_xml(&mut current.stream, &XmlElement::new("stream:stream").close()).await;
                        return Ok(None);
                    }
                    match northstar_federation_core::sm::parse_control(&frame)? {
                        Some(northstar_federation_core::sm::Control::Resume { id, h }) if !sm.is_enabled() && !used => {
                            let Some((epoch, owner)) = state.s2s_resumption().lookup(&id, &scope) else {
                                tracing::debug!(condition = "item-not-found", reason = "no-matching-resume-owner", "rejected inbound S2S resumption");
                                crate::sm::failed(&mut current.stream, "item-not-found").await?;
                                continue;
                            };
                            state.s2s_connection_registry().remove_bidirectional_if_connection(&route_key, connection_id);
                            while let Ok(envelope) = outgoing.try_recv() {
                                fail_envelope(&state, &envelope, &LocalDeliveryFailure::RouteMoved.into(), false).await;
                            }
                            let (reply, response) = tokio::sync::oneshot::channel();
                            let request = crate::resume::Request { transport: transport.take().expect("active transport"), h, epoch, result: reply };
                            owner.try_send(request).map_err(|_| anyhow::anyhow!("S2S resume owner is busy or gone"))?;
                            match tokio::time::timeout(std::time::Duration::from_secs(15), response).await.context("S2S resume handoff timed out")?? {
                                Ok(()) => return Ok(None),
                                Err(returned) => { transport = Some(*returned); restart = true; return Ok(None); }
                            }
                        }
                        Some(northstar_federation_core::sm::Control::Enable { resume, max }) if !sm.is_enabled() => {
                            sm.enable();
                            let mut enabled = XmlElement::new("enabled").attr("xmlns", northstar_federation_core::sm::NS);
                            if resume && max != Some(0) {
                                resume_window = std::time::Duration::from_secs(u64::from(max.unwrap_or(60).min(60)));
                                registration = state.s2s_resumption().register(scope.clone(), resume_sender.clone());
                                if let Some(owner) = &registration {
                                    enabled = enabled.attr("resume", "true").attr("id", &owner.id).attr("max", resume_window.as_secs().to_string());
                                }
                            }
                            write_xml(&mut current.stream, &enabled.finish()).await?;
                            initial_negotiation_complete = true;
                            registered = publish_inbound_route(state.as_ref(), &scope, connection_id, &sender, &current.disconnect);
                            continue;
                        }
                        _ => {}
                    }
                    if sm.control(state.as_ref(), &mut current.stream, &frame, false).await? { continue; }
                    if let Some(answer) = answer_authenticated_verify(state.as_ref(), &scope, &frame) {
                        write_xml(&mut current.stream, &answer).await?;
                        continue;
                    }
                    used = true;
                    if !initial_negotiation_complete {
                        initial_negotiation_complete = true;
                        registered = publish_inbound_route(state.as_ref(), &scope, connection_id, &sender, &current.disconnect);
                    }
                    let routed = S2sHost::route_inbound_stanza(Arc::clone(&state), scope.remote.clone(), scope.local.clone(), connection_id, frame.clone()).await?;
                    sm.handled(&frame);
                    match routed {
                        InboundFederationRoute::Reply(Some(reply)) if !scope.bidi => {
                            admit_reply(state.as_ref(), &scope.remote, &frame, reply).await;
                        }
                        InboundFederationRoute::Reply(Some(reply)) => {
                            let Some(reply) = reply_unless_queued(state.as_ref(), &scope.remote, &frame, reply).await else { continue; };
                            if let Some(reply) = reply_within_peer_limit(&reply, &frame, peer_limits.max_bytes)? {
                                sm.track(None, &reply)?;
                                write_xml(&mut current.stream, &reply).await?;
                                sm.request(&mut current.stream).await?;
                                keepalive.reset_after(keepalive_period);
                            }
                        }
                        InboundFederationRoute::Reply(None) => {}
                        InboundFederationRoute::StreamError(condition) => {
                            send_stream_error(&mut current.stream, condition).await?;
                            anyhow::bail!("remote S2S stanza violated stream addressing: {condition}");
                        }
                    }
                }
                envelope = outgoing.recv(), if registered => {
                    let Some(mut envelope) = envelope else { return Ok(None); };
                    used = true;
                    if let Err(error) = deliver_managed_envelope(state.as_ref(), &mut current.stream, &mut envelope, peer_limits.max_bytes, &mut sm).await {
                        let permanent = is_peer_stanza_limit_error(&error);
                        if !sm.owns(&envelope) { fail_envelope(&state, &envelope, &error, permanent).await; }
                        if permanent { continue; }
                        return Err(error);
                    }
                    keepalive.reset_after(keepalive_period);
                }
                _ = keepalive.tick(), if scope.bidi && peer_limits.idle_seconds.is_some() => write_xml(&mut current.stream, " ").await?,
            }
        }
        }.await;
        state.s2s_connection_registry().remove_bidirectional_if_connection(&route_key, connection_id);
        match active_result {
            Ok(Some(request)) => {
                if let Some(resumed) = accept_resume(state.as_ref(), &mut sm, registration.as_mut().expect("registered resume owner"), &scope, request).await? {
                    if let Some(mut old) = transport.take() {
                        // Dropping the previous socket fences its writer before this loop resumes.
                        let _ = tokio::time::timeout(std::time::Duration::from_millis(100), send_stream_error(&mut old.stream, "conflict")).await;
                    }
                    transport = Some(resumed);
                }
            }
            Ok(None) if restart => continue,
            Ok(None) => return Ok(()),
            Err(error) => {
                if registration.is_none() || !crate::util::transport_lost(&error)
                    || transport.as_ref().is_some_and(|current| current.disconnect.is_cancelled()) { return Err(error); }
                let deadline = tokio::time::Instant::now() + resume_window;
                registration.as_mut().expect("registered resume owner").suspend(deadline);
                sm.renew(state.as_ref()).await?;
                transport.take();
                suspended_until = Some(deadline);
            }
        }
    }
    }.await;
    drop(registration);
    sm.retry_unacknowledged(&state).await;
    while let Ok(envelope) = outgoing.try_recv() {
        fail_envelope(
            &state,
            &envelope,
            &anyhow::anyhow!("S2S connection closed"),
            false,
        )
        .await;
    }
    result
}

/// Serialize a response under the peer-advertised XEP-0478 byte limit. When
/// the intended response is too large, prefer the specification's compact
/// `policy-violation` stanza error. A peer can advertise a limit so small
/// that even the error cannot fit (including zero); in that case emitting no
/// stanza is the only way to honor the advertised receive limit.
///
/// Every reply written on a bidirectional S2S stream passes through here,
/// and every reply (unidirectional ones included) passes the RFC 6120
/// section 8.3.1 guard in `answers_an_error_with_an_error`.
pub fn reply_within_peer_limit(
    reply: &str,
    request: &str,
    peer_max_bytes: Option<usize>,
) -> Result<Option<String>> {
    if answers_an_error_with_an_error(request, reply) {
        return Ok(None);
    }
    match crate::outbound::serialize_for_peer(reply, peer_max_bytes) {
        Ok(reply) => Ok(Some(reply)),
        Err(error) if crate::outbound::is_peer_stanza_limit_error(&error) => {
            let error_reply = Document::parse(request).ok().and_then(|document| {
                let root = document.root_element();
                (root.attribute("type") != Some("error")
                    && matches!(root.tag_name().name(), "iq" | "message" | "presence"))
                .then(|| {
                    s2s_stanza_error(
                        root,
                        StanzaErrorType::Modify,
                        StanzaErrorCondition::PolicyViolation,
                    )
                })
            });
            let Some(error_reply) = error_reply else {
                return Ok(None);
            };
            match crate::outbound::serialize_for_peer(&error_reply, peer_max_bytes) {
                Ok(error_reply) => Ok(Some(error_reply)),
                Err(error) if crate::outbound::is_peer_stanza_limit_error(&error) => Ok(None),
                Err(error) => Err(error),
            }
        }
        Err(error) => Err(error),
    }
}

/// Returns `reply` when it may be written to the bidirectional stream now.
///
/// RFC 6120 section 10.1 keeps the order of what one entity sends another. An
/// error for a message or a presence must therefore not pass stanzas that
/// still wait in the outbox for the same domain, as they do after an outage:
/// a room removes the occupant such an error names, and then refuses what the
/// occupant had said before. The error waits behind them instead. An IQ
/// answer is matched by its identifier, so its order does not matter.
pub async fn reply_unless_queued<H: S2sHost>(
    state: &H,
    peer_domain: &str,
    request: &str,
    reply: String,
) -> Option<String> {
    if !is_ordered_error(&reply) {
        return Some(reply);
    }
    // An unreadable queue counts as one that holds something: losing an error
    // costs less than losing the messages it would pass.
    let head = state
        .s2s_outbox_dispatch_service()
        .route_head(peer_domain)
        .await;
    if matches!(head, Ok(None)) {
        return Some(reply);
    }
    admit_reply(state, peer_domain, request, reply).await;
    None
}

fn is_ordered_error(raw: &str) -> bool {
    Document::parse(raw).is_ok_and(|document| {
        let root = document.root_element();
        matches!(root.tag_name().name(), "message" | "presence")
            && root.attribute("type") == Some("error")
    })
}

/// RFC 6120 section 4.2 and XEP-0288: without bidirectional negotiation an
/// inbound stream carries only the peer's stanzas, and a peer (Northstar's
/// own outbound among them) may close it on any stanza from us. A reply
/// therefore leaves through the durable outbox, on our own outbound stream,
/// and never gains an archive identity. Peers trigger these rows, so they use
/// the smaller reply budget and short lifetime of `for_peer_replies`.
/// `reply_unless_queued` sends errors the same way on bidirectional streams.
async fn admit_reply<H: S2sHost>(state: &H, peer_domain: &str, request: &str, reply: String) {
    if answers_an_error_with_an_error(request, &reply) {
        return;
    }
    let admission = northstar_federation_core::FederationAdmission::unstamped(peer_domain, reply);
    if let northstar_federation_core::FederationAdmissionOutcome::Rejected(rejection) =
        state.federation_outbox().admit_peer_reply(admission).await
    {
        tracing::debug!(%peer_domain, %rejection, "dropped an S2S reply the outbox refused");
    }
}

/// RFC 6120 section 8.3.1: an error stanza is never answered with another
/// error stanza, whichever handler produced it.
fn answers_an_error_with_an_error(request: &str, reply: &str) -> bool {
    let both = is_error_stanza(request) && is_error_stanza(reply);
    if both {
        tracing::debug!("dropped an S2S error reply to an error stanza");
    }
    both
}

fn is_error_stanza(raw: &str) -> bool {
    Document::parse(raw).is_ok_and(|document| {
        let root = document.root_element();
        matches!(root.tag_name().name(), "iq" | "message" | "presence")
            && root.attribute("type") == Some("error")
    })
}
