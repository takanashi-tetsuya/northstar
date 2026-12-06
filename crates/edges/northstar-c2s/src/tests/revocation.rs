//! A terminated native stream writes nothing more than the stream error that
//! names why: not an item that was already queued, and not the rest of a live
//! write that was pending.

use super::*;
use northstar_stream::transport::{TerminationCause, TerminationReason};

/// What a stream that ended for `reason` sends after its last stanza.
fn termination_bytes(reason: TerminationReason) -> String {
    format!(
        "{}</stream:stream>",
        northstar_xml_builder::stream::stream_error(reason.stream_condition())
    )
}

const REVOCATIONS: [TerminationReason; 4] = [
    TerminationReason::Replaced,
    TerminationReason::CredentialRevoked,
    TerminationReason::AccountRemoved,
    TerminationReason::PolicyRevoked,
];

fn termination() -> (
    SessionTerminationSignals,
    CancellationToken,
    CancellationToken,
) {
    let revoke = CancellationToken::new();
    let backpressure = CancellationToken::new();
    (
        SessionTerminationSignals::new(revoke.clone(), backpressure.clone()),
        revoke,
        backpressure,
    )
}

#[tokio::test]
async fn a_revoked_native_stream_writes_no_queued_item() {
    let host = RecordingHost::new(false);
    let policy = NativeTransportPolicy::from_host(&*host);
    // The driver's select is fair between input, output and the signals, so
    // a queued item used to be written in about half of these rounds.
    for round in 0..32 {
        let label = format!("round {round}");
        let trace = Arc::new(NativeTrace::default());
        let mut session = RecordingSession::new(trace.clone());
        let (signals, revoke, _) = termination();
        session.signals = signals;
        let (tx, mut rx) = mpsc::channel(4);
        tx.try_send(OutboundItem::plain("<message id='queued'/>".to_owned()))
            .unwrap();
        revoke.cancel();
        let (server, mut client) = tokio::io::duplex(4096);
        let outcome = within(
            &label,
            drive_io(
                server,
                &policy,
                &mut session,
                &mut rx,
                &CancellationToken::new(),
                native_stream_limits(&TransportLimits::DEFAULT),
            ),
        )
        .await;
        assert!(matches!(outcome, Ok(DriveOutcome::Done)), "{label}");
        let mut written = Vec::new();
        client.read_to_end(&mut written).await.unwrap();
        // A revocation that recorded no reason reads as a policy revocation.
        assert_eq!(
            String::from_utf8_lossy(&written),
            termination_bytes(TerminationReason::PolicyRevoked),
            "{label}"
        );
        assert!(rx.try_recv().is_ok(), "{label}: the queued item was taken");
        assert_eq!(trace.events(), [NativeEvent::ForbidResume], "{label}");
    }
}

#[tokio::test]
async fn a_terminated_native_stream_starts_no_live_write() {
    for label in ["shutdown", "revocation", "backpressure"] {
        let (signals, revoke, backpressure) = termination();
        let shutdown = CancellationToken::new();
        match label {
            "shutdown" => shutdown.cancel(),
            "revocation" => revoke.cancel(),
            _ => backpressure.cancel(),
        }
        let cancellation = LiveWriteCancellation {
            actor_shutdown: &shutdown,
            signals: &signals,
        };
        let mut io = MemoryWrite::default();
        let error = tcp_send_live(&mut io, "<message/>", &cancellation)
            .await
            .unwrap_err();
        assert!(error.is::<LiveWriteCancelled>(), "{label}: {error}");
        assert!(io.bytes.is_empty(), "{label}");

        // A durable item is fenced and then left for replay, unwritten.
        let trace = Arc::new(NativeTrace::default());
        let mut session = RecordingSession::new(trace.clone());
        let (item, _) = durable_item(false);
        let mut io = MemoryWrite::default();
        let written = tcp_record_and_send_item(&mut io, &mut session, &item, false, &cancellation)
            .await
            .unwrap();
        assert!(!written, "{label}");
        assert!(io.bytes.is_empty(), "{label}");
        assert!(
            !trace
                .events()
                .iter()
                .any(|event| matches!(event, NativeEvent::Ack(_))),
            "{label}",
        );
    }
}

#[tokio::test]
async fn a_pending_native_live_write_stops_at_termination_or_its_deadline() {
    // Only this test uses virtual time.
    tokio::time::pause();
    for (label, cancel) in [
        ("pending_write_shutdown", 1),
        ("pending_write_revocation", 2),
        ("pending_write_backpressure", 3),
        ("write_deadline", 0),
    ] {
        let (signals, revoke, backpressure) = termination();
        let shutdown = CancellationToken::new();
        let cancellation = LiveWriteCancellation {
            actor_shutdown: &shutdown,
            signals: &signals,
        };
        let mut io = MemoryWrite {
            pending_after: Some(3),
            ..MemoryWrite::default()
        };
        let mut future = Box::pin(tcp_send_live(&mut io, "<message/>", &cancellation));
        assert!(futures::poll!(&mut future).is_pending(), "{label}");
        tokio::time::advance(Duration::from_secs(9)).await;
        assert!(
            futures::poll!(&mut future).is_pending(),
            "{label}: deadline fired early"
        );
        match cancel {
            1 => shutdown.cancel(),
            2 => revoke.cancel(),
            3 => backpressure.cancel(),
            // The timer wheel rounds a deadline up to its next millisecond tick.
            _ => tokio::time::advance(Duration::from_millis(1_001)).await,
        }
        let Poll::Ready(Err(error)) = futures::poll!(&mut future) else {
            panic!("{label}: the write outlived its bound");
        };
        assert_eq!(
            error.is::<LiveWriteCancelled>(),
            cancel != 0,
            "{label}: {error}"
        );
        if cancel == 0 {
            assert!(
                error.to_string().contains("XMPP write timed out"),
                "{label}: {error}"
            );
        }
        drop(future);
        assert_eq!(io.bytes, b"<me", "{label}");
    }
    tokio::time::resume();
}

#[tokio::test]
async fn a_native_stream_names_why_it_was_revoked() {
    let host = RecordingHost::new(false);
    let policy = NativeTransportPolicy::from_host(&*host);
    for reason in REVOCATIONS {
        // Revoked before the driver looks, and while it waits for input.
        for while_waiting in [false, true] {
            let label = format!("{reason:?}, while waiting: {while_waiting}");
            let trace = Arc::new(NativeTrace::default());
            let mut session = RecordingSession::new(trace.clone());
            let (signals, revoke, _) = termination();
            let cause = TerminationCause::default();
            session.signals = signals.with_cause(cause.clone());
            let (_tx, mut rx) = mpsc::channel(4);
            let (server, mut client) = tokio::io::duplex(4096);
            let shutdown = CancellationToken::new();
            let mut driving = Box::pin(drive_io(
                server,
                &policy,
                &mut session,
                &mut rx,
                &shutdown,
                native_stream_limits(&TransportLimits::DEFAULT),
            ));
            if while_waiting {
                assert!(futures::poll!(&mut driving).is_pending(), "{label}");
            }
            cause.record(reason);
            revoke.cancel();
            let outcome = within(&label, driving).await;
            assert!(matches!(outcome, Ok(DriveOutcome::Done)), "{label}");
            let mut written = Vec::new();
            client.read_to_end(&mut written).await.unwrap();
            assert_eq!(
                String::from_utf8_lossy(&written),
                termination_bytes(reason),
                "{label}"
            );
            assert_eq!(trace.events(), [NativeEvent::ForbidResume], "{label}");
        }
    }
}

#[tokio::test]
async fn a_native_shutdown_says_so_and_keeps_the_session_resumable() {
    let host = RecordingHost::new(false);
    let policy = NativeTransportPolicy::from_host(&*host);
    for while_waiting in [false, true] {
        let label = format!("while waiting: {while_waiting}");
        let trace = Arc::new(NativeTrace::default());
        let mut session = RecordingSession::new(trace.clone());
        let (_tx, mut rx) = mpsc::channel(4);
        let (server, mut client) = tokio::io::duplex(4096);
        let shutdown = CancellationToken::new();
        let mut driving = Box::pin(drive_io(
            server,
            &policy,
            &mut session,
            &mut rx,
            &shutdown,
            native_stream_limits(&TransportLimits::DEFAULT),
        ));
        if while_waiting {
            assert!(futures::poll!(&mut driving).is_pending(), "{label}");
        }
        shutdown.cancel();
        let outcome = within(&label, driving).await;
        assert!(matches!(outcome, Ok(DriveOutcome::Done)), "{label}");
        let mut written = Vec::new();
        client.read_to_end(&mut written).await.unwrap();
        assert_eq!(
            String::from_utf8_lossy(&written),
            termination_bytes(TerminationReason::Shutdown),
            "{label}"
        );
        assert!(trace.events().is_empty(), "{label}: {:?}", trace.events());
    }
}

/// One server frame: its first byte and its payload.
async fn read_server_frame(client: &mut TcpStream) -> (u8, Vec<u8>) {
    let first = client.read_u8().await.unwrap();
    let length = match client.read_u8().await.unwrap() {
        126 => usize::from(client.read_u16().await.unwrap()),
        length => {
            assert!(length < 126, "server frames here stay under 64 KiB");
            usize::from(length)
        }
    };
    let mut payload = vec![0; length];
    client.read_exact(&mut payload).await.unwrap();
    (first, payload)
}

#[tokio::test]
async fn a_websocket_stream_names_why_it_was_terminated() {
    for reason in REVOCATIONS.into_iter().chain([TerminationReason::Shutdown]) {
        let label = format!("{reason:?}");
        let (mut socket, mut client) = websocket_pair().await;
        let session = RecordingSession::new(Arc::new(NativeTrace::default()));
        let mut terminal = WebSocketTerminalSequence::default();
        within(
            &label,
            websocket_terminate(&mut socket, &session, reason, &mut terminal),
        )
        .await;
        assert!(terminal.has_started(), "{label}");
        let error = northstar_xml_builder::stream::stream_error(reason.stream_condition());
        assert_eq!(
            read_server_frame(&mut client).await,
            (0x81, error.into_bytes()),
            "{label}"
        );
        assert_eq!(
            read_server_frame(&mut client).await,
            (0x81, websocket_close().into_bytes()),
            "{label}"
        );
        assert_eq!(read_server_frame(&mut client).await.0, 0x88, "{label}");
    }
}
