//! A terminated native stream writes nothing more: not an item that was
//! already queued, and not the rest of a live write that was pending.

use super::*;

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
                native_stream_limits(),
            ),
        )
        .await;
        assert!(matches!(outcome, Ok(DriveOutcome::Done)), "{label}");
        let mut written = Vec::new();
        client.read_to_end(&mut written).await.unwrap();
        assert!(
            written.is_empty(),
            "{label}: {}",
            String::from_utf8_lossy(&written)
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
