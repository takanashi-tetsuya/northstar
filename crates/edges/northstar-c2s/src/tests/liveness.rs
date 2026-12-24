//! A native stream asks its client to acknowledge what it wrote, takes no more queued stanzas than
//! the client keeps up with, and tells a silent client from a dead one.

use super::*;
use northstar_stream::transport_clock::Instant;

const R: &str = "<r xmlns='urn:xmpp:sm:3'/>";

fn managed(trace: &Arc<NativeTrace>, window: usize) -> RecordingSession {
    let mut session = RecordingSession::new(trace.clone());
    session.management = Some(RecordingManagement {
        window,
        unacked: 0,
        requested_at: None,
    });
    session
}

fn message(id: usize) -> OutboundItem {
    OutboundItem::plain(format!("<message id='{id}'/>"))
}

/// Everything the stream has written so far.
async fn written(client: &mut tokio::io::DuplexStream) -> String {
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 1024];
    while let Ok(Ok(count)) =
        tokio::time::timeout(Duration::from_millis(5), client.read(&mut chunk)).await
    {
        if count == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..count]);
    }
    String::from_utf8(bytes).unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_client_is_asked_once_and_queued_stanzas_wait_for_its_answer() {
    let host = RecordingHost::new(false);
    let policy = NativeTransportPolicy::from_host(&*host);
    let trace = Arc::new(NativeTrace::default());
    let mut session = managed(&trace, 2);
    let (tx, mut rx) = mpsc::channel(8);
    for id in 0..5 {
        tx.try_send(message(id)).unwrap();
    }
    let (server, mut client) = tokio::io::duplex(4096);
    let shutdown = CancellationToken::new();
    let drive = drive_io(
        server,
        &policy,
        &mut session,
        &mut rx,
        &shutdown,
        native_stream_limits(&TransportLimits::DEFAULT),
    );
    let peer = async {
        assert_eq!(
            written(&mut client).await,
            format!("<message id='0'/>{R}<message id='1'/>")
        );
        client.write_all(b"<a/>").await.unwrap();
        assert_eq!(
            written(&mut client).await,
            format!("<message id='2'/>{R}<message id='3'/>")
        );
        client.write_all(b"<a/>").await.unwrap();
        assert_eq!(written(&mut client).await, format!("<message id='4'/>{R}"));
        client.write_all(b"<a/><exit/>").await.unwrap();
        assert_eq!(written(&mut client).await, "</stream:stream>");
    };
    let (outcome, ()) = tokio::join!(drive, peer);
    assert!(matches!(outcome, Ok(DriveOutcome::Done)));
}

#[tokio::test(start_paused = true)]
async fn a_client_that_leaves_a_request_unanswered_is_closed_but_stays_resumable() {
    let host = RecordingHost::new(false);
    let policy = NativeTransportPolicy::from_host(&*host);
    let trace = Arc::new(NativeTrace::default());
    let mut session = managed(&trace, 8);
    let (tx, mut rx) = mpsc::channel(8);
    tx.try_send(message(0)).unwrap();
    let (server, mut client) = tokio::io::duplex(4096);
    let shutdown = CancellationToken::new();
    let started = Instant::now();
    let drive = drive_io(
        server,
        &policy,
        &mut session,
        &mut rx,
        &shutdown,
        native_stream_limits(&TransportLimits::DEFAULT),
    );
    let peer = async {
        // A sign of life postpones the verdict, also one that is no answer.
        tokio::time::sleep(Duration::from_secs(40)).await;
        client.write_all(b"<presence/>").await.unwrap();
        let mut bytes = String::new();
        client.read_to_string(&mut bytes).await.unwrap();
        bytes
    };
    let (outcome, bytes) = tokio::join!(drive, peer);
    assert!(matches!(outcome, Ok(DriveOutcome::Done)));
    assert_eq!(started.elapsed().as_secs(), 40 + SM_ACK_TIMEOUT.as_secs());
    assert_eq!(
        bytes,
        format!(
            "<message id='0'/>{R}{}</stream:stream>",
            northstar_xml_builder::stream::stream_error(StreamErrorCondition::ConnectionTimeout)
        )
    );
    assert!(!trace.events().contains(&NativeEvent::ForbidResume));
}

#[tokio::test(start_paused = true)]
async fn a_silent_client_is_asked_whether_it_is_there_before_the_idle_limit() {
    let host = RecordingHost::new(false);
    let policy = NativeTransportPolicy::from_host(&*host);
    let trace = Arc::new(NativeTrace::default());
    let mut session = managed(&trace, 8);
    let (_tx, mut rx) = mpsc::channel(8);
    let (server, mut client) = tokio::io::duplex(4096);
    let shutdown = CancellationToken::new();
    let half = TransportLimits::DEFAULT.authenticated_idle / 2;
    let started = Instant::now();
    let drive = drive_io(
        server,
        &policy,
        &mut session,
        &mut rx,
        &shutdown,
        native_stream_limits(&TransportLimits::DEFAULT),
    );
    let peer = async {
        // A client that only ever answers stays connected past every idle limit.
        let mut request = [0_u8; R.len()];
        for round in 1..=5 {
            client.read_exact(&mut request).await.unwrap();
            assert_eq!(std::str::from_utf8(&request).unwrap(), R);
            assert_eq!(started.elapsed().as_secs(), (half * round).as_secs());
            client.write_all(b"<a/>").await.unwrap();
        }
        client.write_all(b"<exit/>").await.unwrap();
        written(&mut client).await
    };
    let (outcome, _) = tokio::join!(drive, peer);
    assert!(matches!(outcome, Ok(DriveOutcome::Done)));
    assert!(!trace.events().contains(&NativeEvent::ForbidResume));
}
