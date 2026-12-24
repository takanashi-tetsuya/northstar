use super::super::{DurableDelivery, OutboundItem, OutboundSender};
use super::*;
use std::time::Duration;
use tokio::sync::mpsc::error::TrySendError;
use uuid::Uuid;

const FRAME: usize = 1024 * 1024;

/// A test that waits for something that never comes must fail, not hang.
async fn bounded(test: impl std::future::Future<Output = ()>) {
    tokio::time::timeout(Duration::from_secs(30), test)
        .await
        .expect("the test waits for something that never comes");
}

/// A sender whose queue has no byte left, but many free slots.
fn full_sender() -> (OutboundSender, mpsc::Receiver<OutboundItem>) {
    let (queue, transport) = mpsc::channel(512);
    let sender = OutboundSender::new(queue);
    for _ in 0..MAX_QUEUED_BYTES / FRAME {
        sender.try_send("x".repeat(FRAME)).unwrap();
    }
    (sender, transport)
}

fn delivery() -> DurableDelivery {
    DurableDelivery {
        recipient_id: Uuid::from_u128(1),
        message_id: Uuid::from_u128(2),
        claim_id: None,
    }
}

/// The transport takes the next stanza as the real ones do.
fn take(transport: &mut mpsc::Receiver<OutboundItem>) -> OutboundItem {
    let mut item = transport.try_recv().unwrap();
    item.leave_queue();
    item
}

#[tokio::test]
async fn a_queue_without_free_bytes_refuses_like_one_without_free_slots() {
    bounded(async {
        let (sender, mut transport) = full_sender();
        assert!(matches!(
            sender.try_send("<presence/>".to_owned()),
            Err(TrySendError::Full(stanza)) if stanza == "<presence/>"
        ));
        assert!(!sender.backpressure_disconnect().is_cancelled());

        // A stanza that the transport keeps for itself makes room as well.
        let kept = take(&mut transport);
        sender.try_send("<presence/>".to_owned()).unwrap();
        assert_eq!(kept.stanza.len(), FRAME);

        assert!(matches!(
            sender.try_send_durable("y".repeat(FRAME), delivery()),
            Err(TrySendError::Full(_))
        ));
        assert!(
            sender.backpressure_disconnect().is_cancelled(),
            "a refused durable stanza closes the transport"
        );
    })
    .await;
}

#[tokio::test]
async fn a_stanza_larger_than_the_bound_fits_into_an_empty_queue_only() {
    bounded(async {
        let (queue, mut transport) = mpsc::channel(8);
        let sender = OutboundSender::new(queue);
        let large = "x".repeat(MAX_QUEUED_BYTES + 1);
        sender.try_send(large.clone()).unwrap();
        assert!(sender.try_send("y".to_owned()).is_err());
        assert_eq!(take(&mut transport).stanza.len(), large.len());
        sender.try_send("y".to_owned()).unwrap();
        assert!(sender.try_send(large).is_err());
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_waiting_send_gets_the_bytes_the_transport_frees() {
    bounded(async {
        let (sender, mut transport) = full_sender();
        let mut waiting = std::pin::pin!(sender.send("z".repeat(FRAME)));
        assert!(
            tokio::time::timeout(Duration::from_secs(1), waiting.as_mut())
                .await
                .is_err(),
            "no byte is free"
        );
        for _ in 0..MAX_QUEUED_BYTES / FRAME {
            assert!(take(&mut transport).stanza.starts_with('x'));
        }
        assert!(
            !sender.is_drained(),
            "a send that still waits is not taken by the transport"
        );
        waiting.await.unwrap();
        assert!(take(&mut transport).stanza.starts_with('z'));
        assert!(sender.is_drained());
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_send_that_waits_for_bytes_ends_with_its_transport() {
    bounded(async {
        for stop_by_dropping in [true, false] {
            let (sender, transport) = full_sender();
            let mut waiting = std::pin::pin!(sender.send("z".to_owned()));
            assert!(
                tokio::time::timeout(Duration::from_secs(1), waiting.as_mut())
                    .await
                    .is_err()
            );
            let mut transport = Some(transport);
            if stop_by_dropping {
                transport.take();
            } else {
                sender.disconnect_backpressured_transport();
            }
            assert!(waiting.await.is_err());
        }
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn held_live_messages_wait_for_bytes_when_the_hold_ends() {
    bounded(async {
        let (sender, mut transport) = full_sender();
        let hold = sender.hold_live_messages();
        sender
            .try_send_durable("live".to_owned(), delivery())
            .unwrap();
        let mut release = std::pin::pin!(hold.release());
        assert!(
            tokio::time::timeout(Duration::from_secs(1), release.as_mut())
                .await
                .is_err(),
            "the message waits instead of closing a slow transport"
        );
        assert!(!sender.backpressure_disconnect().is_cancelled());
        take(&mut transport);
        release.await;
        let last = std::iter::from_fn(|| transport.try_recv().ok()).last();
        assert_eq!(last.unwrap().stanza, "live");
    })
    .await;
}
