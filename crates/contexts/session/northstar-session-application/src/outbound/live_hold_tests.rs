use super::super::{DurableDelivery, OutboundItem, OutboundSender, RouteEnqueue, RouteSendError};
use super::*;

/// A test that waits for something that never comes must fail, not hang.
async fn bounded(test: impl std::future::Future<Output = ()>) {
    tokio::time::timeout(Duration::from_secs(30), test)
        .await
        .expect("the test waits for something that never comes");
}

fn channel(capacity: usize) -> (OutboundSender, mpsc::Receiver<OutboundItem>) {
    let (queue, transport) = mpsc::channel(capacity);
    (OutboundSender::new(queue), transport)
}

fn delivery(id: u128, claim: Option<u128>) -> DurableDelivery {
    DurableDelivery {
        recipient_id: Uuid::from_u128(900),
        message_id: Uuid::from_u128(id),
        claim_id: claim.map(Uuid::from_u128),
    }
}

fn live(sender: &OutboundSender, id: u128) -> bool {
    sender
        .try_send_durable(format!("live-{id}"), delivery(id, None))
        .is_ok()
}

async fn replay(sender: &OutboundSender, id: u128) {
    assert!(sender
        .send_durable_if_current(format!("replay-{id}"), delivery(id, Some(77)), || true)
        .await
        .unwrap());
}

fn queued(transport: &mut mpsc::Receiver<OutboundItem>) -> Vec<String> {
    std::iter::from_fn(|| transport.try_recv().ok())
        .map(|item| item.stanza)
        .collect()
}

#[tokio::test]
async fn live_messages_follow_the_replay_and_nothing_else_waits() {
    bounded(async {
        let (sender, mut transport) = channel(16);
        let hold = sender.hold_live_messages();
        assert!(live(&sender.clone(), 8));
        sender.try_send("<presence/>".to_owned()).unwrap();
        assert!(live(&sender, 9));
        sender.send("<iq/>".to_owned()).await.unwrap();
        replay(&sender, 1).await;
        replay(&sender, 2).await;
        assert_eq!(
            queued(&mut transport),
            ["<presence/>", "<iq/>", "replay-1", "replay-2"]
        );
        assert!(!sender.is_drained(), "two accepted messages still wait");

        hold.release().await;
        assert!(live(&sender, 10), "after the hold nothing waits");
        let delivered: Vec<_> = std::iter::from_fn(|| transport.try_recv().ok()).collect();
        assert_eq!(
            delivered
                .iter()
                .map(|item| item.c2s_delivery().unwrap())
                .collect::<Vec<_>>(),
            [8, 9, 10].map(|id| delivery(id, None)),
            "the durable source is unchanged"
        );
        drop(hold);
        assert!(sender.is_drained());
    })
    .await;
}

#[tokio::test]
async fn a_message_that_the_replay_handed_over_is_not_sent_again() {
    bounded(async {
        let (sender, mut transport) = channel(16);
        let hold = sender.hold_live_messages();
        assert!(live(&sender, 1));
        replay(&sender, 1).await;
        // The sender's own route attempt may also come after the replay.
        replay(&sender, 2).await;
        assert!(live(&sender, 2));
        assert!(live(&sender, 3));
        hold.release().await;
        assert_eq!(queued(&mut transport), ["replay-1", "replay-2", "live-3"]);
    })
    .await;
}

#[tokio::test]
async fn the_last_of_several_holds_releases_the_messages() {
    bounded(async {
        let (sender, mut transport) = channel(16);
        let first = sender.hold_live_messages();
        let second = sender.hold_live_messages();
        assert!(live(&sender, 1));
        first.release().await;
        first.release().await;
        drop(first);
        assert!(queued(&mut transport).is_empty());
        second.release().await;
        assert_eq!(queued(&mut transport), ["live-1"]);
    })
    .await;
}

#[tokio::test]
async fn a_dropped_hold_releases_the_messages_in_order() {
    bounded(async {
        let (sender, mut transport) = channel(16);
        let hold = sender.hold_live_messages();
        for id in 1..=3 {
            assert!(live(&sender, id));
        }
        drop(hold);
        assert_eq!(queued(&mut transport), ["live-1", "live-2", "live-3"]);
        assert!(live(&sender, 4));
        assert_eq!(queued(&mut transport), ["live-4"]);
    })
    .await;
}

#[tokio::test]
async fn a_dropped_hold_leaves_no_gap_when_the_queue_is_full() {
    bounded(async {
        let (sender, mut transport) = channel(2);
        let hold = sender.hold_live_messages();
        assert!(live(&sender, 1));
        assert!(live(&sender, 2));
        sender.try_send("<presence/>".to_owned()).unwrap();
        drop(hold);
        assert!(
            sender.backpressure_disconnect().is_cancelled(),
            "a refused durable message closes the transport, its row stays"
        );
        assert_eq!(queued(&mut transport), ["<presence/>", "live-1"]);
        assert!(!live(&sender, 3));
    })
    .await;
}

#[tokio::test]
async fn at_the_limit_the_oldest_message_goes_out_first() {
    bounded(async {
        let (sender, mut transport) = channel(3);
        let hold = sender.hold_live_messages();
        for id in 1..=5 {
            assert!(live(&sender, id));
        }
        assert_eq!(queued(&mut transport), ["live-1", "live-2"]);
        // Only a full queue refuses, with the exact item, as without a hold.
        for _ in 0..3 {
            sender.try_send("<presence/>".to_owned()).unwrap();
        }
        let refused = sender.try_send_route_item(RouteEnqueue::unobserved(OutboundItem::durable(
            "live-6".to_owned(),
            delivery(6, None),
        )));
        assert!(matches!(
            refused,
            Err(RouteSendError::Full(item)) if item.stanza == "live-6"
        ));
        assert!(sender.backpressure_disconnect().is_cancelled());
        drop(hold);
    })
    .await;
}

#[tokio::test]
async fn waiting_messages_are_bounded_in_bytes() {
    bounded(async {
        let (sender, mut transport) = channel(16);
        let hold = sender.hold_live_messages();
        let send = |id: u128, bytes: usize| {
            sender
                .try_send_durable(id.to_string().repeat(bytes), delivery(id, None))
                .unwrap();
        };
        send(1, MAX_WAITING_BYTES / 2);
        send(2, MAX_WAITING_BYTES / 2);
        assert!(queued(&mut transport).is_empty());
        send(3, 1);
        assert_eq!(transport.try_recv().unwrap().stanza.as_bytes()[0], b'1');
        // A message that may never wait follows the older ones at once.
        send(4, MAX_WAITING_BYTES + 1);
        let order: Vec<_> = queued(&mut transport)
            .iter()
            .map(|stanza| stanza.as_bytes()[0])
            .collect();
        assert_eq!(order, *b"234");
        hold.release().await;
        assert!(queued(&mut transport).is_empty());
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_release_waits_for_a_slow_transport_and_can_be_cancelled() {
    bounded(async {
        let (sender, mut transport) = channel(1);
        let hold = sender.hold_live_messages();
        assert!(live(&sender, 1));
        sender.try_send("<presence/>".to_owned()).unwrap();
        for _ in 0..2 {
            tokio::time::timeout(Duration::from_secs(2), hold.release())
                .await
                .expect_err("the queue is full");
            assert!(!sender.backpressure_disconnect().is_cancelled());
        }
        let read = async {
            let mut stanzas = Vec::new();
            for _ in 0..3 {
                stanzas.push(transport.recv().await.unwrap().stanza);
                if stanzas.len() == 1 {
                    // This one arrives while the older one takes its place.
                    assert!(live(&sender, 2));
                }
            }
            stanzas
        };
        let (stanzas, ()) = tokio::join!(read, hold.release());
        assert_eq!(stanzas, ["<presence/>", "live-1", "live-2"]);
    })
    .await;
}

#[tokio::test]
async fn a_release_ends_with_its_transport() {
    bounded(async {
        let (sender, transport) = channel(1);
        let hold = sender.hold_live_messages();
        assert!(live(&sender, 1));
        drop(transport);
        hold.release().await;
        drop(hold);
        assert!(!live(&sender, 2));

        let (sender, _transport) = channel(1);
        let hold = sender.hold_live_messages();
        assert!(live(&sender, 1));
        sender.try_send("<presence/>".to_owned()).unwrap();
        sender.disconnect_backpressured_transport();
        hold.release().await;
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn after_its_time_a_hold_that_nobody_ended_keeps_nothing() {
    bounded(async {
        let (sender, mut transport) = channel(16);
        let hold = sender.hold_live_messages();
        assert!(live(&sender, 1));
        tokio::time::advance(LIMIT - Duration::from_millis(1)).await;
        assert!(live(&sender, 2));
        assert!(queued(&mut transport).is_empty());
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(live(&sender, 3));
        assert_eq!(queued(&mut transport), ["live-1", "live-2", "live-3"]);
        drop(hold);
    })
    .await;
}
