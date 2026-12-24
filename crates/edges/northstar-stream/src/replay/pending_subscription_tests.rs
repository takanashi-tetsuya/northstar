use super::*;
use crate::local_routes::{
    pending_subscription::{
        deliver_pending_subscription, LiveSubscription, PendingSubscriptionKey,
    },
    session::{test_online_session, OnlineSession},
};
use crate::outbound::OutboundItem;
use northstar_session_application::replay::{
    pending_presence::PendingPresenceRepository, PendingPresenceCursor, PendingPresencePage,
    PendingPresenceReplay,
};
use std::{future::Future, sync::Mutex, task::Poll};

impl PendingPresenceRepository for ReplayRepositoryFake {
    async fn pending_presence_page(
        &self,
        _: PendingPresenceAuthority<'_>,
        _: Option<&PendingPresenceCursor>,
        _: &str,
    ) -> Result<PendingPresencePage> {
        assert!(
            self.0.lock().unwrap().script.is_some(),
            "unexpected pending presence page"
        );
        Ok(PendingPresencePage {
            items: Vec::new(),
            next_cursor: None,
            complete: true,
        })
    }

    async fn pending_presence_is_current(
        &self,
        _: PendingPresenceAuthority<'_>,
        _: &PendingPresenceReplay,
        _: &str,
    ) -> Result<bool> {
        self.0.lock().unwrap().pending_rechecks += 1;
        Ok(true)
    }
}

fn pending_request() -> PendingPresenceReplay {
    PendingPresenceReplay {
        requester: "bob@example.test".to_owned(),
        requester_auth_generation: Some(northstar_session_application::AuthGeneration::new(0)),
        stanza: None,
        cursor: PendingPresenceCursor {
            created_at: Utc::now(),
            source: 0,
            key: Uuid::from_u128(17).to_string(),
        },
    }
}

fn resource(
    name: &str,
    current: Arc<Mutex<Uuid>>,
) -> (
    OnlineSession,
    ReplayTarget,
    AvailabilityFence,
    mpsc::Receiver<OutboundItem>,
) {
    let route = replay_route(Uuid::from_u128(901), &format!("alice@example.test/{name}"));
    let (session, receiver) =
        test_online_session(route.recipient_id, 0, route.connection_id, name, 1);
    session.available.store(true, Ordering::Release);
    session.availability_generation.store(1, Ordering::Release);
    let availability = AvailabilityFence {
        available: session.available.clone(),
        generation: session.availability_generation.clone(),
        expected_generation: 1,
    };
    let connection = route.connection_id;
    *current.lock().unwrap() = connection;
    let mut target = ReplayTarget::new(
        route,
        Arc::default(),
        Arc::new(move || *current.lock().unwrap() == connection),
    );
    target.pending_route = Some(session.clone());
    (session, target, availability, receiver)
}

#[tokio::test]
async fn saturated_pending_handoff_rejects_a_replaced_connection() {
    let current = Arc::new(Mutex::new(Uuid::nil()));
    let (session, target, availability, mut receiver) = resource("Phone", current.clone());
    session.sender.try_send("queued".to_owned()).unwrap();
    let repository = ReplayRepositoryFake(Arc::default());
    let service = ReplayService::new(repository.clone(), "example.test", 30);
    let pending = pending_request();
    let mut replay = std::pin::pin!(handoff_pending(
        &service,
        &session.sender,
        &target,
        &availability,
        &None,
        &pending,
        "subscribe".to_owned(),
    ));
    std::future::poll_fn(|cx| {
        assert!(replay.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert_eq!(repository.0.lock().unwrap().pending_rechecks, 0);
    let (_replacement, _, _, mut replacement_receiver) = resource("Phone", current);
    assert_eq!(receiver.try_recv().unwrap().stanza, "queued");
    replay.await.unwrap();
    assert_eq!(repository.0.lock().unwrap().pending_rechecks, 0);
    assert_eq!(
        receiver.try_recv().unwrap_err(),
        mpsc::error::TryRecvError::Empty
    );
    assert_eq!(
        replacement_receiver.try_recv().unwrap_err(),
        mpsc::error::TryRecvError::Empty,
    );
}

#[tokio::test]
async fn live_then_replay_delivers_each_request_once_per_resource_epoch() {
    let (phone, phone_target, phone_epoch, mut phone_queue) = resource("Phone", Arc::default());
    let (desk, desk_target, desk_epoch, mut desk_queue) = resource("Desk", Arc::default());
    let pending = pending_request();
    let service = ReplayService::new(ReplayRepositoryFake(Arc::default()), "example.test", 30);
    let key = PendingSubscriptionKey::local(
        Uuid::from_u128(17),
        pending.cursor.created_at.timestamp_micros(),
    );
    assert!(deliver_pending_subscription(
        &phone,
        1,
        key.clone(),
        LiveSubscription::Untracked,
        || { phone.sender.try_send("live".to_owned()).is_ok() }
    ));
    assert_eq!(phone_queue.try_recv().unwrap().stanza, "live");
    handoff_pending(
        &service,
        &phone.sender,
        &phone_target,
        &phone_epoch,
        &None,
        &pending,
        "replay".to_owned(),
    )
    .await
    .unwrap();
    assert!(phone_queue.try_recv().is_err());

    handoff_pending(
        &service,
        &desk.sender,
        &desk_target,
        &desk_epoch,
        &None,
        &pending,
        "replay".to_owned(),
    )
    .await
    .unwrap();
    assert_eq!(desk_queue.try_recv().unwrap().stanza, "replay");
    assert!(!deliver_pending_subscription(
        &desk,
        1,
        key.clone(),
        LiveSubscription::Untracked,
        || { panic!("replay already delivered this request") }
    ));
    assert!(desk_queue.try_recv().is_err());

    let replacement = PendingSubscriptionKey::local(
        Uuid::from_u128(17),
        pending.cursor.created_at.timestamp_micros() + 1,
    );
    assert!(deliver_pending_subscription(
        &phone,
        1,
        replacement,
        LiveSubscription::Untracked,
        || { phone.sender.try_send("new request".to_owned()).is_ok() }
    ));
    assert_eq!(phone_queue.try_recv().unwrap().stanza, "new request");

    phone.availability_generation.store(3, Ordering::Release);
    assert!(deliver_pending_subscription(
        &phone,
        3,
        key,
        LiveSubscription::Untracked,
        || { phone.sender.try_send("new epoch".to_owned()).is_ok() }
    ));
    assert_eq!(phone_queue.try_recv().unwrap().stanza, "new epoch");
}

#[test]
fn a_live_key_names_the_requester_and_the_request_id() {
    use crate::local_routes::pending_subscription::LiveSubscriptionKey;
    let with_id = LiveSubscriptionKey::from_request(
        "<presence xmlns='jabber:client' from='Alice@Example.test' to='bob@example.test/phone' \
         type='subscribe' id='r1'/>",
    )
    .unwrap();
    assert_eq!(
        Some(with_id),
        LiveSubscriptionKey::new("alice@example.test", Some("r1"))
    );
    assert!(LiveSubscriptionKey::from_request(
        "<presence xmlns='jabber:client' from='alice@example.test' type='subscribed'/>"
    )
    .is_none());
    assert!(LiveSubscriptionKey::from_request("<message from='alice@example.test'/>").is_none());
}

#[test]
fn a_replay_skips_what_arrived_live_but_a_live_path_never_skips() {
    use crate::local_routes::pending_subscription::{
        deliver_live_subscription_request, LiveSubscriptionKey,
    };
    let (phone, _, _, mut phone_queue) = resource("Phone", Arc::default());
    let request =
        "<presence xmlns='jabber:client' from='alice@example.test' type='subscribe' id='r1'/>";
    let live = LiveSubscriptionKey::from_request(request).unwrap();
    assert!(deliver_live_subscription_request(
        &phone,
        1,
        live.clone(),
        || { phone.sender.try_send("cluster live".to_owned()).is_ok() }
    ));
    assert_eq!(phone_queue.try_recv().unwrap().stanza, "cluster live");
    let key = PendingSubscriptionKey::local(Uuid::from_u128(17), 1);
    assert!(!deliver_pending_subscription(
        &phone,
        1,
        key.clone(),
        LiveSubscription::replay(request),
        || panic!("the replay must skip a request that arrived live")
    ));
    // A new request that reuses the id still goes out on a live path.
    let again = PendingSubscriptionKey::local(Uuid::from_u128(17), 2);
    assert!(deliver_pending_subscription(
        &phone,
        1,
        again,
        LiveSubscription::record(request),
        || phone.sender.try_send("second live".to_owned()).is_ok()
    ));
    assert_eq!(phone_queue.try_recv().unwrap().stanza, "second live");
    assert!(deliver_live_subscription_request(&phone, 1, live, || {
        phone.sender.try_send("third live".to_owned()).is_ok()
    }));
    assert_eq!(phone_queue.try_recv().unwrap().stanza, "third live");
    // A new availability epoch forgets the live keys.
    phone.availability_generation.store(2, Ordering::Release);
    assert!(deliver_pending_subscription(
        &phone,
        2,
        key,
        LiveSubscription::replay(request),
        || phone.sender.try_send("next epoch".to_owned()).is_ok()
    ));
    assert_eq!(phone_queue.try_recv().unwrap().stanza, "next epoch");
}

#[test]
fn an_unchanged_backlog_is_reconciled_once_per_epoch() {
    let (phone, _, _, _) = resource("Phone", Arc::default());
    let deliveries = &phone.pending_subscription_delivery;
    assert!(deliveries.begin_reconcile(1, (1, 10)));
    assert!(!deliveries.begin_reconcile(1, (1, 10)));
    assert!(deliveries.begin_reconcile(1, (2, 20)));
    assert!(deliveries.begin_reconcile(2, (2, 20)));
}
