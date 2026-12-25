//! Which resource gets a message that was stored a moment before it came.

use super::*;
use crate::local_routes::session::{test_online_session, OnlineSession};
use crate::outbound::OutboundItem;
use dashmap::DashMap;
use northstar_session_application::post_actions::PostActionTelemetry;
use northstar_telemetry::metrics::Metrics;

const ACCOUNT: Uuid = Uuid::from_u128(901);
const PHONE: &str = "alice@example.test/Phone";

struct Node {
    sessions: Arc<DashMap<String, OnlineSession>>,
    metrics: Metrics,
    calls: Arc<std::sync::Mutex<ReplayCalls>>,
}

impl Node {
    fn new() -> Self {
        Self {
            sessions: Arc::default(),
            metrics: Metrics::default(),
            calls: Arc::new(std::sync::Mutex::new(ReplayCalls {
                script: Some(live_order::ReplayScript::pages(&[&[7]], |_| Ok(true))),
                ..ReplayCalls::default()
            })),
        }
    }

    fn telemetry(&self) -> PostActionTelemetry<'_> {
        PostActionTelemetry::new(
            &self.metrics.post_action_tasks_started_total,
            &self.metrics.post_action_tasks_completed_total,
            &self.metrics.post_action_tasks_panicked_total,
            &self.metrics.post_action_tasks_aborted_total,
            &self.metrics.post_action_capacity_rejections_total,
        )
    }

    /// A connected resource that has sent its first presence.
    fn connect(&self, full_jid: &str, priority: i16) -> mpsc::Receiver<OutboundItem> {
        let resource = full_jid.rsplit('/').next().unwrap();
        let (session, transport) = test_online_session(ACCOUNT, 1, Uuid::new_v4(), resource, 4);
        session.available.store(true, Ordering::Release);
        session.priority.store(priority, Ordering::Release);
        session.post_actions.start(&self.telemetry());
        self.sessions.insert(full_jid.to_owned(), session);
        transport
    }

    fn service(&self) -> ReplayService<ReplayRepositoryFake> {
        ReplayService::new(ReplayRepositoryFake(self.calls.clone()), "example.test", 30)
    }

    fn offer(&self, recipient_id: Uuid, to: &str) -> bool {
        StoredMessageOffer {
            sessions: &self.sessions,
            replay: &self.service(),
            telemetry: self.telemetry(),
        }
        .offer(recipient_id, to)
    }

    /// One look of the watch, when the queue has a message for the candidates
    /// at `waiting`. Returns the candidates with the least age of a message.
    async fn watch(&self, waiting: &[usize]) -> Vec<(String, u64)> {
        self.calls.lock().unwrap().waiting = waiting.to_vec();
        let offered = offer_waiting_messages(&StoredMessageOffer {
            sessions: &self.sessions,
            replay: &self.service(),
            telemetry: self.telemetry(),
        })
        .await
        .unwrap();
        assert_eq!(offered, usize::from(!waiting.is_empty()));
        let searches = std::mem::take(&mut self.calls.lock().unwrap().waiting_searches);
        searches
            .into_iter()
            .flatten()
            .map(|candidate| (candidate.resource, candidate.stored_before.as_secs()))
            .collect()
    }
}

async fn received(transport: &mut mpsc::Receiver<OutboundItem>) -> u128 {
    tokio::time::timeout(Duration::from_secs(30), transport.recv())
        .await
        .expect("the stored message never came")
        .unwrap()
        .c2s_delivery()
        .unwrap()
        .message_id
        .as_u128()
}

#[tokio::test]
async fn a_resource_that_came_during_the_commit_gets_the_stored_message() {
    for (to, tablet) in [
        ("alice@example.test", 1),
        // The address names the resource, whatever its priority.
        (PHONE, 9),
        // The named resource is gone, so the best one counts.
        ("alice@example.test/Laptop", 1),
    ] {
        let node = Node::new();
        let mut phone = node.connect(PHONE, 5);
        let mut other = node.connect("alice@example.test/Tablet", tablet);
        assert!(node.offer(ACCOUNT, to), "{to}");
        assert_eq!(received(&mut phone).await, 7, "{to}");
        assert!(other.try_recv().is_err(), "{to}");
    }
}

#[tokio::test]
async fn a_message_stays_stored_while_no_resource_takes_offline_messages() {
    type Change = fn(&OnlineSession);
    let changes: [(&str, Change); 6] = [
        ("no presence yet", |session| {
            session.available.store(false, Ordering::Release)
        }),
        ("negative priority", |session| {
            session.priority.store(-1, Ordering::Release)
        }),
        ("binding", |session| {
            session.routable.store(false, Ordering::Release)
        }),
        ("closing", |session| {
            session.lifecycle.store(1, Ordering::Release)
        }),
        ("disconnected", |session| session.disconnect.cancel()),
        ("too slow", |session| {
            session.sender.disconnect_backpressured_transport()
        }),
    ];
    for (label, change) in changes {
        let node = Node::new();
        let _phone = node.connect(PHONE, 5);
        change(node.sessions.get(PHONE).unwrap().value());
        assert!(!node.offer(ACCOUNT, "alice@example.test"), "{label}");
        assert!(
            node.calls.lock().unwrap().acquisitions.is_empty(),
            "{label}"
        );
    }
    let node = Node::new();
    let _phone = node.connect(PHONE, 5);
    assert!(!node.offer(Uuid::from_u128(902), "bob@example.test"));
}

#[tokio::test]
async fn a_new_presence_ends_the_offer_and_replays_by_itself() {
    let node = Node::new();
    let mut phone = node.connect(PHONE, 5);
    assert!(node.offer(ACCOUNT, PHONE));
    // The task has not run yet. The client goes away and comes back.
    let session = node.sessions.get(PHONE).unwrap().value().clone();
    session
        .availability_generation
        .fetch_add(2, Ordering::AcqRel);
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(phone.try_recv().is_err());
    assert_eq!(node.calls.lock().unwrap().page_claims, 0);
}

#[tokio::test]
async fn a_busy_resource_leaves_the_message_to_the_next_one() {
    let node = Node::new();
    let _tablet = node.connect("alice@example.test/Tablet", 9);
    let mut phone = node.connect(PHONE, 1);
    let tablet = node.sessions.get("alice@example.test/Tablet").unwrap();
    while tablet
        .post_actions
        .defer("busy", std::future::pending(), &node.telemetry())
        .is_ok()
    {}
    drop(tablet);
    assert!(node.offer(ACCOUNT, "alice@example.test"));
    assert_eq!(received(&mut phone).await, 7);
}

#[tokio::test]
async fn live_messages_wait_behind_a_stored_one_from_the_offer_on() {
    let node = Node::new();
    let mut phone = node.connect(PHONE, 5);
    assert!(node.offer(ACCOUNT, PHONE));
    let sender = node.sessions.get(PHONE).unwrap().sender.clone();
    sender
        .try_send_durable(
            "<message/>".to_owned(),
            crate::outbound::DurableDelivery {
                recipient_id: ACCOUNT,
                message_id: Uuid::from_u128(8),
                claim_id: None,
            },
        )
        .unwrap();
    assert_eq!(received(&mut phone).await, 7);
    assert_eq!(received(&mut phone).await, 8);
}

#[tokio::test(start_paused = true)]
async fn the_watch_finds_messages_that_came_back_to_the_queue() {
    let node = Node::new();
    let mut phone = node.connect(PHONE, 5);
    let mut tablet = node.connect("alice@example.test/Tablet", 9);
    let session = |name| {
        node.sessions
            .get(&format!("alice@example.test/{name}"))
            .unwrap()
            .value()
            .clone()
    };
    session("Tablet").carbons.store(true, Ordering::Release);
    let entry = |name: &str, age| (name.to_owned(), age);

    // The best resource comes first. Nothing waits, nothing is replayed.
    assert_eq!(
        node.watch(&[]).await,
        [entry("Tablet", 30), entry("Phone", 30)]
    );
    assert!(node.calls.lock().unwrap().acquisitions.is_empty());

    // A resource with carbons has a copy of what came since it is there.
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(
        node.watch(&[]).await,
        [entry("Tablet", 60), entry("Phone", 30)]
    );
    // A new presence begins anew: it may follow a time without messages.
    session("Tablet").available_since.begin();
    assert_eq!(
        node.watch(&[]).await,
        [entry("Tablet", 30), entry("Phone", 30)]
    );

    // Both could have it: one replay serves the account.
    let both = async {
        tokio::time::advance(Duration::from_secs(60)).await;
        node.watch(&[1]).await
    };
    assert_eq!(both.await, [entry("Tablet", 60), entry("Phone", 30)]);
    assert_eq!(received(&mut phone).await, 7);
    assert!(tablet.try_recv().is_err());
    // It brings only what the search was for: the rest may have been copied.
    assert_eq!(
        node.calls.lock().unwrap().waiting_cutoffs,
        [waiting_cutoff()]
    );

    // What a transport has not taken yet may be the waiting message.
    session("Phone")
        .sender
        .try_send("<iq/>".to_owned())
        .unwrap();
    assert_eq!(node.watch(&[]).await, [entry("Tablet", 60)]);
}
