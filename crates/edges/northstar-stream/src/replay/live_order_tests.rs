//! Live messages that arrive while the offline queue is replayed.

use super::*;
use crate::outbound::{DurableDelivery, OutboundItem, OutboundSender};
use northstar_session_application::replay::{
    AuthorizedReplayPage, ReplayDisposition, ReplayMessage, ReplayPolicyVersion,
};
use std::{collections::VecDeque, sync::Mutex};

/// Pages of offline messages, and what happens before each one is handed over.
pub(super) struct ReplayScript {
    /// How many times another connection still has the claims.
    pub(super) claimed_elsewhere: usize,
    pages: VecDeque<Vec<u128>>,
    pub(super) before_send: Box<dyn FnMut(u128) -> Result<bool> + Send>,
}

impl ReplayScript {
    pub(super) fn pages(
        pages: &[&[u128]],
        before_send: impl FnMut(u128) -> Result<bool> + Send + 'static,
    ) -> Self {
        Self {
            claimed_elsewhere: 0,
            pages: pages.iter().map(|page| page.to_vec()).collect(),
            before_send: Box::new(before_send),
        }
    }

    pub(super) fn next_page(&mut self, claim_token: Uuid) -> AuthorizedReplayClaim {
        if self.claimed_elsewhere > 0 {
            self.claimed_elsewhere -= 1;
            return AuthorizedReplayClaim::PendingClaims;
        }
        let Some(page) = self.pages.pop_front() else {
            return AuthorizedReplayClaim::Empty;
        };
        AuthorizedReplayClaim::Claimed(AuthorizedReplayPage {
            claim_token,
            policy_version: ReplayPolicyVersion("current".to_owned()),
            messages: page
                .into_iter()
                .map(|id| {
                    (
                        ReplayMessage {
                            id: Uuid::from_u128(id),
                            stanza: format!("<message id='{id}'/>"),
                        },
                        ReplayDisposition::Deliver,
                    )
                })
                .collect(),
        })
    }
}

struct Login {
    calls: Arc<Mutex<ReplayCalls>>,
    outbound: OutboundSender,
    transport: mpsc::Receiver<OutboundItem>,
}

impl Login {
    fn new(
        capacity: usize,
        pages: &[&[u128]],
        mut before_send: impl FnMut(&OutboundSender, u128) -> Result<bool> + Send + 'static,
    ) -> Self {
        let (queue, transport) = mpsc::channel(capacity);
        let outbound = OutboundSender::new(queue);
        let sender = outbound.clone();
        let calls = Arc::new(Mutex::new(ReplayCalls {
            script: Some(ReplayScript::pages(pages, move |id| {
                before_send(&sender, id)
            })),
            ..ReplayCalls::default()
        }));
        Self {
            calls,
            outbound,
            transport,
        }
    }

    fn service(&self) -> ReplayService<ReplayRepositoryFake> {
        ReplayService::new(ReplayRepositoryFake(self.calls.clone()), "example.test", 30)
    }

    fn target(&self) -> ReplayTarget {
        ReplayTarget::new(
            replay_route(Uuid::from_u128(901), "alice@example.test/Phone"),
            Arc::default(),
            Arc::new(|| true),
        )
    }

    fn replay(
        &self,
        target: ReplayTarget,
    ) -> impl std::future::Future<Output = ()> + Send + 'static {
        replay_newly_available_resource(
            self.service(),
            self.outbound.clone(),
            target,
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicU64::new(1)),
            1,
            Some(Utc::now()),
        )
    }

    fn queued(&mut self) -> Vec<u128> {
        std::iter::from_fn(|| self.transport.try_recv().ok())
            .map(|item| item.c2s_delivery().unwrap().message_id.as_u128())
            .collect()
    }
}

fn live(outbound: &OutboundSender, id: u128) {
    outbound
        .try_send_durable(
            format!("<message id='{id}'/>"),
            DurableDelivery {
                recipient_id: Uuid::from_u128(901),
                message_id: Uuid::from_u128(id),
                claim_id: None,
            },
        )
        .unwrap();
}

/// A test that waits for something that never comes must fail, not hang.
async fn bounded(test: impl std::future::Future<Output = ()>) {
    tokio::time::timeout(Duration::from_secs(30), test)
        .await
        .expect("the test waits for something that never comes");
}

/// The live message 100 + n arrives while the offline message n is prepared.
fn live_beside(outbound: &OutboundSender, id: u128) -> Result<bool> {
    live(outbound, 100 + id);
    Ok(true)
}

#[tokio::test]
async fn live_messages_follow_every_offline_message_of_each_replay() {
    bounded(async {
        for entry in ["login", "priority", "resume", "recovery"] {
            let mut login = Login::new(16, &[&[1, 2], &[3]], live_beside);
            let (service, outbound, target) =
                (login.service(), login.outbound.clone(), login.target());
            let available = Arc::new(AtomicBool::new(true));
            let epoch = Arc::new(AtomicU64::new(1));
            match entry {
                "login" => login.replay(target).await,
                "priority" => {
                    replay_newly_nonnegative_resource(
                        service,
                        outbound,
                        target,
                        available,
                        epoch,
                        1,
                        Utc::now(),
                    )
                    .await
                }
                "resume" => {
                    replay_resumed_offline(service, outbound, target, available, epoch, 1).await
                }
                "recovery" => assert!(
                    replay_after_cluster_reconciliation(
                        service,
                        outbound,
                        target,
                        available,
                        epoch,
                        1,
                        Utc::now(),
                    )
                    .await
                ),
                _ => unreachable!(),
            }
            assert_eq!(login.queued(), [1, 2, 3, 101, 102, 103], "{entry}");
            live(&login.outbound, 104);
            assert_eq!(login.queued(), [104], "{entry}: the hold must have ended");
        }
    })
    .await;
}

#[tokio::test]
async fn a_message_sent_before_the_replay_starts_waits_as_well() {
    bounded(async {
        let mut login = Login::new(16, &[&[1]], |_, _| Ok(true));
        let target = login
            .target()
            .with_live_hold(Some(login.outbound.hold_live_messages()));
        live(&login.outbound, 101);
        login.replay(target).await;
        assert_eq!(login.queued(), [1, 101]);
    })
    .await;
}

#[tokio::test]
async fn a_live_message_that_the_replay_also_claims_is_queued_once() {
    bounded(async {
        let mut login = Login::new(16, &[&[1, 2]], |outbound, id| {
            if id == 1 {
                // Stored before the cutoff and routed after the resource appeared.
                live(outbound, 2);
                live(outbound, 3);
            }
            Ok(true)
        });
        login.replay(login.target()).await;
        let queued: Vec<_> = std::iter::from_fn(|| login.transport.try_recv().ok())
            .map(|item| item.c2s_delivery().unwrap())
            .map(|delivery| (delivery.message_id.as_u128(), delivery.claim_id))
            .collect();
        let (_, page) = login.outbound.replay_record().take().pages[0];
        assert_eq!(queued, [(1, Some(page)), (2, Some(page)), (3, None)]);
    })
    .await;
}

#[tokio::test]
async fn a_failed_replay_releases_the_live_messages() {
    bounded(async {
        let mut login = Login::new(16, &[&[1, 2]], |outbound, id| {
            live(outbound, 100 + id);
            anyhow::ensure!(id == 1, "the database is gone");
            Ok(true)
        });
        login.replay(login.target()).await;
        assert_eq!(login.queued(), [1, 101, 102]);
        assert_eq!(
            login.calls.lock().unwrap().released_suffix,
            [Uuid::from_u128(2)]
        );
        live(&login.outbound, 103);
        assert_eq!(login.queued(), [103]);
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_replay_that_cannot_start_holds_live_messages_for_a_few_seconds_only() {
    bounded(async {
        let mut login = Login::new(16, &[&[1]], |_, _| Ok(true));
        login.calls.lock().unwrap().busy_remaining = usize::MAX;
        let replay = tokio::spawn(login.replay(login.target()));
        tokio::task::yield_now().await;
        live(&login.outbound, 101);
        live(&login.outbound, 102);
        tokio::time::sleep(Duration::from_millis(4_900)).await;
        assert!(login.queued().is_empty());
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(login.queued(), [101, 102]);
        live(&login.outbound, 103);
        assert_eq!(login.queued(), [103]);
        // The replay itself goes on and still delivers the older message.
        assert!(!replay.is_finished());
        login.calls.lock().unwrap().busy_remaining = 0;
        replay.await.unwrap();
        assert_eq!(login.queued(), [1]);
    })
    .await;
}

#[tokio::test]
async fn an_aborted_or_panicked_replay_releases_the_live_messages() {
    bounded(async {
        let mut login = Login::new(16, &[&[1]], |_, _| Ok(true));
        login.calls.lock().unwrap().busy_remaining = usize::MAX;
        let replay = tokio::spawn(login.replay(login.target()));
        tokio::task::yield_now().await;
        live(&login.outbound, 101);
        assert!(login.queued().is_empty());
        replay.abort();
        assert!(replay.await.unwrap_err().is_cancelled());
        assert_eq!(login.queued(), [101]);

        let mut login = Login::new(16, &[&[1]], |outbound, _| {
            live(outbound, 101);
            panic!("injected replay panic")
        });
        let replay = tokio::spawn(login.replay(login.target()));
        assert!(replay.await.unwrap_err().is_panic());
        assert_eq!(login.queued(), [101]);
    })
    .await;
}

#[tokio::test]
async fn a_replay_ends_with_its_connection_while_live_messages_wait() {
    bounded(async {
        // The queue is full, so the replay waits for room when the socket dies.
        let login = Login::new(1, &[&[1, 2]], |outbound, id| {
            if id == 1 {
                live(outbound, 101);
            }
            Ok(true)
        });
        let replay = tokio::spawn(login.replay(login.target()));
        while login.transport.is_empty() {
            tokio::task::yield_now().await;
        }
        let outbound = login.outbound.clone();
        drop(login.transport);
        tokio::time::timeout(Duration::from_secs(2), replay)
            .await
            .expect("nothing may wait for a closed transport")
            .unwrap();
        assert!(outbound
            .try_send("<presence/>".to_owned())
            .is_err_and(|error| matches!(error, mpsc::error::TrySendError::Closed(_))));
        // Message 2 went back to the spool, and the live message was never
        // acknowledged, so its row stays there too.
        assert_eq!(
            login.calls.lock().unwrap().released_suffix,
            [Uuid::from_u128(2)]
        );
    })
    .await;
}

#[tokio::test]
async fn beyond_the_limit_the_oldest_live_message_goes_out_early() {
    bounded(async {
        let mut login = Login::new(4, &[&[1]], |outbound, _| {
            for id in 101..=106 {
                live(outbound, id);
            }
            Ok(true)
        });
        let replay = tokio::spawn(login.replay(login.target()));
        let mut received = Vec::new();
        for _ in 0..7 {
            let item = tokio::time::timeout(Duration::from_secs(2), login.transport.recv())
                .await
                .expect("every message is delivered")
                .unwrap();
            received.push(item.c2s_delivery().unwrap().message_id.as_u128());
        }
        replay.await.unwrap();
        assert_eq!(received, [101, 102, 1, 103, 104, 105, 106]);
        assert!(!login.outbound.backpressure_disconnect().is_cancelled());
    })
    .await;
}

#[tokio::test]
async fn a_bind2_catch_up_holds_no_live_message() {
    bounded(async {
        let mut login = Login::new(16, &[&[1]], live_beside);
        replay_bind2_offline(login.service(), login.outbound.clone(), login.target()).await;
        assert_eq!(login.queued(), [101, 1]);
    })
    .await;
}

/// The connection before this one still has the messages when the client is
/// back, and gives them up a moment later.
#[tokio::test(start_paused = true)]
async fn messages_that_the_last_connection_gives_up_late_still_arrive() {
    for entry in ["login", "resume"] {
        for (refusals, expected) in [(1, vec![1, 2]), (4, vec![1, 2]), (5, vec![])] {
            bounded(async {
                let mut login = Login::new(16, &[&[1, 2]], |_, _| Ok(true));
                login
                    .calls
                    .lock()
                    .unwrap()
                    .script
                    .as_mut()
                    .unwrap()
                    .claimed_elsewhere = refusals;
                let started = tokio::time::Instant::now();
                match entry {
                    "login" => login.replay(login.target()).await,
                    _ => {
                        replay_resumed_offline(
                            login.service(),
                            login.outbound.clone(),
                            login.target(),
                            Arc::new(AtomicBool::new(true)),
                            Arc::new(AtomicU64::new(1)),
                            1,
                        )
                        .await
                    }
                }
                assert_eq!(login.queued(), expected, "{entry}, {refusals}");
                assert!(started.elapsed() < Duration::from_secs(11), "{entry}");
                let calls = login.calls.lock().unwrap();
                assert_eq!(calls.releases, calls.acquisitions.len(), "{entry}");
            })
            .await;
        }
    }
}

/// A client that has left does not take the messages of its successor.
#[tokio::test(start_paused = true)]
async fn a_connection_that_ends_stops_waiting_for_claims() {
    bounded(async {
        let mut login = Login::new(16, &[&[1]], |_, _| Ok(true));
        login
            .calls
            .lock()
            .unwrap()
            .script
            .as_mut()
            .unwrap()
            .claimed_elsewhere = 1;
        let replay = login.replay(login.target());
        let leave = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            login.outbound.disconnect_backpressured_transport();
        };
        tokio::join!(replay, leave);
        assert!(login.queued().is_empty());
        assert_eq!(login.calls.lock().unwrap().acquisitions.len(), 1);
    })
    .await;
}

/// The connection ends while its queue is full: what the replay still holds is
/// on record, so that the next connection need not wait until it expires.
#[tokio::test(start_paused = true)]
async fn a_stopped_replay_leaves_a_record_of_its_lease_and_claims() {
    bounded(async {
        let mut login = Login::new(2, &[&[1, 2, 3, 4]], |_, _| Ok(true));
        let replay = login.replay(login.target());
        assert!(tokio::time::timeout(Duration::from_secs(1), replay)
            .await
            .is_err());
        assert_eq!(login.queued(), [1, 2]);
        let left = login.outbound.replay_record().take();
        let [lease] = &left.leases[..] else {
            panic!("one replay holds one lease");
        };
        assert_eq!(lease.recipient_id, Uuid::from_u128(901));
        assert_eq!(lease.resource, "Phone");
        assert_eq!(left.pages.len(), 1);

        // One that comes to its end has given up its lease. The messages that
        // the transport has not taken yet still have the claim of their page.
        let mut login = Login::new(2, &[&[1, 2]], |_, _| Ok(true));
        login.replay(login.target()).await;
        let claim = login.transport.try_recv().unwrap().c2s_delivery().unwrap();
        let left = login.outbound.replay_record().take();
        assert_eq!(left.leases, []);
        assert_eq!(left.pages[0], (claim.recipient_id, claim.claim_id.unwrap()));
    })
    .await;
}
