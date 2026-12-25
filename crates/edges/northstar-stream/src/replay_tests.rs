use super::*;
use northstar_session_application::replay::ReplayPageOutcome;
use northstar_session_postgres::replay_repository::ReplayServiceTestFixture;
use northstar_time::Utc;
use std::sync::atomic::Ordering;
use tokio::sync::mpsc;

fn replay_route(recipient_id: Uuid, jid: &str) -> ReplayRoute {
    ReplayRoute {
        recipient_id,
        auth_generation: northstar_session_application::AuthGeneration::new(0),
        connection_id: Uuid::new_v4(),
        full_jid: jid.to_owned(),
    }
}

#[test]
fn recovery_account_lock_is_shorter_than_revocation_budget() {
    assert!(RECOVERY_AUTHORITY_HOLD_TIMEOUT <= Duration::from_secs(1));
}

#[tokio::test]
async fn elapsed_recovery_deadline_never_schedules_another_retry() {
    let (sender, _receiver) = mpsc::channel(1);
    let outbound = crate::outbound::OutboundSender::new(sender);
    let busy = ReplayBusyUntil {
        expires_at: Utc::now() + northstar_time::Duration::seconds(30),
        retry_after: Duration::from_secs(30),
    };
    let elapsed = tokio::time::Instant::now()
        .checked_sub(Duration::from_millis(1))
        .expect("a one-millisecond monotonic subtraction is representable");

    assert!(!wait_for_replay_retry(&busy, &outbound, &|| true, elapsed).await);
}

#[tokio::test]
async fn already_invalid_availability_fence_cancels_without_waiting() {
    let (sender, _receiver) = mpsc::channel(1);
    let outbound = crate::outbound::OutboundSender::new(sender);
    let available = Arc::new(AtomicBool::new(true));
    let generation = Arc::new(AtomicU64::new(12));
    let availability = AvailabilityFence {
        available,
        generation,
        expected_generation: 11,
    };
    let busy = ReplayBusyUntil {
        expires_at: Utc::now() + northstar_time::Duration::seconds(30),
        retry_after: Duration::from_secs(30),
    };

    assert!(
        !wait_for_replay_retry(
            &busy,
            &outbound,
            &|| availability.current(),
            tokio::time::Instant::now() + Duration::from_secs(30),
        )
        .await
    );
}

#[tokio::test]
async fn availability_generation_change_cancels_busy_wait() {
    let (sender, _receiver) = mpsc::channel(1);
    let outbound = crate::outbound::OutboundSender::new(sender);
    let available = Arc::new(AtomicBool::new(true));
    let generation = Arc::new(AtomicU64::new(7));
    let availability = AvailabilityFence {
        available,
        generation: Arc::clone(&generation),
        expected_generation: 7,
    };
    let busy = ReplayBusyUntil {
        expires_at: Utc::now() + northstar_time::Duration::seconds(30),
        retry_after: Duration::from_secs(30),
    };

    let current = || availability.current();
    let wait = wait_for_replay_retry(
        &busy,
        &outbound,
        &current,
        tokio::time::Instant::now() + Duration::from_secs(2),
    );
    let invalidate = async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        generation.store(8, Ordering::Release);
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(wait, invalidate)
    })
    .await
    .expect("availability changes must cancel a busy replay wait promptly");

    assert!(!result);
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn busy_resource_lease_retries_without_second_availability_transition() {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("set TEST_DATABASE_URL to an isolated PostgreSQL database");
    let (service, recipient, full_jid, message_id) =
        ReplayService::busy_retry_test_fixture(&url).await.unwrap();
    let route = replay_route(recipient, &full_jid);
    let stale_session = match service.start(route.clone(), None).await.unwrap() {
        ReplayStartOutcome::Acquired(session) => session,
        ReplayStartOutcome::BusyUntil(_) => panic!("initial replay lease must be available"),
    };
    let (sender, _receiver) = mpsc::channel(1);
    let outbound = crate::outbound::OutboundSender::new(sender);
    let available = Arc::new(AtomicBool::new(true));
    let generation = Arc::new(AtomicU64::new(11));
    let availability = AvailabilityFence {
        available,
        generation,
        expected_generation: 11,
    };

    // The current resource starts while an unexpired lease from its previous
    // replay task still exists. Releasing that stale lease must wake the same
    // availability task; no second presence/generation transition is needed.
    let current = || availability.current();
    let retrying = acquire_replay_session(
        &service,
        &outbound,
        &route,
        None,
        &current,
        tokio::time::Instant::now() + Duration::from_secs(3),
    );
    let release_stale = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(service.finish(&stale_session).await.unwrap());
    };
    let (session, ()) = tokio::time::timeout(Duration::from_secs(4), async {
        tokio::join!(retrying, release_stale)
    })
    .await
    .expect("busy replay must retry within its bounded recovery window");
    let session = session
        .unwrap()
        .expect("unchanged availability must acquire after stale lease release");

    let page = match service.claim_page(&session, None, false).await.unwrap() {
        ReplayPageOutcome::Claimed(page) => page,
        other => panic!("expected resource-affine replay page, got {other:?}"),
    };
    assert_eq!(
        page.messages
            .iter()
            .map(|message| message.id)
            .collect::<Vec<_>>(),
        vec![message_id]
    );
    service
        .release_unsent(
            &session,
            page.claim_token,
            &page
                .messages
                .iter()
                .map(|message| message.id)
                .collect::<Vec<_>>(),
        )
        .await
        .unwrap();
    assert!(service.finish(&session).await.unwrap());
    service.remove_test_recipient(recipient).await.unwrap();
}

#[derive(Default)]
struct ReplayCalls {
    busy_remaining: usize,
    acquisitions: Vec<tokio::time::Instant>,
    page_claims: usize,
    releases: usize,
    authority_cut: Option<authority::AuthorityCut>,
    released_suffix: Vec<Uuid>,
    pending_rechecks: usize,
    script: Option<live_order::ReplayScript>,
    /// The candidates of each search for waiting messages, and its answers.
    waiting_searches: Vec<Vec<northstar_session_application::replay::WaitingCandidate>>,
    waiting: Vec<usize>,
    /// The cutoffs of the replays that such a search started.
    waiting_cutoffs: Vec<northstar_time::DateTime<Utc>>,
}

/// The cutoff that the fake database answers.
fn waiting_cutoff() -> northstar_time::DateTime<Utc> {
    northstar_time::DateTime::from_timestamp(1_000_000_000, 0).unwrap()
}

#[derive(Clone)]
struct ReplayRepositoryFake(Arc<std::sync::Mutex<ReplayCalls>>);

impl northstar_session_application::replay::WaitingMessageRepository for ReplayRepositoryFake {
    async fn waiting(
        &self,
        candidates: &[northstar_session_application::replay::WaitingCandidate],
    ) -> Result<Vec<northstar_session_application::replay::WaitingMessages>> {
        let mut calls = self.0.lock().unwrap();
        calls.waiting_searches.push(candidates.to_vec());
        let found = calls.waiting.iter().map(|candidate| {
            northstar_session_application::replay::WaitingMessages {
                candidate: *candidate,
                cutoff: waiting_cutoff(),
            }
        });
        Ok(found.collect())
    }
}

impl northstar_session_application::replay::ReplayLeaseRepository for ReplayRepositoryFake {
    async fn username(&self, recipient: Uuid) -> Result<Option<String>> {
        assert_eq!(recipient, Uuid::from_u128(901));
        Ok(Some("alice".to_owned()))
    }

    async fn acquire_lease(
        &self,
        recipient_id: Uuid,
        resource: &str,
        owner_token: Uuid,
        cutoff: Option<northstar_time::DateTime<Utc>>,
        lease_seconds: i64,
    ) -> Result<northstar_session_application::replay::OfflineReplayLeaseAcquire> {
        use northstar_session_application::replay::{
            OfflineReplayBusyUntil, OfflineReplayLease, OfflineReplayLeaseAcquire,
        };
        assert_eq!(recipient_id, Uuid::from_u128(901));
        assert_eq!(resource, "Phone");
        assert!(!owner_token.is_nil());
        assert_eq!(lease_seconds, 90);
        let mut calls = self.0.lock().unwrap();
        if calls.authority_cut.is_none() && calls.script.is_none() {
            assert_eq!(cutoff, None);
        }
        let waiting = cutoff.filter(|cutoff| *cutoff == waiting_cutoff());
        calls.waiting_cutoffs.extend(waiting);
        calls.acquisitions.push(tokio::time::Instant::now());
        if calls.busy_remaining > 0 {
            calls.busy_remaining -= 1;
            Ok(OfflineReplayLeaseAcquire::BusyUntil(
                OfflineReplayBusyUntil {
                    expires_at: northstar_time::DateTime::from_timestamp(1_700_000_000, 0).unwrap(),
                    retry_after: Duration::from_secs(30),
                },
            ))
        } else {
            Ok(OfflineReplayLeaseAcquire::Acquired(OfflineReplayLease {
                recipient_id,
                resource: resource.to_owned(),
                owner_token,
                replay_started_at: northstar_time::DateTime::from_timestamp(1_700_000_000, 0)
                    .unwrap(),
            }))
        }
    }
}

impl ReplayRepository for ReplayRepositoryFake {
    async fn claim_page(
        &self,
        session: &ReplaySession,
        privacy: Option<&str>,
        bind2: bool,
        ttl: i64,
    ) -> Result<ReplayPageOutcome> {
        assert_eq!(session.recipient_id(), Uuid::from_u128(901));
        assert_eq!(session.owner_full_jid(), "alice@example.test/Phone");
        assert_eq!(privacy, None);
        assert!(bind2);
        assert_eq!(ttl, 30);
        self.0.lock().unwrap().page_claims += 1;
        Ok(ReplayPageOutcome::Empty)
    }
    async fn finish(&self, session: &ReplaySession) -> Result<bool> {
        assert_eq!(session.recipient_id(), Uuid::from_u128(901));
        assert_eq!(session.lease().resource, "Phone");
        self.0.lock().unwrap().releases += 1;
        Ok(true)
    }
    async fn renew_before_send(&self, _: &ReplaySession, _: Uuid, ids: &[Uuid]) -> Result<bool> {
        let mut calls = self.0.lock().unwrap();
        if let Some(script) = &mut calls.script {
            return (script.before_send)(ids[0].as_u128());
        }
        assert!(
            calls.authority_cut.is_some(),
            "empty replay must not renew a page"
        );
        Ok(true)
    }
    async fn release_unsent(&self, _: &ReplaySession, token: Uuid, ids: &[Uuid]) -> Result<u64> {
        let mut calls = self.0.lock().unwrap();
        assert!(
            calls.authority_cut.is_some() || calls.script.is_some(),
            "empty replay must not release a suffix"
        );
        assert!(calls.script.is_some() || token == authority::CLAIM_TOKEN);
        calls.released_suffix.extend_from_slice(ids);
        Ok(ids.len() as u64)
    }
    async fn release_leftovers(
        &self,
        _: &northstar_session_application::replay::ReplayLeftovers,
    ) -> Result<u64> {
        panic!("only the end of a connection releases what it left")
    }
    async fn fence_socket_write(
        &self,
        _: northstar_delivery_core::DurableDelivery,
    ) -> Result<northstar_delivery_core::DurableDelivery> {
        panic!("empty replay must not fence a socket write")
    }
    async fn acknowledge_socket_write(
        &self,
        _: northstar_delivery_core::DurableDelivery,
        _: Option<&northstar_delivery_core::native_write::AckRequest>,
    ) -> Result<()> {
        panic!("empty replay must not acknowledge a socket write")
    }
    async fn renew_bosh_fences(
        &self,
        _: &northstar_delivery_core::bosh_ownership::response::RenewRequest,
    ) -> Result<()> {
        panic!("offline replay must not renew a BOSH response")
    }
    async fn acknowledge_bosh_responses(
        &self,
        _: &northstar_delivery_core::bosh_ownership::response::AckRequest,
    ) -> Result<()> {
        panic!("offline replay must not acknowledge a BOSH response")
    }
    async fn bind_bosh_response_sources(
        &self,
        _: &northstar_delivery_core::bosh_ownership::response::BindRequest,
    ) -> Result<northstar_delivery_core::bosh_ownership::BoshResponseOwnership> {
        panic!("offline replay must not bind a BOSH response")
    }
    async fn release_bosh_fences(&self, _: Uuid) -> Result<()> {
        panic!("offline replay must not release BOSH fences")
    }
}

#[tokio::test(start_paused = true)]
async fn replay_busy_deadline_is_absolute_across_retries_and_success_can_precede_it() {
    for (label, busy_remaining) in [
        ("expires while busy", usize::MAX),
        ("acquired before deadline", 2),
    ] {
        let calls = Arc::new(std::sync::Mutex::new(ReplayCalls {
            busy_remaining,
            ..ReplayCalls::default()
        }));
        let service =
            ReplayService::new(ReplayRepositoryFake(Arc::clone(&calls)), "example.test", 30);
        let (sender, _receiver) = mpsc::channel(1);
        let outbound = crate::outbound::OutboundSender::new(sender);
        let start = tokio::time::Instant::now();
        let route = replay_route(Uuid::from_u128(901), "alice@example.test/Phone");
        let mut acquiring = Box::pin(acquire_replay_session(
            &service,
            &outbound,
            &route,
            None,
            &|| true,
            start + Duration::from_secs(2),
        ));
        assert!(futures::poll!(&mut acquiring).is_pending(), "{label}");
        for step in 1..=4 {
            tokio::time::advance(Duration::from_millis(500)).await;
            let result = futures::poll!(&mut acquiring);
            if label == "acquired before deadline" && step == 2 {
                let std::task::Poll::Ready(Ok(Some(session))) = result else {
                    panic!("{label}: busy retry did not return the acquired lease");
                };
                assert_eq!(session.recipient_id(), Uuid::from_u128(901));
                assert_eq!(session.owner_full_jid(), "alice@example.test/Phone");
                break;
            }
            if step == 4 {
                assert!(
                    matches!(result, std::task::Poll::Ready(Ok(None))),
                    "{label}: deadline was reset"
                );
            } else {
                assert!(result.is_pending(), "{label}");
            }
        }
        drop(acquiring);
        let recorded = calls.lock().unwrap();
        let expected_calls = if busy_remaining == 2 { 3 } else { 4 };
        assert_eq!(recorded.acquisitions.len(), expected_calls, "{label}");
        for (ordinal, at) in recorded.acquisitions.iter().enumerate() {
            assert_eq!(
                *at,
                start + Duration::from_millis(500 * ordinal as u64),
                "{label}"
            );
            assert!(
                *at < start + Duration::from_secs(2),
                "{label}: claim after deadline"
            );
        }
        assert_eq!(recorded.page_claims, 0, "{label}");
    }
}

#[tokio::test(start_paused = true)]
async fn bind2_busy_recovery_retries_then_claims_and_releases_the_same_resource() {
    for (label, busy_remaining) in [
        ("eventual acquisition", 2),
        ("bounded busy recovery", usize::MAX),
    ] {
        let calls = Arc::new(std::sync::Mutex::new(ReplayCalls {
            busy_remaining,
            ..ReplayCalls::default()
        }));
        let service =
            ReplayService::new(ReplayRepositoryFake(Arc::clone(&calls)), "example.test", 30);
        let (sender, mut receiver) = mpsc::channel(1);
        let outbound = crate::outbound::OutboundSender::new(sender);
        let start = tokio::time::Instant::now();
        let mut replay = Box::pin(replay_bind2_offline(
            service,
            outbound,
            ReplayTarget::new(
                replay_route(Uuid::from_u128(901), "alice@example.test/Phone"),
                Arc::default(),
                Arc::new(|| true),
            ),
        ));
        assert!(futures::poll!(&mut replay).is_pending(), "{label}");
        tokio::time::advance(Duration::from_millis(500)).await;
        assert!(futures::poll!(&mut replay).is_pending(), "{label}");
        tokio::time::advance(Duration::from_millis(500)).await;
        if busy_remaining == 2 {
            assert!(futures::poll!(&mut replay).is_ready(), "{label}");
        } else {
            assert!(futures::poll!(&mut replay).is_pending(), "{label}");
            // The 120-second recovery budget reserves two seconds for cleanup.
            tokio::time::advance(Duration::from_secs(117)).await;
            assert!(
                futures::poll!(&mut replay).is_ready(),
                "{label}: original work deadline was reset"
            );
        }
        drop(replay);
        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.acquisitions.len(), 3, "{label}");
        assert!(
            recorded
                .acquisitions
                .iter()
                .all(|at| *at < start + Duration::from_secs(118)),
            "{label}"
        );
        assert_eq!(
            recorded.page_claims,
            usize::from(busy_remaining == 2),
            "{label}"
        );
        assert_eq!(
            recorded.releases,
            usize::from(busy_remaining == 2),
            "{label}"
        );
        assert!(
            receiver.try_recv().is_err(),
            "{label}: empty replay emitted bytes"
        );
    }
}

#[cfg(test)]
#[path = "replay/authority_tests.rs"]
mod authority;
#[cfg(test)]
#[path = "replay/live_order_tests.rs"]
mod live_order;
#[cfg(test)]
#[path = "replay/pending_subscription_tests.rs"]
mod pending_subscription;
#[cfg(test)]
#[path = "replay/stored_message_tests.rs"]
mod stored_message;
