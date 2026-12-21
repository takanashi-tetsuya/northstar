//! Roster and subscription reconcile (migration 0251, design 4.2 in
//! `docs/architecture/cluster-reliability.zh-TW.md`).

use super::pending_replay::{Fixture, DOMAIN, REQUEST};
use dashmap::DashMap;
use northstar_cluster::roster_reconcile::{reconcile_round, ClusterRosterReconcileContext};
use northstar_roster_application::reconcile::RosterReconcileRepository;
use northstar_roster_core::{RosterFlushBatch, RosterGap, RosterVersion};
use northstar_roster_postgres::reconcile::PostgresRosterReconcileRepository;
use northstar_session_application::post_actions::PostActionTelemetry;
use northstar_session_postgres::replay_repository::PostgresReplayRepository;
use northstar_stream::local_routes::pending_subscription::{
    deliver_live_subscription_request, LiveSubscriptionKey,
};
use northstar_stream::local_routes::session::{test_online_session, OnlineSession};
use northstar_stream::outbound::OutboundItem;
use northstar_telemetry::metrics::Metrics;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Receiver;
use tokio::sync::Semaphore;
use uuid::Uuid;

type Context =
    ClusterRosterReconcileContext<PostgresReplayRepository, PostgresRosterReconcileRepository>;

fn context(fixture: &Fixture) -> Context {
    ClusterRosterReconcileContext {
        sessions: Arc::new(DashMap::new()),
        replay: fixture.service.clone(),
        repository: PostgresRosterReconcileRepository::new(fixture.pool.clone()),
        metrics: Arc::new(Metrics::default()),
        permits: Arc::new(Semaphore::new(8)),
    }
}

/// Bob's available phone resource in availability epoch `epoch`.
fn bob_phone(
    context: &Context,
    bob: (Uuid, i64),
    epoch: u64,
) -> (String, OnlineSession, Receiver<OutboundItem>) {
    let (session, queue) = test_online_session(bob.0, bob.1, Uuid::new_v4(), "phone", 16);
    session.available.store(true, Ordering::Release);
    session
        .availability_generation
        .store(epoch, Ordering::Release);
    let full_jid = format!("bob@{DOMAIN}/phone");
    context.sessions.insert(full_jid.clone(), session.clone());
    (full_jid, session, queue)
}

fn run_post_actions(context: &Context, session: &OnlineSession) {
    session.post_actions.start(&PostActionTelemetry::new(
        &context.metrics.post_action_tasks_started_total,
        &context.metrics.post_action_tasks_completed_total,
        &context.metrics.post_action_tasks_panicked_total,
        &context.metrics.post_action_tasks_aborted_total,
        &context.metrics.post_action_capacity_rejections_total,
    ));
}

async fn next_stanza(queue: &mut Receiver<OutboundItem>) -> Option<String> {
    tokio::time::timeout(Duration::from_millis(1_500), queue.recv())
        .await
        .ok()
        .flatten()
        .map(|item| item.stanza)
}

async fn age_pending(fixture: &Fixture, seconds: i64) {
    sqlx::query(
        "UPDATE pending_presence_subscriptions \
            SET created_at = created_at - pg_catalog.make_interval(secs => $1::float8)",
    )
    .bind(seconds as f64)
    .execute(&fixture.pool)
    .await
    .unwrap();
}

async fn bob(fixture: &Fixture) -> (Uuid, i64) {
    let actor = fixture.user("bob").await;
    (actor.account_id, actor.auth_generation)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn a_lost_subscription_request_is_replayed_once_after_it_ages() {
    let fixture = Fixture::new().await;
    let alice = fixture.user("alice").await;
    let bob = bob(&fixture).await;
    let context = context(&fixture);
    let (_, phone, mut queue) = bob_phone(&context, bob, 1);

    // Alice's request committed, but its live envelope to Bob's node was lost.
    fixture.local_transition(&alice, "subscribe", REQUEST).await;
    let round = reconcile_round(&context).await.unwrap();
    assert_eq!(
        round.subscription_replays, 0,
        "a young request may still be in flight"
    );

    age_pending(&fixture, 61).await;
    let round = reconcile_round(&context).await.unwrap();
    assert_eq!((round.resources, round.subscription_replays), (1, 1));
    run_post_actions(&context, &phone);
    let replayed = next_stanza(&mut queue)
        .await
        .expect("the request is replayed");
    assert!(replayed.contains("type='subscribe'") || replayed.contains("type=\"subscribe\""));
    assert!(replayed.contains("alice@local.test"));

    // An unchanged backlog is not read again, and nothing is sent twice.
    let round = reconcile_round(&context).await.unwrap();
    assert_eq!(round.subscription_replays, 0);
    assert!(next_stanza(&mut queue).await.is_none());

    // A new availability epoch replays it once more, as a new login would.
    phone.availability_generation.store(2, Ordering::Release);
    let round = reconcile_round(&context).await.unwrap();
    assert_eq!(round.subscription_replays, 1);
    run_post_actions(&context, &phone);
    assert!(next_stanza(&mut queue).await.is_some());
    fixture.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn a_request_that_arrived_live_is_not_replayed_to_the_same_connection() {
    let fixture = Fixture::new().await;
    let alice = fixture.user("alice").await;
    let bob = bob(&fixture).await;
    let context = context(&fixture);
    let (full_jid, phone, mut queue) = bob_phone(&context, bob, 1);

    fixture.local_transition(&alice, "subscribe", REQUEST).await;
    // The cluster peer's live copy reached this connection.
    let live = LiveSubscriptionKey::from_request(REQUEST).unwrap();
    assert!(deliver_live_subscription_request(&phone, 1, live, || {
        phone
            .sender
            .try_send(REQUEST.replace("bob@local.test", &full_jid))
            .is_ok()
    }));
    assert!(next_stanza(&mut queue).await.is_some());

    age_pending(&fixture, 61).await;
    let round = reconcile_round(&context).await.unwrap();
    assert_eq!(round.subscription_replays, 1, "the backlog is read once");
    run_post_actions(&context, &phone);
    assert!(
        next_stanza(&mut queue).await.is_none(),
        "the live copy already reached this connection"
    );

    // Another resource that never received it gets the replay.
    let (_, tablet, mut tablet_queue) = {
        let (session, queue) = test_online_session(bob.0, bob.1, Uuid::new_v4(), "tablet", 16);
        session.available.store(true, Ordering::Release);
        session.availability_generation.store(1, Ordering::Release);
        let jid = format!("bob@{DOMAIN}/tablet");
        context.sessions.insert(jid.clone(), session.clone());
        (jid, session, queue)
    };
    let round = reconcile_round(&context).await.unwrap();
    assert_eq!(round.subscription_replays, 1);
    run_post_actions(&context, &tablet);
    assert!(next_stanza(&mut tablet_queue).await.is_some());
    fixture.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn a_lagging_roster_cursor_is_repaired_after_two_rounds() {
    let fixture = Fixture::new().await;
    let bob = bob(&fixture).await;
    let context = context(&fixture);
    let (_, phone, _queue) = bob_phone(&context, bob, 1);
    let requested = AtomicBool::new(false);
    let annotations = AtomicBool::new(false);
    let sync = phone
        .roster_sync
        .begin(&requested, &annotations, false)
        .unwrap();
    phone.roster_requested.store(true, Ordering::Release);
    let (scheduled, repair) = std::sync::mpsc::channel();
    phone
        .roster_sync
        .set_repair_scheduler(sync, move |permit| scheduled.send(permit).unwrap());
    let head: i64 = sqlx::query_scalar("SELECT roster_version FROM users WHERE id=$1")
        .bind(bob.0)
        .fetch_one(&fixture.pool)
        .await
        .unwrap();
    assert_eq!(
        phone.roster_sync.start_flush(sync, head),
        RosterFlushBatch::Complete
    );

    assert_eq!(reconcile_round(&context).await.unwrap().roster_repairs, 0);
    // Two roster versions were committed whose pushes never arrived.
    sqlx::query("UPDATE users SET roster_version = roster_version + 2 WHERE id=$1")
        .bind(bob.0)
        .execute(&fixture.pool)
        .await
        .unwrap();
    assert_eq!(reconcile_round(&context).await.unwrap().roster_repairs, 0);
    assert!(repair.try_recv().is_err(), "the first round only notices");
    assert_eq!(reconcile_round(&context).await.unwrap().roster_repairs, 1);
    let permit = repair.try_recv().unwrap();
    assert_eq!(
        phone.roster_sync.next_flush_batch(permit),
        RosterFlushBatch::Repair(RosterGap {
            after: RosterVersion(head),
            through: RosterVersion(head + 2),
        })
    );

    // A resource of a stale authentication generation reads nothing.
    let stale = test_online_session(bob.0, bob.1 + 1, Uuid::new_v4(), "old", 4).0;
    stale.roster_requested.store(true, Ordering::Release);
    context.sessions.clear();
    context
        .sessions
        .insert(format!("bob@{DOMAIN}/old"), stale.clone());
    let round = reconcile_round(&context).await.unwrap();
    assert_eq!((round.resources, round.roster_repairs), (1, 0));
    fixture.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn the_reconcile_read_is_bounded_and_skips_disabled_accounts() {
    let fixture = Fixture::new().await;
    let alice = fixture.user("alice").await;
    let bob = bob(&fixture).await;
    let repository = PostgresRosterReconcileRepository::new(fixture.pool.clone());
    assert!(repository.reconcile_heads(&[]).await.unwrap().is_empty());
    let too_many: Vec<(Uuid, i64)> = (0..513).map(|_| (Uuid::new_v4(), 1)).collect();
    assert!(repository.reconcile_heads(&too_many).await.is_err());
    let raw = sqlx::query(
        "SELECT * FROM northstar_roster_reconcile_heads(\
           ARRAY(SELECT gen_random_uuid() FROM generate_series(1,513)), \
           ARRAY(SELECT 1::int8 FROM generate_series(1,513)))",
    )
    .fetch_all(&fixture.pool)
    .await;
    assert!(raw.is_err(), "the database bounds the read too");
    let mismatched = sqlx::query(
        "SELECT * FROM northstar_roster_reconcile_heads(ARRAY[$1::uuid], ARRAY[]::int8[])",
    )
    .bind(bob.0)
    .fetch_all(&fixture.pool)
    .await;
    assert!(mismatched.is_err());

    fixture.local_transition(&alice, "subscribe", REQUEST).await;
    let heads = repository
        .reconcile_heads(&[bob, (alice.account_id, alice.auth_generation)])
        .await
        .unwrap();
    let bob_head = heads.iter().find(|head| head.account_id == bob.0).unwrap();
    assert_eq!(bob_head.aged_pending, 0, "a young request is not counted");
    assert_eq!(heads.len(), 2);
    age_pending(&fixture, 61).await;
    let heads = repository.reconcile_heads(&[bob]).await.unwrap();
    assert_eq!(heads.len(), 1);
    assert_eq!(heads[0].aged_pending, 1);
    assert!(heads[0].aged_newest_micros.is_some());
    assert!(heads[0].aged_newest_micros.unwrap() <= heads[0].aged_before_micros);

    // A stale generation and a disabled account read nothing.
    assert!(repository
        .reconcile_heads(&[(bob.0, bob.1 + 1)])
        .await
        .unwrap()
        .is_empty());
    sqlx::query("UPDATE users SET is_disabled = TRUE WHERE id=$1")
        .bind(bob.0)
        .execute(&fixture.pool)
        .await
        .unwrap();
    assert!(repository.reconcile_heads(&[bob]).await.unwrap().is_empty());
    fixture.close().await;
}
