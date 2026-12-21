//! Ghost presence convergence (migration 0253, design 4.6 in
//! `docs/architecture/cluster-reliability.zh-TW.md`).

use super::pending_replay::{Fixture, DOMAIN};
use dashmap::DashMap;
use northstar_cluster::presence_liveness::{liveness_round, ClusterPresenceLivenessContext};
use northstar_session_application::session_liveness::SessionLivenessRepository;
use northstar_session_postgres::session_liveness_repository::PostgresSessionLivenessRepository;
use northstar_stream::local_routes::session::test_online_session;
use std::sync::Arc;
use uuid::Uuid;

async fn lease(fixture: &Fixture, user: Uuid, full_jid: &str, seconds: i64) {
    sqlx::query(
        "INSERT INTO deployment_session_leases(lease_id, connection_id, user_id, full_jid, lease_until)
         VALUES ($1, $2, $3, $4, clock_timestamp() + make_interval(secs => $5::float8))",
    )
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4())
    .bind(user)
    .bind(full_jid)
    .bind(seconds as f64)
    .execute(&fixture.pool)
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn a_contact_without_a_session_is_marked_unavailable_after_two_rounds() {
    let fixture = Fixture::new().await;
    let alice = fixture.user("alice").await;
    let bob = fixture.user("bob").await;
    let laptop = format!("alice@{DOMAIN}/laptop");
    let tablet = format!("alice@{DOMAIN}/tablet");
    let desk = format!("alice@{DOMAIN}/desk");
    lease(&fixture, alice.account_id, &laptop, 120).await;
    lease(&fixture, alice.account_id, &desk, -5).await;

    let context = ClusterPresenceLivenessContext {
        sessions: Arc::new(DashMap::new()),
        repository: PostgresSessionLivenessRepository::new(fixture.pool.clone()),
    };
    let (phone, mut queue) = test_online_session(
        bob.account_id,
        bob.auth_generation,
        Uuid::new_v4(),
        "phone",
        8,
    );
    let bob_phone = format!("bob@{DOMAIN}/phone");
    context.sessions.insert(bob_phone.clone(), phone.clone());
    // Bob saw all three of Alice's resources come online on other nodes.
    for contact in [&laptop, &tablet, &desk] {
        phone.remote_presence.available(contact);
    }

    let first = liveness_round(&context).await.unwrap();
    assert_eq!(
        (first.contacts, first.cleared),
        (3, 0),
        "one missing round is not enough"
    );
    let second = liveness_round(&context).await.unwrap();
    assert_eq!(
        second.cleared, 2,
        "the tablet has no lease and the desk lease expired"
    );
    let mut cleared = Vec::new();
    while let Ok(item) = queue.try_recv() {
        cleared.push(item.stanza);
    }
    cleared.sort();
    assert_eq!(cleared.len(), 2);
    for stanza in &cleared {
        assert!(
            stanza.contains(&format!("to=\"{bob_phone}\""))
                || stanza.contains(&format!("to='{bob_phone}'"))
        );
        assert!(stanza.contains("unavailable"));
    }
    assert!(cleared.iter().any(|stanza| stanza.contains(&desk)));
    assert!(cleared.iter().any(|stanza| stanza.contains(&tablet)));

    // The laptop logs out and its unavailable broadcast is lost.
    sqlx::query("DELETE FROM deployment_session_leases WHERE full_jid=$1")
        .bind(&laptop)
        .execute(&fixture.pool)
        .await
        .unwrap();
    assert_eq!(liveness_round(&context).await.unwrap().cleared, 0);
    assert_eq!(liveness_round(&context).await.unwrap().cleared, 1);
    assert!(queue.try_recv().unwrap().stanza.contains(&laptop));
    // Nothing is sent twice, and a contact that was never missing stays.
    let after = liveness_round(&context).await.unwrap();
    assert_eq!((after.contacts, after.cleared), (0, 0));
    assert!(queue.try_recv().is_err());

    // A new available between rounds restarts the count.
    phone.remote_presence.available(&tablet);
    assert_eq!(liveness_round(&context).await.unwrap().cleared, 0);
    phone.remote_presence.available(&tablet);
    assert_eq!(liveness_round(&context).await.unwrap().cleared, 0);
    assert!(queue.try_recv().is_err());
    fixture.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires TEST_DATABASE_URL; uses and removes a random isolated schema"]
async fn the_liveness_read_is_bounded() {
    let fixture = Fixture::new().await;
    let alice = fixture.user("alice").await;
    let repository = PostgresSessionLivenessRepository::new(fixture.pool.clone());
    assert!(repository.alive_full_jids(&[]).await.unwrap().is_empty());
    let too_many: Vec<String> = (0..2049).map(|n| format!("u{n}@{DOMAIN}/r")).collect();
    assert!(repository.alive_full_jids(&too_many).await.is_err());
    let raw = sqlx::query("SELECT * FROM northstar_session_leases_alive($1)")
        .bind(&too_many)
        .fetch_all(&fixture.pool)
        .await;
    assert!(raw.is_err(), "the database bounds the read too");
    let live = format!("alice@{DOMAIN}/laptop");
    lease(&fixture, alice.account_id, &live, 120).await;
    let alive = repository
        .alive_full_jids(&[live.clone(), format!("alice@{DOMAIN}/gone")])
        .await
        .unwrap();
    assert_eq!(alive, vec![live]);
    fixture.close().await;
}
