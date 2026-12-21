//! The MUC private delivery outbox (migration 0252, design 4.3 in
//! `docs/architecture/cluster-reliability.zh-TW.md`).

use super::muc_live_audience::{join, route, Fixture};
use northstar_cluster::muc_private_outbox::PrivateOutboxState;
use northstar_room_application::muc_service::private_outbox::{
    MucPrivateOutboxRepository, PrivateOutboxEnqueue,
};
use northstar_workflows::room_effects::PostgresMucRepository;
use uuid::Uuid;

const ROOM_JID: &str = "live-audience@muc.local.test";
const STANZA: &str = "<message xmlns='jabber:client' type='chat'><body>hi</body></message>";

fn delivery<'a>(
    id: Uuid,
    route: &'a northstar_room_core::occupancy::MucOccupantRoute,
    source: &'a str,
) -> PrivateOutboxEnqueue<'a> {
    PrivateOutboxEnqueue {
        id,
        room_jid: ROOM_JID,
        route,
        require_moderator: false,
        real_sender: "carol@local.test/desk",
        stanza: STANZA,
        source_node: source,
    }
}

async fn make_due(fixture: &Fixture) {
    sqlx::query(
        "UPDATE cluster_muc_private_outbox \
            SET next_attempt_at = clock_timestamp() - interval '1 second'",
    )
    .execute(&fixture.pool)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires PostgreSQL; run scripts/muc-db-wsl.sh"]
async fn a_lost_private_message_is_resent_until_its_target_acknowledges_it() {
    let fixture = Fixture::new().await;
    let repository = PostgresMucRepository::new(fixture.pool.clone());
    let (owner_node, owner_route) = route(&fixture.owner);
    assert_eq!(owner_node, "node-a");

    // node-a does not acknowledge yet: the sender keeps the old delivery.
    assert_eq!(
        repository
            .enqueue_private_delivery(delivery(Uuid::new_v4(), &owner_route, "node-b"))
            .await
            .unwrap(),
        None
    );
    assert!(repository.renew_private_receiver("node-a").await.unwrap());
    // A route on the sending node itself never goes through the outbox.
    assert_eq!(
        repository
            .enqueue_private_delivery(delivery(Uuid::new_v4(), &owner_route, "node-a"))
            .await
            .unwrap(),
        None
    );
    let id = Uuid::new_v4();
    assert_eq!(
        repository
            .enqueue_private_delivery(delivery(id, &owner_route, "node-b"))
            .await
            .unwrap()
            .as_deref(),
        Some("node-a")
    );

    // The live envelope was lost; nothing is due for two seconds.
    assert!(repository
        .claim_private_deliveries(64)
        .await
        .unwrap()
        .is_empty());
    make_due(&fixture).await;
    let claimed = repository.claim_private_deliveries(64).await.unwrap();
    assert_eq!(claimed.len(), 1);
    let row = &claimed[0];
    assert_eq!((row.id, row.attempts), (id, 1));
    assert_eq!(row.route, owner_route);
    assert_eq!(
        (row.target_node_id.as_str(), row.room_jid.as_str()),
        ("node-a", ROOM_JID)
    );
    assert_eq!(row.stanza, STANZA);
    assert!(
        repository
            .claim_private_deliveries(64)
            .await
            .unwrap()
            .is_empty(),
        "a claimed row backs off"
    );

    // The target delivers the resend once; a second resend before the
    // acknowledgement is flushed reaches the same connection as a duplicate.
    let receiver = PrivateOutboxState::default();
    assert!(!receiver.already_delivered(owner_route.connection_id, id));
    receiver.remember_delivered(owner_route.connection_id, id);
    receiver.acknowledge(id);
    make_due(&fixture).await;
    assert_eq!(
        repository.claim_private_deliveries(64).await.unwrap().len(),
        1
    );
    assert!(receiver.already_delivered(owner_route.connection_id, id));
    receiver.acknowledge(id);
    let acks = receiver.pending_acks();
    assert_eq!(acks, vec![id, id]);

    // Only the target node can acknowledge, and only once.
    assert_eq!(
        repository
            .ack_private_deliveries(&acks, "node-b")
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        repository
            .ack_private_deliveries(&acks, "node-a")
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        repository
            .ack_private_deliveries(&acks, "node-a")
            .await
            .unwrap(),
        0
    );
    make_due(&fixture).await;
    assert!(repository
        .claim_private_deliveries(64)
        .await
        .unwrap()
        .is_empty());
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires PostgreSQL; run scripts/muc-db-wsl.sh"]
async fn the_private_outbox_is_bounded_and_expired_rows_are_reaped() {
    let fixture = Fixture::new().await;
    let repository = PostgresMucRepository::new(fixture.pool.clone());
    let (_, owner_route) = route(&fixture.owner);
    assert!(repository.renew_private_receiver("node-a").await.unwrap());
    assert!(!repository
        .renew_private_receiver("not a node")
        .await
        .unwrap());

    // Only a current occupancy is a route the outbox takes.
    let mut stale = owner_route.clone();
    stale.connection_id = Uuid::new_v4();
    assert_eq!(
        repository
            .enqueue_private_delivery(delivery(Uuid::new_v4(), &stale, "node-b"))
            .await
            .unwrap(),
        None
    );
    // A node whose receiver lapsed is not used.
    let bob = join(
        &fixture.pool,
        &fixture.room,
        "bob",
        "bob",
        "remote.test",
        "node-c",
        None,
    )
    .await;
    let (_, bob_route) = route(&bob);
    assert_eq!(
        repository
            .enqueue_private_delivery(delivery(Uuid::new_v4(), &bob_route, "node-b"))
            .await
            .unwrap(),
        None
    );

    // At most 5,000 rows wait for one node.
    sqlx::query(
        "INSERT INTO cluster_muc_private_outbox (id, room_id, room_jid, occupant_incarnation,
             target_node_id, target_connection, target_full_jid, target_nick,
             require_moderator, real_sender, stanza, expires_at, next_attempt_at)
         SELECT gen_random_uuid(), $1, 'r@muc.local.test', gen_random_uuid(), 'node-a',
                gen_random_uuid(), 'x@local.test/a', 'x', FALSE, 'y@local.test/b', '<message/>',
                clock_timestamp() + interval '2 minutes', clock_timestamp() + interval '2 minutes'
           FROM generate_series(1, 5000)",
    )
    .bind(fixture.room.id)
    .execute(&fixture.pool)
    .await
    .unwrap();
    assert_eq!(
        repository
            .enqueue_private_delivery(delivery(Uuid::new_v4(), &owner_route, "node-b"))
            .await
            .unwrap(),
        None,
        "a full per-node outbox falls back to the old delivery"
    );

    // Rows live at most 120 seconds and are reaped in bounded batches.
    sqlx::query(
        "UPDATE cluster_muc_private_outbox SET expires_at = clock_timestamp() - interval '1 second'",
    )
    .execute(&fixture.pool)
    .await
    .unwrap();
    make_due(&fixture).await;
    assert!(
        repository
            .claim_private_deliveries(256)
            .await
            .unwrap()
            .is_empty(),
        "an expired row is never sent again"
    );
    assert_eq!(repository.reap_private_deliveries(0).await.unwrap(), 0);
    assert_eq!(
        repository.reap_private_deliveries(4_000).await.unwrap(),
        4_000
    );
    assert_eq!(
        repository.reap_private_deliveries(5_000).await.unwrap(),
        1_000
    );
    assert_eq!(repository.reap_private_deliveries(5_000).await.unwrap(), 0);

    // Claims and acknowledgements are bounded.
    assert!(repository.claim_private_deliveries(0).await.is_err());
    assert!(repository.claim_private_deliveries(257).await.is_err());
    let too_many: Vec<Uuid> = (0..257).map(|_| Uuid::new_v4()).collect();
    assert!(repository
        .ack_private_deliveries(&too_many, "node-a")
        .await
        .is_err());
    let raw = sqlx::query("SELECT northstar_muc_private_outbox_ack($1, 'node-a')")
        .bind(&too_many)
        .execute(&fixture.pool)
        .await;
    assert!(raw.is_err(), "the database bounds acknowledgements too");
    fixture.cleanup().await;
}
