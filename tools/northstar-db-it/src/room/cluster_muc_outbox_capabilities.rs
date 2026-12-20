//! Migration 0203 moves every runtime write and lock on the cluster MUC
//! operation journal, audience outbox, delivery items, dead letters and
//! capacity ledgers behind capability functions. Runtime keeps only SELECT on
//! them, so these tests call the routines directly with the arguments a
//! compromised runtime could choose, and pin the invariants the routines now
//! own. Each test runs in one transaction it rolls back.

use northstar_room_postgres::cluster_muc::payload_digest;
use sqlx::PgConnection;
use uuid::Uuid;

struct Room {
    id: Uuid,
    epoch: Uuid,
}

async fn live_room(connection: &mut PgConnection) -> Room {
    let owner = Uuid::new_v4();
    let suffix = &owner.simple().to_string()[..12];
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(owner)
        .bind(format!("cluster-cap-{suffix}"))
        .execute(&mut *connection)
        .await
        .unwrap();
    let id = Uuid::new_v4();
    // Migration 0243: the creator must be the proven stream actor, and the
    // journal's 'system' operations need a system authority.
    crate::support::prove_muc_actor_directly(
        &mut *connection,
        id,
        owner,
        "owner@local.test/a",
        Uuid::new_v4(),
    )
    .await;
    crate::support::prove_muc_system_directly(&mut *connection, id).await;
    let reserved: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_muc_room_reserve($1,$2,$3,NULL,pg_catalog.decode(pg_catalog.repeat('ab',32),'hex'),'owner@local.test/a')",
    )
    .bind(id)
    .bind(format!("cluster-cap-{suffix}"))
    .bind(owner)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(reserved, Some(true));
    let epoch = sqlx::query_scalar("SELECT room_epoch FROM muc_rooms WHERE id=$1")
        .bind(id)
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    Room { id, epoch }
}

async fn allocate_event(connection: &mut PgConnection, room: &Room) -> i64 {
    sqlx::query_scalar("SELECT event_sequence FROM northstar_muc_room_advance_sequences($1,FALSE)")
        .bind(room.id)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn record(
    connection: &mut PgConnection,
    operation: Uuid,
    room: Uuid,
    epoch: Uuid,
    sequence: i64,
    event: Uuid,
) -> Option<bool> {
    sqlx::query_scalar(
        "SELECT northstar_cluster_muc_operation_record(
             $1,$2,$3,'subject',pg_catalog.decode(pg_catalog.repeat('cd',32),'hex'),
             NULL,NULL,NULL,'system','{}',NULL,NULL,NULL,NULL,NULL,NULL,NULL,1,1,$4,$5,'[]','{}')",
    )
    .bind(operation)
    .bind(room)
    .bind(epoch)
    .bind(sequence)
    .bind(event)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

struct Delivery {
    id: Uuid,
    operation: Uuid,
    sequence: i64,
    incarnation: Uuid,
    connection: Uuid,
}

fn shard(delivery: Uuid) -> i16 {
    i16::from(delivery.as_bytes()[0] & 63)
}

async fn enqueue(
    connection: &mut PgConnection,
    room: &Room,
    delivery: &Delivery,
    digest: Vec<u8>,
    capacity_shard: i16,
) -> Option<bool> {
    sqlx::query_scalar(
        "SELECT northstar_cluster_muc_outbox_enqueue(
             $1,$2,$3,$4,$5,$2,'cap-node','a@local.test/a','A',$6,1,$7,1,'<presence/>',$8,$9)",
    )
    .bind(delivery.id)
    .bind(delivery.operation)
    .bind(room.id)
    .bind(room.epoch)
    .bind(delivery.sequence)
    .bind(delivery.incarnation)
    .bind(delivery.connection)
    .bind(digest)
    .bind(capacity_shard)
    .fetch_one(&mut *connection)
    .await
    .unwrap()
}

async fn queued_delivery(connection: &mut PgConnection, room: &Room) -> Delivery {
    let sequence = allocate_event(connection, room).await;
    let operation = Uuid::new_v4();
    assert_eq!(
        record(connection, operation, room.id, room.epoch, sequence, operation).await,
        Some(true)
    );
    let delivery = Delivery {
        id: Uuid::new_v4(),
        operation,
        sequence,
        incarnation: Uuid::new_v4(),
        connection: Uuid::new_v4(),
    };
    assert_eq!(
        enqueue(
            connection,
            room,
            &delivery,
            payload_digest("<presence/>"),
            shard(delivery.id)
        )
        .await,
        Some(true)
    );
    delivery
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn cluster_muc_operation_requires_an_allocated_event_of_the_live_incarnation() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let room = live_room(tx).await;
    let sequence = allocate_event(tx, &room).await;
    let operation = Uuid::new_v4();
    // An event the room has not allocated yet is refused.
    assert_eq!(
        record(tx, operation, room.id, room.epoch, sequence + 1, operation).await,
        Some(false)
    );
    // So is an event of another room incarnation.
    assert_eq!(
        record(tx, operation, room.id, Uuid::new_v4(), sequence, operation).await,
        Some(false)
    );
    // The event id must be the operation id.
    assert_eq!(
        record(tx, operation, room.id, room.epoch, sequence, Uuid::new_v4()).await,
        None
    );
    let journalled: i64 =
        sqlx::query_scalar("SELECT count(*) FROM cluster_muc_operations WHERE operation_id=$1")
            .bind(operation)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(journalled, 0);
    assert_eq!(
        record(tx, operation, room.id, room.epoch, sequence, operation).await,
        Some(true)
    );
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn cluster_muc_outbox_enqueue_binds_digest_shard_and_operation() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let room = live_room(tx).await;
    let sequence = allocate_event(tx, &room).await;
    let operation = Uuid::new_v4();
    assert_eq!(
        record(tx, operation, room.id, room.epoch, sequence, operation).await,
        Some(true)
    );
    let delivery = Delivery {
        id: Uuid::new_v4(),
        operation,
        sequence,
        incarnation: Uuid::new_v4(),
        connection: Uuid::new_v4(),
    };
    let digest = payload_digest("<presence/>");
    // A digest that is not the payload's, a shard that is not the delivery's
    // and an event that is not the operation's are each refused.
    assert_eq!(
        enqueue(tx, &room, &delivery, vec![0; 32], shard(delivery.id)).await,
        Some(false)
    );
    assert_eq!(
        enqueue(
            tx,
            &room,
            &delivery,
            digest.clone(),
            (shard(delivery.id) + 1) % 64
        )
        .await,
        Some(false)
    );
    let other_event = Delivery {
        sequence: sequence + 1,
        ..delivery
    };
    assert_eq!(
        enqueue(tx, &room, &other_event, digest.clone(), shard(delivery.id)).await,
        Some(false)
    );
    let delivery = Delivery {
        sequence,
        ..other_event
    };
    let queued: i64 =
        sqlx::query_scalar("SELECT count(*) FROM cluster_muc_event_outbox WHERE operation_id=$1")
            .bind(operation)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(queued, 0);
    assert_eq!(
        enqueue(tx, &room, &delivery, digest, shard(delivery.id)).await,
        Some(true)
    );
    // The capacity triggers still count rows queued through the capability.
    let room_queue: i64 = sqlx::query_scalar(
        "SELECT queued_rows FROM cluster_muc_room_outbox_capacity WHERE room_id=$1",
    )
    .bind(room.id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(room_queue, 1);
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn cluster_muc_outbox_settlement_requires_the_live_claim() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let room = live_room(tx).await;
    let delivery = queued_delivery(tx, &room).await;
    let token = Uuid::new_v4();
    let stranger = Uuid::new_v4();
    // An out-of-range lease or batch claims nothing.
    for (limit, lease) in [(10_i64, 1_i32), (10, 301), (0, 30), (257, 30)] {
        let claimed: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM northstar_cluster_muc_outbox_claim('cap-node',$1,$2,$3)",
        )
        .bind(limit)
        .bind(token)
        .bind(lease)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(claimed, 0, "limit {limit} lease {lease}");
    }
    let claimed: Vec<(Uuid, i64)> = sqlx::query_as(
        "SELECT delivery_id,handoff_version
           FROM northstar_cluster_muc_outbox_claim('cap-node',10,$1,30)",
    )
    .bind(token)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert_eq!(claimed, vec![(delivery.id, 0)]);

    let ack = |claim: Uuid| {
        sqlx::query_scalar::<_, Option<bool>>("SELECT northstar_cluster_muc_outbox_ack($1,$2)")
            .bind(delivery.id)
            .bind(claim)
    };
    assert_eq!(
        ack(stranger).fetch_one(&mut *tx).await.unwrap(),
        Some(false)
    );
    let renew = |claim: Uuid, handoff: i64| {
        sqlx::query_scalar::<_, Option<bool>>(
            "SELECT northstar_cluster_muc_outbox_renew($1,$2,30,$3,$4,'cap-node',$5,$6,1,$7)",
        )
        .bind(delivery.id)
        .bind(claim)
        .bind(room.id)
        .bind(room.epoch)
        .bind(delivery.incarnation)
        .bind(delivery.connection)
        .bind(handoff)
    };
    assert_eq!(
        renew(stranger, 0).fetch_one(&mut *tx).await.unwrap(),
        Some(false)
    );
    assert_eq!(
        renew(token, 1).fetch_one(&mut *tx).await.unwrap(),
        Some(false)
    );
    assert_eq!(
        renew(token, 0).fetch_one(&mut *tx).await.unwrap(),
        Some(true)
    );
    let reserve = |claim: Uuid| {
        sqlx::query_as::<_, (String, bool)>(
            "SELECT stable_id,completed FROM northstar_cluster_muc_delivery_item_reserve(
                 $1,$2,$3,$4,'cap-node',$5,$6,1,0,0,'item-0')",
        )
        .bind(delivery.id)
        .bind(claim)
        .bind(room.id)
        .bind(room.epoch)
        .bind(delivery.incarnation)
        .bind(delivery.connection)
    };
    assert!(reserve(stranger)
        .fetch_optional(&mut *tx)
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        reserve(token).fetch_one(&mut *tx).await.unwrap(),
        ("item-0".to_owned(), false)
    );
    let retried: Option<bool> =
        sqlx::query_scalar("SELECT northstar_cluster_muc_outbox_retry($1,$2,'stale',2)")
            .bind(delivery.id)
            .bind(stranger)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(retried, Some(false));
    let dead_letter = |claim: Uuid| {
        sqlx::query_scalar::<_, Option<bool>>(
            "SELECT northstar_cluster_muc_outbox_dead_letter($1,$2,'refused')",
        )
        .bind(delivery.id)
        .bind(claim)
    };
    assert_eq!(
        dead_letter(stranger).fetch_one(&mut *tx).await.unwrap(),
        Some(false)
    );
    assert_eq!(
        dead_letter(token).fetch_one(&mut *tx).await.unwrap(),
        Some(true)
    );
    // The dead letter keeps the delivery's identity, and the outbox row and
    // its delivery item are gone.
    let moved: (Uuid, Uuid, i64, String) = sqlx::query_as(
        "SELECT operation_id,recipient_occupant_incarnation,event_sequence,terminal_reason
           FROM cluster_muc_event_dead_letters WHERE delivery_id=$1",
    )
    .bind(delivery.id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(
        moved,
        (
            delivery.operation,
            delivery.incarnation,
            delivery.sequence,
            "refused".to_owned()
        )
    );
    let remaining: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM cluster_muc_event_outbox WHERE delivery_id=$1),
                (SELECT count(*) FROM cluster_muc_event_delivery_items WHERE delivery_id=$1)",
    )
    .bind(delivery.id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(remaining, (0, 0));
    // A fresh dead letter stays for its retention window.
    let purged: Option<i64> =
        sqlx::query_scalar("SELECT northstar_cluster_muc_dead_letters_cleanup(1000)")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(purged, Some(0));
    for invalid in [
        "SELECT northstar_cluster_muc_dead_letters_cleanup(0)",
        "SELECT northstar_cluster_muc_outbox_dead_letter_expired(1001)",
    ] {
        let refused: Option<i64> = sqlx::query_scalar(invalid)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(refused, None, "{invalid}");
    }
    transaction.rollback().await.unwrap();
}
