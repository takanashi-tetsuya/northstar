//! Migration 0204 moves every runtime write and row lock on
//! `cluster_muc_occupancies` behind capability functions. Runtime keeps only
//! SELECT on the table, so these tests call the routines directly with the
//! arguments a compromised runtime could choose, and pin the invariants the
//! routines now own. Each test runs in one transaction it rolls back, except
//! the lock-wait test, which needs a committed room for two transactions.

use sqlx::{PgConnection, Row};
use uuid::Uuid;

const OWNER_FULL_JID: &str = "owner@local.test/a";
const OWNER_BARE_JID: &str = "owner@local.test";
const NODE: &str = "cap-node";

struct Room {
    id: Uuid,
    epoch: Uuid,
    owner: Uuid,
}

async fn live_room(connection: &mut PgConnection) -> Room {
    let owner = Uuid::new_v4();
    let suffix = &owner.simple().to_string()[..12];
    sqlx::query("INSERT INTO users(id,username,password_hash) VALUES($1,$2,'test-only')")
        .bind(owner)
        .bind(format!("occupancy-cap-{suffix}"))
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
        OWNER_FULL_JID,
        Uuid::new_v4(),
    )
    .await;
    crate::support::prove_muc_system_directly(&mut *connection, id).await;
    let reserved: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_muc_room_reserve($1,$2,$3,NULL,
             pg_catalog.decode(pg_catalog.repeat('ab',32),'hex'),$4)",
    )
    .bind(id)
    .bind(format!("occupancy-cap-{suffix}"))
    .bind(owner)
    .bind(OWNER_FULL_JID)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    assert_eq!(reserved, Some(true));
    let epoch = sqlx::query_scalar("SELECT room_epoch FROM muc_rooms WHERE id=$1")
        .bind(id)
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    Room { id, epoch, owner }
}

async fn allocate_occupancy(connection: &mut PgConnection, room: &Room) -> i64 {
    sqlx::query_scalar("SELECT occupancy_epoch FROM northstar_muc_room_advance_sequences($1,TRUE)")
        .bind(room.id)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

async fn config_version(connection: &mut PgConnection, room: &Room) -> i64 {
    sqlx::query_scalar("SELECT config_version FROM muc_rooms WHERE id=$1")
        .bind(room.id)
        .fetch_one(&mut *connection)
        .await
        .unwrap()
}

#[derive(Clone)]
struct Join {
    room_epoch: Uuid,
    incarnation: Uuid,
    occupancy_epoch: i64,
    config_version: i64,
    full_jid: String,
    nick: String,
    connection: Uuid,
    role: &'static str,
    affiliation: &'static str,
    lease: i32,
}

async fn join(connection: &mut PgConnection, room: &Room, request: &Join) -> usize {
    // Migration 0243 mints a local occupancy only for the stream proven in
    // this transaction.
    crate::support::prove_muc_actor_directly(
        &mut *connection,
        room.id,
        room.owner,
        &request.full_jid,
        request.connection,
    )
    .await;
    sqlx::query(
        "SELECT * FROM northstar_cluster_muc_occupancy_join(
             $1,$2,$3,$4,$5,'local',$6,$7,$8,$9,$10,NULL,$11,$12,1,NULL,$13,$14,'<presence/>',$15)",
    )
    .bind(room.id)
    .bind(request.room_epoch)
    .bind(request.incarnation)
    .bind(request.occupancy_epoch)
    .bind(request.config_version)
    .bind(room.owner)
    .bind(OWNER_BARE_JID)
    .bind(&request.full_jid)
    .bind(&request.nick)
    .bind(nick_key(&request.nick))
    .bind(NODE)
    .bind(request.connection)
    .bind(request.role)
    .bind(request.affiliation)
    .bind(request.lease)
    .fetch_all(&mut *connection)
    .await
    .unwrap()
    .len()
}

/// A stand-in for the RFC 7622 nickname key: 32 bytes, distinct per nick.
fn nick_key(nick: &str) -> Vec<u8> {
    let mut key = vec![0_u8; 32];
    let length = nick.len().min(32);
    key[..length].copy_from_slice(&nick.as_bytes()[..length]);
    key
}

/// The owner seated as moderator under the room's configuration lock.
async fn seated_owner(connection: &mut PgConnection, room: &Room) -> Join {
    let request = Join {
        room_epoch: room.epoch,
        incarnation: Uuid::new_v4(),
        occupancy_epoch: allocate_occupancy(connection, room).await,
        config_version: config_version(connection, room).await,
        full_jid: OWNER_FULL_JID.to_owned(),
        nick: "Owner".to_owned(),
        connection: Uuid::new_v4(),
        role: "moderator",
        affiliation: "owner",
        lease: 60,
    };
    assert_eq!(join(connection, room, &request).await, 1);
    request
}

/// Call a capability whose first eight arguments are the exact target.
fn target_query<'q>(
    sql: &'static str,
    room: &Room,
    target: &'q Join,
) -> sqlx::query::QueryScalar<'q, sqlx::Postgres, Option<bool>, sqlx::postgres::PgArguments> {
    sqlx::query_scalar(sql)
        .bind(room.id)
        .bind(target.room_epoch)
        .bind(target.incarnation)
        .bind(target.occupancy_epoch)
        .bind(&target.full_jid)
        .bind(&target.nick)
        .bind(target.connection)
        .bind(1_i64)
}

async fn occupancy_state(connection: &mut PgConnection, room: &Room) -> (String, String, String) {
    let row = sqlx::query(
        "SELECT state::text,role::text,affiliation::text FROM cluster_muc_occupancies
          WHERE room_id=$1",
    )
    .bind(room.id)
    .fetch_one(&mut *connection)
    .await
    .unwrap();
    (row.get(0), row.get(1), row.get(2))
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn cluster_muc_join_requires_durable_authority_and_an_allocated_epoch() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let room = live_room(tx).await;
    let allocated = allocate_occupancy(tx, &room).await;
    let valid = Join {
        room_epoch: room.epoch,
        incarnation: Uuid::new_v4(),
        occupancy_epoch: allocated,
        config_version: config_version(tx, &room).await,
        full_jid: OWNER_FULL_JID.to_owned(),
        nick: "Owner".to_owned(),
        connection: Uuid::new_v4(),
        role: "moderator",
        affiliation: "owner",
        lease: 60,
    };
    for (refused, why) in [
        (
            Join {
                occupancy_epoch: allocated + 1,
                ..valid.clone()
            },
            "an occupancy epoch the room has not allocated",
        ),
        (
            Join {
                room_epoch: Uuid::new_v4(),
                ..valid.clone()
            },
            "another room incarnation",
        ),
        (
            Join {
                config_version: valid.config_version + 1,
                ..valid.clone()
            },
            "a configuration version the room does not hold",
        ),
        (
            Join {
                affiliation: "member",
                role: "participant",
                ..valid.clone()
            },
            "an affiliation the principal does not hold",
        ),
        (
            Join {
                role: "participant",
                ..valid.clone()
            },
            "a role the affiliation does not imply",
        ),
        (
            Join {
                full_jid: "intruder@local.test/a".to_owned(),
                ..valid.clone()
            },
            "a full JID outside the principal",
        ),
        (
            Join {
                lease: 5,
                ..valid.clone()
            },
            "a lease below the floor",
        ),
    ] {
        assert_eq!(join(tx, &room, &refused).await, 0, "join accepted {why}");
    }
    let seated: i64 =
        sqlx::query_scalar("SELECT count(*) FROM cluster_muc_occupancies WHERE room_id=$1")
            .bind(room.id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(seated, 0);
    assert_eq!(join(tx, &room, &valid).await, 1);
    // A second live occupancy of the same full JID is refused.
    let second = Join {
        incarnation: Uuid::new_v4(),
        occupancy_epoch: allocate_occupancy(tx, &room).await,
        nick: "Other".to_owned(),
        connection: Uuid::new_v4(),
        ..valid.clone()
    };
    assert_eq!(join(tx, &room, &second).await, 0);
    assert_eq!(
        occupancy_state(tx, &room).await,
        (
            "active".to_owned(),
            "moderator".to_owned(),
            "owner".to_owned()
        )
    );
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn cluster_muc_occupancy_leases_and_transitions_stay_with_the_exact_owner() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let room = live_room(tx).await;
    let target = seated_owner(tx, &room).await;
    let renew = "SELECT northstar_cluster_muc_occupancy_renew($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)";
    for (node, lease, expected) in [
        ("other-node", 60, Some(false)),
        (NODE, 5, None),
        (NODE, 601, None),
        (NODE, 60, Some(true)),
    ] {
        let renewed = target_query(renew, &room, &target)
            .bind(node)
            .bind(lease)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(renewed, expected, "renewal by {node} for {lease}s");
    }
    let presence = target_query(
        "SELECT northstar_cluster_muc_occupancy_refresh_presence($1,$2,$3,$4,$5,$6,$7,$8,$9,'<x/>',60)",
        &room,
        &target,
    )
    .bind("other-node")
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(presence, Some(false));
    // A live lease cannot be expired.
    let expired: Option<bool> =
        sqlx::query_scalar("SELECT northstar_cluster_muc_occupancy_expire($1,$2,$3,$4,1)")
            .bind(room.id)
            .bind(target.incarnation)
            .bind(target.occupancy_epoch)
            .bind(target.connection)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(expired, Some(false));
    let transition = |kind: &'static str, new_connection: Option<Uuid>, new_epoch: Option<i64>| {
        sqlx::query(
            "SELECT * FROM northstar_cluster_muc_occupancy_transition(
                 $1,$2,$3,$4,$5,$6,$7,1,$8,$9,$10,$11,NULL,60)",
        )
        .bind(room.id)
        .bind(target.room_epoch)
        .bind(target.incarnation)
        .bind(target.occupancy_epoch)
        .bind(target.full_jid.clone())
        .bind(target.nick.clone())
        .bind(target.connection)
        .bind(NODE)
        .bind(kind)
        .bind(new_connection)
        .bind(new_epoch)
    };
    // Rebind needs a different connection with a newer epoch; resume needs a
    // suspended occupancy and an SM session.
    for (kind, new_connection, new_epoch) in [
        ("rebind", Some(target.connection), Some(2)),
        ("rebind", Some(Uuid::new_v4()), Some(1)),
        ("resume", Some(Uuid::new_v4()), Some(2)),
        ("expire", None, None),
    ] {
        let rows = transition(kind, new_connection, new_epoch)
            .fetch_all(&mut *tx)
            .await
            .unwrap();
        assert!(rows.is_empty(), "{kind} transition accepted");
    }
    // A duplicate or oversized renewal batch is malformed.
    let item = serde_json::json!({
        "room_id": room.id, "room_epoch": target.room_epoch,
        "occupant_incarnation": target.incarnation,
        "occupancy_epoch": target.occupancy_epoch,
        "full_jid": target.full_jid, "nick": target.nick,
        "connection_uuid": target.connection, "connection_epoch": 1,
    });
    for batch in [
        serde_json::json!([item.clone(), item.clone()]),
        serde_json::Value::Array(vec![item.clone(); 129]),
    ] {
        let rows =
            sqlx::query("SELECT * FROM northstar_cluster_muc_occupancy_renew_batch($1,$2,60)")
                .bind(batch)
                .bind(NODE)
                .fetch_all(&mut *tx)
                .await
                .unwrap();
        assert!(rows.is_empty());
    }
    let left = transition("leave", None, None)
        .fetch_all(&mut *tx)
        .await
        .unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(occupancy_state(tx, &room).await.0, "left");
    let renewed = target_query(renew, &room, &target)
        .bind(NODE)
        .bind(60)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(renewed, Some(false));
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn cluster_muc_occupancy_authority_follows_durable_rows_and_the_journal() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut *transaction;
    let room = live_room(tx).await;
    let target = seated_owner(tx, &room).await;
    // Affiliation writes must copy the durable affiliation.
    let by_principal: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_cluster_muc_occupancy_set_affiliation($1,$2,NULL,'member')",
    )
    .bind(room.id)
    .bind(room.owner)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(by_principal, Some(false));
    let by_target = target_query(
        "SELECT northstar_cluster_muc_occupancy_set_target_affiliation(
             $1,$2,$3,$4,$5,$6,$7,$8,'outcast')",
        &room,
        &target,
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(by_target, Some(false));
    // Configuration projection needs the room's own configuration version.
    let stale: Option<bool> =
        sqlx::query_scalar("SELECT northstar_cluster_muc_occupancy_apply_configuration($1,$2)")
            .bind(room.id)
            .bind(target.config_version + 1)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(stale, Some(false));
    // Revoking the whole room needs a journalled destroy of this incarnation.
    let sequence: i64 = sqlx::query_scalar(
        "SELECT event_sequence FROM northstar_muc_room_advance_sequences($1,FALSE)",
    )
    .bind(room.id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let record = |operation: Uuid, kind: &'static str| {
        sqlx::query_scalar::<_, Option<bool>>(
            "SELECT northstar_cluster_muc_operation_record(
                 $1,$2,$3,$4,pg_catalog.decode(pg_catalog.repeat('cd',32),'hex'),
                 NULL,NULL,NULL,'system','{}',NULL,NULL,NULL,NULL,NULL,NULL,NULL,1,2,$5,$1,'[]','{}')",
        )
        .bind(operation)
        .bind(room.id)
        .bind(room.epoch)
        .bind(kind)
        .bind(sequence)
    };
    let subject = Uuid::new_v4();
    assert_eq!(
        record(subject, "subject")
            .fetch_one(&mut *tx)
            .await
            .unwrap(),
        Some(true)
    );
    for operation in [Uuid::new_v4(), subject] {
        let rows = sqlx::query("SELECT * FROM northstar_cluster_muc_occupancy_revoke_room($1,$2)")
            .bind(room.id)
            .bind(operation)
            .fetch_all(&mut *tx)
            .await
            .unwrap();
        assert!(rows.is_empty());
    }
    assert_eq!(occupancy_state(tx, &room).await.0, "active");
    let destroy = Uuid::new_v4();
    sqlx::query("SELECT event_sequence FROM northstar_muc_room_advance_sequences($1,FALSE)")
        .bind(room.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    let destroy_sequence: i64 =
        sqlx::query_scalar("SELECT next_event_sequence-1 FROM muc_rooms WHERE id=$1")
            .bind(room.id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    let recorded: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_cluster_muc_operation_record(
             $1,$2,$3,'destroy',pg_catalog.decode(pg_catalog.repeat('cd',32),'hex'),
             NULL,NULL,NULL,'system','{}',NULL,NULL,NULL,NULL,NULL,NULL,NULL,1,2,$4,$1,'[]','{}')",
    )
    .bind(destroy)
    .bind(room.id)
    .bind(room.epoch)
    .bind(destroy_sequence)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(recorded, Some(true));
    let revoked = sqlx::query("SELECT * FROM northstar_cluster_muc_occupancy_revoke_room($1,$2)")
        .bind(room.id)
        .bind(destroy)
        .fetch_all(&mut *tx)
        .await
        .unwrap();
    assert_eq!(revoked.len(), 1);
    assert_eq!(occupancy_state(tx, &room).await.0, "revoked");
    transaction.rollback().await.unwrap();
}

/// Migration 0205: join counts the room's capacity under an exclusive room
/// lock, so a second join that skipped `northstar_muc_room_lock_authority`
/// waits for the first instead of counting the same free seat.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn cluster_muc_join_waits_for_a_concurrent_join_of_the_same_room() {
    let pool = crate::support::operation_mutation_pool().await;
    let mut setup = pool.begin().await.unwrap();
    let room = live_room(&mut setup).await;
    let first_epoch = allocate_occupancy(&mut setup, &room).await;
    let second_epoch = allocate_occupancy(&mut setup, &room).await;
    let version = config_version(&mut setup, &room).await;
    setup.commit().await.unwrap();
    let request = |occupancy_epoch: i64, resource: &str| Join {
        room_epoch: room.epoch,
        incarnation: Uuid::new_v4(),
        occupancy_epoch,
        config_version: version,
        full_jid: format!("{OWNER_BARE_JID}/{resource}"),
        nick: format!("Owner-{resource}"),
        connection: Uuid::new_v4(),
        role: "moderator",
        affiliation: "owner",
        lease: 60,
    };
    // The first join stays uncommitted and keeps its room lock.
    let mut first = pool.begin().await.unwrap();
    assert_eq!(join(&mut first, &room, &request(first_epoch, "a")).await, 1);
    let mut second = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '300ms'")
        .execute(&mut *second)
        .await
        .unwrap();
    let second_stream = Uuid::new_v4();
    crate::support::prove_muc_actor_directly(
        &mut second,
        room.id,
        room.owner,
        &format!("{OWNER_BARE_JID}/b"),
        second_stream,
    )
    .await;
    let error = sqlx::query(
        "SELECT * FROM northstar_cluster_muc_occupancy_join(
             $1,$2,$3,$4,$5,'local',$6,$7,$8,$9,$10,NULL,$11,$12,1,NULL,'moderator','owner',
             '<presence/>',60)",
    )
    .bind(room.id)
    .bind(room.epoch)
    .bind(Uuid::new_v4())
    .bind(second_epoch)
    .bind(version)
    .bind(room.owner)
    .bind(OWNER_BARE_JID)
    .bind(format!("{OWNER_BARE_JID}/b"))
    .bind("Owner-b")
    .bind(nick_key("Owner-b"))
    .bind(NODE)
    .bind(second_stream)
    .fetch_all(&mut *second)
    .await
    .expect_err("a concurrent join must wait for the room lock");
    assert_eq!(
        error
            .as_database_error()
            .and_then(|database| database.code())
            .as_deref(),
        Some("55P03"),
        "{error}"
    );
    second.rollback().await.unwrap();
    first.rollback().await.unwrap();
}

/// Migration 0205: projecting a configuration removes an occupant whose
/// durable affiliation became outcast, or who has none in a members-only
/// room, exactly as an affiliation change does.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL pointing to an isolated PostgreSQL database"]
async fn cluster_muc_configuration_revokes_an_outcast_or_unaffiliated_occupant() {
    let pool = crate::support::operation_mutation_pool().await;
    for members_only_without_affiliation in [false, true] {
        let mut transaction = pool.begin().await.unwrap();
        let tx = &mut *transaction;
        let room = live_room(tx).await;
        seated_owner(tx, &room).await;
        // The durable row changes behind the occupancy, as the fixture owner.
        if members_only_without_affiliation {
            sqlx::query("DELETE FROM muc_affiliations WHERE room_id=$1 AND user_id=$2")
                .bind(room.id)
                .bind(room.owner)
                .execute(&mut *tx)
                .await
                .unwrap();
            sqlx::query("UPDATE muc_rooms SET members_only=TRUE WHERE id=$1")
                .bind(room.id)
                .execute(&mut *tx)
                .await
                .unwrap();
        } else {
            sqlx::query(
                "UPDATE muc_affiliations
                    SET affiliation='outcast',reserved_nick=NULL,reserved_nick_key=NULL
                  WHERE room_id=$1 AND user_id=$2",
            )
            .bind(room.id)
            .bind(room.owner)
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        // An affiliation change advances the room's configuration version.
        let current = config_version(tx, &room).await;
        let applied: Option<bool> =
            sqlx::query_scalar("SELECT northstar_cluster_muc_occupancy_apply_configuration($1,$2)")
                .bind(room.id)
                .bind(current)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        assert_eq!(applied, Some(true));
        let (state, role, affiliation) = occupancy_state(tx, &room).await;
        assert_eq!(state, "revoked");
        assert_eq!(role, "none");
        assert_eq!(
            affiliation,
            if members_only_without_affiliation {
                "none"
            } else {
                "outcast"
            }
        );
        let ended: bool = sqlx::query_scalar(
            "SELECT ended_at IS NOT NULL AND lease_until <= pg_catalog.clock_timestamp()
               FROM cluster_muc_occupancies WHERE room_id=$1",
        )
        .bind(room.id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert!(ended);
        transaction.rollback().await.unwrap();
    }
}
