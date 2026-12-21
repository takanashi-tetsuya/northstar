//! Migration 0250: a per-room groupchat sequence, its short ledger, and the
//! per-route cursors that let a node refill a lost cross-node groupchat
//! from the MUC archive once (design cluster-reliability.zh-TW.md 4.1).

use super::muc_live_audience::Fixture;
use northstar_room_application::muc_service::groupchat_repair::{
    repair_round, GroupchatRepairSink,
};
use northstar_room_application::muc_service::{GroupchatSequence, MucGroupchatRepairRepository};
use northstar_room_core::occupancy::{
    GroupchatRepair, LocalMucOccupantIdentity, MucGroupchatCursors,
};
use northstar_workflows::room_effects::PostgresMucRepository;
use sqlx::PgPool;
use std::sync::Mutex;
use std::time::Duration;
use uuid::Uuid;

/// A node's local routes as the repair sees them: always live; every
/// delivery is recorded.
#[derive(Default)]
struct RecordingSink {
    delivered: Mutex<Vec<(Uuid, String, String)>>,
}

impl GroupchatRepairSink for RecordingSink {
    fn is_live(&self, _identity: LocalMucOccupantIdentity<'_>) -> bool {
        true
    }

    async fn deliver(&self, route: &GroupchatRepair, stanza: String, real_sender: &str) -> bool {
        self.delivered.lock().unwrap().push((
            route.key.connection_id,
            stanza,
            real_sender.to_owned(),
        ));
        true
    }
}

async fn allocate(pool: &PgPool, room: Uuid, message: Option<Uuid>) -> Option<i64> {
    sqlx::query_scalar("SELECT northstar_muc_groupchat_sequence_allocate($1,$2)")
        .bind(room)
        .bind(message)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn observe(pool: &PgPool, room: Uuid) -> Option<i64> {
    sqlx::query_scalar("SELECT northstar_muc_groupchat_sequence_observe($1)")
        .bind(room)
        .fetch_one(pool)
        .await
        .unwrap()
}

fn groupchat(
    audience: Option<&northstar_room_application::muc_service::LiveAudience>,
) -> GroupchatSequence {
    audience
        .and_then(|audience| audience.groupchat())
        .expect("a cluster admission carries its room sequence")
}

#[tokio::test]
#[ignore = "requires PostgreSQL; run scripts/muc-db-wsl.sh"]
async fn a_lost_groupchat_is_refilled_once_from_the_archive() {
    let fixture = Fixture::new().await;
    let room = fixture.room.id;
    assert_eq!(observe(&fixture.pool, room).await, Some(0));
    let cursors = MucGroupchatCursors::default();
    let identity = LocalMucOccupantIdentity {
        room_jid: "live-audience@conference.local.test",
        nick: &fixture.owner.nick,
        full_jid: &fixture.owner.full_jid,
        connection_id: fixture.owner.connection_uuid,
        cluster_epoch: fixture.owner.occupant_incarnation,
    };
    cursors.register(identity, room, 0);

    // 1: archived; 2: not archived; 3: a moderator retraction of 1;
    // 4: archived. Sequences follow the admissions.
    let first = fixture.discussion(true);
    let first_commit = fixture
        .service
        .execute_muc_live_discussion(&first)
        .await
        .unwrap();
    let unarchived = fixture
        .service
        .execute_muc_live_discussion(&fixture.discussion(false))
        .await
        .unwrap();
    let retraction = fixture.start_retraction(first.id).await.unwrap();
    let fourth = fixture
        .service
        .execute_muc_live_discussion(&fixture.discussion(true))
        .await
        .unwrap();
    let sequences: Vec<i64> = [
        first_commit.audience.as_ref(),
        unarchived.audience.as_ref(),
        retraction.audience.as_ref(),
        fourth.audience.as_ref(),
    ]
    .into_iter()
    .map(|audience| {
        let sequence = groupchat(audience);
        assert_eq!(sequence.room_id, room);
        sequence.sequence
    })
    .collect();
    assert_eq!(sequences, vec![1, 2, 3, 4]);

    // The node received the live envelopes of 1 and 4 only.
    assert!(cursors.admit(identity, room, 1).deliver());
    assert!(cursors.admit(identity, room, 4).deliver());
    let repository = PostgresMucRepository::new(fixture.pool.clone());
    let sink = RecordingSink::default();
    let noted = repair_round(&cursors, &repository, &sink).await.unwrap();
    assert_eq!(
        noted.repaired, 0,
        "the first round waits for in-flight envelopes"
    );
    let round = repair_round(&cursors, &repository, &sink).await.unwrap();
    assert_eq!((round.repaired, round.unrecoverable), (1, 1));
    {
        let delivered = sink.delivered.lock().unwrap();
        assert_eq!(delivered.len(), 1);
        let (connection, stanza, sender) = &delivered[0];
        assert_eq!(*connection, fixture.owner.connection_uuid);
        assert_eq!(sender, &fixture.owner.full_jid);
        assert!(stanza.contains("retracted") && stanza.contains("urn:xmpp:delay"));
    }
    // The late live envelope of 3 is a duplicate; later rounds add nothing.
    assert!(!cursors.admit(identity, room, 3).deliver());
    for _ in 0..3 {
        let round = repair_round(&cursors, &repository, &sink).await.unwrap();
        assert_eq!((round.repaired, round.unrecoverable), (0, 0));
    }
    assert_eq!(sink.delivered.lock().unwrap().len(), 1);
    assert_eq!(
        repository.groupchat_heads(&[room]).await.unwrap(),
        vec![(room, 4)]
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires PostgreSQL; run scripts/muc-db-wsl.sh"]
async fn groupchat_sequences_follow_commit_order_and_split_joins() {
    let fixture = Fixture::new().await;
    let pool = &fixture.pool;
    let room = fixture.room.id;

    // A rolled-back allocation leaves no hole.
    let mut rolled_back = pool.begin().await.unwrap();
    let held: Option<i64> =
        sqlx::query_scalar("SELECT northstar_muc_groupchat_sequence_allocate($1,NULL)")
            .bind(room)
            .fetch_one(&mut *rolled_back)
            .await
            .unwrap();
    assert_eq!(held, Some(1));
    rolled_back.rollback().await.unwrap();
    assert_eq!(allocate(pool, room, None).await, Some(1));

    // A join observing while an allocation is uncommitted waits for it and
    // then sees it: every later sequence captured the joiner.
    let mut admission = pool.begin().await.unwrap();
    let pending: Option<i64> =
        sqlx::query_scalar("SELECT northstar_muc_groupchat_sequence_allocate($1,NULL)")
            .bind(room)
            .fetch_one(&mut *admission)
            .await
            .unwrap();
    assert_eq!(pending, Some(2));
    let observer_pool = pool.clone();
    let observer = tokio::spawn(async move { observe(&observer_pool, room).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !observer.is_finished(),
        "the observer waits for the allocation"
    );
    admission.commit().await.unwrap();
    assert_eq!(observer.await.unwrap(), Some(2));

    // An allocation waits for a join holding the counter FOR SHARE.
    let mut join = pool.begin().await.unwrap();
    let joined_at: Option<i64> =
        sqlx::query_scalar("SELECT northstar_muc_groupchat_sequence_observe($1)")
            .bind(room)
            .fetch_one(&mut *join)
            .await
            .unwrap();
    assert_eq!(joined_at, Some(2));
    let allocator_pool = pool.clone();
    let allocator = tokio::spawn(async move { allocate(&allocator_pool, room, None).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !allocator.is_finished(),
        "the allocation waits for the join"
    );
    join.commit().await.unwrap();
    assert_eq!(allocator.await.unwrap(), Some(3));

    // Only an archive row this transaction wrote in this room can be named.
    let other_room = Uuid::new_v4();
    sqlx::query("INSERT INTO muc_rooms(id, localpart) VALUES ($1, 'other-room')")
        .bind(other_room)
        .execute(pool)
        .await
        .unwrap();
    let foreign = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO muc_messages(id, room_id, sender_jid, nick, stanza, encrypted)
         VALUES ($1, $2, 'mallory@local.test/x', 'mallory', '<message/>', FALSE)",
    )
    .bind(foreign)
    .bind(other_room)
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(allocate(pool, room, Some(foreign)).await, None);
    let old = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO muc_messages(id, room_id, sender_jid, nick, stanza, encrypted)
         VALUES ($1, $2, 'alice@local.test/phone', 'alice', '<message/>', FALSE)",
    )
    .bind(old)
    .bind(room)
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(
        allocate(pool, room, Some(old)).await,
        None,
        "written by another transaction"
    );
    assert_eq!(
        allocate(pool, Uuid::new_v4(), None).await,
        None,
        "missing room"
    );
    assert_eq!(observe(pool, Uuid::new_v4()).await, None, "missing room");
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires PostgreSQL; run scripts/muc-db-wsl.sh"]
async fn groupchat_ledger_reads_are_bounded_and_rows_are_reaped() {
    let fixture = Fixture::new().await;
    let pool = &fixture.pool;
    let room = fixture.room.id;
    let allocated: i64 = sqlx::query_scalar(
        "SELECT COUNT(northstar_muc_groupchat_sequence_allocate($1, NULL))
           FROM generate_series(1, 10005)",
    )
    .bind(room)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(allocated, 10_005);
    let (rows, oldest): (i64, i64) =
        sqlx::query_as("SELECT COUNT(*), MIN(sequence) FROM muc_groupchat_ledger WHERE room_id=$1")
            .bind(room)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        (rows, oldest),
        (10_000, 6),
        "at most 10,000 ledger rows per room"
    );

    let repository = PostgresMucRepository::new(pool.clone());
    // A trimmed sequence is simply absent; the caller treats it as lost.
    let range = repository
        .groupchat_repair_range(room, 0, 10)
        .await
        .unwrap();
    assert_eq!(
        range.iter().map(|entry| entry.sequence).collect::<Vec<_>>(),
        (6..=10).collect::<Vec<_>>()
    );
    assert!(range.iter().all(|entry| entry.stanza.is_none()));
    assert!(repository
        .groupchat_repair_range(room, 0, 257)
        .await
        .is_err());
    assert!(repository.groupchat_repair_range(room, 5, 5).await.is_err());
    let too_many: Vec<Uuid> = (0..257).map(|_| Uuid::new_v4()).collect();
    assert!(repository.groupchat_heads(&too_many).await.is_err());
    let raw_heads = sqlx::query("SELECT * FROM northstar_muc_groupchat_sequence_heads($1)")
        .bind(&too_many)
        .fetch_all(pool)
        .await;
    assert!(
        raw_heads.is_err(),
        "the database bounds the heads query too"
    );

    // Rows older than 15 minutes are reaped in bounded batches.
    sqlx::query(
        "UPDATE muc_groupchat_ledger SET created_at = clock_timestamp() - interval '16 minutes'
          WHERE room_id=$1 AND sequence <= 1000",
    )
    .bind(room)
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(repository.reap_groupchat_ledger(0).await.unwrap(), 0);
    assert_eq!(repository.reap_groupchat_ledger(5_001).await.unwrap(), 0);
    assert_eq!(repository.reap_groupchat_ledger(500).await.unwrap(), 500);
    assert_eq!(repository.reap_groupchat_ledger(5_000).await.unwrap(), 495);
    assert_eq!(repository.reap_groupchat_ledger(5_000).await.unwrap(), 0);
    let remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM muc_groupchat_ledger WHERE room_id=$1")
            .bind(room)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(remaining, 9_005);
    // The counter survives the reap, so the head is unchanged.
    assert_eq!(
        repository.groupchat_heads(&[room]).await.unwrap(),
        vec![(room, 10_005)]
    );
    fixture.cleanup().await;
}
