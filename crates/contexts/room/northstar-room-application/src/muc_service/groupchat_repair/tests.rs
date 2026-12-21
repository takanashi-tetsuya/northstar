use super::*;
use std::sync::Mutex;

const ROOM: &str = "room@conference.example.test";

fn identity(connection: u128) -> LocalMucOccupantIdentity<'static> {
    LocalMucOccupantIdentity {
        room_jid: ROOM,
        nick: "alice",
        full_jid: "alice@example.test/phone",
        connection_id: Uuid::from_u128(connection),
        cluster_epoch: Uuid::from_u128(connection + 100),
    }
}

fn room() -> Uuid {
    Uuid::from_u128(7)
}

struct Repository {
    head: i64,
    entries: Vec<GroupchatRepairEntry>,
    reads: Mutex<Vec<(i64, i64)>>,
}

impl MucGroupchatRepairRepository for Repository {
    async fn groupchat_heads(&self, rooms: &[Uuid]) -> Result<Vec<(Uuid, i64)>> {
        assert!(rooms.len() <= GROUPCHAT_HEADS_BATCH);
        Ok(rooms.iter().map(|room| (*room, self.head)).collect())
    }

    async fn groupchat_repair_range(
        &self,
        _room_id: Uuid,
        after: i64,
        through: i64,
    ) -> Result<Vec<GroupchatRepairEntry>> {
        assert!(through - after <= GROUPCHAT_REPAIR_SPAN);
        self.reads.lock().unwrap().push((after, through));
        Ok(self
            .entries
            .iter()
            .filter(|entry| entry.sequence > after && entry.sequence <= through)
            .cloned()
            .collect())
    }

    async fn reap_groupchat_ledger(&self, _limit: i32) -> Result<u64> {
        Ok(0)
    }
}

#[derive(Default)]
struct Sink {
    gone: Mutex<Vec<Uuid>>,
    delivered: Mutex<Vec<(Uuid, String, String)>>,
}

impl GroupchatRepairSink for Sink {
    fn is_live(&self, identity: LocalMucOccupantIdentity<'_>) -> bool {
        !self.gone.lock().unwrap().contains(&identity.connection_id)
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

fn entry(sequence: i64, archived: bool) -> GroupchatRepairEntry {
    GroupchatRepairEntry {
        sequence,
        sender_jid: archived.then(|| "bob@example.test/laptop".to_owned()),
        stanza: archived.then(|| {
            format!("<message xmlns='jabber:client' from='{ROOM}/bob' to='{ROOM}' type='groupchat'><body>{sequence}</body></message>")
        }),
        created_at: archived.then(|| {
            northstar_time::DateTime::parse_from_rfc3339("2026-12-21T07:00:00Z")
                .unwrap()
                .with_timezone(&northstar_time::Utc)
        }),
    }
}

#[tokio::test]
async fn a_lost_sequence_is_refilled_once_with_a_delay() {
    let cursors = MucGroupchatCursors::default();
    cursors.register(identity(1), room(), 0);
    assert!(cursors.admit(identity(1), room(), 1).deliver());
    assert!(cursors.admit(identity(1), room(), 3).deliver());
    let repository = Repository {
        head: 3,
        entries: vec![entry(1, true), entry(2, true), entry(3, true)],
        reads: Mutex::default(),
    };
    let sink = Sink::default();
    // The first round only notes the gap.
    let first = repair_round(&cursors, &repository, &sink).await.unwrap();
    assert_eq!(first.repaired, 0);
    let second = repair_round(&cursors, &repository, &sink).await.unwrap();
    assert_eq!((second.repaired, second.unrecoverable), (1, 0));
    let delivered = sink.delivered.lock().unwrap().clone();
    assert_eq!(delivered.len(), 1);
    let (connection, stanza, sender) = &delivered[0];
    assert_eq!(*connection, Uuid::from_u128(1));
    assert_eq!(sender, "bob@example.test/laptop");
    assert!(stanza.contains("<body>2</body>"));
    assert!(
        stanza.contains("to=\"alice@example.test/phone\"")
            || stanza.contains("to='alice@example.test/phone'")
    );
    assert!(stanza.contains("urn:xmpp:delay") && stanza.contains("2026-12-21T07:00:00Z"));
    // A late live envelope for sequence 2 is a duplicate, and nothing repeats.
    assert!(!cursors.admit(identity(1), room(), 2).deliver());
    for _ in 0..3 {
        repair_round(&cursors, &repository, &sink).await.unwrap();
    }
    assert_eq!(sink.delivered.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn unarchived_sequences_advance_without_delivery() {
    let cursors = MucGroupchatCursors::default();
    cursors.register(identity(1), room(), 0);
    let repository = Repository {
        head: 2,
        entries: vec![entry(1, false)],
        reads: Mutex::default(),
    };
    let sink = Sink::default();
    repair_round(&cursors, &repository, &sink).await.unwrap();
    let round = repair_round(&cursors, &repository, &sink).await.unwrap();
    // Sequence 1 is in the ledger without an archive row; 2 is gone.
    assert_eq!((round.repaired, round.unrecoverable), (0, 2));
    assert!(sink.delivered.lock().unwrap().is_empty());
    let key = northstar_room_core::occupancy::GroupchatRouteKey::of(&identity(1));
    assert_eq!(cursors.delivered_through(&key), Some(2));
}

#[tokio::test]
async fn routes_of_one_room_share_one_bounded_read() {
    let cursors = MucGroupchatCursors::default();
    cursors.register(identity(1), room(), 0);
    cursors.register(identity(2), room(), 5);
    let repository = Repository {
        head: 10_000,
        entries: Vec::new(),
        reads: Mutex::default(),
    };
    let sink = Sink::default();
    repair_round(&cursors, &repository, &sink).await.unwrap();
    repair_round(&cursors, &repository, &sink).await.unwrap();
    assert_eq!(
        *repository.reads.lock().unwrap(),
        vec![(0, GROUPCHAT_REPAIR_SPAN)]
    );
}

#[tokio::test]
async fn a_departed_route_is_neither_repaired_nor_kept() {
    let cursors = MucGroupchatCursors::default();
    cursors.register(identity(1), room(), 0);
    let repository = Repository {
        head: 3,
        entries: vec![entry(1, true)],
        reads: Mutex::default(),
    };
    let sink = Sink::default();
    repair_round(&cursors, &repository, &sink).await.unwrap();
    sink.gone.lock().unwrap().push(Uuid::from_u128(1));
    let round = repair_round(&cursors, &repository, &sink).await.unwrap();
    assert_eq!(round.repaired, 0);
    assert!(sink.delivered.lock().unwrap().is_empty());
    // The fresh registration is still within its grace period.
    assert_eq!(cursors.len(), 1);
}
