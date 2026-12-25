use super::*;

const ROOM: &str = "room@conference.example.com";

fn identity(connection: u128) -> LocalMucOccupantIdentity<'static> {
    LocalMucOccupantIdentity {
        room_jid: ROOM,
        nick: "alice",
        full_jid: "alice@example.com/phone",
        connection_id: Uuid::from_u128(connection),
        cluster_epoch: Uuid::from_u128(connection + 100),
    }
}

fn room() -> Uuid {
    Uuid::from_u128(7)
}

#[test]
fn live_and_repaired_sequences_reach_a_route_once() {
    let cursors = MucGroupchatCursors::default();
    cursors.register(identity(1), room(), 4);
    assert_eq!(
        cursors.admit(identity(1), room(), 4),
        GroupchatAdmission::Duplicate
    );
    assert!(cursors.admit(identity(1), room(), 5).deliver());
    assert!(cursors.admit(identity(1), room(), 7).deliver());
    assert_eq!(
        cursors.admit(identity(1), room(), 7),
        GroupchatAdmission::Duplicate
    );
    let key = GroupchatRouteKey::of(&identity(1));
    assert_eq!(cursors.delivered_through(&key), Some(5));
    // The repair delivers 6 once; the late live envelope for 6 is a duplicate.
    assert!(cursors.admit(identity(1), room(), 6).deliver());
    assert_eq!(cursors.delivered_through(&key), Some(7));
    assert_eq!(
        cursors.admit(identity(1), room(), 6),
        GroupchatAdmission::Duplicate
    );
}

#[test]
fn a_gap_is_repaired_only_after_it_persists_for_a_round() {
    let cursors = MucGroupchatCursors::default();
    cursors.register(identity(1), room(), 0);
    assert!(cursors.admit(identity(1), room(), 1).deliver());
    let heads = HashMap::from([(room(), 3)]);
    // First round: in-flight envelopes may still arrive.
    assert!(cursors.plan(&heads).is_empty());
    let repairs = cursors.plan(&heads);
    assert_eq!(repairs.len(), 1);
    assert_eq!((repairs[0].after, repairs[0].through), (1, 3));
    assert_eq!(repairs[0].identity().connection_id, Uuid::from_u128(1));
    // Once delivered, the route is no longer behind.
    assert!(cursors.admit(identity(1), room(), 2).deliver());
    assert!(cursors.admit(identity(1), room(), 3).deliver());
    assert!(cursors.plan(&heads).is_empty());
    assert!(cursors.plan(&heads).is_empty());
}

#[test]
fn a_trailing_loss_is_found_through_the_room_head() {
    let cursors = MucGroupchatCursors::default();
    cursors.register(identity(1), room(), 10);
    // No later envelope arrives; only the database head shows sequence 11.
    let heads = HashMap::from([(room(), 11)]);
    assert!(cursors.plan(&heads).is_empty());
    let repairs = cursors.plan(&heads);
    assert_eq!((repairs[0].after, repairs[0].through), (10, 11));
}

#[test]
fn a_repair_range_is_bounded() {
    let cursors = MucGroupchatCursors::default();
    cursors.register(identity(1), room(), 0);
    let heads = HashMap::from([(room(), 10_000)]);
    cursors.plan(&heads);
    let repairs = cursors.plan(&heads);
    assert_eq!(repairs[0].through - repairs[0].after, GROUPCHAT_REPAIR_SPAN);
}

#[test]
fn a_gap_beyond_the_ahead_limit_is_given_up() {
    let cursors = MucGroupchatCursors::default();
    cursors.register(identity(1), room(), 0);
    let limit = i64::try_from(GROUPCHAT_AHEAD_LIMIT).unwrap();
    for sequence in 2..=limit + 1 {
        assert_eq!(
            cursors.admit(identity(1), room(), sequence),
            GroupchatAdmission::Deliver
        );
    }
    assert_eq!(
        cursors.admit(identity(1), room(), limit + 2),
        GroupchatAdmission::DeliverAfterGapSkipped
    );
    let key = GroupchatRouteKey::of(&identity(1));
    assert_eq!(cursors.delivered_through(&key), Some(limit + 2));
    assert_eq!(
        cursors.admit(identity(1), room(), 1),
        GroupchatAdmission::Duplicate
    );
}

#[test]
fn an_untracked_route_starts_at_its_first_sequence() {
    let cursors = MucGroupchatCursors::default();
    assert!(cursors.admit(identity(2), room(), 40).deliver());
    let key = GroupchatRouteKey::of(&identity(2));
    assert_eq!(cursors.delivered_through(&key), Some(40));
    assert_eq!(
        cursors.admit(identity(2), room(), 39),
        GroupchatAdmission::Duplicate
    );
    // A recreated room under the same address restarts the cursor.
    assert!(cursors.admit(identity(2), Uuid::from_u128(8), 1).deliver());
    assert_eq!(cursors.delivered_through(&key), Some(1));
}

#[test]
fn a_resumed_stream_keeps_its_cursor() {
    let cursors = MucGroupchatCursors::default();
    cursors.register(identity(1), room(), 0);
    let resumed = LocalMucOccupantIdentity {
        connection_id: Uuid::from_u128(9),
        ..identity(1)
    };
    // 2 reaches the new connection before 1, which was on its way during the
    // resume.
    assert!(cursors.admit(resumed, room(), 2).deliver());
    assert!(cursors.admit(resumed, room(), 1).deliver());
    let heads = HashMap::from([(room(), 3)]);
    cursors.plan(&heads);
    let repairs = cursors.plan(&heads);
    assert_eq!((repairs[0].after, repairs[0].through), (2, 3));
    assert_eq!(repairs[0].identity().connection_id, resumed.connection_id);
}

#[test]
fn cursors_of_departed_routes_are_removed() {
    let cursors = MucGroupchatCursors::default();
    cursors.register(identity(1), room(), 0);
    cursors.register(identity(2), room(), 0);
    assert_eq!(cursors.rooms(), vec![room()]);
    // A fresh registration survives until its route is published.
    assert_eq!(cursors.retain(GROUPCHAT_REGISTRATION_GRACE, |_| false), 0);
    let removed = cursors.retain(std::time::Duration::ZERO, |route| {
        route.connection_id == Uuid::from_u128(1)
    });
    assert_eq!((removed, cursors.len()), (1, 1));
    cursors.retain(std::time::Duration::ZERO, |_| false);
    assert!(cursors.is_empty());
    assert!(cursors.rooms().is_empty());
}

#[test]
fn duplicates_and_skipped_gaps_are_counted() {
    let cursors = MucGroupchatCursors::default();
    cursors.register(identity(1), room(), 3);
    cursors.admit(identity(1), room(), 3);
    cursors.admit(identity(1), room(), 2);
    assert_eq!(cursors.take_counts(), (2, 0));
    assert_eq!(cursors.take_counts(), (0, 0));
}

#[test]
fn non_positive_sequences_are_never_delivered() {
    let cursors = MucGroupchatCursors::default();
    assert_eq!(
        cursors.admit(identity(1), room(), 0),
        GroupchatAdmission::Duplicate
    );
    assert!(cursors.is_empty());
}
