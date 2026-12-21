use super::*;
use uuid::Uuid;

#[test]
fn exact_broadcast_splits_at_the_route_limit_without_losing_routes() {
    let routes: Vec<_> = (1..=MUC_ROUTE_ENVELOPE_LIMIT + 1)
        .map(|index| MucOccupantRoute {
            nick: format!("nick-{index}"),
            full_jid: format!("user-{index}@example.test/phone"),
            connection_id: Uuid::from_u128(index as u128),
            cluster_epoch: Uuid::from_u128(1),
        })
        .collect();
    let borrowed: Vec<_> = routes.iter().collect();
    let room = "room@conference.example.test";
    let sender = "alice@example.test/phone";
    let groupchat = GroupchatSequence {
        room_id: Uuid::from_u128(9),
        sequence: 41,
    };
    let payloads: Vec<_> =
        exact_broadcast_payloads(room, "<message/>", Some(sender), Some(groupchat), &borrowed)
            .collect();
    assert_eq!(payloads.len(), 2);
    assert_eq!(
        payloads[0]["audience"].as_array().unwrap().len(),
        MUC_ROUTE_ENVELOPE_LIMIT
    );
    assert_eq!(payloads[1]["audience"].as_array().unwrap().len(), 1);
    let mut decoded = Vec::new();
    for payload in payloads {
        assert_eq!(
            payload["envelope_version"],
            MUC_EXACT_ROUTE_ENVELOPE_VERSION
        );
        assert_eq!(payload["target"], room);
        assert_eq!(payload["stanza"], "<message/>");
        assert_eq!(payload["real_sender"], sender);
        // Every split envelope carries the same room sequence (0250).
        assert_eq!(
            serde_json::from_value::<GroupchatSequence>(payload["groupchat"].clone()).unwrap(),
            groupchat
        );
        decoded.extend(
            serde_json::from_value::<Vec<MucOccupantRoute>>(payload["audience"].clone()).unwrap(),
        );
    }
    assert_eq!(decoded, routes);
}

#[test]
fn an_unsequenced_broadcast_has_no_groupchat_field() {
    let route = MucOccupantRoute {
        nick: "nick".into(),
        full_jid: "user@example.test/phone".into(),
        connection_id: Uuid::from_u128(1),
        cluster_epoch: Uuid::from_u128(2),
    };
    let payload = exact_broadcast_payload(
        "room@conference.example.test",
        "<message/>",
        None,
        None,
        &[&route],
    );
    assert!(payload.get("groupchat").is_none());
}
