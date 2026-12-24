//! What reaches a person through a channel from somebody they block, and what a
//! channel answers when one of its lists is full.

use super::*;
use crate::channel_delivery::{deliver_channel_stanza, ChannelStanzaDatabaseLane};
use crate::channel_delivery::{ChannelStanzaDelivery, ChannelStanzaDeliveryOutcome};
use crate::message::process_private_message;
use northstar_room_core::mix::MixRealJid;

const SENDER: &str = "mallory@remote.test";

fn recipient() -> MixParticipant {
    MixParticipant {
        participant_id: Uuid::from_u128(94),
        jid: "bob@local.test".into(),
        nick: Some("Bob".into()),
    }
}

/// Whether anything was stored for the recipient or offered to a session.
fn delivered(context: &Context) -> bool {
    context.state.calls().iter().any(|call| {
        matches!(
            call,
            Call::Archive(..) | Call::Sessions(_) | Call::Nodes(..) | Call::Cluster(..)
        )
    })
}

#[tokio::test]
async fn a_channel_carries_nothing_from_a_blocked_sender() {
    for (label, sender, blocked, reaches) in [
        ("blocked sender", Some(SENDER), Some(SENDER), false),
        (
            "other sender",
            Some("alice@remote.test"),
            Some(SENDER),
            true,
        ),
        ("event of the channel", None, Some(SENDER), true),
        ("nobody blocked", Some(SENDER), None, true),
    ] {
        for durable in [false, true] {
            let context = Context::new(1);
            *context.state.blocked_sender.lock().unwrap() = blocked.map(str::to_owned);
            // The durable lane reads the sender with its lease and must not
            // need the live field.
            *context.state.claimed_sender.lock().unwrap() =
                sender.map(|jid| MixRealJid::parse(jid).unwrap());
            let recipient = recipient();
            let source = row(false).source;
            let result = deliver_channel_stanza(
                context.as_ref(),
                ChannelStanzaDelivery {
                    delivery_id: durable.then_some(source.delivery_id),
                    mix_source: durable.then_some(source),
                    channel_jid: "room@mix.local.test",
                    sender: sender.filter(|_| !durable),
                    recipient: &recipient,
                    stanza: "<message to='bob@local.test'><body>hi</body></message>".into(),
                    authoritative_stanza_id: Some(Uuid::from_u128(95)),
                    archive: true,
                    encrypted: false,
                    durable,
                    database_lane: if durable {
                        ChannelStanzaDatabaseLane::DurableOutbox
                    } else {
                        ChannelStanzaDatabaseLane::LiveIngress
                    },
                },
            )
            .await;
            assert_eq!(delivered(&context), reaches, "{label} {durable}");
            if !reaches {
                // Settled, so no dead letter and no retry.
                assert_eq!(
                    result.unwrap(),
                    ChannelStanzaDeliveryOutcome::CompletedByClaimingWorker,
                    "{label} {durable}"
                );
            }
        }
    }
}

#[tokio::test]
async fn a_private_message_from_a_blocked_participant_vanishes_without_an_answer() {
    let target =
        CanonicalJid::parse(&format!("{}#room@mix.local.test", Uuid::from_u128(94))).unwrap();
    let raw = format!(
        "<message xmlns='jabber:client' type='chat' id='pm' to='{target}'><body>hi</body></message>"
    );
    let mut answers = Vec::new();
    for blocked in [false, true] {
        let context = Context::new(1);
        *context.state.blocked_sender.lock().unwrap() = blocked.then(|| SENDER.to_owned());
        let host = reflection_host(context.clone());
        answers.push(
            process_private_message(&host, SENDER, &format!("{SENDER}/pc"), &raw, &target)
                .await
                .unwrap(),
        );
        assert_eq!(delivered(&context), !blocked);
    }
    assert_eq!(answers, [None, None]);
}

#[tokio::test]
async fn a_full_list_is_a_resource_constraint() {
    let context = Context::new(1);
    let host = reflection_host(context.clone());
    let publish = |node: &str| IqOperation::PubSubPublish {
        node: node.into(),
        item_count: 1,
        item_ids: vec!["mallory@remote.test".into()],
        fields: BTreeMap::new(),
        payloads: vec![String::new()],
    };
    for operation in [
        publish(NODE_ALLOWED),
        publish(NODE_BANNED),
        IqOperation::IssueMixInvitation {
            invitee: Some(MixRealJid::parse("mallory@remote.test").unwrap()),
        },
    ] {
        let request = OwnedIq {
            id: "full".into(),
            kind: "set".into(),
            from: Some("owner@local.test/pc".into()),
            to: Some("room@mix.local.test".into()),
            operation,
        };
        let reply = handle_channel_iq(
            &host,
            &request,
            "owner@local.test",
            "room@mix.local.test",
            "owner@local.test/pc",
            None,
            None,
        )
        .await
        .unwrap();
        assert!(reply.contains("type='wait'"), "{reply}");
        assert!(reply.contains("<resource-constraint"), "{reply}");
    }
    assert!(context
        .state
        .calls()
        .contains(&Call::Access("mallory@remote.test".into(), true)));
}
