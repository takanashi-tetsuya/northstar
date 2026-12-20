//! A local occupant retracting their own room message: the original is
//! checked against the actor, replaced by a tombstone and the retraction is
//! committed before the live audience is returned for fan-out.

use super::*;
use northstar_room_application::muc_service::LiveAudience;

#[expect(
    clippy::too_many_arguments,
    reason = "the admitted groupchat context the retraction commit reads"
)]
pub(super) async fn commit<S: MucSession>(
    session: &S,
    root: Node<'_, '_>,
    from: &str,
    room: &MucRoom,
    room_jid: &str,
    own: &Occupant<S::Host>,
    target_id: uuid::Uuid,
    facts: &northstar_room_core::MucRequestFacts,
    stable_id: uuid::Uuid,
    actor_scope: &str,
    rewritten: &str,
    actor_authority: MucActorAuthority,
) -> Result<ControlFlow<MucAction, Option<LiveAudience>>> {
    let Some(original) = session
        .host()
        .muc_service()
        .local_message_by_id(room.id, target_id)
        .await?
    else {
        return Ok(ControlFlow::Break(MucAction::Send(muc_stanza_error(
            root,
            from,
            "cancel",
            "item-not-found",
        ))));
    };
    if canonical_bare_key(&original.sender_jid).ok().as_deref() != Some(actor_scope) {
        return Ok(ControlFlow::Break(MucAction::Send(muc_stanza_error(
            root,
            from,
            "auth",
            "forbidden",
        ))));
    }
    let Ok(original_document) = roxmltree::Document::parse(&original.stanza) else {
        return Ok(ControlFlow::Break(MucAction::Send(muc_stanza_error(
            root,
            from,
            "wait",
            "internal-server-error",
        ))));
    };
    let original_root = original_document.root_element();
    if original_root.tag_name().name() != "message"
        || original_root.attribute("type") != Some("groupchat")
    {
        return Ok(ControlFlow::Break(MucAction::Send(muc_stanza_error(
            root,
            from,
            "modify",
            "not-acceptable",
        ))));
    }
    let stamp = facts.at;
    let retraction_message_id = root
        .attribute("id")
        .map(str::to_owned)
        .unwrap_or_else(|| stable_id.to_string());
    let tombstone = XmlElement::namespaced("message", "jabber:client")
        .attr("from", original_root.attribute("from").unwrap_or(room_jid))
        .attr("to", room_jid)
        .attr("type", "groupchat")
        .attr("id", original_root.attribute("id").unwrap_or_default())
        .child(
            XmlElement::namespaced("stanza-id", "urn:xmpp:sid:0")
                .attr("id", target_id)
                .attr("by", room_jid),
        )
        .child(
            XmlElement::namespaced("occupant-id", "urn:xmpp:occupant-id:0").attr(
                "id",
                muc_occupant_id(&room.occupant_id_secret, &original.sender_jid),
            ),
        )
        .child(
            XmlElement::namespaced("retracted", "urn:xmpp:message-retract:1")
                .attr("id", &retraction_message_id)
                .attr("stamp", stamp.format("%Y-%m-%dT%H:%M:%SZ")),
        )
        .finish();
    session.enter_frame_stage(MucFrameStage::Admission);
    let commit = session
        .host()
        .muc_service()
        .execute_muc_live_retraction(MucRetractionCommand {
            mutation: MucRetractionMutation {
                action_id: stable_id,
                room_id: room.id,
                target_id,
                expected_stanza: &original.stanza,
                actor_scope,
                sender_jid: from,
                nick: &own.nick,
                tombstone: &tombstone,
                action_stanza: rewritten,
                reason: None,
                kind: MucRetractionKind::Author,
                authority: actor_authority,
                actor_credential: None,
            },
        })
        .await?;
    match commit.outcome {
        MucRetractionOutcome::Applied => Ok(ControlFlow::Continue(commit.audience)),
        MucRetractionOutcome::Unauthorized => Ok(ControlFlow::Break(MucAction::Send(
            muc_stanza_error(root, from, "auth", "forbidden"),
        ))),
        MucRetractionOutcome::Conflict | MucRetractionOutcome::Stale => Ok(ControlFlow::Break(
            MucAction::Send(muc_stanza_error(root, from, "cancel", "conflict")),
        )),
    }
}
