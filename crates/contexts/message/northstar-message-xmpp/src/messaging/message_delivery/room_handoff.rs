//! Hands a client message addressed to a MIX channel or a MUC room to the
//! room contexts, then sends the sender's Carbons for an accepted MUC copy.

use super::*;
use northstar_xmpp_types::jid::CanonicalJid;

pub(super) async fn route<S: MessageSession>(
    session: &S,
    root: Node<'_, '_>,
    target_jid: &CanonicalJid,
    routed_raw: &str,
    from: &str,
    message_admission_lease: &mut Option<MessageAdmissionLease>,
) -> Result<Option<S::Action>> {
    if let Some(action) = session.try_mix_message(root, routed_raw).await? {
        if action.is_none() {
            finalize_message_admission(session, message_admission_lease, "mix").await;
        }
        return Ok(Some(action));
    }
    if target_jid.domainpart() != session.muc_domain() {
        return Ok(None);
    }
    let state = session.host();
    let action = session.muc_message(root, routed_raw).await?;
    if action.is_none() {
        finalize_message_admission(session, message_admission_lease, "muc").await;
    }
    if action.is_none() && should_carbon(root) {
        let origin = carbons::origin(session);
        let room_jid = target_jid.bare();
        let muc_scope = target_jid.resourcepart().and_then(|_| {
            session
                .joined_room_nick(&room_jid)
                .map(|nick| (room_jid.clone(), nick))
        });
        let forwarded = set_from(routed_raw, from);
        if target_jid.resourcepart().is_none() {
            // Mediated invitations are addressed to the room bare
            // JID and are explicitly Carbon-eligible under rules:0.
            send_sent_carbons_from(state, from, &forwarded, None, None, origin.as_ref()).await;
        } else if let Some((room_jid, nick)) = muc_scope.as_ref() {
            send_sent_carbons_from(
                state,
                from,
                &forwarded,
                None,
                Some((room_jid.as_str(), nick.as_str())),
                origin.as_ref(),
            )
            .await;
        }
    }
    Ok(Some(action))
}
