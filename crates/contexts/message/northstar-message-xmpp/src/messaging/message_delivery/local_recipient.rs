//! Resolves the local account a direct message is addressed to and applies
//! the RFC 6121 bare-account routing rule for its message type.

use super::*;
use northstar_message_application::messaging::LocalRecipient;
use northstar_xmpp_types::jid::CanonicalJid;

/// Where the recipient account comes from.
pub(super) enum RecipientSource {
    /// A direct MUC invitation already resolved its invitee, if any.
    Invitation(Option<LocalRecipient>),
    /// Look the account up by the target's localpart.
    Lookup,
}

/// The recipient account, or the action that ends admission.
pub(super) async fn resolve<S: MessageSession>(
    session: &S,
    root: Node<'_, '_>,
    target_jid: &CanonicalJid,
    source: RecipientSource,
    from: &str,
    message_admission_lease: &mut Option<MessageAdmissionLease>,
) -> Result<ControlFlow<S::Action, LocalRecipient>> {
    let state = session.host();
    let Some(recipient_local) = target_jid.localpart() else {
        return Ok(ControlFlow::Break(message_error(
            root,
            "cancel",
            "service-unavailable",
        )));
    };
    let recipient_decision = match source {
        RecipientSource::Invitation(invitation_recipient) => invitation_recipient.map_or(
            LocalRecipientDecision::Missing,
            LocalRecipientDecision::Deliver,
        ),
        RecipientSource::Lookup => {
            state
                .message_service()
                .resolve_local_recipient(recipient_local, state.local_domain(), from)
                .await?
        }
    };
    let recipient = match recipient_decision {
        LocalRecipientDecision::Deliver(recipient) => recipient,
        LocalRecipientDecision::Blocked => {
            return Ok(ControlFlow::Break(message_error(
                root,
                "cancel",
                "service-unavailable",
            )));
        }
        LocalRecipientDecision::Missing => {
            if missing_user_message_should_error(root.attribute("type").unwrap_or("normal")) {
                return Ok(ControlFlow::Break(message_error(
                    root,
                    "cancel",
                    "service-unavailable",
                )));
            }
            finalize_message_admission(session, message_admission_lease, "missing-user-drop").await;
            return Ok(ControlFlow::Break(S::Action::none()));
        }
    };
    // RFC 6121 §8.5.2.1 gives bare-account message types deliberately
    // different routing semantics.
    if target_jid.resourcepart().is_none() {
        match bare_message_route(root.attribute("type").unwrap_or("normal")) {
            BareMessageRoute::Reject => {
                return Ok(ControlFlow::Break(message_error(
                    root,
                    "cancel",
                    "service-unavailable",
                )));
            }
            BareMessageRoute::Ignore => {
                finalize_message_admission(session, message_admission_lease, "bare-target-drop")
                    .await;
                return Ok(ControlFlow::Break(S::Action::none()));
            }
            BareMessageRoute::Primary | BareMessageRoute::All => {}
        }
    }
    Ok(ControlFlow::Continue(recipient))
}
