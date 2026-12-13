//! Read-only admission of a client message stanza: the account, the routed
//! shape, a personal retraction and the canonical target are checked before
//! any PubSub authorization, PoW consumption or other side effect.

use super::*;
use northstar_message_core::AuthenticatedMessageActor;
use northstar_xmpp_types::jid::CanonicalJid;
use uuid::Uuid;

pub(super) struct MessageRequest<'s> {
    pub(super) user_id: Uuid,
    pub(super) from: &'s str,
    pub(super) message_actor: Option<AuthenticatedMessageActor>,
    pub(super) local_actor_fence: Option<ActorGenerationFence>,
    pub(super) personal_retraction_target: Option<String>,
    pub(super) target_jid: CanonicalJid,
    pub(super) canonical_to: String,
    pub(super) local_direct: bool,
    pub(super) degraded_spool_eligible: bool,
}

pub(super) fn admit<'s, S: MessageSession>(
    session: &'s S,
    root: Node<'_, '_>,
) -> ControlFlow<S::Action, MessageRequest<'s>> {
    let state = session.host();
    let Some(user_id) = session.account_id() else {
        return ControlFlow::Break(message_error(root, "auth", "not-authorized"));
    };
    let Some(from) = session.full_jid() else {
        return ControlFlow::Break(message_error(root, "cancel", "not-authorized"));
    };
    let message_actor = session.message_actor();
    let local_actor_fence = message_actor.as_ref().map(|actor| actor.fence());
    if let Err(condition) = state.validate_routed_message(root) {
        // RFC 6120 section 8.3.1: never answer an error stanza with a
        // second stanza error. This validation boundary runs before every
        // local archive, Carbon and offline side effect.
        return ControlFlow::Break(if root.attribute("type") == Some("error") {
            S::Action::none()
        } else {
            message_error(root, stanza_error_type(condition), condition)
        });
    }
    // Defense in depth for a cross-feature mutation ambiguity. A direct
    // MUC invitation can grant affiliation, so a stanza which also carries
    // a personal retraction must be rejected before either operation is
    // classified or any database-backed invitation lookup runs. The
    // retraction parser independently rejects this shape for S2S and every
    // other caller.
    if mixes_personal_retraction_and_direct_invite(root) {
        return ControlFlow::Break(message_error(root, "modify", "bad-request"));
    }
    let personal_retraction_target = match retraction_target(root) {
        Ok(target) => target,
        Err(InvalidPersonalRetraction::Malformed) => {
            return ControlFlow::Break(message_error(root, "modify", "bad-request"));
        }
        Err(InvalidPersonalRetraction::NoStore) => {
            return ControlFlow::Break(message_error(root, "wait", "service-unavailable"));
        }
    };
    // Read-only target parsing precedes PubSub authorization forms, PoW
    // consumption and all other message side effects. During degradation,
    // even a long-lived C2S stream cannot admit an unsupported direct.
    let raw_to = root.attribute("to").unwrap_or_else(|| bare_jid(from));
    let target_jid = match CanonicalJid::parse(raw_to) {
        Ok(target) => target,
        Err(_) => return ControlFlow::Break(message_error(root, "modify", "jid-malformed")),
    };
    let canonical_to = target_jid.to_string();
    let local_direct =
        target_jid.domainpart() == state.local_domain() && target_jid.localpart().is_some();
    let degraded_spool_eligible = degraded_local_direct_eligible(
        root,
        target_jid.resourcepart().is_none(),
        personal_retraction_target.is_some(),
        state.archive_requires_encryption(),
    );
    if local_direct {
        match state.message_service().direct_mode() {
            DirectPostCommitMode::Live => {}
            DirectPostCommitMode::SpoolOnly if degraded_spool_eligible => {}
            DirectPostCommitMode::SpoolOnly | DirectPostCommitMode::Rejected => {
                return ControlFlow::Break(message_error(root, "wait", "service-unavailable"));
            }
        }
    }
    ControlFlow::Continue(MessageRequest {
        user_id,
        from,
        message_actor,
        local_actor_fence,
        personal_retraction_target,
        target_jid,
        canonical_to,
        local_direct,
        degraded_spool_eligible,
    })
}
