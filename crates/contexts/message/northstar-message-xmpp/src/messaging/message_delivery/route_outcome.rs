//! Settles the outcome of the live direct route: a delivered or unrouted
//! message continues to follow-up work, every other outcome ends here.

use super::*;

pub(super) struct LiveRoute {
    pub(super) delivered: bool,
    pub(super) accepted_full_jid: Option<String>,
}

pub(super) async fn settle<S: MessageSession>(
    session: &S,
    root: Node<'_, '_>,
    outcome: DirectRouteOutcome,
    message_admission_lease: &mut Option<MessageAdmissionLease>,
) -> ControlFlow<S::Action, LiveRoute> {
    match outcome {
        DirectRouteOutcome::Routed { accepted_full_jid } => ControlFlow::Continue(LiveRoute {
            delivered: true,
            accepted_full_jid,
        }),
        DirectRouteOutcome::Unrouted => ControlFlow::Continue(LiveRoute {
            delivered: false,
            accepted_full_jid: None,
        }),
        DirectRouteOutcome::AcceptedForRecovery { stage, reason } => {
            tracing::debug!(
                ?stage,
                ?reason,
                "accepted direct message deferred to durable ownership/recovery"
            );
            ControlFlow::Break(S::Action::none())
        }
        DirectRouteOutcome::AcceptedBeforeDegradation => {
            finalize_message_admission(session, message_admission_lease, "online-before-degrade")
                .await;
            ControlFlow::Break(S::Action::none())
        }
        DirectRouteOutcome::Dropped => {
            finalize_message_admission(session, message_admission_lease, "full-target-drop").await;
            ControlFlow::Break(S::Action::none())
        }
        DirectRouteOutcome::Rejected(reason) => {
            let kind = match reason {
                DirectRouteRejection::Unavailable => "wait",
                DirectRouteRejection::NoMatchingResource => "cancel",
            };
            ControlFlow::Break(message_error(root, kind, "service-unavailable"))
        }
    }
}
