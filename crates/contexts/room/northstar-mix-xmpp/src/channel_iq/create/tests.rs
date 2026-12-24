use super::*;
use crate::tests::{
    fixture::{Call, Context},
    reflection_host,
};
use northstar_federation_core::FederationRoute;
use std::sync::atomic::Ordering;
use uuid::Uuid;

#[test]
fn create_reply_preserves_committed_success_and_create_failure_mapping() {
    let render = |outcome| create_reply(outcome, "room", "request", "mix.test", "owner@test/pc");
    let success = render(CreateChannelOutcome::Created(Uuid::nil()));
    assert!(success.contains("type='result'"));
    assert!(success.contains("channel='room'"));
    let conflict = render(CreateChannelOutcome::Conflict);
    assert!(conflict.contains("type='cancel'"));
    assert!(conflict.contains("<conflict"));
    let quota = render(CreateChannelOutcome::QuotaExceeded);
    assert!(quota.contains("type='wait'"));
    assert!(quota.contains("<resource-constraint"));
}

#[tokio::test]
async fn users_of_other_domains_create_channels_only_when_enabled() {
    for (actor, remote, enabled, created) in [
        ("alice@local.test", false, false, true),
        ("alice@remote.test", true, false, false),
        ("alice@remote.test", true, true, true),
    ] {
        let context = Context::new(1);
        context
            .state
            .federated_creation
            .store(enabled, Ordering::SeqCst);
        let host = reflection_host(context.clone());
        let reply_to = format!("{actor}/pc");
        let channel = Some("room".to_owned());
        let request = OwnedIq {
            id: "create".into(),
            kind: "set".into(),
            from: Some(reply_to.clone()),
            to: Some("mix.local.test".into()),
            operation: IqOperation::Create {
                channel: channel.clone(),
            },
        };
        let mutation = remote.then(|| FederatedMixMutation {
            authenticated_domain: "remote.test".into(),
            actor_jid: reply_to.clone(),
            request_id: request.id.clone(),
            request_digest: [7; 32],
            addressed: "mix.local.test".into(),
            reply_to: reply_to.clone(),
            policy: host.federation_outbox().outbox_policy(),
        });
        let reply = create_channel(
            &host,
            &request,
            "mix.local.test",
            &channel,
            actor,
            &reply_to,
            mutation.as_ref(),
            None,
        )
        .await
        .unwrap();
        if created {
            assert!(
                reply.contains("type='result'"),
                "{actor} {enabled}: {reply}"
            );
            assert_eq!(
                context.state.calls(),
                [Call::Create(actor.into(), "room".into())]
            );
        } else {
            assert!(reply.contains("type='auth'"), "{reply}");
            assert!(reply.contains("<forbidden"), "{reply}");
            assert!(context.state.calls().is_empty());
        }
    }
}
