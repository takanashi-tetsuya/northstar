//! Room events for a connection that ended, or for somebody who refuses them.

use super::*;
use northstar_room_application::room_delivery_policy::RoomDeliveryDecision;

const NOT_REACHED: &str =
    "exact MUC audience transport did not reach a durable ownership/write boundary";
const NO_ENDPOINT: &str = "immutable MUC audience has no exact live, SM or federated endpoint";

#[tokio::test(start_paused = true)]
async fn muc_event_for_an_ended_connection_is_finished_after_the_grace_tries() {
    for (label, cached, attempt_count, error) in [
        ("first try", true, 1, Some(NOT_REACHED)),
        ("second try", true, 2, Some(NOT_REACHED)),
        ("third try", true, 3, None),
        ("second try from the snapshot", false, 2, Some(NO_ENDPOINT)),
        ("third try from the snapshot", false, 3, None),
    ] {
        let mut fixture = Fixture::build(1, "participant", false, attempt_count);
        fixture.worker.endpoints.sessions.clear();
        if !cached {
            fixture.worker.endpoints.occupants.clear();
        }
        let result = deliver_cluster_muc_event(&fixture.worker, &fixture.ports.0.row).await;
        assert_eq!(
            result.err().map(|error| error.to_string()).as_deref(),
            error,
            "{label}"
        );
        assert!(fixture.output.try_recv().is_err(), "{label}");
        assert_eq!(
            fixture.ports.calls().contains(&"complete"),
            cached && error.is_none(),
            "{label}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn muc_event_refused_by_its_recipient_is_not_tried_again() {
    for (decision, error) in [
        (RoomDeliveryDecision::Blocked, None),
        (RoomDeliveryDecision::PrivacyDenies, None),
        (RoomDeliveryDecision::StaleRoute, Some(NOT_REACHED)),
    ] {
        let mut fixture = Fixture::build(1, "participant", false, 1);
        *fixture.ports.0.decision.lock().unwrap() = decision;
        let result = deliver_cluster_muc_event(&fixture.worker, &fixture.ports.0.row).await;
        assert_eq!(
            result.err().map(|error| error.to_string()).as_deref(),
            error,
            "{decision:?}"
        );
        assert!(fixture.output.try_recv().is_err(), "{decision:?}");
        assert_eq!(
            fixture.ports.calls().contains(&"complete"),
            error.is_none(),
            "{decision:?}"
        );
    }
}
