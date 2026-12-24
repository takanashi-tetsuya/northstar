use super::super::caps::{observe_federated_caps, FederatedCapsObservationResult};
use super::TestHost;
use std::sync::Arc;

#[tokio::test]
async fn presence_is_accepted_when_there_is_no_room_for_its_capabilities() {
    let mut host = TestHost::new();
    Arc::get_mut(&mut host).unwrap().caps =
        northstar_protocol_runtime::caps::CapsResourceIndex::with_limits(1, 1);
    let connection = uuid::Uuid::from_u128(1);
    for resource in ["alice@remote.test/one", "alice@remote.test/two"] {
        let raw = format!(
            "<presence xmlns='jabber:server' from='{resource}' to='bob@local.test'>\
             <c xmlns='http://jabber.org/protocol/caps' hash='sha-1' \
                node='https://client.example' ver='QgayPKawpkPSDYmwT/WM94uAlu0='/></presence>"
        );
        let document = roxmltree::Document::parse(&raw).unwrap();
        let gates = northstar_protocol_runtime::caps::FederatedCapsGateIndex::new();
        let epoch = gates.lock(resource).await;
        assert_eq!(
            observe_federated_caps(
                &*host,
                document.root_element(),
                resource,
                connection,
                &epoch,
            )
            .await,
            FederatedCapsObservationResult::Accepted
        );
    }
    assert!(host.caps.owner("alice@remote.test/one").is_some());
    assert!(host.caps.owner("alice@remote.test/two").is_none());
}
