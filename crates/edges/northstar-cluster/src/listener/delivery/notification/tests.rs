use super::*;

#[test]
fn service_forms_and_pep_events_keep_their_source_scope() {
    let domain = "example.test";
    let service = "pubsub.example.test";
    let publisher = "alice@example.test";
    assert!(matches!(
        source(service, domain, false),
        Some(NotificationSource::Service(value)) if value == service
    ));
    assert!(matches!(
        source(publisher, domain, true),
        Some(NotificationSource::PepPublisher(value)) if value == publisher
    ));
    assert!(source(publisher, domain, false).is_none());
    assert!(source("alice@remote.test", domain, true).is_none());
    assert!(source("alice@example.test/phone", domain, true).is_none());
}

#[test]
fn show_values_are_optional_but_never_malformed() {
    assert_eq!(show_values(&serde_json::json!({})), Ok(None));
    assert_eq!(
        show_values(&serde_json::json!({ "pubsub_show_values": null })),
        Ok(None)
    );
    assert_eq!(
        show_values(&serde_json::json!({ "pubsub_show_values": ["online", "chat"] })),
        Ok(Some(vec!["online".to_owned(), "chat".to_owned()]))
    );
    for malformed in [
        serde_json::json!({ "pubsub_show_values": "online" }),
        serde_json::json!({ "pubsub_show_values": ["busy"] }),
        serde_json::json!({ "pubsub_show_values": [1] }),
        serde_json::json!({ "pubsub_show_values": vec!["online"; 7] }),
    ] {
        assert_eq!(show_values(&malformed), Err(()), "{malformed}");
    }
}

#[test]
fn show_values_limit_resources_to_their_states() {
    let online = northstar_session_core::SessionShowState::Online as u8;
    let dnd = northstar_session_core::SessionShowState::Dnd as u8;
    let unavailable = northstar_session_core::SessionShowState::Unavailable as u8;
    let values = ["online".to_owned(), "unavailable".to_owned()];
    assert!(show_allows(None, dnd));
    assert!(show_allows(Some(&values), online));
    assert!(!show_allows(Some(&values), dnd));
    assert!(!show_allows(Some(&values), unavailable));
    assert!(!show_allows(Some(&[]), online));
}
