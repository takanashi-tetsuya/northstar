//! FAST mechanisms are advertised in the server's preference order, the
//! connection-bound exporter first, with the others kept for compatibility
//! (C8-14).

use super::*;
use northstar_auth_core::ChannelBindings;

/// The FAST mechanisms a SASL2 feature advertises on a connection with
/// `bindings`.
fn advertised(bindings: Option<ChannelBindings>) -> Vec<String> {
    let host = TestHost::recording_authentication();
    let mut session = host.session();
    session.channel_bindings = bindings;
    let xml = sasl2::authentication_feature_xml(&session);
    let document = roxmltree::Document::parse(&xml).unwrap();
    let fast = document
        .descendants()
        .find(|node| node.has_tag_name("fast"))
        .expect("FAST is enabled");
    fast.children()
        .filter(|node| node.has_tag_name("mechanism"))
        .map(|node| node.text().unwrap().to_owned())
        .collect()
}

fn bindings(endpoint: bool, exporter: bool) -> Option<ChannelBindings> {
    ChannelBindings::from_available(endpoint.then(|| vec![1; 32]), exporter.then(|| vec![2; 32]))
        .unwrap()
}

#[test]
fn fast_advertises_the_exporter_binding_first() {
    assert_eq!(
        advertised(bindings(true, true)),
        ["HT-SHA-256-EXPR", "HT-SHA-256-ENDP", "HT-SHA-256-NONE"]
    );
    assert_eq!(
        advertised(bindings(false, true)),
        ["HT-SHA-256-EXPR", "HT-SHA-256-NONE"]
    );
    assert_eq!(
        advertised(bindings(true, false)),
        ["HT-SHA-256-ENDP", "HT-SHA-256-NONE"]
    );
    assert_eq!(advertised(None), ["HT-SHA-256-NONE"]);
}
