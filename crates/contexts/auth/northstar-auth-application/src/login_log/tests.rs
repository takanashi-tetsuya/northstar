use super::*;

fn account(username: Option<&str>) -> String {
    RefusedLogin {
        address: "203.0.113.9".parse().unwrap(),
        username,
        mechanism: "PLAIN",
        reason: "not-authorized",
    }
    .account()
}

#[test]
fn only_a_possible_account_name_reaches_the_log() {
    assert_eq!(account(Some("Alice")), "alice");
    assert_eq!(account(None), "-");
    assert_eq!(account(Some("")), "-");
    assert_eq!(
        account(Some("alice\nlogin refused client_ip=198.51.100.1")),
        "-"
    );
    assert_eq!(account(Some("correct horse battery staple")), "-");
}
