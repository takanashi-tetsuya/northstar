use super::*;

#[test]
fn login_pow_identity_is_bound_to_ip_and_normalized_account() {
    let ip: IpAddr = "203.0.113.9".parse().unwrap();
    let alice = login_abuse_identity(ip, "Alice").unwrap();
    let alice_case_variant = login_abuse_identity(ip, "alice").unwrap();
    let bob = login_abuse_identity(ip, "bob").unwrap();
    assert_eq!(alice, alice_case_variant);
    assert_ne!(alice.0, bob.0);
    assert_ne!(alice.1, bob.1);
    assert!(login_abuse_identity(ip, "").is_none());
}

#[test]
fn http_and_sasl_logins_share_their_actors() {
    let ip: IpAddr = "203.0.113.9".parse().unwrap();
    assert_eq!(
        login_actors(ip, "Alice").all(),
        login_abuse_identity(ip, "alice").unwrap().1
    );
    assert_eq!(login_actors(ip, "").all(), [ip_actor(ip)]);
    assert_eq!(login_actors(ip, &"a".repeat(1025)).all(), [ip_actor(ip)]);
}

#[test]
fn ip_budgets_fold_mapped_ipv4_and_share_one_ipv6_prefix() {
    let ipv4: IpAddr = "203.0.113.9".parse().unwrap();
    let mapped: IpAddr = "::ffff:203.0.113.9".parse().unwrap();
    assert_eq!(ip_actor(mapped), ip_actor(ipv4));
    assert_eq!(ip_actor(ipv4), "ip:203.0.113.9");
    assert_eq!(
        login_abuse_identity(mapped, "alice"),
        login_abuse_identity(ipv4, "alice")
    );

    let first: IpAddr = "2001:db8:1:2::1".parse().unwrap();
    let same_prefix: IpAddr = "2001:db8:1:2:ffff:ffff:ffff:ffff".parse().unwrap();
    let other_prefix: IpAddr = "2001:db8:1:3::1".parse().unwrap();
    assert_eq!(ip_actor(first), "ip:2001:db8:1:2::");
    assert_eq!(ip_actor(same_prefix), ip_actor(first));
    assert_ne!(ip_actor(other_prefix), ip_actor(first));
    assert_eq!(
        login_abuse_identity(same_prefix, "alice"),
        login_abuse_identity(first, "alice")
    );
    assert_ne!(
        login_abuse_identity(other_prefix, "alice"),
        login_abuse_identity(first, "alice")
    );
}
