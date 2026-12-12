//! The client address anti-abuse budgets count under, shared by every surface
//! that keys a budget by IP so that one client gets one budget.

use std::net::{IpAddr, Ipv6Addr};

/// The IPv6 prefix length under which one client is counted: one subscriber commonly holds a
/// whole /64. The same normalization as the edges' connection `AdmissionKey`, which this crate
/// cannot depend on.
pub const CLIENT_IPV6_PREFIX: u8 = 64;

/// The address the anti-abuse budgets count a client under: an IPv4 address (an IPv4-mapped
/// IPv6 address included) or the network of an IPv6 address at [`CLIENT_IPV6_PREFIX`] bits, so
/// that changing address within one /64 or switching to the mapped form does not reset a budget.
pub fn abuse_client_ip(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(ip) => IpAddr::V4(ip),
        IpAddr::V6(ip) => {
            let mask = u128::MAX << (128 - u32::from(CLIENT_IPV6_PREFIX));
            IpAddr::V6(Ipv6Addr::from(u128::from(ip) & mask))
        }
    }
}

/// The anti-abuse actor of a client address, keyed by [`abuse_client_ip`].
pub fn ip_actor(ip: IpAddr) -> String {
    format!("ip:{}", abuse_client_ip(ip))
}
