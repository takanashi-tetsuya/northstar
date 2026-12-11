//! The anti-abuse subject and actors of an authentication attempt, shared by the HTTP login and XMPP legacy
//! authentication so that both count against the same budgets.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use northstar_auth_core::{normalize_username, token_hash};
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

/// The anti-abuse subject and actors of a login: the client address and the normalized account, hashed so the
/// account name is not stored. `None` for an empty or oversized username.
pub fn login_abuse_identity(ip: IpAddr, username: &str) -> Option<(String, Vec<String>)> {
    if username.is_empty() || username.len() > 1024 {
        return None;
    }
    let identity = normalize_username(username).unwrap_or_else(|_| username.to_owned());
    let digest = token_hash(&identity);
    let account_actor = format!("login-account:{}", URL_SAFE_NO_PAD.encode(digest));
    Some((
        format!("login:{}:{account_actor}", abuse_client_ip(ip)),
        vec![ip_actor(ip), account_actor],
    ))
}

#[cfg(test)]
mod tests;
