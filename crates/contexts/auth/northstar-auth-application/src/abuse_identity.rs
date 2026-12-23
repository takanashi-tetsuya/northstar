//! The anti-abuse subject and actors of an authentication attempt, shared by the HTTP login and XMPP legacy
//! authentication so that both count against the same budgets.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use northstar_abuse_policy::LoginActors;
use northstar_auth_core::{normalize_username, token_hash};
use std::net::IpAddr;

pub use northstar_abuse_policy::client_ip::{abuse_client_ip, ip_actor, CLIENT_IPV6_PREFIX};

/// The anti-abuse actors of a login: the client address and the normalized account, hashed so the account name is
/// not stored. An empty or oversized username leaves only the address.
pub fn login_actors(ip: IpAddr, username: &str) -> LoginActors {
    let address = abuse_client_ip(ip).to_string();
    match account_digest(username) {
        Some(digest) => LoginActors::new(&address, &digest),
        None => LoginActors::address_only(&address),
    }
}

/// The anti-abuse subject and actors of an HTTP login. `None` for an empty or oversized username.
pub fn login_abuse_identity(ip: IpAddr, username: &str) -> Option<(String, Vec<String>)> {
    let digest = account_digest(username)?;
    let address = abuse_client_ip(ip).to_string();
    Some((
        format!("login:{address}:login-account:{digest}"),
        LoginActors::new(&address, &digest).all(),
    ))
}

fn account_digest(username: &str) -> Option<String> {
    if username.is_empty() || username.len() > 1024 {
        return None;
    }
    let identity = normalize_username(username).unwrap_or_else(|_| username.to_owned());
    Some(URL_SAFE_NO_PAD.encode(token_hash(&identity)))
}

#[cfg(test)]
mod tests;
