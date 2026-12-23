//! One log line for every refused login, whatever transport carried it.
//!
//! The line has a stable target and stable field names, so an operator can point a tool such as fail2ban at it. See
//! `docs/PRODUCTION_OPERATIONS.md` before changing either.

use northstar_auth_core::normalize_username;
use std::net::IpAddr;

/// The target of the line, for a `RUST_LOG` filter.
pub const LOGIN_LOG_TARGET: &str = "northstar_login";

/// A refused login.
#[derive(Clone, Copy, Debug)]
pub struct RefusedLogin<'a> {
    pub address: IpAddr,
    /// The account name as the client sent it.
    pub username: Option<&'a str>,
    pub mechanism: &'a str,
    pub reason: &'a str,
}

impl RefusedLogin<'_> {
    /// The account name as it is logged. A name that no account can have is left out: it may be a password typed
    /// into the wrong field, or an attempt to forge a line.
    fn account(&self) -> String {
        self.username
            .and_then(|username| normalize_username(username).ok())
            .unwrap_or_else(|| "-".to_owned())
    }

    pub fn log(&self) {
        tracing::warn!(
            target: LOGIN_LOG_TARGET,
            client_ip = %self.address.to_canonical(),
            account = %self.account(),
            mechanism = %self.mechanism,
            reason = %self.reason,
            "login refused"
        );
    }
}

#[cfg(test)]
mod tests;
