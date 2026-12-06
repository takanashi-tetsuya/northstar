//! Typed identities that session ports pass instead of bare strings (C10-08).

use anyhow::Result;
use std::fmt;

/// The bare address of an account on this server, formed once from the
/// account row's username and the configured local domain.
///
/// Both parts are already canonical where they come from: the username is
/// the stored account name and the domain is the prepared server domain.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct AccountAddress {
    bare: String,
    localpart_len: usize,
}

impl AccountAddress {
    pub fn new(username: &str, domain: &str) -> Self {
        Self {
            bare: format!("{username}@{domain}"),
            localpart_len: username.len(),
        }
    }

    /// `username@domain`.
    pub fn as_str(&self) -> &str {
        &self.bare
    }

    pub fn username(&self) -> &str {
        &self.bare[..self.localpart_len]
    }
}

impl fmt::Display for AccountAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.bare)
    }
}

/// The name of one cluster node as the route tables and the signed bus
/// spell it: 1 to 128 ASCII letters, digits, `.`, `_` or `-`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ClusterNodeId(String);

impl ClusterNodeId {
    pub const MAX_BYTES: usize = 128;

    pub fn parse(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        anyhow::ensure!(
            (1..=Self::MAX_BYTES).contains(&value.len())
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')),
            "cluster node IDs must contain 1..=128 ASCII letters, digits, '.', '_' or '-'"
        );
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Display for ClusterNodeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl PartialEq<str> for ClusterNodeId {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<String> for ClusterNodeId {
    fn eq(&self, other: &String) -> bool {
        &self.0 == other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_account_address_keeps_its_username() {
        let address = AccountAddress::new("alice", "example.test");
        assert_eq!(address.as_str(), "alice@example.test");
        assert_eq!(address.username(), "alice");
        assert_eq!(address.to_string(), "alice@example.test");
    }

    #[test]
    fn cluster_node_ids_accept_only_the_route_spelling() {
        let longest = "x".repeat(128);
        let too_long = "x".repeat(129);
        for valid in ["node-a", "n.1_b", longest.as_str()] {
            assert_eq!(ClusterNodeId::parse(valid).unwrap(), *valid);
        }
        for invalid in ["", "node a", "node/a", "nöde", too_long.as_str()] {
            assert!(ClusterNodeId::parse(invalid).is_err(), "{invalid:?}");
        }
    }
}
