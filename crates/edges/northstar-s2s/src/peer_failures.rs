//! What this process remembers about failed deliveries to each peer domain. The durable outbox
//! counts every attempt of a stanza. That count alone does not tell a peer that cannot be reached
//! from a shortage in this server, nor from a domain that does not exist.

use northstar_federation_application::endpoint::{bounded_cache_insert, BoundedCacheAdmission};
use northstar_xmpp_types::jid::prepare_domainpart;
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};
use uuid::Uuid;

/// A stanza that failed this often has waited about 15 minutes with the
/// default backoff. Rooms then stop counting on the occupants of that server.
pub const UNREACHABLE_PEER_ATTEMPTS: i32 = 9;
/// The same patience for a domain that does not exist. Its stanzas do not
/// wait, so their attempts cannot measure it.
const UNREACHABLE_PEER_WAIT: Duration = Duration::from_secs(15 * 60);
/// So many lookups in a row must find no such domain before its stanzas return
/// to their senders. A single wrong answer must not lose a message.
const MISSING_DOMAIN_ATTEMPTS: u32 = 3;
/// Longer than the longest time between two attempts that can be configured.
const REMEMBERED: Duration = Duration::from_secs(2 * 24 * 60 * 60);

#[derive(Clone, Copy)]
struct Failures {
    /// The stanza that failed for a reason in this server, and how often. Only
    /// the oldest stanza of a domain is attempted.
    local: Option<(Uuid, i32)>,
    /// The first of the lookups in a row that found no such domain, and their number.
    missing: Option<(Instant, u32)>,
    expires_at: Instant,
}

/// What to do about a domain that does not exist.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MissingDomain {
    /// Return the waiting stanzas to their senders.
    pub give_up: bool,
    /// The domain has been missing long enough to count as an unreachable peer.
    pub unreachable: bool,
}

#[derive(Default)]
pub struct PeerFailures {
    domains: dashmap::DashMap<String, Failures>,
    admission: Mutex<BoundedCacheAdmission>,
}

impl PeerFailures {
    /// An attempt failed for a reason in this server.
    pub fn local(&self, domain: &str, stanza: Uuid) {
        self.update(domain, Instant::now(), |failures| {
            let before = match failures.local {
                Some((failed, count)) if failed == stanza => count,
                _ => 0,
            };
            failures.local = Some((stanza, before + 1));
        });
    }

    /// Whether the peer counts as unreachable after `attempts` attempts of
    /// `stanza`, leaving out those that failed for a reason in this server.
    pub fn unreachable(&self, domain: &str, stanza: Uuid, attempts: i32) -> bool {
        let local = match self.domains.get(&key(domain)).and_then(|entry| entry.local) {
            Some((failed, count)) if failed == stanza => count,
            _ => 0,
        };
        attempts.saturating_sub(local) >= UNREACHABLE_PEER_ATTEMPTS
    }

    /// An attempt found out from DNS that the domain does not exist.
    pub fn missing(&self, domain: &str) -> MissingDomain {
        self.missing_at(domain, Instant::now())
    }

    fn missing_at(&self, domain: &str, now: Instant) -> MissingDomain {
        let (since, count) = self.update(domain, now, |failures| {
            let (since, count) = failures.missing.unwrap_or((now, 0));
            *failures.missing.insert((since, count.saturating_add(1)))
        });
        MissingDomain {
            give_up: count >= MISSING_DOMAIN_ATTEMPTS,
            unreachable: count >= MISSING_DOMAIN_ATTEMPTS
                && now.duration_since(since) >= UNREACHABLE_PEER_WAIT,
        }
    }

    /// The peer was reached, or at least something other than its absence from
    /// DNS stopped an attempt.
    pub fn exists(&self, domain: &str) {
        if let Some(mut failures) = self.domains.get_mut(&key(domain)) {
            failures.missing = None;
        }
    }

    fn update<T>(&self, domain: &str, now: Instant, change: impl FnOnce(&mut Failures) -> T) -> T {
        let domain = key(domain);
        let mut failures = self.domains.get(&domain).map_or(
            Failures {
                local: None,
                missing: None,
                expires_at: now,
            },
            |entry| *entry,
        );
        failures.expires_at = now + REMEMBERED;
        let result = change(&mut failures);
        bounded_cache_insert(
            &self.domains,
            &self.admission,
            domain,
            failures,
            now,
            |failures| failures.expires_at,
        );
        result
    }
}

fn key(domain: &str) -> String {
    prepare_domainpart(domain).unwrap_or_else(|_| domain.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attempts_that_failed_in_this_server_do_not_make_a_peer_unreachable() {
        let failures = PeerFailures::default();
        let stanza = Uuid::new_v4();
        assert!(!failures.unreachable("remote.test", stanza, 8));
        assert!(failures.unreachable("remote.test", stanza, 9));
        for _ in 0..20 {
            failures.local("Remote.test", stanza);
        }
        assert!(!failures.unreachable("remote.test", stanza, 28));
        assert!(failures.unreachable("remote.test", stanza, 29));
        // Neither the next stanza nor another domain inherits the discount.
        assert!(failures.unreachable("remote.test", Uuid::new_v4(), 9));
        assert!(failures.unreachable("other.test", stanza, 9));
    }

    #[test]
    fn only_the_third_missing_answer_in_a_row_gives_a_domain_up() {
        let failures = PeerFailures::default();
        let start = Instant::now();
        let waiting = MissingDomain::default();
        let given_up = MissingDomain {
            give_up: true,
            unreachable: false,
        };
        assert_eq!(failures.missing_at("typo.test", start), waiting);
        assert_eq!(failures.missing_at("typo.test", start), waiting);
        failures.exists("typo.test");
        assert_eq!(failures.missing_at("typo.test", start), waiting);
        assert_eq!(failures.missing_at("typo.test", start), waiting);
        assert_eq!(failures.missing_at("other.test", start), waiting);
        assert_eq!(failures.missing_at("typo.test", start), given_up);
        // The next stanza returns with its first attempt.
        assert_eq!(failures.missing_at("typo.test", start), given_up);

        assert!(
            failures
                .missing_at("typo.test", start + UNREACHABLE_PEER_WAIT)
                .unreachable
        );
        assert!(
            !failures
                .missing_at("other.test", start + UNREACHABLE_PEER_WAIT)
                .unreachable
        );
    }
}
