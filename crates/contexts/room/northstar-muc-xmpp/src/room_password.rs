//! The password check of a join, for local and federated occupants.
//!
//! Wrong passwords have a budget per room and joiner, like failed logins, so
//! nobody can try out the password of a room. The counters live in this
//! process and are bounded.

use anyhow::Result;
use northstar_security::password_work;
use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::hash::BuildHasher;
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// How long wrong passwords count, from the first one.
const WINDOW: Duration = Duration::from_secs(60);
/// Wrong passwords of one bare JID for one room.
const FAILURES_PER_JID: u32 = 5;
/// Wrong passwords of one remote domain for one room. A remote server names
/// its users itself, so a limit for each of them alone would limit nothing.
const FAILURES_PER_DOMAIN: u32 = 20;
/// More than the gate for room passwords can judge in one window, so nobody
/// can push out a counter that still limits them.
const MAX_COUNTERS: usize = 32_768;

static WRONG_PASSWORDS: LazyLock<WrongPasswords> =
    LazyLock::new(|| WrongPasswords::new(MAX_COUNTERS));

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PasswordVerdict {
    Accepted,
    Wrong,
    /// Not judged, or judged and not told: there were too many wrong
    /// passwords, or there is too much other work.
    Later,
}

/// Who wants to join.
#[derive(Clone, Copy)]
pub(crate) struct Joiner<'a> {
    pub(crate) bare_jid: &'a str,
    /// The domain of an occupant of another server.
    pub(crate) remote_domain: Option<&'a str>,
}

pub(crate) async fn check_join_password(
    room_id: Uuid,
    password_hash: &str,
    joiner: Joiner<'_>,
    supplied: &str,
) -> Result<PasswordVerdict> {
    let password_hash = zeroize::Zeroizing::new(password_hash.to_owned());
    let supplied = zeroize::Zeroizing::new(supplied.to_owned());
    WRONG_PASSWORDS
        .check(room_id, joiner, move || {
            northstar_room_application::muc_service::verify_room_password(&password_hash, &supplied)
        })
        .await
}

#[derive(Clone, Copy)]
struct Counter {
    failures: u32,
    until: Instant,
}

struct WrongPasswords {
    /// Counters are found by a keyed hash, which keeps long addresses out of
    /// memory and cannot be aimed at the counter of somebody else.
    hasher: RandomState,
    counters: Mutex<HashMap<u64, Counter>>,
    capacity: usize,
}

impl WrongPasswords {
    fn new(capacity: usize) -> Self {
        Self {
            hasher: RandomState::new(),
            counters: Mutex::new(HashMap::new()),
            capacity,
        }
    }

    async fn check(
        &self,
        room_id: Uuid,
        joiner: Joiner<'_>,
        verify: impl FnOnce() -> bool + Send + 'static,
    ) -> Result<PasswordVerdict> {
        let limits = self.limits(room_id, joiner);
        // Who has to wait does not take a place in the queue of the others.
        if self.spent(&limits, Instant::now()) {
            return Ok(PasswordVerdict::Later);
        }
        let place = match password_work::admit_room() {
            Ok(place) => place.reserve().await,
            Err(error) => Err(error),
        };
        let place = match place {
            Ok(place) => place,
            Err(error) if error.is_overloaded() => return Ok(PasswordVerdict::Later),
            Err(error) => anyhow::bail!("room password verification is unavailable: {error}"),
        };
        // Other sessions of the same user may have failed in the meantime.
        if self.spent(&limits, Instant::now()) {
            return Ok(PasswordVerdict::Later);
        }
        let valid = place
            .run(move || Ok(verify()))
            .await
            .map_err(|error| anyhow::anyhow!("room password verification task failed: {error}"))?;
        Ok(self.settle(&limits, valid, Instant::now()))
    }

    fn limits(&self, room_id: Uuid, joiner: Joiner<'_>) -> Vec<(u64, u32)> {
        let jid = self.hasher.hash_one((room_id, "jid", joiner.bare_jid));
        let mut limits = vec![(jid, FAILURES_PER_JID)];
        if let Some(domain) = joiner.remote_domain {
            let domain = self.hasher.hash_one((room_id, "domain", domain));
            limits.push((domain, FAILURES_PER_DOMAIN));
        }
        limits
    }

    fn spent(&self, limits: &[(u64, u32)], now: Instant) -> bool {
        any_spent(&self.lock(), limits, now)
    }

    /// Count a wrong password. Attempts that were judged at the same time
    /// learn nothing once the budget is spent, not even that they were right.
    fn settle(&self, limits: &[(u64, u32)], valid: bool, now: Instant) -> PasswordVerdict {
        let mut counters = self.lock();
        if any_spent(&counters, limits, now) {
            return PasswordVerdict::Later;
        }
        if valid {
            return PasswordVerdict::Accepted;
        }
        for (key, _) in limits {
            if !counters.contains_key(key) {
                self.make_room(&mut counters, now);
            }
            let counter = counters
                .entry(*key)
                .and_modify(|counter| {
                    if counter.until <= now {
                        counter.failures = 0;
                        counter.until = now + WINDOW;
                    }
                })
                .or_insert(Counter {
                    failures: 0,
                    until: now + WINDOW,
                });
            counter.failures += 1;
        }
        PasswordVerdict::Wrong
    }

    fn make_room(&self, counters: &mut HashMap<u64, Counter>, now: Instant) {
        if counters.len() < self.capacity {
            return;
        }
        counters.retain(|_, counter| counter.until > now);
        if counters.len() < self.capacity {
            return;
        }
        let oldest = counters
            .iter()
            .min_by_key(|(_, counter)| counter.until)
            .map(|(key, _)| *key);
        if let Some(oldest) = oldest {
            counters.remove(&oldest);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Counter>> {
        self.counters.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn any_spent(counters: &HashMap<u64, Counter>, limits: &[(u64, u32)], now: Instant) -> bool {
    limits.iter().any(|(key, limit)| {
        counters
            .get(key)
            .is_some_and(|counter| counter.until > now && counter.failures >= *limit)
    })
}

#[cfg(test)]
mod tests;
