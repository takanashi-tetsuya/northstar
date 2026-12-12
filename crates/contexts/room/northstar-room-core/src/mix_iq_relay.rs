//! The MIX IQ relay correlation index: one linearizable budget of pending relays.

use dashmap::DashMap;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod authority;
mod clock;

pub use authority::{RelayPamIncarnation, RelayReturnAuthority, RelayReturnRoute};
pub use clock::{MixRelayMonotonic, SystemMixRelayMonotonic};

pub const MIX_IQ_RELAY_LIMIT: usize = 1_024;
pub const MIX_IQ_RELAY_TTL: Duration = Duration::from_secs(30);
/// Pending relays one requesting account (bare JID) may hold at once, so a
/// single user cannot exhaust the shared pool with a silent remote server.
pub const MIX_IQ_RELAY_PER_REQUESTER_LIMIT: usize = 32;
/// Pending relays that may wait on one remote domain at once, so one
/// unresponsive server cannot exhaust the shared pool.
pub const MIX_IQ_RELAY_PER_REMOTE_DOMAIN_LIMIT: usize = 256;
/// Pending relays that requesters from one remote server may hold at once.
/// A remote server can mint any number of bare JIDs, so the per-requester
/// budget alone does not bound it; local requesters are not counted here.
pub const MIX_IQ_RELAY_PER_REMOTE_REQUESTER_DOMAIN_LIMIT: usize = 64;

#[derive(Clone, Debug)]
pub enum MixIqRelayStage {
    /// A local client sent an IQ through a remote channel.  The remote MIX
    /// service must return exactly the encoded participant and requester that
    /// were registered here before the client id is restored.
    Participant {
        requester_full_jid: String,
        original_id: String,
        expected_from: String,
        channel_jid: String,
    },
    /// A locally hosted channel relayed a whitelisted read to a remote
    /// participant.  Responses are accepted only from the exact real target
    /// and are rewritten back to the encoded channel identity.
    Channel {
        requester_full_jid: String,
        requester_encoded_jid: String,
        original_id: String,
        target_real_jid: String,
        target_encoded_jid: String,
        channel_jid: String,
    },
}

#[derive(Clone, Debug)]
pub struct PendingMixIqRelay {
    pub stage: MixIqRelayStage,
    pub expires_at: Instant,
    pub return_authority: Option<RelayReturnAuthority>,
    token: Arc<()>,
}

impl MixIqRelayStage {
    fn requester_full_jid(&self) -> &str {
        match self {
            Self::Participant {
                requester_full_jid, ..
            }
            | Self::Channel {
                requester_full_jid, ..
            } => requester_full_jid,
        }
    }

    /// The remote party whose answer the relay waits for.
    fn remote_jid(&self) -> &str {
        match self {
            Self::Participant { expected_from, .. } => expected_from,
            Self::Channel {
                target_real_jid, ..
            } => target_real_jid,
        }
    }
}

/// The sub-budget counters one pending relay holds.
struct BudgetKeys {
    requester: String,
    remote_domain: String,
    /// Set only when the requester reached us over federation.
    remote_requester_domain: Option<String>,
}

impl BudgetKeys {
    fn of(stage: &MixIqRelayStage, authority: Option<&RelayReturnAuthority>) -> Self {
        let remote_requester_domain = match authority.map(|authority| &authority.exact_route) {
            Some(RelayReturnRoute::Federated(jid)) => Some(domain_key(&jid.to_string())),
            _ => None,
        };
        Self {
            requester: bare_jid_key(stage.requester_full_jid()),
            remote_domain: domain_key(stage.remote_jid()),
            remote_requester_domain,
        }
    }
}

fn bare_jid_key(jid: &str) -> String {
    jid.split_once('/')
        .map_or(jid, |(bare, _)| bare)
        .to_ascii_lowercase()
}

fn domain_key(jid: &str) -> String {
    let bare = jid.split_once('/').map_or(jid, |(bare, _)| bare);
    bare.rsplit_once('@')
        .map_or(bare, |(_, domain)| domain)
        .to_ascii_lowercase()
}

/// Sub-budget counters, guarded by the admission lock together with every
/// insert and removal so they always match the entry map.
#[derive(Default)]
struct RelayBudgets {
    per_requester: HashMap<String, usize>,
    per_domain: HashMap<String, usize>,
    per_remote_requester_domain: HashMap<String, usize>,
}

impl RelayBudgets {
    fn count(map: &HashMap<String, usize>, key: &str) -> usize {
        map.get(key).copied().unwrap_or(0)
    }

    fn acquire(&mut self, keys: BudgetKeys) {
        *self.per_requester.entry(keys.requester).or_insert(0) += 1;
        *self.per_domain.entry(keys.remote_domain).or_insert(0) += 1;
        if let Some(domain) = keys.remote_requester_domain {
            *self.per_remote_requester_domain.entry(domain).or_insert(0) += 1;
        }
    }

    fn release(&mut self, pending: &PendingMixIqRelay) {
        let keys = BudgetKeys::of(&pending.stage, pending.return_authority.as_ref());
        Self::decrement(&mut self.per_requester, &keys.requester);
        Self::decrement(&mut self.per_domain, &keys.remote_domain);
        if let Some(domain) = keys.remote_requester_domain {
            Self::decrement(&mut self.per_remote_requester_domain, &domain);
        }
    }

    fn decrement(map: &mut HashMap<String, usize>, key: &str) {
        if let Some(count) = map.get_mut(key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(key);
            }
        }
    }
}

pub enum ResponseTake {
    MissingOrReplaced,
    Response(PendingMixIqRelay),
    Expired(PendingMixIqRelay),
}

/// One linearizable correlation budget for every MIX IQ relay, with
/// per-requester, per-remote-domain and per-remote-requester-domain
/// sub-budgets inside it. Expiry is
/// drained by a single supervised worker; admission never creates one timer
/// task per untrusted request.
pub struct MixIqRelayIndex {
    entries: DashMap<String, PendingMixIqRelay>,
    admission: Mutex<RelayBudgets>,
    max_entries: usize,
    per_requester_limit: usize,
    per_domain_limit: usize,
    per_remote_requester_domain_limit: usize,
    ttl: Duration,
    clock: Arc<dyn MixRelayMonotonic>,
}

impl Default for MixIqRelayIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl MixIqRelayIndex {
    pub fn new() -> Self {
        Self::with_limits(MIX_IQ_RELAY_LIMIT, MIX_IQ_RELAY_TTL)
    }

    pub fn with_limits(max_entries: usize, ttl: Duration) -> Self {
        Self::with_clock(max_entries, ttl, Arc::new(SystemMixRelayMonotonic))
    }

    pub fn with_clock(
        max_entries: usize,
        ttl: Duration,
        clock: Arc<dyn MixRelayMonotonic>,
    ) -> Self {
        assert!(max_entries > 0, "MIX relay capacity must be positive");
        Self {
            entries: DashMap::new(),
            admission: Mutex::new(RelayBudgets::default()),
            max_entries,
            per_requester_limit: MIX_IQ_RELAY_PER_REQUESTER_LIMIT,
            per_domain_limit: MIX_IQ_RELAY_PER_REMOTE_DOMAIN_LIMIT,
            per_remote_requester_domain_limit: MIX_IQ_RELAY_PER_REMOTE_REQUESTER_DOMAIN_LIMIT,
            ttl,
            clock,
        }
    }

    /// Overrides the per-requester and per-remote-domain sub-budgets.
    pub fn with_sub_budgets(mut self, per_requester: usize, per_domain: usize) -> Self {
        assert!(
            per_requester > 0 && per_domain > 0,
            "MIX relay sub-budgets must be positive"
        );
        self.per_requester_limit = per_requester;
        self.per_domain_limit = per_domain;
        self
    }

    /// Overrides the budget shared by requesters from one remote server.
    pub fn with_remote_requester_domain_budget(mut self, limit: usize) -> Self {
        assert!(limit > 0, "MIX relay sub-budgets must be positive");
        self.per_remote_requester_domain_limit = limit;
        self
    }

    pub fn admit(&self, id: String, stage: MixIqRelayStage, now: Instant) -> bool {
        self.insert(id, stage, None, now)
    }

    pub fn now(&self) -> Instant {
        self.clock.now()
    }

    pub fn admit_with_authority(
        &self,
        id: String,
        stage: MixIqRelayStage,
        authority: RelayReturnAuthority,
    ) -> bool {
        self.insert(id, stage, Some(authority), self.now())
    }

    fn insert(
        &self,
        id: String,
        stage: MixIqRelayStage,
        return_authority: Option<RelayReturnAuthority>,
        now: Instant,
    ) -> bool {
        let mut budgets = self
            .admission
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.entries.contains_key(&id) || self.entries.len() >= self.max_entries {
            return false;
        }
        let keys = BudgetKeys::of(&stage, return_authority.as_ref());
        let remote_requester_full = keys.remote_requester_domain.as_ref().is_some_and(|domain| {
            RelayBudgets::count(&budgets.per_remote_requester_domain, domain)
                >= self.per_remote_requester_domain_limit
        });
        if remote_requester_full
            || RelayBudgets::count(&budgets.per_requester, &keys.requester)
                >= self.per_requester_limit
            || RelayBudgets::count(&budgets.per_domain, &keys.remote_domain)
                >= self.per_domain_limit
        {
            return false;
        }
        budgets.acquire(keys);
        self.entries.insert(
            id,
            PendingMixIqRelay {
                stage,
                expires_at: now + self.ttl,
                return_authority,
                token: Arc::new(()),
            },
        );
        debug_assert!(self.entries.len() <= self.max_entries);
        true
    }

    pub fn get(&self, id: &str) -> Option<PendingMixIqRelay> {
        self.entries.get(id).map(|pending| pending.value().clone())
    }

    pub fn remove(&self, id: &str) -> Option<PendingMixIqRelay> {
        let mut budgets = self
            .admission
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (_, pending) = self.entries.remove(id)?;
        budgets.release(&pending);
        Some(pending)
    }

    pub fn take_expired(&self, now: Instant) -> Vec<PendingMixIqRelay> {
        let mut budgets = self
            .admission
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let expired = self
            .entries
            .iter()
            .filter(|pending| pending.expires_at <= now)
            .map(|pending| pending.key().clone())
            .collect::<Vec<_>>();
        expired
            .into_iter()
            .filter_map(|id| self.entries.remove(&id).map(|(_, pending)| pending))
            .inspect(|pending| budgets.release(pending))
            .collect()
    }

    pub fn take_response(
        &self,
        id: &str,
        expected: &PendingMixIqRelay,
        now: Instant,
    ) -> ResponseTake {
        let mut budgets = self
            .admission
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let removed = self.entries.remove_if(id, |_, pending| {
            Arc::ptr_eq(&pending.token, &expected.token)
        });
        if let Some((_, pending)) = &removed {
            budgets.release(pending);
        }
        match removed {
            Some((_, pending)) if pending.expires_at <= now => ResponseTake::Expired(pending),
            Some((_, pending)) => ResponseTake::Response(pending),
            None => ResponseTake::MissingOrReplaced,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod budget_tests;
#[cfg(test)]
mod concurrency_tests;
#[cfg(test)]
mod return_tests;
