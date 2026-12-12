use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use dashmap::DashMap;
use tokio::{
    net::TcpStream,
    sync::{mpsc, oneshot},
    time::Instant,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::util::S2sInputState;
use northstar_federation_core::AdvertisedStreamLimits;
use northstar_security::tls::CertificateSessionGuard;

pub const WINDOW: Duration = Duration::from_secs(60);
const MAX_SESSIONS: usize = 128;
/// One remote domain may hold only a share of the resumable sessions.
const MAX_DOMAIN_SESSIONS: usize = 16;
const REPLAY_BYTES: usize = 64 * 1024 * 1024;
/// One remote domain may retain only a share of the replay memory, so a peer
/// that never acknowledges cannot take resumption away from other domains.
const DOMAIN_REPLAY_BYTES: usize = 8 * 1024 * 1024;
/// Subdomains cost nothing to mint, so every domain under one registered
/// name (see [`site_key`]) shares twice one domain's share between them.
const MAX_SITE_SESSIONS: usize = 2 * MAX_DOMAIN_SESSIONS;
const SITE_REPLAY_BYTES: usize = 2 * DOMAIN_REPLAY_BYTES;

/// A capacity shared by every remote domain, with a cap on each domain's
/// share and on the share of every domain under one registered name.
pub struct DomainQuota {
    total: usize,
    per_domain: usize,
    per_site: usize,
    used: Mutex<QuotaUse>,
}

#[derive(Default)]
struct QuotaUse {
    total: usize,
    domains: HashMap<String, usize>,
    sites: HashMap<String, usize>,
}

/// The registered name a remote domain sits under, approximated without a
/// public-suffix list: the last two labels, or the last three when they end
/// in a short second-level label under a country code (`example.co.uk`).
/// Ambiguous names fall back to a longer key, which only groups less.
fn site_key(domain: &str) -> String {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    if domain.starts_with('[') || domain.parse::<std::net::IpAddr>().is_ok() {
        return domain;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    let keep = match labels.as_slice() {
        [.., second, tld] if labels.len() >= 3 && tld.len() == 2 && second.len() <= 3 => 3,
        _ => 2,
    };
    labels[labels.len().saturating_sub(keep)..].join(".")
}

fn release(map: &mut HashMap<String, usize>, key: &str, amount: usize) {
    if let Some(used) = map.get_mut(key) {
        *used -= amount;
        if *used == 0 {
            map.remove(key);
        }
    }
}

impl DomainQuota {
    pub fn new(total: usize, per_domain: usize) -> Arc<Self> {
        Self::with_site_share(total, per_domain, total)
    }

    pub fn with_site_share(total: usize, per_domain: usize, per_site: usize) -> Arc<Self> {
        Arc::new(Self {
            total,
            per_domain,
            per_site,
            used: Mutex::new(QuotaUse::default()),
        })
    }

    /// Reserve `amount` for `domain`, or `None` when either the domain's
    /// share or the shared capacity would be exceeded.
    pub fn try_acquire(self: &Arc<Self>, domain: &str, amount: usize) -> Option<QuotaPermit> {
        let mut used = self
            .used
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let site = site_key(domain);
        let domain_used = used.domains.get(domain).copied().unwrap_or(0);
        let site_used = used.sites.get(&site).copied().unwrap_or(0);
        if amount > self.total.saturating_sub(used.total)
            || amount > self.per_domain.saturating_sub(domain_used)
            || amount > self.per_site.saturating_sub(site_used)
        {
            return None;
        }
        used.total += amount;
        if amount > 0 {
            *used.domains.entry(domain.to_owned()).or_default() += amount;
            *used.sites.entry(site.clone()).or_default() += amount;
        }
        Some(QuotaPermit {
            quota: Arc::clone(self),
            domain: domain.to_owned(),
            site,
            amount,
        })
    }

    #[cfg(test)]
    fn used(&self, domain: &str) -> (usize, usize) {
        let used = self.used.lock().unwrap();
        (used.total, used.domains.get(domain).copied().unwrap_or(0))
    }
}

pub struct QuotaPermit {
    quota: Arc<DomainQuota>,
    domain: String,
    site: String,
    amount: usize,
}

impl QuotaPermit {
    pub fn amount(&self) -> usize {
        self.amount
    }
}

impl Drop for QuotaPermit {
    fn drop(&mut self) {
        let mut used = self
            .quota
            .used
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        used.total -= self.amount;
        release(&mut used.domains, &self.domain, self.amount);
        release(&mut used.sites, &self.site, self.amount);
    }
}

/// The replay memory available to the streams of one remote domain.
#[derive(Clone)]
pub struct ReplayBudget {
    quota: Arc<DomainQuota>,
    domain: String,
}

impl ReplayBudget {
    pub fn new(quota: Arc<DomainQuota>, domain: impl Into<String>) -> Self {
        Self {
            quota,
            domain: domain.into(),
        }
    }

    pub fn try_acquire(&self, bytes: usize) -> Option<QuotaPermit> {
        self.quota.try_acquire(&self.domain, bytes)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Scope {
    pub local: String,
    pub remote: String,
    pub external: bool,
    pub bidi: bool,
}

pub struct Transport {
    pub stream: tokio_rustls::server::TlsStream<TcpStream>,
    pub input: S2sInputState,
    pub limits: AdvertisedStreamLimits,
    pub disconnect: CancellationToken,
    pub _certificate: Option<CertificateSessionGuard>,
}

pub struct Request {
    pub transport: Transport,
    pub h: u32,
    pub epoch: Uuid,
    // Rejection returns the new transport so normal negotiation can continue.
    pub result: oneshot::Sender<Result<(), Box<Transport>>>,
}

#[derive(Clone)]
struct Entry {
    scope: Scope,
    epoch: Uuid,
    sender: mpsc::Sender<Request>,
    expires_at: Option<Instant>,
}

pub struct Registry {
    entries: Arc<DashMap<String, Entry>>,
    slots: Arc<DomainQuota>,
    replay_bytes: Arc<DomainQuota>,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            entries: Arc::new(DashMap::new()),
            slots: DomainQuota::with_site_share(
                MAX_SESSIONS,
                MAX_DOMAIN_SESSIONS,
                MAX_SITE_SESSIONS,
            ),
            replay_bytes: DomainQuota::with_site_share(
                REPLAY_BYTES,
                DOMAIN_REPLAY_BYTES,
                SITE_REPLAY_BYTES,
            ),
        }
    }
}

pub struct Registration {
    pub id: String,
    pub epoch: Uuid,
    expires_at: Option<Instant>,
    entries: Arc<DashMap<String, Entry>>,
    _slot: QuotaPermit,
}

impl Registration {
    pub fn suspend(&mut self, deadline: Instant) {
        self.expires_at = Some(deadline);
        if let Some(mut entry) = self.entries.get_mut(&self.id) {
            entry.expires_at = Some(deadline);
        }
    }

    pub fn expired(&self) -> bool {
        self.expires_at
            .is_some_and(|deadline| deadline <= Instant::now())
    }

    pub fn advance(&mut self) {
        self.epoch = Uuid::new_v4();
        self.expires_at = None;
        if let Some(mut entry) = self.entries.get_mut(&self.id) {
            entry.epoch = self.epoch;
            entry.expires_at = None;
        }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.entries.remove(&self.id);
    }
}

impl Registry {
    /// Replay memory for streams with `remote_domain`, within that domain's share.
    pub fn replay_budget(&self, remote_domain: &str) -> ReplayBudget {
        ReplayBudget::new(Arc::clone(&self.replay_bytes), remote_domain)
    }

    pub fn has_suspended_scope(&self, scope: &Scope) -> bool {
        let now = Instant::now();
        self.entries.iter().any(|entry| {
            entry.scope == *scope
                && entry.expires_at.is_some_and(|deadline| deadline > now)
                && !entry.sender.is_closed()
        })
    }

    pub fn register(&self, scope: Scope, sender: mpsc::Sender<Request>) -> Option<Registration> {
        // Past the domain's share the stream still runs, only without resumption.
        let slot = self.slots.try_acquire(&scope.remote, 1)?;
        let id = Uuid::new_v4().to_string();
        let epoch = Uuid::new_v4();
        self.entries.insert(
            id.clone(),
            Entry {
                scope,
                epoch,
                sender,
                expires_at: None,
            },
        );
        Some(Registration {
            id,
            epoch,
            expires_at: None,
            entries: self.entries.clone(),
            _slot: slot,
        })
    }

    pub fn lookup(&self, id: &str, scope: &Scope) -> Option<(Uuid, mpsc::Sender<Request>)> {
        let entry = self.entries.get(id)?;
        (entry.scope == *scope
            && !entry.sender.is_closed()
            && entry
                .expires_at
                .is_none_or(|deadline| deadline > Instant::now()))
        .then(|| (entry.epoch, entry.sender.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registrations_bind_identity_authentication_and_connection_generation() {
        let registry = Registry::default();
        let scope = Scope {
            local: "local.example".into(),
            remote: "remote.example".into(),
            external: true,
            bidi: true,
        };
        let (sender, _receiver) = mpsc::channel(1);
        let mut registration = registry.register(scope.clone(), sender).unwrap();
        let id = registration.id.clone();
        let (old, _) = registry.lookup(&id, &scope).unwrap();
        assert!(!registry.has_suspended_scope(&scope));
        for foreign in [
            Scope {
                local: "conference.local.example".into(),
                ..scope.clone()
            },
            Scope {
                remote: "evil.example".into(),
                ..scope.clone()
            },
            Scope {
                external: false,
                ..scope.clone()
            },
            Scope {
                bidi: false,
                ..scope.clone()
            },
        ] {
            assert!(registry.lookup(&id, &foreign).is_none());
        }
        registration.advance();
        assert_ne!(old, registry.lookup(&id, &scope).unwrap().0);
        registration.suspend(Instant::now() + Duration::from_secs(30));
        assert!(registry.has_suspended_scope(&scope));
        assert!(!registry.has_suspended_scope(&Scope {
            local: "conference.local.example".into(),
            ..scope.clone()
        }));
        // Expiry must not depend on the owning actor getting CPU time to clean up.
        registration.suspend(Instant::now());
        assert!(registration.expired());
        assert!(!registry.has_suspended_scope(&scope));
        assert!(registry.lookup(&id, &scope).is_none());
        registration.advance();
        assert!(!registration.expired());
        assert!(registry.lookup(&id, &scope).is_some());
        drop(registration);
        assert!(registry.lookup(&id, &scope).is_none());
        assert_eq!(registry.slots.used(&scope.remote), (0, 0));
    }

    fn scope(remote: &str) -> Scope {
        Scope {
            local: "local.example".into(),
            remote: remote.into(),
            external: true,
            bidi: true,
        }
    }

    #[test]
    fn one_domain_cannot_take_every_resumable_session() {
        let registry = Registry::default();
        let mut held = Vec::new();
        let mut receivers = Vec::new();
        for _ in 0..MAX_DOMAIN_SESSIONS {
            let (sender, receiver) = mpsc::channel(1);
            receivers.push(receiver);
            held.push(registry.register(scope("greedy.example"), sender).unwrap());
        }
        let (sender, _receiver) = mpsc::channel(1);
        assert!(registry
            .register(scope("greedy.example"), sender.clone())
            .is_none());
        let other = registry.register(scope("other.example"), sender.clone());
        assert!(other.is_some());
        drop(held.pop());
        assert!(registry.register(scope("greedy.example"), sender).is_some());
    }

    #[test]
    fn one_domain_exhausting_its_replay_share_leaves_others_intact() {
        let registry = Registry::default();
        let greedy = registry.replay_budget("greedy.example");
        let mut permits = Vec::new();
        for _ in 0..DOMAIN_REPLAY_BYTES / (1024 * 1024) {
            permits.push(greedy.try_acquire(1024 * 1024).unwrap());
        }
        assert!(greedy.try_acquire(1).is_none());
        // Another stream of the same domain shares the exhausted share.
        assert!(registry
            .replay_budget("greedy.example")
            .try_acquire(1)
            .is_none());
        let other = registry.replay_budget("other.example");
        let permit = other.try_acquire(DOMAIN_REPLAY_BYTES).unwrap();
        assert_eq!(permit.amount(), DOMAIN_REPLAY_BYTES);
        assert_eq!(
            registry.replay_bytes.used("other.example"),
            (2 * DOMAIN_REPLAY_BYTES, DOMAIN_REPLAY_BYTES)
        );
        drop(permits);
        drop(permit);
        assert_eq!(registry.replay_bytes.used("greedy.example"), (0, 0));
        assert!(registry
            .replay_bytes
            .used
            .lock()
            .unwrap()
            .domains
            .is_empty());
    }

    #[test]
    fn site_key_groups_subdomains_under_one_registered_name() {
        assert_eq!(site_key("evil1.attacker.example"), "attacker.example");
        assert_eq!(site_key("XMPP.Attacker.Example."), "attacker.example");
        assert_eq!(site_key("attacker.example"), "attacker.example");
        assert_eq!(site_key("a.b.example.co.uk"), "example.co.uk");
        assert_eq!(site_key("jabber.ne.jp"), "jabber.ne.jp");
        assert_eq!(site_key("localhost"), "localhost");
        assert_eq!(site_key("192.0.2.1"), "192.0.2.1");
        assert_eq!(site_key("[2001:db8::1]"), "[2001:db8::1]");
    }

    #[test]
    fn many_subdomains_of_one_name_cannot_take_every_replay_byte() {
        let registry = Registry::default();
        let mut permits = Vec::new();
        // Eight free subdomains each fill their own share in full before
        // this change, which used up all 64 MiB.
        for n in 0..REPLAY_BYTES / DOMAIN_REPLAY_BYTES {
            let budget = registry.replay_budget(&format!("evil{n}.attacker.example"));
            while let Some(permit) = budget.try_acquire(1024 * 1024) {
                permits.push(permit);
            }
        }
        let held: usize = permits.iter().map(QuotaPermit::amount).sum();
        assert_eq!(held, SITE_REPLAY_BYTES);
        let other = registry.replay_budget("other.example");
        assert!(other.try_acquire(DOMAIN_REPLAY_BYTES).is_some());
        drop(permits);
        let used = registry.replay_bytes.used.lock().unwrap();
        assert_eq!(used.total, 0);
        assert!(used.sites.is_empty() && used.domains.is_empty());
    }

    #[test]
    fn many_subdomains_of_one_name_cannot_take_every_resumable_session() {
        let registry = Registry::default();
        let (sender, _receiver) = mpsc::channel(1);
        let held: Vec<_> = (0..MAX_SESSIONS)
            .filter_map(|n| {
                registry.register(scope(&format!("evil{n}.attacker.example")), sender.clone())
            })
            .collect();
        assert_eq!(held.len(), MAX_SITE_SESSIONS);
        assert!(registry.register(scope("other.example"), sender).is_some());
    }

    #[test]
    fn the_shared_capacity_still_bounds_every_domain_together() {
        let quota = DomainQuota::new(10, 6);
        let first = quota.try_acquire("a.example", 6).unwrap();
        assert!(quota.try_acquire("b.example", 5).is_none());
        let second = quota.try_acquire("b.example", 4).unwrap();
        assert!(quota.try_acquire("c.example", 1).is_none());
        drop(first);
        assert!(quota.try_acquire("c.example", 6).is_some());
        drop(second);
        assert_eq!(quota.used("b.example"), (0, 0));
    }
}
