//! Bounded public completion polling, independent of account session authority.
use dashmap::DashMap;
use northstar_auth_application::omemo_recovery::{
    OmemoRecoveryPollRepository, OmemoRecoveryPollService, OmemoRecoveryPollStatus,
};
use northstar_stream::client_admission::AdmissionKey;
use northstar_telemetry::metrics::Metrics;
use std::{
    collections::VecDeque,
    net::IpAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

pub const OMEMO_POLL_CONCURRENCY: usize = 4;
pub const OMEMO_POLL_IP_REQUESTS_PER_MINUTE: usize = 30;
pub const OMEMO_POLL_MAX_ACTIVE_IPS: usize = 65_536;

pub fn admit_omemo_poll_ip_window(window: &mut VecDeque<Instant>, now: Instant) -> bool {
    let cutoff = now.checked_sub(Duration::from_secs(60)).unwrap_or(now);
    while window.front().is_some_and(|seen| *seen <= cutoff) {
        window.pop_front();
    }
    if window.len() >= OMEMO_POLL_IP_REQUESTS_PER_MINUTE {
        return false;
    }
    window.push_back(now);
    true
}

/// Admits one poll from `ip`, windowed per [`super::http_client_key`] so that one
/// IPv6 /64 holds one table entry and IPv4-mapped addresses share the IPv4 one.
pub fn admit_bounded_omemo_poll_ip(
    windows: &DashMap<AdmissionKey, VecDeque<Instant>>,
    admission: &std::sync::Mutex<()>,
    ip: std::net::IpAddr,
    now: Instant,
    sweep: bool,
    max_active_ips: usize,
) -> bool {
    let _admission = admission
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if sweep {
        let cutoff = now.checked_sub(Duration::from_secs(60)).unwrap_or(now);
        windows.retain(|_, window| {
            while window.front().is_some_and(|seen| *seen <= cutoff) {
                window.pop_front();
            }
            !window.is_empty()
        });
    }
    let key = super::http_client_key(ip);
    if !windows.contains_key(&key) && windows.len() >= max_active_ips {
        return false;
    }
    let mut window = windows.entry(key).or_default();
    admit_omemo_poll_ip_window(&mut window, now)
}

#[derive(Clone)]
pub struct OmemoRecoveryPollContext<R> {
    inner: Arc<OmemoRecoveryPollRuntime<R>>,
}

struct OmemoRecoveryPollRuntime<R> {
    service: OmemoRecoveryPollService<R>,
    domain: String,
    trusted_proxies: Vec<IpAddr>,
    counters: OmemoRecoveryPollCounters,
    requests: Arc<Semaphore>,
    requests_by_ip: DashMap<AdmissionKey, VecDeque<Instant>>,
    ip_admission: Mutex<()>,
    request_checks: AtomicU64,
}

#[derive(Clone)]
pub struct OmemoRecoveryPollCounters {
    requests: Arc<AtomicU64>,
    not_found: Arc<AtomicU64>,
    rate_limited: Arc<AtomicU64>,
    concurrency_rejected: Arc<AtomicU64>,
}

impl OmemoRecoveryPollCounters {
    pub fn from_metrics(metrics: &Metrics) -> Self {
        Self {
            requests: Arc::clone(&metrics.omemo_recovery_poll_requests_total),
            not_found: Arc::clone(&metrics.omemo_recovery_poll_not_found_total),
            rate_limited: Arc::clone(&metrics.omemo_recovery_poll_rate_limited_total),
            concurrency_rejected: Arc::clone(
                &metrics.omemo_recovery_poll_concurrency_rejected_total,
            ),
        }
    }
}

impl<R: OmemoRecoveryPollRepository> OmemoRecoveryPollContext<R> {
    pub fn new(
        service: OmemoRecoveryPollService<R>,
        domain: String,
        trusted_proxies: Vec<IpAddr>,
        counters: OmemoRecoveryPollCounters,
    ) -> Self {
        Self {
            inner: Arc::new(OmemoRecoveryPollRuntime {
                service,
                domain,
                trusted_proxies,
                counters,
                requests: Arc::new(Semaphore::new(OMEMO_POLL_CONCURRENCY)),
                requests_by_ip: DashMap::new(),
                ip_admission: Mutex::new(()),
                request_checks: AtomicU64::new(0),
            }),
        }
    }
    pub fn trusted_proxies(&self) -> &[IpAddr] {
        &self.inner.trusted_proxies
    }
    pub fn record_request(&self) {
        self.inner.counters.requests.fetch_add(1, Ordering::Relaxed);
    }
    pub fn record_not_found(&self) {
        self.inner
            .counters
            .not_found
            .fetch_add(1, Ordering::Relaxed);
    }
    pub async fn poll(
        &self,
        transfer_id: Uuid,
        secret: &[u8; 32],
    ) -> anyhow::Result<Option<OmemoRecoveryPollStatus>> {
        self.inner
            .service
            .poll(&self.inner.domain, transfer_id, secret)
            .await
    }
    pub fn acquire(&self, ip: std::net::IpAddr) -> Option<OwnedSemaphorePermit> {
        let now = Instant::now();
        let check = self.inner.request_checks.fetch_add(1, Ordering::Relaxed);
        if !admit_bounded_omemo_poll_ip(
            &self.inner.requests_by_ip,
            &self.inner.ip_admission,
            ip,
            now,
            check.is_multiple_of(256),
            OMEMO_POLL_MAX_ACTIVE_IPS,
        ) {
            self.inner
                .counters
                .rate_limited
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }
        match Arc::clone(&self.inner.requests).try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => {
                self.inner
                    .counters
                    .concurrency_rejected
                    .fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone)]
    struct UnusedRepository;
    impl OmemoRecoveryPollRepository for UnusedRepository {
        async fn poll(
            &self,
            _: &str,
            _: Uuid,
            _: &[u8; 32],
        ) -> anyhow::Result<Option<OmemoRecoveryPollStatus>> {
            panic!("admission must not call persistence");
        }
    }

    #[test]
    fn one_ipv6_prefix_holds_one_window_and_mapped_ipv4_shares_its_window() {
        let windows = DashMap::new();
        let admission = Mutex::new(());
        let now = Instant::now();
        let admit = |ip: &str| {
            admit_bounded_omemo_poll_ip(&windows, &admission, ip.parse().unwrap(), now, false, 2)
        };
        // Any number of addresses in one /64 take a single table entry and
        // share its per-minute budget.
        for suffix in 0..OMEMO_POLL_IP_REQUESTS_PER_MINUTE {
            assert!(admit(&format!("2001:db8::{:x}", suffix + 1)));
        }
        assert!(!admit("2001:db8::ffff:ffff"));
        assert_eq!(windows.len(), 1);
        assert!(admit("192.0.2.1"));
        for _ in 1..OMEMO_POLL_IP_REQUESTS_PER_MINUTE {
            assert!(admit("::ffff:192.0.2.1"));
        }
        assert!(!admit("192.0.2.1"));
        assert_eq!(windows.len(), 2);
        // The table is full, so another prefix is refused.
        assert!(!admit("2001:db8:0:1::1"));
    }

    #[test]
    fn extracted_contexts_share_concurrency_and_ip_windows() {
        let metrics = Arc::new(Metrics::default());
        let context = OmemoRecoveryPollContext::new(
            OmemoRecoveryPollService::new(UnusedRepository),
            "localhost".into(),
            Vec::new(),
            OmemoRecoveryPollCounters::from_metrics(&metrics),
        );
        let extracted = context.clone();
        let mut permits = Vec::new();
        for octet in 1..=OMEMO_POLL_CONCURRENCY as u8 {
            permits.push(context.acquire(IpAddr::from([192, 0, 2, octet])).unwrap());
        }
        let caller = IpAddr::from([198, 51, 100, 1]);
        assert!(extracted.acquire(caller).is_none());
        drop(permits.pop());
        assert!(extracted.acquire(caller).is_some());
        drop(permits);
        let caller = IpAddr::from([198, 51, 100, 2]);
        for index in 0..super::OMEMO_POLL_IP_REQUESTS_PER_MINUTE {
            let active = if index % 2 == 0 { &context } else { &extracted };
            assert!(active.acquire(caller).is_some());
        }
        assert!(extracted.acquire(caller).is_none());
        assert_eq!(
            metrics
                .omemo_recovery_poll_concurrency_rejected_total
                .load(Ordering::Relaxed),
            1
        );
        assert_eq!(
            metrics
                .omemo_recovery_poll_rate_limited_total
                .load(Ordering::Relaxed),
            1
        );
    }
}
