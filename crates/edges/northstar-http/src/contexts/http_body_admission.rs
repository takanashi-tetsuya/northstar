//! Bounded, process-local admission for REST bodies before authentication.
use northstar_stream::client_admission::AdmissionKey;
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

pub struct HttpBodyAdmission {
    reads: Mutex<Reads>,
    global_limit: usize,
    per_ip_limit: usize,
    /// Absolute deadline for reading one body.
    pub timeout: Duration,
    /// Time a body may take before it must keep up with `minimum_bytes_per_second`.
    pub rate_grace: Duration,
    /// After `rate_grace`, the body must have delivered this many bytes per elapsed second.
    pub minimum_bytes_per_second: u64,
}

#[derive(Default)]
struct Reads {
    total: usize,
    by_client: HashMap<AdmissionKey, usize>,
}

impl Default for HttpBodyAdmission {
    fn default() -> Self {
        Self::new(128, 8, Duration::from_secs(15))
    }
}

impl HttpBodyAdmission {
    pub fn new(global_limit: usize, per_ip_limit: usize, timeout: Duration) -> Self {
        assert!(global_limit > 0 && per_ip_limit > 0 && !timeout.is_zero());
        Self {
            reads: Mutex::new(Reads::default()),
            global_limit,
            per_ip_limit,
            timeout,
            rate_grace: Duration::from_secs(2),
            minimum_bytes_per_second: 1024,
        }
    }

    /// Requires `bytes_per_second` once `grace` has elapsed, within the absolute deadline.
    pub fn with_minimum_rate(mut self, grace: Duration, bytes_per_second: u64) -> Self {
        assert!(bytes_per_second > 0);
        self.rate_grace = grace;
        self.minimum_bytes_per_second = bytes_per_second;
        self
    }

    /// The elapsed time by which a body that has delivered `received` bytes must deliver more.
    pub fn paced_allowance(&self, received: usize) -> Duration {
        let received = u64::try_from(received).unwrap_or(u64::MAX);
        let millis = received.saturating_mul(1000) / self.minimum_bytes_per_second;
        self.rate_grace
            .saturating_add(Duration::from_millis(millis))
            .min(self.timeout)
    }

    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<BodyReadPermit> {
        // IPv4-mapped addresses and one IPv6 /64 count as one client.
        let key = super::http_client_key(ip);
        let mut reads = self.reads.lock().unwrap_or_else(|error| error.into_inner());
        if reads.total >= self.global_limit
            || reads.by_client.get(&key).copied().unwrap_or_default() >= self.per_ip_limit
        {
            return None;
        }
        // No waiting queue or permanent per-source entries: the map has at
        // most global_limit entries, even when every request uses a new IP.
        reads.total += 1;
        *reads.by_client.entry(key).or_default() += 1;
        Some(BodyReadPermit {
            admission: Arc::clone(self),
            key,
        })
    }

    #[cfg(test)]
    pub fn active(&self) -> (usize, usize) {
        let reads = self.reads.lock().unwrap();
        (reads.total, reads.by_client.len())
    }
}

pub struct BodyReadPermit {
    admission: Arc<HttpBodyAdmission>,
    key: AdmissionKey,
}

impl Drop for BodyReadPermit {
    fn drop(&mut self) {
        let mut reads = self
            .admission
            .reads
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        reads.total -= 1;
        let count = reads
            .by_client
            .get_mut(&self.key)
            .expect("owned REST body read");
        *count -= 1;
        if *count == 0 {
            reads.by_client.remove(&self.key);
        }
    }
}
