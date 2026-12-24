//! Upload request and download admission: shared global and per-client limits and their drop guards.

use dashmap::DashMap;
use northstar_stream::client_admission::AdmissionKey;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

#[derive(Clone)]
pub struct UploadAdmission {
    pub semaphore: Arc<Semaphore>,
    /// Counts per [`super::http_client_key`]: IPv4-mapped addresses fold into
    /// IPv4 and one IPv6 /64 is one client.
    pub by_ip: Arc<DashMap<AdmissionKey, usize>>,
    pub max_per_ip: usize,
    /// Places for requests that wait for their turn; the rest are refused.
    pub waiting: Arc<Semaphore>,
}

const MAX_WAITING: usize = 64;
const WAIT_LIMIT: Duration = Duration::from_secs(30);
const WAIT_POLL: Duration = Duration::from_millis(50);

impl UploadAdmission {
    /// Waits for a turn. An application that sends or shows many files at once
    /// opens more requests than one address may run, and it does not repeat a
    /// refused one. Nothing is read or sent meanwhile; only the connection is
    /// held.
    pub async fn wait_for<G>(&self, acquire: impl Fn() -> Option<G>) -> Option<G> {
        if let Some(guard) = acquire() {
            return Some(guard);
        }
        let _place = self.waiting.try_acquire().ok()?;
        let deadline = Instant::now() + WAIT_LIMIT;
        while Instant::now() < deadline {
            tokio::time::sleep(WAIT_POLL).await;
            if let Some(guard) = acquire() {
                return Some(guard);
            }
        }
        None
    }
}

pub enum UploadRuntime {
    Enabled {
        requests: UploadAdmission,
        downloads: UploadAdmission,
    },
    DrainReadOnly {
        downloads: UploadAdmission,
    },
    Disabled,
}

impl UploadRuntime {
    pub fn from_config(config: &northstar_config::Config) -> Self {
        Self::from_parts(
            config.upload_mode,
            config.upload_download_max_concurrent,
            config.upload_download_max_per_ip,
        )
    }

    fn from_parts(
        upload_mode: northstar_config::UploadMode,
        upload_download_max_concurrent: usize,
        upload_download_max_per_ip: usize,
    ) -> Self {
        let downloads = || UploadAdmission {
            semaphore: Arc::new(Semaphore::new(upload_download_max_concurrent)),
            by_ip: Arc::new(DashMap::new()),
            max_per_ip: upload_download_max_per_ip,
            waiting: Arc::new(Semaphore::new(MAX_WAITING)),
        };
        match upload_mode {
            northstar_config::UploadMode::Enabled => Self::Enabled {
                requests: UploadAdmission {
                    semaphore: Arc::new(Semaphore::new(32)),
                    by_ip: Arc::new(DashMap::new()),
                    max_per_ip: 4,
                    waiting: Arc::new(Semaphore::new(MAX_WAITING)),
                },
                downloads: downloads(),
            },
            northstar_config::UploadMode::DrainReadOnly => Self::DrainReadOnly {
                downloads: downloads(),
            },
            northstar_config::UploadMode::Disabled => Self::Disabled,
        }
    }

    pub fn request_admission(&self) -> Option<&UploadAdmission> {
        match self {
            Self::Enabled { requests, .. } => Some(requests),
            Self::DrainReadOnly { .. } | Self::Disabled => None,
        }
    }

    pub fn download_admission(&self) -> Option<&UploadAdmission> {
        match self {
            Self::Enabled { downloads, .. } | Self::DrainReadOnly { downloads } => Some(downloads),
            Self::Disabled => None,
        }
    }
}

impl UploadAdmission {
    pub fn try_acquire_download(&self, ip: std::net::IpAddr) -> Option<UploadDownloadGuard> {
        let permit = Arc::clone(&self.semaphore).try_acquire_owned().ok()?;
        let key = super::http_client_key(ip);
        let mut count = self.by_ip.entry(key).or_insert(0);
        if *count >= self.max_per_ip {
            let remove_zero = *count == 0;
            drop(count);
            if remove_zero {
                self.by_ip.remove(&key);
            }
            return None;
        }
        *count += 1;
        drop(count);
        Some(UploadDownloadGuard {
            counts: Arc::clone(&self.by_ip),
            key,
            _permit: permit,
        })
    }
}

pub struct UploadRequestGuard {
    pub counts: Arc<DashMap<AdmissionKey, usize>>,
    pub key: AdmissionKey,
    pub _permit: OwnedSemaphorePermit,
}

pub struct UploadDownloadGuard {
    pub counts: Arc<DashMap<AdmissionKey, usize>>,
    pub key: AdmissionKey,
    pub _permit: OwnedSemaphorePermit,
}

impl Drop for UploadDownloadGuard {
    fn drop(&mut self) {
        if let Some(mut count) = self.counts.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            drop(count);
            self.counts.remove_if(&self.key, |_, count| *count == 0);
        }
    }
}

impl Drop for UploadRequestGuard {
    fn drop(&mut self) {
        if let Some(mut count) = self.counts.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            drop(count);
            self.counts.remove_if(&self.key, |_, count| *count == 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use northstar_config::UploadMode;

    #[tokio::test(start_paused = true)]
    async fn a_request_above_the_limit_waits_for_its_turn_and_a_flood_is_refused() {
        let admission = UploadAdmission {
            semaphore: Arc::new(Semaphore::new(8)),
            by_ip: Arc::new(DashMap::new()),
            max_per_ip: 1,
            waiting: Arc::new(Semaphore::new(1)),
        };
        let ip = "192.0.2.1".parse().unwrap();
        let wait = || admission.wait_for(|| admission.try_acquire_download(ip));
        let first = wait().await.unwrap();
        let (second, refused, ()) = tokio::join!(wait(), wait(), async {
            tokio::time::sleep(Duration::from_secs(2)).await;
            drop(first);
        });
        assert!(second.is_some() && refused.is_none());

        let started = Instant::now();
        assert!(wait().await.is_none());
        assert!(started.elapsed() >= WAIT_LIMIT);
        assert_eq!(admission.waiting.available_permits(), 1);
    }

    #[test]
    fn upload_runtime_matches_the_upload_mode() {
        let enabled = UploadRuntime::from_parts(UploadMode::Enabled, 17, 3);
        let requests = enabled.request_admission().unwrap();
        assert_eq!(requests.semaphore.available_permits(), 32);
        assert_eq!(requests.max_per_ip, 4);
        assert!(requests.by_ip.is_empty());
        let downloads = enabled.download_admission().unwrap();
        assert_eq!(downloads.semaphore.available_permits(), 17);
        assert_eq!(downloads.max_per_ip, 3);
        assert!(downloads.by_ip.is_empty());

        let draining = UploadRuntime::from_parts(UploadMode::DrainReadOnly, 19, 5);
        assert!(draining.request_admission().is_none());
        let downloads = draining.download_admission().unwrap();
        assert_eq!(downloads.semaphore.available_permits(), 19);
        assert_eq!(downloads.max_per_ip, 5);
        assert!(downloads.by_ip.is_empty());

        let disabled = UploadRuntime::from_parts(UploadMode::Disabled, 0, 0);
        assert!(disabled.request_admission().is_none());
        assert!(disabled.download_admission().is_none());
    }
}
