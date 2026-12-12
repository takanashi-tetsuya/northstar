//! Client connection admission guard.

use dashmap::DashMap;
use std::{
    net::{IpAddr, Ipv6Addr},
    sync::Arc,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// The address a client's connections are counted under: an IPv4 address, an IPv4-mapped IPv6
/// address included, or an IPv6 address's network at the configured prefix length, since one
/// subscriber commonly holds a whole IPv6 /64.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AdmissionKey(IpAddr);

impl AdmissionKey {
    /// The key of `ip`, keeping the first `ipv6_prefix` bits (at most 128) of an IPv6 address.
    pub fn new(ip: IpAddr, ipv6_prefix: u8) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(ip) => Self(IpAddr::V4(ip)),
            IpAddr::V6(ip) => {
                let host_bits = 128 - u32::from(ipv6_prefix.min(128));
                let mask = u128::MAX.checked_shl(host_bits).unwrap_or(0);
                Self(IpAddr::V6(Ipv6Addr::from(u128::from(ip) & mask)))
            }
        }
    }

    /// The key as an address: the IPv4 address, or the masked IPv6 network.
    pub fn addr(self) -> IpAddr {
        self.0
    }
}

/// Process-wide client connection admission: a global permit, then a count per
/// [`AdmissionKey`].
pub struct ClientAdmission {
    connections: Arc<Semaphore>,
    by_key: DashMap<AdmissionKey, usize>,
    max_per_key: usize,
    ipv6_prefix: u8,
}

impl ClientAdmission {
    /// Admits at most `max_per_key` connections per IPv4 address or per IPv6 network of
    /// `ipv6_prefix` bits.
    pub fn new(connections: Arc<Semaphore>, max_per_key: usize, ipv6_prefix: u8) -> Self {
        Self {
            connections,
            by_key: DashMap::new(),
            max_per_key,
            ipv6_prefix,
        }
    }

    pub fn acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ClientConnectionGuard> {
        let permit = Arc::clone(&self.connections).try_acquire_owned().ok()?;
        let key = AdmissionKey::new(ip, self.ipv6_prefix);
        {
            let mut count = self.by_key.entry(key).or_insert(0);
            if *count >= self.max_per_key {
                let remove_zero = *count == 0;
                drop(count);
                if remove_zero {
                    self.by_key.remove(&key);
                }
                return None;
            }
            *count += 1;
        }
        Some(ClientConnectionGuard {
            admission: Arc::clone(self),
            key,
            _permit: permit,
        })
    }
}

/// One admitted client connection; dropping it releases the permit and its key's count.
pub struct ClientConnectionGuard {
    admission: Arc<ClientAdmission>,
    key: AdmissionKey,
    _permit: OwnedSemaphorePermit,
}

impl Drop for ClientConnectionGuard {
    fn drop(&mut self) {
        if let Some(mut count) = self.admission.by_key.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            drop(count);
            self.admission
                .by_key
                .remove_if(&self.key, |_, count| *count == 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(ip: IpAddr) -> AdmissionKey {
        AdmissionKey::new(ip, 64)
    }

    #[test]
    fn admission_counts_per_ip_and_releases_on_drop() {
        let connections = Arc::new(Semaphore::new(3));
        let admission = Arc::new(ClientAdmission::new(Arc::clone(&connections), 2, 64));
        let ip = IpAddr::from([192, 0, 2, 1]);
        let other_ip = IpAddr::from([192, 0, 2, 2]);

        let first = admission.acquire(ip).unwrap();
        let second = admission.acquire(ip).unwrap();
        let other = admission.acquire(other_ip).unwrap();
        assert_eq!(*admission.by_key.get(&key(ip)).unwrap(), 2);
        assert_eq!(*admission.by_key.get(&key(other_ip)).unwrap(), 1);
        assert_eq!(connections.available_permits(), 0);

        drop(first);
        assert_eq!(*admission.by_key.get(&key(ip)).unwrap(), 1);
        assert_eq!(connections.available_permits(), 1);
        drop(second);
        assert!(!admission.by_key.contains_key(&key(ip)));
        assert_eq!(*admission.by_key.get(&key(other_ip)).unwrap(), 1);
        drop(other);
        assert!(admission.by_key.is_empty());
        assert_eq!(connections.available_permits(), 3);

        let guard = admission.acquire(ip).unwrap();
        assert_eq!(*admission.by_key.get(&key(ip)).unwrap(), 1);
        drop(guard);
        assert!(admission.by_key.is_empty());
        assert_eq!(connections.available_permits(), 3);
    }

    #[test]
    fn admission_rejects_at_the_per_ip_limit_without_leaking_an_entry() {
        let connections = Arc::new(Semaphore::new(2));
        let admission = Arc::new(ClientAdmission::new(Arc::clone(&connections), 1, 64));
        let ip = IpAddr::from([192, 0, 2, 1]);

        let guard = admission.acquire(ip).unwrap();
        assert!(admission.acquire(ip).is_none());
        assert_eq!(*admission.by_key.get(&key(ip)).unwrap(), 1);
        assert_eq!(admission.by_key.len(), 1);
        assert_eq!(connections.available_permits(), 1);
        drop(guard);
        assert!(admission.by_key.is_empty());
        assert_eq!(connections.available_permits(), 2);

        let admission = Arc::new(ClientAdmission::new(Arc::clone(&connections), 0, 64));
        assert!(admission.acquire(ip).is_none());
        assert!(admission.by_key.is_empty());
        assert_eq!(connections.available_permits(), 2);
    }

    #[test]
    fn admission_rejects_when_the_global_permits_are_exhausted() {
        let connections = Arc::new(Semaphore::new(1));
        let admission = Arc::new(ClientAdmission::new(Arc::clone(&connections), 2, 64));
        let ip = IpAddr::from([192, 0, 2, 1]);
        let other_ip = IpAddr::from([192, 0, 2, 2]);

        let guard = admission.acquire(ip).unwrap();
        assert!(admission.acquire(ip).is_none());
        assert!(admission.acquire(other_ip).is_none());
        assert_eq!(*admission.by_key.get(&key(ip)).unwrap(), 1);
        assert!(!admission.by_key.contains_key(&key(other_ip)));
        assert_eq!(admission.by_key.len(), 1);
        drop(guard);
        assert!(admission.by_key.is_empty());
        assert_eq!(connections.available_permits(), 1);

        let admission = Arc::new(ClientAdmission::new(Arc::new(Semaphore::new(0)), 2, 64));
        assert!(admission.acquire(ip).is_none());
        assert!(admission.by_key.is_empty());
    }

    #[test]
    fn an_ipv6_network_is_counted_as_one_client() {
        let connections = Arc::new(Semaphore::new(8));
        let admission = Arc::new(ClientAdmission::new(Arc::clone(&connections), 2, 64));
        let first: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let rotated: IpAddr = "2001:db8:1:2:ffff:ffff:ffff:ffff".parse().unwrap();
        let next_network: IpAddr = "2001:db8:1:3::1".parse().unwrap();

        let _first = admission.acquire(first).unwrap();
        let _rotated = admission.acquire(rotated).unwrap();
        assert!(admission
            .acquire("2001:db8:1:2::42".parse().unwrap())
            .is_none());
        assert_eq!(*admission.by_key.get(&key(first)).unwrap(), 2);
        let _next = admission.acquire(next_network).unwrap();
        assert_eq!(admission.by_key.len(), 2);
    }

    #[test]
    fn an_ipv4_mapped_address_counts_as_its_ipv4_address() {
        let connections = Arc::new(Semaphore::new(8));
        let admission = Arc::new(ClientAdmission::new(Arc::clone(&connections), 1, 64));
        let ipv4 = IpAddr::from([192, 0, 2, 1]);
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();

        assert_eq!(key(mapped), key(ipv4));
        let _guard = admission.acquire(ipv4).unwrap();
        assert!(admission.acquire(mapped).is_none());
        let _other = admission.acquire(IpAddr::from([192, 0, 2, 2])).unwrap();
    }

    #[test]
    fn the_ipv6_prefix_length_is_configurable() {
        let ip: IpAddr = "2001:db8:1:2:3:4:5:6".parse().unwrap();
        assert_eq!(AdmissionKey::new(ip, 128), AdmissionKey(ip));
        assert_eq!(
            AdmissionKey::new(ip, 48),
            AdmissionKey("2001:db8:1::".parse().unwrap())
        );
        assert_eq!(
            AdmissionKey::new(ip, 0),
            AdmissionKey("::".parse().unwrap())
        );
        assert_eq!(
            AdmissionKey::new(IpAddr::from([192, 0, 2, 1]), 32),
            AdmissionKey(IpAddr::from([192, 0, 2, 1]))
        );
    }
}
