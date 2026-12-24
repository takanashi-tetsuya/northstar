//! How the node's server-to-server connection capacity is shared. Inbound connections, outbound
//! connections and dialback callbacks take their permits from one pool. Anybody can open inbound
//! connections, so these leave room for the others, and one client address cannot take them all.

use northstar_stream::client_admission::{ClientAdmission, ClientConnectionGuard};
use std::{net::IpAddr, sync::Arc};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError};

/// One subscriber commonly holds a whole IPv6 /64.
const IPV6_CLIENT_PREFIX: u8 = 64;
const MIN_INBOUND_PER_ADDRESS: usize = 4;
const VERIFICATIONS: usize = 64;
const VERIFICATIONS_PER_ADDRESS: usize = 8;

pub struct S2sAdmission {
    connections: Arc<Semaphore>,
    inbound: Arc<ClientAdmission>,
    verifications: Arc<ClientAdmission>,
}

/// One admitted inbound connection; dropping it gives its place back.
pub struct InboundConnectionPermit {
    _connection: OwnedSemaphorePermit,
    _inbound: ClientConnectionGuard,
}

impl S2sAdmission {
    /// Admits at most `max_connections` connections: up to three quarters of them inbound, and up
    /// to one eighth, but at least four, inbound from one IPv4 address or IPv6 /64 network.
    pub fn new(max_connections: usize) -> Self {
        Self {
            connections: Arc::new(Semaphore::new(max_connections)),
            inbound: Arc::new(ClientAdmission::new(
                Arc::new(Semaphore::new(max_connections * 3 / 4)),
                (max_connections / 8).max(MIN_INBOUND_PER_ADDRESS),
                IPV6_CLIENT_PREFIX,
            )),
            verifications: Arc::new(ClientAdmission::new(
                Arc::new(Semaphore::new(VERIFICATIONS)),
                VERIFICATIONS_PER_ADDRESS,
                IPV6_CLIENT_PREFIX,
            )),
        }
    }

    /// Admits one more connection that this node opens, or refuses it at the capacity.
    pub fn try_acquire_connection(&self) -> Result<OwnedSemaphorePermit, TryAcquireError> {
        Arc::clone(&self.connections).try_acquire_owned()
    }

    /// Admits one more connection from `client`, or refuses it at the capacity, at the share of
    /// inbound connections or at the share of this address.
    pub fn try_admit_inbound(&self, client: IpAddr) -> Option<InboundConnectionPermit> {
        let inbound = self.inbound.acquire(client)?;
        Some(InboundConnectionPermit {
            _connection: self.try_acquire_connection().ok()?,
            _inbound: inbound,
        })
    }

    /// Admits one more dialback verification that a stream from `client` asked for.
    pub fn try_admit_verification(&self, client: IpAddr) -> Option<ClientConnectionGuard> {
        self.verifications.acquire(client)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(last: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, last])
    }

    fn admit(admission: &S2sAdmission, client: IpAddr) -> Vec<InboundConnectionPermit> {
        std::iter::from_fn(|| admission.try_admit_inbound(client)).collect()
    }

    #[test]
    fn one_address_holds_an_eighth_of_the_capacity() {
        let admission = S2sAdmission::new(512);
        let first = admit(&admission, client(1));
        assert_eq!(first.len(), 64);
        assert_eq!(admit(&admission, client(2)).len(), 64);

        let network = admit(&admission, "2001:db8::1".parse().unwrap());
        assert_eq!(network.len(), 64);
        assert!(admission
            .try_admit_inbound("2001:db8::ffff:0:0:2".parse().unwrap())
            .is_none());

        drop(first);
        assert_eq!(admit(&admission, client(1)).len(), 64);
        assert_eq!(admit(&S2sAdmission::new(16), client(1)).len(), 4);
    }

    #[test]
    fn inbound_connections_leave_a_quarter_to_outbound_ones() {
        let admission = S2sAdmission::new(16);
        let inbound: Vec<_> = (0..16)
            .flat_map(|address| admit(&admission, client(address)))
            .collect();
        assert_eq!(inbound.len(), 12);
        let outbound: Vec<_> =
            std::iter::from_fn(|| admission.try_acquire_connection().ok()).collect();
        assert_eq!(outbound.len(), 4);

        // A refused connection must not keep a place in any share.
        drop(inbound);
        let outbound: Vec<_> = outbound
            .into_iter()
            .chain(std::iter::from_fn(|| {
                admission.try_acquire_connection().ok()
            }))
            .collect();
        assert_eq!(outbound.len(), 16);
        assert!(admission.try_admit_inbound(client(1)).is_none());
        drop(outbound);
        assert_eq!(admit(&admission, client(1)).len(), 4);
    }

    #[test]
    fn one_address_has_eight_verifications_at_a_time() {
        let admission = S2sAdmission::new(512);
        let verify = |client| {
            std::iter::from_fn(|| admission.try_admit_verification(client)).collect::<Vec<_>>()
        };
        let first = verify(client(1));
        assert_eq!(first.len(), 8);
        assert_eq!(verify(client(2)).len(), 8);
        drop(first);
        assert_eq!(verify(client(1)).len(), 8);
    }
}
