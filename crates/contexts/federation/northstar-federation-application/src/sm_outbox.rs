//! Durable claim authority for S2S stream-management replay and acknowledgements.
//! The protocol retains its pending queue; this service checks each fenced
//! database claim before that queue may advance.

use anyhow::{ensure, Result};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SmOutboxClaim {
    pub id: Uuid,
    pub lock_token: Uuid,
}

pub trait SmOutboxRepository: Send + Sync {
    fn renew(
        &self,
        claim: SmOutboxClaim,
        lease_seconds: u64,
    ) -> impl std::future::Future<Output = Result<bool>> + Send;
    fn complete(
        &self,
        claim: SmOutboxClaim,
    ) -> impl std::future::Future<Output = Result<bool>> + Send;
}

pub struct SmOutboxService<R> {
    repository: R,
}

impl<R: SmOutboxRepository> SmOutboxService<R> {
    pub fn new(repository: R) -> Self {
        Self { repository }
    }

    /// Renew in stream order, failing at the first lost lease. The caller's
    /// existing deadline bounds the complete batch, not each individual row.
    pub async fn renew_pending(&self, claims: &[SmOutboxClaim], lease_seconds: u64) -> Result<()> {
        for &claim in claims {
            ensure!(
                self.repository.renew(claim, lease_seconds).await?,
                "S2S replay lost its outbox lease"
            );
        }
        Ok(())
    }

    /// Delete one row the peer acknowledged. `Ok(false)` means the lease was
    /// lost and another worker owns the row; the peer still handled this
    /// stanza, so the caller advances its queue instead of retrying the
    /// stanzas acknowledged after it. A database error leaves the queue item
    /// in place for the existing retry path.
    pub async fn complete_acknowledged(&self, claim: SmOutboxClaim) -> Result<bool> {
        self.repository.complete(claim).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct StubRepository {
        renewed: Mutex<Vec<SmOutboxClaim>>,
        completed: Mutex<Vec<SmOutboxClaim>>,
        fail_renew_at: Option<usize>,
        fail_complete: bool,
    }

    impl SmOutboxRepository for StubRepository {
        async fn renew(&self, claim: SmOutboxClaim, lease_seconds: u64) -> Result<bool> {
            assert_eq!(lease_seconds, 150);
            let mut renewed = self.renewed.lock().unwrap();
            renewed.push(claim);
            Ok(self.fail_renew_at != Some(renewed.len()))
        }

        async fn complete(&self, claim: SmOutboxClaim) -> Result<bool> {
            self.completed.lock().unwrap().push(claim);
            Ok(!self.fail_complete)
        }
    }

    fn claim(id: u128) -> SmOutboxClaim {
        SmOutboxClaim {
            id: Uuid::from_u128(id),
            lock_token: Uuid::from_u128(id + 100),
        }
    }

    #[tokio::test]
    async fn renewal_preserves_stream_order_and_stops_at_lost_claim() {
        let service = SmOutboxService::new(StubRepository {
            fail_renew_at: Some(2),
            ..StubRepository::default()
        });
        let claims = [claim(1), claim(2), claim(3)];
        let error = service.renew_pending(&claims, 150).await.unwrap_err();
        assert!(error
            .to_string()
            .contains("S2S replay lost its outbox lease"));
        assert_eq!(*service.repository.renewed.lock().unwrap(), claims[..2]);
    }

    #[tokio::test]
    async fn acknowledgement_reports_a_lost_fence_without_failing() {
        let service = SmOutboxService::new(StubRepository {
            fail_complete: true,
            ..StubRepository::default()
        });
        assert!(!service.complete_acknowledged(claim(7)).await.unwrap());
        assert_eq!(*service.repository.completed.lock().unwrap(), [claim(7)]);
    }

    #[tokio::test]
    async fn valid_claims_are_renewed_and_completed_with_original_tokens() {
        let service = SmOutboxService::new(StubRepository::default());
        let claims = [claim(11), claim(12)];
        service.renew_pending(&claims, 150).await.unwrap();
        assert!(service.complete_acknowledged(claims[0]).await.unwrap());
        assert_eq!(
            service.repository.renewed.lock().unwrap().as_slice(),
            claims
        );
        assert_eq!(
            service.repository.completed.lock().unwrap().as_slice(),
            [claims[0]]
        );
    }
}
