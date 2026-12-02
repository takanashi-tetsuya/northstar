//! Exact clustered session-route renewal after PostgreSQL instance validation.

use anyhow::Result;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// PostgreSQL owns the route. Redis holds only its disposable projection.
/// All methods must use the same full JID and connection UUID fence.
pub trait SessionRouteRenewalPort: Send + Sync {
    fn renew_authority(
        &self,
        full_jid: &str,
        connection_id: Uuid,
    ) -> impl std::future::Future<Output = Result<Option<SessionRouteAuthorityToken>>> + Send;
    fn refresh_projection(
        &self,
        full_jid: &str,
        activity_age_seconds: u64,
        connection_id: Uuid,
    ) -> impl std::future::Future<Output = Result<bool>> + Send;
    fn release_authority(
        &self,
        full_jid: &str,
        connection_id: Uuid,
        token: SessionRouteAuthorityToken,
    ) -> impl std::future::Future<Output = Result<()>> + Send;
}

/// The exact PostgreSQL instance epoch captured before renewal. Compensation
/// must reuse it even if the process epoch changes before the Redis result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionRouteAuthorityToken {
    NoCluster,
    Exact { owner_instance_epoch: i64 },
}

pub struct SessionRouteLease {
    pub full_jid: String,
    pub activity_age_seconds: u64,
    pub connection_id: Uuid,
    pub disconnect: CancellationToken,
}

pub struct SessionRouteRenewalService<P> {
    port: P,
}

impl<P: SessionRouteRenewalPort> SessionRouteRenewalService<P> {
    pub fn new(port: P) -> Self {
        Self { port }
    }

    /// Authority renewal precedes projection. A rejected projection releases
    /// the exact authority claim; an unavailable projection does the same best-
    /// effort compensation. A lost exact route cancels only its local stream.
    ///
    /// A failed renewal does not end the pass: the routes after it are still
    /// renewed, and the first failure is returned once the pass is over so the
    /// supervisor fences readiness. Only [`CONSECUTIVE_FAILURE_BUDGET`]
    /// failures in a row, the shape of an outage of PostgreSQL or the
    /// projection store, stop the pass early.
    pub async fn renew_all(&self, leases: Vec<SessionRouteLease>) -> Result<()> {
        let attempted = leases.len();
        let mut failed = 0usize;
        let mut consecutive = 0usize;
        let mut first_error = None;
        for lease in leases {
            match self.renew(&lease).await {
                Ok(()) => consecutive = 0,
                Err(error) => {
                    failed += 1;
                    consecutive += 1;
                    tracing::warn!(
                        ?error,
                        connection_id = %lease.connection_id,
                        "session route renewal failed"
                    );
                    first_error.get_or_insert(error);
                    if consecutive >= CONSECUTIVE_FAILURE_BUDGET {
                        break;
                    }
                }
            }
        }
        match first_error {
            None => Ok(()),
            Some(error) => {
                tracing::warn!(
                    failed,
                    attempted,
                    stopped_early = consecutive >= CONSECUTIVE_FAILURE_BUDGET,
                    "session route renewal pass failed"
                );
                Err(error)
            }
        }
    }

    async fn renew(&self, lease: &SessionRouteLease) -> Result<()> {
        let Some(authority_token) = self
            .port
            .renew_authority(&lease.full_jid, lease.connection_id)
            .await?
        else {
            cancel_lost_route(lease);
            return Ok(());
        };
        match self
            .port
            .refresh_projection(
                &lease.full_jid,
                lease.activity_age_seconds,
                lease.connection_id,
            )
            .await
        {
            Ok(true) => Ok(()),
            Ok(false) => {
                let _ = self
                    .port
                    .release_authority(&lease.full_jid, lease.connection_id, authority_token)
                    .await;
                cancel_lost_route(lease);
                Ok(())
            }
            Err(error) => {
                let _ = self
                    .port
                    .release_authority(&lease.full_jid, lease.connection_id, authority_token)
                    .await;
                Err(error)
            }
        }
    }
}

/// Renewal failures in a row after which a pass stops; see
/// [`SessionRouteRenewalService::renew_all`].
pub const CONSECUTIVE_FAILURE_BUDGET: usize = 3;

fn cancel_lost_route(lease: &SessionRouteLease) {
    tracing::warn!(
        full_jid = %lease.full_jid,
        connection_id = %lease.connection_id,
        "disconnecting local session that lost its cluster routing lease"
    );
    lease.disconnect.cancel();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    #[derive(Debug, PartialEq, Eq)]
    enum Call {
        Authority(Uuid),
        Projection(Uuid),
        Release(Uuid, SessionRouteAuthorityToken),
    }

    struct FaultPort {
        authority: Mutex<VecDeque<Result<Option<SessionRouteAuthorityToken>>>>,
        projection: Mutex<VecDeque<Result<bool>>>,
        release: Mutex<VecDeque<Result<()>>>,
        calls: Mutex<Vec<Call>>,
    }

    impl SessionRouteRenewalPort for &FaultPort {
        async fn renew_authority(
            &self,
            full_jid: &str,
            connection_id: Uuid,
        ) -> Result<Option<SessionRouteAuthorityToken>> {
            assert_eq!(full_jid, format!("alice@local.test/{connection_id}"));
            self.calls
                .lock()
                .unwrap()
                .push(Call::Authority(connection_id));
            self.authority
                .lock()
                .unwrap()
                .pop_front()
                .expect("injected authority reply")
        }

        async fn refresh_projection(
            &self,
            full_jid: &str,
            activity_age_seconds: u64,
            connection_id: Uuid,
        ) -> Result<bool> {
            assert_eq!(full_jid, format!("alice@local.test/{connection_id}"));
            assert_eq!(activity_age_seconds, 7);
            self.calls
                .lock()
                .unwrap()
                .push(Call::Projection(connection_id));
            self.projection
                .lock()
                .unwrap()
                .pop_front()
                .expect("injected projection reply")
        }

        async fn release_authority(
            &self,
            full_jid: &str,
            connection_id: Uuid,
            token: SessionRouteAuthorityToken,
        ) -> Result<()> {
            assert_eq!(full_jid, format!("alice@local.test/{connection_id}"));
            self.calls
                .lock()
                .unwrap()
                .push(Call::Release(connection_id, token));
            self.release
                .lock()
                .unwrap()
                .pop_front()
                .expect("injected release reply")
        }
    }

    fn lease(connection_id: Uuid, disconnect: CancellationToken) -> SessionRouteLease {
        SessionRouteLease {
            full_jid: format!("alice@local.test/{connection_id}"),
            activity_age_seconds: 7,
            connection_id,
            disconnect,
        }
    }

    fn token(owner_instance_epoch: i64) -> SessionRouteAuthorityToken {
        SessionRouteAuthorityToken::Exact {
            owner_instance_epoch,
        }
    }

    #[tokio::test]
    async fn lost_postgres_authority_cancels_exact_route_without_redis_write() {
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let first_cancel = CancellationToken::new();
        let second_cancel = CancellationToken::new();
        let port = FaultPort {
            authority: Mutex::new(VecDeque::from([Ok(None), Ok(Some(token(17)))])),
            projection: Mutex::new(VecDeque::from([Ok(true)])),
            release: Mutex::new(VecDeque::new()),
            calls: Mutex::new(Vec::new()),
        };

        SessionRouteRenewalService::new(&port)
            .renew_all(vec![
                lease(first, first_cancel.clone()),
                lease(second, second_cancel.clone()),
            ])
            .await
            .unwrap();

        assert!(first_cancel.is_cancelled());
        assert!(!second_cancel.is_cancelled());
        assert_eq!(
            *port.calls.lock().unwrap(),
            vec![
                Call::Authority(first),
                Call::Authority(second),
                Call::Projection(second)
            ]
        );
    }

    #[tokio::test]
    async fn rejected_redis_projection_releases_authority_and_cancels_exact_route() {
        let connection_id = Uuid::new_v4();
        let disconnect = CancellationToken::new();
        let port = FaultPort {
            authority: Mutex::new(VecDeque::from([Ok(Some(token(41)))])),
            projection: Mutex::new(VecDeque::from([Ok(false)])),
            release: Mutex::new(VecDeque::from([Ok(())])),
            calls: Mutex::new(Vec::new()),
        };

        SessionRouteRenewalService::new(&port)
            .renew_all(vec![lease(connection_id, disconnect.clone())])
            .await
            .unwrap();

        assert!(disconnect.is_cancelled());
        assert_eq!(
            *port.calls.lock().unwrap(),
            vec![
                Call::Authority(connection_id),
                Call::Projection(connection_id),
                Call::Release(connection_id, token(41))
            ]
        );
    }

    #[tokio::test]
    async fn an_isolated_projection_failure_is_compensated_and_the_pass_continues() {
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let third = Uuid::new_v4();
        let second_cancel = CancellationToken::new();
        let third_cancel = CancellationToken::new();
        let port = FaultPort {
            authority: Mutex::new((100..106).map(|epoch| Ok(Some(token(epoch)))).collect()),
            projection: Mutex::new(VecDeque::from([
                Ok(true),
                Err(anyhow::anyhow!("injected Redis failure")),
                Ok(true),
                Ok(true),
                Ok(true),
                Ok(true),
            ])),
            release: Mutex::new(VecDeque::from([Ok(())])),
            calls: Mutex::new(Vec::new()),
        };
        let service = SessionRouteRenewalService::new(&port);

        let error = service
            .renew_all(vec![
                lease(first, CancellationToken::new()),
                lease(second, second_cancel.clone()),
                lease(third, third_cancel.clone()),
            ])
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "injected Redis failure");
        assert!(!second_cancel.is_cancelled());
        assert!(!third_cancel.is_cancelled());
        assert_eq!(
            *port.calls.lock().unwrap(),
            vec![
                Call::Authority(first),
                Call::Projection(first),
                Call::Authority(second),
                Call::Projection(second),
                Call::Release(second, token(101)),
                Call::Authority(third),
                Call::Projection(third),
            ]
        );

        service
            .renew_all(vec![
                lease(first, CancellationToken::new()),
                lease(second, second_cancel.clone()),
                lease(third, third_cancel.clone()),
            ])
            .await
            .unwrap();
        assert_eq!(port.calls.lock().unwrap().len(), 13);
        assert!(!second_cancel.is_cancelled());
        assert!(!third_cancel.is_cancelled());
    }

    #[tokio::test]
    async fn consecutive_failures_stop_the_pass_at_the_budget() {
        let connections: Vec<Uuid> = (0..CONSECUTIVE_FAILURE_BUDGET + 2)
            .map(|_| Uuid::new_v4())
            .collect();
        let port = FaultPort {
            authority: Mutex::new(VecDeque::from([
                Ok(Some(token(1))),
                Err(anyhow::anyhow!("injected PostgreSQL outage")),
                Ok(Some(token(3))),
            ])),
            projection: Mutex::new(VecDeque::from([
                Err(anyhow::anyhow!("injected Redis outage")),
                Err(anyhow::anyhow!("injected Redis outage")),
            ])),
            release: Mutex::new(VecDeque::from([
                Err(anyhow::anyhow!("release failed")),
                Ok(()),
            ])),
            calls: Mutex::new(Vec::new()),
        };

        let error = SessionRouteRenewalService::new(&port)
            .renew_all(
                connections
                    .iter()
                    .map(|&id| lease(id, CancellationToken::new()))
                    .collect(),
            )
            .await
            .unwrap_err();
        // The first failure is reported; the routes after the budget are not
        // touched in this pass.
        assert_eq!(error.to_string(), "injected Redis outage");
        assert_eq!(
            *port.calls.lock().unwrap(),
            vec![
                Call::Authority(connections[0]),
                Call::Projection(connections[0]),
                Call::Release(connections[0], token(1)),
                Call::Authority(connections[1]),
                Call::Authority(connections[2]),
                Call::Projection(connections[2]),
                Call::Release(connections[2], token(3)),
            ]
        );
    }
}
