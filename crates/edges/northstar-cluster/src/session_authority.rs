//! Disconnect local sessions that lost their credential authority in PostgreSQL. The cluster maintenance pass
//! includes this sweep; a node without Redis runs it on its own, because an operator command changes an account
//! outside this process.

use crate::maintenance_locals::ClusterMaintenanceLocals;
use anyhow::{Context, Result};
use northstar_runtime::workers::WorkerHeartbeat;
use northstar_session_application::session_authority_sweep::{
    SessionAuthoritySweepRepository, SessionAuthoritySweepService, StaleAuthority,
};
use northstar_stream::transport::TerminationReason;
use std::{sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

const SWEEP_INTERVAL: Duration = Duration::from_secs(15);
const SWEEP_BUDGET: Duration = Duration::from_secs(10);

/// What the sweep of a node without Redis needs.
pub struct StandaloneSessionAuthorityContext<R: SessionAuthoritySweepRepository> {
    pub locals: ClusterMaintenanceLocals,
    pub sweep: SessionAuthoritySweepService<R>,
}

/// PostgreSQL is authoritative for credential generations and device epochs.
/// One bounded batch statement provides a Redis-independent safety net for
/// lost controls, node restarts and rolling upgrades; both decisions come
/// from its one snapshot, and a failed read cancels nothing.
pub(crate) async fn disconnect_stale_sessions<R: SessionAuthoritySweepRepository>(
    locals: &ClusterMaintenanceLocals,
    sweep: &SessionAuthoritySweepService<R>,
) -> Result<()> {
    let snapshots = locals.session_authority_snapshots();
    let authority_snapshots = snapshots
        .iter()
        .map(|snapshot| snapshot.authority)
        .collect::<Vec<_>>();
    let stale_sessions = sweep.stale_sessions(&authority_snapshots).await?;
    for (snapshot, stale) in snapshots.iter().zip(stale_sessions) {
        let full_jid = &snapshot.full_jid;
        let user_id = snapshot.authority.user_id;
        let reason = match stale {
            None => continue,
            Some(StaleAuthority::Credential) => {
                let generation = snapshot.authority.auth_generation;
                tracing::warn!(%full_jid, %user_id, auth_generation = generation.get(), "disconnecting credential-stale live session");
                TerminationReason::CredentialRevoked
            }
            Some(StaleAuthority::ReplacedDevice) => {
                let device_id = snapshot.authority.device_id;
                let epoch = snapshot.authority.device_epoch;
                tracing::warn!(%full_jid, %user_id, ?device_id, ?epoch, "disconnecting replaced user-agent session");
                TerminationReason::Replaced
            }
        };
        snapshot.termination.record(reason);
        snapshot.disconnect.cancel();
    }
    Ok(())
}

pub async fn run<R: SessionAuthoritySweepRepository>(
    context: Arc<StandaloneSessionAuthorityContext<R>>,
    cancel: CancellationToken,
    heartbeat: WorkerHeartbeat,
) -> Result<()> {
    let mut interval = tokio::time::interval(SWEEP_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    while cancel.run_until_cancelled(interval.tick()).await.is_some() {
        let pass = disconnect_stale_sessions(&context.locals, &context.sweep);
        let Some(outcome) = cancel
            .run_until_cancelled(tokio::time::timeout(SWEEP_BUDGET, pass))
            .await
        else {
            break;
        };
        match outcome
            .context("session authority sweep exceeded its time budget")
            .and_then(std::convert::identity)
        {
            Ok(()) => heartbeat.ok(),
            Err(error) => {
                context.locals.record_background_failure();
                heartbeat.error(&error);
                tracing::warn!(?error, "session authority sweep failed; it will be retried");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use northstar_session_application::session_authority_sweep::{
        AccountAuthState, SessionAuthorityProjection,
    };
    use northstar_stream::local_routes::session::{test_online_session, OnlineSession};
    use uuid::Uuid;

    /// Every account is at generation 2; `None` is an unreachable database.
    struct Accounts(Option<Vec<Uuid>>);

    impl SessionAuthoritySweepRepository for Accounts {
        async fn authority_projection(
            &self,
            _user_ids: &[Uuid],
            _agents: &[(Uuid, Uuid)],
        ) -> Result<SessionAuthorityProjection> {
            let accounts = self.0.as_ref().context("database is unavailable")?;
            let state = AccountAuthState {
                auth_generation: 2.into(),
                is_disabled: false,
            };
            Ok(SessionAuthorityProjection {
                accounts: accounts.iter().map(|id| (*id, state)).collect(),
                device_epochs: Default::default(),
            })
        }
    }

    fn session(user_id: Uuid, generation: i64) -> OnlineSession {
        test_online_session(user_id, generation, Uuid::new_v4(), "phone", 1).0
    }

    #[tokio::test]
    async fn only_sessions_from_before_the_password_change_are_disconnected() {
        let (reset, unchanged) = (Uuid::new_v4(), Uuid::new_v4());
        let locals = ClusterMaintenanceLocals {
            sessions: Arc::default(),
            occupants: Arc::default(),
            metrics: Arc::default(),
        };
        for (name, session) in [
            ("reset", session(reset, 1)),
            ("again", session(reset, 2)),
            ("other", session(unchanged, 2)),
        ] {
            locals.sessions.insert(name.into(), session);
        }
        let ended = |name: &str| locals.sessions.get(name).unwrap().disconnect.is_cancelled();

        let unavailable = SessionAuthoritySweepService::new(Accounts(None));
        assert!(disconnect_stale_sessions(&locals, &unavailable)
            .await
            .is_err());
        assert!(!ended("reset"));

        let sweep = SessionAuthoritySweepService::new(Accounts(Some(vec![reset, unchanged])));
        disconnect_stale_sessions(&locals, &sweep).await.unwrap();
        assert!(ended("reset"));
        assert!(!ended("again") && !ended("other"));
    }
}
