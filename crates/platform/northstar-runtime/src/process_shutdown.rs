//! Process shutdown ordering over runtime owners and context-provided effects.

use crate::connection_actors::ConnectionActorRegistry;
use crate::service_tasks::{
    await_shutdown_notification_window, drain_service_tasks, unexpected_service_task_exit,
    ServiceTaskExit, ShutdownNotificationWindow, SERVICE_TASK_ABORT_DRAIN_TIMEOUT,
    SERVICE_TASK_DRAIN_TIMEOUT,
};
use crate::workers::WorkerRegistry;
use std::sync::{Arc, OnceLock};
use std::{future::Future, time::Duration};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

/// These events moved here from the server binary and keep its log target: operators and the runtime
/// harnesses select them with `RUST_LOG=northstar_server=info` and wait for "shutdown complete".
const PROCESS_LOG_TARGET: &str = "northstar_server";

/// Process exit status after an operator-requested (XEP-0133) shutdown that
/// completed cleanly. It is zero, so a service manager restart policy of
/// `on-failure` (systemd `Restart=on-failure`, Docker `on-failure`) leaves
/// the process stopped.
pub const EXIT_CODE_SHUTDOWN: u8 = 0;

/// Process exit status after an operator-requested (XEP-0133) restart that
/// completed cleanly. It is non-zero (`EX_TEMPFAIL`), so a restart policy of
/// `on-failure` starts a new process. A policy that always restarts
/// (`Restart=always`, `unless-stopped`) also restarts after a shutdown.
pub const EXIT_CODE_RESTART: u8 = 75;

/// The service-control action an operator requested.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceStopAction {
    Restart,
    Shutdown,
}

impl ServiceStopAction {
    /// Parse the durable service-control action (`restart` or `shutdown`).
    pub fn parse(action: &str) -> Option<Self> {
        match action {
            "restart" => Some(Self::Restart),
            "shutdown" => Some(Self::Shutdown),
            _ => None,
        }
    }

    /// The process exit status for a clean stop with this action.
    pub fn exit_code(self) -> u8 {
        match self {
            Self::Restart => EXIT_CODE_RESTART,
            Self::Shutdown => EXIT_CODE_SHUTDOWN,
        }
    }
}

/// A request to stop the process gracefully, as an operator command asked.
///
/// It does not cancel the process's root token: the composition root waits
/// on [`ServiceStop::requested`] as a graceful shutdown signal, so the stop
/// takes the same path as SIGTERM (including MUC shutdown notices) and then
/// exits with the action's exit code.
#[derive(Clone, Debug, Default)]
pub struct ServiceStop {
    signal: CancellationToken,
    action: Arc<OnceLock<ServiceStopAction>>,
}

impl ServiceStop {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ask the process to stop. The first action requested wins.
    pub fn request(&self, action: ServiceStopAction) {
        let _ = self.action.set(action);
        self.signal.cancel();
    }

    /// The action requested so far, if any.
    pub fn action(&self) -> Option<ServiceStopAction> {
        self.action.get().copied()
    }

    /// Resolves once a stop is requested.
    pub async fn requested(&self) -> ServiceStopAction {
        self.signal.cancelled().await;
        self.action().unwrap_or(ServiceStopAction::Shutdown)
    }

    /// The result to return once the graceful shutdown finished cleanly:
    /// a restart becomes [`RestartRequested`] so the caller can exit with
    /// [`EXIT_CODE_RESTART`].
    pub fn finish(&self) -> anyhow::Result<()> {
        match self.action() {
            Some(ServiceStopAction::Restart) => Err(RestartRequested.into()),
            Some(ServiceStopAction::Shutdown) | None => Ok(()),
        }
    }
}

/// Marker error: the process stopped cleanly because a restart was requested.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RestartRequested;

impl std::fmt::Display for RestartRequested {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("service restart requested")
    }
}

impl std::error::Error for RestartRequested {}

/// The exit status for a finished run: [`EXIT_CODE_RESTART`] when it ended
/// with [`RestartRequested`], otherwise `None` (use the normal mapping).
pub fn requested_exit_code(result: &anyhow::Result<()>) -> Option<u8> {
    match result {
        Err(error) if error.downcast_ref::<RestartRequested>().is_some() => Some(EXIT_CODE_RESTART),
        _ => None,
    }
}

/// What the process shutdown needs from contexts the runtime cannot name.
pub trait ProcessShutdownPorts {
    /// Built when called (on the graceful path only) and polled inside the notification window.
    fn muc_shutdown_notifications(&self) -> impl Future<Output = usize> + '_;
    fn begin_cluster_shutdown(&self);
    fn release_cluster_after_publication_quiescence(
        &self,
        quiesce_timeout: Duration,
    ) -> impl Future<Output = Option<anyhow::Result<()>>> + '_;
}

pub async fn supervise_process_shutdown<P: ProcessShutdownPorts, S: Future<Output = ()>>(
    ports: &P,
    cancel: &CancellationToken,
    worker_registry: &WorkerRegistry,
    actors: &ConnectionActorRegistry,
    service_tasks: &mut JoinSet<ServiceTaskExit>,
    shutdown_signal: S,
) -> anyhow::Result<()> {
    let mut shutdown_error = None;
    let graceful_signal = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            shutdown_error = worker_registry
                .critical_failure()
                .map(anyhow::Error::msg);
            false
        },
        _ = shutdown_signal => {
            tracing::info!(target: PROCESS_LOG_TARGET, "shutdown signal received; stopping listeners and draining HTTP requests");
            true
        },
        result = service_tasks.join_next() => {
            shutdown_error = Some(unexpected_service_task_exit(result));
            false
        },
    };

    // Close connection admission before signalling any child. Every accepted
    // transport is now owned by the bounded registry and must finalize before
    // the abort-and-reap deadline below.
    actors.close_admission();
    if graceful_signal {
        match await_shutdown_notifications(
            cancel,
            service_tasks,
            ports.muc_shutdown_notifications(),
            tokio::time::Instant::now() + std::time::Duration::from_secs(2),
        )
        .await
        {
            Ok(Some(notified_muc_occupants)) if notified_muc_occupants > 0 => {
                tracing::info!(target: PROCESS_LOG_TARGET, notified_muc_occupants, "confirmed XEP-0045 shutdown notification transport writes or BOSH response acknowledgements");
            }
            Ok(_) => {}
            Err(error) => {
                shutdown_error.get_or_insert(error);
            }
        }
        if let Some(error) = worker_registry.critical_failure() {
            shutdown_error.get_or_insert_with(|| anyhow::Error::msg(error));
        }
    }
    ports.begin_cluster_shutdown();
    actors.begin_shutdown();
    cancel.cancel();
    match ports
        .release_cluster_after_publication_quiescence(std::time::Duration::from_secs(15))
        .await
    {
        Some(Ok(())) => {}
        Some(Err(error)) => tracing::warn!(
            target: PROCESS_LOG_TARGET,
            ?error,
            "could not audit the final cluster node-instance lease release"
        ),
        None => tracing::error!(
            target: PROCESS_LOG_TARGET,
            "signed cluster publications did not drain; leaving the instance fenced until its database lease expires"
        ),
    }
    let (worker_report, service_report, connection_report) = tokio::join!(
        worker_registry.shutdown_and_join(cancel, SERVICE_TASK_DRAIN_TIMEOUT),
        drain_service_tasks(service_tasks, SERVICE_TASK_DRAIN_TIMEOUT),
        actors.join_or_abort(SERVICE_TASK_DRAIN_TIMEOUT, SERVICE_TASK_ABORT_DRAIN_TIMEOUT,),
    );
    if !worker_report.is_clean() {
        let error = anyhow::anyhow!("background worker shutdown was incomplete: {worker_report:?}");
        tracing::error!(target: PROCESS_LOG_TARGET, ?error);
        shutdown_error.get_or_insert(error);
    }
    if service_report.aborted > 0 || !service_report.failures.is_empty() {
        let error = anyhow::anyhow!("listener shutdown was incomplete: {service_report:?}");
        tracing::error!(target: PROCESS_LOG_TARGET, ?error);
        shutdown_error.get_or_insert(error);
    }
    if connection_report.remaining > 0 {
        let error =
            anyhow::anyhow!("connection actor shutdown was incomplete: {connection_report:?}");
        tracing::error!(target: PROCESS_LOG_TARGET, ?error);
        shutdown_error.get_or_insert(error);
    }
    tracing::info!(
        target: PROCESS_LOG_TARGET,
        worker_supervisors_joined = worker_report.joined,
        service_tasks_joined = service_report.joined,
        connection_actors_aborted = connection_report.aborted,
        "shutdown complete"
    );

    if let Some(error) = worker_registry.critical_failure() {
        shutdown_error.get_or_insert_with(|| anyhow::Error::msg(error));
    }
    match shutdown_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

async fn await_shutdown_notifications<F>(
    cancel: &CancellationToken,
    tasks: &mut JoinSet<ServiceTaskExit>,
    notifications: F,
    deadline: tokio::time::Instant,
) -> anyhow::Result<Option<usize>>
where
    F: std::future::Future<Output = usize>,
{
    match await_shutdown_notification_window(cancel, tasks, notifications, deadline).await? {
        ShutdownNotificationWindow::Cancelled => Ok(None),
        ShutdownNotificationWindow::Confirmed(confirmed) => Ok(Some(confirmed)),
        ShutdownNotificationWindow::Expired => {
            tracing::warn!(target: PROCESS_LOG_TARGET, "MUC shutdown notification window expired; unconfirmed endpoints will close without a write guarantee");
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests;
