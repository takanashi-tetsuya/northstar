//! Load a renewed TLS certificate when the process receives SIGHUP, so that a renewal needs no
//! administrator session.

use anyhow::Result;
use northstar_operations_application::tls_reload::OperationTlsReloadEffects;
use tokio::signal::unix::{signal, SignalKind};
use tokio_util::sync::CancellationToken;

pub(crate) async fn serve(
    effects: OperationTlsReloadEffects,
    cancel: CancellationToken,
) -> Result<()> {
    let mut hangup = signal(SignalKind::hangup())?;
    while let Some(Some(())) = cancel.run_until_cancelled(hangup.recv()).await {
        match effects.reload().await {
            Ok(outcome) => tracing::info!(
                previous_generation = outcome.previous_generation,
                generation = outcome.generation,
                "loaded the TLS certificate again after SIGHUP"
            ),
            Err(error) => tracing::error!(
                ?error,
                "could not load the TLS certificate after SIGHUP; the previous one stays in use"
            ),
        }
    }
    cancel.cancelled().await;
    Ok(())
}
