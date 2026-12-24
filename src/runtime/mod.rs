//! Process runtime: supervised worker roles, maintenance roles and background services.

pub(crate) mod predecessor;
pub(crate) mod subservers;
#[cfg(unix)]
pub(crate) mod tls_reload_signal;

#[cfg(test)]
mod shutdown_notification_tests;
