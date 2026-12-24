//! Keep a listener alive across `accept` failures that concern one peer or a
//! temporary shortage of descriptors, buffers or memory.
//!
//! Only a failure of the listening socket itself stops the listener, and with
//! it the node, as before.

use crate::connection_actors::{AcceptExhaustion, ConnectionActorRegistry};
use anyhow::{Context, Result};
use std::{future::Future, io, time::Duration};
use tokio_util::sync::CancellationToken;

/// How a listener treats one failed `accept`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcceptFailure {
    /// One pending connection failed before it was handed over. Linux
    /// `accept(2)` reports the new socket's pending network errors itself.
    Connection,
    /// The process or kernel ran out of descriptors, socket buffers or
    /// memory. The connection stays queued; retrying at once would spin.
    Resources,
    /// The listening socket is unusable.
    Listener,
}

impl AcceptFailure {
    pub fn classify(error: &io::Error) -> Self {
        if let Some(code) = error.raw_os_error() {
            if codes::RESOURCES.contains(&code) {
                return Self::Resources;
            }
            if codes::CONNECTION.contains(&code) {
                return Self::Connection;
            }
        }
        match error.kind() {
            io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::Interrupted
            | io::ErrorKind::TimedOut
            | io::ErrorKind::WouldBlock => Self::Connection,
            io::ErrorKind::OutOfMemory => Self::Resources,
            _ => Self::Listener,
        }
    }
}

#[cfg(not(windows))]
mod codes {
    pub const RESOURCES: &[i32] = &[libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM];
    pub const CONNECTION: &[i32] = &[
        libc::ENETDOWN,
        libc::EPROTO,
        libc::ENOPROTOOPT,
        libc::EHOSTDOWN,
        libc::EHOSTUNREACH,
        libc::EOPNOTSUPP,
        libc::ENETUNREACH,
        libc::EPERM,
    ];
}

/// Windows reports Winsock numbers, which the C constants of the same names do not match.
#[cfg(windows)]
mod codes {
    const ERROR_NOT_ENOUGH_MEMORY: i32 = 8;
    const ERROR_NO_SYSTEM_RESOURCES: i32 = 1450;
    const WSAEMFILE: i32 = 10024;
    const WSAENOBUFS: i32 = 10055;
    const WSAENETUNREACH: i32 = 10051;
    const WSAENETRESET: i32 = 10052;
    const WSAEHOSTDOWN: i32 = 10064;
    const WSAEHOSTUNREACH: i32 = 10065;
    pub const RESOURCES: &[i32] = &[
        ERROR_NOT_ENOUGH_MEMORY,
        ERROR_NO_SYSTEM_RESOURCES,
        WSAEMFILE,
        WSAENOBUFS,
    ];
    pub const CONNECTION: &[i32] = &[WSAENETUNREACH, WSAENETRESET, WSAEHOSTDOWN, WSAEHOSTUNREACH];
}

/// Accept the next connection, or `None` once `cancel` fires.
///
/// A per-connection failure is skipped. A resource failure is logged, marks
/// the node not ready through `actors` and waits `backoff` before the next
/// attempt; readiness returns with the next successful accept. A listener
/// failure is returned.
pub async fn accept_or_back_off<T, A, F>(
    listener: &'static str,
    cancel: &CancellationToken,
    actors: &ConnectionActorRegistry,
    backoff: Duration,
    mut accept: A,
) -> Result<Option<T>>
where
    A: FnMut() -> F,
    F: Future<Output = io::Result<T>>,
{
    let mut exhausted: Option<AcceptExhaustion> = None;
    loop {
        let error = tokio::select! {
            _ = cancel.cancelled() => return Ok(None),
            accepted = accept() => match accepted {
                Ok(connection) => return Ok(Some(connection)),
                Err(error) => error,
            },
        };
        match AcceptFailure::classify(&error) {
            AcceptFailure::Connection => {
                tracing::debug!(
                    listener,
                    ?error,
                    "skipped a connection that failed during accept"
                );
            }
            AcceptFailure::Resources => {
                tracing::warn!(
                    listener,
                    ?error,
                    backoff_ms = u64::try_from(backoff.as_millis()).unwrap_or(u64::MAX),
                    "listener is out of descriptors, buffers or memory; backing off and reporting not ready"
                );
                exhausted.get_or_insert_with(|| actors.accept_exhausted());
                tokio::select! {
                    _ = cancel.cancelled() => return Ok(None),
                    _ = tokio::time::sleep(backoff) => {}
                }
            }
            AcceptFailure::Listener => {
                return Err(error).with_context(|| format!("{listener} listener could not accept"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::task::Poll;

    fn os(code: i32) -> io::Error {
        io::Error::from_raw_os_error(code)
    }

    #[test]
    fn accept_errors_are_classified_by_their_scope() {
        for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            assert_eq!(
                AcceptFailure::classify(&os(code)),
                AcceptFailure::Resources,
                "{code}"
            );
        }
        for code in [
            libc::ECONNABORTED,
            libc::ECONNRESET,
            libc::EINTR,
            libc::EAGAIN,
            libc::ETIMEDOUT,
            libc::EPROTO,
            libc::ENETDOWN,
            libc::EHOSTUNREACH,
            libc::EPERM,
        ] {
            assert_eq!(
                AcceptFailure::classify(&os(code)),
                AcceptFailure::Connection,
                "{code}"
            );
        }
        for code in [libc::EBADF, libc::EINVAL, libc::ENOTSOCK, libc::EFAULT] {
            assert_eq!(
                AcceptFailure::classify(&os(code)),
                AcceptFailure::Listener,
                "{code}"
            );
        }
        assert_eq!(
            AcceptFailure::classify(&io::ErrorKind::ConnectionAborted.into()),
            AcceptFailure::Connection
        );
        assert_eq!(
            AcceptFailure::classify(&io::ErrorKind::OutOfMemory.into()),
            AcceptFailure::Resources
        );
        assert_eq!(
            AcceptFailure::classify(&io::ErrorKind::Other.into()),
            AcceptFailure::Listener
        );
    }

    fn scripted(
        results: Vec<io::Result<u32>>,
    ) -> (
        std::sync::Arc<std::sync::Mutex<usize>>,
        impl FnMut() -> std::future::Ready<io::Result<u32>>,
    ) {
        let calls = std::sync::Arc::new(std::sync::Mutex::new(0));
        let counter = calls.clone();
        let mut results = VecDeque::from(results);
        (calls, move || {
            *counter.lock().unwrap() += 1;
            std::future::ready(results.pop_front().expect("unscripted accept"))
        })
    }

    #[tokio::test(start_paused = true)]
    async fn resource_exhaustion_backs_off_and_withdraws_readiness_until_the_next_accept() {
        let actors = ConnectionActorRegistry::new(1);
        let readiness = actors.readiness_probe();
        let cancel = CancellationToken::new();
        let (calls, accept) = scripted(vec![
            Err(os(libc::EMFILE)),
            Err(os(libc::ECONNABORTED)),
            Err(os(libc::ENFILE)),
            Ok(7),
        ]);
        let mut next = Box::pin(accept_or_back_off(
            "test",
            &cancel,
            &actors,
            Duration::from_secs(1),
            accept,
        ));
        assert!(futures::poll!(next.as_mut()).is_pending());
        assert_eq!(
            *calls.lock().unwrap(),
            1,
            "EMFILE must not be retried at once"
        );
        assert!(!readiness.is_accepting());
        tokio::time::advance(Duration::from_millis(999)).await;
        assert!(futures::poll!(next.as_mut()).is_pending());
        assert_eq!(*calls.lock().unwrap(), 1, "backoff ended early");
        tokio::time::advance(Duration::from_millis(2)).await;
        // The aborted connection is skipped at once; ENFILE backs off again.
        assert!(futures::poll!(next.as_mut()).is_pending());
        assert_eq!(*calls.lock().unwrap(), 3);
        assert!(!readiness.is_accepting());
        // The timer wheel rounds a deadline up to its next millisecond tick.
        tokio::time::advance(Duration::from_millis(1_001)).await;
        assert!(matches!(
            futures::poll!(next.as_mut()),
            Poll::Ready(Ok(Some(7)))
        ));
        assert_eq!(*calls.lock().unwrap(), 4);
        assert!(
            readiness.is_accepting(),
            "a successful accept restores readiness"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_during_backoff_stops_cleanly_and_a_listener_failure_is_returned() {
        let actors = ConnectionActorRegistry::new(1);
        let readiness = actors.readiness_probe();
        let cancel = CancellationToken::new();
        let (_, accept) = scripted(vec![Err(os(libc::ENOBUFS))]);
        let mut next = Box::pin(accept_or_back_off(
            "test",
            &cancel,
            &actors,
            Duration::from_secs(1),
            accept,
        ));
        assert!(futures::poll!(next.as_mut()).is_pending());
        assert!(!readiness.is_accepting());
        cancel.cancel();
        assert!(matches!(
            futures::poll!(next.as_mut()),
            Poll::Ready(Ok(None))
        ));
        drop(next);
        assert!(readiness.is_accepting());

        let cancel = CancellationToken::new();
        let (calls, accept) = scripted(vec![Err(os(libc::ECONNRESET)), Err(os(libc::EBADF))]);
        let error = accept_or_back_off("test", &cancel, &actors, Duration::from_secs(1), accept)
            .await
            .unwrap_err();
        assert_eq!(*calls.lock().unwrap(), 2);
        assert!(error.to_string().contains("test listener could not accept"));
        assert_eq!(
            error
                .downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error),
            Some(libc::EBADF)
        );
        assert!(readiness.is_accepting());
    }
}
