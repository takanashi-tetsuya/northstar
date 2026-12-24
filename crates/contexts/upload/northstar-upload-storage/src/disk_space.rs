//! Keeps a part of the upload volume free.
//!
//! The database often lies on the same volume, and PostgreSQL stops when it can
//! no longer write. New uploads are therefore refused before the volume is full.

use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{sync::Mutex, time::Instant};

const CHECK_INTERVAL: Duration = Duration::from_secs(3);
const MAX_RESERVE_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(
    not(unix),
    allow(dead_code, reason = "nothing measures a volume there")
)]
struct VolumeSpace {
    total: u64,
    available: u64,
}

impl VolumeSpace {
    /// 5 % of the volume, but not more than 1 GiB.
    fn reserve(self) -> u64 {
        (self.total / 20).min(MAX_RESERVE_BYTES)
    }

    fn has_room_for(self, size: u64) -> bool {
        self.available
            .checked_sub(size)
            .is_some_and(|left| left >= self.reserve())
    }
}

/// `None` where the operating system cannot be asked.
type Probe = dyn Fn(&Path) -> io::Result<Option<VolumeSpace>> + Send + Sync;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum VolumeState {
    Enough,
    Low,
    Unreadable,
}

struct LastCheck {
    at: Option<Instant>,
    space: Option<VolumeSpace>,
    state: VolumeState,
}

pub(crate) struct DiskSpaceGuard {
    root: PathBuf,
    probe: Arc<Probe>,
    last: Mutex<LastCheck>,
}

impl DiskSpaceGuard {
    pub(crate) fn new(root: PathBuf) -> Self {
        Self::with_probe(root, Arc::new(volume_space))
    }

    fn with_probe(root: PathBuf, probe: Arc<Probe>) -> Self {
        Self {
            root,
            probe,
            last: Mutex::new(LastCheck {
                at: None,
                space: None,
                state: VolumeState::Enough,
            }),
        }
    }

    /// Whether `size` more bytes leave the reserve of the volume free. A
    /// volume that cannot be asked refuses nothing.
    pub(crate) async fn has_room_for(&self, size: u64) -> bool {
        // Requests that come during a check wait for its result.
        let mut last = self.last.lock().await;
        if last.at.is_none_or(|at| at.elapsed() >= CHECK_INTERVAL) {
            let (probe, root) = (Arc::clone(&self.probe), self.root.clone());
            let answer = tokio::task::spawn_blocking(move || probe(&root))
                .await
                .unwrap_or_else(|error| Err(io::Error::other(error)));
            last.at = Some(Instant::now());
            self.record(&mut last, answer);
        }
        last.space.is_none_or(|space| space.has_room_for(size))
    }

    fn record(&self, last: &mut LastCheck, answer: io::Result<Option<VolumeSpace>>) {
        let state = match &answer {
            Ok(Some(space)) if !space.has_room_for(0) => VolumeState::Low,
            Ok(_) => VolumeState::Enough,
            Err(_) => VolumeState::Unreadable,
        };
        let changed = std::mem::replace(&mut last.state, state) != state;
        let path = self.root.display();
        match answer {
            Ok(space) => {
                last.space = space;
                if let Some(space) = space.filter(|_| changed) {
                    let (available_bytes, total_bytes) = (space.available, space.total);
                    let reserve_bytes = space.reserve();
                    if state == VolumeState::Low {
                        tracing::warn!(
                            %path,
                            available_bytes,
                            reserve_bytes,
                            total_bytes,
                            "the upload volume is nearly full; new uploads are refused"
                        );
                    } else {
                        tracing::warn!(
                            %path,
                            available_bytes,
                            reserve_bytes,
                            total_bytes,
                            "the upload volume has enough free space; new uploads are accepted"
                        );
                    }
                }
            }
            Err(error) => {
                last.space = None;
                if changed {
                    tracing::warn!(
                        %path,
                        %error,
                        "the free space of the upload volume cannot be read; uploads can fill it"
                    );
                }
            }
        }
    }
}

#[cfg(unix)]
#[expect(
    unsafe_code,
    reason = "the standard library cannot tell the free space of a volume"
)]
fn volume_space(path: &Path) -> io::Result<Option<VolumeSpace>> {
    use std::os::unix::ffi::OsStrExt;

    let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let mut answer = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `path` is a NUL-terminated string and `answer` is writable memory
    // of the size that statvfs fills. Both outlive the call.
    if unsafe { libc::statvfs(path.as_ptr(), answer.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: statvfs returned 0, so it filled the whole structure.
    let answer = unsafe { answer.assume_init() };
    #[allow(
        clippy::unnecessary_cast,
        reason = "these fields are narrower on some systems"
    )]
    let (block, total, available) = (
        answer.f_frsize as u64,
        answer.f_blocks as u64,
        answer.f_bavail as u64,
    );
    // Some network and user-space file systems answer with zeros.
    Ok((total > 0).then(|| VolumeSpace {
        total: total.saturating_mul(block),
        available: available.saturating_mul(block),
    }))
}

#[cfg(not(unix))]
fn volume_space(_path: &Path) -> io::Result<Option<VolumeSpace>> {
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    const GIB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn the_reserve_is_the_smaller_of_five_percent_and_one_gibibyte() {
        for (total, reserve) in [(2 * GIB, 2 * GIB / 20), (20 * GIB, GIB), (4096 * GIB, GIB)] {
            let space = |available| VolumeSpace { total, available };
            assert_eq!(space(0).reserve(), reserve);
            assert!(space(reserve).has_room_for(0));
            assert!(!space(reserve - 1).has_room_for(0));
            // The file itself must not use up the reserve either.
            assert!(space(reserve + 100).has_room_for(100));
            assert!(!space(reserve + 100).has_room_for(101));
            assert!(!space(reserve).has_room_for(u64::MAX));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn uploads_stop_and_start_again_with_the_free_space() {
        let available = Arc::new(AtomicU64::new(50 * GIB));
        let checks = Arc::new(AtomicUsize::new(0));
        let guard = DiskSpaceGuard::with_probe(PathBuf::from("/uploads"), {
            let (available, checks) = (Arc::clone(&available), Arc::clone(&checks));
            Arc::new(move |path: &Path| {
                assert_eq!(path, Path::new("/uploads"));
                checks.fetch_add(1, Ordering::Relaxed);
                match available.load(Ordering::Relaxed) {
                    u64::MAX => Err(io::Error::other("injected probe failure")),
                    available => Ok(Some(VolumeSpace {
                        total: 100 * GIB,
                        available,
                    })),
                }
            })
        });
        assert!(guard.has_room_for(1).await);
        available.store(GIB / 2, Ordering::Relaxed);
        for _ in 0..100 {
            assert!(guard.has_room_for(1).await, "the last answer still counts");
        }
        assert_eq!(checks.load(Ordering::Relaxed), 1);

        tokio::time::advance(CHECK_INTERVAL).await;
        assert!(!guard.has_room_for(1).await);
        assert!(!guard.has_room_for(0).await);
        assert_eq!(guard.last.lock().await.state, VolumeState::Low);

        available.store(u64::MAX, Ordering::Relaxed);
        tokio::time::advance(CHECK_INTERVAL).await;
        assert!(guard.has_room_for(1).await, "an unknown volume is not full");

        available.store(2 * GIB, Ordering::Relaxed);
        tokio::time::advance(CHECK_INTERVAL).await;
        assert!(guard.has_room_for(1).await);
        assert_eq!(checks.load(Ordering::Relaxed), 4);
    }

    #[cfg(unix)]
    #[test]
    fn the_volume_of_a_real_directory_is_read() {
        let space = volume_space(&std::env::temp_dir()).unwrap().unwrap();
        assert!(
            space.total > 0 && space.available <= space.total,
            "{space:?}"
        );
        assert!(volume_space(Path::new("/nonexistent/northstar")).is_err());
    }
}
