//! A lifecycle entropy source that remembers what it handed out (C9-17).
use northstar_auth_core::{CredentialEntropy, LifecycleEntropy, OsEntropy};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

/// Draws from the operating system, so identifiers stay unique across runs
/// against one database, and keeps a copy of every byte it hands out.
#[derive(Default)]
pub(crate) struct Recording(Mutex<Vec<u8>>);

impl Recording {
    /// A recording source and the lifecycle entropy drawing from it.
    pub(crate) fn lifecycle() -> (Arc<Self>, LifecycleEntropy) {
        let recording = Arc::new(Self::default());
        let lifecycle = LifecycleEntropy::new(recording.clone());
        (recording, lifecycle)
    }

    /// Lifecycle entropy handing out the recorded bytes again, in order, so
    /// the same calls reproduce what a repository drew.
    pub(crate) fn replay(&self) -> LifecycleEntropy {
        let recorded = self.0.lock().unwrap().iter().copied().collect();
        LifecycleEntropy::new(Arc::new(Replaying(Mutex::new(recorded))))
    }

    /// How many bytes have been handed out.
    pub(crate) fn drawn(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

impl CredentialEntropy for Recording {
    fn fill(&self, bytes: &mut [u8]) {
        OsEntropy.fill(bytes);
        self.0.lock().unwrap().extend_from_slice(bytes);
    }
}

struct Replaying(Mutex<VecDeque<u8>>);

impl CredentialEntropy for Replaying {
    fn fill(&self, bytes: &mut [u8]) {
        let mut recorded = self.0.lock().unwrap();
        for byte in bytes {
            *byte = recorded
                .pop_front()
                .expect("replayed more than was recorded");
        }
    }
}
