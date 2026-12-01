//! Shared registration availability for account administration and public admission.
//!
//! The closed flag is the node's cached copy of the runtime setting. It
//! shapes registration forms and feature advertisements only; submissions
//! are refused here solely by the static dependency lock and otherwise read
//! the authoritative setting in their transaction (C9-09).

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

#[derive(Clone)]
pub struct RegistrationAvailability {
    closed: Arc<AtomicBool>,
    dependency_locked: bool,
}

impl RegistrationAvailability {
    pub fn new(dependency_locked: bool, closed: Arc<AtomicBool>) -> Self {
        Self {
            dependency_locked,
            closed,
        }
    }

    /// The cached closure hint, for forms and feature advertisements.
    pub fn is_closed(&self) -> bool {
        self.dependency_locked || self.closed.load(Ordering::Acquire)
    }

    /// The static dependency lock, the only veto a submission takes from
    /// this node's state.
    pub fn is_locked(&self) -> bool {
        self.dependency_locked
    }

    pub fn shared_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.closed)
    }

    pub fn http_availability(
        &self,
        invitation_only: bool,
    ) -> crate::account::HttpRegistrationAvailability {
        crate::account::HttpRegistrationAvailability::new(self.dependency_locked, invitation_only)
    }
}

impl crate::account_admin::RegistrationCache for RegistrationAvailability {
    fn dependency_locked(&self) -> bool {
        self.dependency_locked
    }
    fn apply_current_closed(&self, closed: bool) {
        self.closed
            .store(closed || self.dependency_locked, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_admin::RegistrationCache;

    #[test]
    fn registration_cache_updates_the_original_flag_and_preserves_dependency_lock() {
        let shared = Arc::new(AtomicBool::new(true));
        let cache = RegistrationAvailability::new(false, Arc::clone(&shared));
        cache.apply_current_closed(false);
        assert!(!shared.load(Ordering::Acquire));
        cache.apply_current_closed(true);
        assert!(shared.load(Ordering::Acquire));
        let locked = RegistrationAvailability::new(true, Arc::clone(&shared));
        locked.apply_current_closed(false);
        assert!(shared.load(Ordering::Acquire));
    }

    #[test]
    fn availability_reads_the_shared_flag_and_dependency_lock() {
        let shared = Arc::new(AtomicBool::new(false));
        let availability = RegistrationAvailability::new(false, Arc::clone(&shared));
        let flag = availability.shared_flag();
        assert!(Arc::ptr_eq(&shared, &flag));
        assert!(!availability.is_closed());
        flag.store(true, Ordering::Release);
        assert!(availability.is_closed());
        flag.store(false, Ordering::Release);
        assert!(!availability.is_closed());

        let locked = RegistrationAvailability::new(true, Arc::clone(&shared));
        let locked_flag = locked.shared_flag();
        assert!(locked.is_closed());
        locked_flag.store(true, Ordering::Release);
        assert!(locked.is_closed());
        locked_flag.store(false, Ordering::Release);
        assert!(locked.is_closed());
    }

    #[test]
    fn submissions_take_only_the_dependency_lock_from_the_cache() {
        let shared = Arc::new(AtomicBool::new(false));
        let availability = RegistrationAvailability::new(false, Arc::clone(&shared));
        // A cached closure is a hint: it closes forms, keeps the invitation
        // policy and never locks a submission.
        availability.apply_current_closed(true);
        assert!(availability.is_closed());
        assert!(!availability.is_locked());
        let http = availability.http_availability(true);
        assert!(!http.is_locked());
        assert!(http.requires_invitation());
        assert!(!availability.http_availability(false).requires_invitation());

        let locked = RegistrationAvailability::new(true, shared);
        locked.apply_current_closed(false);
        assert!(locked.is_locked());
        assert!(locked.http_availability(true).is_locked());
    }

    #[test]
    fn refreshes_completing_out_of_order_leave_only_a_stale_hint() {
        // Two refreshes read opposite settings and store them in the reverse
        // order. The hint is stale until the next refresh, but a submission
        // never consults it, so the newer setting is still the one applied.
        let shared = Arc::new(AtomicBool::new(true));
        let availability = RegistrationAvailability::new(false, Arc::clone(&shared));
        let newer_reopen = false;
        let older_close = true;
        availability.apply_current_closed(newer_reopen);
        availability.apply_current_closed(older_close);
        assert!(availability.is_closed(), "stale hint");
        assert!(!availability.is_locked());
        assert!(!availability.http_availability(false).is_locked());
    }
}
