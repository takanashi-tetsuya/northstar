//! A SASL login admission is one advancing command per attempt (C8-20).

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Returns one requirement and counts how often it advanced.
struct Requiring {
    work_factor: u64,
    retry_after_seconds: u64,
    advanced: AtomicUsize,
}

impl SaslLoginAbuseRepository for Requiring {
    async fn advance_requirement(&self, actors: &[String]) -> Result<WorkRequirement> {
        assert_eq!(actors, ["ip:192.0.2.1", "account:alice"]);
        self.advanced.fetch_add(1, Ordering::SeqCst);
        Ok(WorkRequirement {
            action: "login".to_owned(),
            step: 0,
            work_factor: self.work_factor,
            max_work_factor: 64,
            hard_wait_seconds: 0,
            retry_after_seconds: self.retry_after_seconds,
            cooldown_seconds: 0,
            approximate_max_device_seconds: 0,
            notice: String::new(),
        })
    }

    async fn record_failure(&self, _: &[String]) -> Result<()> {
        unreachable!("admission never records a failure")
    }
}

async fn admit(work_factor: u64, retry_after_seconds: u64) -> (LoginAdmission, usize) {
    let service = SaslLoginAbuseService::new(Requiring {
        work_factor,
        retry_after_seconds,
        advanced: AtomicUsize::new(0),
    });
    let actors = ["ip:192.0.2.1".to_owned(), "account:alice".to_owned()];
    let admission = service.admit(&actors).await.unwrap();
    (
        admission,
        service.repository.advanced.load(Ordering::SeqCst),
    )
}

#[tokio::test]
async fn each_admission_advances_the_actor_state_exactly_once() {
    assert_eq!(admit(1, 0).await, (LoginAdmission::Admitted, 1));
    assert_eq!(admit(0, 0).await, (LoginAdmission::Admitted, 1));
    assert_eq!(admit(2, 0).await, (LoginAdmission::Limited, 1));
    assert_eq!(admit(1, 30).await, (LoginAdmission::Limited, 1));
}
