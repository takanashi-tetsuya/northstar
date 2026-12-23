//! A SASL login admission is one advancing command per attempt (C8-20), and
//! the credential and the history of the address decide whom it asks.

use super::*;
use std::sync::Mutex;

/// Answers with one requirement and records which actors each call named.
#[derive(Default)]
struct Store {
    work_factor: u64,
    retry_after_seconds: u64,
    /// How much longer the address is known to the account.
    known_for: Option<Duration>,
    calls: Mutex<Vec<(&'static str, Vec<String>)>>,
}

impl Store {
    fn call(&self, name: &'static str, actors: &[String]) {
        self.calls.lock().unwrap().push((name, actors.to_vec()));
    }

    fn requirement(&self) -> WorkRequirement {
        WorkRequirement {
            action: "login".to_owned(),
            step: 0,
            work_factor: self.work_factor,
            max_work_factor: 64,
            hard_wait_seconds: 0,
            retry_after_seconds: self.retry_after_seconds,
            cooldown_seconds: 0,
            approximate_max_device_seconds: 0,
            notice: String::new(),
        }
    }
}

impl SaslLoginAbuseRepository for Store {
    async fn advance_requirement(&self, actors: &[String]) -> Result<WorkRequirement> {
        self.call("advance", actors);
        Ok(self.requirement())
    }

    async fn record_failure(&self, actors: &[String]) -> Result<WorkRequirement> {
        self.call("failure", actors);
        Ok(self.requirement())
    }

    async fn marked_beyond(&self, mark: &str, remaining: Duration) -> Result<bool> {
        assert_eq!(mark, "login-known:192.0.2.1:alice");
        Ok(self.known_for.is_some_and(|known| known > remaining))
    }

    async fn mark(&self, mark: &str, lifetime: Duration) -> Result<()> {
        assert_eq!(lifetime, KNOWN_SOURCE_LIFETIME);
        self.call("mark", &[mark.to_owned()]);
        Ok(())
    }
}

fn alice() -> LoginActors {
    LoginActors::new("192.0.2.1", "alice")
}

fn calls(service: &SaslLoginAbuseService<Store>) -> Vec<(&'static str, Vec<String>)> {
    std::mem::take(&mut service.repository.calls.lock().unwrap())
}

#[tokio::test]
async fn each_admission_advances_the_actor_state_exactly_once() {
    for (work_factor, retry_after_seconds, expected) in [
        (1, 0, LoginAdmission::Admitted),
        (0, 0, LoginAdmission::Admitted),
        (2, 0, LoginAdmission::Limited),
        (1, 30, LoginAdmission::Limited),
    ] {
        let service = SaslLoginAbuseService::new(Store {
            work_factor,
            retry_after_seconds,
            ..Store::default()
        });
        let admission = service
            .admit(&alice(), LoginCredential::Password)
            .await
            .unwrap();
        assert_eq!(admission, expected);
        assert_eq!(calls(&service), [("advance", alice().all())]);
        // A failure reports what applied when it arrived, the same way.
        let charged = service
            .record_failure(&alice(), LoginCredential::Password)
            .await
            .unwrap();
        assert_eq!(charged, expected);
        assert_eq!(calls(&service), [("failure", alice().all())]);
    }
}

#[tokio::test]
async fn a_known_address_and_a_token_answer_only_for_their_pair() {
    let known = SaslLoginAbuseService::new(Store {
        known_for: Some(Duration::from_secs(1)),
        ..Store::default()
    });
    known
        .admit(&alice(), LoginCredential::Password)
        .await
        .unwrap();
    known
        .record_failure(&alice(), LoginCredential::Password)
        .await
        .unwrap();
    assert_eq!(
        calls(&known),
        [
            ("advance", alice().primary()),
            ("failure", alice().primary())
        ]
    );

    let unknown = SaslLoginAbuseService::new(Store::default());
    unknown
        .admit(&alice(), LoginCredential::Token)
        .await
        .unwrap();
    unknown
        .record_failure(&alice(), LoginCredential::Token)
        .await
        .unwrap();
    assert_eq!(
        calls(&unknown),
        [
            ("advance", alice().primary()),
            ("failure", alice().primary())
        ]
    );
}

#[tokio::test]
async fn an_address_is_remembered_at_most_once_a_day() {
    let hour = Duration::from_secs(60 * 60);
    for (known_for, marked) in [
        (None, true),
        (Some(KNOWN_SOURCE_LIFETIME - hour), false),
        (Some(KNOWN_SOURCE_LIFETIME - 25 * hour), true),
    ] {
        let service = SaslLoginAbuseService::new(Store {
            known_for,
            ..Store::default()
        });
        service.remember_source(&alice()).await.unwrap();
        assert_eq!(!calls(&service).is_empty(), marked, "{known_for:?}");
    }
    // Without an account there is nothing to remember.
    let service = SaslLoginAbuseService::new(Store::default());
    service
        .remember_source(&LoginActors::address_only("192.0.2.1"))
        .await
        .unwrap();
    assert!(calls(&service).is_empty());
}
