//! A ceremony start prepares options again from a fresh credential read
//! while the issue fence reports them stale, a bounded number of times
//! (C8-07), and passes the port its typed ceremony (C8-16).

use super::*;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

/// Answers each challenge from a script and counts the credential reads.
struct Scripted {
    issues: Mutex<VecDeque<ChallengeIssue>>,
    reads: AtomicUsize,
    issued: AtomicUsize,
}

impl Scripted {
    fn new(issues: impl IntoIterator<Item = ChallengeIssue>) -> Self {
        Self {
            issues: Mutex::new(issues.into_iter().collect()),
            reads: AtomicUsize::new(0),
            issued: AtomicUsize::new(0),
        }
    }
}

impl PasskeyRepository for Scripted {
    async fn account(&self, _: &str) -> Result<Option<PasskeyAccount>> {
        unimplemented!("not used by registration starts")
    }

    async fn credentials(&self, _: Uuid) -> Result<Vec<StoredCredential>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(Vec::new())
    }

    async fn authorized_credentials(
        &self,
        _: &PasskeyActor<'_>,
    ) -> Result<Option<Vec<StoredCredential>>> {
        unimplemented!("not used by registration starts")
    }

    async fn verify_password(&self, _: &PasskeyActor<'_>, _: &str) -> Result<bool> {
        Ok(true)
    }

    async fn challenge(
        &self,
        _: Uuid,
        _: i64,
        ceremony: PasskeyCeremony<'_>,
        credentials: &[CredentialRevision],
        _: &serde_json::Value,
    ) -> Result<ChallengeIssue> {
        let session = ceremony
            .session()
            .expect("a registration binds its session");
        assert_eq!(ceremony.kind(), "register");
        assert_eq!(
            session.as_bytes(),
            northstar_auth_core::BearerDigest::of("issue-retry-session").as_bytes()
        );
        assert!(credentials.is_empty());
        self.issued.fetch_add(1, Ordering::SeqCst);
        Ok(self
            .issues
            .lock()
            .unwrap()
            .pop_front()
            .expect("an unscripted challenge was issued"))
    }

    async fn consume(&self, _: Uuid, _: PasskeyCeremony<'_>) -> Result<Option<StoredChallenge>> {
        unimplemented!("not used by registration starts")
    }

    async fn register(
        &self,
        _: &PasskeyActor<'_>,
        _: &[u8],
        _: &serde_json::Value,
        _: &str,
    ) -> Result<Option<Uuid>> {
        unimplemented!("not used by registration starts")
    }

    async fn complete_login(
        &self,
        _: PasskeyLoginCommit<'_>,
    ) -> Result<Option<PasskeyLoginSession>> {
        unimplemented!("not used by registration starts")
    }

    async fn remove(&self, _: &PasskeyActor<'_>, _: Uuid) -> Result<Option<i64>> {
        unimplemented!("not used by registration starts")
    }
}

/// Starts one registration and reports its outcome with the number of
/// credential reads and challenge issues it took.
async fn start(
    issues: impl IntoIterator<Item = ChallengeIssue>,
) -> (Result<Uuid, PasskeyError>, usize, usize) {
    let service = PasskeyService::new(
        Scripted::new(issues),
        PasskeyConfig {
            enabled: true,
            decoy_secret: std::sync::Arc::new(zeroize::Zeroizing::new(vec![0x5a; 32])),
            public_url: "https://chat.example.test".to_owned(),
            domain: "chat.example.test".to_owned(),
            fast_token_ttl_days: 1,
            fast_strong_reauth_max_days: 1,
            session_ttl_hours: 1,
        },
    );
    let outcome = service
        .register_start(
            PasskeyActor {
                id: Uuid::new_v4(),
                username: "alice",
                auth_generation: 1,
                session_token: "issue-retry-session",
            },
            "password",
            "Laptop".to_owned(),
        )
        .await
        .map(|options| options.challenge_id);
    let repository = &service.repository;
    (
        outcome,
        repository.reads.load(Ordering::SeqCst),
        repository.issued.load(Ordering::SeqCst),
    )
}

#[tokio::test]
async fn stale_options_are_prepared_again_from_a_fresh_credential_read() {
    let challenge = Uuid::new_v4();
    let (outcome, reads, issued) = start([
        ChallengeIssue::Stale,
        ChallengeIssue::Stale,
        ChallengeIssue::Issued(challenge),
    ])
    .await;
    assert_eq!(outcome.unwrap(), challenge);
    assert_eq!((reads, issued), (3, 3));
}

#[tokio::test]
async fn a_snapshot_that_stays_stale_reports_busy_after_bounded_attempts() {
    let (outcome, reads, issued) =
        start(std::iter::repeat_with(|| ChallengeIssue::Stale).take(CHALLENGE_ATTEMPTS)).await;
    assert!(matches!(outcome, Err(PasskeyError::Busy)));
    assert_eq!((reads, issued), (CHALLENGE_ATTEMPTS, CHALLENGE_ATTEMPTS));
}

#[tokio::test]
async fn a_refused_challenge_is_never_retried() {
    let (outcome, reads, issued) = start([ChallengeIssue::Refused]).await;
    assert!(matches!(outcome, Err(PasskeyError::Busy)));
    assert_eq!((reads, issued), (1, 1));
}

#[test]
fn the_snapshot_lists_every_credential_version_in_ascending_order() {
    let key = |id: u128, revision: u128| StoredCredential {
        id: Uuid::from_u128(id),
        label: String::new(),
        created_at: northstar_time::Utc::now(),
        last_used_at: None,
        credential: serde_json::Value::Null,
        revision: Uuid::from_u128(revision),
    };
    let version = |id: u128, revision: u128| CredentialRevision {
        id: Uuid::from_u128(id),
        revision: Uuid::from_u128(revision),
    };
    assert_eq!(
        credential_snapshot(&[key(3, 30), key(1, 10), key(2, 20)]),
        [version(1, 10), version(2, 20), version(3, 30)]
    );
}

#[test]
fn each_ceremony_keeps_its_stored_name_and_session_binding() {
    let registration = PasskeyCeremony::registration("bound-session");
    assert_eq!(registration.kind(), "register");
    assert_eq!(
        registration
            .session()
            .map(|session| session.as_bytes().to_vec()),
        Some(northstar_auth_core::token_hash("bound-session"))
    );
    assert_eq!(registration.bearer(), Some("bound-session"));
    assert_eq!(PasskeyCeremony::Login.kind(), "login");
    assert!(PasskeyCeremony::Login.session().is_none());
    assert!(PasskeyCeremony::Login.bearer().is_none());
    assert!(!format!("{registration:?}").contains("bound-session"));
}
