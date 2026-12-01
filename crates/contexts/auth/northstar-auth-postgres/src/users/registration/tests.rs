use super::*;
use std::sync::{Arc, Mutex};

/// Hands out the bytes it was given, in order, and counts the draws.
struct Scripted(Mutex<(std::collections::VecDeque<u8>, usize)>);

impl Scripted {
    fn new(bytes: impl IntoIterator<Item = u8>) -> Arc<Self> {
        Arc::new(Self(Mutex::new((bytes.into_iter().collect(), 0))))
    }

    fn draws(&self) -> usize {
        self.0.lock().unwrap().1
    }
}

impl auth::CredentialEntropy for Scripted {
    fn fill(&self, bytes: &mut [u8]) {
        let mut state = self.0.lock().unwrap();
        for byte in bytes {
            *byte = state.0.pop_front().expect("the script ran out of bytes");
        }
        state.1 += 1;
    }
}

fn uuid_from(bytes: std::ops::Range<u8>) -> Uuid {
    auth::entropy::random_uuid(&*Scripted::new(bytes))
}

#[tokio::test]
async fn a_prepared_registration_takes_its_account_id_from_the_given_source() {
    let source = Scripted::new(0..32);
    let entropy = auth::LifecycleEntropy::new(source.clone());
    let first = prepare_registration(
        &entropy,
        "Alice",
        "correct horse battery staple",
        auth::MIN_SCRAM_ITERATIONS,
        false,
    )
    .await
    .unwrap();
    assert_eq!(first.account_id, uuid_from(0..16));
    assert_eq!(first.username, "alice");
    let reservation = northstar_security::password_work::reserve().await.unwrap();
    let second = prepare_registration_with_reservation(
        &entropy,
        "bob",
        "correct horse battery staple",
        auth::MIN_SCRAM_ITERATIONS,
        false,
        reservation,
    )
    .await
    .unwrap();
    assert_eq!(second.account_id, uuid_from(16..32));
    // Password salts come from the operating system, not the lifecycle source.
    assert_eq!(source.draws(), 2);
}

#[tokio::test]
async fn an_invalid_username_draws_no_account_id() {
    let source = Scripted::new([]);
    let rejected = prepare_registration(
        &auth::LifecycleEntropy::new(source.clone()),
        "not a/valid@name",
        "correct horse battery staple",
        auth::MIN_SCRAM_ITERATIONS,
        false,
    )
    .await;
    assert!(matches!(
        rejected,
        Err(RegistrationError::InvalidUsername(_))
    ));
    assert_eq!(source.draws(), 0);
}
