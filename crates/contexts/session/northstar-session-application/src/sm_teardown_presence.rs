//! Presence audience discovery for durable SM teardown.
//!
//! The roster list here is only a hint for route discovery. Subscription
//! direction, blocking, privacy and recipient state are decided by the one
//! statement behind [`TerminalPresenceRepository::capture_terminal_presence`].

use anyhow::Result;
use std::future::Future;
use uuid::Uuid;

mod terminal;
pub use terminal::*;

pub struct RosterPresenceContact {
    pub jid: String,
    pub subscription: String,
}

pub trait SmTeardownPresenceRepository: Send + Sync {
    fn roster_contacts(
        &self,
        owner_id: Uuid,
    ) -> impl Future<Output = Result<Vec<RosterPresenceContact>>> + Send;
}

#[derive(Clone)]
pub struct SmTeardownPresenceService<R> {
    repository: R,
}

impl<R: SmTeardownPresenceRepository> SmTeardownPresenceService<R> {
    pub fn new(repository: R) -> Self {
        Self { repository }
    }

    pub async fn roster_subscribers(&self, owner_id: Uuid) -> Result<Vec<String>> {
        Ok(self
            .repository
            .roster_contacts(owner_id)
            .await?
            .into_iter()
            .filter(|contact| matches!(contact.subscription.as_str(), "from" | "both"))
            .map(|contact| contact.jid)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeRepository {
        contacts: Vec<(String, String)>,
    }

    impl SmTeardownPresenceRepository for FakeRepository {
        async fn roster_contacts(&self, _owner_id: Uuid) -> Result<Vec<RosterPresenceContact>> {
            Ok(self
                .contacts
                .iter()
                .map(|(jid, subscription)| RosterPresenceContact {
                    jid: jid.clone(),
                    subscription: subscription.clone(),
                })
                .collect())
        }
    }

    #[tokio::test]
    async fn roster_audience_includes_only_presence_subscribers_in_order() {
        let repository = FakeRepository {
            contacts: vec![
                ("a@example.test".into(), "from".into()),
                ("b@example.test".into(), "to".into()),
                ("c@example.test".into(), "both".into()),
                ("d@example.test".into(), "none".into()),
            ],
        };
        let service = SmTeardownPresenceService::new(repository);
        assert_eq!(
            service.roster_subscribers(Uuid::new_v4()).await.unwrap(),
            vec!["a@example.test".to_owned(), "c@example.test".to_owned()]
        );
    }
}
