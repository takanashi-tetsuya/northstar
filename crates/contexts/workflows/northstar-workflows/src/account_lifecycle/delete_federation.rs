//! Durable federation of a deleted account's subscription cancellations (C9-04).
//!
//! A deletion cancels the account's remote subscriptions with
//! `unsubscribe`/`unsubscribed` presence. They are enqueued in the durable
//! S2S outbox by the transaction that deletes the account, so a crash after
//! commit cannot lose them and the dispatcher applies the federation policy
//! current at delivery. Contacts on the local domain and on the services it
//! hosts are not federated.

use super::*;
use northstar_federation_core::{S2sOutboxCapacityExceeded, S2sOutboxPolicy};
use northstar_xml_builder::XmlElement;
use northstar_xmpp_types::jid::{prepare_domainpart, CanonicalJid};
use tokio::sync::mpsc;

/// Where and under which outbox policy a committed account deletion
/// federates its subscription cancellations.
#[derive(Clone, Debug)]
pub struct AccountDeletionFederation {
    policy: S2sOutboxPolicy,
    hosted_domains: Vec<String>,
    wake: mpsc::Sender<()>,
}

impl AccountDeletionFederation {
    /// `hosted_domains` are the service domains this server hosts beside the
    /// local domain; `wake` edge-triggers the outbox after commit.
    pub fn new(
        policy: S2sOutboxPolicy,
        hosted_domains: impl IntoIterator<Item = String>,
        wake: mpsc::Sender<()>,
    ) -> Result<Self> {
        let hosted_domains = hosted_domains
            .into_iter()
            .map(|domain| prepare_domainpart(&domain))
            .collect::<Result<Vec<_>, _>>()
            .context("a hosted service domain is invalid")?;
        Ok(Self {
            policy,
            hosted_domains,
            wake,
        })
    }

    /// The remote domain of `contact`, or `None` when it is not federated.
    fn remote_domain(&self, local_domain: &str, contact: &str) -> Option<String> {
        let contact = CanonicalJid::parse_bare(contact).ok()?;
        let domain = contact.domainpart();
        (domain != local_domain && !self.hosted_domains.iter().any(|hosted| hosted == domain))
            .then(|| domain.to_owned())
    }

    /// Enqueue the cancellations of the canonical bare `account`'s remote
    /// subscriptions, listed in its removed `roster`, in `transaction`. A
    /// full outbox drops that cancellation rather than the deletion: an
    /// account removal is not held back by peer capacity. Returns the
    /// number of enqueued stanzas.
    pub(super) async fn enqueue_cancellations<E: RosterTransactionEffects>(
        &self,
        effects: &E,
        transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        account: &str,
        roster: &[RemovedRosterItem],
    ) -> Result<usize> {
        let owner = CanonicalJid::parse_bare(account)?;
        let mut enqueued = 0;
        for (contact, _, subscription, _) in roster {
            let Some(domain) = self.remote_domain(owner.domainpart(), contact) else {
                continue;
            };
            for kind in cancellation_kinds(subscription) {
                let stanza = cancellation_stanza(account, contact, kind);
                match effects
                    .enqueue_federated_stanza(transaction, &domain, &stanza, None, self.policy)
                    .await
                {
                    Ok(()) => enqueued += 1,
                    Err(error) if error.is::<S2sOutboxCapacityExceeded>() => {
                        tracing::warn!(
                            target_domain = %domain,
                            kind,
                            %error,
                            "dropped a deleted account's federated subscription cancellation"
                        );
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(enqueued)
    }

    /// Wake the outbox after the deleting transaction committed. The periodic
    /// outbox poll delivers the rows if the wake is lost.
    pub(crate) fn wake(&self) {
        let _ = self.wake.try_send(());
    }
}

/// The cancellations a deleted account owes a contact with `subscription`:
/// `unsubscribe` while it was subscribed to the contact, then
/// `unsubscribed` while the contact was subscribed to it.
fn cancellation_kinds(subscription: &str) -> impl Iterator<Item = &'static str> {
    let to = matches!(subscription, "to" | "both");
    let from = matches!(subscription, "from" | "both");
    [(to, "unsubscribe"), (from, "unsubscribed")]
        .into_iter()
        .filter_map(|(owed, kind)| owed.then_some(kind))
}

fn cancellation_stanza(account: &str, contact: &str, kind: &str) -> String {
    XmlElement::namespaced("presence", "jabber:client")
        .attr("from", account)
        .attr("to", contact)
        .attr("type", kind)
        .finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn federation() -> AccountDeletionFederation {
        let (wake, _) = mpsc::channel(1);
        AccountDeletionFederation::new(
            S2sOutboxPolicy::new(300, 100, 1_000_000, 100),
            [
                "conference.example.test".to_owned(),
                "Upload.Example.Test".to_owned(),
            ],
            wake,
        )
        .unwrap()
    }

    #[test]
    fn only_contacts_outside_the_local_and_hosted_domains_are_federated() {
        let federation = federation();
        let local = "example.test";
        assert_eq!(
            federation.remote_domain(local, "bob@remote.example"),
            Some("remote.example".to_owned())
        );
        assert_eq!(
            federation.remote_domain(local, "remote.example"),
            Some("remote.example".to_owned())
        );
        for contact in [
            "bob@example.test",
            "room@conference.example.test",
            "upload.example.test",
            "not a jid@",
        ] {
            assert_eq!(federation.remote_domain(local, contact), None, "{contact}");
        }
    }

    #[test]
    fn each_subscription_direction_owes_its_own_cancellation() {
        let kinds = |subscription| cancellation_kinds(subscription).collect::<Vec<_>>();
        assert_eq!(kinds("both"), ["unsubscribe", "unsubscribed"]);
        assert_eq!(kinds("to"), ["unsubscribe"]);
        assert_eq!(kinds("from"), ["unsubscribed"]);
        assert!(kinds("none").is_empty());
    }

    #[test]
    fn a_cancellation_keeps_the_existing_presence_form() {
        assert_eq!(
            cancellation_stanza("alice@example.test", "bob@remote.example", "unsubscribed"),
            "<presence xmlns='jabber:client' from='alice@example.test' \
             to='bob@remote.example' type='unsubscribed'/>"
        );
    }

    #[test]
    fn an_invalid_hosted_domain_is_rejected() {
        let (wake, _) = mpsc::channel(1);
        assert!(AccountDeletionFederation::new(
            S2sOutboxPolicy::new(300, 100, 1_000_000, 100),
            ["not a domain@".to_owned()],
            wake,
        )
        .is_err());
    }
}
