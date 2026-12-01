//! What a committed account deletion owes the local contacts on its roster
//! (C9-04).
//!
//! The deleting transaction captures each local contact's exact account
//! incarnation with its committed reverse-roster change. Delivery after
//! commit reaches only that incarnation, so an account recreated at the
//! contact's address never sees the former account's cancellation, and it
//! keeps RFC 6121's order: a contact's subscription cancellations precede
//! the roster push they caused.

use crate::{LocalRosterContact, PresenceAccount, RosterChange};
use std::future::Future;

/// A subscription cancellation a deleted account sends.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubscriptionCancellation {
    /// The deleted account was subscribed to the contact's presence.
    Unsubscribe,
    /// The contact was subscribed to the deleted account's presence.
    Unsubscribed,
}

impl SubscriptionCancellation {
    /// The presence `type` that carries this cancellation.
    pub fn presence_type(self) -> &'static str {
        match self {
            Self::Unsubscribe => "unsubscribe",
            Self::Unsubscribed => "unsubscribed",
        }
    }

    /// The cancellations owed to a contact the deleted account held with
    /// roster `subscription`, in delivery order.
    pub fn owed_for(subscription: &str) -> impl Iterator<Item = Self> {
        let to = matches!(subscription, "to" | "both");
        let from = matches!(subscription, "from" | "both");
        [(to, Self::Unsubscribe), (from, Self::Unsubscribed)]
            .into_iter()
            .filter_map(|(owed, kind)| owed.then_some(kind))
    }
}

/// One local contact's share of a deleted account's fanout.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeletedAccountContact {
    /// The contact incarnation the deleting transaction locked.
    pub contact: LocalRosterContact,
    /// The cancellations owed, in delivery order.
    pub cancellations: Vec<SubscriptionCancellation>,
    /// The contact's committed reverse-roster change, when its roster named
    /// the deleted account with a cancelled direction.
    pub roster_change: Option<RosterChange>,
}

/// The local effects one committed account deletion owes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeletedAccountFanout {
    /// The deleted incarnation, as the transaction that removed it read it.
    pub account: PresenceAccount,
    pub contacts: Vec<DeletedAccountContact>,
}

/// Delivery of a deleted account's fanout. Implementations reach only the
/// exact contact incarnation and report their own failures: the deletion is
/// already committed.
pub trait DeletedAccountFanoutPorts: Send + Sync {
    /// Deliver `kind` from the deleted `account` to every available resource
    /// of the exact `contact` incarnation, on this node and the others.
    fn deliver_cancellation(
        &self,
        account: &PresenceAccount,
        contact: &LocalRosterContact,
        kind: SubscriptionCancellation,
    ) -> impl Future<Output = ()> + Send;

    /// Push the contact's committed reverse-roster change.
    fn push_roster_change(
        &self,
        contact: &LocalRosterContact,
        change: &RosterChange,
    ) -> impl Future<Output = ()> + Send;
}

impl DeletedAccountFanout {
    /// Deliver every contact's cancellations, then its roster push.
    pub async fn deliver(&self, ports: &impl DeletedAccountFanoutPorts) {
        for contact in &self.contacts {
            for kind in &contact.cancellations {
                ports
                    .deliver_cancellation(&self.account, &contact.contact, *kind)
                    .await;
            }
            if let Some(change) = &contact.roster_change {
                ports.push_roster_change(&contact.contact, change).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::task::{Context, Poll, Waker};
    use uuid::Uuid;

    #[derive(Debug, Eq, PartialEq)]
    enum Delivered {
        Cancellation(Uuid, i64, &'static str),
        Push(Uuid, i64, String),
    }

    #[derive(Default)]
    struct Recorder(Mutex<Vec<Delivered>>);

    impl DeletedAccountFanoutPorts for Recorder {
        async fn deliver_cancellation(
            &self,
            _account: &PresenceAccount,
            contact: &LocalRosterContact,
            kind: SubscriptionCancellation,
        ) {
            self.0.lock().unwrap().push(Delivered::Cancellation(
                contact.id,
                contact.auth_generation,
                kind.presence_type(),
            ));
        }

        async fn push_roster_change(&self, contact: &LocalRosterContact, change: &RosterChange) {
            self.0.lock().unwrap().push(Delivered::Push(
                contact.id,
                contact.auth_generation,
                change.subscription.clone().unwrap_or_default(),
            ));
        }
    }

    fn ready(future: impl Future<Output = ()>) {
        let mut future = std::pin::pin!(future);
        assert!(matches!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(())
        ));
    }

    fn contact(id: u128, generation: i64) -> LocalRosterContact {
        LocalRosterContact {
            id: Uuid::from_u128(id),
            username: format!("contact-{id}"),
            auth_generation: generation,
        }
    }

    fn change(subscription: &str) -> RosterChange {
        RosterChange {
            version: 7,
            contact_jid: "deleted@example.test".to_owned(),
            display_name: None,
            subscription: Some(subscription.to_owned()),
            ask: None,
            groups: Vec::new(),
            approved: false,
            removed: false,
            owner_authority: None,
        }
    }

    #[test]
    fn each_subscription_direction_owes_its_own_cancellation() {
        let owed = |subscription| {
            SubscriptionCancellation::owed_for(subscription)
                .map(SubscriptionCancellation::presence_type)
                .collect::<Vec<_>>()
        };
        assert_eq!(owed("both"), ["unsubscribe", "unsubscribed"]);
        assert_eq!(owed("to"), ["unsubscribe"]);
        assert_eq!(owed("from"), ["unsubscribed"]);
        assert!(owed("none").is_empty());
        assert!(owed("remove").is_empty());
    }

    #[test]
    fn a_contacts_cancellations_precede_its_roster_push() {
        let fanout = DeletedAccountFanout {
            account: PresenceAccount {
                id: Uuid::from_u128(1),
                username: "deleted".to_owned(),
                auth_generation: 4,
            },
            contacts: vec![
                DeletedAccountContact {
                    contact: contact(2, 9),
                    cancellations: SubscriptionCancellation::owed_for("both").collect(),
                    roster_change: Some(change("none")),
                },
                DeletedAccountContact {
                    contact: contact(3, 0),
                    cancellations: vec![SubscriptionCancellation::Unsubscribed],
                    roster_change: None,
                },
            ],
        };
        let recorder = Recorder::default();
        ready(fanout.deliver(&recorder));
        assert_eq!(
            recorder.0.into_inner().unwrap(),
            [
                Delivered::Cancellation(Uuid::from_u128(2), 9, "unsubscribe"),
                Delivered::Cancellation(Uuid::from_u128(2), 9, "unsubscribed"),
                Delivered::Push(Uuid::from_u128(2), 9, "none".to_owned()),
                Delivered::Cancellation(Uuid::from_u128(3), 0, "unsubscribed"),
            ]
        );
    }
}
