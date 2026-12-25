//! Delivery of a committed account deletion's local fanout (C9-04).
//!
//! A deleted account's subscription cancellations take the exact
//! roster-removal presence path, so they reach only the contact incarnation
//! the deleting transaction locked, on this node and the others. Its
//! contacts' reverse-roster changes take the committed roster-push path
//! under each change's commit-time authority.

use crate::roster_push::{
    deliver_committed_roster_change, deliver_roster_removal_presence, RosterPushDelivery,
    RosterPushDeliveryPorts, RosterRemovalPresenceRoutes,
};
use northstar_roster_application::SystemRosterEvents;
use northstar_roster_core::{
    DeletedAccountFanoutPorts, LocalRosterContact, PresenceAccount, RosterChange,
    SubscriptionCancellation,
};
use northstar_stream::local_routes::session::OnlineSession;
use northstar_xml_builder::XmlElement;

/// Delivers a deleted account's fanout through the node's exact removal
/// presence routes and committed roster pushes.
pub struct DeletedAccountDelivery<R, P> {
    routes: R,
    roster: RosterPushDelivery<P>,
}

impl<R, P> DeletedAccountDelivery<R, P> {
    pub fn new(routes: R, roster: RosterPushDelivery<P>) -> Self {
        Self { routes, roster }
    }
}

impl<R, P> DeletedAccountFanoutPorts for DeletedAccountDelivery<R, P>
where
    R: RosterRemovalPresenceRoutes,
    P: RosterPushDeliveryPorts<LocalSession = OnlineSession>,
{
    async fn deliver_cancellation(
        &self,
        account: &PresenceAccount,
        contact: &LocalRosterContact,
        kind: SubscriptionCancellation,
    ) {
        let domain = self.roster.local_domain();
        let from = format!("{}@{domain}", account.username);
        let to = format!("{}@{domain}", contact.username);
        let stanza = XmlElement::namespaced("presence", "jabber:client")
            .attr("from", &from)
            .attr("to", &to)
            .attr("type", kind.presence_type())
            .finish();
        deliver_roster_removal_presence(
            &self.routes,
            account.id,
            account.auth_generation,
            contact.id,
            contact.auth_generation,
            &to,
            &stanza,
        )
        .await;
    }

    async fn push_roster_change(&self, contact: &LocalRosterContact, change: &RosterChange) {
        // The deletion is already committed: a failed push is observable but
        // cannot undo it.
        if let Err(error) = deliver_committed_roster_change(
            &self.roster,
            contact.id,
            &contact.username,
            change,
            None,
            &SystemRosterEvents,
        )
        .await
        {
            tracing::warn!(
                contact = %contact.username,
                version = change.version,
                ?error,
                "failed to deliver post-deletion reverse roster push"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roster_push::RosterPushRoutes;
    use anyhow::Result;
    use northstar_roster_application::privacy::PrivacyStanzaKind;
    use northstar_roster_core::{ClusterPresenceAuthority, ExactPresenceRoute, RosterVersion};
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use uuid::Uuid;

    #[derive(Debug, PartialEq)]
    enum Routed {
        Local(String),
        Remote(String, String, ClusterPresenceAuthority),
    }

    #[derive(Default)]
    struct Routes(Mutex<Vec<Routed>>);

    impl northstar_stream::away_streams::AwayStreams for Routes {}

    impl RosterRemovalPresenceRoutes for Routes {
        fn removal_presence_sessions(&self, target_bare: &str) -> Vec<(String, OnlineSession)> {
            self.0
                .lock()
                .unwrap()
                .push(Routed::Local(target_bare.to_owned()));
            Vec::new()
        }

        async fn removal_presence_privacy_allows(
            &self,
            _session: &OnlineSession,
            _owner_bare: &str,
            _kind: PrivacyStanzaKind,
        ) -> Result<bool> {
            unreachable!("no local session is bound")
        }

        async fn route_remote_removal_presence(
            &self,
            target_bare: &str,
            stanza: &str,
            authority: ClusterPresenceAuthority,
        ) {
            self.0.lock().unwrap().push(Routed::Remote(
                target_bare.to_owned(),
                stanza.to_owned(),
                authority,
            ));
        }
    }

    /// The account and authority each push captured its routes under.
    type Captures = Vec<(String, (Uuid, i64))>;

    #[derive(Clone, Default)]
    struct Pushes(Arc<Mutex<Captures>>);

    impl RosterPushRoutes for Pushes {
        fn with_local_roster_session<T>(
            &self,
            _full_jid: &str,
            _handoff: impl FnOnce(&OnlineSession) -> T,
        ) -> Option<T> {
            None
        }

        async fn capture_remote_roster_routes(
            &self,
            account: &str,
            owner: (Uuid, i64),
        ) -> Result<Vec<ExactPresenceRoute>> {
            self.0.lock().unwrap().push((account.to_owned(), owner));
            Ok(Vec::new())
        }
    }

    impl RosterPushDeliveryPorts for Pushes {
        type LocalSession = OnlineSession;

        fn local_sessions(&self, _jid: &str) -> Vec<(String, OnlineSession)> {
            Vec::new()
        }

        async fn send_roster_push(
            &self,
            _node_id: &str,
            _account: &str,
            _owner: (Uuid, i64),
            _routes: &BTreeMap<String, Uuid>,
            _version: RosterVersion,
            _pushes: (&str, Option<&str>),
        ) -> Result<bool> {
            unreachable!("no remote route is captured")
        }
    }

    fn run(future: impl std::future::Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future);
    }

    fn delivery() -> (
        DeletedAccountDelivery<Routes, Pushes>,
        Pushes,
        Arc<AtomicU64>,
    ) {
        let failures = Arc::new(AtomicU64::new(0));
        let pushes = Pushes::default();
        let roster =
            RosterPushDelivery::new(pushes.clone(), Arc::clone(&failures), "example.test".into());
        (
            DeletedAccountDelivery::new(Routes::default(), roster),
            pushes,
            failures,
        )
    }

    fn account() -> PresenceAccount {
        PresenceAccount {
            id: Uuid::from_u128(1),
            username: "deleted".into(),
            auth_generation: 4,
        }
    }

    fn contact() -> LocalRosterContact {
        LocalRosterContact {
            id: Uuid::from_u128(2),
            username: "bob".into(),
            auth_generation: 9,
        }
    }

    #[test]
    fn a_cancellation_reaches_only_the_captured_contact_incarnation() {
        run(async {
            let (delivery, _, _) = delivery();
            delivery
                .deliver_cancellation(
                    &account(),
                    &contact(),
                    SubscriptionCancellation::Unsubscribed,
                )
                .await;
            assert_eq!(
                *delivery.routes.0.lock().unwrap(),
                [
                    Routed::Local("bob@example.test".into()),
                    Routed::Remote(
                        "bob@example.test".into(),
                        "<presence xmlns='jabber:client' from='deleted@example.test' \
                         to='bob@example.test' type='unsubscribed'/>"
                            .into(),
                        ClusterPresenceAuthority {
                            owner_id: Uuid::from_u128(1),
                            owner_auth_generation: 4,
                            recipient_id: Uuid::from_u128(2),
                            recipient_auth_generation: 9,
                        },
                    ),
                ]
            );
        });
    }

    #[test]
    fn a_roster_push_carries_the_contacts_commit_time_authority() {
        run(async {
            let (delivery, pushes, failures) = delivery();
            let mut change = RosterChange {
                version: 12,
                contact_jid: "deleted@example.test".into(),
                display_name: None,
                subscription: Some("none".into()),
                ask: None,
                groups: Vec::new(),
                approved: false,
                removed: false,
                owner_authority: Some((Uuid::from_u128(2), 9)),
            };
            delivery.push_roster_change(&contact(), &change).await;
            assert_eq!(
                *pushes.0.lock().unwrap(),
                [("bob@example.test".to_owned(), (Uuid::from_u128(2), 9))]
            );
            assert_eq!(failures.load(Ordering::Relaxed), 0);

            // A change committed for another account is never pushed.
            change.owner_authority = Some((Uuid::from_u128(3), 9));
            delivery.push_roster_change(&contact(), &change).await;
            assert_eq!(pushes.0.lock().unwrap().len(), 1);
            assert_eq!(failures.load(Ordering::Relaxed), 1);
        });
    }
}
