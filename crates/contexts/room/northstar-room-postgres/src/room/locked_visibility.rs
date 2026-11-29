//! Who may see a room that is still locked for its initial configuration.
//!
//! XEP-0045 section 10.1 keeps a new room hidden until its creator accepts
//! the defaults or submits the owner form. The reservation names the exact
//! full JID. A local reservation is also bound to the creating account: the
//! row's `owner_id` is cleared when that account is deleted, so an account
//! recreated at the same address before the deadline does not inherit the
//! creator's view. A federated reservation has no local account and stays
//! bound to the remote full JID and its configuration deadline.

use super::*;

/// The principal asking to see a room.
#[derive(Clone, Copy, Debug)]
pub(crate) enum LockedRoomViewer<'a> {
    /// A local session with its authenticated account, if any.
    Local {
        full_jid: Option<&'a str>,
        account: Option<Uuid>,
    },
    /// A remote occupant asking through federation.
    Federated { full_jid: Option<&'a str> },
}

impl<'a> LockedRoomViewer<'a> {
    pub(crate) fn new(
        full_jid: Option<&'a str>,
        principal: Option<MucReadPrincipal<'_>>,
        federated: bool,
    ) -> Self {
        if federated {
            return Self::Federated { full_jid };
        }
        let account = match principal {
            Some(MucReadPrincipal::Local { user_id, .. }) => Some(user_id),
            _ => None,
        };
        Self::Local { full_jid, account }
    }
}

/// Whether `viewer` may see `view`. Unlocked rooms are visible to everyone;
/// a locked room only to the principal holding its reservation.
pub(crate) fn locked_room_visible(view: &MucRoomRead, viewer: LockedRoomViewer<'_>) -> bool {
    if !view.room.is_locked() {
        return true;
    }
    let reserved_for = view.room.configuration_owner_jid.as_deref();
    match viewer {
        LockedRoomViewer::Local { full_jid, account } => {
            full_jid.is_some()
                && reserved_for == full_jid
                && account.is_some()
                && view.owner_id == account
        }
        LockedRoomViewer::Federated { full_jid } => {
            full_jid.is_some() && reserved_for == full_jid && !view.configuration_expired
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: &str = "creator@local.test/phone";
    const REMOTE: &str = "creator@remote.test/phone";

    fn room(reserved_for: Option<&str>, owner_id: Option<Uuid>, expired: bool) -> MucRoomRead {
        MucRoomRead {
            room: MucRoom {
                id: Uuid::from_u128(1),
                room_epoch: Uuid::from_u128(2),
                config_version: 1,
                localpart: "room".to_owned(),
                title: None,
                description: None,
                persistent: false,
                members_only: false,
                public: true,
                moderated: false,
                non_anonymous: false,
                max_occupants: 100,
                subject: None,
                subject_changed_at: None,
                allow_subject_change: true,
                allow_invites: true,
                allow_private_messages: true,
                logging_enabled: true,
                allow_registration: true,
                password_hash: None,
                occupant_id_secret: vec![1; 32],
                configuration_owner_jid: reserved_for.map(str::to_owned),
                configuration_expires_at: reserved_for.map(|_| DateTime::<Utc>::UNIX_EPOCH),
            },
            occupant_id_secret_state: MucOccupantIdSecretState::Present,
            configuration_expired: expired,
            owner_id,
        }
    }

    fn local(full_jid: Option<&str>, account: Option<Uuid>) -> LockedRoomViewer<'_> {
        LockedRoomViewer::Local { full_jid, account }
    }

    #[test]
    fn a_local_reservation_needs_the_creating_account_and_its_full_jid() {
        let creator = Uuid::from_u128(10);
        let recreated = Uuid::from_u128(11);
        let reserved = room(Some(LOCAL), Some(creator), false);
        assert!(locked_room_visible(
            &reserved,
            local(Some(LOCAL), Some(creator))
        ));
        assert!(!locked_room_visible(
            &reserved,
            local(Some(LOCAL), Some(recreated))
        ));
        assert!(!locked_room_visible(&reserved, local(Some(LOCAL), None)));
        assert!(!locked_room_visible(
            &reserved,
            local(Some("creator@local.test/tablet"), Some(creator))
        ));
        assert!(!locked_room_visible(&reserved, local(None, Some(creator))));
        // Deleting the creator clears the owner, so nobody at that address
        // inherits the reservation, not even before the deadline.
        let orphaned = room(Some(LOCAL), None, false);
        assert!(!locked_room_visible(
            &orphaned,
            local(Some(LOCAL), Some(recreated))
        ));
        assert!(!locked_room_visible(&orphaned, local(Some(LOCAL), None)));
        // The creator's own view of an expired reservation is unchanged.
        let expired = room(Some(LOCAL), Some(creator), true);
        assert!(locked_room_visible(
            &expired,
            local(Some(LOCAL), Some(creator))
        ));
    }

    #[test]
    fn a_federated_reservation_stays_bound_to_the_remote_full_jid_and_deadline() {
        let reserved = room(Some(REMOTE), None, false);
        let viewer = |full_jid| LockedRoomViewer::Federated { full_jid };
        assert!(locked_room_visible(&reserved, viewer(Some(REMOTE))));
        assert!(!locked_room_visible(
            &reserved,
            viewer(Some("creator@remote.test/tablet"))
        ));
        assert!(!locked_room_visible(&reserved, viewer(None)));
        assert!(!locked_room_visible(
            &room(Some(REMOTE), None, true),
            viewer(Some(REMOTE))
        ));
        // A remote address can never match a local reservation.
        assert!(!locked_room_visible(
            &room(Some(LOCAL), None, false),
            viewer(Some(REMOTE))
        ));
    }

    #[test]
    fn unlocked_rooms_are_visible_to_every_viewer() {
        let active = room(None, None, false);
        assert!(locked_room_visible(&active, local(None, None)));
        assert!(locked_room_visible(
            &active,
            LockedRoomViewer::Federated { full_jid: None }
        ));
    }

    #[test]
    fn only_a_local_principal_supplies_the_account() {
        let account = Uuid::from_u128(12);
        let local_principal = MucReadPrincipal::Local {
            user_id: account,
            bare_jid: "creator@local.test",
        };
        let federated_principal = MucReadPrincipal::Federated {
            bare_jid: "creator@remote.test",
            domain: "remote.test",
        };
        assert!(matches!(
            LockedRoomViewer::new(Some(LOCAL), Some(local_principal), false),
            LockedRoomViewer::Local { account: Some(id), .. } if id == account
        ));
        assert!(matches!(
            LockedRoomViewer::new(Some(LOCAL), Some(federated_principal), false),
            LockedRoomViewer::Local { account: None, .. }
        ));
        assert!(matches!(
            LockedRoomViewer::new(Some(REMOTE), Some(local_principal), true),
            LockedRoomViewer::Federated { .. }
        ));
    }
}
