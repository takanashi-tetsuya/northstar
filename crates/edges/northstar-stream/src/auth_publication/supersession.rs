//! Local monotonic guard for device-epoch activation (C8-01).
//!
//! SQL refuses a stage that lost to a later login on the same device, but a
//! stage that won in SQL can still reach its local activation after a newer
//! login's epoch is installed on this node. Activation then refuses the older
//! epoch instead of leaving a route the newer login's notification already
//! passed over. A newer epoch observed only on another node is reconciled by
//! the session-authority sweep; this guard claims no global atomicity.

use uuid::Uuid;

/// One local route of the account, as the session table reports it.
#[derive(Clone, Copy, Debug)]
pub struct LocalDeviceRoute<'a> {
    pub key: &'a str,
    pub user: Uuid,
    pub device: Option<Uuid>,
    pub epoch: Option<i64>,
}

/// Whether another local route of `user`'s `device` already installed an
/// epoch above `epoch`, so the route at `key` must not activate with it.
pub fn superseded_locally<'a>(
    routes: impl IntoIterator<Item = LocalDeviceRoute<'a>>,
    key: &str,
    user: Uuid,
    device: Uuid,
    epoch: i64,
) -> bool {
    routes.into_iter().any(|route| {
        route.key != key
            && route.user == user
            && route.device == Some(device)
            && route.epoch.is_some_and(|installed| installed > epoch)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: Uuid = Uuid::from_u128(1);
    const DEVICE: Uuid = Uuid::from_u128(2);

    fn route(
        key: &str,
        user: Uuid,
        device: Option<Uuid>,
        epoch: Option<i64>,
    ) -> LocalDeviceRoute<'_> {
        LocalDeviceRoute {
            key,
            user,
            device,
            epoch,
        }
    }

    #[test]
    fn only_a_newer_installed_epoch_of_the_same_device_supersedes() {
        let superseded = |routes: &[LocalDeviceRoute<'_>]| {
            superseded_locally(
                routes.iter().copied(),
                "a@example.test/old",
                USER,
                DEVICE,
                5,
            )
        };
        assert!(superseded(&[route(
            "a@example.test/new",
            USER,
            Some(DEVICE),
            Some(6)
        )]));
        // An equal or older epoch, a pending route and the route itself do not.
        assert!(!superseded(&[route(
            "a@example.test/new",
            USER,
            Some(DEVICE),
            Some(5)
        )]));
        assert!(!superseded(&[route(
            "a@example.test/new",
            USER,
            Some(DEVICE),
            None
        )]));
        assert!(!superseded(&[route(
            "a@example.test/old",
            USER,
            Some(DEVICE),
            Some(9)
        )]));
        // Another device, a deviceless route or another incarnation do not.
        let other = Uuid::from_u128(3);
        assert!(!superseded(&[route(
            "a@example.test/new",
            USER,
            Some(other),
            Some(9)
        )]));
        assert!(!superseded(&[route(
            "a@example.test/new",
            USER,
            None,
            Some(9)
        )]));
        assert!(!superseded(&[route(
            "a@example.test/new",
            other,
            Some(DEVICE),
            Some(9)
        )]));
    }
}
