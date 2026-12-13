//! Mediated invitations sent through a room: the per-invite target and the
//! local and federated delivery paths.

use super::*;

mod local;
mod remote;

pub(super) use self::local::deliver as deliver_local;
pub(super) use self::remote::deliver as deliver_remote;

/// One `<invite/>` addressed by an occupant, after the room has rewritten it.
pub(super) struct InviteTarget<'a> {
    pub(super) invitee: &'a CanonicalJid,
    pub(super) invitee_jid: String,
    pub(super) invitee_bare: String,
    pub(super) invitee_localpart: &'a str,
    pub(super) invitee_domain: &'a str,
    pub(super) reason: Option<&'a str>,
    pub(super) forwarded: String,
}
