//! RFC 8266 nickname conflict checks against stored reservations and live
//! cluster occupancies.
//!
//! Nicknames are stored in their displayed (`OpaqueString`) form, so these
//! checks read the room's candidate rows and compare PRECIS `Nickname` keys
//! in Rust instead of relying on SQL string equality.

use super::*;
use northstar_room_core::stanza::muc_nicks_conflict;

/// The account asking for a nickname. Reservations held by this account
/// never conflict with it.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct NickHolder<'a> {
    pub(crate) user_id: Option<Uuid>,
    pub(crate) bare_jid: Option<&'a str>,
}

impl<'a> NickHolder<'a> {
    pub(crate) fn local(user_id: Uuid) -> Self {
        Self {
            user_id: Some(user_id),
            bare_jid: None,
        }
    }

    pub(crate) fn federated(bare_jid: &'a str) -> Self {
        Self {
            user_id: None,
            bare_jid: Some(bare_jid),
        }
    }
}

/// Whether `nick` compares equal to a nickname reserved in the room by an
/// account other than `holder`.
pub(crate) async fn reserved_nick_conflicts<'e, E>(
    executor: E,
    room_id: Uuid,
    nick: &str,
    holder: NickHolder<'_>,
) -> Result<bool>
where
    E: sqlx::Executor<'e, Database = Postgres>,
{
    let rows: Vec<(String, bool)> = sqlx::query_as(
        "SELECT reserved_nick, COALESCE(user_id=$2, FALSE) FROM muc_affiliations
          WHERE room_id=$1 AND reserved_nick IS NOT NULL
         UNION ALL
         SELECT reserved_nick, COALESCE(jid=$3, FALSE) FROM muc_external_affiliations
          WHERE room_id=$1 AND reserved_nick IS NOT NULL",
    )
    .bind(room_id)
    .bind(holder.user_id)
    .bind(holder.bare_jid)
    .fetch_all(executor)
    .await?;
    Ok(conflicts_with_reservations(nick, &rows))
}

/// `rows` are `(reserved_nick, held_by_requester)`. A requester that already
/// holds exactly `nick` keeps it, even if a row stored before nicknames were
/// compared by key belongs to another account and compares equal.
pub(crate) fn conflicts_with_reservations(nick: &str, rows: &[(String, bool)]) -> bool {
    if rows.iter().any(|(reserved, own)| *own && reserved == nick) {
        return false;
    }
    rows.iter()
        .any(|(reserved, own)| !*own && muc_nicks_conflict(reserved, nick))
}

/// Which live occupancies to ignore when looking for a nickname collision.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct LiveNickScope<'a> {
    pub(crate) except_incarnation: Option<Uuid>,
    pub(crate) except_bare_jid: Option<&'a str>,
    pub(crate) require_live_lease: bool,
}

/// Whether `nick` compares equal to the nickname of an active or suspended
/// cluster occupancy of the room.
pub(crate) async fn live_nick_conflicts<'e, E>(
    executor: E,
    room_id: Uuid,
    nick: &str,
    scope: LiveNickScope<'_>,
) -> Result<bool>
where
    E: sqlx::Executor<'e, Database = Postgres>,
{
    let nicks: Vec<String> = sqlx::query_scalar(
        "SELECT nick FROM cluster_muc_occupancies
          WHERE room_id=$1 AND state IN ('active','suspended')
            AND ($2::uuid IS NULL OR occupant_incarnation<>$2)
            AND ($3::text IS NULL OR bare_jid<>$3)
            AND (NOT $4 OR lease_until>clock_timestamp())",
    )
    .bind(room_id)
    .bind(scope.except_incarnation)
    .bind(scope.except_bare_jid)
    .bind(scope.require_live_lease)
    .fetch_all(executor)
    .await?;
    Ok(nicks
        .iter()
        .any(|occupied| muc_nicks_conflict(occupied, nick)))
}

#[cfg(test)]
mod tests {
    use super::conflicts_with_reservations;

    #[test]
    fn reservations_conflict_by_nickname_profile_key() {
        let others = vec![("Alice".to_owned(), false)];
        for nick in [
            "Alice",
            "alice",
            "Alice ",
            "\u{ff21}\u{ff4c}\u{ff49}\u{ff43}\u{ff45}",
        ] {
            assert!(conflicts_with_reservations(nick, &others), "{nick:?}");
        }
        assert!(!conflicts_with_reservations("Bob", &others));
    }

    #[test]
    fn exact_own_reservation_survives_a_legacy_colliding_row() {
        let rows = vec![("alice".to_owned(), false), ("Alice".to_owned(), true)];
        assert!(!conflicts_with_reservations("Alice", &rows));
        assert!(conflicts_with_reservations("ALICE", &rows));
        let own_only = vec![("Alice".to_owned(), true)];
        assert!(!conflicts_with_reservations("alice", &own_only));
    }
}
