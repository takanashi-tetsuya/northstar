//! RFC 8266 nickname conflict checks against stored reservations and live
//! cluster occupancies.
//!
//! Nicknames are stored in their displayed (`OpaqueString`) form, beside a
//! [`nick_storage_key`] that unique indexes compare. These checks read only
//! the rows whose key matches, plus rows not keyed yet, and confirm each
//! candidate by comparing PRECIS `Nickname` keys in Rust.

use super::*;
use northstar_room_core::stanza::{muc_nick_comparison_key, muc_nicks_conflict};

/// The stored comparison key of a nickname: SHA-256 over its RFC 8266
/// Nickname-profile key, or over the exact string when it has none. Two
/// nicknames share a key exactly when [`muc_nicks_conflict`] says they
/// conflict, so a unique index on the key enforces the same rule.
pub(crate) fn nick_storage_key(nick: &str) -> Vec<u8> {
    let mut digest = Sha256::new();
    match muc_nick_comparison_key(nick) {
        Some(key) => {
            digest.update(b"northstar-muc-nick-precis\0");
            digest.update(key.as_bytes());
        }
        None => {
            digest.update(b"northstar-muc-nick-exact\0");
            digest.update(nick.as_bytes());
        }
    }
    digest.finalize().to_vec()
}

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
            AND (reserved_nick_key=$4 OR reserved_nick_key IS NULL)
         UNION ALL
         SELECT reserved_nick, COALESCE(jid=$3, FALSE) FROM muc_external_affiliations
          WHERE room_id=$1 AND reserved_nick IS NOT NULL
            AND (reserved_nick_key=$4 OR reserved_nick_key IS NULL)",
    )
    .bind(room_id)
    .bind(holder.user_id)
    .bind(holder.bare_jid)
    .bind(nick_storage_key(nick))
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
            AND (NOT $4 OR lease_until>clock_timestamp())
            AND (nick_key=$5 OR nick_key IS NULL)",
    )
    .bind(room_id)
    .bind(scope.except_incarnation)
    .bind(scope.except_bare_jid)
    .bind(scope.require_live_lease)
    .bind(nick_storage_key(nick))
    .fetch_all(executor)
    .await?;
    Ok(nicks
        .iter()
        .any(|occupied| muc_nicks_conflict(occupied, nick)))
}

/// Fill the comparison key of reservations and live occupancies stored
/// before keys existed, or written by a server that did not set them.
///
/// A row keeps a NULL key when another row of its room already holds the
/// key: legacy nicknames that collide stay readable, and the conflict checks
/// still compare them in Rust. Each row is keyed by its own statement, so a
/// concurrent writer that takes the key first only leaves the row unkeyed.
/// Returns how many rows were keyed.
pub async fn backfill_muc_nick_keys(pool: &PgPool) -> Result<u64> {
    const BATCH: i64 = 500;
    let tables = [
        (
            "SELECT ctid::text, reserved_nick FROM muc_affiliations
              WHERE reserved_nick IS NOT NULL AND reserved_nick_key IS NULL
                AND ctid > $1::tid
              ORDER BY ctid LIMIT $2",
            "UPDATE muc_affiliations AS target SET reserved_nick_key=$3
              WHERE target.ctid=$1::tid AND target.reserved_nick=$2
                AND target.reserved_nick_key IS NULL
                AND NOT EXISTS (
                  SELECT 1 FROM muc_affiliations AS other
                   WHERE other.room_id=target.room_id AND other.reserved_nick IS NOT NULL
                     AND other.reserved_nick_key=$3)",
        ),
        (
            "SELECT ctid::text, reserved_nick FROM muc_external_affiliations
              WHERE reserved_nick IS NOT NULL AND reserved_nick_key IS NULL
                AND ctid > $1::tid
              ORDER BY ctid LIMIT $2",
            "UPDATE muc_external_affiliations AS target SET reserved_nick_key=$3
              WHERE target.ctid=$1::tid AND target.reserved_nick=$2
                AND target.reserved_nick_key IS NULL
                AND NOT EXISTS (
                  SELECT 1 FROM muc_external_affiliations AS other
                   WHERE other.room_id=target.room_id AND other.reserved_nick IS NOT NULL
                     AND other.reserved_nick_key=$3)",
        ),
        (
            "SELECT ctid::text, nick FROM cluster_muc_occupancies
              WHERE state IN ('active','suspended') AND nick_key IS NULL
                AND ctid > $1::tid
              ORDER BY ctid LIMIT $2",
            "UPDATE cluster_muc_occupancies AS target SET nick_key=$3
              WHERE target.ctid=$1::tid AND target.nick=$2
                AND target.state IN ('active','suspended') AND target.nick_key IS NULL
                AND NOT EXISTS (
                  SELECT 1 FROM cluster_muc_occupancies AS other
                   WHERE other.room_id=target.room_id
                     AND other.state IN ('active','suspended') AND other.nick_key=$3)",
        ),
    ];
    let mut keyed = 0;
    for (select, update) in tables {
        let mut after = "(0,0)".to_owned();
        loop {
            let rows: Vec<(String, String)> = sqlx::query_as(select)
                .bind(&after)
                .bind(BATCH)
                .fetch_all(pool)
                .await?;
            let Some((last, _)) = rows.last() else {
                break;
            };
            after = last.clone();
            for (ctid, nick) in &rows {
                match sqlx::query(update)
                    .bind(ctid)
                    .bind(nick)
                    .bind(nick_storage_key(nick))
                    .execute(pool)
                    .await
                {
                    Ok(result) => keyed += result.rows_affected(),
                    Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {}
                    Err(error) => return Err(error.into()),
                }
            }
            if (rows.len() as i64) < BATCH {
                break;
            }
        }
    }
    Ok(keyed)
}

#[cfg(test)]
mod tests {
    use super::{conflicts_with_reservations, nick_storage_key};
    use northstar_room_core::stanza::muc_nicks_conflict;

    #[test]
    fn storage_keys_agree_with_the_conflict_rule() {
        let nicks = [
            "Alice",
            "alice",
            "Alice ",
            "\u{ff21}\u{ff4c}\u{ff49}\u{ff43}\u{ff45}",
            "Bob",
            "",
            " ",
            "\u{0}",
            "northstar-muc-nick-exact",
        ];
        for left in nicks {
            for right in nicks {
                assert_eq!(
                    nick_storage_key(left) == nick_storage_key(right),
                    muc_nicks_conflict(left, right),
                    "{left:?} {right:?}"
                );
            }
            assert_eq!(nick_storage_key(left).len(), 32);
        }
    }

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
