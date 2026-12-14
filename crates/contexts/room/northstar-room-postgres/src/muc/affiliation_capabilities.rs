//! Room affiliation writes and row locks through the migration 0202
//! capabilities. Runtime keeps SELECT on both affiliation tables.

use anyhow::{Context, Result};
use sqlx::PgConnection;
use uuid::Uuid;

/// A room principal: a local account or a federated bare JID.
#[derive(Clone, Copy, Debug)]
pub(crate) enum AffiliationPrincipal<'a> {
    Local(Uuid),
    Federated(&'a str),
}

impl<'a> AffiliationPrincipal<'a> {
    fn parts(self) -> (Option<Uuid>, Option<&'a str>) {
        match self {
            Self::Local(user_id) => (Some(user_id), None),
            Self::Federated(jid) => (None, Some(jid)),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AffiliationLock {
    Exclusive,
    Shared,
}

/// Whether an outcast grant also drops the principal's reserved nickname.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OutcastNick {
    Clear,
    Keep,
}

/// Lock one affiliation row (FOR UPDATE or FOR SHARE) and return it.
pub(crate) async fn lock_affiliation(
    connection: &mut PgConnection,
    room_id: Uuid,
    principal: AffiliationPrincipal<'_>,
    lock: AffiliationLock,
) -> Result<Option<String>> {
    let (user_id, jid) = principal.parts();
    Ok(
        sqlx::query_scalar("SELECT affiliation FROM northstar_muc_affiliation_lock($1,$2,$3,$4)")
            .bind(room_id)
            .bind(user_id)
            .bind(jid)
            .bind(lock == AffiliationLock::Exclusive)
            .fetch_optional(connection)
            .await?,
    )
}

pub(crate) async fn set_affiliation(
    connection: &mut PgConnection,
    room_id: Uuid,
    principal: AffiliationPrincipal<'_>,
    affiliation: &str,
    outcast_nick: OutcastNick,
) -> Result<()> {
    let (user_id, jid) = principal.parts();
    let applied: Option<bool> =
        sqlx::query_scalar("SELECT northstar_muc_affiliation_set($1,$2,$3,$4,$5)")
            .bind(room_id)
            .bind(user_id)
            .bind(jid)
            .bind(affiliation)
            .bind(outcast_nick == OutcastNick::Clear)
            .fetch_one(connection)
            .await?;
    applied.context("MUC affiliation arguments were rejected")?;
    Ok(())
}

/// Remove an affiliation; returns whether a row was removed.
pub(crate) async fn remove_affiliation(
    connection: &mut PgConnection,
    room_id: Uuid,
    principal: AffiliationPrincipal<'_>,
) -> Result<bool> {
    let (user_id, jid) = principal.parts();
    let removed: Option<bool> =
        sqlx::query_scalar("SELECT northstar_muc_affiliation_remove($1,$2,$3)")
            .bind(room_id)
            .bind(user_id)
            .bind(jid)
            .fetch_one(connection)
            .await?;
    removed.context("MUC affiliation arguments were rejected")
}

/// Drop a principal's reserved nickname, keeping its affiliation.
pub(crate) async fn clear_reserved_nick(
    connection: &mut PgConnection,
    room_id: Uuid,
    principal: AffiliationPrincipal<'_>,
) -> Result<bool> {
    let (user_id, jid) = principal.parts();
    let cleared: Option<bool> =
        sqlx::query_scalar("SELECT northstar_muc_affiliation_clear_nick($1,$2,$3)")
            .bind(room_id)
            .bind(user_id)
            .bind(jid)
            .fetch_one(connection)
            .await?;
    cleared.context("MUC affiliation arguments were rejected")
}

/// Register a nickname. Returns false when the principal is an outcast.
pub(crate) async fn register_reserved_nick(
    connection: &mut PgConnection,
    room_id: Uuid,
    principal: AffiliationPrincipal<'_>,
    nick: &str,
    nick_key: &[u8],
) -> Result<bool> {
    let (user_id, jid) = principal.parts();
    let registered: Option<bool> =
        sqlx::query_scalar("SELECT northstar_muc_affiliation_register_nick($1,$2,$3,$4,$5)")
            .bind(room_id)
            .bind(user_id)
            .bind(jid)
            .bind(nick)
            .bind(nick_key)
            .fetch_one(connection)
            .await?;
    registered.context("MUC nickname registration arguments were rejected")
}

/// Admit a principal as a member unless it already has an affiliation.
pub(crate) async fn admit_member(
    connection: &mut PgConnection,
    room_id: Uuid,
    principal: AffiliationPrincipal<'_>,
) -> Result<bool> {
    let (user_id, jid) = principal.parts();
    let admitted: Option<bool> =
        sqlx::query_scalar("SELECT northstar_muc_affiliation_admit_member($1,$2,$3)")
            .bind(room_id)
            .bind(user_id)
            .bind(jid)
            .fetch_one(connection)
            .await?;
    admitted.context("MUC affiliation arguments were rejected")
}
