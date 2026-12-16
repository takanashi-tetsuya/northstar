//! Durable XEP-0408 MIX/MUC mirror associations.
//!
//! XEP-0408 describes deployment and discovery models; it deliberately does
//! not define a message or presence translation protocol.  The database model
//! is consequently a strict one-to-one association, not a relay queue.  A link
//! may only be created when the same bare JID owns both existing entities.

use anyhow::{Context, Result};
use northstar_room_core::mix::{MixChannelId, MixRealJid};
use northstar_xmpp_types::jid::CanonicalJid;
use sqlx::{PgPool, Row};
use uuid::Uuid;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MixMucMirror {
    pub mix_channel_id: Uuid,
    pub muc_room_id: Uuid,
    pub localpart: String,
    pub mix_domain: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkMixMucOutcome {
    Linked,
    AlreadyLinked,
    MissingCounterpart,
    NotCommonOwner,
    Conflict,
}

fn mirror_from_row(row: &sqlx::postgres::PgRow) -> MixMucMirror {
    MixMucMirror {
        mix_channel_id: row.get("mix_channel_id"),
        muc_room_id: row.get("muc_room_id"),
        localpart: row.get("localpart"),
        mix_domain: row.get("service_domain"),
    }
}

pub async fn mix_muc_mirror_for_mix(
    pool: &PgPool,
    mix_channel_id: Uuid,
) -> Result<Option<MixMucMirror>> {
    let row = sqlx::query(
        "SELECT mm.mix_channel_id, mm.muc_room_id, c.localpart, c.service_domain
         FROM mix_muc_mirrors mm
         JOIN mix_channels c ON c.id = mm.mix_channel_id
         JOIN muc_rooms r ON r.id = mm.muc_room_id
         WHERE mm.mix_channel_id = $1 AND r.destroyed_at IS NULL
           AND r.localpart = c.localpart",
    )
    .bind(mix_channel_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.as_ref().map(mirror_from_row))
}

pub async fn mix_muc_mirror_for_muc(
    pool: &PgPool,
    muc_room_id: Uuid,
) -> Result<Option<MixMucMirror>> {
    let row = sqlx::query(
        "SELECT mm.mix_channel_id, mm.muc_room_id, c.localpart, c.service_domain
         FROM mix_muc_mirrors mm
         JOIN mix_channels c ON c.id = mm.mix_channel_id
         JOIN muc_rooms r ON r.id = mm.muc_room_id
         WHERE mm.muc_room_id = $1 AND r.destroyed_at IS NULL
           AND r.localpart = c.localpart",
    )
    .bind(muc_room_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.as_ref().map(mirror_from_row))
}

/// Service-level XEP-0408 discovery is only honest when the deployment really
/// is partially integrated: every local MIX channel has one same-address MUC
/// room and every MUC room has one same-address MIX channel. Entity-level
/// discovery can still describe an individual valid association.
pub async fn mix_muc_mirror_service_complete(pool: &PgPool, mix_domain: &str) -> Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM mix_muc_mirrors mm
             JOIN mix_channels c ON c.id = mm.mix_channel_id
             JOIN muc_rooms r ON r.id = mm.muc_room_id
             WHERE c.service_domain = $1 AND r.destroyed_at IS NULL
               AND c.localpart = r.localpart
         )
         AND NOT EXISTS (
             SELECT 1 FROM mix_channels c
             WHERE c.service_domain = $1
               AND NOT EXISTS (
                   SELECT 1 FROM mix_muc_mirrors mm
                   JOIN muc_rooms r ON r.id = mm.muc_room_id
                   WHERE mm.mix_channel_id = c.id AND r.destroyed_at IS NULL
                     AND r.localpart = c.localpart
               )
         )
         AND NOT EXISTS (
             SELECT 1 FROM muc_rooms r
             WHERE r.destroyed_at IS NULL AND NOT EXISTS (
                 SELECT 1 FROM mix_muc_mirrors mm
                 JOIN mix_channels c ON c.id = mm.mix_channel_id
                 WHERE mm.muc_room_id = r.id
                   AND c.service_domain = $1
                   AND c.localpart = r.localpart
             )
         )",
    )
    .bind(northstar_xmpp_types::jid::prepare_domainpart(mix_domain)?)
    .fetch_one(pool)
    .await
    .map_err(Into::into)
}

/// Atomically link existing, same-address local entities when `actor_bare_jid`
/// is still an owner on both sides.  Uniqueness constraints make concurrent
/// attempts idempotent and prevent fan-in/fan-out mirror graphs.
pub async fn link_mix_muc_by_localpart(
    pool: &PgPool,
    mix_domain: &str,
    localpart: &str,
    actor_bare_jid: &str,
    local_domain: &str,
) -> Result<LinkMixMucOutcome> {
    let mix_domain = northstar_xmpp_types::jid::prepare_domainpart(mix_domain)?;
    let local_domain = northstar_xmpp_types::jid::prepare_domainpart(local_domain)?;
    let localpart = northstar_xmpp_types::jid::prepare_localpart(localpart)?;
    let actor = CanonicalJid::parse_bare(actor_bare_jid)?;
    link_mix_muc_pair(
        pool,
        &mix_domain,
        Some(&localpart),
        None,
        &actor,
        &local_domain,
    )
    .await
}

pub(crate) async fn link_created_mix(
    pool: &PgPool,
    channel_id: &MixChannelId,
    owner: &MixRealJid,
    local_domain: &str,
) -> Result<LinkMixMucOutcome> {
    let local_domain = northstar_xmpp_types::jid::prepare_domainpart(local_domain)?;
    let mix_domain = northstar_xmpp_types::jid::prepare_domainpart(&format!("mix.{local_domain}"))?;
    let actor = CanonicalJid::parse_bare(owner.as_str())?;
    link_mix_muc_pair(
        pool,
        &mix_domain,
        None,
        Some(channel_id),
        &actor,
        &local_domain,
    )
    .await
}

async fn link_mix_muc_pair(
    pool: &PgPool,
    mix_domain: &str,
    localpart: Option<&str>,
    channel_id: Option<&MixChannelId>,
    actor: &CanonicalJid,
    local_domain: &str,
) -> Result<LinkMixMucOutcome> {
    if actor.localpart().is_none() {
        return Ok(LinkMixMucOutcome::NotCommonOwner);
    }
    let actor_bare_jid = actor.to_string();

    let mut transaction = pool.begin().await?;
    let pair = sqlx::query(
        "SELECT mix_channel_id, muc_room_id FROM northstar_mix_muc_lock_link($1,$2,$3)",
    )
    .bind(mix_domain)
    .bind(localpart)
    .bind(channel_id.map(MixChannelId::as_uuid))
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(pair) = pair else {
        transaction.rollback().await?;
        return Ok(LinkMixMucOutcome::MissingCounterpart);
    };
    let mix_channel_id: Uuid = pair.get("mix_channel_id");
    let muc_room_id: Uuid = pair.get("muc_room_id");

    // Migration 0211's capability re-checks, under the locks just taken,
    // that the actor owns both sides, and that neither side mirrors another.
    let linked: Option<String> =
        sqlx::query_scalar("SELECT northstar_mix_muc_mirror_link($1,$2,$3,$4)")
            .bind(mix_channel_id)
            .bind(muc_room_id)
            .bind(&actor_bare_jid)
            .bind(local_domain)
            .fetch_one(&mut *transaction)
            .await?;
    let outcome = match linked.as_deref() {
        Some("linked") => LinkMixMucOutcome::Linked,
        Some("already") => LinkMixMucOutcome::AlreadyLinked,
        Some("conflict") => LinkMixMucOutcome::Conflict,
        Some("not_owner") => LinkMixMucOutcome::NotCommonOwner,
        Some("missing") => LinkMixMucOutcome::MissingCounterpart,
        _ => anyhow::bail!("MIX/MUC mirror capability returned {linked:?}"),
    };
    if outcome == LinkMixMucOutcome::Linked {
        transaction.commit().await?;
    } else {
        transaction.rollback().await?;
    }
    Ok(outcome)
}

/// Reconcile pre-existing same-localpart entities at startup.  Only pairs for
/// which the recorded MIX creator remains an owner of both sides are linked.
/// This is set-based and conflict-safe, avoiding unbounded per-channel startup
/// queries and preserving any existing explicit one-to-one association.
pub async fn reconcile_mix_muc_mirrors(
    pool: &PgPool,
    mix_domain: &str,
    local_domain: &str,
) -> Result<u64> {
    let mix_domain = northstar_xmpp_types::jid::prepare_domainpart(mix_domain)?;
    let local_domain = northstar_xmpp_types::jid::prepare_domainpart(local_domain)?;
    let linked: Option<i64> =
        sqlx::query_scalar("SELECT northstar_mix_muc_mirrors_reconcile($1,$2)")
            .bind(&mix_domain)
            .bind(&local_domain)
            .fetch_one(pool)
            .await?;
    let linked = linked.context("MIX/MUC mirror reconciliation refused its domains")?;
    Ok(u64::try_from(linked)?)
}
