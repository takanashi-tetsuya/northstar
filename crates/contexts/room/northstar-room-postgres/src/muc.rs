use anyhow::{Context, Result};
use northstar_room_application::muc_service::{
    CommittedRoomRetirement, MucOccupantIdSecretState, MucRoomIncarnation, MucRoomRead,
};
use northstar_room_core::{MucIdSource, MucTimeSources, RandomMucIds};
use northstar_time::{DateTime, Utc};
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

mod admin;
mod affiliation_capabilities;
mod history;
mod lifecycle_effects;
mod membership;
mod nick_conflict;

pub use self::admin::*;
pub(crate) use self::affiliation_capabilities::{
    admit_member, clear_reserved_nick, lock_affiliation, register_reserved_nick,
    remove_affiliation, set_affiliation, AffiliationLock, AffiliationPrincipal,
};
pub use self::history::*;
pub(crate) use self::lifecycle_effects::abandoned_temporary_rooms;
pub use self::lifecycle_effects::{muc_departed_room, sm_teardown_muc_observers};
pub use self::membership::*;
pub use self::nick_conflict::backfill_muc_nick_keys;
pub(crate) use self::nick_conflict::{
    live_nick_conflicts, nick_storage_key, reserved_nick_conflicts, LiveNickScope, NickHolder,
};

const MAX_HISTORY_STANZA_BYTES: usize = 1_048_576;
const MAX_MUC_NICK_BYTES: usize = 128;
const MAX_ORIGIN_ID_BYTES: usize = 128;
const MAX_RETRACTION_REASON_BYTES: usize = 4096;
/// Ordinary room archive writers take ROW EXCLUSIVE on the archive so that
/// they wait for legal-hold SHARE barriers.
pub(super) const LOCK_MUC_ARCHIVE_WRITER: &str =
    "SELECT northstar_muc_archive_lock_table_row_exclusive()";

#[derive(Clone, Debug)]
pub struct MucRoom {
    pub id: Uuid,
    /// Immutable PostgreSQL room-incarnation fence used by clustered MUC.
    pub room_epoch: Uuid,
    /// Monotonic generation for authorization-relevant room configuration.
    pub config_version: i64,
    pub localpart: String,
    pub title: Option<String>,
    pub description: Option<String>,
    pub persistent: bool,
    pub members_only: bool,
    pub public: bool,
    pub moderated: bool,
    pub non_anonymous: bool,
    pub max_occupants: i32,
    pub subject: Option<String>,
    pub subject_changed_at: Option<DateTime<Utc>>,
    pub allow_subject_change: bool,
    pub allow_invites: bool,
    pub allow_private_messages: bool,
    pub logging_enabled: bool,
    pub allow_registration: bool,
    /// Argon2 PHC string. The cleartext room secret is never persisted.
    pub password_hash: Option<String>,
    /// Per-room XEP-0421 secret. It never leaves the server.
    pub occupant_id_secret: Vec<u8>,
    /// Newly-created rooms remain locked until this exact full JID accepts
    /// the defaults or completes the owner form (XEP-0045 section 10.1).
    pub configuration_owner_jid: Option<String>,
    pub configuration_expires_at: Option<DateTime<Utc>>,
}

impl MucRoom {
    pub fn is_locked(&self) -> bool {
        self.configuration_owner_jid.is_some()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn configuration_is_expired(&self, now: DateTime<Utc>) -> bool {
        self.configuration_expires_at
            .is_some_and(|expires_at| expires_at <= now)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn can_configure_locked_room(&self, actor_full_jid: &str, now: DateTime<Utc>) -> bool {
        self.configuration_owner_jid.as_deref() == Some(actor_full_jid)
            && !self.configuration_is_expired(now)
    }
}

#[derive(Debug)]
pub struct MucMessage {
    pub sender_jid: String,
    pub stanza: String,
    pub created_at: DateTime<Utc>,
}

/// Principal proven by the transport before a room operation reaches the
/// repository. PostgreSQL independently re-checks the corresponding
/// affiliation row; the transport assertion is never sufficient by itself.
#[derive(Clone, Debug)]
pub enum MucActorPrincipal<'a> {
    Local {
        user_id: Uuid,
        /// Canonical configured XMPP domain.  A matching localpart is not
        /// sufficient: a forged `user@foreign.example` must never inherit the
        /// local account's room authority.
        local_domain: &'a str,
    },
    Federated {
        bare_jid: &'a str,
        authenticated_domain: &'a str,
    },
}

/// Exact room-occupant authority presented to an atomic MUC operation.
///
/// `cluster_target` names the live PostgreSQL occupancy the actor speaks for
/// and is checked against it under the room lock. Every production caller
/// supplies it. `None` is accepted only so tests can exercise the room and
/// affiliation locks alone; such an authority gets no live audience.
#[derive(Clone, Debug)]
pub struct MucActorAuthority<'a> {
    pub expected_room_epoch: Uuid,
    pub principal: MucActorPrincipal<'a>,
    pub actor_scope: &'a str,
    pub full_jid: &'a str,
    pub nick: &'a str,
    pub occupant_incarnation: Uuid,
    pub connection_uuid: Uuid,
    pub expected_role: &'a str,
    pub expected_affiliation: &'a str,
    pub cluster_target: Option<super::cluster_muc::ClusterMucOccupancyTarget>,
}

pub use northstar_room_core::MucDiscussionAdmission;

/// The actor of a direct room mutation and the stream credential that proves
/// it (0243): the database refuses the mutation unless the credential proves
/// this hosted full JID, or the JID is of another domain and no credential is
/// presented.
#[derive(Clone, Copy, Debug)]
pub struct MucActorProof<'a> {
    pub full_jid: &'a str,
    pub credential: Option<&'a crate::cluster_muc::MucActorCredential>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MucSubjectOutcome {
    Applied,
    Unauthorized,
    Stale,
}

pub struct MucDiscussion<'a> {
    pub id: Uuid,
    pub room_id: Uuid,
    /// Canonical bare user JID.  This is the namespace for an XEP-0359
    /// origin-id and is deliberately distinct from the room nickname.
    pub actor_scope: &'a str,
    pub origin_id: Option<&'a str>,
    pub sender_jid: &'a str,
    pub nick: &'a str,
    pub stanza: &'a str,
    pub encrypted: bool,
    /// Stanza and server policy permit storage when the locked room enables logging.
    pub archive_eligible: bool,
    pub unarchived_stanza_bytes: Option<usize>,
    /// The same bounded age policy used by the room MAM archive.  Zero keeps
    /// the project's existing "automatic deletion disabled" semantics.
    pub retention_days: i64,
    pub authority: MucActorAuthority<'a>,
}

pub struct MucSubjectMutation<'a> {
    pub stanza_id: Uuid,
    pub room_id: Uuid,
    pub actor_scope: &'a str,
    pub sender_jid: &'a str,
    pub nick: &'a str,
    pub subject: &'a str,
    pub stanza: &'a str,
    pub encrypted: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MucRetractionKind {
    Author,
    Moderator,
}

pub struct MucRetractionMutation<'a> {
    pub action_id: Uuid,
    pub room_id: Uuid,
    pub target_id: Uuid,
    pub expected_stanza: &'a str,
    pub actor_scope: &'a str,
    pub sender_jid: &'a str,
    pub nick: &'a str,
    pub tombstone: &'a str,
    pub action_stanza: &'a str,
    pub reason: Option<&'a str>,
    pub kind: MucRetractionKind,
    pub authority: MucActorAuthority<'a>,
    /// A local moderator's stream credential (0243); unused for an author.
    pub actor_credential: Option<&'a crate::cluster_muc::MucActorCredential>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MucRetractionOutcome {
    Applied,
    Conflict,
    Unauthorized,
    Stale,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone)]
struct MucAuthorizationTestPause {
    operation: &'static str,
    entered: std::sync::Arc<tokio::sync::Notify>,
    resume: std::sync::Arc<tokio::sync::Notify>,
}

#[cfg(any(test, feature = "test-support"))]
static MUC_AUTHORIZATION_TEST_PAUSE: std::sync::OnceLock<
    std::sync::Mutex<Option<MucAuthorizationTestPause>>,
> = std::sync::OnceLock::new();

#[cfg(any(test, feature = "test-support"))]
pub fn install_muc_authorization_test_pause(
    operation: &'static str,
) -> (
    std::sync::Arc<tokio::sync::Notify>,
    std::sync::Arc<tokio::sync::Notify>,
) {
    let entered = std::sync::Arc::new(tokio::sync::Notify::new());
    let resume = std::sync::Arc::new(tokio::sync::Notify::new());
    *MUC_AUTHORIZATION_TEST_PAUSE
        .get_or_init(|| std::sync::Mutex::new(None))
        .lock()
        .expect("MUC authorization test pause lock poisoned") = Some(MucAuthorizationTestPause {
        operation,
        entered: entered.clone(),
        resume: resume.clone(),
    });
    (entered, resume)
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) async fn maybe_pause_muc_authorization_for_test(operation: &'static str) {
    let hook = {
        let mut hook = MUC_AUTHORIZATION_TEST_PAUSE
            .get_or_init(|| std::sync::Mutex::new(None))
            .lock()
            .expect("MUC authorization test pause lock poisoned");
        if hook
            .as_ref()
            .is_some_and(|candidate| candidate.operation == operation)
        {
            hook.take()
        } else {
            None
        }
    };
    if let Some(hook) = hook {
        hook.entered.notify_one();
        hook.resume.notified().await;
    }
}

pub async fn get_or_create_muc_room(
    pool: &PgPool,
    localpart: &str,
    creator_id: Uuid,
    creator_full_jid: &str,
    creator_credential: Option<&crate::cluster_muc::MucActorCredential>,
) -> Result<(MucRoom, bool)> {
    let (room, created) = reserve_local_muc_room(
        pool,
        RandomMucIds.new_uuid(),
        localpart,
        creator_id,
        creator_full_jid,
        creator_credential,
    )
    .await?;
    Ok((muc_room_from_row(&room), created))
}

pub(crate) async fn reserve_local_muc_room(
    pool: &PgPool,
    room_id: Uuid,
    localpart: &str,
    creator_id: Uuid,
    creator_full_jid: &str,
    creator_credential: Option<&crate::cluster_muc::MucActorCredential>,
) -> Result<(sqlx::postgres::PgRow, bool)> {
    let creator_full_jid = northstar_xmpp_types::jid::canonicalize(creator_full_jid)?;
    let mut transaction = pool.begin().await?;
    // A local creator becomes the owner only for its own stream (0243).
    crate::cluster_muc::authorize_muc_actor(
        &mut transaction,
        room_id,
        &creator_full_jid,
        creator_credential,
    )
    .await?;
    let mut room_secret = vec![0_u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut room_secret);
    let inserted = reserve_room(
        &mut transaction,
        room_id,
        localpart,
        MucRoomCreator::Local(creator_id),
        &room_secret,
        &creator_full_jid,
    )
    .await?;
    let row = live_room_with_occupant_secret(&mut transaction, localpart, &room_secret).await?;
    transaction.commit().await?;
    Ok((row, inserted))
}

pub async fn get_or_create_federated_muc_room(
    pool: &PgPool,
    localpart: &str,
    creator_full_jid: &str,
    creator_credential: Option<&crate::cluster_muc::MucActorCredential>,
) -> Result<(MucRoom, bool)> {
    let (room, created) = reserve_federated_muc_room(
        pool,
        RandomMucIds.new_uuid(),
        localpart,
        creator_full_jid,
        creator_credential,
    )
    .await?;
    Ok((muc_room_from_row(&room), created))
}

pub(crate) async fn reserve_federated_muc_room(
    pool: &PgPool,
    room_id: Uuid,
    localpart: &str,
    creator_full_jid: &str,
    creator_credential: Option<&crate::cluster_muc::MucActorCredential>,
) -> Result<(sqlx::postgres::PgRow, bool)> {
    let creator = northstar_xmpp_types::jid::CanonicalJid::parse(creator_full_jid)?;
    anyhow::ensure!(
        creator.localpart().is_some(),
        "a federated MUC affiliation requires a user bare JID"
    );
    anyhow::ensure!(
        creator.resourcepart().is_some(),
        "a federated room creator requires a full JID"
    );
    let creator_full_jid = creator.to_string();
    let creator_bare_jid = creator.bare();
    let mut transaction = pool.begin().await?;
    // A federated creator becomes the owner only as the remote actor its
    // peer connection's credential proves (0248).
    crate::cluster_muc::authorize_muc_actor(
        &mut transaction,
        room_id,
        &creator_full_jid,
        creator_credential,
    )
    .await?;
    let mut room_secret = vec![0_u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut room_secret);
    let inserted = reserve_room(
        &mut transaction,
        room_id,
        localpart,
        MucRoomCreator::Federated(&creator_bare_jid),
        &room_secret,
        &creator_full_jid,
    )
    .await?;
    let row = live_room_with_occupant_secret(&mut transaction, localpart, &room_secret).await?;
    transaction.commit().await?;
    Ok((row, inserted))
}

enum MucRoomCreator<'a> {
    Local(Uuid),
    Federated(&'a str),
}

/// Reserve a room and its creator's owner affiliation through the room
/// reservation capability. The configuration lease is the server's fixed
/// window, applied by the database.
async fn reserve_room(
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
    localpart: &str,
    creator: MucRoomCreator<'_>,
    room_secret: &[u8],
    configuration_owner_full_jid: &str,
) -> Result<bool> {
    let (owner_id, owner_jid) = match creator {
        MucRoomCreator::Local(user_id) => (Some(user_id), None),
        MucRoomCreator::Federated(bare_jid) => (None, Some(bare_jid)),
    };
    let reserved: Option<bool> =
        sqlx::query_scalar("SELECT northstar_muc_room_reserve($1,$2,$3,$4,$5,$6)")
            .bind(room_id)
            .bind(localpart)
            .bind(owner_id)
            .bind(owner_jid)
            .bind(room_secret)
            .bind(configuration_owner_full_jid)
            .fetch_one(&mut **transaction)
            .await?;
    reserved.context("MUC room reservation arguments were rejected")
}

/// Read the live room, giving a legacy room without an occupant-id secret
/// the one generated for this request.
async fn live_room_with_occupant_secret(
    transaction: &mut Transaction<'_, Postgres>,
    localpart: &str,
    room_secret: &[u8],
) -> Result<sqlx::postgres::PgRow> {
    let row = sqlx::query(LIVE_MUC_ROOM)
        .bind(localpart)
        .fetch_one(&mut **transaction)
        .await?;
    if row
        .get::<Option<Vec<u8>>, _>("occupant_id_secret")
        .is_some()
    {
        return Ok(row);
    }
    set_legacy_occupant_secret(&mut **transaction, row.get::<Uuid, _>("id"), room_secret).await?;
    Ok(sqlx::query(LIVE_MUC_ROOM)
        .bind(localpart)
        .fetch_one(&mut **transaction)
        .await?)
}

async fn set_legacy_occupant_secret<'connection>(
    executor: impl sqlx::PgExecutor<'connection>,
    room_id: Uuid,
    room_secret: &[u8],
) -> Result<()> {
    let applied: Option<bool> =
        sqlx::query_scalar("SELECT northstar_muc_room_set_occupant_secret($1,$2)")
            .bind(room_id)
            .bind(room_secret)
            .fetch_one(executor)
            .await?;
    applied.context("MUC occupant-id secret arguments were rejected")?;
    Ok(())
}

pub(crate) const LIVE_MUC_ROOM: &str = "SELECT *, coalesce(configuration_expires_at <= clock_timestamp(), false) AS configuration_expired
    FROM muc_rooms WHERE localpart = $1 AND destroyed_at IS NULL";

pub(crate) async fn read_muc_room<'connection>(
    executor: impl sqlx::PgExecutor<'connection>,
    localpart: &str,
) -> Result<Option<MucRoomRead>> {
    let row = sqlx::query(LIVE_MUC_ROOM)
        .bind(localpart)
        .fetch_optional(executor)
        .await?;
    Ok(row.as_ref().map(muc_room_read_from_row))
}

pub(crate) fn muc_room_read_from_row(row: &sqlx::postgres::PgRow) -> MucRoomRead {
    MucRoomRead {
        room: muc_room_from_row(row).into(),
        occupant_id_secret_state: if row
            .get::<Option<Vec<u8>>, _>("occupant_id_secret")
            .is_some()
        {
            MucOccupantIdSecretState::Present
        } else {
            MucOccupantIdSecretState::AbsentLegacy
        },
        configuration_expired: row.get("configuration_expired"),
        owner_id: row.get("owner_id"),
    }
}

pub async fn muc_room(pool: &PgPool, localpart: &str) -> Result<Option<MucRoom>> {
    Ok(load_muc_room_for_command(pool, localpart)
        .await?
        .as_ref()
        .map(muc_room_from_row))
}

pub(crate) async fn load_muc_room_for_command(
    pool: &PgPool,
    localpart: &str,
) -> Result<Option<sqlx::postgres::PgRow>> {
    let mut row = sqlx::query(LIVE_MUC_ROOM)
        .bind(localpart)
        .fetch_optional(pool)
        .await?;
    if let Some(existing) = row.as_ref() {
        if existing
            .get::<Option<Vec<u8>>, _>("occupant_id_secret")
            .is_none()
        {
            let mut room_secret = vec![0_u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut room_secret);
            set_legacy_occupant_secret(pool, existing.get::<Uuid, _>("id"), &room_secret).await?;
            row = sqlx::query(LIVE_MUC_ROOM)
                .bind(localpart)
                .fetch_optional(pool)
                .await?;
        }
    }
    Ok(row)
}

#[derive(Clone, Debug)]
pub struct MucDiscoPage {
    pub rooms: Vec<MucRoom>,
    pub total: i64,
    pub first_index: i64,
}

/// Page public rooms in one stable snapshot. `before == Some(None)` is the
/// XEP-0059 empty-before request for the final page.
pub async fn public_muc_room_page(
    pool: &PgPool,
    after: Option<&str>,
    before: Option<Option<&str>>,
    max: i64,
) -> Result<Option<MucDiscoPage>> {
    anyhow::ensure!(
        after.is_none() || before.is_none(),
        "ambiguous MUC RSM page"
    );
    let mut transaction = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *transaction)
        .await?;
    if let Some(cursor) = after.or(before.flatten()) {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM muc_rooms
              WHERE destroyed_at IS NULL AND public
                AND configuration_state = 'active' AND localpart = $1)",
        )
        .bind(cursor)
        .fetch_one(&mut *transaction)
        .await?;
        if !exists {
            transaction.rollback().await?;
            return Ok(None);
        }
    }
    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM muc_rooms
          WHERE destroyed_at IS NULL AND public AND configuration_state = 'active'",
    )
    .fetch_one(&mut *transaction)
    .await?;
    let max = max.clamp(0, 100);
    let rows = if let Some(after) = after {
        sqlx::query(
            "SELECT * FROM muc_rooms
             WHERE destroyed_at IS NULL AND public
               AND configuration_state = 'active' AND localpart > $1
             ORDER BY localpart ASC LIMIT $2",
        )
        .bind(after)
        .bind(max + 1)
        .fetch_all(&mut *transaction)
        .await?
    } else if let Some(before) = before {
        sqlx::query(
            "SELECT * FROM muc_rooms WHERE destroyed_at IS NULL
               AND public AND configuration_state = 'active'
               AND ($1::text IS NULL OR localpart < $1)
             ORDER BY localpart DESC LIMIT $2",
        )
        .bind(before)
        .bind(max + 1)
        .fetch_all(&mut *transaction)
        .await?
    } else {
        sqlx::query(
            "SELECT * FROM muc_rooms
             WHERE destroyed_at IS NULL AND public AND configuration_state = 'active'
             ORDER BY localpart ASC LIMIT $1",
        )
        .bind(max + 1)
        .fetch_all(&mut *transaction)
        .await?
    };
    let mut rooms = rows.iter().map(muc_room_from_row).collect::<Vec<_>>();
    if rooms.len() > max as usize {
        rooms.truncate(max as usize);
    }
    if before.is_some() {
        rooms.reverse();
    }
    let first_index = if let Some(first) = rooms.first() {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM muc_rooms
             WHERE destroyed_at IS NULL AND public
               AND configuration_state = 'active' AND localpart < $1",
        )
        .bind(&first.localpart)
        .fetch_one(&mut *transaction)
        .await?
    } else {
        0
    };
    transaction.commit().await?;
    Ok(Some(MucDiscoPage {
        rooms,
        total,
        first_index,
    }))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MucRegistrationOutcome {
    Registered { affiliation_changed: bool },
    Conflict,
    Outcast,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DurableMucInviteOutcome {
    Stored {
        id: Uuid,
        affiliation_changed: bool,
        live_claim_id: Option<Uuid>,
    },
    Replay {
        id: Uuid,
    },
    QuotaExceeded,
    RecipientUnavailable,
    Outcast,
    AuthorityRejected,
    Stale,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FederatedMucInviteAffiliationOutcome {
    Stored,
    Replay,
    Rejected,
    Stale,
}

/// Admit one room discussion stanza.  With an XEP-0359 origin-id, the room,
/// canonical actor scope and exact origin-id form an idempotency key.  The
/// SHA-256 value is only an index accelerator: a conflicting row is always
/// compared byte-for-byte before it is accepted as a replay.
pub async fn admit_muc_discussion(
    pool: &PgPool,
    message: MucDiscussion<'_>,
) -> Result<MucDiscussionAdmission> {
    admit_muc_discussion_inner(pool, message, None).await
}

/// Project only this bound request into the unchanged SQL transaction. No
/// independent borrowed command can be paired with its COMMIT observation.
pub async fn admit_muc_discussion_observed(
    pool: &PgPool,
    request: &northstar_room_application::discussion::Request,
) -> Result<MucDiscussionAdmission> {
    admit_muc_discussion_inner(
        pool,
        super::room::discussion_to_db(request.command()),
        Some(request),
    )
    .await
}

pub struct MucConfigUpdate<'a> {
    pub title: Option<&'a str>,
    pub description: Option<&'a str>,
    pub persistent: bool,
    pub members_only: bool,
    pub public: bool,
    pub moderated: bool,
    pub non_anonymous: bool,
    pub max_occupants: i32,
    pub password_hash: Option<&'a str>,
    pub allow_subject_change: bool,
    pub allow_invites: bool,
    pub allow_private_messages: bool,
    pub logging_enabled: bool,
    pub allow_registration: bool,
}

pub async fn update_muc_config(
    pool: &PgPool,
    room_id: Uuid,
    actor_full_jid: &str,
    config: MucConfigUpdate<'_>,
    actor_credential: Option<&crate::cluster_muc::MucActorCredential>,
) -> Result<MucConfigurationOutcome> {
    let actor_full_jid = northstar_xmpp_types::jid::canonicalize(actor_full_jid)?;
    let mut transaction = pool.begin().await?;
    crate::cluster_muc::authorize_muc_actor(
        &mut transaction,
        room_id,
        &actor_full_jid,
        actor_credential,
    )
    .await?;
    let updated: Option<bool> = sqlx::query_scalar(
        "SELECT northstar_muc_room_configure($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)",
    )
    .bind(room_id)
    .bind(config.title)
    .bind(config.persistent)
    .bind(config.members_only)
    .bind(config.public)
    .bind(config.moderated)
    .bind(config.non_anonymous)
    .bind(config.max_occupants.clamp(2, 1000))
    .bind(config.password_hash)
    .bind(config.description)
    .bind(config.allow_subject_change)
    .bind(config.allow_invites)
    .bind(config.allow_private_messages)
    .bind(config.logging_enabled)
    .bind(config.allow_registration)
    .bind(&actor_full_jid)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    if updated == Some(true) {
        return Ok(MucConfigurationOutcome::Applied);
    }
    let state = sqlx::query(
        "SELECT configuration_state, configuration_owner_jid,
                configuration_expires_at <= clock_timestamp() AS expired
           FROM muc_rooms WHERE id = $1",
    )
    .bind(room_id)
    .fetch_optional(pool)
    .await?;
    Ok(match state {
        None => MucConfigurationOutcome::Missing,
        Some(row) if row.get::<String, _>("configuration_state") == "locked" => {
            if row.get::<bool, _>("expired") {
                MucConfigurationOutcome::Expired
            } else {
                MucConfigurationOutcome::LockedByAnother
            }
        }
        Some(_) => MucConfigurationOutcome::Missing,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MucConfigurationOutcome {
    Applied,
    LockedByAnother,
    Expired,
    Missing,
}

/// Cancel the initial configuration session.  The predicate makes retries
/// harmless and prevents a stale session from deleting an active room.
pub async fn cancel_locked_muc_room(
    pool: &PgPool,
    room_id: Uuid,
    actor_full_jid: &str,
    actor_credential: Option<&crate::cluster_muc::MucActorCredential>,
) -> Result<Option<CommittedRoomRetirement>> {
    cancel_locked_muc_room_with_id(
        pool,
        room_id,
        actor_full_jid,
        RandomMucIds.new_uuid(),
        actor_credential,
    )
    .await
}

pub(crate) async fn cancel_locked_muc_room_with_id(
    pool: &PgPool,
    room_id: Uuid,
    actor_full_jid: &str,
    operation_id: Uuid,
    actor_credential: Option<&crate::cluster_muc::MucActorCredential>,
) -> Result<Option<CommittedRoomRetirement>> {
    let actor_full_jid = northstar_xmpp_types::jid::canonicalize(actor_full_jid)?;
    let mut tx = pool.begin().await?;
    crate::cluster_muc::authorize_muc_actor(&mut tx, room_id, &actor_full_jid, actor_credential)
        .await?;
    let matched = sqlx::query("SELECT id FROM northstar_muc_room_lock_configuration_owner($1,$2)")
        .bind(room_id)
        .bind(&actor_full_jid)
        .fetch_optional(&mut *tx)
        .await?
        .is_some();
    if !matched {
        tx.rollback().await?;
        return Ok(None);
    }
    let changed = super::cluster_muc::system_tombstone_cluster_muc_room_in_tx(
        &mut tx,
        operation_id,
        room_id,
        "destroy",
        &serde_json::json!({
            "lifecycle":"owner_cancelled_locked_room",
            "configuration_owner_jid":actor_full_jid,
        }),
        "initial room configuration was cancelled",
    )
    .await?;
    tx.commit().await?;
    Ok(changed)
}

/// Delete an abandoned initial configuration lease.  This is deliberately
/// conditional so concurrent acceptance wins cleanly over timeout cleanup.
pub async fn delete_expired_locked_muc_room(
    pool: &PgPool,
    room_id: Uuid,
) -> Result<Option<CommittedRoomRetirement>> {
    expire_locked_muc_room_with_id(pool, room_id, RandomMucIds.new_uuid()).await
}

pub(crate) async fn expire_locked_muc_room_with_id(
    pool: &PgPool,
    room_id: Uuid,
    operation_id: Uuid,
) -> Result<Option<CommittedRoomRetirement>> {
    let mut tx = pool.begin().await?;
    let matched = sqlx::query("SELECT id FROM northstar_muc_room_lock_expired_configuration($1)")
        .bind(room_id)
        .fetch_optional(&mut *tx)
        .await?
        .is_some();
    if !matched {
        tx.rollback().await?;
        return Ok(None);
    }
    let changed = super::cluster_muc::system_tombstone_cluster_muc_room_in_tx(
        &mut tx,
        operation_id,
        room_id,
        "locked_expiry",
        &serde_json::json!({"lifecycle":"locked_room_lease_expired","clock":"postgresql"}),
        "initial room configuration lease expired",
    )
    .await?;
    tx.commit().await?;
    Ok(changed)
}

/// Claim and remove a bounded batch of abandoned initial room leases.  Row
/// locking lets every application node run this worker without duplicate
/// destruction notifications or unbounded scans.
pub async fn delete_expired_locked_muc_rooms(
    pool: &PgPool,
    limit: i64,
) -> Result<Vec<CommittedRoomRetirement>> {
    expire_locked_muc_rooms_with_ids(pool, limit, &MucTimeSources::default()).await
}

pub(crate) async fn expire_locked_muc_rooms_with_ids(
    pool: &PgPool,
    limit: i64,
    time_sources: &MucTimeSources,
) -> Result<Vec<CommittedRoomRetirement>> {
    let mut tx = pool.begin().await?;
    let rows = sqlx::query("SELECT id FROM northstar_muc_room_lock_expired_configurations($1)")
        .bind(limit.clamp(1, 100))
        .fetch_all(&mut *tx)
        .await?;
    let mut destroyed = Vec::with_capacity(rows.len());
    super::cluster_muc::lock_room_event_capacity(
        &mut tx,
        &rows.iter().map(|row| row.get("id")).collect::<Vec<Uuid>>(),
        None,
    )
    .await?;
    for row in rows {
        let room_id: Uuid = row.get("id");
        if let Some(retirement) = super::cluster_muc::system_tombstone_cluster_muc_room_in_tx(
            &mut tx,
            time_sources.new_uuid(),
            room_id,
            "locked_expiry",
            &serde_json::json!({"lifecycle":"locked_room_lease_expired","clock":"postgresql"}),
            "initial room configuration lease expired",
        )
        .await?
        {
            destroyed.push(retirement);
        }
    }
    tx.commit().await?;
    Ok(destroyed)
}

pub async fn delete_temporary_muc_room(
    pool: &PgPool,
    room: MucRoomIncarnation,
    expected_config_version: Option<i64>,
) -> Result<Option<CommittedRoomRetirement>> {
    delete_temporary_muc_room_with_id(pool, room, expected_config_version, RandomMucIds.new_uuid())
        .await
}

pub(crate) async fn delete_temporary_muc_room_with_id(
    pool: &PgPool,
    room: MucRoomIncarnation,
    expected_config_version: Option<i64>,
    operation_id: Uuid,
) -> Result<Option<CommittedRoomRetirement>> {
    let mut tx = pool.begin().await?;
    let locked = sqlx::query("SELECT id FROM northstar_muc_room_lock_temporary($1,$2,$3)")
        .bind(room.room_id)
        .bind(room.room_epoch)
        .bind(expected_config_version)
        .fetch_optional(&mut *tx)
        .await?
        .is_some();
    if !locked {
        tx.rollback().await?;
        return Ok(None);
    }
    lifecycle_effects::lock_temporary_room_occupancies(&mut tx, room).await?;
    super::cluster_muc::expire_due_in_room(&mut tx, room.room_id).await?;
    let occupied: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM cluster_muc_occupancies
          WHERE room_id=$1 AND room_epoch=$2 AND state IN ('active','suspended')
            AND lease_until>clock_timestamp())",
    )
    .bind(room.room_id)
    .bind(room.room_epoch)
    .fetch_one(&mut *tx)
    .await?;
    if occupied {
        tx.rollback().await?;
        return Ok(None);
    }
    let retirement = super::cluster_muc::system_tombstone_cluster_muc_room_in_tx(
        &mut tx,
        operation_id,
        room.room_id,
        "destroy",
        &serde_json::json!({"lifecycle":"temporary_room_empty"}),
        "temporary room became empty",
    )
    .await?;
    tx.commit().await?;
    Ok(retirement)
}

fn muc_room_from_row(row: &sqlx::postgres::PgRow) -> MucRoom {
    MucRoom {
        id: row.get("id"),
        room_epoch: row.get("room_epoch"),
        config_version: row.get("config_version"),
        localpart: row.get("localpart"),
        title: row.get("title"),
        description: row.get("description"),
        persistent: row.get("persistent"),
        members_only: row.get("members_only"),
        public: row.get("public"),
        moderated: row.get("moderated"),
        non_anonymous: row.get("non_anonymous"),
        max_occupants: row.get("max_occupants"),
        subject: row.get("subject"),
        subject_changed_at: row.get("subject_changed_at"),
        allow_subject_change: row.get("allow_subject_change"),
        allow_invites: row.get("allow_invites"),
        allow_private_messages: row.get("allow_private_messages"),
        logging_enabled: row.get("logging_enabled"),
        allow_registration: row.get("allow_registration"),
        password_hash: row.get("password_hash"),
        occupant_id_secret: row
            .get::<Option<Vec<u8>>, _>("occupant_id_secret")
            .unwrap_or_default(),
        configuration_owner_jid: row.get("configuration_owner_jid"),
        configuration_expires_at: row.get("configuration_expires_at"),
    }
}

#[cfg(any(test, feature = "test-support"))]
pub use northstar_room_application::muc_service::{
    hash_room_password as hash_muc_password, verify_room_password as verify_muc_password,
};

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MucAffiliationOutcome {
    Applied,
    LastOwner,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub enum MucAffiliationTarget {
    LocalUsername(String),
    FederatedBareJid(String),
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct MucAffiliationChange {
    pub target: MucAffiliationTarget,
    pub affiliation: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MucAffiliationBatchOutcome {
    Applied,
    DuplicateTarget,
    LastOwner,
    MissingTarget,
    /// Cluster-only fail-closed result: the exact live actor lost authority.
    Unauthorized,
    /// Cluster-only fail-closed result: a room or actor fence was superseded.
    Stale,
    /// Cluster-only fail-closed result: a tombstoned room cannot be mutated.
    Destroyed,
}

#[cfg(any(test, feature = "test-support"))]
pub async fn set_muc_affiliation(
    pool: &PgPool,
    room_id: Uuid,
    username: &str,
    affiliation: &str,
    actor: MucActorProof<'_>,
) -> Result<MucAffiliationOutcome> {
    anyhow::ensure!(
        matches!(
            affiliation,
            "owner" | "admin" | "member" | "outcast" | "none"
        ),
        "invalid local MUC affiliation"
    );
    let mut transaction = pool.begin().await?;
    crate::cluster_muc::authorize_muc_actor(
        &mut transaction,
        room_id,
        actor.full_jid,
        actor.credential,
    )
    .await?;
    lock_muc_affiliation_namespace(&mut transaction, room_id).await?;
    let user_id: Option<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE username=$1")
        .bind(username)
        .fetch_optional(&mut *transaction)
        .await?;
    let Some(user_id) = user_id else {
        transaction.rollback().await?;
        return Ok(MucAffiliationOutcome::Applied);
    };
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::TEXT, 17))")
        .bind(format!("{room_id}:{user_id}"))
        .execute(&mut *transaction)
        .await?;
    let current: Option<String> = sqlx::query_scalar(
        "SELECT affiliation FROM muc_affiliations WHERE room_id=$1 AND user_id=$2 FOR UPDATE",
    )
    .bind(room_id)
    .bind(user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    if current.as_deref() == Some("owner") && affiliation != "owner" {
        let owners: i64 = sqlx::query_scalar(
            "SELECT (SELECT COUNT(*) FROM muc_affiliations
                      WHERE room_id=$1 AND affiliation='owner')
                  + (SELECT COUNT(*) FROM muc_external_affiliations
                      WHERE room_id=$1 AND affiliation='owner')",
        )
        .bind(room_id)
        .fetch_one(&mut *transaction)
        .await?;
        if owners <= 1 {
            transaction.rollback().await?;
            return Ok(MucAffiliationOutcome::LastOwner);
        }
    }
    if affiliation == "none" {
        sqlx::query("DELETE FROM muc_affiliations WHERE room_id=$1 AND user_id=$2")
            .bind(room_id)
            .bind(user_id)
            .execute(&mut *transaction)
            .await?;
    } else {
        sqlx::query(
            "INSERT INTO muc_affiliations (room_id, user_id, affiliation, updated_at)
             VALUES ($1, $2, $3, NOW())
             ON CONFLICT (room_id, user_id) DO UPDATE SET
               affiliation = EXCLUDED.affiliation,
               reserved_nick = CASE WHEN EXCLUDED.affiliation='outcast'
                                    THEN NULL ELSE muc_affiliations.reserved_nick END,
               reserved_nick_key = CASE WHEN EXCLUDED.affiliation='outcast'
                                        THEN NULL ELSE muc_affiliations.reserved_nick_key END,
               updated_at = NOW()",
        )
        .bind(room_id)
        .bind(user_id)
        .bind(affiliation)
        .execute(&mut *transaction)
        .await?;
    }
    transaction.commit().await?;
    Ok(MucAffiliationOutcome::Applied)
}

#[cfg(any(test, feature = "test-support"))]
pub async fn set_federated_muc_affiliation(
    pool: &PgPool,
    room_id: Uuid,
    bare_jid: &str,
    affiliation: &str,
    actor: MucActorProof<'_>,
) -> Result<MucAffiliationOutcome> {
    anyhow::ensure!(
        matches!(
            affiliation,
            "owner" | "admin" | "member" | "outcast" | "none"
        ),
        "invalid federated MUC affiliation"
    );
    let jid = northstar_xmpp_types::jid::CanonicalJid::parse_bare(bare_jid)?;
    anyhow::ensure!(
        jid.localpart().is_some(),
        "a federated MUC affiliation requires a user bare JID"
    );
    let jid = jid.to_string();
    let mut transaction = pool.begin().await?;
    crate::cluster_muc::authorize_muc_actor(
        &mut transaction,
        room_id,
        actor.full_jid,
        actor.credential,
    )
    .await?;
    lock_muc_affiliation_namespace(&mut transaction, room_id).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::TEXT, 17))")
        .bind(format!("{room_id}:{jid}"))
        .execute(&mut *transaction)
        .await?;
    let current: Option<String> = sqlx::query_scalar(
        "SELECT affiliation FROM muc_external_affiliations
          WHERE room_id=$1 AND jid=$2 FOR UPDATE",
    )
    .bind(room_id)
    .bind(&jid)
    .fetch_optional(&mut *transaction)
    .await?;
    if current.as_deref() == Some("owner") && affiliation != "owner" {
        let owners: i64 = sqlx::query_scalar(
            "SELECT (SELECT COUNT(*) FROM muc_affiliations
                      WHERE room_id=$1 AND affiliation='owner')
                  + (SELECT COUNT(*) FROM muc_external_affiliations
                      WHERE room_id=$1 AND affiliation='owner')",
        )
        .bind(room_id)
        .fetch_one(&mut *transaction)
        .await?;
        if owners <= 1 {
            transaction.rollback().await?;
            return Ok(MucAffiliationOutcome::LastOwner);
        }
    }
    if affiliation == "none" {
        sqlx::query("DELETE FROM muc_external_affiliations WHERE room_id = $1 AND jid = $2")
            .bind(room_id)
            .bind(&jid)
            .execute(&mut *transaction)
            .await?;
    } else {
        sqlx::query(
            "INSERT INTO muc_external_affiliations (room_id, jid, affiliation, updated_at)
             VALUES ($1, $2,$3,NOW())
             ON CONFLICT (room_id, jid) DO UPDATE SET
               affiliation = EXCLUDED.affiliation,
               reserved_nick = CASE WHEN EXCLUDED.affiliation='outcast'
                                    THEN NULL ELSE muc_external_affiliations.reserved_nick END,
               reserved_nick_key = CASE WHEN EXCLUDED.affiliation='outcast'
                                        THEN NULL ELSE muc_external_affiliations.reserved_nick_key END,
               updated_at = NOW()",
        )
        .bind(room_id)
        .bind(&jid)
        .bind(affiliation)
        .execute(&mut *transaction)
        .await?;
    }
    transaction.commit().await?;
    Ok(MucAffiliationOutcome::Applied)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MucAdminRoleEntry {
    pub nick: String,
    pub role: String,
    pub bare_jid: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MucAdminRoleList {
    pub requester_role: String,
    pub non_anonymous: bool,
    /// Populated only in clustered mode, where PostgreSQL is live-occupancy
    /// authority. In single-node mode the caller reads the in-memory registry
    /// while retaining the same process-wide room mutation guard.
    pub entries: Vec<MucAdminRoleEntry>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MucAdminAffiliationEntry {
    pub bare_jid: String,
    pub affiliation: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MucAdminSnapshot<T> {
    Authorized(T),
    Unauthorized,
    Stale,
}

/// Production source of this module: the file itself followed by each
/// production child module file, so source-contract tests keep reading the
/// whole module after code moves between them. The children are listed in
/// the order their code had in the former single file, because some
/// contracts split the source on a marker that occurs in more than one child.
/// `module_source_lists_every_child_module` keeps this list in step with the
/// non-test `mod` declarations above.
#[cfg(any(test, feature = "test-support"))]
pub const MODULE_SOURCE: &[(&str, &str)] = &[
    ("muc", include_str!("muc.rs")),
    ("history", include_str!("muc/history.rs")),
    ("membership", include_str!("muc/membership.rs")),
    ("admin", include_str!("muc/admin.rs")),
    (
        "lifecycle_effects",
        include_str!("muc/lifecycle_effects.rs"),
    ),
    ("nick_conflict", include_str!("muc/nick_conflict.rs")),
    (
        "affiliation_capabilities",
        include_str!("muc/affiliation_capabilities.rs"),
    ),
];

#[cfg(any(test, feature = "test-support"))]
pub fn module_source() -> String {
    MODULE_SOURCE
        .iter()
        .map(|(_, text)| *text)
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod module_source_tests;
