//! Validate and authorize room history operations and persist discussion, subject, and retraction transactions.

use super::*;
use northstar_room_application::muc_service::{DiscussionCommit, LiveAudience};
use northstar_xmpp_types::{prepare_domainpart, CanonicalJid};
use std::borrow::Cow;

mod actor_addresses;
mod live_audience;

use self::actor_addresses::{parse_history_actor, parse_history_sender, HistoryActorAddresses};

pub fn canonical_history_actor(actor_scope: &str) -> Result<String> {
    Ok(parse_history_actor(actor_scope)?.to_string())
}

pub fn canonical_history_sender(sender_jid: &str) -> Result<String> {
    Ok(parse_history_sender(sender_jid)?.to_string())
}

pub fn validate_history_payload(nick: &str, stanza: &str) -> Result<()> {
    validate_history_payload_size(nick, stanza.len())
}

fn validate_history_payload_size(nick: &str, stanza_bytes: usize) -> Result<()> {
    anyhow::ensure!(
        !nick.is_empty() && nick.len() <= MAX_MUC_NICK_BYTES,
        "MUC history nickname must contain 1 to 128 bytes"
    );
    anyhow::ensure!(
        (1..=MAX_HISTORY_STANZA_BYTES).contains(&stanza_bytes),
        "MUC history stanza must contain 1 to 1048576 bytes"
    );
    Ok(())
}

pub fn validate_origin_id(origin_id: &str) -> Result<()> {
    anyhow::ensure!(
        !origin_id.is_empty() && origin_id.len() <= MAX_ORIGIN_ID_BYTES,
        "MUC origin-id must contain 1 to 128 bytes"
    );
    anyhow::ensure!(
        !origin_id.chars().any(char::is_control),
        "MUC origin-id must not contain control characters"
    );
    Ok(())
}

pub fn muc_origin_digest(actor_scope: &str, origin_id: &str) -> Vec<u8> {
    let mut digest = Sha256::new();
    digest.update(b"northstar:muc-origin-id:v1\0");
    digest.update((actor_scope.len() as u32).to_be_bytes());
    digest.update(actor_scope.as_bytes());
    digest.update((origin_id.len() as u32).to_be_bytes());
    digest.update(origin_id.as_bytes());
    digest.finalize().to_vec()
}

#[derive(Clone, Debug)]
pub struct LockedMucActor {
    pub role: String,
    pub affiliation: String,
    logging_enabled: bool,
    allow_subject_change: bool,
}

#[derive(Clone, Debug)]
pub enum MucAuthorityCheck {
    Authorized(LockedMucActor),
    Unauthorized,
    Stale,
}

/// Acquire the room-scoped affiliation namespace.
///
/// Archive writers take the archive relation fence first. Callers take this
/// namespace before locking `muc_rooms` and, whenever both exact
/// occupancy and affiliation rows are needed, lock occupancy before
/// affiliation. They must never acquire this lock after a room, occupancy or
/// affiliation row. Cluster writers intentionally do not use namespace 29 and
/// follow room -> occupancy -> affiliation, so they cannot form a reverse edge.
pub async fn lock_muc_affiliation_namespace(
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::TEXT, 29))")
        .bind(room_id.to_string())
        .execute(&mut **transaction)
        .await?;
    Ok(())
}

/// Establish the linearization point for a MUC operation.
///
/// The local account fence precedes advisory namespace 29 and the room row. Legacy
/// affiliation writers already use that order (and may then lock affiliation
/// rows), while clustered writers begin with the room row and then take exact
/// occupancy before affiliation. Keeping one order prevents a room-row ->
/// advisory / advisory -> room-row deadlock cycle and also makes a missing
/// affiliation row safe: a concurrent insert/delete cannot slip between the
/// authorization check and the durable projection.
pub async fn lock_muc_actor_authority(
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
    authority: &MucActorAuthority<'_>,
) -> Result<MucAuthorityCheck> {
    lock_muc_actor_authority_with_addresses(transaction, room_id, authority, None).await
}

async fn lock_muc_actor_authority_with_addresses(
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
    authority: &MucActorAuthority<'_>,
    addresses: Option<&HistoryActorAddresses>,
) -> Result<MucAuthorityCheck> {
    if authority.cluster_target.as_ref().is_some_and(|target| {
        target.room_id != room_id
            || target.room_epoch != authority.expected_room_epoch
            || target.occupant_incarnation != authority.occupant_incarnation
            || target.connection_uuid != authority.connection_uuid
            || target.full_jid != authority.full_jid
            || target.nick != authority.nick
    }) {
        return Ok(MucAuthorityCheck::Stale);
    }
    // Callers supplying addresses have compared their exact spellings with the authority.
    // History also accepts a canonical bare sender and checks nickname length only.
    let parsed;
    let addresses = match addresses {
        Some(addresses) => addresses,
        None => {
            parsed = HistoryActorAddresses::parse(authority.actor_scope, authority.full_jid)?;
            &parsed
        }
    };
    let actor = &addresses.actor;
    if addresses.sender.to_bare() != *actor
        || authority.nick.is_empty()
        || authority.nick.len() > MAX_MUC_NICK_BYTES
        || !matches!(
            authority.expected_role,
            "moderator" | "participant" | "visitor"
        )
        || !matches!(
            authority.expected_affiliation,
            "owner" | "admin" | "member" | "outcast" | "none"
        )
    {
        return Ok(MucAuthorityCheck::Unauthorized);
    }

    if let MucActorPrincipal::Local {
        user_id,
        local_domain,
    } = &authority.principal
    {
        let local_domain = prepare_domainpart(local_domain)?;
        if actor.domainpart() != local_domain
            || !crate::accounts::lock_enabled_user_name(
                transaction,
                *user_id,
                actor.localpart().unwrap_or_default(),
            )
            .await?
        {
            return Ok(MucAuthorityCheck::Unauthorized);
        }
    }
    lock_muc_affiliation_namespace(transaction, room_id).await?;
    #[cfg(any(test, feature = "test-support"))]
    maybe_pause_muc_authorization_for_test("discussion_after_advisory").await;
    let room = sqlx::query(
        "SELECT room_epoch,members_only,destroyed_at,configuration_state,
                logging_enabled,allow_subject_change
           FROM northstar_muc_room_lock_authority($1)",
    )
    .bind(room_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(room) = room else {
        return Ok(MucAuthorityCheck::Stale);
    };
    if room
        .get::<Option<DateTime<Utc>>, _>("destroyed_at")
        .is_some()
        || room.get::<String, _>("configuration_state") != "active"
        || room.get::<Uuid, _>("room_epoch") != authority.expected_room_epoch
    {
        return Ok(MucAuthorityCheck::Stale);
    }

    // Cluster writers lock room -> actor occupancy -> affiliation.  Follow
    // that order here as well; otherwise a demotion could hold the occupancy
    // row while waiting for the affiliation row that admission already held.
    let cluster_occupancy = if let Some(target) = authority.cluster_target.as_ref() {
        let row = crate::cluster_muc::occupancy_authority::lock_exact_occupancy(
            transaction,
            target,
            crate::cluster_muc::occupancy_authority::ExactLock::ACTIVE,
        )
        .await?;
        let Some(row) = row else {
            return Ok(MucAuthorityCheck::Unauthorized);
        };
        Some(row)
    } else {
        None
    };

    let (current_affiliation, principal_matches) = match &authority.principal {
        MucActorPrincipal::Local { user_id, .. } => {
            let affiliation: Option<String> = crate::muc::lock_affiliation(
                transaction,
                room_id,
                crate::muc::AffiliationPrincipal::Local(*user_id),
                crate::muc::AffiliationLock::Exclusive,
            )
            .await?;
            (affiliation.unwrap_or_else(|| "none".to_owned()), true)
        }
        MucActorPrincipal::Federated {
            bare_jid,
            authenticated_domain,
        } => {
            let principal = if *bare_jid == authority.actor_scope {
                Cow::Borrowed(actor)
            } else {
                // Preserve the parse error or affiliation lookup for a mismatched principal.
                Cow::Owned(CanonicalJid::parse_bare(bare_jid)?)
            };
            let authenticated_domain = prepare_domainpart(authenticated_domain)?;
            let principal_matches = *bare_jid == authority.actor_scope
                && principal.domainpart() == authenticated_domain;
            let principal = principal.to_string();
            let affiliation = crate::muc::lock_affiliation(
                transaction,
                room_id,
                crate::muc::AffiliationPrincipal::Federated(&principal),
                crate::muc::AffiliationLock::Exclusive,
            )
            .await?;
            (
                affiliation.unwrap_or_else(|| "none".to_owned()),
                principal_matches,
            )
        }
    };
    if !principal_matches
        || current_affiliation != authority.expected_affiliation
        || current_affiliation == "outcast"
        || (room.get::<bool, _>("members_only") && current_affiliation == "none")
    {
        return Ok(MucAuthorityCheck::Unauthorized);
    }

    if let Some(row) = cluster_occupancy {
        let occupancy_principal_matches = match &authority.principal {
            MucActorPrincipal::Local { user_id, .. } => {
                row.get::<String, _>("identity_kind") == "local"
                    && row.get::<Option<Uuid>, _>("local_user_id") == Some(*user_id)
                    && row.get::<String, _>("bare_jid") == authority.actor_scope
                    && row
                        .get::<Option<String>, _>("authenticated_domain")
                        .is_none()
            }
            MucActorPrincipal::Federated {
                bare_jid,
                authenticated_domain,
            } => {
                row.get::<String, _>("identity_kind") == "federated"
                    && row.get::<Option<Uuid>, _>("local_user_id").is_none()
                    && row.get::<String, _>("bare_jid") == *bare_jid
                    && row
                        .get::<Option<String>, _>("authenticated_domain")
                        .as_deref()
                        == Some(*authenticated_domain)
            }
        };
        if !occupancy_principal_matches
            || row.get::<String, _>("bare_jid") != authority.actor_scope
            || row.get::<String, _>("full_jid") != authority.full_jid
            || row.get::<String, _>("nick") != authority.nick
            || row.get::<String, _>("role") != authority.expected_role
            || row.get::<String, _>("affiliation") != current_affiliation
        {
            return Ok(MucAuthorityCheck::Unauthorized);
        }
    }

    Ok(MucAuthorityCheck::Authorized(LockedMucActor {
        role: authority.expected_role.to_owned(),
        affiliation: current_affiliation,
        logging_enabled: room.get("logging_enabled"),
        allow_subject_change: room.get("allow_subject_change"),
    }))
}

async fn commit_muc_discussion(
    transaction: Transaction<'_, Postgres>,
    request: Option<&northstar_room_application::discussion::Request>,
    outcome: MucDiscussionAdmission,
    audience: Option<LiveAudience>,
) -> Result<DiscussionCommit> {
    if let Some(request) = request {
        use northstar_room_application::discussion::{commit_observed_with_audience, CommitError};
        commit_observed_with_audience(transaction.commit(), request, outcome, audience.clone())
            .await
            .map_err(|error| match error {
                CommitError::Observation(error) => anyhow::Error::from(error),
                CommitError::Commit(error) => anyhow::Error::from(error),
            })?;
    } else {
        transaction.commit().await?;
    }
    Ok(DiscussionCommit { outcome, audience })
}

pub async fn admit_muc_discussion_inner(
    pool: &PgPool,
    message: MucDiscussion<'_>,
    request: Option<&northstar_room_application::discussion::Request>,
) -> Result<MucDiscussionAdmission> {
    Ok(admit_muc_discussion_live(pool, message, request)
        .await?
        .outcome)
}

pub(crate) async fn admit_muc_discussion_live(
    pool: &PgPool,
    message: MucDiscussion<'_>,
    request: Option<&northstar_room_application::discussion::Request>,
) -> Result<DiscussionCommit> {
    let addresses = HistoryActorAddresses::parse(message.actor_scope, message.sender_jid)?;
    let actor_scope = addresses.actor.to_string();
    let sender_jid = addresses.sender.to_string();
    if message.unarchived_stanza_bytes.is_none() {
        validate_history_payload(message.nick, message.stanza)?;
    }
    let mut transaction = pool.begin().await?;
    #[cfg(any(test, feature = "test-support"))]
    maybe_pause_muc_authorization_for_test("discussion").await;
    if message.authority.actor_scope != actor_scope
        || message.authority.full_jid != sender_jid
        || message.authority.nick != message.nick
    {
        transaction.rollback().await?;
        return Ok(DiscussionCommit {
            outcome: MucDiscussionAdmission::Unauthorized,
            audience: None,
        });
    }
    if message.archive_eligible {
        sqlx::query(LOCK_MUC_ARCHIVE_WRITER)
            .execute(&mut *transaction)
            .await?;
    }
    let authority = lock_muc_actor_authority_with_addresses(
        &mut transaction,
        message.room_id,
        &message.authority,
        Some(&addresses),
    )
    .await?;
    let archived = match authority {
        MucAuthorityCheck::Authorized(actor) if actor.role != "visitor" => {
            message.archive_eligible && actor.logging_enabled
        }
        MucAuthorityCheck::Authorized(_) | MucAuthorityCheck::Unauthorized => {
            transaction.rollback().await?;
            return Ok(DiscussionCommit {
                outcome: MucDiscussionAdmission::Unauthorized,
                audience: None,
            });
        }
        MucAuthorityCheck::Stale => {
            transaction.rollback().await?;
            return Ok(DiscussionCommit {
                outcome: MucDiscussionAdmission::Stale,
                audience: None,
            });
        }
    };
    if let Some(live_bytes) = message.unarchived_stanza_bytes {
        let bytes = if archived {
            message.stanza.len()
        } else {
            live_bytes
        };
        validate_history_payload_size(message.nick, bytes)?;
    }

    let fresh = MucDiscussionAdmission::Stored {
        id: message.id,
        archived,
    };

    let Some(origin_id) = message.origin_id else {
        if archived {
            let stored: Option<bool> = sqlx::query_scalar(
                "SELECT northstar_muc_message_store_discussion($1,$2,$3,$4,$5,$6,$7)",
            )
            .bind(message.id)
            .bind(message.room_id)
            .bind(&sender_jid)
            .bind(message.nick)
            .bind(message.stanza)
            .bind(message.encrypted)
            .bind(&actor_scope)
            .fetch_one(&mut *transaction)
            .await?;
            stored.context("MUC discussion archive arguments were rejected")?;
        }
        let audience = live_audience::capture_sequenced(
            &mut transaction,
            message.room_id,
            &message.authority,
            archived.then_some(message.id),
        )
        .await?;
        return commit_muc_discussion(transaction, request, fresh, audience).await;
    };
    validate_origin_id(origin_id)?;
    let inserted: Option<bool> =
        sqlx::query_scalar("SELECT northstar_muc_origin_admit($1,$2,$3,$4)")
            .bind(message.room_id)
            .bind(&actor_scope)
            .bind(origin_id)
            .bind(message.id)
            .fetch_one(&mut *transaction)
            .await?;
    let inserted = inserted.context("MUC origin-id admission arguments were rejected")?;
    if inserted {
        if archived {
            let stored: Option<bool> = sqlx::query_scalar(
                "SELECT northstar_muc_message_store_origin_discussion($1,$2,$3,$4,$5,$6,$7,$8)",
            )
            .bind(message.id)
            .bind(message.room_id)
            .bind(&sender_jid)
            .bind(message.nick)
            .bind(message.stanza)
            .bind(message.encrypted)
            .bind(&actor_scope)
            .bind(origin_id)
            .fetch_one(&mut *transaction)
            .await?;
            anyhow::ensure!(
                stored == Some(true),
                "MUC origin-id discussion did not match its admission"
            );
        }
        if message.retention_days > 0 {
            // Admissions keep at least a day; longer periods than the
            // database bound expire nothing that could exist.
            sqlx::query("SELECT northstar_muc_origin_expire($1,$2)")
                .bind(message.room_id)
                .bind(message.retention_days.min(36_500))
                .execute(&mut *transaction)
                .await?;
        }
        let audience = live_audience::capture_sequenced(
            &mut transaction,
            message.room_id,
            &message.authority,
            archived.then_some(message.id),
        )
        .await?;
        return commit_muc_discussion(transaction, request, fresh, audience).await;
    }

    let existing = sqlx::query(
        "SELECT stanza_id, actor_scope, origin_id FROM northstar_muc_origin_share($1,$2,$3)",
    )
    .bind(message.room_id)
    .bind(&actor_scope)
    .bind(origin_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(existing) = existing else {
        anyhow::bail!("MUC origin-id conflict row disappeared during admission");
    };
    let existing_actor: Option<String> = existing.get("actor_scope");
    let existing_origin: Option<String> = existing.get("origin_id");
    anyhow::ensure!(
        existing_actor.as_deref() == Some(actor_scope.as_str())
            && existing_origin.as_deref() == Some(origin_id),
        "MUC origin-id digest collision"
    );
    let existing_id: Uuid = existing.get("stanza_id");
    commit_muc_discussion(
        transaction,
        request,
        MucDiscussionAdmission::Replay(existing_id),
        None,
    )
    .await
}

/// Change a single-node room subject under the same database authority fence
/// as discussion and retraction admission. The optional MAM projection is in
/// the same transaction, so a failed archive insert cannot leave a subject
/// that history cannot explain. Plaintext subjects may still update room state
/// when encrypted-only archive policy deliberately disables that projection.
pub async fn set_local_muc_subject(
    pool: &PgPool,
    mutation: MucSubjectMutation<'_>,
    archive_stanza: Option<&str>,
    authority: MucActorAuthority<'_>,
    actor_credential: Option<&crate::cluster_muc::MucActorCredential>,
) -> Result<MucSubjectOutcome> {
    let addresses = HistoryActorAddresses::parse(mutation.actor_scope, mutation.sender_jid)?;
    let actor_scope = addresses.actor.to_string();
    let sender_jid = addresses.sender.to_string();
    let live_bytes = mutation.stanza.len();
    let candidate_bytes = archive_stanza.map_or(live_bytes, str::len);
    if live_bytes == candidate_bytes {
        validate_history_payload_size(mutation.nick, live_bytes)?;
    }
    anyhow::ensure!(
        mutation.subject.len() <= MAX_HISTORY_STANZA_BYTES,
        "MUC subject exceeds 1048576 bytes"
    );
    if authority.cluster_target.is_some() {
        return Ok(MucSubjectOutcome::Stale);
    }
    if authority.actor_scope != actor_scope
        || authority.full_jid != sender_jid
        || authority.nick != mutation.nick
    {
        return Ok(MucSubjectOutcome::Unauthorized);
    }

    let mut transaction = pool.begin().await?;
    crate::cluster_muc::authorize_muc_actor(
        &mut transaction,
        mutation.room_id,
        &sender_jid,
        actor_credential,
    )
    .await?;
    if archive_stanza.is_some() {
        sqlx::query(LOCK_MUC_ARCHIVE_WRITER)
            .execute(&mut *transaction)
            .await?;
    }
    let locked = match lock_muc_actor_authority_with_addresses(
        &mut transaction,
        mutation.room_id,
        &authority,
        Some(&addresses),
    )
    .await?
    {
        MucAuthorityCheck::Authorized(actor) => actor,
        MucAuthorityCheck::Unauthorized => {
            transaction.rollback().await?;
            return Ok(MucSubjectOutcome::Unauthorized);
        }
        MucAuthorityCheck::Stale => {
            transaction.rollback().await?;
            return Ok(MucSubjectOutcome::Stale);
        }
    };
    let archive_stanza = archive_stanza.filter(|_| locked.logging_enabled);
    if live_bytes != candidate_bytes {
        let bytes = archive_stanza.map_or(live_bytes, str::len);
        validate_history_payload_size(mutation.nick, bytes)?;
    }
    if locked.role != "moderator" && !(locked.role == "participant" && locked.allow_subject_change)
    {
        transaction.rollback().await?;
        return Ok(MucSubjectOutcome::Unauthorized);
    }
    let changed: Option<bool> =
        sqlx::query_scalar("SELECT northstar_muc_room_set_subject($1,$2,$3,$4,$5,NULL)")
            .bind(mutation.room_id)
            .bind(mutation.subject)
            .bind(&actor_scope)
            .bind(mutation.stanza_id)
            .bind(authority.expected_room_epoch)
            .fetch_one(&mut *transaction)
            .await?;
    let changed = changed.context("MUC subject arguments were rejected")?;
    if !changed {
        transaction.rollback().await?;
        return Ok(MucSubjectOutcome::Stale);
    }
    if let Some(stanza) = archive_stanza {
        let stored: Option<bool> =
            sqlx::query_scalar("SELECT northstar_muc_message_store_subject($1,$2,$3,$4,$5,$6,$7)")
                .bind(mutation.stanza_id)
                .bind(mutation.room_id)
                .bind(sender_jid)
                .bind(mutation.nick)
                .bind(stanza)
                .bind(mutation.encrypted)
                .bind(actor_scope)
                .fetch_one(&mut *transaction)
                .await?;
        anyhow::ensure!(
            stored == Some(true),
            "MUC subject archive row already exists or is not the current subject"
        );
    }
    transaction.commit().await?;
    Ok(MucSubjectOutcome::Applied)
}

/// Replace a discussion payload with a tombstone and archive the author
/// retraction or moderator action in the same transaction.  `expected_stanza`
/// makes concurrent actions deterministic: exactly one action can commit.
pub async fn retract_muc_message_and_archive_action(
    pool: &PgPool,
    mutation: MucRetractionMutation<'_>,
) -> Result<MucRetractionOutcome> {
    Ok(retract_muc_message_live(pool, mutation).await?.0)
}

pub(crate) async fn retract_muc_message_live(
    pool: &PgPool,
    mutation: MucRetractionMutation<'_>,
) -> Result<(MucRetractionOutcome, Option<LiveAudience>)> {
    match retract_muc_message_once(pool, &mutation).await {
        Err(error)
            if error
                .downcast_ref::<sqlx::Error>()
                .and_then(sqlx::Error::as_database_error)
                .and_then(|database| database.code())
                .is_some_and(|code| matches!(code.as_ref(), "40P01" | "40001")) =>
        {
            retract_muc_message_once(pool, &mutation).await
        }
        result => result,
    }
}

async fn retract_muc_message_once(
    pool: &PgPool,
    mutation: &MucRetractionMutation<'_>,
) -> Result<(MucRetractionOutcome, Option<LiveAudience>)> {
    let addresses = HistoryActorAddresses::parse(mutation.actor_scope, mutation.sender_jid)?;
    let actor_scope = addresses.actor.to_string();
    let sender_jid = addresses.sender.to_string();
    validate_history_payload(mutation.nick, mutation.tombstone)?;
    validate_history_payload(mutation.nick, mutation.action_stanza)?;
    if let Some(reason) = mutation.reason {
        anyhow::ensure!(
            reason.len() <= MAX_RETRACTION_REASON_BYTES,
            "MUC retraction reason exceeds 4096 bytes"
        );
    }

    let mut transaction = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *transaction)
        .await?;
    // The retraction race fixture must stop before the authority snapshot.
    // A concurrent affiliation change can then commit, after which this
    // transaction takes the normal namespace/row locks and observes the
    // changed authority instead of creating a time-of-check/time-of-use gap.
    #[cfg(any(test, feature = "test-support"))]
    maybe_pause_muc_authorization_for_test("retraction").await;
    if mutation.authority.actor_scope != actor_scope
        || mutation.authority.full_jid != sender_jid
        || mutation.authority.nick != mutation.nick
    {
        transaction.rollback().await?;
        return Ok((MucRetractionOutcome::Unauthorized, None));
    }
    // A moderator retraction needs the moderator's own stream (0243). An
    // account deleted or disabled under its fence no longer proves one.
    if mutation.kind == MucRetractionKind::Moderator {
        if let Err(error) = crate::cluster_muc::authorize_muc_actor(
            &mut transaction,
            mutation.room_id,
            &sender_jid,
            mutation.actor_credential,
        )
        .await
        {
            if error.is::<crate::cluster_muc::MucActorUnproven>() {
                transaction.rollback().await?;
                return Ok((MucRetractionOutcome::Unauthorized, None));
            }
            return Err(error);
        }
    }
    // Scoped holds take SHARE before inspecting the room subject. Take our
    // compatible writer fence before the namespace and room locks.
    sqlx::query(LOCK_MUC_ARCHIVE_WRITER)
        .execute(&mut *transaction)
        .await?;
    let actor = match lock_muc_actor_authority_with_addresses(
        &mut transaction,
        mutation.room_id,
        &mutation.authority,
        Some(&addresses),
    )
    .await?
    {
        MucAuthorityCheck::Authorized(actor) => actor,
        MucAuthorityCheck::Unauthorized => {
            transaction.rollback().await?;
            return Ok((MucRetractionOutcome::Unauthorized, None));
        }
        MucAuthorityCheck::Stale => {
            transaction.rollback().await?;
            return Ok((MucRetractionOutcome::Stale, None));
        }
    };
    if mutation.kind == MucRetractionKind::Moderator
        && actor.role != "moderator"
        && !matches!(actor.affiliation.as_str(), "owner" | "admin")
    {
        transaction.rollback().await?;
        return Ok((MucRetractionOutcome::Unauthorized, None));
    }

    // The capability locks the original, re-reads it in a new statement,
    // rewrites it (or, when held, writes a display overlay) and archives the
    // action in one call.
    let applied: Option<String> = sqlx::query_scalar(
        "SELECT northstar_muc_archive_apply_retraction($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(mutation.room_id)
    .bind(mutation.target_id)
    .bind(mutation.expected_stanza)
    .bind(mutation.tombstone)
    .bind(match mutation.kind {
        MucRetractionKind::Author => "author",
        MucRetractionKind::Moderator => "moderator",
    })
    .bind(&actor_scope)
    .bind(mutation.reason)
    .bind(mutation.action_id)
    .bind(&sender_jid)
    .bind(mutation.nick)
    .bind(mutation.action_stanza)
    .fetch_one(&mut *transaction)
    .await?;
    match applied.as_deref() {
        Some("replaced" | "overlay") => {}
        Some("mismatch") => {
            transaction.rollback().await?;
            let outcome = if mutation.kind == MucRetractionKind::Author {
                MucRetractionOutcome::Unauthorized
            } else {
                MucRetractionOutcome::Conflict
            };
            return Ok((outcome, None));
        }
        Some("missing") => {
            transaction.rollback().await?;
            return Ok((MucRetractionOutcome::Conflict, None));
        }
        _ => anyhow::bail!("MUC retraction arguments were rejected"),
    }
    let audience = live_audience::capture_sequenced(
        &mut transaction,
        mutation.room_id,
        &mutation.authority,
        Some(mutation.action_id),
    )
    .await?;
    transaction.commit().await?;
    Ok((MucRetractionOutcome::Applied, audience))
}

pub async fn muc_message_by_id(
    pool: &PgPool,
    room_id: Uuid,
    message_id: Uuid,
) -> Result<Option<MucMessage>> {
    let row = sqlx::query(
        "SELECT sender_jid, stanza, created_at FROM muc_messages
         WHERE room_id=$1 AND id=$2 AND retracted_at IS NULL
           AND NOT EXISTS (SELECT 1 FROM muc_archive_display_changes d
                           WHERE d.message_id=muc_messages.id)",
    )
    .bind(room_id)
    .bind(message_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|row| MucMessage {
        sender_jid: row.get("sender_jid"),
        stanza: row.get("stanza"),
        created_at: row.get("created_at"),
    }))
}

/// Fetch a bounded, chronological suffix of room history, optionally limited
/// by an inclusive UTC lower bound.  A zero limit is meaningful in XEP-0045
/// (`maxstanzas='0'`) and must never be clamped up to one message.
pub async fn muc_history_since(
    pool: &PgPool,
    room_id: Uuid,
    limit: i64,
    since: Option<DateTime<Utc>>,
) -> Result<Vec<MucMessage>> {
    muc_history_since_on(pool, room_id, limit, since).await
}

pub(crate) async fn muc_history_since_on<'a>(
    executor: impl sqlx::PgExecutor<'a>,
    room_id: Uuid,
    limit: i64,
    since: Option<DateTime<Utc>>,
) -> Result<Vec<MucMessage>> {
    let limit = limit.clamp(0, 100);
    if limit == 0 {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(
        "SELECT sender_jid, COALESCE(d.display_stanza,a.stanza) AS stanza, created_at
          FROM muc_messages a
          LEFT JOIN muc_archive_display_changes d ON d.message_id=a.id
          WHERE room_id = $1
            AND ($3::timestamptz IS NULL OR created_at >= $3)
            AND message_kind <> 'subject'
          ORDER BY created_at DESC, id DESC
          LIMIT $2",
    )
    .bind(room_id)
    .bind(limit)
    .bind(since)
    .fetch_all(executor)
    .await?;
    let mut messages: Vec<MucMessage> = rows
        .iter()
        .map(|row| MucMessage {
            sender_jid: row.get("sender_jid"),
            stanza: row.get("stanza"),
            created_at: row.get("created_at"),
        })
        .collect();
    messages.reverse();
    Ok(messages)
}
