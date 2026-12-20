//! Capability-free room command and authority values shared by local MUC and
//! federated room adapters.

#![forbid(unsafe_code)]

mod clock;
pub mod cluster_muc;
pub mod mix;
pub mod mix_iq_relay;
pub mod muc_authority;
pub mod occupancy;
pub mod stanza;
pub mod telemetry;

pub use clock::*;
pub use cluster_muc::*;

use northstar_xmpp_types::{prepare_domainpart, CanonicalJid};
use uuid::Uuid;

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
pub struct ClusterMucOccupancyTarget {
    pub room_id: Uuid,
    pub room_epoch: Uuid,
    pub occupant_incarnation: Uuid,
    pub occupancy_epoch: i64,
    pub full_jid: String,
    pub nick: String,
    pub connection_uuid: Uuid,
    pub connection_epoch: i64,
}

/// Adapters take a borrowed target where their queries need an owned one.
impl From<&ClusterMucOccupancyTarget> for ClusterMucOccupancyTarget {
    fn from(target: &ClusterMucOccupancyTarget) -> Self {
        target.clone()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub enum MucActorPrincipal {
    Local {
        user_id: Uuid,
        local_domain: String,
    },
    Federated {
        bare_jid: String,
        authenticated_domain: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct MucActorAuthority {
    pub expected_room_epoch: Uuid,
    pub principal: MucActorPrincipal,
    pub actor_scope: String,
    pub full_jid: String,
    pub nick: String,
    pub occupant_incarnation: Uuid,
    pub connection_uuid: Uuid,
    pub expected_role: String,
    pub expected_affiliation: String,
    pub cluster_target: Option<ClusterMucOccupancyTarget>,
}

impl MucActorAuthority {
    /// Validate transport-proven identity before the repository acquires a
    /// connection. PostgreSQL repeats authorization under its room locks;
    /// this boundary prevents a malformed adapter command from reaching it.
    pub fn matches_authenticated_scope(&self, configured_domain: &str) -> bool {
        let Ok(actor) = CanonicalJid::parse(&self.actor_scope) else {
            return false;
        };
        if actor.resourcepart().is_some() || actor.to_string() != self.actor_scope {
            return false;
        }
        let Ok(full) = CanonicalJid::parse(&self.full_jid) else {
            return false;
        };
        if full.resourcepart().is_none()
            || full.to_string() != self.full_jid
            || full.bare() != self.actor_scope
        {
            return false;
        }
        match &self.principal {
            MucActorPrincipal::Local { local_domain, .. } => {
                let (Ok(local_domain), Ok(configured_domain)) = (
                    prepare_domainpart(local_domain),
                    prepare_domainpart(configured_domain),
                ) else {
                    return false;
                };
                local_domain == configured_domain && actor.domainpart() == local_domain
            }
            MucActorPrincipal::Federated {
                bare_jid,
                authenticated_domain,
            } => {
                let Ok(principal) = CanonicalJid::parse(bare_jid) else {
                    return false;
                };
                let Ok(authenticated_domain) = prepare_domainpart(authenticated_domain) else {
                    return false;
                };
                principal.resourcepart().is_none()
                    && principal.to_string() == *bare_jid
                    && principal.bare() == self.actor_scope
                    && principal.domainpart() == authenticated_domain
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MucDiscussion {
    pub id: Uuid,
    pub room_id: Uuid,
    pub actor_scope: String,
    pub origin_id: Option<String>,
    pub sender_jid: String,
    pub nick: String,
    pub stanza: String,
    pub encrypted: bool,
    /// Stanza and server policy permit a MAM projection if room logging is enabled.
    pub archive_eligible: bool,
    /// Live XML size when the encrypted archive candidate uses different bytes.
    pub unarchived_stanza_bytes: Option<usize>,
    pub retention_days: i64,
    pub authority: MucActorAuthority,
}

impl MucDiscussion {
    pub fn authority_is_consistent(&self, configured_domain: &str) -> bool {
        self.actor_scope == self.authority.actor_scope
            && self.sender_jid == self.authority.full_jid
            && self.nick == self.authority.nick
            && self
                .authority
                .matches_authenticated_scope(configured_domain)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MucDiscussionAdmission {
    /// Fresh admission. The origin identity and MAM projection are independent.
    Stored {
        id: Uuid,
        archived: bool,
    },
    Replay(Uuid),
    Unauthorized,
    Stale,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MucLocalAccount {
    pub id: Uuid,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MucRoom {
    pub id: Uuid,
    pub room_epoch: Uuid,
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
    pub subject_changed_at: Option<northstar_time::DateTime<northstar_time::Utc>>,
    pub allow_subject_change: bool,
    pub allow_invites: bool,
    pub allow_private_messages: bool,
    pub logging_enabled: bool,
    pub allow_registration: bool,
    pub password_hash: Option<String>,
    pub occupant_id_secret: Vec<u8>,
    pub configuration_owner_jid: Option<String>,
    pub configuration_expires_at: Option<northstar_time::DateTime<northstar_time::Utc>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MucJoinSnapshotError {
    RoomReplaced,
    ConfigurationChanged,
}

impl MucRoom {
    /// A join's preliminary policy checks are valid only for the same room
    /// incarnation and configuration. The repository still authorizes the
    /// mutation under its own locks.
    pub fn join_snapshot_consistency(
        &self,
        preliminary: &Self,
    ) -> Result<(), MucJoinSnapshotError> {
        if self.room_epoch != preliminary.room_epoch {
            return Err(MucJoinSnapshotError::RoomReplaced);
        }
        if self.config_version != preliminary.config_version {
            return Err(MucJoinSnapshotError::ConfigurationChanged);
        }
        Ok(())
    }

    pub fn is_locked(&self) -> bool {
        self.configuration_owner_jid.is_some()
    }

    pub fn configuration_is_expired(
        &self,
        now: northstar_time::DateTime<northstar_time::Utc>,
    ) -> bool {
        self.configuration_expires_at
            .is_some_and(|expires_at| expires_at <= now)
    }

    pub fn can_configure_locked_room(
        &self,
        actor_full_jid: &str,
        now: northstar_time::DateTime<northstar_time::Utc>,
    ) -> bool {
        self.configuration_owner_jid.as_deref() == Some(actor_full_jid)
            && !self.configuration_is_expired(now)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MucMessage {
    pub sender_jid: String,
    pub stanza: String,
    pub created_at: northstar_time::DateTime<northstar_time::Utc>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MucDiscoPage {
    pub rooms: Vec<MucRoom>,
    pub total: i64,
    pub first_index: i64,
}

pub use northstar_message_core::{OfflineStoreOutcome, OfflineStorePolicy};

pub use northstar_federation_core::S2sOutboxPolicy as FederatedInvitePolicy;

/// The stream credential (migration 0240) of a local actor's own stream,
/// presented with a MUC change so PostgreSQL can check that a live stream of
/// that account asked for it (migration 0243). It never appears in `Debug`
/// output, serialized snapshots or logs, and is cleared from memory on drop.
#[derive(Clone)]
pub struct MucActorCredential(std::sync::Arc<zeroize::Zeroizing<String>>);

impl MucActorCredential {
    pub fn new(credential: zeroize::Zeroizing<String>) -> Self {
        Self(std::sync::Arc::new(credential))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl std::fmt::Debug for MucActorCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("MucActorCredential(..)")
    }
}

impl PartialEq for MucActorCredential {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for MucActorCredential {}

/// The same stream credential, presented with a MIX change (migration 0245):
/// a channel, access-list, participant or PAM change made by a local actor
/// carries the credential of that actor's own stream, and a change asked for
/// over S2S carries none.
pub type MixActorCredential = MucActorCredential;

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClusterMucPrincipal {
    Local {
        user_id: Uuid,
        bare_jid: String,
    },
    Federated {
        bare_jid: String,
        authenticated_domain: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClusterMucAffiliationSubject {
    Local { user_id: Uuid, bare_jid: String },
    Federated { bare_jid: String },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClusterMucInviteAuthority {
    pub operation_id: Uuid,
    pub expected_room_epoch: Uuid,
    pub expected_config_version: i64,
    pub actor: ClusterMucPrincipal,
    pub actor_full_jid: String,
    pub actor_target: Option<ClusterMucOccupancyTarget>,
    pub subject: ClusterMucAffiliationSubject,
    pub reason: Option<String>,
    /// The local inviter's stream credential; `None` for a federated inviter.
    pub actor_credential: Option<MucActorCredential>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MucRegistrationOutcome {
    Registered { affiliation_changed: bool },
    Conflict,
    Outcast,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClusterMucRegistrationOutcome {
    Applied { affiliation_changed: bool },
    Replay { affiliation_changed: bool },
    Conflict,
    Outcast,
    NotAllowed,
    Stale,
    Destroyed,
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
pub enum ClusterMucTransitionOutcome {
    Applied,
    Replay,
    Stale,
    Destroyed,
    Conflict,
    Unauthorized,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MucConfigurationOutcome {
    Applied,
    LockedByAnother,
    Expired,
    Missing,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClusterMucConfigurationOutcome {
    Applied,
    Replay,
    LockedByAnother,
    Expired,
    Missing,
    Stale,
    Unauthorized,
    Destroyed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MucAffiliationBatchOutcome {
    Applied,
    DuplicateTarget,
    LastOwner,
    MissingTarget,
    Unauthorized,
    Stale,
    Destroyed,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum MucAffiliationTarget {
    LocalUsername(String),
    FederatedBareJid(String),
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct MucAffiliationChange {
    pub target: MucAffiliationTarget,
    pub affiliation: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MucSubjectOutcome {
    Applied,
    Unauthorized,
    Stale,
}

#[derive(Clone, Debug, Eq, PartialEq)]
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

/// Clustered subject projection and the archive bit used by existing replay digests.
pub struct ClusterMucSubjectArchive<'a> {
    pub eligible_stanza: Option<&'a str>,
    pub digest_archive: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MucRetractionKind {
    Author,
    Moderator,
}

#[derive(Clone, Debug, Eq, PartialEq)]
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
    pub authority: MucActorAuthority,
    /// A local moderator's stream credential (0243); unused for an author.
    pub actor_credential: Option<MucActorCredential>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MucRetractionOutcome {
    Applied,
    Conflict,
    Unauthorized,
    Stale,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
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

#[derive(Clone, Debug, serde::Deserialize, Eq, PartialEq, serde::Serialize)]
pub struct ClusterMucOccupancy {
    pub room_id: Uuid,
    pub room_epoch: Uuid,
    pub occupant_incarnation: Uuid,
    pub occupancy_epoch: i64,
    pub config_version: i64,
    pub identity_kind: String,
    pub local_user_id: Option<Uuid>,
    pub bare_jid: String,
    pub full_jid: String,
    pub nick: String,
    pub authenticated_domain: Option<String>,
    pub owner_node_id: String,
    pub connection_uuid: Uuid,
    pub connection_epoch: i64,
    pub sm_session_id: Option<Uuid>,
    pub role: String,
    pub affiliation: String,
    pub state: String,
    pub presence_payload: String,
    pub lease_until: northstar_time::DateTime<northstar_time::Utc>,
}

impl From<&ClusterMucOccupancy> for ClusterMucPolicySnapshot {
    fn from(value: &ClusterMucOccupancy) -> Self {
        Self {
            room_id: value.room_id,
            room_epoch: value.room_epoch,
            occupant_incarnation: value.occupant_incarnation,
            occupancy_epoch: value.occupancy_epoch,
            full_jid: value.full_jid.clone(),
            bare_jid: value.bare_jid.clone(),
            nick: value.nick.clone(),
            connection_uuid: value.connection_uuid,
            connection_epoch: value.connection_epoch,
            sm_session_id: value.sm_session_id,
            role: value.role.clone(),
            affiliation: value.affiliation.clone(),
            state: value.state.clone(),
        }
    }
}

impl From<&ClusterMucOccupancy> for ClusterMucOccupancyTarget {
    fn from(value: &ClusterMucOccupancy) -> Self {
        Self {
            room_id: value.room_id,
            room_epoch: value.room_epoch,
            occupant_incarnation: value.occupant_incarnation,
            occupancy_epoch: value.occupancy_epoch,
            full_jid: value.full_jid.clone(),
            nick: value.nick.clone(),
            connection_uuid: value.connection_uuid,
            connection_epoch: value.connection_epoch,
        }
    }
}

impl From<&ClusterMucOccupancy> for ClusterMucAudienceSnapshot {
    fn from(value: &ClusterMucOccupancy) -> Self {
        Self {
            room_id: value.room_id,
            room_epoch: value.room_epoch,
            identity_kind: value.identity_kind.clone(),
            local_user_id: value.local_user_id,
            bare_jid: value.bare_jid.clone(),
            full_jid: value.full_jid.clone(),
            nick: value.nick.clone(),
            authenticated_domain: value.authenticated_domain.clone(),
            owner_node_id: value.owner_node_id.clone(),
            occupant_incarnation: value.occupant_incarnation,
            occupancy_epoch: value.occupancy_epoch,
            connection_uuid: value.connection_uuid,
            connection_epoch: value.connection_epoch,
            sm_session_id: value.sm_session_id,
            role: value.role.clone(),
            affiliation: value.affiliation.clone(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClusterMucJoin<'a> {
    pub operation_id: Uuid,
    pub room_id: Uuid,
    pub expected_room_epoch: Uuid,
    pub expected_config_version: i64,
    pub principal: ClusterMucPrincipal,
    pub full_jid: &'a str,
    pub nick: &'a str,
    pub owner_node_id: &'a str,
    pub connection_uuid: Uuid,
    pub connection_epoch: i64,
    pub sm_session_id: Option<Uuid>,
    pub occupant_incarnation: Uuid,
    pub presence_payload: &'a str,
    pub lease: std::time::Duration,
    /// The joining local stream's credential; `None` for a federated joiner.
    pub actor_credential: Option<MucActorCredential>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClusterMucJoinOutcome {
    Joined(ClusterMucOccupancy),
    Replay(ClusterMucOccupancy),
    RoomMissing,
    RoomDestroyed,
    RoomLocked,
    StaleRoom,
    Outcast,
    MembershipRequired,
    ReservedNickname,
    NicknameConflict,
    FullJidConflict,
    Full,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MucAffiliationBatchWrite<'a> {
    pub room_id: Uuid,
    pub changes: &'a [MucAffiliationChange],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MucConfigurationWrite<'a> {
    pub room_id: Uuid,
    pub actor_full_jid: &'a str,
    pub config: MucConfigUpdate<'a>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MucRegistrationTarget<'a> {
    Local { user_id: Uuid },
    Federated { bare_jid: &'a str },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MucRegistrationWrite<'a> {
    pub room_id: Uuid,
    pub target: MucRegistrationTarget<'a>,
    pub nick: &'a str,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn join_room() -> MucRoom {
        MucRoom {
            id: Uuid::from_u128(1),
            room_epoch: Uuid::from_u128(2),
            config_version: 3,
            localpart: "room".to_owned(),
            title: None,
            description: None,
            persistent: true,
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
            occupant_id_secret: vec![],
            configuration_owner_jid: None,
            configuration_expires_at: None,
        }
    }

    #[test]
    fn join_snapshot_requires_the_same_room_incarnation_and_configuration() {
        let preliminary = join_room();
        assert_eq!(preliminary.join_snapshot_consistency(&preliminary), Ok(()));

        let mut changed = preliminary.clone();
        changed.config_version += 1;
        assert_eq!(
            changed.join_snapshot_consistency(&preliminary),
            Err(MucJoinSnapshotError::ConfigurationChanged)
        );

        changed.room_epoch = Uuid::from_u128(4);
        assert_eq!(
            changed.join_snapshot_consistency(&preliminary),
            Err(MucJoinSnapshotError::RoomReplaced)
        );
    }

    fn local_command() -> MucDiscussion {
        MucDiscussion {
            id: Uuid::from_u128(1),
            room_id: Uuid::from_u128(2),
            actor_scope: "alice@local.test".to_owned(),
            origin_id: Some("origin-1".to_owned()),
            sender_jid: "alice@local.test/phone".to_owned(),
            nick: "Alice".to_owned(),
            stanza: "<message/>".to_owned(),
            encrypted: false,
            archive_eligible: true,
            unarchived_stanza_bytes: None,
            retention_days: 30,
            authority: MucActorAuthority {
                expected_room_epoch: Uuid::from_u128(3),
                principal: MucActorPrincipal::Local {
                    user_id: Uuid::from_u128(4),
                    local_domain: "local.test".to_owned(),
                },
                actor_scope: "alice@local.test".to_owned(),
                full_jid: "alice@local.test/phone".to_owned(),
                nick: "Alice".to_owned(),
                occupant_incarnation: Uuid::from_u128(5),
                connection_uuid: Uuid::from_u128(6),
                expected_role: "participant".to_owned(),
                expected_affiliation: "member".to_owned(),
                cluster_target: None,
            },
        }
    }

    #[test]
    fn local_authority_requires_the_configured_domain_and_exact_scope() {
        let command = local_command();
        assert!(command.authority_is_consistent("LOCAL.test"));
        assert!(!command.authority_is_consistent("evil.test"));

        let mut forged = command;
        forged.actor_scope = "alice@evil.test".to_owned();
        assert!(!forged.authority_is_consistent("local.test"));
    }

    #[test]
    fn federated_authority_is_bound_to_the_authenticated_domain() {
        let mut command = local_command();
        command.actor_scope = "bob@remote.test".to_owned();
        command.sender_jid = "bob@remote.test/desktop".to_owned();
        command.authority.actor_scope = command.actor_scope.clone();
        command.authority.full_jid = command.sender_jid.clone();
        command.authority.principal = MucActorPrincipal::Federated {
            bare_jid: command.actor_scope.clone(),
            authenticated_domain: "remote.test".to_owned(),
        };
        assert!(command.authority_is_consistent("local.test"));

        let MucActorPrincipal::Federated {
            authenticated_domain,
            ..
        } = &mut command.authority.principal
        else {
            unreachable!();
        };
        *authenticated_domain = "attacker.test".to_owned();
        assert!(!command.authority_is_consistent("local.test"));
    }

    #[test]
    fn command_identity_must_match_the_authority_snapshot() {
        let mut command = local_command();
        command.nick = "Impostor".to_owned();
        assert!(!command.authority_is_consistent("local.test"));
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClusterMucWakeDescriptor {
    pub operation_id: Uuid,
    pub room_id: Uuid,
    pub event_id: Uuid,
    pub event_sequence: i64,
    pub target_nodes: Vec<String>,
}

#[derive(Debug)]
pub struct MucCapacityExceeded;
impl std::fmt::Display for MucCapacityExceeded {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("room capacity exhausted")
    }
}
impl std::error::Error for MucCapacityExceeded {}
