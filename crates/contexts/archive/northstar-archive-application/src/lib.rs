//! Capability-injected MAM application boundary, typed commands,
//! validation rules, and repository contracts.

#![forbid(unsafe_code)]

pub use northstar_archive_core::*;
pub mod repository;
pub use repository::*;
pub mod service;
pub use service::MamService;
#[cfg(test)]
use uuid::Uuid;

/// Query scope representing the archive target (Personal, local MUC Room, or Federated Room).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MamQueryScope {
    Personal {
        authority: MamLocalAuthority,
    },
    Room {
        localpart: String,
        account: MamLocalAuthority,
        authority: MamRoomReadAuthority,
    },
    FederatedRoom {
        localpart: String,
        authority: MamRoomReadAuthority,
    },
}

/// Typed command for executing a MAM archive query.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MamQueryCommand {
    pub scope: MamQueryScope,
    pub query: MamArchiveQuery,
}

/// Typed command for retrieving archive boundary metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MamMetadataCommand {
    pub scope: MamQueryScope,
}

/// Typed command for reading MAM preferences.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MamPreferencesGetCommand {
    pub authority: MamLocalAuthority,
}

/// Typed command for updating MAM preferences.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MamPreferencesSetCommand {
    pub authority: MamLocalAuthority,
    pub preferences: MamPreferences,
}

/// Outcome of executing a MAM query command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MamQueryResult {
    Page {
        room: Option<MamRoomAccess>,
        page: ArchivePage,
    },
    ItemNotFound,
    Forbidden,
    ValidationFailed(MamQueryValidationError),
    StaleAccount,
}

impl MamQueryResult {
    /// An authorized room with no page still has an unresolved archive ID.
    pub fn from_room_read(outcome: MamRoomReadOutcome<Option<ArchivePage>>) -> Self {
        match outcome {
            MamRoomReadOutcome::Allowed {
                access,
                value: Some(page),
            } => Self::Page {
                room: Some(access),
                page,
            },
            MamRoomReadOutcome::Allowed { value: None, .. } | MamRoomReadOutcome::Missing => {
                Self::ItemNotFound
            }
            MamRoomReadOutcome::Forbidden => Self::Forbidden,
            MamRoomReadOutcome::StaleAccount => Self::StaleAccount,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MamQueryValidationError {
    InvalidTimeRange,
    NegativeMaxResults,
    ExcessiveMaxResults,
    ExcessiveIdFilter,
    InvalidRsmIndex,
    InvalidWithJid,
    InvalidPreferenceMode,
    ExcessivePreferences,
}

/// Keep service admission aligned with the XEP parser's wire-level limit.
pub const MAX_MAM_PAGE_SIZE: i64 = northstar_xep_0313::MAX_MAM_RESULTS as i64;

/// Pure validation of a MAM query command.
// An RSM index is an OFFSET; it may skip no more rows than a capped count
// reads, so index paging cannot undo the count bound.
const _: () = assert!(
    northstar_xep_0313::MAX_MAM_RSM_INDEX as i64 == northstar_archive_core::MAM_COUNT_LIMIT
);

pub fn validate_mam_query_command(cmd: &MamQueryCommand) -> Result<(), MamQueryValidationError> {
    if !validate_query_time_range(cmd.query.start, cmd.query.end) {
        return Err(MamQueryValidationError::InvalidTimeRange);
    }
    if cmd.query.max < 0 {
        return Err(MamQueryValidationError::NegativeMaxResults);
    }
    if cmd.query.max > MAX_MAM_PAGE_SIZE {
        return Err(MamQueryValidationError::ExcessiveMaxResults);
    }
    if cmd.query.ids.len() > northstar_xep_0313::MAX_MAM_IDS {
        return Err(MamQueryValidationError::ExcessiveIdFilter);
    }
    if let MamRsmPage::Index(index) = cmd.query.page {
        if index < 0 || index as u64 > northstar_xep_0313::MAX_MAM_RSM_INDEX {
            return Err(MamQueryValidationError::InvalidRsmIndex);
        }
    }
    if let Some(with_jid) = &cmd.query.with_jid {
        if northstar_xmpp_types::CanonicalJid::parse(with_jid).is_err() {
            return Err(MamQueryValidationError::InvalidWithJid);
        }
    }
    Ok(())
}

/// Pure validation of MAM preferences.
pub fn validate_mam_preferences(prefs: &MamPreferences) -> Result<(), MamQueryValidationError> {
    if !matches!(prefs.default_policy.as_str(), "always" | "never" | "roster") {
        return Err(MamQueryValidationError::InvalidPreferenceMode);
    }
    if prefs.always.len().saturating_add(prefs.never.len()) > northstar_xep_0313::MAX_PREFS_JIDS {
        return Err(MamQueryValidationError::ExcessivePreferences);
    }
    for jid in prefs.always.iter().chain(prefs.never.iter()) {
        if northstar_xmpp_types::CanonicalJid::parse(jid).is_err() {
            return Err(MamQueryValidationError::InvalidWithJid);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use northstar_time::Utc;

    #[test]
    fn federated_metadata_command_requires_authenticated_full_jid() {
        let command = FederatedMamMetadataCommand::from_authenticated_actor(
            "room".to_owned(),
            "REMOTE.TEST",
            "alice@remote.test/phone",
            None,
        )
        .expect("authenticated actor");
        assert_eq!(command.localpart(), "room");
        assert_eq!(command.authority().full_jid, "alice@remote.test/phone");
        assert_eq!(command.authority().occupancy, None);
        for actor in [
            "alice@evil.test/phone",
            "alice@remote.test",
            "remote.test/phone",
            "alice@@remote.test/phone",
        ] {
            assert!(FederatedMamMetadataCommand::from_authenticated_actor(
                "room".to_owned(),
                "remote.test",
                actor,
                None,
            )
            .is_none());
        }
        assert!(FederatedMamMetadataCommand::from_authenticated_actor(
            "room".to_owned(),
            "alice@remote.test",
            "alice@remote.test/phone",
            None,
        )
        .is_none());
    }

    #[test]
    fn room_query_result_distinguishes_missing_page_from_denied_access() {
        let access = MamRoomAccess::new("room".to_owned(), vec![7; 32], false);
        let page = ArchivePage {
            rows: Vec::new(),
            total: Some(0),
            first_index: Some(0),
            complete: true,
        };

        assert_eq!(
            MamQueryResult::from_room_read(MamRoomReadOutcome::Allowed {
                access: access.clone(),
                value: Some(page.clone()),
            }),
            MamQueryResult::Page {
                room: Some(access.clone()),
                page: page.clone(),
            }
        );
        assert_eq!(
            MamQueryResult::from_room_read(MamRoomReadOutcome::Allowed {
                access,
                value: None,
            }),
            MamQueryResult::ItemNotFound
        );
        assert_eq!(
            MamQueryResult::from_room_read(MamRoomReadOutcome::Missing),
            MamQueryResult::ItemNotFound
        );
        assert_eq!(
            MamQueryResult::from_room_read(MamRoomReadOutcome::Forbidden),
            MamQueryResult::Forbidden
        );
    }

    #[test]
    fn room_metadata_result_preserves_authorized_empty_boundaries() {
        let access = MamRoomAccess::new("room".to_owned(), vec![7; 32], false);
        assert_eq!(
            MamMetadataResult::from_room_read(MamRoomReadOutcome::Allowed {
                access: access.clone(),
                value: (None, None),
            }),
            MamMetadataResult::Boundaries {
                room: Some(access),
                start: None,
                end: None,
            }
        );
        assert_eq!(
            MamMetadataResult::from_room_read(MamRoomReadOutcome::Missing),
            MamMetadataResult::ItemNotFound
        );
        assert_eq!(
            MamMetadataResult::from_room_read(MamRoomReadOutcome::Forbidden),
            MamMetadataResult::Forbidden
        );
    }

    #[test]
    fn room_query_preserves_the_stale_account_decision() {
        assert_eq!(
            MamQueryResult::from_room_read(MamRoomReadOutcome::StaleAccount),
            MamQueryResult::StaleAccount
        );
    }

    #[test]
    fn command_validation_rules() {
        let valid_query = MamArchiveQuery {
            with_jid: Some("alice@example.test".to_string()),
            start: Some(Utc::now()),
            end: Some(Utc::now() + northstar_time::Duration::seconds(10)),
            before_id: None,
            after_id: None,
            ids: Vec::new(),
            page: MamRsmPage::First,
            max: 50,
        };
        let cmd = MamQueryCommand {
            scope: MamQueryScope::Personal {
                authority: MamLocalAuthority {
                    id: Uuid::new_v4(),
                    username: "alice".to_owned(),
                    auth_generation: 1,
                },
            },
            query: valid_query.clone(),
        };
        assert!(validate_mam_query_command(&cmd).is_ok());

        let mut invalid_time = cmd.clone();
        invalid_time.query.start = Some(Utc::now() + northstar_time::Duration::seconds(100));
        invalid_time.query.end = Some(Utc::now());
        assert_eq!(
            validate_mam_query_command(&invalid_time),
            Err(MamQueryValidationError::InvalidTimeRange)
        );

        let mut invalid_jid = cmd.clone();
        invalid_jid.query.with_jid = Some("not a jid".to_string());
        assert_eq!(
            validate_mam_query_command(&invalid_jid),
            Err(MamQueryValidationError::InvalidWithJid)
        );

        let mut invalid_max = cmd.clone();
        invalid_max.query.max = -1;
        assert_eq!(
            validate_mam_query_command(&invalid_max),
            Err(MamQueryValidationError::NegativeMaxResults)
        );

        let mut excessive_max = cmd;
        excessive_max.query.max = MAX_MAM_PAGE_SIZE + 1;
        assert_eq!(
            validate_mam_query_command(&excessive_max),
            Err(MamQueryValidationError::ExcessiveMaxResults)
        );

        let mut invalid_index = excessive_max.clone();
        invalid_index.query.max = 20;
        invalid_index.query.page = MamRsmPage::Index(-1);
        assert_eq!(
            validate_mam_query_command(&invalid_index),
            Err(MamQueryValidationError::InvalidRsmIndex)
        );
        invalid_index.query.page =
            MamRsmPage::Index(northstar_xep_0313::MAX_MAM_RSM_INDEX as i64 + 1);
        assert_eq!(
            validate_mam_query_command(&invalid_index),
            Err(MamQueryValidationError::InvalidRsmIndex)
        );

        let mut too_many_ids = invalid_index;
        too_many_ids.query.page = MamRsmPage::First;
        too_many_ids.query.ids = vec![Uuid::nil(); northstar_xep_0313::MAX_MAM_IDS + 1];
        assert_eq!(
            validate_mam_query_command(&too_many_ids),
            Err(MamQueryValidationError::ExcessiveIdFilter)
        );
    }

    #[test]
    fn preferences_validation() {
        let valid_prefs = MamPreferences {
            default_policy: "roster".to_string(),
            always: vec!["bob@example.test".to_string()],
            never: vec!["mallory@example.test".to_string()],
        };
        assert!(validate_mam_preferences(&valid_prefs).is_ok());

        let mut invalid_mode = valid_prefs.clone();
        invalid_mode.default_policy = "unknown".to_string();
        assert_eq!(
            validate_mam_preferences(&invalid_mode),
            Err(MamQueryValidationError::InvalidPreferenceMode)
        );

        let mut invalid_jid = valid_prefs.clone();
        invalid_jid.always = vec!["invalid jid".to_string()];
        assert_eq!(
            validate_mam_preferences(&invalid_jid),
            Err(MamQueryValidationError::InvalidWithJid)
        );

        let mut excessive = valid_prefs;
        excessive.always = vec!["bob@example.test".to_string(); northstar_xep_0313::MAX_PREFS_JIDS];
        assert_eq!(
            validate_mam_preferences(&excessive),
            Err(MamQueryValidationError::ExcessivePreferences)
        );
    }
}
