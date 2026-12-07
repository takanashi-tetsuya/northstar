//! Transactions that span Northstar's bounded contexts. A workflow owns the transaction and calls each
//! context's persistence functions inside it, so no context's adapter has to name another's.

#![forbid(unsafe_code)]

pub mod abuse_effects;
pub mod account_admin_repository;
pub mod account_deletion;
pub mod account_lifecycle;
pub mod account_repository;
pub mod admin_accounts;
pub mod admin_command_repository;
pub mod admin_dispatch_repository;
pub mod admin_mutations;
pub mod api_pages;
pub mod api_queries;
pub mod authentication_effects;
pub mod authority_listener;
pub mod background_housekeeping_repository;
pub mod governance_repository;
pub mod http_login_repository;
mod idempotency_reservation;
pub mod identity_migration;
pub mod invitation_admin_repository;
pub mod maintenance_repository;
pub mod mam_repository;
pub mod mam_room;
pub mod message_admission_port;
mod message_policy;
pub mod message_repository;
pub mod metrics_snapshot_repository;
pub mod mix_archive;
pub mod muc_delivery_repository;
pub mod operation_admin_repository;
pub mod operation_muc_destroy_repository;
pub mod password_change_repository;
pub mod pep_roster;
pub mod personal_history;
pub mod presence_repository;
pub mod privacy;
pub mod profile;
pub mod pubsub_repository;
pub mod push_repository;
pub mod readiness_repository;
pub mod report_moderation_repository;
pub mod report_repository;
pub mod retention;
pub mod retention_policy_repository;
pub mod retraction_repository;
pub mod room_effects;
pub mod roster;
pub mod session_authority_sweep_repository;
pub mod sm;
pub mod sm_repository;
pub mod sm_suspension;
pub mod sm_teardown_muc_repository;
pub mod sm_teardown_presence_repository;
pub mod sm_teardown_repository;
pub mod upload_admin_repository;

#[cfg(test)]
mod api_operations_tests;
#[cfg(test)]
mod authentication_tests;
