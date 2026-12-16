//! Administrative command, API, governance and operation-journal repositories.

mod account_admin_repository;
mod admin_command_sessions;
mod admin_commands_boundary;
mod admin_dispatch_repository;
mod admin_gate_order;
mod admin_read_authorization;
mod api_control;
mod api_pages;
mod api_queries;
mod control_conformance;
mod data_lifecycle;
mod foreign_key_indexes;
mod governance_repository;
mod hold_display_races;
mod invitation_admin_repository;
mod invitation_capabilities;
mod legal_hold_retention_capabilities;
mod operation_journal_worker_repository;
mod operation_muc_destroy_repository;
mod pep_subscriber_bare_index;
mod read_conformance;
mod redundant_indexes;
mod report_moderation_repository;
mod retention_policy_repository;
mod service_message_capabilities;
mod service_message_claim;
