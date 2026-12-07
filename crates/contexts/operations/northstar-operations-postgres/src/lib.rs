//! PostgreSQL persistence of the operations context. Functions take the caller's transaction where a use case
//! spans contexts; the transaction itself belongs to a repository or a workflow.

#![forbid(unsafe_code)]

pub mod admin_commands;
pub mod admin_session_cleanup_worker_repository;
pub mod api_control;
pub mod api_mutations;
pub mod api_operations;
pub mod data_lifecycle;
pub mod idempotency_reservation;
pub mod maintenance_ownership;
pub mod operation_effect_fence_repository;
pub mod operation_journal_worker_repository;
pub mod reports;
pub mod runtime_control_connection;
pub mod runtime_control_repository;
