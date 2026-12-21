//! Cluster fault races with single-process evidence (cluster-fault-evidence.zh-TW.md):
//! two process instances of one domain share the isolated schema, faults come
//! from in-process injection points, backend cancellation or termination, and
//! a PostgreSQL wire proxy that cuts the connection at COMMIT. Every wait is on
//! a database-attested condition, never a sleep.

mod commit_cut_proxy;
mod direct_commit_faults;
mod fixture;
mod revocation_faults;
