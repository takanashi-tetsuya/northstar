//! The account-authority gate.
//!
//! Every command that can change which accounts are enabled administrators,
//! and every administrator command over other accounts, takes this
//! transaction-scoped advisory lock before any command session, actor or
//! target row. That gives all of them one total order: the upload ledger
//! (account deletion only), then this gate, then the command claim or API
//! session, then account rows in UUID order. A command that locked its actor
//! or claim first and only then waited for the gate could form a cycle with a
//! command holding the gate and waiting for that row.

use super::*;

/// The advisory lock key every account-authority capability takes. The SQL
/// capabilities take the same key again, which is a no-op once held.
pub const ACCOUNT_AUTHORITY_GATE: i64 = 5_645_368_709_120_101;

/// Take the account-authority gate for the rest of `transaction`.
pub async fn lock_account_authority_gate_in_tx(
    transaction: &mut Transaction<'_, Postgres>,
) -> Result<()> {
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(ACCOUNT_AUTHORITY_GATE)
        .execute(&mut **transaction)
        .await?;
    Ok(())
}
