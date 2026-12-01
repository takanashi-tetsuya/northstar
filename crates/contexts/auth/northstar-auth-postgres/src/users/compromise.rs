//! Explicit revocation of a compromised account's retained credentials.
//!
//! Routine password changes keep enrolled passkeys and unconsumed OMEMO
//! transfer packages, and disabling an account keeps them for re-enablement
//! (C9-16). This administrator command is the one path that removes them.

use super::*;

/// Why an administrator could not revoke an account's credentials.
#[derive(Debug, thiserror::Error)]
pub enum CompromiseRevocationError {
    #[error("user does not exist")]
    NotFound,
    #[error("administrator authorization changed")]
    Unauthorized,
    #[error(
        "an administrator cannot revoke the credentials of the account authorizing this request"
    )]
    SelfMutation,
    #[error("credential revocation backend failed")]
    Internal(#[source] anyhow::Error),
}

/// Revoke every session credential, enrolled passkey and unconsumed OMEMO
/// transfer of `target_id` in `tx`, after revalidating the administrator and
/// its exact bearer. Returns the target's credential generation before the
/// revocation, which the caller's session cleanup disconnects.
pub async fn revoke_compromised_credentials_admin_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: Uuid,
    actor_generation: i64,
    presented_session: &str,
    target_id: Uuid,
) -> std::result::Result<i64, CompromiseRevocationError> {
    let outcome: i64 =
        sqlx::query_scalar("SELECT northstar_user_revoke_compromised_credentials_api($1,$2,$3,$4)")
            .bind(actor_id)
            .bind(actor_generation)
            .bind(auth::token_hash(presented_session))
            .bind(target_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(|error| CompromiseRevocationError::Internal(error.into()))?;
    match outcome {
        generation if generation >= 0 => Ok(generation),
        -1 => Err(CompromiseRevocationError::NotFound),
        -2 => Err(CompromiseRevocationError::Unauthorized),
        -3 => Err(CompromiseRevocationError::SelfMutation),
        _ => Err(CompromiseRevocationError::Internal(anyhow::anyhow!(
            "credential revocation capability returned unknown outcome {outcome}"
        ))),
    }
}
