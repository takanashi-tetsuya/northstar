//! An administrator replaces the forgotten password of another account.

use super::*;

/// Why an administrator could not reset an account's password.
#[derive(Debug, thiserror::Error)]
pub enum PasswordResetError {
    #[error("user does not exist")]
    NotFound,
    #[error("administrator authorization changed")]
    Unauthorized,
    #[error("change your own password in the account settings, where the current one is checked")]
    SelfMutation,
    #[error("the account is being deleted")]
    PendingDeletion,
    #[error("password reset backend failed")]
    Internal(#[source] anyhow::Error),
}

/// Replace the password verifiers of `target_id` in `tx` and end its sessions,
/// after revalidating the administrator and its exact bearer. Returns the
/// target's credential generation before the change, which the caller's
/// session cleanup disconnects.
pub async fn reset_password_admin_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: Uuid,
    actor_generation: i64,
    presented_session: &str,
    target_id: Uuid,
    credentials: &auth::PasswordCredentials,
    request_id: Option<Uuid>,
) -> std::result::Result<i64, PasswordResetError> {
    let internal = |error: anyhow::Error| PasswordResetError::Internal(error);
    let scram_iterations =
        i32::try_from(credentials.scram_iterations).map_err(|error| internal(error.into()))?;
    let sha1_iterations = credentials
        .scram_sha1_stored_key
        .as_ref()
        .map(|_| scram_iterations);
    let outcome: i64 = sqlx::query_scalar(
        "SELECT northstar_user_reset_password_api(
            $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
    )
    .bind(actor_id)
    .bind(actor_generation)
    .bind(presented_session)
    .bind(target_id)
    .bind(&credentials.hash)
    .bind(&credentials.scram_salt)
    .bind(scram_iterations)
    .bind(&credentials.scram_stored_key)
    .bind(&credentials.scram_server_key)
    .bind(&credentials.scram_sha1_salt)
    .bind(sha1_iterations)
    .bind(&credentials.scram_sha1_stored_key)
    .bind(&credentials.scram_sha1_server_key)
    .bind(request_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|error| internal(error.into()))?;
    match outcome {
        generation if generation >= 0 => Ok(generation),
        -1 => Err(PasswordResetError::NotFound),
        -2 => Err(PasswordResetError::Unauthorized),
        -3 => Err(PasswordResetError::SelfMutation),
        -4 => Err(PasswordResetError::PendingDeletion),
        _ => Err(internal(anyhow::anyhow!(
            "password reset capability returned unknown outcome {outcome}"
        ))),
    }
}
