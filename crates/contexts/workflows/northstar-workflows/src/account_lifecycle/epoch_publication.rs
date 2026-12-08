//! Login-epoch publication inside a post-transport transaction.

use super::*;

/// Transactional form used to publish a login epoch and a replacement binding
/// lease in one post-transport commit.
///
/// The account is locked before the stage, the order of phase-two staging
/// and of account deletion, whose cascade removes the stage under the account
/// lock (C8-04). A stage whose epoch is not above the durable one lost to a
/// later login on the same device and publishes nothing: the caller rolls its
/// binding back rather than installing an epoch already stale (C8-01).
pub async fn publish_user_agent_login_epoch_in_transaction(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    operation_id: Uuid,
    connection_id: Uuid,
    user_id: Uuid,
    device_id: Uuid,
    expected_auth_generation: i64,
    allow_binding_claim: bool,
) -> Result<Option<i64>> {
    // Migration 0175: the capability locks the account row for update and
    // compares its generation, then locks the exact unexpired stage while its
    // connection holds a live lease (or, when allowed, a binding claim),
    // advances the durable epoch and consumes the stage. The runtime role
    // cannot write either epoch table.
    let epoch = sqlx::query_scalar::<_, Option<i64>>(
        "SELECT northstar_login_epoch_publish($1,$2,$3,$4,$5,$6)",
    )
    .bind(operation_id)
    .bind(connection_id)
    .bind(user_id)
    .bind(device_id)
    .bind(expected_auth_generation)
    .bind(allow_binding_claim)
    .fetch_one(&mut **tx)
    .await?;
    Ok(epoch)
}
