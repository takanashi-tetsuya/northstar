//! Login-epoch publication inside a post-transport transaction.

use super::*;

/// Transactional form used to publish a login epoch and a replacement binding
/// lease in one post-transport commit.
pub async fn publish_user_agent_login_epoch_in_transaction(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    operation_id: Uuid,
    connection_id: Uuid,
    user_id: Uuid,
    device_id: Uuid,
    expected_auth_generation: i64,
    allow_binding_claim: bool,
) -> Result<Option<i64>> {
    let epoch = sqlx::query_scalar::<_, i64>(
        "SELECT stage.epoch
           FROM user_agent_login_epoch_stages stage
          WHERE stage.operation_id=$1 AND stage.connection_id=$2
            AND stage.user_id=$3 AND stage.device_id=$4
            AND stage.auth_generation=$5 AND stage.expires_at>clock_timestamp()
            AND (
                EXISTS (
                    SELECT 1 FROM deployment_session_leases lease
                     WHERE lease.connection_id=stage.connection_id
                       AND lease.user_id=stage.user_id
                       AND lease.lease_until>clock_timestamp()
                )
                OR ($6 AND EXISTS (
                    SELECT 1 FROM deployment_session_binding_claims claim
                     WHERE claim.connection_id=stage.connection_id
                       AND claim.user_id=stage.user_id
                       AND claim.expires_at>clock_timestamp()
                ))
            )
          FOR UPDATE OF stage",
    )
    .bind(operation_id)
    .bind(connection_id)
    .bind(user_id)
    .bind(device_id)
    .bind(expected_auth_generation)
    .bind(allow_binding_claim)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(epoch) = epoch else {
        return Ok(None);
    };
    // Lock the account after the stage, the order of the former joined
    // FOR UPDATE OF stage,u. The runtime role has no UPDATE on users, so the
    // account lock uses the reviewed row-lock capability and the stage's
    // generation is compared with the locked row version.
    let account_current = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(
             SELECT 1 FROM northstar_lock_user_rows_update(ARRAY[$1::uuid]) u
              WHERE NOT u.is_disabled AND u.auth_generation=$2
         )",
    )
    .bind(user_id)
    .bind(expected_auth_generation)
    .fetch_one(&mut **tx)
    .await?;
    if !account_current {
        return Ok(None);
    }
    sqlx::query(
        "INSERT INTO user_agent_login_epochs(user_id,device_id,epoch)
         VALUES($1,$2,$3)
         ON CONFLICT(user_id,device_id) DO UPDATE
         SET epoch=GREATEST(user_agent_login_epochs.epoch,EXCLUDED.epoch),
             updated_at=clock_timestamp()",
    )
    .bind(user_id)
    .bind(device_id)
    .bind(epoch)
    .execute(&mut **tx)
    .await?;
    let deleted = sqlx::query(
        "DELETE FROM user_agent_login_epoch_stages
          WHERE operation_id=$1 AND connection_id=$2",
    )
    .bind(operation_id)
    .bind(connection_id)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    anyhow::ensure!(
        deleted == 1,
        "staged login epoch publication fence was lost"
    );
    Ok(Some(epoch))
}
