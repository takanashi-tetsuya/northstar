//! API operation target enqueue, claims, leases, completion and cancellation acknowledgement.

use super::*;

pub async fn enqueue_operation_target_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    input: &EnqueueOperationTarget<'_>,
) -> Result<OperationTargetRecord> {
    anyhow::ensure!(
        !input.target_key.is_empty() && input.target_key.len() <= MAX_TARGET_BYTES,
        "operation target key is invalid"
    );
    anyhow::ensure!(input.ordinal >= 0, "operation target ordinal is invalid");
    anyhow::ensure!(
        (1..=1000).contains(&input.max_attempts),
        "invalid target attempt budget"
    );
    anyhow::ensure!(
        (1..=604_800).contains(&input.deadline_seconds),
        "invalid target deadline"
    );
    validate_json(
        input.payload,
        MAX_TARGET_PAYLOAD_BYTES,
        "operation target payload",
    )?;
    anyhow::ensure!(
        !contains_secret_key(input.payload),
        "operation target payload must not contain credentials or private keys"
    );
    // Migration 0216: the capability locks the parent, checks that it still
    // accepts targets and inserts or returns the identical target.
    let row =
        sqlx::query("SELECT * FROM northstar_api_operation_target_enqueue($1,$2,$3,$4,$5,$6)")
            .bind(input.operation_id)
            .bind(input.target_key)
            .bind(input.ordinal)
            .bind(input.payload)
            .bind(input.max_attempts)
            .bind(input.deadline_seconds)
            .fetch_optional(&mut **tx)
            .await?;
    if let Some(row) = row {
        return target_from_row(&row);
    }
    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM api_operation_journal WHERE id=$1)",
    )
    .bind(input.operation_id)
    .fetch_one(&mut **tx)
    .await?;
    anyhow::ensure!(exists, "operation does not exist");
    anyhow::bail!("operation cannot accept targets")
}

pub async fn claim_operation_target_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    operation_id: Uuid,
    worker_id: Uuid,
    lease_seconds: i64,
) -> Result<Option<OperationTargetLease>> {
    anyhow::ensure!(!worker_id.is_nil(), "worker id must not be nil");
    anyhow::ensure!((5..=300).contains(&lease_seconds), "invalid target lease");
    expire_exhausted_operations_in_tx(tx, 64).await?;
    // Migration 0216: the capability locks the running parent, checks that
    // its effect is authorized and leases one due target with
    // `FOR UPDATE SKIP LOCKED` and a token it chooses.
    let row = sqlx::query("SELECT * FROM northstar_api_operation_target_claim($1,$2,$3)")
        .bind(operation_id)
        .bind(worker_id)
        .bind(lease_seconds)
        .fetch_optional(&mut **tx)
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some(OperationTargetLease {
        lease_token: row.try_get("lease_token")?,
        target: target_from_row(&row)?,
        worker_id,
    }))
}

pub async fn renew_operation_target_lease_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    lease: &OperationTargetLease,
    lease_seconds: i64,
) -> Result<bool> {
    anyhow::ensure!((5..=300).contains(&lease_seconds), "invalid target lease");
    Ok(sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_api_operation_target_lease_renew($1,$2,$3,$4)",
    )
    .bind(lease.target.id)
    .bind(lease.worker_id)
    .bind(lease.lease_token)
    .bind(lease_seconds)
    .fetch_one(&mut **tx)
    .await?
        == Some(true))
}

pub async fn mark_operation_target_point_of_no_return_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    lease: &OperationTargetLease,
) -> Result<bool> {
    Ok(sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_api_operation_target_point_of_no_return_mark($1,$2,$3)",
    )
    .bind(lease.target.id)
    .bind(lease.worker_id)
    .bind(lease.lease_token)
    .fetch_one(&mut **tx)
    .await?
        == Some(true))
}

pub async fn succeed_operation_target_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    lease: &OperationTargetLease,
    result: &Value,
) -> Result<bool> {
    validate_json(result, MAX_RESULT_BYTES, "operation target result")?;
    Ok(sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_api_operation_target_succeed($1,$2,$3,$4)",
    )
    .bind(lease.target.id)
    .bind(lease.worker_id)
    .bind(lease.lease_token)
    .bind(result)
    .fetch_one(&mut **tx)
    .await?
        == Some(true))
}

/// Record an effect whose outcome cannot be proved after the target crossed
/// its point of no return.  This is deliberately different from an ordinary
/// failure: the effect may have happened partially (or completely) before the
/// executor returned an error, so retrying or claiming that it failed would
/// both be unsafe.  The parent and the affected target remain terminally
/// `indeterminate` until an administrator records evidence through the
/// reconciliation API.
pub async fn mark_operation_target_indeterminate_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    parent_lease: &OperationLease,
    target_lease: &OperationTargetLease,
    error_code: &str,
    result: Option<&Value>,
) -> Result<bool> {
    validate_error_code(error_code)?;
    if let Some(result) = result {
        validate_json(result, MAX_RESULT_BYTES, "operation target result")?;
    }
    // Migration 0216: the capability needs both current leases (the parent's
    // own token fences the journal row, never the target's), refuses while
    // another target runs, and records the target, the pending targets and
    // the parent in one call.
    let row = sqlx::query(
        "SELECT * FROM northstar_api_operation_target_mark_indeterminate(
             $1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(parent_lease.operation.id)
    .bind(parent_lease.worker_id)
    .bind(parent_lease.lease_token)
    .bind(target_lease.target.id)
    .bind(target_lease.worker_id)
    .bind(target_lease.lease_token)
    .bind(error_code)
    .bind(result)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else {
        return Ok(false);
    };
    let operation = operation_from_row(&row)?;
    audit_operation_transition(
        tx,
        &operation,
        "indeterminate",
        json!({"error_code":error_code,"effect_returned_error":true}),
    )
    .await?;
    Ok(true)
}

pub async fn acknowledge_operation_target_cancel_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    lease: &OperationTargetLease,
) -> Result<bool> {
    let changed = sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_api_operation_target_cancel_acknowledge($1,$2,$3)",
    )
    .bind(lease.target.id)
    .bind(lease.worker_id)
    .bind(lease.lease_token)
    .fetch_one(&mut **tx)
    .await?
        == Some(true);
    if changed {
        finalize_parent_cancel_if_targets_acked(tx, lease.target.operation_id).await?;
    }
    Ok(changed)
}
