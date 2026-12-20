//! Exhausted-operation expiry and manual reconciliation of indeterminate operations and targets.

use super::*;

/// Bound one maintenance pass. Once a worker has crossed the point of no
/// return, an expired lease is never reclaimed and never guessed to have
/// failed: the durable state becomes `indeterminate` until an administrator
/// reconciles the real external outcome.
pub async fn expire_exhausted_operations_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    limit: i64,
) -> Result<u64> {
    anyhow::ensure!((1..=1000).contains(&limit), "invalid expiry batch size");
    // Migration 0216: the capability selects due operations with
    // `FOR UPDATE SKIP LOCKED` and ends each one: indeterminate past a point
    // of no return, canceled when a cancel was requested, failed otherwise.
    let rows = sqlx::query("SELECT * FROM northstar_api_operations_expire_exhausted($1)")
        .bind(limit)
        .fetch_all(&mut **tx)
        .await?;
    let mut expired = 0_u64;
    for row in rows {
        let operation = operation_from_row(&row)?;
        let status = format!("{:?}", operation.status).to_ascii_lowercase();
        let error_code = operation.error_code.clone();
        audit_operation_transition(
            tx,
            &operation,
            &status,
            json!({"error_code":error_code,"maintenance":true}),
        )
        .await?;
        expired += 1;
    }
    Ok(expired)
}

/// Resolve one indeterminate target after an operator has checked the actual
/// external system. The evidence note is mandatory and is written only to the
/// audit log; it must never contain a credential.
pub async fn reconcile_indeterminate_target_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    target_id: Uuid,
    input: &ManualReconciliation<'_>,
) -> Result<ManualReconcileOutcome> {
    anyhow::ensure!(
        !input.request_id.is_nil(),
        "reconciliation request id is invalid"
    );
    validate_manual_reconciliation_content(
        input.succeeded,
        input.result,
        input.error_code,
        input.evidence_note,
    )?;
    // Migration 0216: the capability re-checks the enabled administrator
    // under `FOR SHARE`, locks the parent and resolves the target. Migration
    // 0237 also requires the administrator's own live API session bearer.
    let row = sqlx::query(
        "SELECT outcome,parent_id,parent_request_id
         FROM northstar_api_operation_target_reconcile($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(target_id)
    .bind(input.reconciled_by)
    .bind(input.reconciler_auth_generation)
    .bind(input.succeeded)
    .bind(input.result)
    .bind(if input.succeeded {
        None
    } else {
        input.error_code
    })
    .bind(input.session_token)
    .fetch_optional(&mut **tx)
    .await?
    .context("invalid target reconciliation")?;
    let status = match row.try_get::<String, _>("outcome")?.as_str() {
        "not_found" => return Ok(ManualReconcileOutcome::NotFound),
        "not_indeterminate" => return Ok(ManualReconcileOutcome::NotIndeterminate),
        "succeeded" => "succeeded",
        "failed" => "failed",
        other => anyhow::bail!("unexpected target reconciliation outcome {other}"),
    };
    let parent_id: Uuid = row.try_get("parent_id")?;
    let parent_request_id: Uuid = row.try_get("parent_request_id")?;
    sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_audit_log_append($1,'api.operation.target_reconciled',$2,$3,$4,$5)",
    )
    .bind(input.reconciled_by)
    .bind(target_id.to_string())
    .bind(json!({
        "status":status,
        "evidence_note":input.evidence_note,
        "original_operation_request_id":parent_request_id,
    }))
    .bind(input.request_id)
    .bind(parent_id)
    .fetch_one(&mut **tx)
    .await
    .and_then(northstar_postgres::audit_log_appended)?;
    Ok(if input.succeeded {
        ManualReconcileOutcome::Succeeded
    } else {
        ManualReconcileOutcome::Failed
    })
}

/// Resolve the parent only after every indeterminate target was separately
/// reconciled. A success is accepted only when every fan-out target succeeded.
pub async fn reconcile_indeterminate_operation_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    operation_id: Uuid,
    input: &ManualReconciliation<'_>,
) -> Result<ManualReconcileOutcome> {
    anyhow::ensure!(
        !input.request_id.is_nil(),
        "reconciliation request id is invalid"
    );
    validate_manual_reconciliation_content(
        input.succeeded,
        input.result,
        input.error_code,
        input.evidence_note,
    )?;
    // Migration 0216: the capability re-checks the enabled administrator
    // under `FOR SHARE`, locks the operation, checks its targets and
    // resolves it. Migration 0237 also requires the administrator's own live
    // API session bearer.
    let outcome = sqlx::query_scalar::<_, Option<String>>(
        "SELECT northstar_api_operation_reconcile($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(operation_id)
    .bind(input.reconciled_by)
    .bind(input.reconciler_auth_generation)
    .bind(input.succeeded)
    .bind(input.result)
    .bind(if input.succeeded {
        None
    } else {
        input.error_code
    })
    .bind(input.session_token)
    .fetch_one(&mut **tx)
    .await?
    .context("invalid operation reconciliation")?;
    let status = match outcome.as_str() {
        "not_found" => return Ok(ManualReconcileOutcome::NotFound),
        "not_indeterminate" => return Ok(ManualReconcileOutcome::NotIndeterminate),
        "indeterminate_targets_remain" => {
            return Ok(ManualReconcileOutcome::IndeterminateTargetsRemain);
        }
        "targets_prevent_success" => return Ok(ManualReconcileOutcome::TargetsPreventSuccess),
        "succeeded" => "succeeded",
        "failed" => "failed",
        other => anyhow::bail!("unexpected operation reconciliation outcome {other}"),
    };
    let row = sqlx::query("SELECT * FROM api_operation_journal WHERE id=$1")
        .bind(operation_id)
        .fetch_one(&mut **tx)
        .await?;
    let reconciled = operation_from_row(&row)?;
    audit_operation_transition_for_request(
        tx,
        &reconciled,
        "manually_reconciled",
        json!({
            "by":input.reconciled_by,
            "status":status,
            "evidence_note":input.evidence_note,
            "original_operation_request_id":reconciled.request_id,
        }),
        input.request_id,
        Some(input.reconciled_by),
    )
    .await?;
    Ok(if input.succeeded {
        ManualReconcileOutcome::Succeeded
    } else {
        ManualReconcileOutcome::Failed
    })
}
