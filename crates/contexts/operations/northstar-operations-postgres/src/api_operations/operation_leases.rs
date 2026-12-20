//! API operation claims, leases, completion, failure, retry and cancellation.

use super::*;

/// Avoid an empty claim transaction without caching the absence of work.
/// Every pending/running row must reach the original claim path: even a future
/// retry or a live lease can need authorization, cancellation or expiry work.
/// The same statement checks the empty claim's schema/ACL dependencies and
/// writable transaction state; losing authority must never look like idleness.
/// Since migration 0216 the claim runs in a capability, so the probe checks
/// EXECUTE on it in place of column UPDATE privileges.
pub async fn operation_work_pending<'e, E>(
    executor: E,
    worker_id: Uuid,
    lease_seconds: i64,
) -> Result<bool>
where
    E: sqlx::Executor<'e, Database = Postgres>,
{
    validate_operation_claim(worker_id, lease_seconds)?;
    let row = sqlx::query(
        "WITH required(name,read_columns,write_columns,select_all) AS (VALUES
             ('api_operation_journal',
              ARRAY['id','authorization_policy','status','point_of_no_return_at',
                    'lease_expires_at','actor_subject_id','actor_auth_generation',
                    'created_at','cancel_requested_at','attempts','max_attempts',
                    'deadline_at','next_attempt_at'],
              ARRAY[]::TEXT[], TRUE),
             ('users', ARRAY['id','auth_generation','is_admin','is_disabled'],
              ARRAY[]::TEXT[], FALSE),
             ('api_operation_targets',
              ARRAY['operation_id','status','lease_expires_at',
                    'point_of_no_return_at','deadline_at'],
              ARRAY[]::TEXT[], FALSE)
         ), relations AS (
             SELECT required.*,pg_catalog.to_regclass(name) AS relation_id
             FROM required
         )
         SELECT EXISTS(SELECT 1 FROM api_operation_journal
                       WHERE status IN ('pending','running')) AS has_work,
                pg_catalog.current_setting('transaction_read_only')='off' AS writable,
                (SELECT bool_and(COALESCE(pg_catalog.has_function_privilege(current_user,
                    pg_catalog.to_regprocedure(capability.signature),'EXECUTE'),FALSE))
                 FROM pg_catalog.unnest(ARRAY[
                     'northstar_api_operations_expire_exhausted(bigint)',
                     'northstar_api_operations_reject_revoked(bigint)',
                     'northstar_api_operation_claim(uuid,bigint)'
                 ]) AS capability(signature))
                AND (SELECT bool_and(COALESCE(
                    relation.relation_id IS NOT NULL
                    AND pg_catalog.has_schema_privilege(
                        current_user,table_info.relnamespace,'USAGE')
                    AND NOT EXISTS (
                        SELECT 1 FROM pg_catalog.unnest(
                            relation.read_columns || relation.write_columns
                        ) AS expected(name)
                        WHERE NOT EXISTS (
                            SELECT 1 FROM pg_catalog.pg_attribute AS column_info
                            WHERE column_info.attrelid=relation.relation_id
                              AND column_info.attnum>0 AND NOT column_info.attisdropped
                              AND column_info.attname=expected.name
                        )
                    )
                    AND CASE WHEN pg_catalog.has_table_privilege(
                        current_user,relation.relation_id,'SELECT') THEN TRUE
                    ELSE COALESCE((
                        SELECT bool_and(pg_catalog.has_column_privilege(
                            current_user,relation.relation_id,column_info.attnum,'SELECT'))
                        FROM pg_catalog.pg_attribute AS column_info
                        WHERE column_info.attrelid=relation.relation_id
                          AND column_info.attnum>0 AND NOT column_info.attisdropped
                          AND (relation.select_all
                               OR column_info.attname=ANY(relation.read_columns))
                    ),FALSE) END
                    AND CASE WHEN pg_catalog.cardinality(relation.write_columns)=0 THEN TRUE
                    WHEN pg_catalog.has_table_privilege(
                        current_user,relation.relation_id,'UPDATE') THEN TRUE
                    ELSE COALESCE((
                        SELECT bool_and(pg_catalog.has_column_privilege(
                            current_user,relation.relation_id,column_info.attnum,'UPDATE'))
                        FROM pg_catalog.pg_attribute AS column_info
                        WHERE column_info.attrelid=relation.relation_id
                          AND column_info.attnum>0 AND NOT column_info.attisdropped
                          AND column_info.attname=ANY(relation.write_columns)
                    ),FALSE) END,
                    FALSE))
                 FROM relations AS relation
                 LEFT JOIN pg_catalog.pg_class AS table_info
                   ON table_info.oid=relation.relation_id) AS authority_valid",
    )
    .fetch_one(executor)
    .await
    .context("could not inspect durable operation work")?;
    anyhow::ensure!(
        row.try_get::<bool, _>("writable")?,
        "durable operation database is read-only"
    );
    anyhow::ensure!(
        row.try_get::<bool, _>("authority_valid")?,
        "durable operation claim permissions or schema are unavailable"
    );
    Ok(row.try_get("has_work")?)
}

pub async fn claim_operation_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    worker_id: Uuid,
    lease_seconds: i64,
) -> Result<Option<OperationLease>> {
    validate_operation_claim(worker_id, lease_seconds)?;
    expire_exhausted_operations_in_tx(tx, 64).await?;
    reject_revoked_operations_in_tx(tx, 64).await?;
    // Migration 0216: the capability picks one due operation with
    // `FOR UPDATE SKIP LOCKED` and leases it with a token it chooses.
    let row = sqlx::query("SELECT * FROM northstar_api_operation_claim($1,$2)")
        .bind(worker_id)
        .bind(lease_seconds)
        .fetch_optional(&mut **tx)
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let lease_token: Uuid = row.try_get("lease_token")?;
    let operation = operation_from_row(&row)?;
    audit_operation_transition(
        tx,
        &operation,
        "claimed",
        json!({"worker_id":worker_id,"attempt":operation.attempts}),
    )
    .await?;
    Ok(Some(OperationLease {
        operation,
        worker_id,
        lease_token,
    }))
}

pub async fn renew_operation_lease_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    lease: &OperationLease,
    lease_seconds: i64,
) -> Result<bool> {
    anyhow::ensure!(
        (5..=300).contains(&lease_seconds),
        "invalid operation lease"
    );
    Ok(sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_api_operation_lease_renew($1,$2,$3,$4)",
    )
    .bind(lease.operation.id)
    .bind(lease.worker_id)
    .bind(lease.lease_token)
    .bind(lease_seconds)
    .fetch_one(&mut **tx)
    .await?
        == Some(true))
}

#[cfg(any(test, feature = "test-support"))]
pub async fn mark_operation_point_of_no_return_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    lease: &OperationLease,
) -> Result<bool> {
    Ok(sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_api_operation_point_of_no_return_mark($1,$2,$3)",
    )
    .bind(lease.operation.id)
    .bind(lease.worker_id)
    .bind(lease.lease_token)
    .fetch_one(&mut **tx)
    .await?
        == Some(true))
}

pub async fn succeed_operation_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    lease: &OperationLease,
    result: &Value,
) -> Result<bool> {
    validate_json(result, MAX_RESULT_BYTES, "operation result")?;
    let row = sqlx::query("SELECT * FROM northstar_api_operation_succeed($1,$2,$3,$4)")
        .bind(lease.operation.id)
        .bind(lease.worker_id)
        .bind(lease.lease_token)
        .bind(result)
        .fetch_optional(&mut **tx)
        .await?;
    let Some(row) = row else {
        return Ok(false);
    };
    let operation = operation_from_row(&row)?;
    audit_operation_transition(tx, &operation, "succeeded", json!({})).await?;
    Ok(true)
}

pub(super) async fn lock_current_operation_lease(
    tx: &mut Transaction<'_, Postgres>,
    lease: &OperationLease,
) -> Result<Option<OperationRecord>> {
    let row = sqlx::query("SELECT * FROM northstar_api_operation_lease_lock($1,$2,$3)")
        .bind(lease.operation.id)
        .bind(lease.worker_id)
        .bind(lease.lease_token)
        .fetch_optional(&mut **tx)
        .await?;
    row.as_ref().map(operation_from_row).transpose()
}

pub(super) async fn finalize_parent_cancel_if_targets_acked(
    tx: &mut Transaction<'_, Postgres>,
    parent_id: Uuid,
) -> Result<()> {
    let row = sqlx::query("SELECT * FROM northstar_api_operation_cancel_finalize($1)")
        .bind(parent_id)
        .fetch_optional(&mut **tx)
        .await?;
    if let Some(row) = row {
        let operation = operation_from_row(&row)?;
        audit_operation_transition(
            tx,
            &operation,
            "canceled",
            json!({"targets_acknowledged":true}),
        )
        .await?;
    }
    Ok(())
}

pub async fn fail_operation_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    lease: &OperationLease,
    error_code: &str,
    result: Option<&Value>,
) -> Result<bool> {
    validate_error_code(error_code)?;
    if let Some(result) = result {
        validate_json(result, MAX_RESULT_BYTES, "operation result")?;
    }
    // Migration 0216: the capability locks the lease, refuses while a target
    // runs, fails the pending targets and then the operation.
    let row = sqlx::query("SELECT * FROM northstar_api_operation_fail($1,$2,$3,$4,$5)")
        .bind(lease.operation.id)
        .bind(lease.worker_id)
        .bind(lease.lease_token)
        .bind(error_code)
        .bind(result)
        .fetch_optional(&mut **tx)
        .await?;
    let Some(row) = row else {
        return Ok(false);
    };
    let operation = operation_from_row(&row)?;
    audit_operation_transition(tx, &operation, "failed", json!({"error_code":error_code})).await?;
    Ok(true)
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn retry_backoff_seconds(id: Uuid, attempts: i32) -> i64 {
    let exponent = u32::try_from(attempts.saturating_sub(1))
        .unwrap_or_default()
        .min(8);
    let base = 1_i64.checked_shl(exponent).unwrap_or(256).min(240);
    let jitter_window = (base / 4).max(1);
    let jitter = i64::from(id.as_bytes()[15]) % (jitter_window + 1);
    (base + jitter).min(300)
}

#[cfg(any(test, feature = "test-support"))]
pub async fn retry_operation_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    lease: &OperationLease,
    error_code: &str,
) -> Result<RetryOutcome> {
    validate_error_code(error_code)?;
    let Some(operation) = lock_current_operation_lease(tx, lease).await? else {
        return Ok(RetryOutcome::LostLease);
    };
    let has_nonterminal_targets = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM api_operation_targets
         WHERE operation_id=$1 AND status IN ('pending','running'))",
    )
    .bind(operation.id)
    .fetch_one(&mut **tx)
    .await?;
    if has_nonterminal_targets {
        return Ok(RetryOutcome::LostLease);
    }
    if operation.cancel_requested_at.is_some() && operation.point_of_no_return_at.is_none() {
        return if acknowledge_operation_cancel_in_tx(tx, lease).await? {
            Ok(RetryOutcome::Canceled)
        } else {
            Ok(RetryOutcome::LostLease)
        };
    }
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut **tx)
        .await?;
    let retry_after_seconds = retry_backoff_seconds(operation.id, operation.attempts);
    let retry_at = now + northstar_time::Duration::seconds(retry_after_seconds);
    if operation.attempts >= operation.max_attempts || retry_at >= operation.deadline_at {
        return if fail_operation_in_tx(tx, lease, error_code, None).await? {
            Ok(RetryOutcome::Failed)
        } else {
            Ok(RetryOutcome::LostLease)
        };
    }
    let changed = sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_api_operation_retry_schedule($1,$2,$3,$4,$5)",
    )
    .bind(operation.id)
    .bind(lease.worker_id)
    .bind(lease.lease_token)
    .bind(error_code)
    .bind(retry_at)
    .fetch_one(&mut **tx)
    .await?;
    if changed != Some(true) {
        return Ok(RetryOutcome::LostLease);
    }
    let mut pending = operation;
    pending.status = OperationStatus::Pending;
    audit_operation_transition(
        tx,
        &pending,
        "retry_scheduled",
        json!({"error_code":error_code,"retry_after_seconds":retry_after_seconds}),
    )
    .await?;
    Ok(RetryOutcome::Pending {
        retry_after_seconds,
    })
}

pub async fn request_operation_cancel_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    operation_id: Uuid,
    canceled_by: Uuid,
    canceled_by_bearer: &str,
    request_id: Uuid,
) -> Result<CancelOutcome> {
    anyhow::ensure!(!canceled_by.is_nil(), "cancel actor must not be nil");
    anyhow::ensure!(!request_id.is_nil(), "cancel request id must not be nil");
    // Migration 0216: lock through the capability, then read the kind and
    // the targets; the cancel capabilities re-check both under the lock.
    let row = sqlx::query("SELECT * FROM northstar_api_operation_lock($1)")
        .bind(operation_id)
        .fetch_optional(&mut **tx)
        .await?;
    let Some(row) = row else {
        return Ok(CancelOutcome::NotFound);
    };
    let operation = operation_from_row(&row)?;
    if operation.status.is_terminal() {
        return Ok(CancelOutcome::AlreadyTerminal);
    }
    let row = sqlx::query(
        "SELECT kind.supports_cancel,
                EXISTS(SELECT 1 FROM api_operation_targets AS target
                       WHERE target.operation_id=$1
                         AND target.point_of_no_return_at IS NOT NULL)
                    AS target_point_of_no_return
         FROM api_operation_kinds AS kind WHERE kind.kind=$2",
    )
    .bind(operation_id)
    .bind(&operation.kind)
    .fetch_one(&mut **tx)
    .await?;
    if !row.get::<bool, _>("supports_cancel") {
        return Ok(CancelOutcome::NotCancelable);
    }
    if operation.point_of_no_return_at.is_some() || row.get::<bool, _>("target_point_of_no_return")
    {
        return Ok(CancelOutcome::PastPointOfNoReturn);
    }
    if operation.status == OperationStatus::Pending {
        // Migration 0241: both cancel capabilities prove the canceling
        // administrator with the bearer before they touch the operation.
        let row = sqlx::query("SELECT * FROM northstar_api_operation_cancel_pending($1,$2,$3)")
            .bind(operation_id)
            .bind(canceled_by)
            .bind(canceled_by_bearer)
            .fetch_optional(&mut **tx)
            .await?
            .context("locked pending operation could not be canceled")?;
        let canceled = operation_from_row(&row)?;
        audit_operation_transition_for_request(
            tx,
            &canceled,
            "canceled",
            json!({
                "by":canceled_by,
                "original_operation_request_id":operation.request_id,
            }),
            request_id,
            Some(canceled_by),
        )
        .await?;
        return Ok(CancelOutcome::Canceled);
    }
    let requested = sqlx::query_scalar::<_, Option<bool>>(
        "SELECT northstar_api_operation_cancel_request($1,$2,$3)",
    )
    .bind(operation_id)
    .bind(canceled_by)
    .bind(canceled_by_bearer)
    .fetch_one(&mut **tx)
    .await?;
    anyhow::ensure!(
        requested == Some(true),
        "locked running operation could not record its cancel request"
    );
    audit_operation_transition_for_request(
        tx,
        &operation,
        "cancel_requested",
        json!({
            "by":canceled_by,
            "original_operation_request_id":operation.request_id,
        }),
        request_id,
        Some(canceled_by),
    )
    .await?;
    Ok(CancelOutcome::Requested)
}

pub async fn acknowledge_operation_cancel_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    lease: &OperationLease,
) -> Result<bool> {
    // Migration 0216: the capability checks the lease, the cancel request and
    // that no target runs, then cancels the pending targets and the operation.
    let row = sqlx::query("SELECT * FROM northstar_api_operation_cancel_acknowledge($1,$2,$3)")
        .bind(lease.operation.id)
        .bind(lease.worker_id)
        .bind(lease.lease_token)
        .fetch_optional(&mut **tx)
        .await?;
    let Some(row) = row else {
        return Ok(false);
    };
    let operation = operation_from_row(&row)?;
    audit_operation_transition(tx, &operation, "canceled", json!({})).await?;
    Ok(true)
}
