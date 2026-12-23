//! Two-phase idempotency admission for mutations whose transaction does more
//! than a short write (C17-01).
//!
//! The cluster-wide `api_idempotency_capacity` row is locked by the
//! reservation and by the record insert trigger until commit. A mutation
//! that reserved inside its own transaction held that row while it verified a
//! proof, locked evidence or ran an administrator command, and every login,
//! registration and password change in the cluster saw `IdempotencyBusy`
//! meanwhile. The reservation now commits on its own with a short lease, and
//! the mutation transaction renews that lease as its first idempotency write.
//!
//! A mutation that does not commit a response releases its reservation, so
//! the request leaves no idempotency record, as it did when it reserved
//! inside its own transaction, and a corrected retry with the same key is
//! admitted at once instead of conflicting with the failed attempt. Only if
//! the process stops between the transactions, or the release fails, does
//! the short reservation lease remain; an exact retry takes the request over
//! after
//! [`IDEMPOTENCY_RESERVATION_LEASE_SECONDS`](crate::api_control::IDEMPOTENCY_RESERVATION_LEASE_SECONDS).
use crate::api_control::{
    abandon_idempotency_lease, resume_reserved_idempotency_lease_in_tx, yield_idempotency_lease,
    ApiControlKeyring, IdempotencyAcquire, IdempotencyLease,
};
use anyhow::Result;
use northstar_operations_core::api_mutations::{
    ApiMutationOutcome, ApiMutationRejection, IdempotencyRequest, IdempotentResponse,
};
use sqlx::{PgPool, Postgres, Transaction};

/// Why a reservation did not yield a lease for the mutation.
pub enum ReservationExit {
    Replay(IdempotentResponse),
    Rejected(ApiMutationRejection),
}

impl ReservationExit {
    pub fn outcome<T>(self) -> ApiMutationOutcome<T> {
        match self {
            Self::Replay(response) => ApiMutationOutcome::Replay(response),
            Self::Rejected(rejection) => ApiMutationOutcome::Rejected(rejection),
        }
    }
}

/// Reserve the request in `tx`, which has already authorized the actor, and
/// end that transaction: commit a new lease or a replay, roll back any other
/// outcome.
pub async fn commit_reservation(
    keyring: &ApiControlKeyring,
    mut tx: Transaction<'_, Postgres>,
    request: &IdempotencyRequest<'_>,
) -> Result<Result<IdempotencyLease, ReservationExit>> {
    let rejection =
        match crate::api_control::reserve_idempotency_in_tx(keyring, &mut tx, request).await? {
            IdempotencyAcquire::Acquired(lease) => {
                tx.commit().await?;
                return Ok(Ok(lease));
            }
            IdempotencyAcquire::Replay(response) => {
                tx.commit().await?;
                return Ok(Err(ReservationExit::Replay(response)));
            }
            IdempotencyAcquire::FingerprintConflict | IdempotencyAcquire::RotationConflict => {
                ApiMutationRejection::IdempotencyConflict
            }
            IdempotencyAcquire::ReplayInvalidated => ApiMutationRejection::ReplayInvalidated,
            IdempotencyAcquire::Busy {
                retry_after_seconds,
            } => ApiMutationRejection::Busy {
                retry_after: retry_after_seconds,
            },
            IdempotencyAcquire::CapacityLimited {
                retry_after_seconds,
            } => ApiMutationRejection::CapacityLimited {
                retry_after: retry_after_seconds,
            },
            IdempotencyAcquire::InProgress {
                retry_after_seconds,
            } => ApiMutationRejection::InProgress {
                retry_after: retry_after_seconds,
            },
        };
    tx.rollback().await?;
    Ok(Err(ReservationExit::Rejected(rejection)))
}

/// Fence the mutation transaction with the reserved lease and renew it to the
/// request's full lease. `false` means an exact retry took the request over
/// after the reservation lease lapsed; that retry now owns it.
pub async fn resume_reservation_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    lease: &IdempotencyLease,
    request: &IdempotencyRequest<'_>,
) -> Result<bool> {
    resume_reserved_idempotency_lease_in_tx(tx, lease, request.lease_seconds).await
}

/// The rejection for a reservation that a retry took over.
pub fn taken_over() -> ApiMutationRejection {
    ApiMutationRejection::InProgress { retry_after: 1 }
}

/// Release the reservation of a mutation that did not commit a response.
/// The record is deleted, unless an earlier attempt committed its anti-abuse
/// marker: that record keeps the marker and only yields its lease. The lease
/// token fences both, so a committed response or a retry that took the
/// request over is never touched. A failed release leaves the short
/// reservation lease to expire.
pub async fn release(pool: &PgPool, lease: &IdempotencyLease) {
    let released = if lease.guard_verified {
        yield_idempotency_lease(pool, lease).await
    } else {
        abandon_idempotency_lease(pool, lease).await
    };
    if let Err(error) = released {
        tracing::warn!(
            record_id = %lease.record_id,
            ?error,
            "idempotency reservation release failed"
        );
    }
}

/// Give the lease back after a request failed without an answer, such as on
/// database contention. The exact retry can then start at once; otherwise it
/// would be told, until the full lease ends, that the request is in progress.
/// A committed anti-abuse marker stays, so that retry needs no second proof.
/// The lease token fences a committed response and a newer owner.
pub async fn yield_after_failure<T>(
    pool: &PgPool,
    lease: &IdempotencyLease,
    outcome: Result<T>,
) -> Result<T> {
    if outcome.is_err() {
        if let Err(error) = yield_idempotency_lease(pool, lease).await {
            tracing::warn!(
                record_id = %lease.record_id,
                ?error,
                "failed request could not give its idempotency lease back"
            );
        }
    }
    outcome
}

/// End a mutation that holds `lease`: anything but a committed response
/// releases the reservation.
pub async fn settle<T, E>(
    pool: &PgPool,
    lease: &IdempotencyLease,
    outcome: Result<ApiMutationOutcome<T>, E>,
) -> Result<ApiMutationOutcome<T>, E> {
    if !matches!(outcome, Ok(ApiMutationOutcome::Committed(_))) {
        release(pool, lease).await;
    }
    outcome
}
