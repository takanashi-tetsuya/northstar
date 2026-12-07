//! Upload reservation authority. Object transfer and reconciliation use separate ports.

use uuid::Uuid;

use crate::UploadSlotRequest;

/// Typed answer of the reservation authority. Only `Reserved` created a row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UploadReservationOutcome {
    Reserved(Uuid),
    /// Account quota or deployment capacity denied admission.
    NotAdmitted,
    /// Capacity authority was contended; nothing was decided.
    Busy,
    /// The owning account is disabled or quiesced for deletion.
    OwnerInactive,
}

pub trait UploadRepository: Send + Sync {
    type Error;

    /// Atomically reserve account and deployment capacity for this token hash.
    fn reserve_slot(
        &self,
        request: &UploadSlotRequest<'_>,
        token_hash: &[u8],
    ) -> impl std::future::Future<Output = Result<UploadReservationOutcome, Self::Error>> + Send;
}
