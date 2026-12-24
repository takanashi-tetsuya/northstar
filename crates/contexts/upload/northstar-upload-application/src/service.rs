//! Application boundary for XEP-0363 slot admission.
//!
//! The protocol layer validates XML and renders URLs. This service validates
//! the reservation and safety gate, creates the bearer, and commits only its
//! hash through the atomic reservation port.

use crate::maintenance::{CommittedUploadIdentity, PromotedUploadProjection};
use crate::safety::UploadSafetyGate;
use crate::store::UploadStore;
use crate::{
    validate_upload_slot_request, UploadIoClass, UploadRepository, UploadReservationOutcome,
    UploadSlotAdmission, UploadSlotRequest, UploadSlotRequestCommand,
};
use anyhow::Result;
use northstar_auth_core as auth;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone, Debug)]
pub struct UploadSlot {
    pub id: Uuid,
    pub content_type: String,
    pub size: i64,
    pub remaining_seconds: u64,
    pub storage_backend: String,
    pub storage_object_key: Option<String>,
    pub storage_object_version: Option<String>,
}

#[derive(Debug)]
pub struct UploadLease {
    pub slot: UploadSlot,
    pub claim_token: Uuid,
    /// Monotonic database fence for this exact attempt.
    pub storage_fence: i64,
    /// Bounded by PostgreSQL's clock, not the application host clock.
    pub remaining_seconds: u64,
}

#[derive(Debug)]
pub enum UploadClaimOutcome {
    Acquired(UploadLease),
    Replay {
        slot: UploadSlot,
        content_sha256: [u8; 32],
    },
    InProgress {
        retry_after_seconds: u64,
    },
    Rejected,
}

/// Confirm a replay only after the request and the stored object have both
/// been checked against the immutable digest returned by the slot claim.
pub struct UploadReplayCommand<'a> {
    pub id: Uuid,
    pub token_hash: &'a [u8],
    pub committed_sha256: [u8; 32],
    pub presented_sha256: [u8; 32],
}

impl UploadReplayCommand<'_> {
    pub fn presented_bytes_match(&self) -> bool {
        self.presented_sha256 == self.committed_sha256
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UploadReplayOutcome {
    Confirmed,
    DifferentBytes,
    StoredObjectMismatch,
    Invalidated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UploadRenewOutcome {
    Renewed,
    Busy,
    Lost,
}

pub struct UploadStageProjection<'a> {
    pub id: Uuid,
    pub claim_token: Uuid,
    pub storage_backend: &'a str,
    pub stage_key: &'a str,
    pub stage_version: Option<&'a str>,
    pub object_key: &'a str,
    pub content_sha256: &'a [u8; 32],
    pub size: u64,
    pub storage_fence: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UploadStageHandoffOutcome {
    Recorded,
    NotRecorded { cleanup: UploadStageCleanup },
}

#[derive(Clone, Copy)]
pub struct PromotionClaim {
    pub id: Uuid,
    pub storage_attempt: Uuid,
    pub storage_fence: i64,
    pub promotion_claim_token: Uuid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcquirePromotionOutcome {
    Busy,
    Ready(Uuid),
    Retired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FinalizePromotionOutcome {
    Committed,
    ConcurrentlyCommitted,
    Retired,
    Indeterminate,
}

pub struct FinalizePromotionCommand<'a> {
    pub projection: PromotedUploadProjection<'a>,
    /// Cleanup follows the identity returned by the write, not a fresh
    /// inference from the promoted object's locator.
    pub stage_key: &'a str,
    pub stage_object_key: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UploadStageCleanup {
    Abort,
    Retain,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FinalizePromotionResult {
    pub outcome: FinalizePromotionOutcome,
    pub stage_cleanup: UploadStageCleanup,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserUploadDeleteOutcome {
    Accepted,
    Unauthorized,
}

/// Upload request lease and replay authority; each operation owns its SQL
/// connection and completes before the caller can touch object storage.
pub trait UploadLifecycleRepository: Send + Sync {
    fn claim_slot(
        &self,
        id: Uuid,
        token_hash: &[u8],
        lease_seconds: i64,
    ) -> impl std::future::Future<Output = Result<UploadClaimOutcome>> + Send;

    fn record_replay(
        &self,
        id: Uuid,
        token_hash: &[u8],
        content_sha256: &[u8; 32],
    ) -> impl std::future::Future<Output = Result<bool>> + Send;

    fn renew_claim(
        &self,
        id: Uuid,
        claim_token: Uuid,
        lease_seconds: i64,
    ) -> impl std::future::Future<Output = Result<UploadRenewOutcome>> + Send;

    fn release_claim(
        &self,
        id: Uuid,
        claim_token: Uuid,
    ) -> impl std::future::Future<Output = Result<bool>> + Send;

    fn record_stage(
        &self,
        projection: UploadStageProjection<'_>,
    ) -> impl std::future::Future<Output = Result<bool>> + Send;

    fn claim_promotion(
        &self,
        id: Uuid,
        storage_attempt: Uuid,
        storage_fence: i64,
    ) -> impl std::future::Future<Output = Result<Option<Uuid>>> + Send;

    fn begin_promotion(
        &self,
        claim: PromotionClaim,
    ) -> impl std::future::Future<Output = Result<bool>> + Send;

    fn retire_promotion(
        &self,
        claim: PromotionClaim,
    ) -> impl std::future::Future<Output = Result<bool>> + Send;

    fn defer_promotion(
        &self,
        claim: PromotionClaim,
    ) -> impl std::future::Future<Output = Result<bool>> + Send;

    fn complete_promotion(
        &self,
        projection: PromotedUploadProjection<'_>,
    ) -> impl std::future::Future<Output = Result<bool>> + Send;

    fn attempt_committed(
        &self,
        identity: CommittedUploadIdentity<'_>,
    ) -> impl std::future::Future<Output = Result<bool>> + Send;

    fn public_file(
        &self,
        id: Uuid,
    ) -> impl std::future::Future<Output = Result<Option<UploadSlot>>> + Send;

    fn delete_authorized(
        &self,
        user_id: Uuid,
        auth_generation: i64,
        session_token: &str,
        id: Uuid,
        request_id: Uuid,
    ) -> impl std::future::Future<Output = Result<UserUploadDeleteOutcome>> + Send;
}

#[derive(Clone)]
pub struct UploadService<R> {
    repository: R,
    safety_gate: Arc<UploadSafetyGate>,
    max_upload_bytes: u64,
}

impl<R: UploadRepository<Error = anyhow::Error>> UploadService<R> {
    pub fn new(repository: R, safety_gate: Arc<UploadSafetyGate>, max_upload_bytes: u64) -> Self {
        Self {
            repository,
            safety_gate,
            max_upload_bytes,
        }
    }

    pub async fn execute_upload_slot_reservation(
        &self,
        command: UploadSlotRequestCommand<'_>,
        store: &dyn UploadStore,
    ) -> Result<UploadSlotAdmission> {
        if let Err(err) = validate_upload_slot_request(&command, self.max_upload_bytes) {
            anyhow::bail!("invalid upload slot request: {:?}", err);
        }
        self.reserve_slot(command, store).await
    }

    async fn reserve_slot(
        &self,
        request: UploadSlotRequest<'_>,
        store: &dyn UploadStore,
    ) -> Result<UploadSlotAdmission> {
        self.safety_gate.permit(UploadIoClass::NewWrite)?;
        if !store.has_room_for(request.size).await? {
            return Ok(UploadSlotAdmission::CapacityExceeded);
        }
        let bearer_token = auth::new_session_token();
        let token_hash = auth::token_hash(&bearer_token);
        Ok(
            match self.repository.reserve_slot(&request, &token_hash).await? {
                UploadReservationOutcome::Reserved(id) => {
                    UploadSlotAdmission::Reserved { id, bearer_token }
                }
                UploadReservationOutcome::NotAdmitted => UploadSlotAdmission::CapacityExceeded,
                UploadReservationOutcome::Busy => UploadSlotAdmission::Busy,
                UploadReservationOutcome::OwnerInactive => UploadSlotAdmission::OwnerInactive,
            },
        )
    }
}

impl<R: UploadLifecycleRepository> UploadService<R> {
    pub async fn claim_slot(
        &self,
        id: Uuid,
        token_hash: &[u8],
        lease_seconds: i64,
    ) -> Result<UploadClaimOutcome> {
        self.repository
            .claim_slot(id, token_hash, lease_seconds)
            .await
    }

    pub async fn execute_upload_replay(
        &self,
        command: UploadReplayCommand<'_>,
        stored_sha256: [u8; 32],
    ) -> Result<UploadReplayOutcome> {
        if !command.presented_bytes_match() {
            return Ok(UploadReplayOutcome::DifferentBytes);
        }
        if stored_sha256 != command.committed_sha256 {
            return Ok(UploadReplayOutcome::StoredObjectMismatch);
        }
        if self
            .repository
            .record_replay(command.id, command.token_hash, &command.committed_sha256)
            .await?
        {
            Ok(UploadReplayOutcome::Confirmed)
        } else {
            Ok(UploadReplayOutcome::Invalidated)
        }
    }

    pub async fn renew_claim(
        &self,
        id: Uuid,
        claim_token: Uuid,
        lease_seconds: i64,
    ) -> Result<UploadRenewOutcome> {
        self.repository
            .renew_claim(id, claim_token, lease_seconds)
            .await
    }

    pub async fn release_claim(&self, id: Uuid, claim_token: Uuid) -> Result<bool> {
        self.repository.release_claim(id, claim_token).await
    }

    pub async fn execute_stage_handoff(
        &self,
        projection: UploadStageProjection<'_>,
    ) -> Result<UploadStageHandoffOutcome> {
        let stage_is_final_object = projection.stage_key == projection.object_key;
        if self.repository.record_stage(projection).await? {
            Ok(UploadStageHandoffOutcome::Recorded)
        } else {
            // A direct-final key may already belong to a concurrent commit;
            // only a distinct, attempt-scoped stage can be removed here.
            Ok(UploadStageHandoffOutcome::NotRecorded {
                cleanup: if stage_is_final_object {
                    UploadStageCleanup::Retain
                } else {
                    UploadStageCleanup::Abort
                },
            })
        }
    }

    pub async fn acquire_promotion(
        &self,
        id: Uuid,
        storage_attempt: Uuid,
        storage_fence: i64,
    ) -> Result<AcquirePromotionOutcome> {
        let Some(promotion_claim_token) = self
            .repository
            .claim_promotion(id, storage_attempt, storage_fence)
            .await?
        else {
            return Ok(AcquirePromotionOutcome::Busy);
        };
        let claim = PromotionClaim {
            id,
            storage_attempt,
            storage_fence,
            promotion_claim_token,
        };
        if self.repository.begin_promotion(claim).await? {
            Ok(AcquirePromotionOutcome::Ready(promotion_claim_token))
        } else if self.repository.retire_promotion(claim).await? {
            Ok(AcquirePromotionOutcome::Retired)
        } else {
            Ok(AcquirePromotionOutcome::Busy)
        }
    }

    pub async fn defer_promotion(&self, claim: PromotionClaim) -> Result<bool> {
        self.repository.defer_promotion(claim).await
    }

    pub async fn finalize_promotion(
        &self,
        command: FinalizePromotionCommand<'_>,
    ) -> Result<FinalizePromotionResult> {
        let stage_is_final_object = command.stage_key == command.stage_object_key;
        let projection = command.projection;
        let claim = PromotionClaim {
            id: projection.id,
            storage_attempt: projection.claim_token,
            storage_fence: projection.storage_fence,
            promotion_claim_token: projection.promotion_claim_token,
        };
        let identity = CommittedUploadIdentity {
            id: projection.id,
            storage_attempt: projection.claim_token,
            storage_backend: projection.storage_backend,
            object_key: projection.object_key,
            object_version: projection.object_version,
            content_sha256: projection.content_sha256,
            size: projection.size,
            storage_fence: projection.storage_fence,
        };
        let outcome = if self.repository.complete_promotion(projection).await? {
            FinalizePromotionOutcome::Committed
        } else if self.repository.attempt_committed(identity).await? {
            FinalizePromotionOutcome::ConcurrentlyCommitted
        } else if self.repository.retire_promotion(claim).await? {
            FinalizePromotionOutcome::Retired
        } else {
            FinalizePromotionOutcome::Indeterminate
        };
        let stage_cleanup = match outcome {
            FinalizePromotionOutcome::Committed
            | FinalizePromotionOutcome::ConcurrentlyCommitted
                if !stage_is_final_object =>
            {
                UploadStageCleanup::Abort
            }
            FinalizePromotionOutcome::Retired => UploadStageCleanup::Abort,
            FinalizePromotionOutcome::Committed
            | FinalizePromotionOutcome::ConcurrentlyCommitted
            | FinalizePromotionOutcome::Indeterminate => UploadStageCleanup::Retain,
        };
        Ok(FinalizePromotionResult {
            outcome,
            stage_cleanup,
        })
    }

    pub async fn public_file(&self, id: Uuid) -> Result<Option<UploadSlot>> {
        self.repository.public_file(id).await
    }

    pub async fn delete_authorized(
        &self,
        user_id: Uuid,
        auth_generation: i64,
        session_token: &str,
        id: Uuid,
        request_id: Uuid,
    ) -> Result<UserUploadDeleteOutcome> {
        self.repository
            .delete_authorized(user_id, auth_generation, session_token, id, request_id)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::fake::FakeStore;
    use crate::UploadAuthorityGeneration;
    use std::sync::Mutex;
    use uuid::Uuid;

    #[derive(Debug, Eq, PartialEq)]
    struct ReplayCall {
        id: Uuid,
        token_hash: Vec<u8>,
        digest: [u8; 32],
    }

    #[derive(Debug, Eq, PartialEq)]
    struct StageCall {
        id: Uuid,
        claim_token: Uuid,
        backend: String,
        stage_key: String,
        stage_version: Option<String>,
        object_key: String,
        digest: [u8; 32],
        size: u64,
        storage_fence: i64,
    }

    #[derive(Default)]
    struct LifecycleRepository {
        claim: Option<Uuid>,
        begin: bool,
        retire: bool,
        complete: bool,
        committed: bool,
        replay_result: bool,
        replay_calls: Mutex<Vec<ReplayCall>>,
        stage_result: bool,
        stage_calls: Mutex<Vec<StageCall>>,
        calls: Mutex<Vec<&'static str>>,
    }

    impl UploadLifecycleRepository for LifecycleRepository {
        async fn claim_slot(&self, _: Uuid, _: &[u8], _: i64) -> Result<UploadClaimOutcome> {
            unreachable!("not used by this promotion test")
        }

        async fn record_replay(
            &self,
            id: Uuid,
            token_hash: &[u8],
            digest: &[u8; 32],
        ) -> Result<bool> {
            self.replay_calls.lock().unwrap().push(ReplayCall {
                id,
                token_hash: token_hash.to_vec(),
                digest: *digest,
            });
            Ok(self.replay_result)
        }

        async fn renew_claim(&self, _: Uuid, _: Uuid, _: i64) -> Result<UploadRenewOutcome> {
            unreachable!("not used by this promotion test")
        }

        async fn release_claim(&self, _: Uuid, _: Uuid) -> Result<bool> {
            unreachable!("not used by this promotion test")
        }

        async fn record_stage(&self, projection: UploadStageProjection<'_>) -> Result<bool> {
            self.stage_calls.lock().unwrap().push(StageCall {
                id: projection.id,
                claim_token: projection.claim_token,
                backend: projection.storage_backend.to_owned(),
                stage_key: projection.stage_key.to_owned(),
                stage_version: projection.stage_version.map(str::to_owned),
                object_key: projection.object_key.to_owned(),
                digest: *projection.content_sha256,
                size: projection.size,
                storage_fence: projection.storage_fence,
            });
            Ok(self.stage_result)
        }

        async fn claim_promotion(&self, _: Uuid, _: Uuid, _: i64) -> Result<Option<Uuid>> {
            self.calls.lock().unwrap().push("claim");
            Ok(self.claim)
        }

        async fn begin_promotion(&self, _: PromotionClaim) -> Result<bool> {
            self.calls.lock().unwrap().push("begin");
            Ok(self.begin)
        }

        async fn retire_promotion(&self, _: PromotionClaim) -> Result<bool> {
            self.calls.lock().unwrap().push("retire");
            Ok(self.retire)
        }

        async fn defer_promotion(&self, _: PromotionClaim) -> Result<bool> {
            unreachable!("not used by this promotion test")
        }

        async fn complete_promotion(&self, _: PromotedUploadProjection<'_>) -> Result<bool> {
            self.calls.lock().unwrap().push("complete");
            Ok(self.complete)
        }

        async fn attempt_committed(&self, _: CommittedUploadIdentity<'_>) -> Result<bool> {
            self.calls.lock().unwrap().push("committed");
            Ok(self.committed)
        }

        async fn public_file(&self, _: Uuid) -> Result<Option<UploadSlot>> {
            unreachable!("not used by this promotion test")
        }

        async fn delete_authorized(
            &self,
            _: Uuid,
            _: i64,
            _: &str,
            _: Uuid,
            _: Uuid,
        ) -> Result<UserUploadDeleteOutcome> {
            unreachable!("not used by this promotion test")
        }
    }

    fn lifecycle_service(repository: LifecycleRepository) -> UploadService<LifecycleRepository> {
        UploadService {
            repository,
            safety_gate: UploadSafetyGate::new(),
            max_upload_bytes: 1024,
        }
    }

    #[tokio::test]
    async fn stage_handoff_only_releases_a_distinct_unrecorded_stage() {
        let id = Uuid::new_v4();
        let claim_token = Uuid::new_v4();
        let digest = [5_u8; 32];
        let direct_key = format!("objects/{id}/{claim_token}");
        let local_stage = format!("staging/{id}/{claim_token}");
        let local_object = id.to_string();
        for (recorded, backend, stage_key, stage_version, object_key, expected) in [
            (
                false,
                "s3",
                direct_key.as_str(),
                Some("v1"),
                direct_key.as_str(),
                UploadStageHandoffOutcome::NotRecorded {
                    cleanup: UploadStageCleanup::Retain,
                },
            ),
            (
                false,
                "local",
                local_stage.as_str(),
                None,
                local_object.as_str(),
                UploadStageHandoffOutcome::NotRecorded {
                    cleanup: UploadStageCleanup::Abort,
                },
            ),
            (
                true,
                "s3",
                direct_key.as_str(),
                Some("v1"),
                direct_key.as_str(),
                UploadStageHandoffOutcome::Recorded,
            ),
            (
                true,
                "local",
                local_stage.as_str(),
                None,
                local_object.as_str(),
                UploadStageHandoffOutcome::Recorded,
            ),
        ] {
            let service = lifecycle_service(LifecycleRepository {
                stage_result: recorded,
                ..Default::default()
            });
            let result = service
                .execute_stage_handoff(UploadStageProjection {
                    id,
                    claim_token,
                    storage_backend: backend,
                    stage_key,
                    stage_version,
                    object_key,
                    content_sha256: &digest,
                    size: 17,
                    storage_fence: 11,
                })
                .await
                .unwrap();
            assert_eq!(result, expected);
            assert_eq!(
                *service.repository.stage_calls.lock().unwrap(),
                [StageCall {
                    id,
                    claim_token,
                    backend: backend.to_owned(),
                    stage_key: stage_key.to_owned(),
                    stage_version: stage_version.map(str::to_owned),
                    object_key: object_key.to_owned(),
                    digest,
                    size: 17,
                    storage_fence: 11,
                }],
                "the exact leased stage must be offered to the SQL handoff once"
            );
        }
    }

    #[tokio::test]
    async fn replay_consumes_database_allowance_only_after_both_digests_match() {
        let id = Uuid::new_v4();
        let token_hash = [9_u8; 32];
        let committed = [3_u8; 32];
        let different = [4_u8; 32];
        let service = lifecycle_service(LifecycleRepository {
            replay_result: true,
            ..Default::default()
        });
        let replay = |presented_sha256| UploadReplayCommand {
            id,
            token_hash: &token_hash,
            committed_sha256: committed,
            presented_sha256,
        };

        assert!(!replay(different).presented_bytes_match());
        assert_eq!(
            service
                .execute_upload_replay(replay(different), committed)
                .await
                .unwrap(),
            UploadReplayOutcome::DifferentBytes
        );
        assert_eq!(
            service
                .execute_upload_replay(replay(committed), different)
                .await
                .unwrap(),
            UploadReplayOutcome::StoredObjectMismatch
        );
        assert!(service.repository.replay_calls.lock().unwrap().is_empty());

        assert_eq!(
            service
                .execute_upload_replay(replay(committed), committed)
                .await
                .unwrap(),
            UploadReplayOutcome::Confirmed
        );
        assert_eq!(
            *service.repository.replay_calls.lock().unwrap(),
            [ReplayCall {
                id,
                token_hash: token_hash.to_vec(),
                digest: committed,
            }]
        );

        let invalidated = lifecycle_service(LifecycleRepository::default());
        assert_eq!(
            invalidated
                .execute_upload_replay(replay(committed), committed)
                .await
                .unwrap(),
            UploadReplayOutcome::Invalidated
        );
        assert_eq!(invalidated.repository.replay_calls.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn promotion_only_retires_after_a_failed_exact_begin_or_commit() {
        let id = Uuid::new_v4();
        let storage_attempt = Uuid::new_v4();
        let promotion_claim_token = Uuid::new_v4();
        let service = lifecycle_service(LifecycleRepository {
            claim: Some(promotion_claim_token),
            begin: false,
            retire: true,
            ..Default::default()
        });
        assert_eq!(
            service
                .acquire_promotion(id, storage_attempt, 7)
                .await
                .unwrap(),
            AcquirePromotionOutcome::Retired
        );
        assert_eq!(
            *service.repository.calls.lock().unwrap(),
            ["claim", "begin", "retire"]
        );

        let service = lifecycle_service(LifecycleRepository {
            complete: false,
            committed: true,
            retire: true,
            ..Default::default()
        });
        let digest = [7_u8; 32];
        let projection = PromotedUploadProjection {
            id,
            claim_token: storage_attempt,
            promotion_claim_token,
            storage_backend: "local",
            object_key: "object",
            object_version: None,
            content_sha256: &digest,
            size: 12,
            retention_seconds: 60,
            storage_fence: 7,
        };
        assert_eq!(
            service
                .finalize_promotion(FinalizePromotionCommand {
                    projection,
                    stage_key: "object",
                    stage_object_key: "object",
                })
                .await
                .unwrap(),
            FinalizePromotionResult {
                outcome: FinalizePromotionOutcome::ConcurrentlyCommitted,
                stage_cleanup: UploadStageCleanup::Retain,
            }
        );
        assert_eq!(
            *service.repository.calls.lock().unwrap(),
            ["complete", "committed"],
            "a committed retry must never retire its promoted object"
        );
    }

    #[tokio::test]
    async fn finalization_cleanup_tracks_authority_and_stage_identity() {
        let id = Uuid::new_v4();
        let storage_attempt = Uuid::new_v4();
        let promotion_claim_token = Uuid::new_v4();
        let digest = [7_u8; 32];
        let scenarios = [
            (
                true,
                false,
                false,
                "stage",
                FinalizePromotionOutcome::Committed,
                UploadStageCleanup::Abort,
                &["complete"][..],
            ),
            (
                true,
                false,
                false,
                "object",
                FinalizePromotionOutcome::Committed,
                UploadStageCleanup::Retain,
                &["complete"][..],
            ),
            (
                false,
                true,
                false,
                "stage",
                FinalizePromotionOutcome::ConcurrentlyCommitted,
                UploadStageCleanup::Abort,
                &["complete", "committed"][..],
            ),
            (
                false,
                true,
                true,
                "object",
                FinalizePromotionOutcome::ConcurrentlyCommitted,
                UploadStageCleanup::Retain,
                &["complete", "committed"][..],
            ),
            (
                false,
                false,
                true,
                "object",
                FinalizePromotionOutcome::Retired,
                UploadStageCleanup::Abort,
                &["complete", "committed", "retire"][..],
            ),
            (
                false,
                false,
                false,
                "stage",
                FinalizePromotionOutcome::Indeterminate,
                UploadStageCleanup::Retain,
                &["complete", "committed", "retire"][..],
            ),
        ];

        for (complete, committed, retire, stage_key, outcome, stage_cleanup, calls) in scenarios {
            let service = lifecycle_service(LifecycleRepository {
                complete,
                committed,
                retire,
                ..Default::default()
            });
            let projection = PromotedUploadProjection {
                id,
                claim_token: storage_attempt,
                promotion_claim_token,
                storage_backend: "local",
                object_key: "object",
                object_version: None,
                content_sha256: &digest,
                size: 12,
                retention_seconds: 60,
                storage_fence: 7,
            };
            assert_eq!(
                service
                    .finalize_promotion(FinalizePromotionCommand {
                        projection,
                        stage_key,
                        stage_object_key: "object",
                    })
                    .await
                    .unwrap(),
                FinalizePromotionResult {
                    outcome,
                    stage_cleanup,
                },
                "stage key: {stage_key}, outcome: {outcome:?}"
            );
            assert_eq!(*service.repository.calls.lock().unwrap(), calls);
        }
    }

    #[derive(Default)]
    struct Repository {
        hashes: Mutex<Vec<Vec<u8>>>,
        outcome: Mutex<u8>,
    }

    impl UploadRepository for Repository {
        type Error = anyhow::Error;

        async fn reserve_slot(
            &self,
            request: &UploadSlotRequest<'_>,
            token_hash: &[u8],
        ) -> Result<UploadReservationOutcome> {
            assert_eq!(request.max_pending_jobs, 128);
            self.hashes.lock().unwrap().push(token_hash.to_vec());
            match *self.outcome.lock().unwrap() {
                0 => Ok(UploadReservationOutcome::Reserved(request.user_id)),
                1 => Ok(UploadReservationOutcome::NotAdmitted),
                2 => Ok(UploadReservationOutcome::Busy),
                3 => Ok(UploadReservationOutcome::OwnerInactive),
                _ => anyhow::bail!("reservation interrupted"),
            }
        }
    }

    #[tokio::test]
    async fn reservation_preserves_safety_denial_and_token_ownership() {
        let safety = UploadSafetyGate::new();
        let store = FakeStore::default();
        let service = UploadService::new(Repository::default(), safety.clone(), 1024);
        let request = UploadSlotRequest {
            user_id: Uuid::new_v4(),
            filename: "image.png",
            content_type: "image/png",
            size: 64,
            max_files_per_user: 10,
            max_bytes_per_user: 1024,
            storage_backend: "local",
            max_retained_files: 100,
            max_retained_bytes: 10240,
            max_pending_jobs: 128,
        };
        assert!(service
            .execute_upload_slot_reservation(request, &store)
            .await
            .is_err());
        assert!(service.repository.hashes.lock().unwrap().is_empty());
        safety.establish(UploadAuthorityGeneration::new(1, 1), false);
        assert!(service
            .execute_upload_slot_reservation(
                UploadSlotRequest {
                    filename: "../escape",
                    ..request
                },
                &store,
            )
            .await
            .is_err());
        assert!(service.repository.hashes.lock().unwrap().is_empty());
        let UploadSlotAdmission::Reserved { id, bearer_token } = service
            .execute_upload_slot_reservation(request, &store)
            .await
            .unwrap()
        else {
            panic!("expected reservation");
        };
        assert_eq!(id, request.user_id);
        assert_eq!(
            service.repository.hashes.lock().unwrap()[0],
            auth::token_hash(&bearer_token)
        );
        *service.repository.outcome.lock().unwrap() = 1;
        assert_eq!(
            service
                .execute_upload_slot_reservation(request, &store)
                .await
                .unwrap(),
            UploadSlotAdmission::CapacityExceeded
        );
        *service.repository.outcome.lock().unwrap() = 2;
        assert_eq!(
            service
                .execute_upload_slot_reservation(request, &store)
                .await
                .unwrap(),
            UploadSlotAdmission::Busy
        );
        *service.repository.outcome.lock().unwrap() = 3;
        assert_eq!(
            service
                .execute_upload_slot_reservation(request, &store)
                .await
                .unwrap(),
            UploadSlotAdmission::OwnerInactive
        );
        *service.repository.outcome.lock().unwrap() = 4;
        assert_eq!(
            service
                .execute_upload_slot_reservation(request, &store)
                .await
                .unwrap_err()
                .to_string(),
            "reservation interrupted"
        );
        assert_eq!(service.repository.hashes.lock().unwrap().len(), 5);
    }

    #[tokio::test]
    async fn a_nearly_full_volume_reserves_no_slot() {
        let safety = UploadSafetyGate::new();
        safety.establish(UploadAuthorityGeneration::new(1, 1), false);
        let service = UploadService::new(Repository::default(), safety, 1024);
        let store = FakeStore {
            full: true,
            ..FakeStore::default()
        };
        let request = UploadSlotRequest {
            user_id: Uuid::new_v4(),
            filename: "image.png",
            content_type: "image/png",
            size: 64,
            max_files_per_user: 10,
            max_bytes_per_user: 1024,
            storage_backend: "local",
            max_retained_files: 100,
            max_retained_bytes: 10240,
            max_pending_jobs: 128,
        };
        assert_eq!(
            service
                .execute_upload_slot_reservation(request, &store)
                .await
                .unwrap(),
            UploadSlotAdmission::CapacityExceeded
        );
        assert!(service.repository.hashes.lock().unwrap().is_empty());
    }
}
