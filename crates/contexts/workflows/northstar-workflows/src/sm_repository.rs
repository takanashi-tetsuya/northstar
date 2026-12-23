//! Atomic SM ownership, transport acknowledgements and binding persistence.
use anyhow::Result;
use northstar_auth_application::authentication::publication::{
    credential_error, CredentialInvocation, CredentialPreparation, CredentialRollbackSite,
    PreparationResult,
};
use northstar_session_application::sm::*;
use sqlx::PgPool;
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroizing;

mod privacy_selection;
pub use privacy_selection::{
    activate_privacy_selection, renew_capacity_and_privacy_leases, PrivacySelectionCheckpoint,
};

#[derive(Clone)]
pub struct PostgresSmRepository {
    pool: PgPool,
    fast_token_secret: Arc<Zeroizing<Vec<u8>>>,
    issuance: northstar_auth_core::IssuanceEntropy,
    issuer: northstar_auth_postgres::issuance::AuthIssuer,
    entropy: northstar_session_core::SessionEntropy,
}
impl PostgresSmRepository {
    pub fn new(pool: PgPool, fast_token_secret: Arc<Zeroizing<Vec<u8>>>) -> Self {
        Self {
            pool,
            fast_token_secret,
            issuance: northstar_auth_core::IssuanceEntropy::default(),
            issuer: northstar_auth_postgres::issuance::AuthIssuer::same_connection(),
            entropy: northstar_session_core::SessionEntropy::default(),
        }
    }
    /// Issues the FAST token grants of binding and resumption (migration
    /// 0239) through `issuer`, in production the dedicated `northstar_auth`
    /// pool.
    pub fn with_auth_issuer(
        mut self,
        issuer: northstar_auth_postgres::issuance::AuthIssuer,
    ) -> Self {
        self.issuer = issuer;
        self
    }
    /// Draws the FAST tokens and login epoch stages that binding and
    /// resumption issue from `issuance` instead of the operating system
    /// (C8-17).
    pub fn with_issuance_entropy(mut self, issuance: northstar_auth_core::IssuanceEntropy) -> Self {
        self.issuance = issuance;
        self
    }
    /// Draws the SM session ids and resume claim tokens from `entropy`
    /// instead of the operating system (C10-05).
    pub fn with_session_entropy(mut self, entropy: northstar_session_core::SessionEntropy) -> Self {
        self.entropy = entropy;
        self
    }
    #[allow(clippy::too_many_arguments)]
    async fn finalize_binding_inner(
        &self,
        connection_id: Uuid,
        user_id: Uuid,
        expected_auth_generation: northstar_session_application::AuthGeneration,
        full_jid: &str,
        lease_seconds: u64,
        device_id: Option<Uuid>,
        fast_plan: Option<&northstar_auth_application::authentication::FastCommitPlan>,
        observation: Option<&CredentialInvocation<'_>>,
    ) -> Result<BindingFinalizationOutcome> {
        if let Some(observation) = observation {
            observation.enter_binding(
                connection_id,
                user_id,
                expected_auth_generation,
                full_jid,
                lease_seconds,
                device_id,
                fast_plan,
            )?;
        }
        let Some(mut tx) = northstar_auth_postgres::users::lock_auth_generation_observed(
            &self.pool,
            user_id,
            expected_auth_generation.get(),
            observation,
        )
        .await?
        else {
            return Ok(BindingFinalizationOutcome::CredentialsExpired);
        };
        if let Some(observation) = observation {
            observation.preparation_entered(CredentialPreparation::Binding);
        }
        let binding_result =
            northstar_session_postgres::capacity::finalize_binding_live_session_in_transaction(
                &mut tx,
                connection_id,
                user_id,
                full_jid,
            )
            .await;
        if let Some(observation) = observation {
            observation.preparation_returned(
                CredentialPreparation::Binding,
                match &binding_result {
                    Ok(true) => PreparationResult::Present,
                    Ok(false) => PreparationResult::Absent,
                    Err(_) => PreparationResult::Err,
                },
            );
        }
        if !binding_result? {
            CredentialInvocation::rollback(
                observation,
                CredentialRollbackSite::BindingReservationLost,
                tx.rollback(),
            )
            .await
            .map_err(credential_error)?;
            return Ok(BindingFinalizationOutcome::ReservationLost);
        }
        let staged_login_epoch =
            northstar_auth_postgres::authentication::stage_login_epoch_in_transaction_observed(
                &mut tx,
                &self.issuance,
                user_id,
                device_id,
                expected_auth_generation.get(),
                connection_id,
                observation,
            )
            .await?;
        if device_id.is_some() && staged_login_epoch.is_none() {
            CredentialInvocation::rollback(
                observation,
                CredentialRollbackSite::BindingStageMissing,
                tx.rollback(),
            )
            .await
            .map_err(credential_error)?;
            return Ok(BindingFinalizationOutcome::CredentialsExpired);
        }
        let issued_fast = if let Some(plan) = fast_plan {
            let db_plan = northstar_auth_postgres::fast::FastCommitPlan::from(plan);
            if let Some(observation) = observation {
                observation.preparation_entered(CredentialPreparation::Fast);
            }
            let fast_result = northstar_auth_postgres::fast::commit_fast_state_in_transaction(
                &mut tx,
                &self.issuance,
                &self.issuer,
                self.fast_token_secret.as_slice(),
                user_id,
                expected_auth_generation.get(),
                &db_plan,
            )
            .await;
            if let Some(observation) = observation {
                observation.preparation_returned(
                    CredentialPreparation::Fast,
                    match &fast_result {
                        Ok(northstar_auth_postgres::fast::FastCommitOutcome::Committed(_)) => {
                            PreparationResult::Present
                        }
                        Ok(
                            northstar_auth_postgres::fast::FastCommitOutcome::CredentialsExpired,
                        ) => PreparationResult::Absent,
                        Err(_) => PreparationResult::Err,
                    },
                );
            }
            match fast_result? {
                northstar_auth_postgres::fast::FastCommitOutcome::Committed(issued) => {
                    issued.map(northstar_auth_application::authentication::IssuedFastToken::from)
                }
                northstar_auth_postgres::fast::FastCommitOutcome::CredentialsExpired => {
                    CredentialInvocation::rollback(
                        observation,
                        CredentialRollbackSite::BindingFastExpired,
                        tx.rollback(),
                    )
                    .await
                    .map_err(credential_error)?;
                    return Ok(BindingFinalizationOutcome::CredentialsExpired);
                }
            }
        } else {
            None
        };
        CredentialInvocation::commit(observation, tx.commit())
            .await
            .map_err(credential_error)?;
        let receipt = northstar_auth_application::authentication::CredentialCommitReceipt::new(
            issued_fast,
            staged_login_epoch,
            Some(
                northstar_auth_application::authentication::BindingPublication {
                    connection_id,
                    user_id,
                    auth_generation: expected_auth_generation.get(),
                    full_jid: full_jid.to_owned(),
                    lease_seconds,
                },
            ),
        );
        if let Some(observation) = observation {
            observation.constructed(&receipt);
        }
        Ok(BindingFinalizationOutcome::Committed { receipt })
    }
    async fn finalize_resume_inner(
        &self,
        request: SmResumeFinalizationRequest<'_>,
        observation: Option<&CredentialInvocation<'_>>,
    ) -> Result<SmResumeFinalizationOutcome> {
        if let Some(observation) = observation {
            observation.enter_resume(&request)?;
        }
        let Some(mut tx) = northstar_auth_postgres::users::lock_auth_generation_observed(
            &self.pool,
            request.user_id,
            request.expected_auth_generation.get(),
            observation,
        )
        .await?
        else {
            return Ok(SmResumeFinalizationOutcome::CredentialsExpired);
        };
        let staged_login_epoch =
            northstar_auth_postgres::authentication::stage_login_epoch_in_transaction_observed(
                &mut tx,
                &self.issuance,
                request.user_id,
                request.user_agent_id,
                request.expected_auth_generation.get(),
                request.connection_id,
                observation,
            )
            .await?;
        if request.user_agent_id.is_some() && staged_login_epoch.is_none() {
            CredentialInvocation::rollback(
                observation,
                CredentialRollbackSite::ResumeStageMissing,
                tx.rollback(),
            )
            .await
            .map_err(credential_error)?;
            return Ok(SmResumeFinalizationOutcome::CredentialsExpired);
        }
        if let Some(observation) = observation {
            observation.preparation_entered(CredentialPreparation::Activation);
        }
        let activation_result = crate::sm::activate_claimed_sm_session_in_transaction(
            &mut tx,
            request.session_id,
            request.claim_token,
            request.connection_id,
            request.client_h,
            request.acknowledged_count,
            request.peer_ip,
            request.user_agent_id,
            request.ttl_seconds,
            request.live_lease_seconds,
            request.max_stanzas,
            request.max_bytes,
        )
        .await;
        if let Some(observation) = observation {
            observation.preparation_returned(
                CredentialPreparation::Activation,
                match &activation_result {
                    Ok(Some(_)) => PreparationResult::Present,
                    Ok(None) => PreparationResult::Absent,
                    Err(_) => PreparationResult::Err,
                },
            );
        }
        let Some(activated) = activation_result? else {
            CredentialInvocation::rollback(
                observation,
                CredentialRollbackSite::ResumeClaimLost,
                tx.rollback(),
            )
            .await
            .map_err(credential_error)?;
            return Ok(SmResumeFinalizationOutcome::ClaimLost);
        };
        let issued_fast = if let Some(plan) = request.fast_plan {
            let db_plan = northstar_auth_postgres::fast::FastCommitPlan::from(plan);
            if let Some(observation) = observation {
                observation.preparation_entered(CredentialPreparation::Fast);
            }
            let fast_result = northstar_auth_postgres::fast::commit_fast_state_in_transaction(
                &mut tx,
                &self.issuance,
                &self.issuer,
                self.fast_token_secret.as_slice(),
                request.user_id,
                request.expected_auth_generation.get(),
                &db_plan,
            )
            .await;
            if let Some(observation) = observation {
                observation.preparation_returned(
                    CredentialPreparation::Fast,
                    match &fast_result {
                        Ok(northstar_auth_postgres::fast::FastCommitOutcome::Committed(_)) => {
                            PreparationResult::Present
                        }
                        Ok(
                            northstar_auth_postgres::fast::FastCommitOutcome::CredentialsExpired,
                        ) => PreparationResult::Absent,
                        Err(_) => PreparationResult::Err,
                    },
                );
            }
            match fast_result? {
                northstar_auth_postgres::fast::FastCommitOutcome::Committed(issued) => {
                    issued.map(northstar_auth_application::authentication::IssuedFastToken::from)
                }
                northstar_auth_postgres::fast::FastCommitOutcome::CredentialsExpired => {
                    CredentialInvocation::rollback(
                        observation,
                        CredentialRollbackSite::ResumeFastExpired,
                        tx.rollback(),
                    )
                    .await
                    .map_err(credential_error)?;
                    return Ok(SmResumeFinalizationOutcome::CredentialsExpired);
                }
            }
        } else {
            None
        };
        if let Some(observation) = observation {
            observation.preparation_entered(CredentialPreparation::Privacy);
        }
        let privacy_result =
            northstar_roster_postgres::privacy::set_active_privacy_list_in_transaction(
                &mut tx,
                request.user_id,
                request.connection_id,
                request.active_privacy_list,
            )
            .await;
        if let Some(observation) = observation {
            observation.preparation_returned(
                CredentialPreparation::Privacy,
                match &privacy_result {
                    Ok(true) => PreparationResult::Present,
                    Ok(false) => PreparationResult::Absent,
                    Err(_) => PreparationResult::Err,
                },
            );
        }
        if !privacy_result? {
            CredentialInvocation::rollback(
                observation,
                CredentialRollbackSite::ResumePrivacyMissing,
                tx.rollback(),
            )
            .await
            .map_err(credential_error)?;
            return Ok(SmResumeFinalizationOutcome::PrivacySelectionMissing);
        }
        CredentialInvocation::commit(observation, tx.commit())
            .await
            .map_err(credential_error)?;
        let receipt = northstar_auth_application::authentication::CredentialCommitReceipt::resumed(
            issued_fast,
            staged_login_epoch,
            northstar_auth_application::authentication::AuthenticationFence {
                user_id: request.user_id,
                auth_generation: request.expected_auth_generation.get(),
            },
        );
        if let Some(observation) = observation {
            observation.constructed(&receipt);
        }
        Ok(SmResumeFinalizationOutcome::Committed(Box::new(
            SmResumeFinalizationCommit {
                activated: activated.into(),
                receipt,
            },
        )))
    }
}
impl SmRepository for PostgresSmRepository {
    async fn revoke_session(&self, session_id: Uuid) -> Result<()> {
        crate::sm::revoke_sm_session(&self.pool, session_id).await
    }

    async fn create_session(
        &self,
        request: SmSessionCreationRequest<'_>,
    ) -> Result<SmSessionCreationOutcome> {
        let snapshot = crate::sm::SmSessionSnapshot::from(request.snapshot);
        match crate::sm::create_sm_session_with_ownership_resolution(
            &self.pool,
            &self.entropy,
            request.token_hash,
            request.user_id,
            request.auth_generation.get(),
            request.full_jid,
            request.resource,
            request.server_domain,
            request.connection_id,
            &snapshot,
            request.ttl_seconds,
            request.live_lease_seconds,
        )
        .await
        {
            Ok(created) => Ok(SmSessionCreationOutcome::Created {
                id: created.id,
                ownership: created.ownership.into(),
            }),
            Err(error) if northstar_postgres::is_capacity_exhausted(&error) => {
                Ok(SmSessionCreationOutcome::CapacityExhausted)
            }
            Err(error) => Err(error),
        }
    }
    async fn claim_resume(
        &self,
        request: SmResumeClaimRequest<'_>,
    ) -> Result<SmResumeClaimOutcome> {
        Ok(
            match crate::sm::claim_sm_session_status(
                &self.pool,
                &self.entropy,
                request.token_hash,
                request.user_id,
                request.peer_ip,
                request.user_agent_id,
                request.ip_policy,
                request.require_same_device,
                request.claim_lease_seconds,
            )
            .await?
            {
                crate::sm::SmClaimStatus::Claimed(claim) => {
                    SmResumeClaimOutcome::Claimed(Box::new((*claim).into()))
                }
                crate::sm::SmClaimStatus::Pending(pending) => {
                    SmResumeClaimOutcome::Pending(pending.into())
                }
                crate::sm::SmClaimStatus::Rejected => SmResumeClaimOutcome::Rejected,
            },
        )
    }
    #[allow(clippy::too_many_arguments)]
    async fn checkpoint_session(
        &self,
        session_id: Uuid,
        connection_id: Uuid,
        snapshot: &SmSessionSnapshot,
        ttl_seconds: u64,
        live_lease_seconds: u64,
        max_stanzas: usize,
        max_bytes: usize,
        observation: Option<&ownership::PreparedCheckpoint<'_>>,
    ) -> Result<SmCheckpointOutcome> {
        let snapshot = crate::sm::SmSessionSnapshot::from(snapshot);
        if let Some(prepared) = observation {
            prepared.validate_projection(
                session_id,
                connection_id,
                database_projection(&snapshot),
                &[],
                ownership::CheckpointPolicy {
                    ttl_seconds,
                    live_lease_seconds,
                    max_stanzas,
                    max_bytes,
                },
            )?;
        }
        if observation.is_none() {
            return Ok(crate::sm::checkpoint_sm_session_with_ownership_resolution(
                &self.pool,
                session_id,
                connection_id,
                &snapshot,
                ttl_seconds,
                live_lease_seconds,
                max_stanzas,
                max_bytes,
            )
            .await?
            .into());
        }
        Ok(crate::sm::checkpoint_sm_session_and_acknowledge_observed(
            &self.pool,
            session_id,
            connection_id,
            &snapshot,
            &[],
            ttl_seconds,
            live_lease_seconds,
            max_stanzas,
            max_bytes,
            observation.map(|prepared| prepared.request()),
        )
        .await?
        .into())
    }
    async fn remove_live_muc_memberships(
        &self,
        session_id: Uuid,
        connection_id: Uuid,
        memberships: &[SmMucMembership],
    ) -> Result<bool> {
        crate::sm::remove_live_sm_muc_memberships(
            &self.pool,
            session_id,
            connection_id,
            memberships,
        )
        .await
    }
    #[allow(clippy::too_many_arguments)]
    async fn checkpoint_and_acknowledge(
        &self,
        session_id: Uuid,
        connection_id: Uuid,
        snapshot: &SmSessionSnapshot,
        acknowledged: &[northstar_delivery_core::SmUnackedStanza],
        ttl_seconds: u64,
        live_lease_seconds: u64,
        max_stanzas: usize,
        max_bytes: usize,
        observation: Option<&ownership::PreparedCheckpoint<'_>>,
    ) -> Result<SmCheckpointOutcome> {
        let snapshot = crate::sm::SmSessionSnapshot::from(snapshot);
        if let Some(prepared) = observation {
            prepared.validate_projection(
                session_id,
                connection_id,
                database_projection(&snapshot),
                acknowledged,
                ownership::CheckpointPolicy {
                    ttl_seconds,
                    live_lease_seconds,
                    max_stanzas,
                    max_bytes,
                },
            )?;
        }
        Ok(crate::sm::checkpoint_sm_session_and_acknowledge_observed(
            &self.pool,
            session_id,
            connection_id,
            &snapshot,
            acknowledged,
            ttl_seconds,
            live_lease_seconds,
            max_stanzas,
            max_bytes,
            observation.map(|prepared| prepared.request()),
        )
        .await?
        .into())
    }
    async fn acknowledge_delivery_batch(
        &self,
        sources: &[northstar_delivery_core::TransportOwnershipSource],
        observation: Option<&ownership::PreparedBatch<'_>>,
    ) -> Result<()> {
        if let Some(prepared) = observation {
            prepared.validate_sources(sources)?;
        }
        match observation {
            Some(prepared) => {
                crate::sm::acknowledge_transport_sources_observed(
                    &self.pool,
                    sources,
                    Some(prepared.request()),
                )
                .await
            }
            None => crate::sm::acknowledge_transport_sources(&self.pool, sources).await,
        }
    }
    async fn reserve_binding(
        &self,
        connection_id: Uuid,
        user_id: Uuid,
        expected_auth_generation: northstar_session_application::AuthGeneration,
        full_jid: &str,
        lease_seconds: u64,
    ) -> Result<BindingReservationOutcome> {
        let Some(mut tx) = northstar_auth_postgres::users::lock_auth_generation(
            &self.pool,
            user_id,
            expected_auth_generation.get(),
        )
        .await?
        else {
            return Ok(BindingReservationOutcome::CredentialsExpired);
        };
        let reserved = northstar_session_postgres::capacity::reserve_live_session_in_transaction(
            &mut tx,
            connection_id,
            user_id,
            full_jid,
            lease_seconds,
            true,
        )
        .await?;
        match reserved {
            northstar_session_postgres::capacity::LiveSessionReservation::Reserved
            | northstar_session_postgres::capacity::LiveSessionReservation::ReplacedResumable => {
                tx.commit().await?;
                Ok(BindingReservationOutcome::Reserved)
            }
            northstar_session_postgres::capacity::LiveSessionReservation::Conflict => {
                tx.rollback().await?;
                Ok(BindingReservationOutcome::Conflict)
            }
            northstar_session_postgres::capacity::LiveSessionReservation::CapacityExhausted => {
                tx.rollback().await?;
                Ok(BindingReservationOutcome::CapacityExhausted)
            }
        }
    }
    #[allow(clippy::too_many_arguments)]
    async fn finalize_binding(
        &self,
        connection_id: Uuid,
        user_id: Uuid,
        expected_auth_generation: northstar_session_application::AuthGeneration,
        full_jid: &str,
        lease_seconds: u64,
        device_id: Option<Uuid>,
        fast_plan: Option<&northstar_auth_application::authentication::FastCommitPlan>,
    ) -> Result<BindingFinalizationOutcome> {
        self.finalize_binding_inner(
            connection_id,
            user_id,
            expected_auth_generation,
            full_jid,
            lease_seconds,
            device_id,
            fast_plan,
            None,
        )
        .await
    }
    #[allow(clippy::too_many_arguments)]
    async fn finalize_binding_observed(
        &self,
        connection_id: Uuid,
        user_id: Uuid,
        expected_auth_generation: northstar_session_application::AuthGeneration,
        full_jid: &str,
        lease_seconds: u64,
        device_id: Option<Uuid>,
        fast_plan: Option<&northstar_auth_application::authentication::FastCommitPlan>,
        invocation: &CredentialInvocation<'_>,
    ) -> Result<BindingFinalizationOutcome> {
        self.finalize_binding_inner(
            connection_id,
            user_id,
            expected_auth_generation,
            full_jid,
            lease_seconds,
            device_id,
            fast_plan,
            Some(invocation),
        )
        .await
    }
    async fn finalize_resume(
        &self,
        request: SmResumeFinalizationRequest<'_>,
    ) -> Result<SmResumeFinalizationOutcome> {
        self.finalize_resume_inner(request, None).await
    }
    async fn finalize_resume_observed(
        &self,
        request: SmResumeFinalizationRequest<'_>,
        invocation: &CredentialInvocation<'_>,
    ) -> Result<SmResumeFinalizationOutcome> {
        self.finalize_resume_inner(request, Some(invocation)).await
    }
    async fn release_claim(&self, session_id: Uuid, claim_token: Uuid) -> Result<()> {
        crate::sm::release_sm_claim(&self.pool, session_id, claim_token).await
    }
    async fn release_live_session(&self, connection_id: Uuid) -> Result<bool> {
        northstar_session_postgres::capacity::release_live_session(&self.pool, connection_id).await
    }
    #[allow(clippy::too_many_arguments)]
    async fn suspend_exact_session(
        &self,
        session_id: Uuid,
        connection_id: Uuid,
        user_id: Uuid,
        expected_auth_generation: northstar_session_application::AuthGeneration,
        snapshot: &SmSessionSnapshot,
        ttl_seconds: u64,
        max_stanzas: usize,
        max_bytes: usize,
    ) -> Result<bool> {
        let snapshot = crate::sm::SmSessionSnapshot::from(snapshot);
        crate::sm::suspend_activated_sm_resume_exact(
            &self.pool,
            session_id,
            connection_id,
            user_id,
            expected_auth_generation.get(),
            &snapshot,
            ttl_seconds,
            max_stanzas,
            max_bytes,
        )
        .await
    }
}

impl From<&crate::sm::SmSessionSnapshot> for SmSessionSnapshot {
    fn from(value: &crate::sm::SmSessionSnapshot) -> Self {
        Self {
            inbound_h: value.inbound_h,
            outbound_h: value.outbound_h,
            acked_h: value.acked_h,
            available: value.available,
            carbons: value.carbons,
            priority: value.priority,
            blocklist_requested: value.blocklist_requested,
            roster_requested: value.roster_requested,
            roster_version: value.roster_version,
            active_privacy_list: value.active_privacy_list.clone(),
            privacy_requested: value.privacy_requested,
            peer_ip: value.peer_ip,
            user_agent_id: value.user_agent_id,
            joined_rooms: value.joined_rooms.clone(),
            directed_presence: value.directed_presence.clone(),
            last_presence: value.last_presence.clone(),
            unacked: value.unacked.clone(),
        }
    }
}
impl From<&SmSessionSnapshot> for crate::sm::SmSessionSnapshot {
    fn from(value: &SmSessionSnapshot) -> Self {
        Self {
            inbound_h: value.inbound_h,
            outbound_h: value.outbound_h,
            acked_h: value.acked_h,
            available: value.available,
            carbons: value.carbons,
            priority: value.priority,
            blocklist_requested: value.blocklist_requested,
            roster_requested: value.roster_requested,
            roster_version: value.roster_version,
            active_privacy_list: value.active_privacy_list.clone(),
            privacy_requested: value.privacy_requested,
            peer_ip: value.peer_ip,
            user_agent_id: value.user_agent_id,
            joined_rooms: value.joined_rooms.clone(),
            directed_presence: value.directed_presence.clone(),
            last_presence: value.last_presence.clone(),
            unacked: value.unacked.clone(),
        }
    }
}
impl From<crate::sm::SmResumeClaim> for SmResumeClaim {
    fn from(value: crate::sm::SmResumeClaim) -> Self {
        Self {
            session_id: value.session_id,
            claim_token: value.claim_token,
            claim_deadline: value.claim_deadline,
            full_jid: value.full_jid,
            resource: value.resource,
            resume_timeout_seconds: value.resume_timeout_seconds,
            inbound_h: value.inbound_h,
            acked_h: value.acked_h,
            available: value.available,
            carbons: value.carbons,
            priority: value.priority,
            blocklist_requested: value.blocklist_requested,
            roster_requested: value.roster_requested,
            roster_version: value.roster_version,
            active_privacy_list: value.active_privacy_list,
            privacy_requested: value.privacy_requested,
            user_agent_id: value.user_agent_id,
            joined_rooms: value.joined_rooms,
            directed_presence: value.directed_presence,
            last_presence: value.last_presence,
            unacked: value.unacked,
        }
    }
}
impl From<crate::sm::ActivatedSmSession> for ActivatedSmSession {
    fn from(value: crate::sm::ActivatedSmSession) -> Self {
        Self {
            outbound_h: value.outbound_h,
            unacked: value.unacked,
        }
    }
}
impl From<crate::sm::SmQueueOwnershipResolution> for SmQueueOwnershipResolution {
    fn from(value: crate::sm::SmQueueOwnershipResolution) -> Self {
        Self {
            mix_rotations: value
                .mix_rotations
                .into_iter()
                .map(|rotation| SmMixLeaseRotation {
                    previous: rotation.previous,
                    current: rotation.current,
                })
                .collect(),
        }
    }
}
impl From<crate::sm::SmCheckpointOutcome> for SmCheckpointOutcome {
    fn from(value: crate::sm::SmCheckpointOutcome) -> Self {
        Self {
            updated: value.updated,
            ownership: value.ownership.into(),
        }
    }
}
impl From<crate::sm::SmPendingReason> for SmPendingReason {
    fn from(value: crate::sm::SmPendingReason) -> Self {
        match value {
            crate::sm::SmPendingReason::Live => Self::Live,
            crate::sm::SmPendingReason::Claim => Self::Claim,
            crate::sm::SmPendingReason::LiveAndClaim => Self::LiveAndClaim,
        }
    }
}
impl From<crate::sm::SmResumePending> for SmResumePending {
    fn from(value: crate::sm::SmResumePending) -> Self {
        Self {
            session_id: value.session_id,
            old_connection_id: value.old_connection_id,
            full_jid: value.full_jid,
            state_version: value.state_version,
            reason: value.reason.into(),
            retry_at: value.retry_at,
        }
    }
}

fn database_projection(
    snapshot: &crate::sm::SmSessionSnapshot,
) -> ownership::SnapshotProjection<'_> {
    let crate::sm::SmSessionSnapshot {
        inbound_h,
        outbound_h,
        acked_h,
        available,
        carbons,
        priority,
        blocklist_requested,
        roster_requested,
        roster_version,
        active_privacy_list,
        privacy_requested,
        peer_ip,
        user_agent_id,
        joined_rooms,
        directed_presence,
        last_presence,
        unacked,
    } = snapshot;
    ownership::SnapshotProjection {
        inbound_h: *inbound_h,
        outbound_h: *outbound_h,
        acked_h: *acked_h,
        available: *available,
        carbons: *carbons,
        priority: *priority,
        blocklist_requested: *blocklist_requested,
        roster_requested: *roster_requested,
        roster_version: *roster_version,
        active_privacy_list,
        privacy_requested: *privacy_requested,
        peer_ip: *peer_ip,
        user_agent_id: *user_agent_id,
        joined_rooms,
        directed_presence,
        last_presence,
        unacked,
    }
}

#[cfg(test)]
mod sm_owner_tests {
    use super::*;
    use northstar_delivery_core::sm_ownership::{Observation, Purpose, Scope};
    use northstar_delivery_core::SmUnackedStanza;
    #[test]
    fn converted_checkpoint_projection_binds_all_snapshot_fields_without_io() {
        let session_id = Uuid::from_u128(801);
        let connection_id = Uuid::from_u128(802);
        let snapshot = SmSessionSnapshot {
            inbound_h: 1,
            outbound_h: 3,
            acked_h: 2,
            available: true,
            carbons: true,
            priority: 7,
            blocklist_requested: true,
            roster_requested: true,
            roster_version: Some(41),
            active_privacy_list: Some("private-list".to_owned()),
            privacy_requested: true,
            peer_ip: "192.0.2.1".parse().unwrap(),
            user_agent_id: Some(Uuid::from_u128(803)),
            joined_rooms: vec![SmMucMembership {
                room_jid: "room@example.test".to_owned(),
                nick: "nick".to_owned(),
            }],
            directed_presence: vec!["peer@example.test".to_owned()],
            last_presence: Some("<presence/>".to_owned()),
            unacked: vec![SmUnackedStanza::plain(
                "<message>private-body</message>".to_owned(),
            )],
        };
        let whole = snapshot.unacked.clone().into();
        let observation = Observation::new(Scope {
            purpose: Purpose::Checkpoint,
            session_id: Some(session_id),
            connection_id,
            inbound_h: 1,
            outbound_h: 3,
            acked_h: 2,
            queued: 1,
        });
        let policy = ownership::CheckpointPolicy {
            ttl_seconds: 60,
            live_lease_seconds: 30,
            max_stanzas: 10,
            max_bytes: 1000,
        };
        let prepared = ownership::PreparedCheckpoint::bind(
            &observation,
            session_id,
            connection_id,
            &whole,
            &snapshot,
            &[],
            policy,
        )
        .unwrap();
        let converted = crate::sm::SmSessionSnapshot::from(&snapshot);
        prepared
            .validate_projection(
                session_id,
                connection_id,
                database_projection(&converted),
                &[],
                policy,
            )
            .unwrap();
        let before = observation.snapshot();
        for field in 0..17 {
            let mut changed = crate::sm::SmSessionSnapshot::from(&snapshot);
            match field {
                0 => changed.inbound_h += 1,
                1 => changed.outbound_h += 1,
                2 => changed.acked_h += 1,
                3 => changed.available = false,
                4 => changed.carbons = false,
                5 => changed.priority = 0,
                6 => changed.blocklist_requested = false,
                7 => changed.roster_requested = false,
                8 => changed.active_privacy_list = None,
                9 => changed.privacy_requested = false,
                10 => changed.peer_ip = "192.0.2.2".parse().unwrap(),
                11 => changed.user_agent_id = None,
                12 => changed.joined_rooms.clear(),
                13 => changed.directed_presence.clear(),
                14 => changed.last_presence = None,
                15 => changed.roster_version = None,
                _ => changed.unacked[0].stanza.push_str("changed"),
            }
            assert!(prepared
                .validate_projection(
                    session_id,
                    connection_id,
                    database_projection(&changed),
                    &[],
                    policy
                )
                .is_err());
            assert_eq!(observation.snapshot(), before);
        }
        assert!(!format!("{prepared:?} {:?}", observation.snapshot()).contains("private-body"));
    }
}
