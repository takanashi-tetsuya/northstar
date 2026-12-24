//! Startup authority proofs for the upload context.

use std::{future::Future, sync::Arc};

use anyhow::{Context, Result};

use crate::safety::UploadSafetyGate;
use crate::worker::StartupAuditHandoff;
use crate::UploadAuthorityGeneration;

/// Durable upload authority reads used once at startup.
pub trait UploadStartupRepository: Send + Sync {
    fn validate_storage_backend(
        &self,
        backend: &str,
        namespace_sha256: &[u8; 32],
    ) -> impl Future<Output = Result<i64>> + Send;
    fn validate_capacity_policy(
        &self,
        limits: UploadCapacityLimits,
    ) -> impl Future<Output = Result<(i64, bool)>> + Send;
    /// Number of catalog/ACL violations found.
    fn audit_capacity_authority(
        &self,
        limits: UploadCapacityLimits,
    ) -> impl Future<Output = Result<u64>> + Send;
    /// Number of ledger rows that differ from durable facts.
    fn reconcile_capacity_ledger(&self) -> impl Future<Output = Result<u64>> + Send;
}

#[derive(Clone, Copy, Debug)]
pub struct UploadCapacityLimits {
    pub max_pending_jobs: i64,
    pub max_retained_files: i64,
    pub max_retained_bytes: i64,
}

pub struct EstablishedUploadAuthority {
    pub generation: UploadAuthorityGeneration,
    pub startup_audits: StartupAuditHandoff,
}

pub async fn establish_upload_authority(
    repository: &impl UploadStartupRepository,
    gate: &UploadSafetyGate,
    backend: &str,
    namespace_sha256: &[u8; 32],
    limits: UploadCapacityLimits,
) -> Result<EstablishedUploadAuthority> {
    let startup_phase =
        northstar_telemetry::logging::StartupPhase::begin("upload_namespace_and_policy");
    let namespace_generation = repository
        .validate_storage_backend(backend, namespace_sha256)
        .await
        .context("upload storage backend does not match durable metadata")?;
    let (capacity_policy_generation, recovery_draining) = repository
        .validate_capacity_policy(limits)
        .await
        .context("upload capacity policy does not match durable deployment authority")?;
    let upload_authority_generation = UploadAuthorityGeneration {
        namespace: namespace_generation,
        capacity_policy: capacity_policy_generation,
    };
    startup_phase.complete();
    let startup_phase = northstar_telemetry::logging::StartupPhase::begin("upload_authority_audit");
    let authority_audit_started_at = tokio::time::Instant::now();
    let authority_audit = repository
        .audit_capacity_authority(limits)
        .await
        .context("could not prove upload authority catalog and ACL invariants")?;
    if authority_audit != 0 {
        gate.mark_capacity_authority_unsafe(Arc::<str>::from(format!(
            "upload authority catalog/ACL audit found {} violations",
            authority_audit
        )));
        anyhow::bail!(
            "upload authority catalog/ACL audit found {} violations",
            authority_audit
        );
    }
    startup_phase.complete();
    let startup_phase =
        northstar_telemetry::logging::StartupPhase::begin("upload_ledger_reconciliation");
    let ledger_audit_started_at = tokio::time::Instant::now();
    let capacity_reconciliation = repository
        .reconcile_capacity_ledger()
        .await
        .context("could not reconcile upload capacity facts before storage startup")?;
    if capacity_reconciliation != 0 {
        gate.mark_ledger_mismatch(Arc::<str>::from(format!(
            "upload capacity ledger differs from {} durable facts",
            capacity_reconciliation
        )));
        anyhow::bail!(
            "upload capacity ledger differs from {} durable facts",
            capacity_reconciliation
        );
    }
    startup_phase.complete();
    gate.establish(upload_authority_generation, recovery_draining);
    let startup_audits = StartupAuditHandoff::after_successful_audits(
        upload_authority_generation,
        [
            limits.max_pending_jobs,
            limits.max_retained_files,
            limits.max_retained_bytes,
        ],
        authority_audit_started_at,
        ledger_audit_started_at,
    );
    Ok(EstablishedUploadAuthority {
        generation: upload_authority_generation,
        startup_audits,
    })
}

pub async fn ensure_disabled_upload_state_empty(
    durable_state_exists: impl Future<Output = Result<bool>> + Send,
) -> Result<()> {
    let durable_upload_state_exists = durable_state_exists
        .await
        .context("could not verify that disabled upload storage is empty")?;
    anyhow::ensure!(
        !durable_upload_state_exists,
        "UPLOAD_MODE=disabled requires empty durable upload state; use drain_read_only until historical downloads and cleanup jobs have drained"
    );
    tracing::info!(
        "upload capability disabled; skipping storage authority, object-store and reconciliation initialization"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use crate::{UploadIoClass, UploadSafetyState};

    const LIMITS: UploadCapacityLimits = UploadCapacityLimits {
        max_pending_jobs: 16,
        max_retained_files: 32,
        max_retained_bytes: 1024,
    };
    const GENERATION: UploadAuthorityGeneration = UploadAuthorityGeneration {
        namespace: 7,
        capacity_policy: 11,
    };

    #[derive(Default)]
    struct FakeRepository {
        violations: u64,
        mismatches: u64,
        recovery_draining: bool,
        calls: Mutex<Vec<&'static str>>,
    }

    fn assert_limits(limits: UploadCapacityLimits) {
        assert_eq!(limits.max_pending_jobs, LIMITS.max_pending_jobs);
        assert_eq!(limits.max_retained_files, LIMITS.max_retained_files);
        assert_eq!(limits.max_retained_bytes, LIMITS.max_retained_bytes);
    }

    impl UploadStartupRepository for FakeRepository {
        async fn validate_storage_backend(
            &self,
            backend: &str,
            namespace_sha256: &[u8; 32],
        ) -> Result<i64> {
            assert_eq!(backend, "local");
            assert_eq!(namespace_sha256, &[3_u8; 32]);
            self.calls.lock().unwrap().push("backend");
            Ok(GENERATION.namespace)
        }

        async fn validate_capacity_policy(
            &self,
            limits: UploadCapacityLimits,
        ) -> Result<(i64, bool)> {
            assert_limits(limits);
            self.calls.lock().unwrap().push("policy");
            Ok((GENERATION.capacity_policy, self.recovery_draining))
        }

        async fn audit_capacity_authority(&self, limits: UploadCapacityLimits) -> Result<u64> {
            assert_limits(limits);
            self.calls.lock().unwrap().push("authority");
            Ok(self.violations)
        }

        async fn reconcile_capacity_ledger(&self) -> Result<u64> {
            self.calls.lock().unwrap().push("ledger");
            Ok(self.mismatches)
        }
    }

    #[tokio::test]
    async fn authority_violations_mark_the_gate_and_fail_before_ledger_reconciliation() {
        let repository = FakeRepository {
            violations: 2,
            ..FakeRepository::default()
        };
        let gate = UploadSafetyGate::new();
        let error = establish_upload_authority(&repository, &gate, "local", &[3_u8; 32], LIMITS)
            .await
            .err()
            .expect("authority violations must fail startup");
        assert_eq!(
            error.to_string(),
            "upload authority catalog/ACL audit found 2 violations",
        );
        assert_eq!(gate.state(), UploadSafetyState::CapacityAuthorityUnsafe);
        assert_eq!(gate.generation(), None);
        assert_eq!(
            *repository.calls.lock().unwrap(),
            ["backend", "policy", "authority"],
        );
        assert!(gate.permit(UploadIoClass::Recovery).is_err());
    }

    #[tokio::test]
    async fn ledger_mismatch_marks_the_gate_and_fails_before_establish() {
        let repository = FakeRepository {
            mismatches: 3,
            ..FakeRepository::default()
        };
        let gate = UploadSafetyGate::new();
        let error = establish_upload_authority(&repository, &gate, "local", &[3_u8; 32], LIMITS)
            .await
            .err()
            .expect("ledger mismatches must fail startup");
        assert_eq!(
            error.to_string(),
            "upload capacity ledger differs from 3 durable facts",
        );
        assert_eq!(gate.state(), UploadSafetyState::LedgerMismatch);
        assert_eq!(gate.generation(), None);
        assert_eq!(
            *repository.calls.lock().unwrap(),
            ["backend", "policy", "authority", "ledger"],
        );
        assert!(gate.permit(UploadIoClass::Recovery).is_err());
    }

    #[tokio::test]
    async fn clean_audits_establish_the_gate_with_the_validated_generation_and_draining_flag() {
        for recovery_draining in [false, true] {
            let repository = FakeRepository {
                recovery_draining,
                ..FakeRepository::default()
            };
            let gate = UploadSafetyGate::new();
            let authority =
                establish_upload_authority(&repository, &gate, "local", &[3_u8; 32], LIMITS)
                    .await
                    .unwrap();
            assert_eq!(authority.generation, GENERATION);
            assert_eq!(gate.generation(), Some(GENERATION));
            assert_eq!(
                gate.state(),
                if recovery_draining {
                    UploadSafetyState::RecoveryDraining
                } else {
                    UploadSafetyState::Healthy
                },
            );
            assert_eq!(
                *repository.calls.lock().unwrap(),
                ["backend", "policy", "authority", "ledger"],
            );
            assert!(gate.permit(UploadIoClass::Recovery).is_ok());
            assert_eq!(
                gate.permit(UploadIoClass::NewWrite).is_ok(),
                !recovery_draining,
            );
            assert!(authority.startup_audits.take().is_some());
            assert!(authority.startup_audits.take().is_none());
        }
    }

    #[tokio::test]
    async fn disabled_mode_rejects_existing_durable_state() {
        let error = ensure_disabled_upload_state_empty(async { Ok(true) })
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "UPLOAD_MODE=disabled requires empty durable upload state; use drain_read_only until historical downloads and cleanup jobs have drained",
        );
        ensure_disabled_upload_state_empty(async { Ok(false) })
            .await
            .unwrap();
        let error = ensure_disabled_upload_state_empty(async {
            Err(anyhow::anyhow!("injected durable state error"))
        })
        .await
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "could not verify that disabled upload storage is empty",
        );
        assert_eq!(
            error.root_cause().to_string(),
            "injected durable state error"
        );
    }
}
