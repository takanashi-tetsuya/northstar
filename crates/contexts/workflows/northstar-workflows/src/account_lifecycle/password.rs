//! Guarded password rotation for an authorized XMPP stream.

use super::*;

/// Password rotation for an already-authorized XMPP stream. The XMPP
/// protocol layer owns that stream's credential-generation check; REST uses
/// `change_password_cas` because its bearer must also be locked and compared.
///
/// A committed change returns the authorization generation it wrote: the
/// exclusive cutoff its session teardown revokes below.
#[allow(clippy::too_many_arguments)]
pub async fn change_password_guarded_v2(
    pool: &PgPool,
    abuse: &AbuseGuard,
    subject: &str,
    actors: &[String],
    proof: Option<&PowProof>,
    intent: &northstar_abuse_policy::PowIntent,
    user_id: Uuid,
    expected_auth_generation: i64,
    new_password: &str,
    scram_iterations: u32,
    scram_sha1_enabled: bool,
    stream_credential: &str,
) -> Result<std::result::Result<i64, GuardError>> {
    // Reserve bounded CPU capacity before borrowing a database connection.
    // Proof consumption and the credential write remain one transaction, but
    // password-work queueing can no longer occupy the entire PgPool.
    let password_work = northstar_security::password_work::reserve()
        .await
        .map_err(anyhow::Error::from)
        .context("password-change work admission failed")?;
    let mut tx = pool.begin().await?;
    match northstar_abuse_postgres::transaction::verify_in_tx(
        &mut tx,
        abuse,
        AbuseAction::PasswordChange,
        subject,
        actors,
        proof,
        Some(intent),
    )
    .await?
    {
        TransactionalGuardOutcome::Allowed => {
            // Invalid/missing proofs are rejected before Argon2/SCRAM work.
            // Keep the bounded worker inside this short authoritative
            // transaction so a rollback restores both proof and actor state.
            let password = Zeroizing::new(new_password.to_owned());
            let creds = password_work
                .run(move || {
                    auth::hash_password(&password, true, scram_iterations, scram_sha1_enabled)
                })
                .await
                .map_err(anyhow::Error::from)
                .context("password hashing task failed")?;
            let changed = change_own_password_in_tx(
                &mut tx,
                user_id,
                expected_auth_generation,
                creds,
                stream_credential,
            )
            .await?;
            anyhow::ensure!(
                changed,
                "authenticated password-change generation became stale"
            );
            let auth_generation_exclusive = written_auth_generation_in_tx(&mut tx, user_id).await?;
            tx.commit().await?;
            Ok(Ok(auth_generation_exclusive))
        }
        TransactionalGuardOutcome::DeniedNeedsCommit(error) => {
            // Challenge consumption and the penalty are intentional denial
            // state and must commit together; no credential write occurs.
            tx.commit().await?;
            Ok(Err(error))
        }
    }
}
