//! The settings an operator command shares with the server.

use super::*;

/// How a new password verifier is derived. An operator command reads these
/// two settings without the rest of the server's configuration.
#[derive(Clone, Copy, Debug, Deserialize)]
pub struct PasswordVerifierSettings {
    #[serde(default = "default_scram_iterations")]
    pub scram_iterations: u32,
    #[serde(default)]
    pub scram_sha1_enabled: bool,
}

impl PasswordVerifierSettings {
    pub fn from_environment() -> Result<Self> {
        let settings: Self = envy::from_env()
            .context("SCRAM_ITERATIONS or SCRAM_SHA1_ENABLED is not a valid setting")?;
        validate_scram_iterations(settings.scram_iterations)?;
        Ok(settings)
    }
}

pub(super) fn validate_scram_iterations(iterations: u32) -> Result<()> {
    anyhow::ensure!(
        (MIN_SCRAM_ITERATIONS..=MAX_SCRAM_ITERATIONS).contains(&iterations),
        "SCRAM_ITERATIONS must be between {MIN_SCRAM_ITERATIONS} and {MAX_SCRAM_ITERATIONS}"
    );
    Ok(())
}
