use super::refusal_keeps_proof_marker;
use northstar_auth_postgres::users::RegistrationError;

#[test]
fn refusals_that_clear_on_their_own_keep_the_proof_marker() {
    for error in [
        RegistrationError::Closed,
        RegistrationError::RateLimited,
        RegistrationError::CapacityExhausted,
        RegistrationError::PasswordWorkOverloaded,
    ] {
        assert!(refusal_keeps_proof_marker(&error), "{error}");
    }
}

#[test]
fn final_refusals_release_the_reservation() {
    for error in [
        RegistrationError::InvalidUsername(anyhow::anyhow!("invalid")),
        RegistrationError::InvitationRejected,
        RegistrationError::UsernameTaken,
        RegistrationError::Internal(anyhow::anyhow!("backend")),
    ] {
        assert!(!refusal_keeps_proof_marker(&error), "{error}");
    }
}
