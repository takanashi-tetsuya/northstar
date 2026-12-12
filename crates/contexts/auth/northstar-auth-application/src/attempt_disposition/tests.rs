use super::*;

fn results() -> [(&'static str, AuthenticationResult<()>); 8] {
    [
        ("authenticated", AuthenticationResult::Authenticated(())),
        ("unknown", AuthenticationResult::UnknownCredentials),
        ("disabled", AuthenticationResult::Disabled),
        ("stale", AuthenticationResult::StaleGeneration),
        ("expired", AuthenticationResult::ExpiredCredentials),
        ("replayed", AuthenticationResult::ReplayedCredentials),
        ("integrity", AuthenticationResult::IntegrityFailure),
        (
            "backend",
            AuthenticationResult::BackendFailure(anyhow::anyhow!("down")),
        ),
    ]
}

#[test]
fn password_and_fast_results_map_to_their_dispositions() {
    use AttemptDisposition::*;
    let password = [
        Authenticated,
        ProofFailure,
        ProofFailure,
        ProofFailure,
        ProofFailure,
        ProofFailure,
        IntegrityFailure,
        BackendFailure,
    ];
    let fast = [
        Authenticated,
        CredentialsExpired,
        CredentialsExpired,
        CredentialsExpired,
        CredentialsExpired,
        ProofFailure,
        IntegrityFailure,
        BackendFailure,
    ];
    for (((label, result), password), fast) in results().iter().zip(password).zip(fast) {
        assert_eq!(AttemptDisposition::of_password(result), password, "{label}");
        assert_eq!(AttemptDisposition::of_fast(result), fast, "{label}");
    }
}

#[test]
fn fast_refusals_do_not_reveal_whether_the_account_exists() {
    // An unknown account, a disabled one and an existing account without a
    // matching token must be indistinguishable on the wire and in the abuse
    // budget, or FAST becomes a free account-enumeration oracle.
    let refusals = [
        AuthenticationResult::<()>::UnknownCredentials,
        AuthenticationResult::Disabled,
        AuthenticationResult::ExpiredCredentials,
        AuthenticationResult::StaleGeneration,
    ];
    let dispositions = refusals.iter().map(AttemptDisposition::of_fast);
    for disposition in dispositions {
        assert_eq!(disposition, AttemptDisposition::CredentialsExpired);
        assert!(!disposition.charges_login_failure());
    }
}

#[test]
fn only_a_mismatched_identity_or_a_refused_proof_is_charged() {
    use AttemptDisposition::*;
    for (disposition, charged) in [
        (IdentityMismatch, true),
        (ProofFailure, true),
        (CredentialsExpired, false),
        (IntegrityFailure, false),
        (BackendFailure, false),
        (Authenticated, false),
    ] {
        assert_eq!(
            disposition.charges_login_failure(),
            charged,
            "{disposition:?}"
        );
    }
}
