#![forbid(unsafe_code)]

//! Pure enable and resume eligibility policies.

/// Evaluates whether resumption can be granted based on the client request,
/// server strict same-device policy, and whether a stable device identifier exists.
///
/// XEP-0388 supplies a stable user-agent UUID, while legacy SASL has no
/// standard way to prove device continuity. Under the strict policy,
/// negotiate ordinary stream management for an unidentifiable legacy client
/// instead of issuing a bearer token that claim authority must later reject.
pub const fn resumability_allowed(
    requested_resume: bool,
    require_same_device: bool,
    has_device_id: bool,
) -> bool {
    requested_resume && (!require_same_device || has_device_id)
}

/// Whether the claimed session must belong to the claimant's device.
///
/// A login that names its device can only resume that device's session, also
/// without the strict policy. A legacy login has nothing to compare: the
/// secret resumption ID and the account's login stand alone.
pub const fn must_match_device(require_same_device: bool, has_device_id: bool) -> bool {
    require_same_device || has_device_id
}

/// Determines whether a resumed session is eligible for deferred offline message replay.
///
/// A resumed stream keeps its RFC 6121 availability and priority.
/// XEP-0160 must not drain the account queue into an unavailable or
/// negative-priority resource merely because XEP-0198 resumed it.
pub const fn resumed_offline_replay_eligible(available: bool, priority: i16) -> bool {
    available && priority >= 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resumability_allowed_decision_table() {
        // (requested, require_same_device, has_device)
        assert!(resumability_allowed(true, false, false));
        assert!(resumability_allowed(true, false, true));
        assert!(resumability_allowed(true, true, true));
        assert!(!resumability_allowed(true, true, false));
        assert!(!resumability_allowed(false, false, true));
        assert!(!resumability_allowed(false, true, true));
    }

    #[test]
    fn a_named_device_always_has_to_match() {
        assert!(must_match_device(true, true));
        assert!(must_match_device(true, false));
        assert!(must_match_device(false, true));
        assert!(!must_match_device(false, false));
    }

    #[test]
    fn offline_replay_eligibility() {
        assert!(resumed_offline_replay_eligible(true, 0));
        assert!(resumed_offline_replay_eligible(true, 10));
        assert!(!resumed_offline_replay_eligible(true, -1));
        assert!(!resumed_offline_replay_eligible(false, 10));
        assert!(!resumed_offline_replay_eligible(false, -1));
    }
}
