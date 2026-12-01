use super::observed_recovery_state;
use northstar_time::{DateTime, Duration, Utc};

fn deadline() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-12-01T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

#[test]
fn an_active_transfer_reads_expired_once_its_deadline_has_passed() {
    for stored in ["preparing", "prepared"] {
        assert_eq!(
            observed_recovery_state(stored, false, None, deadline()),
            stored
        );
        assert_eq!(
            observed_recovery_state(stored, true, None, deadline()),
            "expired"
        );
    }
}

#[test]
fn a_revocation_at_or_after_the_deadline_reads_expired() {
    for revoked_at in [deadline(), deadline() + Duration::microseconds(1)] {
        for expired in [false, true] {
            assert_eq!(
                observed_recovery_state("revoked", expired, Some(revoked_at), deadline()),
                "expired"
            );
        }
    }
    let early = deadline() - Duration::microseconds(1);
    for expired in [false, true] {
        assert_eq!(
            observed_recovery_state("revoked", expired, Some(early), deadline()),
            "revoked"
        );
    }
}

#[test]
fn a_consumed_transfer_reads_consumed_after_its_deadline() {
    assert_eq!(
        observed_recovery_state("consumed", true, None, deadline()),
        "consumed"
    );
}
