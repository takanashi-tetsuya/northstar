//! An XEP-0077 deletion maps its typed outcome to a stanza condition without
//! reading error text (C9-18).

use super::*;
use northstar_auth_application::account_teardown::FinalizeAccountDeletion;

#[test]
fn each_deletion_outcome_has_one_registration_condition() {
    for (outcome, condition) in [
        (Ok(FinalizeAccountDeletion::Deleted), None),
        (Ok(FinalizeAccountDeletion::Pending), None),
        (
            Ok(FinalizeAccountDeletion::Missing),
            Some("registration-required"),
        ),
        (
            Ok(FinalizeAccountDeletion::CapacityBusy),
            Some("resource-constraint"),
        ),
        (
            Err(anyhow::anyhow!("upload storage capacity busy; retry")),
            Some("internal-server-error"),
        ),
    ] {
        assert_eq!(
            misc::unfinished_deletion_condition(&outcome),
            condition,
            "{outcome:?}"
        );
    }
}
