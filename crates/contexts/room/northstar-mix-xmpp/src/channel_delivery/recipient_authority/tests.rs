use super::*;
use northstar_room_application::mix_service::ClaimedMixRecipient;

#[test]
fn route_account_must_match_the_bound_recipient() {
    let account = Uuid::from_u128(81);
    let authority = MixDeliveryRecipientAuthority::Local {
        address: MixRealJid::parse("bob@local.test").unwrap(),
        recipient: ClaimedMixRecipient {
            account_id: account,
            sender: None,
        },
    };
    assert!(check_route_account(Some(&authority), account).is_ok());
    let error = check_route_account(Some(&authority), Uuid::from_u128(82)).unwrap_err();
    assert_eq!(
        error
            .downcast_ref::<PermanentMixDeliveryError>()
            .unwrap()
            .reason,
        "account-unavailable"
    );
}
