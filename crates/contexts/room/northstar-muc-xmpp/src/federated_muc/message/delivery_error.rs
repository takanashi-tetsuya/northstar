//! Errors that another server returns for what a room sent to an occupant.

use super::*;

/// Removes an occupant whose server reports that it is not there any more, for
/// example after that server lost the session without a word to the room. An
/// error is never answered or passed on.
pub(super) async fn handle_delivery_error<S: MucHost>(
    state: &S,
    authenticated_domain: &str,
    request: &FederatedMessageRequest,
    address: &MessageAddress<'_>,
) -> Result<Option<String>> {
    if !request.recipient_is_gone {
        return Ok(None);
    }
    let occupant = state
        .muc_occupants_for(&address.room_jid)
        .into_iter()
        .map(|(_, occupant)| occupant)
        .find(|occupant| {
            same_remote_actor(&occupant.full_jid, &address.actor_full_jid)
                && federated_endpoint_matches(occupant, authenticated_domain)
        });
    if let Some(occupant) = occupant {
        tracing::debug!(room = %address.room_jid, nick = %occupant.nick,
            "removing a room occupant that its server no longer knows");
        unregister_remote_occupant(state, occupant, Some(333)).await?;
    }
    Ok(None)
}
