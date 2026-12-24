use super::Repository;
use anyhow::Result;
use northstar_room_application::mix_service::{
    FederatedMixMutation, IssueMixInvitation, MixChannelListFull, MixInvitationRepository,
    PreparedMixInvitationToken,
};

/// The recorded channel has as many open invitations as one may have.
impl MixInvitationRepository for Repository {
    async fn execute_mix_invitation(
        &self,
        _command: &IssueMixInvitation,
        _token: &PreparedMixInvitationToken,
        _federated: Option<&FederatedMixMutation>,
    ) -> Result<bool> {
        Err(MixChannelListFull.into())
    }
}
