use super::UnusedRepository;
use anyhow::Result;
use northstar_room_application::mix_service::{
    CommittedPreference, ConfigPatch, FederatedMixMutation, InfoPatch, MixAdministrationRepository,
    MixChannelId, MixMutationOutcome, MixRealJid, PreferencePatch,
};

impl MixAdministrationRepository for UnusedRepository {
    async fn update_preference(
        &self,
        _channel_id: MixChannelId,
        _actor: &MixRealJid,
        _patch: PreferencePatch,
        _federated: Option<&FederatedMixMutation>,
        _actor_credential: Option<&northstar_room_application::mix_service::MixActorCredential>,
    ) -> Result<Option<CommittedPreference>> {
        panic!("unexpected repository call: update_preference")
    }

    async fn update_info(
        &self,
        _channel_id: MixChannelId,
        _actor: &MixRealJid,
        _patch: InfoPatch,
        _item_id: String,
        _federated: Option<&FederatedMixMutation>,
        _actor_credential: Option<&northstar_room_application::mix_service::MixActorCredential>,
    ) -> Result<MixMutationOutcome> {
        panic!("unexpected repository call: update_info")
    }

    async fn update_config(
        &self,
        _channel_id: MixChannelId,
        _actor: &MixRealJid,
        _patch: ConfigPatch,
        _item_id: String,
        _federated: Option<&FederatedMixMutation>,
        _actor_credential: Option<&northstar_room_application::mix_service::MixActorCredential>,
    ) -> Result<MixMutationOutcome> {
        panic!("unexpected repository call: update_config")
    }
}
