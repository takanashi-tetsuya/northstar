//! Room queries, membership, invitations, discussion commands, and legacy administrative operations.

use super::*;
use northstar_room_core::occupancy::MucOccupantRoute;

impl<R: MucRepository> MucService<R> {
    pub async fn admit_local_discussion(
        &self,
        message: MucDiscussion,
    ) -> Result<MucDiscussionAdmission> {
        self.discussion_application.admit_discussion(&message).await
    }

    pub async fn local_room_snapshot(&self, localpart: &str) -> Result<Option<MucRoom>> {
        self.repository.local_room_snapshot(localpart).await
    }

    pub async fn federated_room_snapshot(&self, localpart: &str) -> Result<Option<MucRoom>> {
        self.local_room_snapshot(localpart).await
    }

    pub async fn local_affiliation(&self, room_id: Uuid, user_id: Uuid) -> Result<Option<String>> {
        self.repository.local_affiliation(room_id, user_id).await
    }

    pub async fn federated_affiliation(
        &self,
        room_id: Uuid,
        bare_jid: &str,
    ) -> Result<Option<String>> {
        self.repository
            .federated_affiliation(room_id, bare_jid)
            .await
    }

    pub async fn enabled_local_account(&self, username: &str) -> Result<Option<MucLocalAccount>> {
        self.repository.enabled_local_account(username).await
    }

    pub async fn store_local_muc_offline(
        &self,
        recipient_id: Uuid,
        sender_jid: &str,
        stanza: &str,
        encrypted: bool,
        policy: OfflineStorePolicy,
    ) -> Result<OfflineStoreOutcome> {
        self.repository
            .store_local_muc_offline(
                &self.configured_domain,
                recipient_id,
                sender_jid,
                stanza,
                encrypted,
                policy,
            )
            .await
    }

    pub async fn store_federated_muc_offline(
        &self,
        recipient_id: Uuid,
        sender_jid: &str,
        stanza: &str,
        encrypted: bool,
        policy: OfflineStorePolicy,
    ) -> Result<OfflineStoreOutcome> {
        self.store_local_muc_offline(recipient_id, sender_jid, stanza, encrypted, policy)
            .await
    }

    pub async fn local_message_by_id(
        &self,
        room_id: Uuid,
        message_id: Uuid,
    ) -> Result<Option<MucMessage>> {
        self.repository
            .local_message_by_id(room_id, message_id)
            .await
    }

    pub async fn federated_message_by_id(
        &self,
        room_id: Uuid,
        message_id: Uuid,
    ) -> Result<Option<MucMessage>> {
        self.local_message_by_id(room_id, message_id).await
    }

    pub async fn local_history_since(
        &self,
        room_id: Uuid,
        limit: i64,
        since: Option<DateTime<Utc>>,
    ) -> Result<Vec<MucMessage>> {
        self.repository
            .local_history_since(room_id, limit, since)
            .await
    }

    pub async fn federated_history_since(
        &self,
        room_id: Uuid,
        limit: i64,
        since: Option<DateTime<Utc>>,
    ) -> Result<Vec<MucMessage>> {
        self.local_history_since(room_id, limit, since).await
    }

    pub async fn delete_expired_locked_room(
        &self,
        room_id: Uuid,
    ) -> Result<Option<CommittedRoomRetirement>> {
        self.repository
            .commit_retirement(
                self.time_sources().new_uuid(),
                MucRetirement::Expire(room_id),
            )
            .await
    }

    pub async fn departed_room(
        &self,
        room_jid: &str,
        route: &MucOccupantRoute,
    ) -> Result<Option<MucRoomIncarnation>> {
        self.repository
            .departed_room(northstar_xmpp_types::jid_text::localpart(room_jid), route)
            .await
    }

    pub async fn retire_empty_temporary_room(
        &self,
        room: MucRoomIncarnation,
    ) -> Result<Option<CommittedRoomRetirement>> {
        self.repository
            .commit_retirement(
                self.time_sources().new_uuid(),
                MucRetirement::Temporary {
                    room,
                    config_version: None,
                },
            )
            .await
    }

    pub async fn local_nick_reserved_for_other(
        &self,
        room_id: Uuid,
        user_id: Uuid,
        nick: &str,
    ) -> Result<bool> {
        self.repository
            .local_nick_reserved_for_other(room_id, user_id, nick)
            .await
    }

    pub async fn federated_nick_reserved_for_other(
        &self,
        room_id: Uuid,
        bare_jid: &str,
        nick: &str,
    ) -> Result<bool> {
        self.repository
            .federated_nick_reserved_for_other(room_id, bare_jid, nick)
            .await
    }

    pub async fn get_or_create_local_room(
        &self,
        localpart: &str,
        creator_id: Uuid,
        creator_full_jid: &str,
        actor_credential: Option<&MucActorCredential>,
    ) -> Result<(MucRoomRead, bool)> {
        self.repository
            .reserve_local_room(
                self.time_sources().new_uuid(),
                localpart,
                creator_id,
                creator_full_jid,
                actor_credential,
            )
            .await
    }

    pub async fn get_or_create_federated_room(
        &self,
        localpart: &str,
        creator_full_jid: &str,
        actor_credential: Option<&MucActorCredential>,
    ) -> Result<(MucRoomRead, bool)> {
        self.repository
            .reserve_federated_room(
                self.time_sources().new_uuid(),
                localpart,
                creator_full_jid,
                actor_credential,
            )
            .await
    }

    pub async fn public_room_page(
        &self,
        after: Option<&str>,
        before: Option<Option<&str>>,
        max: i64,
    ) -> Result<Option<MucDiscoPage>> {
        self.repository.public_room_page(after, before, max).await
    }

    pub async fn federated_public_room_page(
        &self,
        after: Option<&str>,
        before: Option<Option<&str>>,
        max: i64,
    ) -> Result<Option<MucDiscoPage>> {
        self.public_room_page(after, before, max).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn admit_federated_invite_command(
        &self,
        room_id: Uuid,
        invitee_bare_jid: &str,
        target_domain: &str,
        stanza: &str,
        bounce_to: Option<&str>,
        policy: FederatedInvitePolicy,
        cluster_authority: Option<&ClusterMucInviteAuthority>,
    ) -> Result<bool> {
        self.repository
            .admit_federated_invite_command(
                room_id,
                invitee_bare_jid,
                target_domain,
                stanza,
                bounce_to,
                policy,
                cluster_authority,
            )
            .await
    }

    pub async fn update_local_legacy_config(
        &self,
        room_id: Uuid,
        actor_full_jid: &str,
        config: MucConfigUpdate<'_>,
        actor_credential: Option<&MucActorCredential>,
    ) -> Result<MucConfigurationOutcome> {
        self.repository
            .update_local_legacy_config(room_id, actor_full_jid, config, actor_credential)
            .await
    }

    pub async fn cancel_locked_room(
        &self,
        room_id: Uuid,
        actor_full_jid: &str,
        actor_credential: Option<&MucActorCredential>,
    ) -> Result<Option<CommittedRoomRetirement>> {
        self.repository
            .commit_retirement(
                self.time_sources().new_uuid(),
                MucRetirement::Cancel {
                    room_id,
                    actor_full_jid,
                    actor_credential,
                },
            )
            .await
    }
}
