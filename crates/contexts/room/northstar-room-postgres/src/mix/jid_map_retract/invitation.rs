use super::*;
use northstar_room_application::mix_service::{
    FederatedMixOutcome, IssueMixInvitation, MixChannelListFull, PreparedMixInvitationToken,
};
use northstar_room_core::mix::MixChannelAddress;

pub(crate) async fn execute_mix_invitation(
    effects: &impl RoomEffects,
    pool: &PgPool,
    command: &IssueMixInvitation,
    token: &PreparedMixInvitationToken,
    payloads: &dyn MixEventPayloadRenderer,
    federated: Option<&FederatedMixMutation>,
) -> Result<bool> {
    store_mix_invitation(
        effects,
        pool,
        InvitationWrite {
            channel_id: &command.channel_id,
            channel: Some(&command.channel),
            inviter: &command.inviter,
            invitee: &command.invitee,
            token: token.secret(),
            token_hash: token.hash(),
            token_id: token.id(),
            lifetime: token.lifetime(),
            actor_credential: command.actor_credential.as_ref(),
        },
        payloads,
        federated,
    )
    .await
}

pub(super) struct InvitationWrite<'a> {
    pub(super) channel_id: &'a MixChannelId,
    pub(super) channel: Option<&'a MixChannelAddress>,
    pub(super) inviter: &'a MixRealJid,
    pub(super) invitee: &'a MixRealJid,
    pub(super) token: &'a str,
    pub(super) token_hash: [u8; 32],
    pub(super) token_id: Uuid,
    pub(super) lifetime: northstar_time::Duration,
    pub(super) actor_credential: Option<&'a MixActorCredential>,
}

pub(super) async fn store_mix_invitation(
    effects: &impl RoomEffects,
    pool: &PgPool,
    write: InvitationWrite<'_>,
    payloads: &dyn MixEventPayloadRenderer,
    federated: Option<&FederatedMixMutation>,
) -> Result<bool> {
    let mut transaction = pool.begin().await?;
    guard_federated_mix_mutation_tx(&mut transaction, federated).await?;
    let channel = sqlx::query("SELECT * FROM northstar_mix_channel_lock($1, TRUE)")
        .bind(write.channel_id.as_uuid())
        .fetch_optional(&mut *transaction)
        .await?
        .as_ref()
        .map(channel_from_row);
    let authorized = if let Some(channel) = &channel {
        anyhow::ensure!(
            write
                .channel
                .is_none_or(|address| address.as_str() == channel.jid()),
            "MIX invitation channel address does not match its incarnation"
        );
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM mix_channel_roles WHERE channel_id = $1 AND jid = $2 AND role IN ('owner', 'administrator')) OR (SELECT allow_participant_invites AND EXISTS(SELECT 1 FROM mix_participants WHERE channel_id = $1 AND jid = $2) FROM mix_channels WHERE id = $1)",
        )
        .bind(write.channel_id.as_uuid())
        .bind(write.inviter.as_str())
        .fetch_one(&mut *transaction)
        .await?
    } else {
        false
    };
    let Some(channel) = channel.filter(|_| authorized) else {
        finalize_mix_iq(
            effects,
            &mut transaction,
            federated,
            FederatedMixOutcome::Denied {
                error_type: "auth",
                condition: "forbidden",
            },
            payloads,
        )
        .await?;
        transaction.commit().await?;
        return Ok(false);
    };
    let issued: Option<bool> =
        sqlx::query_scalar("SELECT northstar_mix_invitation_issue($1,$2,$3,$4,$5,$6,$7)")
            .bind(write.token_id)
            .bind(write.channel_id.as_uuid())
            .bind(write.inviter.as_str())
            .bind(write.invitee.as_str())
            .bind(write.token_hash.as_slice())
            .bind(write.lifetime.num_seconds())
            .bind(write.actor_credential.map(MixActorCredential::as_str))
            .fetch_one(&mut *transaction)
            .await?;
    match issued {
        Some(true) => {}
        // The inviter's right was checked above under the channel lock, so
        // only the limit of open invitations is left as a reason.
        Some(false) => return Err(MixChannelListFull.into()),
        None => anyhow::bail!("MIX invitation capability refused its arguments"),
    }
    finalize_federated_mix_mutation_tx(
        effects,
        &mut transaction,
        federated,
        FederatedMixSuccess::Invitation {
            inviter: write.inviter.as_str().to_owned(),
            invitee: write.invitee.as_str().to_owned(),
            channel: channel.jid(),
            token: write.token.to_owned(),
        },
        payloads,
    )
    .await?;
    transaction.commit().await?;
    Ok(true)
}
