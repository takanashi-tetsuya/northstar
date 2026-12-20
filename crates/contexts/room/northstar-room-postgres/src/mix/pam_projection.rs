use super::*;
use northstar_room_application::mix_service::{
    CommittedMixRosterDelta, HostedMixRefusal, MixAccount,
};
use northstar_room_core::mix::{
    MixChannelAddress, MixChannelId, MixLocalParticipantId, MixRealJid,
};

pub(super) async fn lock_pam_accounts_tx(
    transaction: &mut Transaction<'_, Postgres>,
    users: &[Uuid],
) -> Result<BTreeMap<Uuid, (MixAccount, bool)>> {
    Ok(lock_pam_accounts_with_generation_tx(transaction, users)
        .await?
        .into_iter()
        .map(|(id, (account, disabled, _))| (id, (account, disabled)))
        .collect())
}

pub(super) async fn lock_pam_accounts_with_generation_tx(
    transaction: &mut Transaction<'_, Postgres>,
    users: &[Uuid],
) -> Result<BTreeMap<Uuid, (MixAccount, bool, i64)>> {
    if users.is_empty() {
        return Ok(BTreeMap::new());
    }
    let rows = sqlx::query(
        "SELECT id,username,is_disabled,auth_generation FROM northstar_lock_user_rows_update($1)",
    )
    .bind(users)
    .fetch_all(&mut **transaction)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| {
            let account = MixAccount {
                id: row.get("id"),
                username: row.get("username"),
            };
            (
                account.id,
                (account, row.get("is_disabled"), row.get("auth_generation")),
            )
        })
        .collect())
}

pub(super) async fn lock_hosted_pam_accounts_tx(
    transaction: &mut Transaction<'_, Postgres>,
    channel: &MixChannelId,
    actor: Option<&MixRealJid>,
    explicit_user: Option<Uuid>,
) -> Result<BTreeMap<Uuid, (MixAccount, bool)>> {
    let mut users = hosted_pam_candidates_tx(transaction, channel, actor).await?;
    users.extend(explicit_user);
    lock_pam_accounts_tx(transaction, &users).await
}

pub(super) async fn hosted_pam_candidates_tx(
    transaction: &mut Transaction<'_, Postgres>,
    channel: &MixChannelId,
    actor: Option<&MixRealJid>,
) -> Result<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT pam.user_id FROM mix_channels channel
           JOIN mix_pam_memberships pam ON pam.channel_jid=channel.localpart || '@' || channel.service_domain
          WHERE channel.id=$1 AND ($2::text IS NULL OR EXISTS (
              SELECT 1 FROM mix_participants participant
               WHERE participant.channel_id=channel.id AND participant.jid=$2
                 AND participant.participant_id::text=pam.participant_id)) ORDER BY pam.user_id",
    )
    .bind(channel.as_uuid())
    .bind(actor.map(MixRealJid::as_str))
    .fetch_all(&mut **transaction)
    .await
    .map_err(Into::into)
}

pub(super) fn pam_account_matches(
    account: &MixAccount,
    disabled: bool,
    actor: &MixRealJid,
) -> bool {
    !disabled
        && actor
            .as_str()
            .split_once('@')
            .is_some_and(|(name, _)| name == account.username)
}

pub(super) fn hosted_pam_users(
    accounts: &BTreeMap<Uuid, (MixAccount, bool)>,
    actor: &MixRealJid,
    explicit_user: Option<Uuid>,
) -> Result<Vec<Uuid>> {
    let username = actor.as_str().split_once('@').map(|(name, _)| name);
    if explicit_user.is_some_and(|id| {
        !accounts
            .get(&id)
            .is_some_and(|(account, disabled)| pam_account_matches(account, *disabled, actor))
    }) || accounts
        .values()
        .any(|(account, disabled)| *disabled && username == Some(account.username.as_str()))
    {
        return Err(HostedMixRefusal::AccountChanged.into());
    }
    Ok(accounts
        .values()
        .filter(|(account, disabled)| pam_account_matches(account, *disabled, actor))
        .map(|(account, _)| account.id)
        .collect())
}

pub(super) async fn hosted_subscription_nodes_tx(
    transaction: &mut Transaction<'_, Postgres>,
    channel: &MixChannelId,
    participant: &MixLocalParticipantId,
) -> Result<Vec<String>> {
    sqlx::query_scalar(
        "SELECT node FROM mix_subscriptions WHERE channel_id = $1 AND participant_id = $2 ORDER BY node",
    )
    .bind(channel.as_uuid())
    .bind(participant.as_uuid())
    .fetch_all(&mut **transaction)
    .await
    .map_err(Into::into)
}

/// Migration 0233: the capability copies the participant's committed
/// subscriptions onto the listed accounts' joined memberships under the
/// same membership row locks.
pub(super) async fn mirror_hosted_pam_subscriptions_tx(
    transaction: &mut Transaction<'_, Postgres>,
    channel: &MixChannelId,
    participant: &MixLocalParticipantId,
    users: &[Uuid],
) -> Result<()> {
    if users.is_empty() {
        return Ok(());
    }
    let mirrored: Option<bool> =
        sqlx::query_scalar("SELECT northstar_mix_pam_subscriptions_mirror($1,$2,$3)")
            .bind(channel.as_uuid())
            .bind(participant.as_uuid())
            .bind(users)
            .fetch_one(&mut **transaction)
            .await?;
    anyhow::ensure!(
        mirrored == Some(true),
        "MIX-PAM subscription mirror capability returned {mirrored:?}"
    );
    Ok(())
}

/// Migration 0233: removes the channel's PAM memberships of a participant
/// that has left (or of the listed accounts); memberships whose participant
/// is still in the channel are kept.
pub(super) async fn delete_departed_pam_tx(
    transaction: &mut Transaction<'_, Postgres>,
    channel: Uuid,
    participant: Option<&MixLocalParticipantId>,
    users: Option<&[Uuid]>,
) -> Result<Vec<Uuid>> {
    if users.is_some_and(<[Uuid]>::is_empty) {
        return Ok(Vec::new());
    }
    sqlx::query_scalar("SELECT * FROM northstar_mix_pam_memberships_remove_departed($1,$2,$3)")
        .bind(channel)
        .bind(participant.map(MixLocalParticipantId::as_uuid))
        .bind(users)
        .fetch_all(&mut **transaction)
        .await
        .map_err(Into::into)
}

/// Migration 0233: removes every PAM membership of a channel the actor owns,
/// immediately before the same actor destroys it.
pub(super) async fn delete_destroyed_channel_pam_tx(
    transaction: &mut Transaction<'_, Postgres>,
    channel: Uuid,
    actor: &str,
    actor_credential: Option<&MixActorCredential>,
) -> Result<Vec<Uuid>> {
    sqlx::query_scalar("SELECT * FROM northstar_mix_pam_memberships_remove_for_destroy($1,$2,$3)")
        .bind(channel)
        .bind(actor)
        .bind(actor_credential.map(MixActorCredential::as_str))
        .fetch_all(&mut **transaction)
        .await
        .map_err(Into::into)
}

pub(super) async fn committed_pam_removals_tx(
    transaction: &mut Transaction<'_, Postgres>,
    channel: &MixChannelAddress,
    accounts: &BTreeMap<Uuid, (MixAccount, bool)>,
    mut removed: Vec<Uuid>,
    ensure_tombstone: bool,
) -> Result<Vec<CommittedMixRosterDelta>> {
    removed.sort_unstable();
    let mut roster = Vec::new();
    for user in removed {
        let (account, _) = accounts
            .get(&user)
            .context("removed MIX-PAM account was not locked")?;
        // A tombstone journals the removal even when no item was stored.
        let change = remove_mix_roster_tx(transaction, user, channel, ensure_tombstone).await?;
        if let Some(change) = change {
            roster.push(CommittedMixRosterDelta::new(account.clone(), change, None));
        }
    }
    Ok(roster)
}
