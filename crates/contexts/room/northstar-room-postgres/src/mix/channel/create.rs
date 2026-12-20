use super::*;
use northstar_room_core::mix::{MixClock, MixRealJid, SystemMixClock};

#[allow(clippy::too_many_arguments)]
pub async fn create_mix_channel(
    effects: &impl crate::effects::RoomEffects,
    pool: &PgPool,
    service_domain: &str,
    requested_localpart: Option<&str>,
    creator_jid: &str,
    max_channels_per_owner: i64,
    payloads: &dyn MixEventPayloadRenderer,
    federated: Option<&FederatedMixMutation>,
    actor_credential: Option<&MixActorCredential>,
) -> Result<(CreateChannelOutcome, String)> {
    let service_domain = canonical_service_domain(service_domain)?;
    let creator_jid = MixRealJid::parse(creator_jid)?;
    create_mix_channel_at(
        effects,
        pool,
        &service_domain,
        requested_localpart,
        &creator_jid,
        max_channels_per_owner,
        SystemMixClock.now_utc(),
        payloads,
        federated,
        actor_credential,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn create_mix_channel_at(
    effects: &impl crate::effects::RoomEffects,
    pool: &PgPool,
    service_domain: &str,
    requested_localpart: Option<&str>,
    creator_jid: &MixRealJid,
    max_channels_per_owner: i64,
    item_timestamp: DateTime<Utc>,
    payloads: &dyn MixEventPayloadRenderer,
    federated: Option<&FederatedMixMutation>,
    actor_credential: Option<&MixActorCredential>,
) -> Result<(CreateChannelOutcome, String)> {
    let service_domain = canonical_service_domain(service_domain)?;
    let creator_jid = creator_jid.as_str();
    let item_id = mix_timestamp_item_id(item_timestamp);
    let discoverable = requested_localpart.is_some();
    let localpart = match requested_localpart {
        Some(value) => canonical_channel_localpart(value)?,
        None => Uuid::new_v4().simple().to_string(),
    };
    let mut transaction = pool.begin().await?;
    guard_federated_mix_mutation_tx(&mut transaction, federated).await?;
    // Migration 0211's capability counts the creator's channels under the
    // same per-creator advisory lock the runtime used to take, then inserts
    // the channel and its owner role.
    let id = Uuid::new_v4();
    let created: Option<String> =
        sqlx::query_scalar("SELECT northstar_mix_channel_create($1,$2,$3,$4,$5,$6,$7)")
            .bind(id)
            .bind(&service_domain)
            .bind(&localpart)
            .bind(creator_jid)
            .bind(discoverable)
            .bind(max_channels_per_owner.max(1))
            .bind(actor_credential.map(MixActorCredential::as_str))
            .fetch_one(&mut *transaction)
            .await?;
    match created.as_deref() {
        Some("created") => {}
        Some("quota") => {
            transaction.rollback().await?;
            return Ok((CreateChannelOutcome::QuotaExceeded, localpart));
        }
        Some("conflict") => {
            transaction.rollback().await?;
            return Ok((CreateChannelOutcome::Conflict, localpart));
        }
        Some("no_account") => anyhow::bail!("MIX channel creator has no local account"),
        _ => anyhow::bail!("MIX channel creation capability returned {created:?}"),
    }
    let channel_row = sqlx::query("SELECT * FROM mix_channels WHERE id = $1")
        .bind(id)
        .fetch_one(&mut *transaction)
        .await?;
    let channel = channel_from_row(&channel_row);
    let _ = store_mix_event_tx(
        &mut transaction,
        &channel,
        NODE_INFO,
        &item_id,
        None,
        &payloads.info_payload(&channel),
        None,
    )
    .await?;
    let _ = store_mix_event_tx(
        &mut transaction,
        &channel,
        NODE_CONFIG,
        &item_id,
        None,
        &payloads.config_payload(
            &channel,
            creator_jid,
            &BTreeSet::from([creator_jid.to_owned()]),
            &BTreeSet::new(),
        ),
        None,
    )
    .await?;
    finalize_federated_mix_mutation_tx(
        effects,
        &mut transaction,
        federated,
        FederatedMixSuccess::Create {
            channel: localpart.clone(),
        },
        payloads,
    )
    .await?;
    transaction.commit().await?;
    Ok((CreateChannelOutcome::Created(id), localpart))
}
