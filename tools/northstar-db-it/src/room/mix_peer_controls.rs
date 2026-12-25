//! What a channel keeps away from people: the allowed list also decides who may
//! stay, and a delivery names its sender to the block check and to nobody else.

use super::mix_delivery_identity::{source, Fixture};
use anyhow::{Context, Result};
use northstar_room_application::mix_service::{MixPayloads, MixPublisherIdentity};
use northstar_room_core::mix::MixRealJid;
use northstar_room_postgres::mix::*;
use northstar_workflows::room_effects::WorkflowRoomEffects;
use uuid::Uuid;

const OWNER: &str = "creator@remote.test";

async fn channel(fixture: &Fixture) -> Result<Uuid> {
    let (outcome, _) = create_mix_channel(
        &WorkflowRoomEffects,
        &fixture.pool,
        "mix.example.test",
        Some("peers"),
        OWNER,
        100,
        &MixPayloads,
        None,
        crate::support::remote_peer(),
    )
    .await?;
    let CreateChannelOutcome::Created(channel) = outcome else {
        anyhow::bail!("fixture channel was not created");
    };
    Ok(channel)
}

async fn set_access_model(fixture: &Fixture, channel: Uuid, model: &str) -> Result<()> {
    sqlx::query("UPDATE mix_channels SET access_model=$2 WHERE id=$1")
        .bind(channel)
        .bind(model)
        .execute(&fixture.pool)
        .await?;
    Ok(())
}

async fn join(fixture: &Fixture, channel: Uuid, actor: &str) -> Result<MixParticipant> {
    let nick = actor.replace('@', "-");
    let outcome = join_mix_channel(
        &WorkflowRoomEffects,
        &fixture.pool,
        channel,
        JoinMixRequest {
            actor_jid: actor,
            nick: Some(&nick),
            nodes: &[NODE_MESSAGES, NODE_PRESENCE, NODE_PARTICIPANTS].map(str::to_owned),
            pam_user_id: None,
            invitation: None,
            preference: None,
            anonymous_profile: false,
            actor_credential: crate::support::remote_peer(),
        },
        &MixPayloads,
        None,
    )
    .await?;
    anyhow::ensure!(
        matches!(outcome, JoinChannelOutcome::Joined { .. }),
        "{actor} did not join: {outcome:?}"
    );
    mix_participant(&fixture.pool, channel, actor)
        .await?
        .context("joined participant")
}

async fn allow(
    fixture: &Fixture,
    channel: Uuid,
    pattern: &str,
    allowed: bool,
) -> Result<AccessChangeOutcome> {
    Ok(set_mix_access_entry(
        &WorkflowRoomEffects,
        &fixture.pool,
        MixAccessEntryUpdate {
            channel_id: channel,
            actor: OWNER,
            pattern,
            list: MixAccessList::Allowed,
            operation: if allowed {
                MixAccessEntryOperation::Publish { reason: None }
            } else {
                MixAccessEntryOperation::Retract
            },
            actor_credential: crate::support::remote_peer(),
        },
        &MixPayloads,
        None,
    )
    .await?
    .context("the owner may change the list")?
    .outcome)
}

async fn participants(fixture: &Fixture, channel: Uuid) -> Result<Vec<String>> {
    Ok(
        sqlx::query_scalar("SELECT jid::text FROM mix_participants WHERE channel_id=$1 ORDER BY 1")
            .bind(channel)
            .fetch_all(&fixture.pool)
            .await?,
    )
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn withdrawing_an_allowance_removes_whom_no_other_entry_allows() -> Result<()> {
    let fixture = Fixture::new().await?;
    let result = async {
        let channel = channel(&fixture).await?;
        set_access_model(&fixture, channel, "allowlist").await?;
        for pattern in ["guest@remote.test", "twice@b.test", "b.test", OWNER] {
            assert!(allow(&fixture, channel, pattern, true).await?.removed_participants.is_empty());
        }
        join(&fixture, channel, OWNER).await?;
        let guest = join(&fixture, channel, "guest@remote.test").await?;
        let member = join(&fixture, channel, "member@b.test").await?;
        join(&fixture, channel, "twice@b.test").await?;
        join(&fixture, channel, "admin@b.test").await?;
        sqlx::query(
            "INSERT INTO mix_channel_roles(channel_id,jid,role) VALUES($1,'admin@b.test','administrator')",
        )
        .bind(channel)
        .execute(&fixture.pool)
        .await?;
        store_mix_presence(
            &fixture.pool,
            channel,
            "guest@remote.test",
            "guest@remote.test/phone",
            "<show>chat</show>",
            false,
            &MixPayloads,
        )
        .await?;

        // An entry for one address removes that address, with its presence and
        // its subscriptions.
        let removed = allow(&fixture, channel, "guest@remote.test", false).await?;
        assert_eq!(removed.removed_participants, [guest.participant_id]);
        assert_eq!(removed.removed_presence.len(), 1);
        assert!(mix_participant(&fixture.pool, channel, "guest@remote.test")
            .await?
            .is_none());
        // The entry is gone, so repeating it removes nobody.
        assert!(allow(&fixture, channel, "guest@remote.test", false).await?.removed_participants.is_empty());

        // A domain covers everybody of it except those with an entry of their
        // own and administrators.
        let removed = allow(&fixture, channel, "b.test", false).await?;
        assert_eq!(removed.removed_participants, [member.participant_id]);
        // Owners need no entry.
        assert!(allow(&fixture, channel, OWNER, false).await?.removed_participants.is_empty());
        assert_eq!(
            participants(&fixture, channel).await?,
            ["admin@b.test", OWNER, "twice@b.test"]
        );

        // The list decides nothing in a channel that is open.
        set_access_model(&fixture, channel, "open").await?;
        assert!(allow(&fixture, channel, "twice@b.test", false).await?.removed_participants.is_empty());
        assert_eq!(participants(&fixture, channel).await?.len(), 3);
        Ok(())
    }
    .await;
    fixture.close().await?;
    result
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn the_removal_needs_a_withdrawn_entry_and_a_channel_administrator() -> Result<()> {
    let fixture = Fixture::new().await?;
    let result = async {
        let channel = channel(&fixture).await?;
        set_access_model(&fixture, channel, "allowlist").await?;
        allow(&fixture, channel, "guest@remote.test", true).await?;
        join(&fixture, channel, "guest@remote.test").await?;
        let remove = |actor: &'static str| {
            sqlx::query_scalar::<_, Uuid>(
                "SELECT participant_id FROM northstar_mix_disallowed_participants_remove(
                     $1,'guest@remote.test',$2,$3)",
            )
            .bind(channel)
            .bind(actor)
            .bind(crate::support::remote_peer_secret())
        };
        // The entry still exists.
        assert!(remove(OWNER).fetch_all(&fixture.pool).await?.is_empty());
        sqlx::query("DELETE FROM mix_allowed WHERE channel_id=$1")
            .bind(channel)
            .execute(&fixture.pool)
            .await?;
        // Neither a stranger nor the participant may use it.
        for actor in ["stranger@remote.test", "guest@remote.test"] {
            assert!(remove(actor).fetch_all(&fixture.pool).await?.is_empty());
        }
        assert_eq!(remove(OWNER).fetch_all(&fixture.pool).await?.len(), 1);
        assert!(participants(&fixture, channel).await?.is_empty());
        Ok(())
    }
    .await;
    fixture.close().await?;
    result
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_delivery_names_its_sender_to_the_claiming_worker_only() -> Result<()> {
    const SENDER: &str = "sender@remote.test";
    const RECIPIENT: &str = "bound@example.test";
    let fixture = Fixture::new().await?;
    let result = async {
        let account = fixture.account().await?;
        let channel_id = channel(&fixture).await?;
        sqlx::query("UPDATE mix_channels SET jid_visibility='hidden' WHERE id=$1")
            .bind(channel_id)
            .execute(&fixture.pool)
            .await?;
        join(&fixture, channel_id, RECIPIENT).await?;
        let sender = join(&fixture, channel_id, SENDER).await?;
        // The joins queued events of the channel itself.
        let mut from_channel = 0;
        let address = MixRealJid::parse(RECIPIENT)?;
        while let Some(row) = next(&fixture).await? {
            if row.recipient.jid == RECIPIENT {
                let claimed = claimed_recipient_account(&fixture.pool, source(&row), &address)
                    .await?
                    .context("bound account")?;
                assert_eq!(claimed.sender, None, "{}", row.stanza);
                from_channel += 1;
            }
            assert!(
                acknowledge_mix_delivery(&fixture.pool, row.delivery_id, row.lease_token).await?
            );
        }

        assert!(from_channel > 0, "the participants node announced the join");

        let item = Uuid::new_v4().to_string();
        let stored = store_mix_message(
            &fixture.pool,
            channel_id,
            SENDER,
            &item,
            "<body>hi</body>",
            None,
            "<body>hi</body>",
            &MixPublisherIdentity {
                archive_jid_visible: false,
                nick: sender.nick.clone(),
                participant_id: sender.participant_id,
            },
            None,
            false,
            &MixPayloads,
        )
        .await?;
        assert!(matches!(stored.outcome, StoreEventOutcome::Stored(_)));
        store_mix_presence(
            &fixture.pool,
            channel_id,
            SENDER,
            "sender@remote.test/phone",
            "<show>chat</show>",
            false,
            &MixPayloads,
        )
        .await?;
        let mut from_sender = 0;
        while let Some(row) = next(&fixture).await? {
            if row.recipient.jid == RECIPIENT {
                let claimed = claimed_recipient_account(&fixture.pool, source(&row), &address)
                    .await?
                    .context("bound account")?;
                assert_eq!(claimed.account_id, account);
                assert_eq!(claimed.sender, Some(MixRealJid::parse(SENDER)?));
                // The template is addressed to any one of the recipients, and
                // the worker addresses it to each of them.
                let delivered = northstar_xml_builder::rewrite::set_to(&row.stanza, RECIPIENT);
                assert!(!delivered.contains(SENDER), "{delivered}");
                from_sender += 1;
            }
            assert!(
                acknowledge_mix_delivery(&fixture.pool, row.delivery_id, row.lease_token).await?
            );
        }
        assert_eq!(from_sender, 2, "one message and one presence");
        Ok(())
    }
    .await;
    fixture.close().await?;
    result
}

/// The next leased delivery of any recipient.
async fn next(fixture: &Fixture) -> Result<Option<ClaimedMixDelivery>> {
    Ok(claim_mix_deliveries(&fixture.pool, 1, 65_536)
        .await?
        .into_iter()
        .next())
}
