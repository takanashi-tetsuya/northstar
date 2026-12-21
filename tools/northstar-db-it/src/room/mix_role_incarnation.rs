//! C9-03: hosted MIX roles of local addresses bind one account incarnation,
//! and a channel whose last owner account is deleted is frozen until an
//! enabled local server administrator assigns owners.

use anyhow::{Context, Result};
use northstar_room_application::mix_service::{MixPayloads, MixPublisherIdentity};
use northstar_room_postgres::mix::*;
use northstar_workflows::room_effects::WorkflowRoomEffects;
use sqlx::{postgres::PgPoolOptions, PgPool};
use uuid::Uuid;

const DOMAIN: &str = "example.test";
const SERVICE: &str = "mix.example.test";
const OWNER: &str = "owner@example.test";
const MEMBER: &str = "member@example.test";
const OPERATOR: &str = "operator@example.test";
const REMOTE_ADMIN: &str = "admin@remote.test";
const REMOTE_OWNER: &str = "friend@remote.test";
const GUEST: &str = "guest@remote.test";

const PUBLISHER: MixPublisherIdentity = MixPublisherIdentity {
    archive_jid_visible: true,
    nick: None,
    participant_id: Uuid::nil(),
};

type RoleRow = (String, String, Option<Uuid>);

struct Fixture {
    owner: PgPool,
    pool: PgPool,
    schema: String,
}

impl Fixture {
    async fn new() -> Result<Self> {
        let url = std::env::var("TEST_DATABASE_URL")?;
        let owner = PgPool::connect(&url).await?;
        let schema = format!("mix_role_incarnation_{}", Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&owner)
            .await?;
        let options = url.parse::<sqlx::postgres::PgConnectOptions>()?.options([
            ("search_path", schema.as_str()),
            ("statement_timeout", "10000"),
        ]);
        let pool = PgPoolOptions::new()
            .max_connections(3)
            .connect_with(options)
            .await?;
        crate::support::migrate(&pool).await?;
        crate::support::mix_hosted_elsewhere(&pool).await;
        Ok(Self {
            owner,
            pool,
            schema,
        })
    }

    async fn close(self) -> Result<()> {
        self.pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA {} CASCADE",
            self.schema
        )))
        .execute(&self.owner)
        .await?;
        self.owner.close().await;
        Ok(())
    }

    async fn account(&self, bare_jid: &str) -> Uuid {
        crate::support::local_account(&self.pool, bare_jid).await
    }

    async fn channel(&self) -> Result<Uuid> {
        self.account(OWNER).await;
        let (outcome, _) = create_mix_channel(
            &WorkflowRoomEffects,
            &self.pool,
            SERVICE,
            Some("room"),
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

    async fn delete_account(&self, bare_jid: &str) -> Result<()> {
        let user_id =
            sqlx::query_scalar("SELECT id FROM users WHERE username=split_part($1,'@',1)")
                .bind(bare_jid)
                .fetch_one(&self.pool)
                .await?;
        northstar_workflows::account_lifecycle::delete_user_with_roster(
            &northstar_workflows::roster::WorkflowRosterEffects,
            &self.pool,
            user_id,
            DOMAIN,
        )
        .await?
        .context("fixture account was not deleted")?;
        Ok(())
    }

    async fn roles(&self, channel: Uuid) -> Result<Vec<RoleRow>> {
        Ok(sqlx::query_as(
            "SELECT jid, role, local_user_id FROM mix_channel_roles
              WHERE channel_id=$1 ORDER BY jid",
        )
        .bind(channel)
        .fetch_all(&self.pool)
        .await?)
    }

    async fn frozen(&self, channel: Uuid) -> Result<bool> {
        Ok(
            sqlx::query_scalar("SELECT owner_frozen_at IS NOT NULL FROM mix_channels WHERE id=$1")
                .bind(channel)
                .fetch_one(&self.pool)
                .await?,
        )
    }

    async fn revision(&self, channel: Uuid) -> Result<i64> {
        Ok(
            sqlx::query_scalar("SELECT revision FROM mix_channels WHERE id=$1")
                .bind(channel)
                .fetch_one(&self.pool)
                .await?,
        )
    }

    async fn configure(
        &self,
        channel: Uuid,
        actor: &str,
        owners: Option<&[String]>,
        administrators: Option<&[String]>,
    ) -> Result<MixMutationOutcome> {
        let revision = self.revision(channel).await?;
        let item_id = format!("config-{}", Uuid::new_v4().simple());
        update_mix_config(
            &WorkflowRoomEffects,
            &self.pool,
            channel,
            actor,
            MixConfigUpdate {
                item_id: &item_id,
                expected_revision: revision,
                access_model: "open",
                jid_visibility: "visible",
                nick_required: false,
                max_participants: 10,
                max_events: 100,
                allow_private_messages: true,
                allow_participant_invites: false,
                allow_user_message_retraction: false,
                administrator_retraction_rights: "owners",
                enforce_registered_nick: false,
            },
            MixRoleUpdate {
                owners,
                administrators,
            },
            &MixPayloads,
            None,
            crate::support::remote_peer(),
        )
        .await
    }

    async fn join(&self, channel: Uuid, actor: &str) -> Result<JoinChannelOutcome> {
        join_mix_channel(
            &WorkflowRoomEffects,
            &self.pool,
            channel,
            JoinMixRequest {
                actor_jid: actor,
                nick: Some("Joiner"),
                nodes: &[],
                pam_user_id: None,
                invitation: None,
                preference: None,
                anonymous_profile: false,
                actor_credential: crate::support::remote_peer(),
            },
            &MixPayloads,
            None,
        )
        .await
    }

    async fn access(
        &self,
        channel: Uuid,
        actor: &str,
        pattern: &str,
        list: MixAccessList,
    ) -> Result<bool> {
        Ok(set_mix_access_entry(
            &WorkflowRoomEffects,
            &self.pool,
            MixAccessEntryUpdate {
                channel_id: channel,
                actor,
                pattern,
                list,
                operation: MixAccessEntryOperation::Publish { reason: None },
                actor_credential: crate::support::remote_peer(),
            },
            &MixPayloads,
            None,
        )
        .await?
        .is_some())
    }
}

fn jids(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

fn applied(outcome: &MixMutationOutcome) -> bool {
    matches!(outcome, MixMutationOutcome::Applied(_))
}

fn forbidden(outcome: &MixMutationOutcome) -> bool {
    matches!(outcome, MixMutationOutcome::Forbidden)
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn deleting_the_last_owner_freezes_and_a_recreated_account_inherits_no_role() -> Result<()> {
    let fixture = Fixture::new().await?;
    let channel = fixture.channel().await?;
    let first = fixture.account(OWNER).await;
    assert!(applied(
        &fixture
            .configure(channel, OWNER, None, Some(&jids(&[REMOTE_ADMIN])))
            .await?
    ));
    assert_eq!(
        fixture.roles(channel).await?,
        vec![
            (REMOTE_ADMIN.to_owned(), "administrator".to_owned(), None),
            (OWNER.to_owned(), "owner".to_owned(), Some(first)),
        ]
    );

    fixture.delete_account(OWNER).await?;
    assert!(fixture.frozen(channel).await?);
    assert_eq!(
        fixture.roles(channel).await?,
        vec![(REMOTE_ADMIN.to_owned(), "administrator".to_owned(), None)],
        "the deleted owner's role goes with its account; a remote role stays"
    );

    let second = fixture.account(OWNER).await;
    assert_ne!(first, second);
    assert!(forbidden(
        &fixture
            .configure(channel, OWNER, Some(&jids(&[OWNER])), None)
            .await?
    ));
    assert!(matches!(
        fixture.join(channel, OWNER).await?,
        JoinChannelOutcome::NotAllowed
    ));
    fixture.close().await
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_server_administrator_assigns_owners_to_a_frozen_channel() -> Result<()> {
    let fixture = Fixture::new().await?;
    let channel = fixture.channel().await?;
    fixture.delete_account(OWNER).await?;
    let member = fixture.account(MEMBER).await;
    let operator = fixture.account(OPERATOR).await;
    sqlx::query("UPDATE users SET is_admin=TRUE WHERE id=$1")
        .bind(operator)
        .execute(&fixture.pool)
        .await?;

    assert!(forbidden(
        &fixture
            .configure(channel, MEMBER, Some(&jids(&[MEMBER])), None)
            .await?
    ));
    assert!(forbidden(
        &fixture
            .configure(
                channel,
                "operator@remote.test",
                Some(&jids(&[MEMBER])),
                None
            )
            .await?
    ));
    sqlx::query("UPDATE users SET is_disabled=TRUE WHERE id=$1")
        .bind(operator)
        .execute(&fixture.pool)
        .await?;
    assert!(forbidden(
        &fixture
            .configure(channel, OPERATOR, Some(&jids(&[MEMBER])), None)
            .await?
    ));
    sqlx::query("UPDATE users SET is_disabled=FALSE WHERE id=$1")
        .bind(operator)
        .execute(&fixture.pool)
        .await?;
    let error = fixture
        .configure(channel, OPERATOR, None, None)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("needs owners"), "{error:#}");
    assert!(fixture.frozen(channel).await?);

    assert!(applied(
        &fixture
            .configure(channel, OPERATOR, Some(&jids(&[MEMBER])), None)
            .await?
    ));
    assert!(!fixture.frozen(channel).await?);
    assert_eq!(
        fixture.roles(channel).await?,
        vec![(MEMBER.to_owned(), "owner".to_owned(), Some(member))]
    );
    assert!(
        forbidden(
            &fixture
                .configure(channel, OPERATOR, Some(&jids(&[OPERATOR])), None)
                .await?
        ),
        "the administrator assigned owners without becoming one"
    );
    assert!(matches!(
        fixture.join(channel, GUEST).await?,
        JoinChannelOutcome::Joined { .. }
    ));
    fixture.close().await
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn role_lists_bind_local_accounts_and_keep_remote_principals_by_address() -> Result<()> {
    let fixture = Fixture::new().await?;
    let channel = fixture.channel().await?;
    let owner = fixture.account(OWNER).await;
    let error = fixture
        .configure(
            channel,
            OWNER,
            Some(&jids(&[OWNER, "ghost@example.test"])),
            None,
        )
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("without an account"),
        "{error:#}"
    );
    let error = fixture
        .configure(channel, OWNER, None, Some(&jids(&["ghost@example.test"])))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("without an account"),
        "{error:#}"
    );

    let deputy = fixture.account("deputy@example.test").await;
    assert!(applied(
        &fixture
            .configure(
                channel,
                OWNER,
                Some(&jids(&[OWNER, REMOTE_OWNER])),
                Some(&jids(&["deputy@example.test"])),
            )
            .await?
    ));
    assert_eq!(
        fixture.roles(channel).await?,
        vec![
            (
                "deputy@example.test".to_owned(),
                "administrator".to_owned(),
                Some(deputy)
            ),
            (REMOTE_OWNER.to_owned(), "owner".to_owned(), None),
            (OWNER.to_owned(), "owner".to_owned(), Some(owner)),
        ]
    );

    fixture.delete_account("deputy@example.test").await?;
    fixture.delete_account(OWNER).await?;
    assert!(
        !fixture.frozen(channel).await?,
        "a remaining remote owner keeps the channel"
    );
    assert_eq!(
        fixture.roles(channel).await?,
        vec![(REMOTE_OWNER.to_owned(), "owner".to_owned(), None)]
    );
    fixture.close().await
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL PostgreSQL database"]
async fn a_frozen_channel_refuses_new_access_but_still_bans_and_lets_participants_leave(
) -> Result<()> {
    let fixture = Fixture::new().await?;
    let channel = fixture.channel().await?;
    assert!(applied(
        &fixture
            .configure(channel, OWNER, None, Some(&jids(&[REMOTE_ADMIN])))
            .await?
    ));
    assert!(matches!(
        fixture.join(channel, GUEST).await?,
        JoinChannelOutcome::Joined { .. }
    ));
    fixture.delete_account(OWNER).await?;
    assert!(fixture.frozen(channel).await?);

    let item_id = Uuid::new_v4().to_string();
    let admission = store_mix_message(
        &fixture.pool,
        channel,
        GUEST,
        &item_id,
        "<body>late</body>",
        None,
        "<body>late</body>",
        &PUBLISHER,
        None,
        false,
        &MixPayloads,
    )
    .await?;
    assert_eq!(admission.outcome, StoreEventOutcome::NotParticipant);
    assert!(admission.recipients.is_empty());
    assert!(
        !publish_mix_avatar(
            &WorkflowRoomEffects,
            &fixture.pool,
            channel,
            REMOTE_ADMIN,
            NODE_AVATAR_DATA,
            "frozen-avatar",
            "<data xmlns='urn:xmpp:avatar:data'>AA==</data>",
            &MixPayloads,
            None,
        )
        .await?
    );

    assert!(
        !fixture
            .access(
                channel,
                REMOTE_ADMIN,
                "other@remote.test",
                MixAccessList::Allowed
            )
            .await?
    );
    let revision = fixture.revision(channel).await?;
    let info = update_mix_info(
        &WorkflowRoomEffects,
        &fixture.pool,
        channel,
        REMOTE_ADMIN,
        MixInfoUpdate {
            item_id: "frozen-info",
            expected_revision: revision,
            name: Some("Frozen"),
            description: None,
            contacts: &[],
        },
        &MixPayloads,
        None,
        crate::support::remote_peer(),
    )
    .await?;
    assert!(forbidden(&info));

    assert!(
        fixture
            .access(
                channel,
                REMOTE_ADMIN,
                "spam@remote.test",
                MixAccessList::Banned
            )
            .await?
    );
    let left = leave_mix_channel(
        &WorkflowRoomEffects,
        &fixture.pool,
        channel,
        GUEST,
        None,
        &MixPayloads,
        None,
        crate::support::remote_peer(),
    )
    .await?;
    assert!(left.outcome.is_some());
    fixture.close().await
}
