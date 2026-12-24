//! PostgreSQL presence policy snapshots and complete subscription mutations.
use anyhow::Result;
use northstar_roster_application::presence::*;
use northstar_time::{DateTime, Utc};
use sqlx::{PgPool, Row};
use uuid::Uuid;

mod communication_policy;
mod decisions;
mod service_messages;
mod subscription_retry;

#[derive(Clone)]
pub struct PostgresPresenceRepository {
    pool: PgPool,
}
impl PostgresPresenceRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}
impl PresenceRepository for PostgresPresenceRepository {
    async fn roster_subscriptions(&self, owner_id: Uuid) -> Result<Vec<(String, String)>> {
        Ok(
            northstar_roster_postgres::roster::roster(&self.pool, owner_id)
                .await?
                .into_iter()
                .map(|(jid, _, subscription, _)| (jid, subscription))
                .collect(),
        )
    }

    async fn is_blocked_for_account(
        &self,
        owner_id: Uuid,
        owner_bare_jid: &str,
        candidate: &str,
    ) -> Result<bool> {
        northstar_roster_postgres::roster::is_blocked_for_account(
            &self.pool,
            owner_id,
            owner_bare_jid,
            candidate,
        )
        .await
    }

    async fn privacy_denies(
        &self,
        owner_id: Uuid,
        active_list: Option<&str>,
        candidate: &str,
        kind: northstar_xep_0016::PrivacyStanzaKind,
    ) -> Result<bool> {
        northstar_roster_postgres::privacy::privacy_denies(
            &self.pool,
            owner_id,
            active_list,
            candidate,
            kind,
        )
        .await
    }

    async fn avatar_hash(&self, user_id: Uuid) -> Result<Option<String>> {
        Ok(northstar_pubsub_postgres::get_vcard(&self.pool, user_id)
            .await?
            .avatar_hash)
    }

    async fn find_enabled_user(&self, username: &str) -> Result<Option<PresenceAccount>> {
        Ok(
            northstar_auth_postgres::users::find_enabled_user(&self.pool, username)
                .await?
                .map(|user| PresenceAccount {
                    id: user.id,
                    username: user.username,
                    auth_generation: user.auth_generation,
                }),
        )
    }

    async fn roster_subscription(&self, owner_id: Uuid, contact: &str) -> Result<Option<String>> {
        Ok(
            northstar_roster_postgres::roster::roster_item(&self.pool, owner_id, contact)
                .await?
                .map(|item| item.2),
        )
    }

    async fn replay_cutoff(&self) -> Result<DateTime<Utc>> {
        sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&self.pool)
            .await
            .map_err(Into::into)
    }

    async fn transition_remote_with_outbox(
        &self,
        actor_id: Uuid,
        expected_auth_generation: i64,
        connection_id: Uuid,
        local_domain: &str,
        contact: &str,
        kind: &str,
        target_domain: &str,
        stanza: &str,
        bounce_to: Option<&str>,
        policy: northstar_federation_core::S2sOutboxPolicy,
    ) -> Result<PresenceMutation<RemoteSubscriptionTransition>> {
        let outcome =
            crate::roster::transition_remote_presence_subscription_with_outbox_authorized(
                &self.pool,
                actor_id,
                expected_auth_generation,
                connection_id,
                local_domain,
                contact,
                kind,
                target_domain,
                stanza,
                bounce_to,
                policy,
            )
            .await?;
        Ok(map_remote_transition(outcome))
    }

    async fn transition_remote(
        &self,
        actor_id: Uuid,
        expected_auth_generation: i64,
        connection_id: Uuid,
        local_domain: &str,
        contact: &str,
        kind: &str,
    ) -> Result<PresenceMutation<RemoteSubscriptionTransition>> {
        let outcome = crate::roster::transition_remote_presence_subscription_authorized(
            &self.pool,
            actor_id,
            expected_auth_generation,
            connection_id,
            local_domain,
            contact,
            kind,
        )
        .await?;
        Ok(map_remote_transition(outcome))
    }

    async fn transition_local(
        &self,
        request: LocalSubscriptionRequest<'_>,
    ) -> Result<PresenceMutation<LocalSubscriptionTransition>> {
        let outcome =
            crate::roster::transition_local_presence_subscription_authorized(&self.pool, request)
                .await?;
        Ok(match outcome {
            northstar_roster_core::AuthorizedLocalPresenceTransition::Unauthorized => {
                PresenceMutation::Unauthorized
            }
            northstar_roster_core::AuthorizedLocalPresenceTransition::PolicyDenied(reason) => {
                PresenceMutation::PolicyDenied(reason)
            }
            northstar_roster_core::AuthorizedLocalPresenceTransition::Missing => {
                PresenceMutation::Missing
            }
            northstar_roster_core::AuthorizedLocalPresenceTransition::Transition(authorized) => {
                let northstar_roster_core::AuthorizedLocalPresence {
                    actor,
                    target,
                    transition,
                } = *authorized;
                PresenceMutation::Transition(LocalSubscriptionTransition {
                    actor,
                    target,
                    effect: transition.effect,
                    actor_subscription: transition.actor_subscription,
                    actor_change: transition.actor_change,
                    target_change: transition.target_change,
                    pending_created_at_micros: transition.pending_created_at_micros,
                    withdraw_actor: transition.withdraw_actor,
                    withdraw_target: transition.withdraw_target,
                })
            }
        })
    }

    async fn transition_inbound(
        &self,
        request: InboundSubscriptionRequest<'_>,
    ) -> Result<PresenceMutation<InboundSubscriptionTransition>> {
        Ok(
            match crate::roster::transition_inbound_remote_presence_subscription(
                &self.pool,
                request,
            )
            .await?
            {
                northstar_roster_postgres::roster::AuthorizedInboundRemotePresenceTransition::Missing => PresenceMutation::Missing,
                northstar_roster_postgres::roster::AuthorizedInboundRemotePresenceTransition::PolicyDenied(reason) => {
                    PresenceMutation::PolicyDenied(reason)
                }
                northstar_roster_postgres::roster::AuthorizedInboundRemotePresenceTransition::Transition(authorized) => {
                    let northstar_roster_postgres::roster::AuthorizedInboundRemotePresence {
                        recipient,
                        transition,
                    } = *authorized;
                    PresenceMutation::Transition(InboundSubscriptionTransition {
                        recipient,
                        effect: transition.effect,
                        subscription: transition.subscription,
                        change: transition.change,
                        auto_reply: transition.auto_reply,
                        send_unavailable: transition.send_unavailable,
                        pending_created_at_micros: transition.pending_created_at_micros,
                    })
                }
            },
        )
    }

    async fn cluster_authority_is_current(
        &self,
        local_domain: &str,
        owner_jid: &str,
        owner_id: Uuid,
        owner_auth_generation: i64,
        recipient_jid: &str,
        recipient_id: Uuid,
        recipient_auth_generation: i64,
    ) -> Result<bool> {
        let domain = northstar_xmpp_types::jid::prepare_domainpart(local_domain)?;
        let owner = northstar_xmpp_types::jid::CanonicalJid::parse(owner_jid)?;
        let recipient = northstar_xmpp_types::jid::CanonicalJid::parse(recipient_jid)?;
        if owner.domainpart() != domain || recipient.domainpart() != domain {
            return Ok(false);
        }
        let (Some(owner_username), Some(recipient_username)) =
            (owner.localpart(), recipient.localpart())
        else {
            return Ok(false);
        };
        let mut ids = vec![owner_id, recipient_id];
        ids.sort_unstable();
        ids.dedup();
        let rows = sqlx::query(
            "SELECT id,username,auth_generation,is_disabled
               FROM users WHERE id=ANY($1)",
        )
        .bind(&ids)
        .fetch_all(&self.pool)
        .await?;
        let matches = |id: Uuid, username: &str, generation: i64| {
            rows.iter().any(|row| {
                row.get::<Uuid, _>("id") == id
                    && row.get::<String, _>("username") == username
                    && row.get::<i64, _>("auth_generation") == generation
                    && !row.get::<bool, _>("is_disabled")
            })
        };
        Ok(matches(owner_id, owner_username, owner_auth_generation)
            && matches(recipient_id, recipient_username, recipient_auth_generation))
    }

    async fn deleted_owner_cancellation_is_current(
        &self,
        local_domain: &str,
        owner_jid: &str,
        owner_id: Uuid,
        recipient_jid: &str,
        recipient_id: Uuid,
        recipient_auth_generation: i64,
    ) -> Result<bool> {
        let domain = northstar_xmpp_types::jid::prepare_domainpart(local_domain)?;
        let owner = northstar_xmpp_types::jid::CanonicalJid::parse(owner_jid)?;
        let recipient = northstar_xmpp_types::jid::CanonicalJid::parse(recipient_jid)?;
        if owner.domainpart() != domain || recipient.domainpart() != domain {
            return Ok(false);
        }
        let (Some(owner_username), Some(recipient_username)) =
            (owner.localpart(), recipient.localpart())
        else {
            return Ok(false);
        };
        // An account recreated at the deleted address never speaks for the
        // deleted one.
        Ok(sqlx::query_scalar(
            "SELECT NOT EXISTS(SELECT 1 FROM users WHERE id=$1 OR username=$2)
                AND EXISTS(SELECT 1 FROM users
                            WHERE id=$3 AND username=$4 AND auth_generation=$5
                              AND NOT is_disabled)",
        )
        .bind(owner_id)
        .bind(owner_username)
        .bind(recipient_id)
        .bind(recipient_username)
        .bind(recipient_auth_generation)
        .fetch_one(&self.pool)
        .await?)
    }
}

fn map_remote_transition(
    outcome: northstar_roster_postgres::roster::AuthorizedRemotePresenceTransition,
) -> PresenceMutation<RemoteSubscriptionTransition> {
    match outcome {
        northstar_roster_postgres::roster::AuthorizedRemotePresenceTransition::Unauthorized => {
            PresenceMutation::Unauthorized
        }
        northstar_roster_postgres::roster::AuthorizedRemotePresenceTransition::PolicyDenied(
            reason,
        ) => PresenceMutation::PolicyDenied(reason),
        northstar_roster_postgres::roster::AuthorizedRemotePresenceTransition::Transition(
            authorized,
        ) => {
            let northstar_roster_postgres::roster::AuthorizedRemotePresence { actor, transition } =
                *authorized;
            PresenceMutation::Transition(RemoteSubscriptionTransition {
                actor,
                subscription: transition.subscription,
                change: transition.change,
                routed: transition.routed,
                send_unavailable: transition.send_unavailable,
            })
        }
    }
}
