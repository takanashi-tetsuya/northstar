//! PostgreSQL transactions for personal messages and members-only invitations.

use anyhow::Result;
use northstar_abuse_policy::content_identity::PersonalMessageContentKeyring;
use northstar_message_application::direct_commit::{DirectCommitObserver, DirectCommitRepository};
use northstar_message_application::messaging::*;
use northstar_message_application::PersonalMessageCommitRepository;
use northstar_message_core::{DirectPostCommitMode, DirectSpoolEligibility};
use northstar_message_postgres::direct_cluster::DirectCommitCluster;
use northstar_room_application::muc_service::DurableMucInviteOutcome;
use northstar_roster_application::{
    CommunicationDecision, CommunicationPolicyQuery, CommunicationPolicyReader, PolicyDirection,
    PolicySubject, ResourceCommunicationPolicyReader,
};
use northstar_roster_postgres::privacy::PostgresPrivacyRepository;
use northstar_xep_0016::PrivacyStanzaKind;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::sync::Arc;
use uuid::Uuid;

use crate::{
    message_policy::{CommitPolicy, OfflineCommitPolicy},
    personal_history::DirectCommitContext,
};

#[derive(Clone, Copy)]
struct OfflineLimits {
    max_messages: i64,
    max_bytes: i64,
    ttl_days: i64,
}

mod invitation_admission;

#[derive(Clone)]
pub struct PostgresMessageRepository {
    pool: PgPool,
    content_identity: PersonalMessageContentKeyring,
    configured_domain: String,
    offline: OfflineLimits,
    cluster: Option<Arc<dyn DirectCommitCluster>>,
}

impl PersonalMessageCommitRepository for PostgresMessageRepository {
    type Error = anyhow::Error;

    async fn commit<'a>(
        &'a self,
        request: &'a ValidatedPersonalMessage<'a>,
    ) -> Result<DurableAdmissionOutcome> {
        Ok(self
            .commit_with_mode(request, DirectSpoolEligibility::LiveOnly, None)
            .await?
            .commit)
    }
}

impl DirectCommitRepository for PostgresMessageRepository {
    type Error = anyhow::Error;
    async fn commit_direct<'a>(
        &'a self,
        request: &'a ValidatedPersonalMessage<'a>,
        eligibility: DirectSpoolEligibility,
        observer: Option<&'a dyn DirectCommitObserver>,
    ) -> Result<DirectPersonalMessageAdmission> {
        self.commit_with_mode(request, eligibility, observer).await
    }
}

impl PostgresMessageRepository {
    async fn commit_with_mode(
        &self,
        request: &ValidatedPersonalMessage<'_>,
        eligibility: DirectSpoolEligibility,
        observer: Option<&dyn DirectCommitObserver>,
    ) -> Result<DirectPersonalMessageAdmission> {
        let (sender, recipient) = match request.destination {
            PersonalMessageDestination::Federation(destination) => {
                (Some(destination.local_actor_id), None)
            }
            PersonalMessageDestination::Local(destination) => {
                (request.local_actor_id, Some(destination.recipient_id))
            }
        };
        anyhow::ensure!(
            request
                .local_actor_fence
                .is_none_or(|fence| Some(fence.account_id) == sender),
            "actor generation fence belongs to another account"
        );
        let mut context = self.direct_context(eligibility, observer);
        context.actor_fence = request.local_actor_fence;
        context.policy = request.policy.map(|direct| CommitPolicy {
            direct,
            sender,
            recipient,
        });
        let identity = request
            .identity
            .as_ref()
            .map(|identity| db_history_identity(&self.content_identity, identity))
            .transpose()?;
        let (outcome, post_commit, post_commit_mode, live_claim_id) = match request.destination {
            PersonalMessageDestination::Federation(destination) => {
                anyhow::ensure!(
                    observer.is_none(),
                    "local direct observer cannot witness federation"
                );
                let outbox =
                    northstar_message_postgres::personal_history::PersonalS2sOutboxAdmission {
                        local_actor_id: destination.local_actor_id,
                        target_domain: destination.target_domain,
                        stanza: destination.stanza,
                        bounce_to: destination.bounce_to,
                        policy: northstar_federation_core::S2sOutboxPolicy {
                            ttl_seconds: destination.limits.ttl_seconds,
                            max_rows: destination.limits.max_rows,
                            max_bytes: destination.limits.max_bytes,
                            max_per_domain: destination.limits.max_per_domain,
                        },
                    };
                let (outcome, mode, live_claim_id) = self
                    .admit_direct_history(
                        identity.as_ref(),
                        request.archives,
                        Some(&outbox),
                        None,
                        context,
                    )
                    .await?;
                (
                    outcome,
                    MessagePostCommit::WakeFederationOutbox,
                    mode,
                    live_claim_id,
                )
            }
            PersonalMessageDestination::Local(destination) => {
                validate_local_recipient_authority_for_domain(
                    destination.recipient_bare_jid,
                    &self.configured_domain,
                )?;
                let target_full_jid = durable_target_full_jid(destination.stanza)?;
                let delivery =
                    northstar_message_postgres::personal_history::PersonalC2sDeliveryAdmission {
                        id: destination.delivery_id,
                        recipient_id: destination.recipient_id,
                        recipient_bare_jid: destination.recipient_bare_jid,
                        local_actor_id: request.local_actor_id,
                        sender_jid: destination.sender_jid,
                        stanza: destination.stanza,
                        target_full_jid: target_full_jid.as_deref(),
                        encrypted: destination.encrypted,
                        policy: self.offline_policy(false),
                    };
                let (outcome, mode, live_claim_id) = self
                    .admit_direct_history(
                        identity.as_ref(),
                        request.archives,
                        None,
                        Some(&delivery),
                        context,
                    )
                    .await?;
                (
                    outcome,
                    MessagePostCommit::RouteLocalDelivery {
                        delivery_id: destination.delivery_id,
                        recipient_id: destination.recipient_id,
                    },
                    mode,
                    live_claim_id,
                )
            }
        };
        Ok(DirectPersonalMessageAdmission {
            commit: map_history_outcome(outcome, post_commit),
            mode: post_commit_mode,
            live_claim_id,
        })
    }

    async fn admit_direct_history(
        &self,
        identity: Option<
            &northstar_message_postgres::personal_history::PersonalHistoryIdentity<'_>,
        >,
        candidates: &[ArchiveCandidate<'_>],
        outbox: Option<
            &northstar_message_postgres::personal_history::PersonalS2sOutboxAdmission<'_>,
        >,
        delivery: Option<
            &northstar_message_postgres::personal_history::PersonalC2sDeliveryAdmission<'_>,
        >,
        context: DirectCommitContext<'_>,
    ) -> Result<(
        northstar_message_postgres::personal_history::PersonalHistoryAdmission,
        DirectPostCommitMode,
        Option<Uuid>,
    )> {
        crate::personal_history::admit_candidate_history(
            &self.pool, identity, candidates, outbox, delivery, context,
        )
        .await
    }

    fn direct_context<'a>(
        &'a self,
        eligibility: DirectSpoolEligibility,
        observer: Option<&'a dyn DirectCommitObserver>,
    ) -> DirectCommitContext<'a> {
        DirectCommitContext {
            cluster: self
                .cluster
                .as_deref()
                .map(|cluster| (cluster, eligibility)),
            observer,
            actor_fence: None,
            policy: None,
            archives_prepared: false,
        }
    }

    async fn fence_live_invite(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> Result<()> {
        if let Some(cluster) = self.cluster.as_deref() {
            if let Some(authority) =
                cluster.check_direct_eligibility(DirectSpoolEligibility::LiveOnly)?
            {
                cluster.fence_authority(tx, authority).await?;
            }
        }
        Ok(())
    }

    /// Keep cluster health stable through the acknowledged commit. The final
    /// PostgreSQL fence runs after all invitation writes, including a replay
    /// that upgraded legacy identity evidence.
    async fn commit_live_invite(
        &self,
        mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
        wake_delivery: Option<(Uuid, Uuid)>,
    ) -> Result<Option<Uuid>> {
        if let Some(cluster) = self.cluster.as_deref() {
            let (turn, authority) =
                cluster.begin_direct_commit_turn(DirectSpoolEligibility::LiveOnly)?;
            let mut live_claim_id = None;
            if let Some(authority) = authority {
                cluster.fence_authority(&mut tx, authority).await?;
                if let Some((recipient_id, message_id)) = wake_delivery {
                    northstar_message_postgres::personal_history::reserve_cluster_live_delivery_in_transaction(
                        &mut tx,
                        recipient_id,
                        message_id,
                    )
                    .await?;
                    live_claim_id = Some(message_id);
                    northstar_message_postgres::direct_spool_wake::record_direct_spool_wake_in_transaction(
                        &mut tx,
                        &authority.key_identity.xmpp_domain,
                        recipient_id,
                    )
                    .await?;
                }
            }
            tx.commit().await?;
            let _mode = turn.finish();
            Ok(live_claim_id)
        } else {
            tx.commit().await?;
            Ok(None)
        }
    }

    pub fn new(
        pool: PgPool,
        content_identity: PersonalMessageContentKeyring,
        configured_domain: impl Into<String>,
        max_messages: i64,
        max_bytes: i64,
        ttl_days: i64,
    ) -> Self {
        Self {
            pool,
            content_identity,
            configured_domain: configured_domain.into(),
            offline: OfflineLimits {
                max_messages,
                max_bytes,
                ttl_days,
            },
            cluster: None,
        }
    }

    pub fn with_cluster_admission(mut self, cluster: impl DirectCommitCluster + 'static) -> Self {
        self.cluster = Some(Arc::new(cluster));
        self
    }
}

impl MessageRepository for PostgresMessageRepository {
    fn direct_mode(&self) -> DirectPostCommitMode {
        self.cluster
            .as_ref()
            .map_or(DirectPostCommitMode::Live, |cluster| cluster.direct_mode())
    }

    fn clustered_direct_admission_enabled(&self) -> bool {
        self.cluster
            .as_ref()
            .is_some_and(|cluster| cluster.is_enabled())
    }

    async fn release_live_direct_claim(
        &self,
        recipient_id: Uuid,
        message_id: Uuid,
        claim_id: Uuid,
    ) -> Result<bool> {
        northstar_message_postgres::personal_history::release_cluster_live_delivery_reservation_and_rearm(
            &self.pool,
            &self.configured_domain,
            recipient_id,
            message_id,
            claim_id,
        )
        .await
    }
    async fn authorize_outbound_message(
        &self,
        owner_id: Uuid,
        owner_bare_jid: &str,
        connection_id: Option<Uuid>,
        active_privacy_list: Option<&str>,
        target: &str,
    ) -> Result<OutboundPolicyDecision> {
        let owner = northstar_xmpp_types::jid::CanonicalJid::parse_bare(owner_bare_jid)?;
        let peer = northstar_xmpp_types::jid::CanonicalJid::parse(target)?;
        let decision = PostgresPrivacyRepository::new(self.pool.clone())
            .read_communication_policy(&CommunicationPolicyQuery {
                account_id: owner_id,
                expected_auth_generation: None,
                subject: connection_id.map_or(PolicySubject::AccountDefault, |connection_id| {
                    PolicySubject::Connection {
                        connection_id,
                        expects_active: active_privacy_list.is_some(),
                    }
                }),
                peer: target.to_owned(),
                kind: PrivacyStanzaKind::Message,
                direction: PolicyDirection::Outbound,
                check_owner_block: peer.bare() != owner.bare(),
                check_peer_block: false,
            })
            .await?;
        Ok(match decision {
            CommunicationDecision::Allow => OutboundPolicyDecision::Allowed,
            CommunicationDecision::OwnerBlocks | CommunicationDecision::PeerBlocks => {
                OutboundPolicyDecision::Blocked
            }
            CommunicationDecision::PrivacyDenies | CommunicationDecision::StaleAccount => {
                OutboundPolicyDecision::PrivacyDenied
            }
        })
    }

    /// Resolve a local target and apply its account-scoped block rule as one
    /// business decision. Missing and blocked accounts stay distinguishable
    /// internally while the protocol may deliberately map both to the same
    /// privacy-preserving stanza error.
    async fn resolve_local_recipient(
        &self,
        username: &str,
        local_domain: &str,
        sender_jid: &str,
    ) -> Result<LocalRecipientDecision> {
        let Some(recipient) =
            northstar_auth_postgres::users::find_enabled_user(&self.pool, username).await?
        else {
            return Ok(LocalRecipientDecision::Missing);
        };
        let recipient_bare = format!("{}@{local_domain}", recipient.username);
        if northstar_roster_postgres::roster::is_blocked_for_account(
            &self.pool,
            recipient.id,
            &recipient_bare,
            sender_jid,
        )
        .await?
        {
            return Ok(LocalRecipientDecision::Blocked);
        }
        Ok(LocalRecipientDecision::Deliver(LocalRecipient {
            id: recipient.id,
            username: recipient.username,
        }))
    }

    async fn default_recipient_privacy_denies(
        &self,
        recipient_id: Uuid,
        sender_jid: &str,
    ) -> Result<bool> {
        Ok(!self
            .read_recipient_policy(
                CommunicationPolicyQuery {
                    account_id: recipient_id,
                    expected_auth_generation: None,
                    subject: PolicySubject::AccountDefault,
                    peer: sender_jid.to_owned(),
                    kind: PrivacyStanzaKind::Message,
                    direction: PolicyDirection::Inbound,
                    check_owner_block: true,
                    check_peer_block: false,
                },
                None,
                false,
            )
            .await?)
    }

    async fn privacy_allows_session(
        &self,
        user_id: Uuid,
        connection_id: Uuid,
        active_privacy_list: Option<&str>,
        peer: &str,
        kind: PrivacyStanzaKind,
    ) -> Result<bool> {
        Ok(!northstar_roster_postgres::privacy::session_privacy_denies(
            &self.pool,
            user_id,
            Some(connection_id),
            active_privacy_list.is_some(),
            peer,
            kind,
        )
        .await?)
    }

    /// Atomically admit a local-room invitation addressed to a federated
    /// account. The sender's origin identity/MAM projection, S2S outbox and
    /// members-only affiliation share one transaction. Exact replay therefore
    /// cannot enqueue a second federation copy, while a changed payload with
    /// the same origin-id conflicts before any room mutation. Without a
    /// client-provided stable identity, byte-identical sends remain distinct:
    /// collapsing them by payload would discard legitimate repeated messages.
    async fn admit_remote_muc_invite(
        &self,
        request: &RemoteMucInviteAdmission<'_>,
    ) -> Result<RemoteMucInviteAdmissionOutcome> {
        let identity = request
            .identity
            .as_ref()
            .map(|identity| self.db_identity(identity))
            .transpose()?;
        let outbox = northstar_message_postgres::personal_history::PersonalS2sOutboxAdmission {
            local_actor_id: request.local_actor_id,
            target_domain: request.target_domain,
            stanza: request.stanza,
            bounce_to: request.bounce_to,
            policy: request.outbox_policy.into(),
        };
        let mut transaction = self.pool.begin().await?;
        self.fence_live_invite(&mut transaction).await?;
        let history = match crate::personal_history::admit_personal_history_in_transaction(
            &mut transaction,
            identity.as_ref(),
            request.archives,
            Some(&outbox),
            None,
        )
        .await
        {
            Ok(history) => history,
            Err(error)
                if error
                    .downcast_ref::<northstar_message_postgres::personal_history::PersonalHistoryIdentityConflict>()
                    .is_some() =>
            {
                transaction.rollback().await?;
                return Ok(RemoteMucInviteAdmissionOutcome::Conflict);
            }
            Err(error) => {
                transaction.rollback().await?;
                return Err(error);
            }
        };
        if matches!(history, northstar_message_postgres::personal_history::PersonalHistoryAdmission::AccountUnavailable) {
            transaction.rollback().await?;
            return Ok(RemoteMucInviteAdmissionOutcome::AccountUnavailable);
        }
        if matches!(
            history,
            northstar_message_postgres::personal_history::PersonalHistoryAdmission::Replay(_)
        ) {
            // No room mutation has happened yet. Commit so a migration-0104
            // legacy digest upgrade performed by the history repository is
            // durable; a keyed replay commits only read locks.
            self.commit_live_invite(transaction, None).await?;
            return Ok(RemoteMucInviteAdmissionOutcome::Replay);
        }
        // The inviter's own stream must prove it before membership changes.
        if let Err(error) = northstar_room_postgres::cluster_muc::authorize_muc_actor(
            &mut transaction,
            request.room_id,
            request.actor_full_jid,
            request.actor_credential,
        )
        .await
        {
            transaction.rollback().await?;
            return Err(error);
        }
        let cluster_authority = request.cluster_authority.map(Into::into);
        let affiliation = match northstar_room_postgres::muc::grant_federated_muc_invite_affiliation_in_transaction(
            &mut transaction,
            request.room_id,
            request.invitee_bare_jid,
            cluster_authority.as_ref(),
        )
        .await
        {
            Ok(affiliation) => affiliation,
            Err(error) => {
                transaction.rollback().await?;
                return Err(error);
            }
        };
        let outcome = match affiliation {
            northstar_room_postgres::muc::FederatedMucInviteAffiliationOutcome::Stored => {
                self.commit_live_invite(transaction, None).await?;
                RemoteMucInviteAdmissionOutcome::Stored
            }
            northstar_room_postgres::muc::FederatedMucInviteAffiliationOutcome::Replay => {
                transaction.rollback().await?;
                RemoteMucInviteAdmissionOutcome::Replay
            }
            northstar_room_postgres::muc::FederatedMucInviteAffiliationOutcome::Rejected => {
                transaction.rollback().await?;
                RemoteMucInviteAdmissionOutcome::Rejected
            }
            northstar_room_postgres::muc::FederatedMucInviteAffiliationOutcome::Stale => {
                transaction.rollback().await?;
                RemoteMucInviteAdmissionOutcome::Stale
            }
        };
        Ok(outcome)
    }

    /// Commit a local members-only direct invitation as one state change.
    ///
    /// Lock ordering intentionally extends the ordinary durable message path:
    /// identity/archive -> global capacity -> recipient capacity -> room/user.
    /// No room lock is held while waiting for a capacity lock, so the legacy
    /// global -> recipient -> room invite path cannot form a cycle with this
    /// transaction.
    async fn admit_local_muc_invite(
        &self,
        request: &LocalMucInviteAdmission<'_>,
    ) -> Result<DurableMucInviteOutcome> {
        self.validate_local_recipient_authority(request.recipient_bare_jid)?;
        let identity = request
            .identity
            .as_ref()
            .map(|identity| self.db_identity(identity))
            .transpose()?;
        let target_full_jid = durable_target_full_jid(request.stanza)?;
        let delivery = northstar_message_postgres::personal_history::PersonalC2sDeliveryAdmission {
            id: request.delivery_id,
            recipient_id: request.recipient_id,
            recipient_bare_jid: request.recipient_bare_jid,
            local_actor_id: Some(request.local_actor_id),
            sender_jid: request.sender_jid,
            stanza: request.stanza,
            target_full_jid: target_full_jid.as_deref(),
            encrypted: request.encrypted,
            policy: self.offline_policy(false),
        };
        let mut transaction = self.pool.begin().await?;
        if self.cluster.is_some() {
            northstar_postgres::cluster_lock::lock_direct_spool_instance_claims_in_transaction(
                &mut transaction,
            )
            .await?;
        }
        self.fence_live_invite(&mut transaction).await?;
        let history = match crate::personal_history::admit_personal_history_in_transaction(
            &mut transaction,
            identity.as_ref(),
            request.archives,
            None,
            Some(&delivery),
        )
        .await
        {
            Ok(history) => history,
            Err(error)
                if error
                    .downcast_ref::<northstar_message_postgres::personal_history::C2sDeliveryCapacityExceeded>()
                    .is_some() =>
            {
                transaction.rollback().await?;
                return Ok(DurableMucInviteOutcome::QuotaExceeded);
            }
            Err(error) => {
                transaction.rollback().await?;
                return Err(error);
            }
        };
        if matches!(
            history,
            northstar_message_postgres::personal_history::PersonalHistoryAdmission::Replay(_)
        ) {
            // The affiliation path has not run, so the only possible write is
            // a safe legacy-content-evidence upgrade.
            self.commit_live_invite(transaction, None).await?;
            return Ok(DurableMucInviteOutcome::Replay {
                id: request.delivery_id,
            });
        }
        if matches!(
            history,
            northstar_message_postgres::personal_history::PersonalHistoryAdmission::AccountUnavailable
        ) {
            transaction.rollback().await?;
            return Ok(DurableMucInviteOutcome::RecipientUnavailable);
        }

        // The inviter's own stream must prove it before membership changes.
        if let Err(error) = northstar_room_postgres::cluster_muc::authorize_muc_actor(
            &mut transaction,
            request.room_id,
            request.sender_jid,
            request.actor_credential,
        )
        .await
        {
            transaction.rollback().await?;
            return Err(error);
        }
        let cluster_authority = request.cluster_authority.map(Into::into);
        let affiliation =
            match northstar_room_postgres::muc::grant_local_muc_invite_affiliation_in_transaction(
                &mut transaction,
                request.delivery_id,
                request.room_id,
                request.recipient_id,
                cluster_authority.as_ref(),
            )
            .await
            {
                Ok(affiliation) => affiliation,
                Err(error) => {
                    transaction.rollback().await?;
                    return Err(error);
                }
            };
        match affiliation {
            northstar_room_postgres::muc::DurableMucInviteOutcome::Stored { .. } => {
                let live_claim_id = self
                    .commit_live_invite(
                        transaction,
                        Some((request.recipient_id, request.delivery_id)),
                    )
                    .await?;
                return Ok(DurableMucInviteOutcome::Stored {
                    id: request.delivery_id,
                    affiliation_changed: matches!(
                        affiliation,
                        northstar_room_postgres::muc::DurableMucInviteOutcome::Stored {
                            affiliation_changed: true,
                            ..
                        }
                    ),
                    live_claim_id,
                });
            }
            northstar_room_postgres::muc::DurableMucInviteOutcome::Replay { .. }
            | northstar_room_postgres::muc::DurableMucInviteOutcome::QuotaExceeded
            | northstar_room_postgres::muc::DurableMucInviteOutcome::RecipientUnavailable
            | northstar_room_postgres::muc::DurableMucInviteOutcome::Outcast
            | northstar_room_postgres::muc::DurableMucInviteOutcome::AuthorityRejected
            | northstar_room_postgres::muc::DurableMucInviteOutcome::Stale => {
                transaction.rollback().await?;
            }
        }
        Ok(affiliation.into())
    }

    async fn admit_history(
        &self,
        candidates: &[ArchiveCandidate<'_>],
    ) -> Result<ArchiveAdmissionOutcome> {
        use northstar_message_postgres::personal_history::PersonalHistoryAdmission;

        if candidates.is_empty() {
            return Ok(ArchiveAdmissionOutcome::Projected(Vec::new()));
        }
        let (outcome, _, _) = self
            .admit_direct_history(
                None,
                candidates,
                None,
                None,
                self.direct_context(DirectSpoolEligibility::LiveOnly, None),
            )
            .await?;
        match outcome {
            PersonalHistoryAdmission::Stored(ids) => Ok(ArchiveAdmissionOutcome::Projected(ids)),
            PersonalHistoryAdmission::AccountUnavailable => {
                Ok(ArchiveAdmissionOutcome::AccountUnavailable)
            }
            PersonalHistoryAdmission::Replay(_) => {
                anyhow::bail!("history without identity cannot replay")
            }
        }
    }

    async fn store_offline(
        &self,
        admission: OfflineMessageAdmission<'_>,
    ) -> Result<OfflineAdmissionOutcome> {
        let OfflineMessageAdmission {
            recipient_id,
            recipient_bare_jid,
            sender_jid,
            stanza,
            encrypted,
            mam_backed,
            identity,
            actor_fence,
            policy,
        } = admission;
        self.validate_local_recipient_authority(recipient_bare_jid)?;
        let authorization = OfflineCommitPolicy {
            fence: actor_fence,
            policy: CommitPolicy {
                direct: northstar_message_core::DirectMessagePolicy {
                    recipient_sessions: &[],
                    remote_recipient_route: false,
                    ..policy
                },
                sender: actor_fence.map(|fence| fence.account_id),
                recipient: Some(recipient_id),
            },
        };
        match northstar_message_postgres::offline::store_offline_idempotent_for_recipient_with_direct_fence(
            &self.pool,
            recipient_id,
            recipient_bare_jid,
            sender_jid,
            stanza,
            encrypted,
            self.offline_policy(mam_backed),
            identity,
            self.cluster.as_deref(),
            &authorization,
        )
        .await?
        {
            northstar_message_core::OfflineStoreOutcome::Stored => Ok(OfflineAdmissionOutcome::Stored),
            northstar_message_core::OfflineStoreOutcome::Replay => Ok(OfflineAdmissionOutcome::Replay),
            northstar_message_core::OfflineStoreOutcome::QuotaExceeded => Ok(OfflineAdmissionOutcome::QuotaExceeded),
            northstar_message_core::OfflineStoreOutcome::RecipientUnavailable => {
                Ok(OfflineAdmissionOutcome::RecipientUnavailable)
            }
        }
    }
}

impl ResourcePolicyRepository for PostgresMessageRepository {
    async fn allows_resource_stanza(
        &self,
        request: ResourceStanzaPolicy<'_>,
        require_subscription: bool,
    ) -> Result<bool> {
        let account = request
            .account
            .map(northstar_xmpp_types::jid::CanonicalJid::parse_bare)
            .transpose()?;
        if account.as_ref().is_some_and(|account| {
            account.localpart().is_none() || account.domainpart() != self.configured_domain
        }) {
            return Ok(false);
        }
        self.read_recipient_policy(
            CommunicationPolicyQuery {
                account_id: request.account_id,
                expected_auth_generation: request.auth_generation,
                subject: PolicySubject::Connection {
                    connection_id: request.connection_id,
                    expects_active: request.expects_active,
                },
                peer: request.peer.to_owned(),
                kind: request.kind,
                direction: PolicyDirection::Inbound,
                check_owner_block: true,
                check_peer_block: false,
            },
            account.as_ref().and_then(|account| account.localpart()),
            require_subscription,
        )
        .await
    }
}

impl PostgresMessageRepository {
    async fn read_recipient_policy(
        &self,
        query: CommunicationPolicyQuery,
        expected_name: Option<&str>,
        require_subscription: bool,
    ) -> Result<bool> {
        Ok(PostgresPrivacyRepository::new(self.pool.clone())
            .read_resource_policy(
                &query,
                (expected_name, &self.configured_domain),
                require_subscription,
            )
            .await?
            .allows())
    }
}

impl MessageHistoryPreparation for PostgresMessageRepository {
    async fn prepare_archive_history<'a>(
        &self,
        candidates: &[ArchiveCandidate<'a>],
    ) -> Result<PreparedMessageHistory<'a>> {
        let peers = candidates
            .iter()
            .map(|candidate| (candidate.projection.owner_id, candidate.projection.peer_jid))
            .collect::<Vec<_>>();
        let mut transaction = self.pool.begin().await?;
        let allowed = northstar_archive_postgres::archive_admission_facts_in_transaction(
            &mut transaction,
            &peers,
        )
        .await?;
        transaction.commit().await?;
        let selected = candidates
            .iter()
            .zip(allowed)
            .filter(|(_, allowed)| *allowed)
            .map(|(candidate, _)| candidate.clone())
            .collect();
        Ok(PreparedMessageHistory::from_selected(selected))
    }

    async fn write_prepared_archive_history(
        &self,
        history: PreparedMessageHistory<'_>,
        actor: Option<northstar_message_core::ActorGenerationFence>,
    ) -> Result<ArchiveAdmissionOutcome> {
        use northstar_message_postgres::personal_history::PersonalHistoryAdmission;

        let mut context = self.direct_context(DirectSpoolEligibility::LiveOnly, None);
        context.archives_prepared = true;
        context.actor_fence = actor;
        let (outcome, _, _) = self
            .admit_direct_history(None, history.selected(), None, None, context)
            .await?;
        match outcome {
            PersonalHistoryAdmission::Stored(ids) => Ok(ArchiveAdmissionOutcome::Projected(ids)),
            PersonalHistoryAdmission::AccountUnavailable => {
                Ok(ArchiveAdmissionOutcome::AccountUnavailable)
            }
            PersonalHistoryAdmission::Replay(_) => {
                anyhow::bail!("history without identity cannot replay")
            }
        }
    }
}

impl PostgresMessageRepository {
    /// Bind every local durable projection to this server's configured XMPP
    /// authority before the repository checks the recipient UUID/localpart.
    /// Keeping the configured domain in the repository prevents a caller from
    /// smuggling an otherwise well-formed `username@other-domain` target into
    /// the local replay queue.
    fn validate_local_recipient_authority(&self, recipient_bare_jid: &str) -> Result<()> {
        validate_local_recipient_authority_for_domain(recipient_bare_jid, &self.configured_domain)
    }

    fn offline_policy(&self, mam_backed: bool) -> northstar_message_core::OfflineStorePolicy {
        offline_store_policy(self.offline, mam_backed)
    }

    fn db_identity<'a>(
        &self,
        identity: &'a MessageIdentity<'a>,
    ) -> Result<northstar_message_postgres::personal_history::PersonalHistoryIdentity<'a>> {
        db_history_identity(&self.content_identity, identity)
    }
}

fn offline_store_policy(
    limits: OfflineLimits,
    mam_backed: bool,
) -> northstar_message_core::OfflineStorePolicy {
    northstar_message_core::OfflineStorePolicy {
        max_messages: limits.max_messages,
        max_bytes: limits.max_bytes,
        ttl_days: limits.ttl_days,
        mam_backed,
    }
}

fn db_history_identity<'a>(
    content_identity: &PersonalMessageContentKeyring,
    identity: &'a MessageIdentity<'a>,
) -> Result<northstar_message_postgres::personal_history::PersonalHistoryIdentity<'a>> {
    anyhow::ensure!(
        !identity.payload.is_empty() && identity.payload.len() <= 1_048_576,
        "personal history payload must contain 1 byte to 1 MiB"
    );
    let kind = identity.authority.persistence_kind();
    let commitment = personal_message_commitment(kind, identity);
    Ok(
        northstar_message_postgres::personal_history::PersonalHistoryIdentity {
            kind,
            actor_scope_raw: identity.actor_scope_raw,
            actor_scope: identity.actor_scope,
            target_scope: identity.target_scope,
            identity_value: identity.value,
            payload_authenticators: content_identity.authenticators(&commitment),
            legacy_payload_digest: Sha256::digest(identity.payload.as_bytes()).into(),
        },
    )
}

fn validate_local_recipient_authority_for_domain(
    recipient_bare_jid: &str,
    configured_domain: &str,
) -> Result<()> {
    let recipient = northstar_xmpp_types::jid::CanonicalJid::parse_bare(recipient_bare_jid)?;
    let configured_domain = northstar_xmpp_types::jid::prepare_domainpart(configured_domain)?;
    anyhow::ensure!(
        recipient.to_string() == recipient_bare_jid,
        "local durable recipient authority must already be canonical"
    );
    anyhow::ensure!(
        recipient.localpart().is_some() && recipient.domainpart() == configured_domain,
        "local durable recipient authority does not belong to the configured domain"
    );
    Ok(())
}

/// Derive the only delivery class whose RFC 6121 resource selection must
/// survive process/transport failure. Chat full-JID routing may fall back to
/// the bare account, while bare and missing destinations are account scoped.
fn durable_target_full_jid(stanza: &str) -> Result<Option<String>> {
    let document = roxmltree::Document::parse(stanza)?;
    let root = document.root_element();
    anyhow::ensure!(
        root.tag_name().name() == "message",
        "durable C2S projection must contain one message stanza"
    );
    match root.attribute("to") {
        Some(to) if root.attribute("type").unwrap_or("normal") == "normal" => {
            let target = northstar_xmpp_types::jid::CanonicalJid::parse(to)?;
            Ok(target.resourcepart().is_some().then(|| target.to_string()))
        }
        _ => Ok(None),
    }
}

fn personal_message_commitment(kind: &str, identity: &MessageIdentity<'_>) -> Vec<u8> {
    fn field(output: &mut Vec<u8>, value: &[u8]) {
        output.extend_from_slice(&u64::try_from(value.len()).unwrap_or(u64::MAX).to_be_bytes());
        output.extend_from_slice(value);
    }

    let mut commitment = b"northstar/personal-message-content/v2\0".to_vec();
    for value in [
        kind.as_bytes(),
        identity.actor_scope_raw.as_bytes(),
        identity.actor_scope.as_bytes(),
        identity.target_scope.as_bytes(),
        identity.value.as_bytes(),
        identity.payload.as_bytes(),
    ] {
        field(&mut commitment, value);
    }
    commitment
}

fn map_history_outcome(
    outcome: northstar_message_postgres::personal_history::PersonalHistoryAdmission,
    post_commit: MessagePostCommit,
) -> DurableAdmissionOutcome {
    use northstar_message_postgres::personal_history::PersonalHistoryAdmission;

    match outcome {
        PersonalHistoryAdmission::Stored(ids) => DurableAdmissionOutcome::Stored {
            archive_written: !ids.is_empty(),
            post_commit,
        },
        PersonalHistoryAdmission::Replay(_) => DurableAdmissionOutcome::Replay,
        PersonalHistoryAdmission::AccountUnavailable => DurableAdmissionOutcome::AccountUnavailable,
    }
}

#[cfg(test)]
mod tests;
