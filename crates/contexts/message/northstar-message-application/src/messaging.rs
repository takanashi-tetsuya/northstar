//! Personal-message policy and atomic admission through a persistence port.

mod direct_route;
pub mod direct_workflow;
mod exact_route;
mod primary_ranking;
pub use direct_route::{
    DirectMessageRoutePort, DirectMessageRouter, DirectRouteDelivery, DirectRouteOutcome,
    DirectRouteRejection, DirectRouteRequest, DirectRouteTarget,
};
pub use exact_route::{ExactMessageRoute, ExactMessageRoutePort};
use northstar_xep_0016::PrivacyStanzaKind;
pub use primary_ranking::{rank_primary_routes, PrimaryRouteCandidate};

use crate::direct_commit::{CommitError as DirectCommitError, DirectCommitRepository};
use crate::retractions::FederationOutboxPolicy;
use crate::{CommitError, MessageApplication, PersonalMessageCommitRepository};
use anyhow::Result;
use northstar_abuse_policy::MessageDedupeIdentity;
use northstar_delivery_core::DurableDelivery;
use northstar_message_core::direct_handoff::HandoffHandle;
use northstar_message_core::route_item::{RouteEnqueue, RouteItem, RouteSendError};
pub use northstar_message_core::{
    ArchiveAdmissionOutcome, ArchiveCandidate, ArchiveDirection, ArchiveProjection as ArchiveWrite,
    DirectPersonalMessageAdmission, FederationDelivery, IdentityAuthority, LocalDelivery,
    MessageCommit as DurableAdmissionOutcome, MessageIdentity, MessagePostCommit,
    PersonalMessageDestination, ValidatedPersonalMessage,
};
use northstar_message_core::{DirectPostCommitMode, DirectSpoolEligibility};
use northstar_room_core::{ClusterMucInviteAuthority, DurableMucInviteOutcome, MucActorCredential};
use std::future::Future;
use uuid::Uuid;

/// Communication policy retains distinct blocking and privacy denials.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutboundPolicyDecision {
    Allowed,
    Blocked,
    PrivacyDenied,
}

#[derive(Debug)]
pub enum LocalRecipientDecision {
    Missing,
    Blocked,
    Deliver(LocalRecipient),
}

/// Minimum identity required by the personal-message pipeline. In particular,
/// password hashes and SCRAM verifiers from the persistence model never cross
/// into stanza parsing or live routing code.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalRecipient {
    pub id: Uuid,
    pub username: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OfflineAdmissionOutcome {
    Stored,
    Replay,
    QuotaExceeded,
    RecipientUnavailable,
}

/// A clustered committed C2S row may enter a live queue only with the exact
/// reservation committed beside it. Standalone delivery has no claim token.
pub fn committed_live_delivery_has_fence(
    clustered: bool,
    message_id: Uuid,
    claim_id: Option<Uuid>,
) -> bool {
    northstar_message_core::live_reservation_valid(clustered, message_id, claim_id)
}

/// The first accepted online resource, if any. Cluster v1 receipts may be
/// accepted without naming an exact full JID, so the key remains optional.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct OnlineRouteResult {
    pub delivered: bool,
    pub accepted_full_jid: Option<String>,
}

/// Live queues and cluster routes remain transport details. Targets arrive
/// already privacy-filtered and ordered by the pre-admission protocol path.
pub trait OnlineRoutePort: Sync {
    type Session: Send + Sync;
    type Item: RouteItem;

    fn try_local(
        &self,
        session: &Self::Session,
        enqueue: RouteEnqueue<Self::Item>,
    ) -> Result<(), RouteSendError<Self::Item>>;
    fn record_local_accept(&self, durable: bool);
    fn route_available_remote(
        &self,
        jid: &str,
        stanza: &str,
        delivery: Option<DurableDelivery>,
    ) -> impl Future<Output = bool> + Send;
    fn route_remote_primary(
        &self,
        jid: &str,
        stanza: &str,
        delivery: Option<DurableDelivery>,
    ) -> impl Future<Output = OnlineRouteResult> + Send;
}

/// The exact-resource route is already gone. Fallback snapshots are separate
/// because privacy failures after a durable commit cannot reject the stanza.
pub trait FullJidFallbackPort: OnlineRoutePort {
    fn fallback_sessions(&self, bare: &str) -> Vec<(String, Self::Session)>;
    fn available_priority(&self, session: &Self::Session) -> Option<i16>;
    fn priority(&self, session: &Self::Session) -> i16;
    fn privacy_allows_fallback(
        &self,
        session: &Self::Session,
        sender: &str,
    ) -> impl Future<Output = Result<bool>> + Send;
    fn post_accept_failed(&self);
}

#[derive(Debug, Eq, PartialEq)]
pub enum FullJidFallbackResult {
    Dropped,
    Rejected,
    Undelivered,
    Delivered(Option<String>),
}

pub struct FullJidFallback<'a> {
    pub message_type: &'a str,
    pub full_target: &'a str,
    pub bare_target: &'a str,
    pub sender: &'a str,
    pub recipient_id: Uuid,
    pub delivery: Option<DurableDelivery>,
}

/// Policy/privacy preparation is separate from enqueue so protocol owners can
/// recheck live health after asynchronous privacy work, before any side effect.
enum FullJidFallbackPlan<S> {
    Finished(FullJidFallbackResult),
    Targets(Vec<(String, S)>),
}

/// One durable item survives every refused primary/fallback local attempt.
/// Volatile fanout deliberately creates distinct items. The queue never owns
/// this operation handle; accepted items can outlive the sending frame.
struct RoutePayload<'a, I> {
    stanza: &'a str,
    delivery: Option<DurableDelivery>,
    item: Option<I>,
    witness: Option<HandoffHandle>,
    binding_rejected: bool,
}
impl<'a, I: RouteItem> RoutePayload<'a, I> {
    fn new(stanza: &'a str, delivery: Option<DurableDelivery>) -> Self {
        Self {
            stanza,
            delivery,
            item: None,
            witness: None,
            binding_rejected: false,
        }
    }
    fn prepared(stanza: &'a str, item: I, witness: HandoffHandle) -> Self {
        Self {
            stanza,
            delivery: item.c2s_delivery(),
            item: Some(item),
            witness: Some(witness),
            binding_rejected: false,
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    fn enqueue<P: OnlineRoutePort<Item = I>>(&mut self, port: &P, session: &P::Session) -> bool {
        self.enqueue_with(|enqueue| port.try_local(session, enqueue))
    }

    fn enqueue_with(
        &mut self,
        send: impl FnOnce(RouteEnqueue<I>) -> Result<(), RouteSendError<I>>,
    ) -> bool {
        if self.binding_rejected {
            return false;
        }
        let item = self.item.take().unwrap_or_else(|| match self.delivery {
            Some(delivery) => I::durable(self.stanza.to_owned(), delivery),
            None => I::plain(self.stanza.to_owned()),
        });
        if item.stanza() != self.stanza
            || item.c2s_delivery() != self.delivery
            || !item.validate_durable_source_shape()
        {
            self.item = Some(item);
            self.binding_rejected = true;
            return false;
        }
        let permit = match (&self.witness, self.delivery) {
            (Some(witness), Some(source)) => match witness.local_permit(source) {
                Ok(permit) => Some(permit),
                Err(_) => {
                    self.item = Some(item);
                    return false;
                }
            },
            _ => None,
        };
        let enqueue = match RouteEnqueue::bind(item, permit, self.stanza) {
            Ok(enqueue) => enqueue,
            Err(rejected) => {
                self.item = Some(rejected.0);
                self.binding_rejected = true;
                return false;
            }
        };
        match send(enqueue) {
            Ok(()) => true,
            Err(RouteSendError::Binding(rejected)) => {
                self.item = Some(rejected.0);
                self.binding_rejected = true;
                false
            }
            Err(RouteSendError::Full(item) | RouteSendError::Closed(item)) => {
                self.item = Some(item);
                false
            }
        }
    }
    fn returned(&self) {
        if let Some(witness) = &self.witness {
            witness.returned();
        }
    }
}
impl<I> Drop for RoutePayload<'_, I> {
    fn drop(&mut self) {
        if let Some(witness) = &self.witness {
            witness.dropped();
        }
    }
}

pub struct OnlineMessageRouter;

impl OnlineMessageRouter {
    /// Route an accepted stanza without touching its transaction owner. A
    /// durable delivery has one transport owner; headline fanout is volatile.
    #[cfg(test)]
    pub async fn dispatch<P: DirectMessageRoutePort>(
        port: &P,
        jid: &str,
        stanza: &str,
        delivery: Option<DurableDelivery>,
        deliver_all: bool,
        approved_targets: &[(String, P::Session)],
    ) -> OnlineRouteResult {
        let mut payload = RoutePayload::new(stanza, delivery);
        let target = jid
            .split_once('/')
            .map_or(DirectRouteTarget::Bare(jid), |(bare, _)| {
                DirectRouteTarget::Full { jid, bare }
            });
        Self::dispatch_owned(
            port,
            (target, Uuid::nil()),
            &mut payload,
            deliver_all,
            approved_targets,
        )
        .await
    }

    async fn dispatch_owned<P: DirectMessageRoutePort>(
        port: &P,
        (target, recipient_id): (DirectRouteTarget<'_>, Uuid),
        payload: &mut RoutePayload<'_, P::Item>,
        deliver_all: bool,
        approved_targets: &[(String, P::Session)],
    ) -> OnlineRouteResult {
        let jid = target.jid();
        if !deliver_all && matches!(target, DirectRouteTarget::Bare(_)) {
            if let Some(result) = Self::dispatch_ranked_primary_owned(
                port,
                (jid, recipient_id),
                payload,
                approved_targets,
            )
            .await
            {
                return result;
            }
        }
        let local =
            Self::dispatch_local_owned(port, payload, deliver_all, recipient_id, approved_targets);
        let excluded = approved_targets
            .iter()
            .map(|(key, _)| key.as_str())
            .collect::<Vec<_>>();
        Self::dispatch_remote_owned(
            port,
            (jid, recipient_id, &excluded),
            payload,
            deliver_all,
            local,
        )
        .await
    }

    async fn dispatch_ranked_primary_owned<P: DirectMessageRoutePort>(
        port: &P,
        (jid, recipient_id): (&str, Uuid),
        payload: &mut RoutePayload<'_, P::Item>,
        approved_targets: &[(String, P::Session)],
    ) -> Option<OnlineRouteResult> {
        let mut remote = port
            .capture_remote_message_routes(jid, recipient_id)
            .await?;
        remote.retain(|route| {
            !approved_targets
                .iter()
                .any(|(key, _)| key == &route.full_jid)
        });
        let local = approved_targets
            .iter()
            .map(|target| (target, port.available_priority(&target.1)));
        for candidate in rank_primary_routes(local, &remote) {
            let result = match candidate {
                PrimaryRouteCandidate::Local(target) => Self::dispatch_local_owned(
                    port,
                    payload,
                    false,
                    recipient_id,
                    std::slice::from_ref(target),
                ),
                PrimaryRouteCandidate::Remote(route) => {
                    Self::dispatch_remote_attempt(payload, |stanza, delivery| {
                        port.route_exact_remote_primary(jid, route, stanza, delivery)
                    })
                    .await
                }
            };
            if result.delivered || payload.binding_rejected {
                return Some(result);
            }
        }
        Some(OnlineRouteResult::default())
    }

    fn dispatch_local_owned<P: DirectMessageRoutePort>(
        port: &P,
        payload: &mut RoutePayload<'_, P::Item>,
        deliver_all: bool,
        recipient_id: Uuid,
        approved_targets: &[(String, P::Session)],
    ) -> OnlineRouteResult {
        debug_assert!(
            !(payload.delivery.is_some() && deliver_all),
            "one durable C2S fence cannot be fanned out to multiple resources"
        );
        let mut result = OnlineRouteResult::default();
        for (key, session) in approved_targets {
            if payload
                .enqueue_with(|enqueue| port.try_direct_local(key, recipient_id, session, enqueue))
            {
                // The real sender consumed its prevalidated positive permit
                // synchronously before this telemetry or any later await.
                port.record_local_accept(payload.delivery.is_some());
                if result.accepted_full_jid.is_none() {
                    result.accepted_full_jid = Some(key.clone());
                }
                result.delivered = true;
                if !deliver_all {
                    break;
                }
            }
        }
        result
    }

    async fn dispatch_remote_owned<P: DirectMessageRoutePort>(
        port: &P,
        (jid, recipient_id, excluded_full_jids): (&str, Uuid, &[&str]),
        payload: &mut RoutePayload<'_, P::Item>,
        deliver_all: bool,
        mut result: OnlineRouteResult,
    ) -> OnlineRouteResult {
        if payload.binding_rejected || (!deliver_all && result.delivered) {
            return result;
        }
        let remote = Self::dispatch_remote_attempt(payload, |stanza, delivery| {
            port.route_direct_remote(
                recipient_id,
                jid,
                excluded_full_jids,
                stanza,
                delivery,
                deliver_all,
            )
        })
        .await;
        if deliver_all {
            result.delivered |= remote.delivered;
            result
        } else {
            remote
        }
    }

    async fn dispatch_remote_attempt<'a, I: RouteItem, F: Future<Output = OnlineRouteResult>>(
        payload: &mut RoutePayload<'a, I>,
        send: impl FnOnce(&'a str, Option<DurableDelivery>) -> F,
    ) -> OnlineRouteResult {
        if payload.binding_rejected {
            return OnlineRouteResult::default();
        }
        let permit = match (&payload.witness, payload.delivery) {
            (Some(witness), Some(source)) => match witness.remote_permit(source) {
                Ok(permit) => Some(permit),
                Err(_) => return OnlineRouteResult::default(),
            },
            _ => None,
        };
        let remote = send(payload.stanza, payload.delivery).await;
        if let Some(permit) = permit {
            permit.returned(remote.delivered);
        }
        if remote.delivered {
            payload.item.take();
        }
        remote
    }

    /// RFC 6121 full-JID mismatch handling using the same refused item.
    /// Privacy for every candidate is checked before any fallback enqueue.
    async fn full_jid_fallback_owned<P: DirectMessageRoutePort>(
        port: &P,
        request: FullJidFallback<'_>,
        payload: &mut RoutePayload<'_, P::Item>,
    ) -> Result<FullJidFallbackResult> {
        let FullJidFallback {
            bare_target,
            recipient_id,
            full_target,
            ..
        } = request;
        let allowed = match Self::prepare_full_jid_fallback(port, request).await? {
            FullJidFallbackPlan::Finished(result) => return Ok(result),
            FullJidFallbackPlan::Targets(allowed) => allowed,
        };
        let local = Self::dispatch_local_owned(port, payload, false, recipient_id, &allowed);
        let excluded = std::iter::once(full_target)
            .chain(allowed.iter().map(|(key, _)| key.as_str()))
            .collect::<Vec<_>>();
        let result = Self::dispatch_remote_owned(
            port,
            (bare_target, recipient_id, &excluded),
            payload,
            false,
            local,
        )
        .await;
        Ok(if result.delivered {
            FullJidFallbackResult::Delivered(result.accepted_full_jid)
        } else {
            FullJidFallbackResult::Undelivered
        })
    }

    async fn prepare_full_jid_fallback<P: FullJidFallbackPort>(
        port: &P,
        request: FullJidFallback<'_>,
    ) -> Result<FullJidFallbackPlan<P::Session>> {
        use northstar_message_core::{
            durable_full_no_match_recovers, full_no_match_route, FullNoMatchRoute,
        };
        let FullJidFallback {
            message_type,
            full_target,
            bare_target,
            sender,
            recipient_id,
            delivery,
        } = request;

        match full_no_match_route(message_type) {
            FullNoMatchRoute::Ignore => {
                return Ok(FullJidFallbackPlan::Finished(
                    FullJidFallbackResult::Dropped,
                ))
            }
            FullNoMatchRoute::Reject
                if durable_full_no_match_recovers(message_type, delivery.is_some()) =>
            {
                port.post_accept_failed();
                tracing::warn!(
                    %recipient_id,
                    target = %full_target,
                    "exact full-JID route disappeared after durable admission; resource-affine row remains replayable"
                );
                return Ok(FullJidFallbackPlan::Finished(
                    FullJidFallbackResult::Undelivered,
                ));
            }
            FullNoMatchRoute::Reject => {
                return Ok(FullJidFallbackPlan::Finished(
                    FullJidFallbackResult::Rejected,
                ))
            }
            FullNoMatchRoute::FallbackChat => {}
        }

        let mut candidates = port.fallback_sessions(bare_target);
        candidates.retain(|(key, session)| {
            key != full_target && port.available_priority(session).is_some()
        });
        candidates.sort_by(|(left_jid, left), (right_jid, right)| {
            port.priority(right)
                .cmp(&port.priority(left))
                .then_with(|| left_jid.cmp(right_jid))
        });
        let mut allowed = Vec::with_capacity(candidates.len());
        for (key, session) in candidates {
            match port.privacy_allows_fallback(&session, sender).await {
                Ok(true) => allowed.push((key, session)),
                Ok(false) => {}
                Err(error) if delivery.is_some() => {
                    port.post_accept_failed();
                    tracing::warn!(
                        ?error,
                        target = %key,
                        %recipient_id,
                        "privacy policy failed closed during post-admission full-JID fallback"
                    );
                }
                Err(error) => return Err(error),
            }
        }
        Ok(FullJidFallbackPlan::Targets(allowed))
    }
}

pub struct OfflinePostCommitPush {
    pub admission: OfflineAdmissionOutcome,
    pub push_error: Option<anyhow::Error>,
}

/// An offline claim or its MAM recovery must commit before Push can call an
/// external provider. A replay is already accepted but must not notify twice.
pub async fn admit_offline_then_push<A, P>(
    admission: A,
    history_committed: bool,
    push: P,
) -> Result<OfflinePostCommitPush>
where
    A: Future<Output = Result<OfflineAdmissionOutcome>>,
    P: Future<Output = Result<()>>,
{
    let admission = admission.await?;
    let notify = matches!(admission, OfflineAdmissionOutcome::Stored)
        || (history_committed && matches!(admission, OfflineAdmissionOutcome::QuotaExceeded));
    let push_error = if notify { push.await.err() } else { None };
    Ok(OfflinePostCommitPush {
        admission,
        push_error,
    })
}

pub struct RemoteMucInviteAdmission<'a> {
    pub local_actor_id: Uuid,
    pub identity: Option<MessageIdentity<'a>>,
    pub archives: &'a [ArchiveCandidate<'a>],
    pub room_id: Uuid,
    pub invitee_bare_jid: &'a str,
    pub target_domain: &'a str,
    pub stanza: &'a str,
    pub bounce_to: Option<&'a str>,
    pub outbox_policy: FederationOutboxPolicy,
    pub cluster_authority: Option<&'a ClusterMucInviteAuthority>,
    /// The inviter's full JID and its stream credential (0243).
    pub actor_full_jid: &'a str,
    pub actor_credential: Option<&'a MucActorCredential>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RemoteMucInviteAdmissionOutcome {
    Stored,
    Replay,
    AccountUnavailable,
    Rejected,
    Stale,
    Conflict,
}

pub struct OfflineMessageAdmission<'a> {
    pub recipient_id: Uuid,
    pub recipient_bare_jid: &'a str,
    pub sender_jid: &'a str,
    pub stanza: &'a str,
    pub encrypted: bool,
    pub mam_backed: bool,
    pub identity: Option<&'a MessageDedupeIdentity>,
    pub actor_fence: Option<northstar_message_core::ActorGenerationFence>,
    pub policy: northstar_message_core::DirectMessagePolicy<'a>,
}

/// One application-level members-only direct invitation admission. The
/// service owns the transaction spanning personal history, origin identity,
/// recoverable C2S delivery and MUC affiliation authorization.
pub struct LocalMucInviteAdmission<'a> {
    pub local_actor_id: Uuid,
    pub identity: Option<MessageIdentity<'a>>,
    pub archives: &'a [ArchiveCandidate<'a>],
    pub delivery_id: Uuid,
    pub recipient_id: Uuid,
    pub recipient_bare_jid: &'a str,
    pub sender_jid: &'a str,
    pub stanza: &'a str,
    pub encrypted: bool,
    pub room_id: Uuid,
    pub cluster_authority: Option<&'a ClusterMucInviteAuthority>,
    /// The inviter's (`sender_jid`) stream credential (0243).
    pub actor_credential: Option<&'a MucActorCredential>,
}

pub mod invitation_admission;
mod prepared_history;
pub use prepared_history::{MessageHistoryPreparation, PreparedMessageHistory};
mod resource_policy;
pub use resource_policy::{ResourcePolicyRepository, ResourceStanzaPolicy};

/// Each admission commits all requested history, delivery and affiliation
/// changes atomically. An error after requesting COMMIT can leave its outcome
/// unknown; it is not evidence that an atomic admission rolled back.
pub trait MessageRepository:
    PersonalMessageCommitRepository<Error = anyhow::Error>
    + DirectCommitRepository<Error = anyhow::Error>
    + invitation_admission::DirectInvitationRepository
    + MessageHistoryPreparation
    + ResourcePolicyRepository
    + Clone
    + Send
    + Sync
{
    fn direct_mode(&self) -> DirectPostCommitMode;
    fn clustered_direct_admission_enabled(&self) -> bool;
    fn release_live_direct_claim(
        &self,
        recipient_id: Uuid,
        message_id: Uuid,
        claim_id: Uuid,
    ) -> impl Future<Output = Result<bool>> + Send;
    fn authorize_outbound_message(
        &self,
        owner_id: Uuid,
        owner_bare_jid: &str,
        connection_id: Option<Uuid>,
        active_privacy_list: Option<&str>,
        target: &str,
    ) -> impl Future<Output = Result<OutboundPolicyDecision>> + Send;
    fn resolve_local_recipient(
        &self,
        username: &str,
        local_domain: &str,
        sender_jid: &str,
    ) -> impl Future<Output = Result<LocalRecipientDecision>> + Send;
    fn default_recipient_privacy_denies(
        &self,
        recipient_id: Uuid,
        sender_jid: &str,
    ) -> impl Future<Output = Result<bool>> + Send;
    fn privacy_allows_session(
        &self,
        user_id: Uuid,
        connection_id: Uuid,
        active_privacy_list: Option<&str>,
        peer: &str,
        kind: PrivacyStanzaKind,
    ) -> impl Future<Output = Result<bool>> + Send;
    fn admit_remote_muc_invite(
        &self,
        request: &RemoteMucInviteAdmission<'_>,
    ) -> impl Future<Output = Result<RemoteMucInviteAdmissionOutcome>> + Send;
    fn admit_local_muc_invite(
        &self,
        request: &LocalMucInviteAdmission<'_>,
    ) -> impl Future<Output = Result<DurableMucInviteOutcome>> + Send;
    fn admit_history(
        &self,
        candidates: &[ArchiveCandidate<'_>],
    ) -> impl Future<Output = Result<ArchiveAdmissionOutcome>> + Send;
    fn store_offline(
        &self,
        admission: OfflineMessageAdmission<'_>,
    ) -> impl Future<Output = Result<OfflineAdmissionOutcome>> + Send;
}

#[derive(Clone)]
pub struct MessageService<R> {
    personal: MessageApplication<R>,
    repository: R,
    require_encrypted_archive: bool,
}

impl<R: MessageRepository> MessageService<R> {
    pub fn new(repository: R, require_encrypted_archive: bool) -> Self {
        Self {
            personal: MessageApplication::new(repository.clone()),
            repository,
            require_encrypted_archive,
        }
    }

    pub fn direct_mode(&self) -> DirectPostCommitMode {
        self.repository.direct_mode()
    }

    pub fn clustered_direct_admission_enabled(&self) -> bool {
        self.repository.clustered_direct_admission_enabled()
    }

    pub async fn admit_personal_message_with_mode(
        &self,
        request: &ValidatedPersonalMessage<'_>,
        eligibility: DirectSpoolEligibility,
    ) -> Result<DirectPersonalMessageAdmission> {
        self.personal
            .commit_direct(request, eligibility, None)
            .await
            .map_err(direct_commit_error)
    }

    pub async fn admit_prepared_personal_message_with_mode<'command, 'live>(
        &self,
        prepared: direct_workflow::PreparedLocalDirect<'command, 'live>,
    ) -> direct_workflow::AppliedLocalDirect<'live> {
        direct_workflow::commit_prepared_application(&self.personal, prepared).await
    }

    /// Rearm recovery only when the initial live reservation still owns the
    /// exact row. A transport that already fenced the row wins the CAS.
    pub async fn release_live_direct_claim(
        &self,
        recipient_id: Uuid,
        message_id: Uuid,
        claim_id: Uuid,
    ) -> Result<bool> {
        self.repository
            .release_live_direct_claim(recipient_id, message_id, claim_id)
            .await
    }

    /// A committed stanza has no known transport owner. Relinquish only its
    /// initial reservation, allowing the durable wake to retry promptly. A
    /// concurrent socket/SM/BOSH ownership transfer makes the CAS lose safely.
    pub async fn rearm_unrouted_live_direct(
        &self,
        recipient_id: Uuid,
        message_id: Uuid,
        claim_id: &mut Option<Uuid>,
    ) {
        let Some(claim_id) = claim_id.take() else {
            return;
        };
        if let Err(error) = self
            .release_live_direct_claim(recipient_id, message_id, claim_id)
            .await
        {
            // PostgreSQL still has the row and its bounded claim lease. A
            // post-commit failure cannot turn accepted content into a stanza
            // error inviting a second admission.
            tracing::warn!(?error, %recipient_id, %message_id, %claim_id,
                "could not promptly rearm unrouted committed direct delivery");
        }
    }
    pub async fn authorize_outbound_message(
        &self,
        owner_id: Uuid,
        owner_bare_jid: &str,
        connection_id: Option<Uuid>,
        active_privacy_list: Option<&str>,
        target: &str,
    ) -> Result<OutboundPolicyDecision> {
        self.repository
            .authorize_outbound_message(
                owner_id,
                owner_bare_jid,
                connection_id,
                active_privacy_list,
                target,
            )
            .await
    }

    pub async fn resolve_local_recipient(
        &self,
        username: &str,
        local_domain: &str,
        sender_jid: &str,
    ) -> Result<LocalRecipientDecision> {
        self.repository
            .resolve_local_recipient(username, local_domain, sender_jid)
            .await
    }

    pub async fn default_recipient_privacy_denies(
        &self,
        recipient_id: Uuid,
        sender_jid: &str,
    ) -> Result<bool> {
        self.repository
            .default_recipient_privacy_denies(recipient_id, sender_jid)
            .await
    }

    pub async fn privacy_allows_session(
        &self,
        user_id: Uuid,
        connection_id: Uuid,
        active_privacy_list: Option<&str>,
        peer: &str,
        kind: PrivacyStanzaKind,
    ) -> Result<bool> {
        self.repository
            .privacy_allows_session(user_id, connection_id, active_privacy_list, peer, kind)
            .await
    }

    pub async fn admit_remote_muc_invite(
        &self,
        request: &RemoteMucInviteAdmission<'_>,
    ) -> Result<RemoteMucInviteAdmissionOutcome> {
        self.repository.admit_remote_muc_invite(request).await
    }

    pub async fn admit_local_muc_invite(
        &self,
        request: &LocalMucInviteAdmission<'_>,
    ) -> Result<DurableMucInviteOutcome> {
        self.repository.admit_local_muc_invite(request).await
    }

    pub async fn admit_history(
        &self,
        candidates: &[ArchiveCandidate<'_>],
    ) -> Result<ArchiveAdmissionOutcome> {
        if candidates.is_empty() {
            return Ok(ArchiveAdmissionOutcome::Projected(Vec::new()));
        }
        self.repository.admit_history(candidates).await
    }

    pub async fn store_offline(
        &self,
        admission: OfflineMessageAdmission<'_>,
    ) -> Result<OfflineAdmissionOutcome> {
        self.repository.store_offline(admission).await
    }

    /// Retractions use their own history mutation port.
    pub fn archive_content_eligible(&self, stanza_storage_eligible: bool, encrypted: bool) -> bool {
        stanza_storage_eligible && (!self.require_encrypted_archive || encrypted)
    }

    /// Commit one validated personal-message command through its authoritative
    /// local-delivery or federation-outbox transaction. Protocol origin does
    /// not select a repository function; the typed destination and identity
    /// authority do, preventing C2S and S2S adapters from drifting apart.
    pub async fn admit_personal_message(
        &self,
        request: &ValidatedPersonalMessage<'_>,
    ) -> Result<DurableAdmissionOutcome> {
        match self.personal.commit(request).await {
            Ok(commit) => Ok(commit),
            Err(CommitError::Invalid(error)) => {
                anyhow::bail!("invalid personal-message command: {error:?}")
            }
            Err(CommitError::Repository(error)) => Err(error),
        }
    }
}

fn direct_commit_error(error: DirectCommitError<anyhow::Error>) -> anyhow::Error {
    match error {
        DirectCommitError::Invalid(error) => {
            anyhow::anyhow!("invalid personal-message command: {error:?}")
        }
        DirectCommitError::Observation { error, outcome } => {
            direct_workflow::continuation_error(error.into(), outcome)
        }
        DirectCommitError::Repository { error, outcome } => {
            direct_workflow::continuation_error(error, outcome)
        }
    }
}

/// The retained route payload, for the message XMPP adapter's unit tests and
/// saved replay tests in `tools/northstar-test-harness` over the real queue.
#[cfg(any(test, feature = "test-support"))]
pub struct RoutePayloadFixture<'a, I>(RoutePayload<'a, I>);
#[cfg(any(test, feature = "test-support"))]
impl<'a, I: RouteItem> RoutePayloadFixture<'a, I> {
    pub fn prepared(stanza: &'a str, item: I, witness: HandoffHandle) -> Self {
        Self(RoutePayload::prepared(stanza, item, witness))
    }
    pub fn enqueue<P: OnlineRoutePort<Item = I>>(
        &mut self,
        port: &P,
        session: &P::Session,
    ) -> bool {
        self.0.enqueue(port, session)
    }
    pub fn item_mut(&mut self) -> Option<&mut I> {
        self.0.item.as_mut()
    }
    pub fn binding_rejected(&self) -> bool {
        self.0.binding_rejected
    }
}

#[cfg(test)]
#[path = "messaging_tests.rs"]
mod post_commit_tests;
